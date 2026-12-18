"""Password hashing (PBKDF2-SHA256), JWT auth, at-rest token encryption, auth rate limiting, and audit logging."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User

_PBKDF2_ITERATIONS = 310_000
_ENC_PREFIX = "enc_v1$"
_bearer_scheme = HTTPBearer(auto_error=False)

_audit_logger = logging.getLogger("nichirin.audit")
if not _audit_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit_logger.addHandler(_handler)
    _audit_logger.setLevel(logging.INFO)
    _audit_logger.propagate = False

_rate_limit_lock = threading.Lock()
_rate_limit_buckets: dict[str, deque[float]] = defaultdict(deque)


def audit_log(event: str, **fields: object) -> None:
    """Emit a structured JSON security audit log entry (never include raw secrets or tokens)."""
    record = {
        "timestamp": datetime.now(UTC).isoformat(),
        "event": event,
        **fields,
    }
    _audit_logger.info(json.dumps(record, default=str))


def _derive_subkeys(master_secret: str) -> tuple[bytes, bytes]:
    raw = master_secret.encode("utf-8")
    enc_key = hashlib.sha256(b"nichirin:enc:v1:" + raw).digest()
    mac_key = hashlib.sha256(b"nichirin:mac:v1:" + raw).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret(plaintext: str | None) -> str | None:
    """Encrypt a sensitive string (such as a GitHub access token) using Encrypt-then-MAC."""
    if not plaintext:
        return plaintext
    if plaintext.startswith(_ENC_PREFIX):
        return plaintext

    settings = get_settings()
    enc_key, mac_key = _derive_subkeys(settings.JWT_SECRET_KEY)
    nonce = secrets.token_bytes(16)
    plain_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plain_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(plain_bytes, stream, strict=True))
    mac = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return f"{_ENC_PREFIX}{nonce.hex()}${ciphertext.hex()}${mac.hex()}"


def decrypt_secret(stored: str | None) -> str | None:
    """Decrypt an Encrypt-then-MAC value; transparently returns legacy plaintext values."""
    if not stored:
        return stored
    if not stored.startswith(_ENC_PREFIX):
        return stored

    try:
        _, nonce_hex, ct_hex, mac_hex = stored.split("$", 3)
        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ct_hex)
        expected_mac = bytes.fromhex(mac_hex)
    except ValueError:
        return None

    settings = get_settings()
    enc_key, mac_key = _derive_subkeys(settings.JWT_SECRET_KEY)
    actual_mac = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        return None

    stream = _keystream(enc_key, nonce, len(ciphertext))
    plain_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))
    return plain_bytes.decode("utf-8", errors="replace")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def enforce_auth_rate_limit(request: Request) -> None:
    """Sliding-window per-IP rate limiter for authentication endpoints."""
    settings = get_settings()
    if settings.APP_ENV == "test":
        return

    client_ip = get_client_ip(request)
    key = f"{request.url.path}:{client_ip}"
    now = time.monotonic()
    window = settings.AUTH_RATE_LIMIT_WINDOW_SECONDS
    max_attempts = settings.AUTH_RATE_LIMIT_MAX_ATTEMPTS

    with _rate_limit_lock:
        bucket = _rate_limit_buckets[key]
        cutoff = now - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= max_attempts:
            retry_after = max(1, int(window - (now - bucket[0])))
            audit_log("auth.rate_limited", ip=client_ip, path=request.url.path)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please wait a minute and try again.",
                headers={"Retry-After": str(retry_after)},
            )
        bucket.append(now)


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash in constant time."""
    try:
        scheme, iterations_str, salt, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iterations_str)
    except ValueError:
        return False

    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return hmac.compare_digest(dk.hex(), expected_hex)


def create_access_token(user_id: int, email: str) -> str:
    """Create a signed HS256 JWT access token."""
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    """Decode and validate an HS256 JWT access token."""
    settings = get_settings()
    try:
        return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the currently authenticated user from the Authorization Bearer token."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    payload = decode_access_token(credentials.credentials)
    sub = payload.get("sub")
    if not sub or not str(sub).isdigit():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication subject.",
        )

    user = db.get(User, int(sub))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found.",
        )
    return user

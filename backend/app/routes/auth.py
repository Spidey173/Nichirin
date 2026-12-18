"""GitHub connection (OAuth + PAT) and one-click demo authentication routes."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import (
    AuthResponse,
    GitHubAuthConfigResponse,
    GitHubTokenLoginRequest,
    LoginRequest,
    RegisterRequest,
    UserOut,
)
from app.security import (
    audit_log,
    create_access_token,
    enforce_auth_rate_limit,
    get_client_ip,
    get_current_user,
    hash_password,
    verify_password,
)
from app.services.github_service import (
    GitHubServiceError,
    exchange_github_oauth_code,
    fetch_github_authenticated_user,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

DEMO_EMAIL = "demo@nichirin.dev"
DEMO_PASSWORD = "DemoPassword123!"
DEMO_NAME = "Demo Reviewer"


def ensure_demo_user(db: Session) -> User:
    """Create the demo account on demand if it does not already exist."""
    user = db.scalar(select(User).where(User.email == DEMO_EMAIL))
    if user is None:
        user = User(
            email=DEMO_EMAIL,
            full_name=DEMO_NAME,
            password_hash=hash_password(DEMO_PASSWORD),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return user


def _upsert_github_user(db: Session, gh_profile: dict[str, str], access_token: str) -> User:
    """Create or update a local User record tied to a real GitHub account."""
    login = gh_profile["login"]
    email = gh_profile["email"].strip().lower()
    full_name = gh_profile["name"] or login
    avatar_url = gh_profile.get("avatar_url") or None

    user = db.scalar(select(User).where(User.github_username == login))
    if user is None:
        user = db.scalar(select(User).where(User.email == email))

    if user is None:
        user = User(
            email=email,
            full_name=full_name,
            password_hash=hash_password(secrets.token_urlsafe(32)),
            github_username=login,
            github_avatar_url=avatar_url,
            github_access_token=access_token,
        )
        db.add(user)
    else:
        user.full_name = full_name
        user.github_username = login
        user.github_avatar_url = avatar_url
        user.github_access_token = access_token

    db.commit()
    db.refresh(user)
    return user


@router.get("/github/config", response_model=GitHubAuthConfigResponse)
def github_auth_config() -> GitHubAuthConfigResponse:
    """Tell the frontend whether GitHub OAuth App credentials are configured."""
    settings = get_settings()
    return GitHubAuthConfigResponse(
        oauth_enabled=bool(settings.GITHUB_CLIENT_ID and settings.GITHUB_CLIENT_SECRET)
    )


@router.get("/github/login")
def github_oauth_login() -> RedirectResponse:
    """Redirect the browser to GitHub's OAuth authorization screen."""
    settings = get_settings()
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="GitHub OAuth is not configured. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET or connect using a GitHub Personal Access Token.",
        )
    params = urlencode(
        {
            "client_id": settings.GITHUB_CLIENT_ID,
            "scope": "repo read:user user:email",
        }
    )
    return RedirectResponse(url=f"https://github.com/login/oauth/authorize?{params}", status_code=302)


@router.get("/github/callback")
def github_oauth_callback(
    code: str = Query(min_length=1),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Handle GitHub OAuth callback, upsert user, issue JWT, and redirect back to frontend."""
    settings = get_settings()
    frontend_base = settings.FRONTEND_URL.rstrip("/")
    try:
        gh_token = exchange_github_oauth_code(code)
        gh_profile = fetch_github_authenticated_user(gh_token)
    except GitHubServiceError as exc:
        err_qs = urlencode({"github_error": str(exc)})
        return RedirectResponse(url=f"{frontend_base}/?{err_qs}", status_code=302)

    user = _upsert_github_user(db, gh_profile, gh_token)
    audit_log("auth.github.oauth_connected", user_id=user.id, github_username=user.github_username)
    jwt_token = create_access_token(user.id, user.email)
    return RedirectResponse(url=f"{frontend_base}/?token={jwt_token}", status_code=302)


@router.post("/github/token", response_model=AuthResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def github_token_login(
    payload: GitHubTokenLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Connect a GitHub account directly using a GitHub Personal Access Token (PAT)."""
    raw_token = payload.access_token.strip()
    try:
        gh_profile = fetch_github_authenticated_user(raw_token)
    except GitHubServiceError as exc:
        audit_log("auth.github.token_failed", ip=get_client_ip(request), status_code=exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    user = _upsert_github_user(db, gh_profile, raw_token)
    audit_log("auth.github.token_connected", user_id=user.id, github_username=user.github_username, ip=get_client_ip(request))
    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/demo", response_model=AuthResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def demo_login(request: Request, db: Session = Depends(get_db)) -> AuthResponse:
    """One-click demo sign-in for local evaluation and recruiter previews."""
    user = ensure_demo_user(db)
    audit_log("auth.demo.login", user_id=user.id, ip=get_client_ip(request))
    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(current_user)


# Kept for backwards-compatibility with existing API tests
@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED, dependencies=[Depends(enforce_auth_rate_limit)])
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> AuthResponse:
    email = payload.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid email address.")
    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    audit_log("auth.register", user_id=user.id, email=user.email, ip=get_client_ip(request))
    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=AuthResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> AuthResponse:
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        audit_log("auth.login.failed", email=email, ip=get_client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    audit_log("auth.login.success", user_id=user.id, email=user.email, ip=get_client_ip(request))
    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))

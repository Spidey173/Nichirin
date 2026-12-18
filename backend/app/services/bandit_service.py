"""Static AST security scanning using Bandit + custom secret/SQLi rules with code snippets and fix guides."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from app.services.github_service import GitHubPRFile

_REMEDIATIONS: dict[str, str] = {
    "B101": "Replace `assert` with explicit `if not condition: raise ValueError(...)` so checks remain active under `python -O`.",
    "B102": "Remove `exec()`. Use explicit function dispatch tables or safe parsers instead of dynamic code execution.",
    "B104": "Bind to `127.0.0.1` for local services instead of `0.0.0.0`, or restrict ingress via a reverse proxy.",
    "B105": "Move hardcoded secrets to environment variables (`os.environ`) or a secrets manager, and rotate the exposed credential.",
    "B106": "Load secret arguments from environment variables instead of hardcoding them in function calls.",
    "B107": "Avoid default password values in function signatures; require secrets explicitly via configuration.",
    "B301": "Avoid `pickle` on untrusted data. Use `json` or Pydantic schema validation instead.",
    "B303": "Replace weak hash algorithms (MD5/SHA1) with `hashlib.sha256` or `PBKDF2`/`Argon2` for passwords.",
    "B307": "Replace `eval()` with `ast.literal_eval()` for literals or structured parsing.",
    "B501": "Keep TLS certificate verification enabled (`verify=True`) to prevent man-in-the-middle attacks.",
    "B506": "Use `yaml.safe_load()` instead of `yaml.load()` to prevent arbitrary object deserialization.",
    "B602": "Pass command arguments as a list with `shell=False` instead of `shell=True` to prevent command injection.",
    "B605": "Replace `os.system()` / `os.popen()` with `subprocess.run([...], shell=False)`.",
    "B608": "Use parameterized SQL queries (`cursor.execute('SELECT ... WHERE id = %s', (user_id,))`) instead of string formatting.",
    "NR001": "Remove hardcoded API keys/tokens immediately, rotate the key, and read it from environment variables.",
    "NR002": "Use parameterized SQL queries with bind parameters instead of f-strings or string concatenation.",
    "NR003": "Replace wildcard CORS ('*') with an explicit list of trusted frontend origins.",
    "NR004": "Include an 'exp' (expiration) claim in every JWT payload so stolen tokens cannot live forever.",
    "NR005": "Disable debug=True in production apps so stack traces and interactive debuggers are never exposed.",
}

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(?:api_key|secret_key|password|access_token|private_key)\s*=\s*['\"][^'\"]{8,}['\"]"), "Potential hardcoded credential or API secret detected."),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}"), "Exposed provider token or cloud access key detected in source code."),
]

_SQLI_PATTERN = re.compile(
    r"(?i)execute\(\s*f?['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*\{[^}]+\}"
)
_WILDCARD_CORS_PATTERN = re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]")
_JWT_NO_EXP_PATTERN = re.compile(r"jwt\.encode\(\s*\{(?![^}]*['\"]exp['\"])[^}]+\}")
_DEBUG_TRUE_PATTERN = re.compile(r"\b(?:FastAPI|Flask|app\.run)\([^)]*\bdebug\s*=\s*True")


@dataclass(frozen=True)
class BanditFinding:
    rule_id: str
    severity: str
    confidence: str
    file_path: str
    line_number: int
    message: str
    cwe_id: str | None
    code_snippet: str | None = None
    remediation: str | None = None


def _safe_relative_path(filename: str) -> Path | None:
    """Reject path traversal or absolute paths when staging PR files."""
    posix = PurePosixPath(filename)
    if posix.is_absolute() or ".." in posix.parts:
        return None
    cleaned = [part for part in posix.parts if part not in ("", ".")]
    return Path(*cleaned) if cleaned else None


def _is_test_file(file_path: str) -> bool:
    """Return True when path belongs to a test suite where pytest/unittest asserts are expected."""
    parts = [p.lower() for p in PurePosixPath(file_path.replace("\\", "/")).parts]
    if not parts:
        return False
    filename = parts[-1]
    if any(seg in {"test", "tests", "testing", "__tests__"} for seg in parts[:-1]):
        return True
    return filename.startswith("test_") or filename.endswith("_test.py") or filename == "conftest.py"


def _extract_snippet(content: str, line_number: int, context: int = 1) -> str:
    """Extract a clean numbered 3-line code snippet around the finding."""
    lines = content.splitlines()
    if not lines:
        return ""
    idx = max(0, min(line_number - 1, len(lines) - 1))
    start = max(0, idx - context)
    end = min(len(lines), idx + context + 1)
    return "\n".join(f"{i + 1:>4} | {lines[i]}" for i in range(start, end))


def _remediation_for(rule_id: str, message: str) -> str:
    if rule_id in _REMEDIATIONS:
        return _REMEDIATIONS[rule_id]
    return f"Review and remediate {rule_id}: {message}"


def _scan_custom_patterns(files: list[GitHubPRFile]) -> list[BanditFinding]:
    """Supplement Bandit with targeted secret-leak and f-string SQL injection checks."""
    findings: list[BanditFinding] = []
    for item in files:
        for lineno, line in enumerate(item.content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for pattern, desc in _SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        BanditFinding(
                            rule_id="NR001",
                            severity="HIGH",
                            confidence="HIGH",
                            file_path=item.filename,
                            line_number=lineno,
                            message=desc,
                            cwe_id="CWE-798",
                            code_snippet=_extract_snippet(item.content, lineno),
                            remediation=_REMEDIATIONS["NR001"],
                        )
                    )
                    break
            if _SQLI_PATTERN.search(line):
                findings.append(
                    BanditFinding(
                        rule_id="NR002",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=item.filename,
                        line_number=lineno,
                        message="SQL query built via f-string interpolation — vulnerable to SQL injection.",
                        cwe_id="CWE-89",
                        code_snippet=_extract_snippet(item.content, lineno),
                        remediation=_REMEDIATIONS["NR002"],
                    )
                )
            if _WILDCARD_CORS_PATTERN.search(line):
                findings.append(
                    BanditFinding(
                        rule_id="NR003",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=item.filename,
                        line_number=lineno,
                        message="Wildcard CORS allow_origins=['*'] permits any website to call your API.",
                        cwe_id="CWE-942",
                        code_snippet=_extract_snippet(item.content, lineno),
                        remediation=_REMEDIATIONS["NR003"],
                    )
                )
            if _JWT_NO_EXP_PATTERN.search(line):
                findings.append(
                    BanditFinding(
                        rule_id="NR004",
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        file_path=item.filename,
                        line_number=lineno,
                        message="JWT encoded without an explicit 'exp' expiration claim.",
                        cwe_id="CWE-613",
                        code_snippet=_extract_snippet(item.content, lineno),
                        remediation=_REMEDIATIONS["NR004"],
                    )
                )
            if _DEBUG_TRUE_PATTERN.search(line):
                findings.append(
                    BanditFinding(
                        rule_id="NR005",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=item.filename,
                        line_number=lineno,
                        message="Debug mode is enabled (debug=True), which can expose stack traces in production.",
                        cwe_id="CWE-489",
                        code_snippet=_extract_snippet(item.content, lineno),
                        remediation=_REMEDIATIONS["NR005"],
                    )
                )
    return findings


def run_bandit_scan(files: list[GitHubPRFile], timeout_seconds: float = 60.0) -> list[BanditFinding]:
    """Run Bandit static AST analysis + custom secret/SQLi checks on Python files."""
    if not files:
        return []

    content_map = {item.filename: item.content for item in files}
    findings: list[BanditFinding] = []

    with tempfile.TemporaryDirectory(prefix="nichirin_") as tmpdir:
        root = Path(tmpdir).resolve()
        staged_any = False

        for item in files:
            rel = _safe_relative_path(item.filename)
            if rel is None:
                continue
            target = (root / rel).resolve()
            if not str(target).startswith(str(root)):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(item.content, encoding="utf-8")
            staged_any = True

        if staged_any:
            cmd = [sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q"]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.stdout.strip():
                    report = json.loads(proc.stdout)
                    for issue in report.get("results", []):
                        raw_path = Path(str(issue.get("filename", ""))).resolve()
                        try:
                            rel_display = raw_path.relative_to(root).as_posix()
                        except ValueError:
                            rel_display = raw_path.name

                        rule_id = str(issue.get("test_id", "B000"))
                        if rule_id.upper() == "B101" and _is_test_file(rel_display):
                            continue
                        line_num = int(issue.get("line_number", 1) or 1)
                        msg = str(issue.get("issue_text", "Security issue detected"))
                        cwe_obj = issue.get("issue_cwe")
                        cwe_id = (
                            f"CWE-{cwe_obj['id']}"
                            if isinstance(cwe_obj, dict) and cwe_obj.get("id")
                            else None
                        )
                        src = content_map.get(rel_display, "")
                        findings.append(
                            BanditFinding(
                                rule_id=rule_id,
                                severity=str(issue.get("issue_severity", "LOW")).upper(),
                                confidence=str(issue.get("issue_confidence", "MEDIUM")).upper(),
                                file_path=rel_display,
                                line_number=line_num,
                                message=msg,
                                cwe_id=cwe_id,
                                code_snippet=_extract_snippet(src, line_num) if src else None,
                                remediation=_remediation_for(rule_id, msg),
                            )
                        )
            except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
                pass

    # Merge custom secret/SQLi findings, avoiding exact same (file, line, cwe) duplicates
    seen = {(f.file_path, f.line_number, f.cwe_id) for f in findings}
    for custom in _scan_custom_patterns(files):
        key = (custom.file_path, custom.line_number, custom.cwe_id)
        if key not in seen:
            findings.append(custom)
            seen.add(key)

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: (severity_rank.get(x.severity, 3), x.file_path, x.line_number))
    return findings

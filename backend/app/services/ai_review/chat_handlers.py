"""Topic-specific grounded Q&A handlers and follow-up classifiers for the repository assistant."""

from __future__ import annotations

import re
from typing import Any

from app.services.ai_review.context import _is_boilerplate_file
from app.services.ai_review.reviewer import _describe_scan_coverage_note


def _classify_followup_kind(q_lower: str) -> str | None:
    """Detect short conversational follow-ups (including detail requests or repetition pushback) that depend on prior messages."""
    stripped = re.sub(r"[.!?]+$", "", q_lower).strip()
    expand_phrases = {
        "explain", "explain more", "explain that", "explain this", "explain it",
        "explain in detail", "explain in details", "in detail", "in details",
        "tell me more", "more", "more detail", "more details", "give me more",
        "elaborate", "elaborate on that", "go deeper", "deeper", "details", "detail",
        "how", "how does that work", "how does it work", "why", "why is that",
        "what do you mean", "continue", "keep going", "expand", "expand on that",
        "same answer", "same thing", "you repeated that", "repeated", "say more",
    }
    simplify_phrases = {
        "simplify", "can you simplify that", "simplify that", "in simple terms",
        "simpler", "make it simpler", "eli5", "tldr", "tl;dr", "shorter", "short version",
    }
    example_phrases = {
        "example", "give an example", "give me an example", "show an example", "for example", "examples",
    }
    if stripped in expand_phrases:
        return "expand"
    if any(p in stripped for p in ("in detail", "in details", "more detail", "go deeper", "same answer", "repeated")):
        specific_topics = ("auth", "database", "db", "security", "frontend", "backend", "route", "endpoint", "model", "docker", "test", ".py")
        if not any(t in stripped for t in specific_topics):
            return "expand"
    if stripped in simplify_phrases or "simplify" in stripped:
        return "simplify"
    if stripped in example_phrases or stripped.startswith(("give an example", "show an example")):
        return "example"
    return None


def _infer_topic_from_history(history: list[dict[str, str]]) -> str:
    """Determine what topic the previous conversation turns were discussing (preferring the last substantive user question)."""
    for turn in reversed(history):
        if turn.get("role") != "user":
            continue
        text = str(turn.get("content", "")).lower().strip()
        if _classify_followup_kind(text):
            continue
        if any(k in text for k in ("what does", "about this", "summary", "summarize", "overview", "purpose")):
            return "overview"
        if any(k in text for k in ("auth", "authentication", "authorization", "login", "jwt", "password", "rbac", "permissions")):
            return "authentication"
        if any(k in text for k in ("database", "db", "postgres", "postgresql", "sqlite", "mysql", "mongo", "schema", "models", "tables", "migrations")):
            return "database"
        if any(k in text for k in ("safe", "merge", "security", "vulnerabilit", "finding", "risk", "fix")):
            return "security"
        if any(k in text for k in ("improve", "suggestion", "refactor", "better", "production", "problem")):
            return "improvements"
        if any(k in text for k in ("stack", "tech", "framework", "dependencies", "frontend")):
            return "tech_stack"
        return "overview"

    recent_text = " ".join(str(turn.get("content", "")).lower() for turn in history[-2:])
    if any(k in recent_text for k in ("jwt", "argon2", "authentication", "login")):
        return "authentication"
    if any(k in recent_text for k in ("postgresql", "sqlalchemy", "database", "migration")):
        return "database"
    if any(k in recent_text for k in ("security", "vulnerabilit", "bandit")):
        return "security"
    return "overview"


def _score_file_relevance(file_entry: dict[str, Any], query_terms: set[str]) -> int:
    """Rank repository modules by relevance to the user's question."""
    score = 0
    fname = str(file_entry.get("filename", "")).lower()
    doc = str(file_entry.get("docstring", "")).lower()
    excerpt = str(file_entry.get("excerpt", "")).lower()
    funcs = [str(fn).lower() for fn in (file_entry.get("functions") or [])]
    classes = [str(c).lower() for c in (file_entry.get("classes") or [])]

    for term in query_terms:
        if term in fname:
            score += 8
        if any(term in fn for fn in funcs):
            score += 6
        if any(term in cls for cls in classes):
            score += 6
        if term in doc:
            score += 4
        if term in excerpt:
            score += 2
    if _is_boilerplate_file(fname) and score < 8:
        score = max(0, score - 5)
    return score


def _answer_authentication(
    repo_name: str, context: dict[str, Any], detailed: bool = False
) -> tuple[str, list[str]]:
    auth = context.get("auth") or {}
    mechanisms: list[str] = auth.get("mechanisms") or []
    guards: list[str] = auth.get("guards") or []
    auth_routes: list[str] = auth.get("auth_routes") or []
    auth_files: list[str] = auth.get("auth_files") or []

    if not mechanisms and not guards and not auth_routes:
        return (
            "I don't see explicit authentication or authorization logic (like JWT, session login, or user guards) "
            "in the Python files available in this scan. Either this project doesn't require auth, or it lives outside the files included in this scan.",
            [],
        )

    parts: list[str] = []
    if mechanisms:
        parts.append(f"Authentication is implemented using {', '.join(mechanisms)}.")
    else:
        parts.append("The codebase includes authentication/access-control helpers.")

    if guards:
        parts.append(f"Route protection is enforced through guard functions such as {', '.join(f'`{g}`' for g in guards[:4])}.")
    if auth_routes:
        parts.append(f"Relevant auth endpoints found in the code include {', '.join(auth_routes[:5])}.")

    if detailed and auth_files:
        parts.append(
            "In practice, requests hit the login/registration routes to obtain credentials or a token, "
            f"and protected handlers depend on the guard functions defined in {', '.join(f'`{af}`' for af in auth_files[:3])} "
            "to validate the caller before running business logic."
        )

    return " ".join(parts), auth_files[:3]


def _answer_database(
    repo_name: str, context: dict[str, Any], detailed: bool = False
) -> tuple[str, list[str]]:
    db = context.get("database") or {}
    engines: list[str] = db.get("engines") or []
    orm_tools: list[str] = db.get("orm_tools") or []
    models: list[dict[str, Any]] = db.get("models") or context.get("models") or []
    notes: list[str] = db.get("notes") or []

    if not engines and not orm_tools and not models:
        return (
            "There's no clear database engine or ORM setup visible in the available files from this scan. "
            "If this project uses a database, its configuration wasn't included in the scanned files.",
            [],
        )

    parts: list[str] = []
    if engines:
        engine_str = ", ".join(engines)
        if orm_tools:
            parts.append(f"It uses **{engine_str}** with {', '.join(orm_tools)}.")
        else:
            parts.append(f"It uses **{engine_str}**.")
    elif orm_tools:
        parts.append(f"It uses {', '.join(orm_tools)}, though the specific database server isn't hardcoded in the scanned files.")

    if notes:
        parts.append(" ".join(f"{n}." for n in notes))

    if models:
        if detailed:
            model_lines = [
                f"- `{m['name']}` (table `{m['table']}`): fields include {', '.join((m.get('fields') or [])[:6])}"
                + (f"; references {', '.join(m['foreign_keys'])}" if m.get("foreign_keys") else "")
                for m in models[:6]
            ]
            parts.append("Key data models defined in the codebase:\n" + "\n".join(model_lines))
        else:
            model_names = ", ".join(str(m["name"]) for m in models[:6])
            parts.append(f"Defined data models include {model_names}.")

    cited = list(dict.fromkeys(str(m["file"]) for m in models if m.get("file")))[:3]
    return "\n\n".join(parts), cited


def _answer_security(
    repo_name: str,
    context: dict[str, Any],
    findings: list[dict[str, Any]],
    detailed: bool = False,
) -> tuple[str, list[str]]:
    coverage = _describe_scan_coverage_note(context)

    if not findings:
        msg = (
            "No security issues were detected by the automated static checks performed on the available Python files. "
            "That's a good baseline, so there are no automated security blockers to merging—but static checks don't cover "
            "everything (such as business-logic authorization flaws, runtime secrets/config, or non-Python frontend code), "
            "so treat this as a first pass rather than a complete security audit."
        )
        if coverage:
            msg += f"\n\n{coverage}"
        return msg, []

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    ordered = sorted(findings, key=lambda f: severity_rank.get(str(f.get("severity", "")).upper(), 3))
    high = sum(1 for f in ordered if str(f.get("severity", "")).upper() == "HIGH")
    med = sum(1 for f in ordered if str(f.get("severity", "")).upper() == "MEDIUM")
    low = sum(1 for f in ordered if str(f.get("severity", "")).upper() == "LOW")

    intro = (
        f"I wouldn't merge as-is yet—automated checks flagged {len(ordered)} issue(s) "
        f"({high} high, {med} medium, {low} low) in the available Python files."
        if high > 0
        else f"Automated checks flagged {len(ordered)} issue(s) ({med} medium, {low} low) worth reviewing before merging."
    )

    limit = 8 if detailed else 4
    lines = [
        f"- **[{f['severity']}] {f['rule_id']}** in `{f['file_path']}:{f['line_number']}` — {f['message']}. "
        f"Fix: {f.get('remediation') or 'Review and remediate this line.'}"
        for f in ordered[:limit]
    ]
    ans = intro + "\n\n" + "\n".join(lines)
    if coverage:
        ans += f"\n\n{coverage}"
    cited = list(dict.fromkeys(str(f["file_path"]) for f in ordered[:limit]))
    return ans, cited


def _answer_improvements(
    repo_name: str,
    context: dict[str, Any],
    findings: list[dict[str, Any]],
    detailed: bool = False,
) -> tuple[str, list[str]]:
    files: list[dict[str, Any]] = context.get("files") or []
    core_files = [f for f in files if not _is_boilerplate_file(str(f.get("filename", "")))]
    active_files = core_files or files
    readme_info = context.get("readme_summary") or {}

    suggestions: list[str] = []
    cited: list[str] = []

    if findings:
        high_items = [f for f in findings if str(f.get("severity", "")).upper() == "HIGH"]
        if high_items:
            first = high_items[0]
            suggestions.append(
                f"1. **Fix high-severity security findings first:** Start with `{first['rule_id']}` in `{first['file_path']}:{first['line_number']}` ({first['message']})."
            )
            cited.append(str(first["file_path"]))
        else:
            suggestions.append(
                f"1. **Address the {len(findings)} security finding(s)** flagged by static analysis before deploying."
            )

    long_fn_entries = [(f["filename"], f["long_functions"]) for f in active_files if f.get("long_functions")]
    if long_fn_entries:
        sample = ", ".join(f"`{fn}` in `{fname}`" for fname, fns in long_fn_entries[:2] for fn in fns[:1])
        suggestions.append(
            f"- **Break up oversized functions:** Splitting larger functions ({sample}) into smaller helpers will make them easier to test and maintain."
        )
        cited.append(str(long_fn_entries[0][0]))

    bare_files = [str(f["filename"]) for f in active_files if int(f.get("bare_excepts") or 0) > 0]
    if bare_files:
        suggestions.append(
            f"- **Tighten exception handling:** Replace bare `except:` blocks in {', '.join(f'`{bf}`' for bf in bare_files[:3])} with specific exception types so real bugs aren't silently swallowed."
        )
        cited.extend(bare_files[:2])

    print_files = [str(f["filename"]) for f in active_files if int(f.get("print_calls") or 0) > 0]
    if print_files:
        suggestions.append(
            f"- **Use structured logging instead of `print()`:** Found `print()` calls in {', '.join(f'`{pf}`' for pf in print_files[:3])}; switching to Python's `logging` module improves observability."
        )

    if not context.get("has_tests", True):
        suggestions.append(
            "- **Add automated tests:** No test files were detected in the repository paths; adding unit/API tests for core flows will prevent regressions."
        )

    if not readme_info.get("overview"):
        suggestions.append(
            "- **Add a clear README:** A short overview with setup steps and key workflows makes onboarding much faster."
        )

    if not suggestions:
        return (
            "From the files available in this scan, there are no obvious security findings, oversized functions, or bare exception handlers standing out. "
            "Practical next steps would be reviewing edge-case test coverage, input validation on external inputs, and production observability (logging/health checks).",
            [],
        )

    header = "Here are the most practical improvements based on what's visible in the codebase:"
    ans = header + "\n\n" + "\n".join(suggestions[: (6 if detailed else 4)])
    return ans, list(dict.fromkeys(cited))[:3]


def _answer_languages(context: dict[str, Any]) -> tuple[str, list[str]]:
    languages: list[str] = context.get("languages") or []
    if not languages:
        if context.get("files"):
            return "The scanned source files are written in **Python**.", []
        return "No source files were found in this scan to determine the programming languages used.", []
    if len(languages) == 1:
        return f"This repository is written in **{languages[0]}** (based on the scanned repository files).", []
    return (
        f"The primary language is **{languages[0]}**, alongside {', '.join(languages[1:])} across the repository files.",
        [],
    )


def _answer_frontend(context: dict[str, Any]) -> tuple[str, list[str]]:
    frontend_stack: list[str] = context.get("frontend_stack") or []
    frontend_files: list[str] = context.get("frontend_files") or []
    readme_low = str(context.get("readme") or "").lower()

    if frontend_stack:
        msg = f"The frontend is built with **{', '.join(frontend_stack)}**."
        if frontend_files:
            msg += f" Key frontend files in the repo include {', '.join(f'`{p}`' for p in frontend_files[:4])}."
        return msg, []
    if frontend_files:
        return (
            f"There is no JS framework manifest (like React or Vue `package.json`) in this repository, "
            f"but it includes frontend/UI files such as {', '.join(f'`{p}`' for p in frontend_files[:5])}.",
            [],
        )
    if any(k in readme_low for k in ("vercel", "storefront", "frontend", "react", "next.js")):
        return (
            "No frontend source files or `package.json` were found inside this repository snapshot—only the Python backend code is present here. "
            "The README references a storefront/frontend, which likely lives in a separate repository or deployment.",
            [],
        )
    return (
        "I don't see a frontend in this repository—the scanned files and repository paths only show backend code.",
        [],
    )


def _answer_tech_stack(context: dict[str, Any]) -> tuple[str, list[str]]:
    languages: list[str] = context.get("languages") or []
    tech_stack: list[str] = context.get("tech_stack") or []
    frontend_stack: list[str] = context.get("frontend_stack") or []
    docker_services: list[str] = context.get("docker_services") or []
    db_engines: list[str] = (context.get("database") or {}).get("engines") or []

    if not tech_stack and not frontend_stack and not db_engines:
        return (
            "Only standard Python appears in the available files from this scan—no third-party frameworks or external manifests were detected.",
            [],
        )

    parts: list[str] = []
    if languages:
        parts.append(f"**Languages:** {', '.join(languages[:5])}.")
    backend_only = [
        t for t in tech_stack
        if t not in frontend_stack and not any(t.lower().startswith(db.lower()) for db in db_engines)
    ]
    if backend_only:
        parts.append(f"**Backend:** {', '.join(backend_only[:7])}.")
    if db_engines:
        parts.append(f"**Database:** {', '.join(db_engines)}.")
    if frontend_stack:
        parts.append(f"**Frontend:** {', '.join(frontend_stack)}.")
    if docker_services:
        parts.append(f"**Docker services:** {', '.join(docker_services[:5])}.")
    return "\n\n".join(parts), []

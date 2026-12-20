"""Ollama chat client, repository overview synthesis, and security review generation."""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import get_settings
from app.services.ai_review.constants import _ASSISTANT_SYSTEM_PROMPT, AIReviewResult
from app.services.ai_review.context import (
    _extract_readme_summary,
    _is_boilerplate_file,
    build_repo_context,
)
from app.services.bandit_service import BanditFinding
from app.services.github.models import GitHubPRFile


def _invoke_ollama(messages: list[dict[str, str]]) -> str | None:
    """Dispatch through the ai_review_service façade so unit-test patches remain effective."""
    import app.services.ai_review_service as facade

    return facade._call_ollama_chat(messages)


def _call_ollama_chat(messages: list[dict[str, str]]) -> str | None:
    """Call local Ollama /api/chat with full multi-turn messages; return None cleanly if offline."""
    settings = get_settings()
    payload = {
        "model": settings.OLLAMA_MODEL,
        "stream": False,
        "options": {"temperature": 0.1},
        "messages": messages,
    }
    url = f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat"
    try:
        with httpx.Client(timeout=httpx.Timeout(settings.OLLAMA_TIMEOUT_SECONDS, connect=1.5)) as client:
            resp = client.post(url, json=payload)
        if resp.status_code != 200:
            return None
        content = str((resp.json().get("message") or {}).get("content", "")).strip()
        return content or None
    except (httpx.HTTPError, ValueError, KeyError):
        return None


def _build_evidence_brief(
    repo_name: str,
    title: str,
    context: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a compact, strictly factual evidence dictionary shared by Ollama and fallback."""
    files: list[dict[str, Any]] = context.get("files") or []
    core_files = [f for f in files if not _is_boilerplate_file(str(f.get("filename", "")))]
    active_files = core_files or files

    readme_info = context.get("readme_summary") or _extract_readme_summary(str(context.get("readme") or ""))
    db_info = context.get("database") or {}
    auth_info = context.get("auth") or {}
    routes = context.get("routes") or []
    models = context.get("models") or db_info.get("models") or []

    return {
        "repository": repo_name,
        "scan_target": title,
        "scan_scope": context.get("scan_scope", "repository"),
        "files_analyzed": len(files),
        "total_python_files": context.get("total_python_files", len(files)),
        "readme_title": readme_info.get("title", ""),
        "readme_overview": readme_info.get("overview", ""),
        "readme_details": readme_info.get("details", [])[:4],
        "tech_stack": context.get("tech_stack") or [],
        "has_frontend": bool(context.get("has_frontend", False)),
        "frontend_stack": context.get("frontend_stack") or [],
        "has_tests": bool(context.get("has_tests", False)),
        "has_docker": bool(context.get("has_docker", False)),
        "docker_services": context.get("docker_services") or [],
        "database": {
            "engines": db_info.get("engines") or [],
            "orm_tools": db_info.get("orm_tools") or [],
            "models": [
                {"name": m.get("name"), "table": m.get("table"), "fields": (m.get("fields") or [])[:6]}
                for m in models[:8]
            ],
            "notes": db_info.get("notes") or [],
        },
        "auth": auth_info,
        "routes": [
            {"method": r.get("method"), "path": r.get("path"), "handler": r.get("handler"), "purpose": r.get("purpose")}
            for r in routes[:15]
        ],
        "core_modules": [
            {
                "filename": f.get("filename"),
                "docstring": f.get("docstring", ""),
                "classes": (f.get("classes") or [])[:6],
                "functions": [fn for fn in (f.get("functions") or []) if not fn.startswith("_")][:8],
            }
            for f in active_files[:10]
        ],
        "security_findings": findings[:12],
    }


def _describe_scan_coverage_note(context: dict[str, Any]) -> str:
    """Explain clearly if only a subset of the repository was available in this scan."""
    analyzed = int(context.get("file_count") or len(context.get("files") or []))
    total_py = int(context.get("total_python_files") or analyzed)
    if context.get("scan_scope") == "pull_request":
        return f"Note: this is a pull-request scan covering only the {analyzed} Python file(s) changed in the PR, not the full repository."
    if total_py > analyzed:
        return f"Note: this analysis is based on {analyzed} prioritized Python files out of {total_py} Python files in the repository."
    return ""


def _synthesize_natural_overview(
    repo_name: str,
    context: dict[str, Any],
    detailed: bool = False,
) -> str:
    """Generate a natural, conversational, evidence-grounded explanation of the project (no rigid template)."""
    files: list[dict[str, Any]] = context.get("files") or []
    readme_info = context.get("readme_summary") or _extract_readme_summary(str(context.get("readme") or ""))
    readme_overview = str(readme_info.get("overview") or "").strip()
    readme_details: list[str] = list(readme_info.get("details") or [])
    routes: list[dict[str, Any]] = context.get("routes") or []
    models: list[dict[str, Any]] = context.get("models") or (context.get("database") or {}).get("models") or []
    auth_info: dict[str, Any] = context.get("auth") or {}
    db_info: dict[str, Any] = context.get("database") or {}
    tech_stack: list[str] = context.get("tech_stack") or []
    short_name = repo_name.split("/")[-1] if "/" in repo_name else repo_name

    if not files and not readme_overview:
        return (
            f"There isn't enough code or documentation available in this scan of {short_name} to explain what the project does. "
            "No readable Python modules or README were found in the current snapshot."
        )

    paragraphs: list[str] = []

    # Paragraph 1: What it is & user-facing purpose
    if readme_overview:
        paragraphs.append(readme_overview)
    else:
        # Build cautiously from verified code evidence (models, routes, stack)
        clues: list[str] = []
        if routes:
            clues.append(f"exposes an HTTP API ({len(routes)} route(s) found in the available code)")
        if models:
            model_names = ", ".join(str(m.get("name")) for m in models[:4])
            clues.append(f"manages data models such as {model_names}")
        if auth_info.get("mechanisms"):
            clues.append(f"includes {', '.join(auth_info['mechanisms'][:2]).lower()}")
        if clues:
            paragraphs.append(
                f"There is no README in this snapshot, so based on the available Python code, {short_name} "
                + " and ".join(clues[:2])
                + "."
            )
        else:
            core_files = [f for f in files if not _is_boilerplate_file(str(f.get("filename", "")))]
            doc_hints = [str(f.get("docstring")) for f in core_files if f.get("docstring")][:2]
            if doc_hints:
                paragraphs.append(
                    f"Without a README, the available code in {short_name} points to: " + " ".join(doc_hints)
                )
            else:
                paragraphs.append(
                    f"The available snapshot of {short_name} is thinly documented (no README and minimal module docstrings), "
                    "so its broader user-facing goal isn't clear from the code alone."
                )

    # Paragraph 2: Main workflow & capabilities grounded in actual routes/models/auth/README
    workflow_parts: list[str] = []
    if routes:
        route_groups = _summarize_route_groups(routes)
        if route_groups:
            workflow_parts.append(f"The API centers on {route_groups}.")
    if auth_info.get("mechanisms") or auth_info.get("guards"):
        raw_mechs = list(auth_info.get("mechanisms") or [])
        clean_mechs: list[str] = []
        for m in raw_mechs:
            if m == "HTTP Bearer / OAuth2 token extraction" and "JWT bearer tokens" in raw_mechs:
                continue
            if m == "session/cookie authentication" and "JWT bearer tokens" in raw_mechs:
                continue
            clean_mechs.append(m)
        auth_desc = " and ".join(clean_mechs[:2]) if clean_mechs else "authenticated access checks"
        if any("admin" in g.lower() for g in (auth_info.get("guards") or [])):
            workflow_parts.append(f"Access control uses {auth_desc}, with dedicated admin guards.")
        else:
            workflow_parts.append(f"Authentication uses {auth_desc}.")
    if db_info.get("engines") or models:
        engine_str = ", ".join(db_info.get("engines") or [])
        orm_str = " + ".join(db_info.get("orm_tools") or [])
        if engine_str and orm_str:
            workflow_parts.append(f"Data is stored in {engine_str} via {orm_str}.")
        elif engine_str:
            workflow_parts.append(f"It uses {engine_str} for data storage.")
        elif models:
            workflow_parts.append(f"It defines data models for {', '.join(str(m['name']) for m in models[:5])}.")

    if workflow_parts:
        paragraphs.append(" ".join(workflow_parts))
    elif tech_stack:
        paragraphs.append(f"The implementation relies on {', '.join(tech_stack[:5])}.")

    # Detailed expansion when requested ("Explain in details", "Tell me more", etc.)
    if detailed:
        detail_lines: list[str] = []
        core_files = [f for f in files if not _is_boilerplate_file(str(f.get("filename", "")))]
        if core_files:
            mod_bits = [
                f"`{f['filename']}` ({f['docstring'][:80]})" if f.get("docstring") else f"`{f['filename']}`"
                for f in core_files[:4]
            ]
            detail_lines.append(f"- **Core modules:** {', '.join(mod_bits)}.")
        if models:
            model_desc = ", ".join(
                f"{m['name']} ({', '.join((m.get('fields') or [])[:4])})" if m.get("fields") else str(m["name"])
                for m in models[:5]
            )
            detail_lines.append(f"- **Data model:** Core entities include {model_desc}.")
        if routes:
            sample_routes = ", ".join(f"`{r['method']} {r['path']}`" for r in routes[:6])
            detail_lines.append(f"- **Key API endpoints:** {sample_routes}.")
        if context.get("has_frontend"):
            fe = ", ".join(context.get("frontend_stack") or (context.get("frontend_files") or [])[:3] or ["frontend files"])
            detail_lines.append(f"- **Frontend:** Includes {fe}.")
        if readme_details:
            detail_lines.append(f"- **Documented capabilities:** {readme_details[0]}")
        if tech_stack:
            detail_lines.append(f"- **Tech stack:** {', '.join(tech_stack[:6])}.")
        if detail_lines:
            paragraphs.append("Here's a deeper breakdown of how it's structured:\n" + "\n".join(detail_lines))

    coverage_note = _describe_scan_coverage_note(context)
    if coverage_note and detailed:
        paragraphs.append(coverage_note)

    return "\n\n".join(paragraphs)


def _summarize_route_groups(routes: list[dict[str, Any]]) -> str:
    """Group route paths into plain-English resource areas (e.g., products, orders, users, admin)."""
    skip_verbs = {"api", "v1", "v2", "health", "healthz", "ping", "me", "login", "logout", "register", "signup", "status"}
    areas: list[str] = []
    seen: set[str] = set()
    for r in routes:
        path = str(r.get("path") or "").strip("/")
        segments = [seg for seg in path.split("/") if seg and not seg.startswith("{") and seg.lower() not in skip_verbs]
        if not segments:
            continue
        area = segments[0].replace("-", " ").replace("_", " ")
        if area not in seen:
            areas.append(area)
            seen.add(area)
    if not areas:
        return ""
    if len(areas) == 1:
        return areas[0]
    if len(areas) <= 4:
        return ", ".join(areas[:-1]) + f", and {areas[-1]}"
    return ", ".join(areas[:4]) + ", and related endpoints"


def summarize_scanned_repo(repo_name: str, title: str, context: dict[str, Any]) -> tuple[str, str]:
    """Generate a natural, evidence-grounded repository overview (Ollama if online, aligned fallback otherwise)."""
    brief = _build_evidence_brief(repo_name, title, context, [])
    messages = [
        {"role": "system", "content": _ASSISTANT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Repository evidence:\n{json.dumps(brief, indent=2)}\n\n"
                "Explain what this project does naturally in 2-3 concise paragraphs (or short bullets if helpful). "
                "Cover what the application is, who uses it, what users can do, and the main workflow—only for points supported by the evidence. "
                "Mention major technologies only where they help explain the project."
            ),
        },
    ]
    ollama_out = _invoke_ollama(messages)
    if ollama_out:
        return ollama_out, "ollama"

    return _synthesize_natural_overview(repo_name, context, detailed=False), "ast-engine"


def _deterministic_fallback(
    pr_title: str,
    files: list[GitHubPRFile],
    findings: list[BanditFinding],
    repo_name: str = "",
    readme_content: str | None = None,
    context: dict[str, Any] | None = None,
) -> AIReviewResult:
    """Behavior per product spec:
    - 0 static findings -> accurate security note + natural repo overview immediately.
    - >0 findings -> ONLY the prioritized security issues & actionable fixes (project_summary stays None until requested).
    """
    ctx = context if context is not None else build_repo_context(files, readme_content)

    if not findings:
        project_summary = _synthesize_natural_overview(repo_name or pr_title, ctx, detailed=False)
        return AIReviewResult(
            provider="ast-engine",
            model_name="nichirin-ast-v2",
            status="completed",
            summary=(
                "No security issues were detected by the automated static checks on the available Python files. "
                "Automated scanning does not replace a full manual security audit."
            ),
            recommendations="- No automated static security findings were triggered on the available Python files.",
            project_summary=project_summary,
        )

    high = sum(1 for f in findings if f.severity == "HIGH")
    medium = sum(1 for f in findings if f.severity == "MEDIUM")
    low = sum(1 for f in findings if f.severity == "LOW")

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    ordered = sorted(findings, key=lambda f: severity_rank.get(f.severity.upper(), 3))

    summary = (
        f"Automated checks found {len(findings)} security issue(s) ({high} high, {medium} medium, {low} low) "
        "in the available Python files. Prioritize high-severity items before merging."
    )
    recs = [
        f"- [{f.severity}] {f.rule_id} at {f.file_path}:{f.line_number} — {f.message} | Fix: {f.remediation or 'Review and remediate.'}"
        for f in ordered[:12]
    ]
    return AIReviewResult(
        provider="ast-engine",
        model_name="nichirin-ast-v2",
        status="completed",
        summary=summary,
        recommendations="\n".join(recs),
        project_summary=None,
    )


def generate_ai_review(
    pr_title: str,
    files: list[GitHubPRFile],
    findings: list[BanditFinding],
    repo_name: str = "",
    readme_content: str | None = None,
    context: dict[str, Any] | None = None,
) -> AIReviewResult:
    """Generate issue-focused review when findings exist, or natural repo overview when 0 findings exist."""
    ctx = context if context is not None else build_repo_context(files, readme_content)
    if not files:
        return _deterministic_fallback(pr_title, files, findings, repo_name, readme_content, context=ctx)

    if not findings:
        proj_summary, provider = summarize_scanned_repo(repo_name or pr_title, pr_title, ctx)
        settings = get_settings()
        return AIReviewResult(
            provider=provider,
            model_name=settings.OLLAMA_MODEL if provider == "ollama" else "nichirin-ast-v2",
            status="completed",
            summary=(
                "No security issues were detected by the automated static checks on the available Python files. "
                "Automated scanning does not replace a full manual security audit."
            ),
            recommendations="- No automated static security findings were triggered on the available Python files.",
            project_summary=proj_summary,
        )

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    ordered = sorted(findings, key=lambda f: severity_rank.get(f.severity.upper(), 3))
    findings_text = "\n".join(
        f"- [{f.severity}] {f.rule_id} at {f.file_path}:{f.line_number}: {f.message}"
        for f in ordered[:12]
    )
    ollama_reply = _invoke_ollama(
        [
            {
                "role": "system",
                "content": (
                    "You are Nichirin AI. List ONLY the security issues found in the available files, "
                    "prioritized by severity, with clear, actionable fixes. Do not summarize the whole project."
                ),
            },
            {
                "role": "user",
                "content": f"Target: {pr_title}\n\nFindings:\n{findings_text}\n\nGive a 1-sentence verdict followed by prioritized bullet-point fixes.",
            },
        ]
    )
    if ollama_reply:
        settings = get_settings()
        lines = [ln.strip() for ln in ollama_reply.splitlines() if ln.strip()]
        verdict = lines[0] if lines else f"Found {len(findings)} security issue(s)."
        recs = "\n".join(lines[1:]) if len(lines) > 1 else "\n".join(
            f"- [{f.severity}] {f.rule_id} at {f.file_path}:{f.line_number}: {f.remediation or f.message}"
            for f in ordered[:12]
        )
        return AIReviewResult(
            provider="ollama",
            model_name=settings.OLLAMA_MODEL,
            status="completed",
            summary=verdict,
            recommendations=recs,
            project_summary=None,
        )

    return _deterministic_fallback(pr_title, files, findings, repo_name, readme_content, context=ctx)

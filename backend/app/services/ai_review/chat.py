"""Conversational repository Q&A orchestrator (Ollama + deterministic grounded fallback)."""

from __future__ import annotations

import json
import re
from typing import Any

from app.services.ai_review.chat_handlers import (
    _answer_authentication,
    _answer_database,
    _answer_frontend,
    _answer_improvements,
    _answer_languages,
    _answer_security,
    _answer_tech_stack,
    _classify_followup_kind,
    _infer_topic_from_history,
    _score_file_relevance,
)
from app.services.ai_review.constants import (
    _ASSISTANT_SYSTEM_PROMPT,
    _STOPWORDS,
    _STRICT_REFUSAL,
)
from app.services.ai_review.context import _is_boilerplate_file
from app.services.ai_review.reviewer import (
    _build_evidence_brief,
    _describe_scan_coverage_note,
    _invoke_ollama,
    _synthesize_natural_overview,
)


def _handle_conversational_followup(
    kind: str,
    topic: str,
    repo_name: str,
    context: dict[str, Any],
    findings: list[dict[str, Any]],
    last_assistant_msg: str,
) -> tuple[str, list[str]]:
    """Expand, simplify, or give a concrete repo-grounded example based on the previous turn's topic."""
    if kind == "simplify":
        if topic == "authentication":
            auth = context.get("auth") or {}
            mechs = ", ".join(auth.get("mechanisms") or ["token/session checks"])
            return f"In short: users authenticate via {mechs}, and protected routes verify the caller before allowing access.", []
        if topic == "database":
            engines = ", ".join((context.get("database") or {}).get("engines") or ["a relational database"])
            return f"In short: the app stores its data in {engines} and maps tables through its model layer.", []
        if topic == "security":
            if not findings:
                return "In short: the automated scan didn't find any static security issues in the available Python files, though a full manual review is still good practice.", []
            return f"In short: there are {len(findings)} security issue(s) to fix before merging—start with the highest-severity item first.", []
        # Default simplify for overview
        readme_ov = str((context.get("readme_summary") or {}).get("overview") or "")
        first_sentence = re.split(r"(?<=[.!?])\s+", readme_ov)[0] if readme_ov else ""
        if first_sentence:
            return f"In simple terms: {first_sentence}", []
        return _synthesize_natural_overview(repo_name, context, detailed=False), []

    if kind == "example":
        routes = context.get("routes") or []
        models = context.get("models") or (context.get("database") or {}).get("models") or []
        if topic == "security" and findings:
            f = findings[0]
            return (
                f"For example, in `{f['file_path']}` (line {f['line_number']}), `{f['rule_id']}` flagged: {f['message']}. "
                f"Recommended fix: {f.get('remediation') or 'review and remediate this pattern.'}",
                [str(f["file_path"])],
            )
        if topic == "authentication" and (context.get("auth") or {}).get("auth_routes"):
            r = context["auth"]["auth_routes"][0]
            return f"For example, the auth flow exposes `{r}` and protects downstream routes using the auth guard helpers.", (context.get("auth") or {}).get("auth_files", [])[:2]
        if topic == "database" and models:
            m = models[0]
            return (
                f"For example, the `{m['name']}` model maps to the `{m['table']}` table with fields like {', '.join((m.get('fields') or [])[:5])}.",
                [str(m["file"])] if m.get("file") else [],
            )
        if routes:
            r = routes[0]
            purpose = f" ({r['purpose']})" if r.get("purpose") else ""
            return f"For example, `{r['method']} {r['path']}` is handled by `{r['handler']}`{purpose}.", [str(r["file"])] if r.get("file") else []
        return "There aren't enough concrete code examples in the available scan snapshot to illustrate this further.", []

    # kind == "expand" ("Explain", "Why?", "How?", "Tell me more")
    if topic == "authentication":
        return _answer_authentication(repo_name, context, detailed=True)
    if topic == "database":
        return _answer_database(repo_name, context, detailed=True)
    if topic == "security":
        return _answer_security(repo_name, context, findings, detailed=True)
    if topic == "improvements":
        return _answer_improvements(repo_name, context, findings, detailed=True)
    if topic == "tech_stack":
        ans, cited = _answer_tech_stack(context)
        cov = _describe_scan_coverage_note(context)
        return (f"{ans}\n\n{cov}" if cov else ans), cited

    # Expand overview: return ONLY the deeper architectural breakdown so we never repeat the prior intro
    detail_lines: list[str] = []
    core_files = [f for f in (context.get("files") or []) if not _is_boilerplate_file(str(f.get("filename", "")))]
    routes = context.get("routes") or []
    models = context.get("models") or (context.get("database") or {}).get("models") or []
    readme_details = (context.get("readme_summary") or {}).get("details") or []
    if core_files:
        mod_lines = [
            f"`{f['filename']}`" + (f" ({f['docstring'][:85]})" if f.get("docstring") else "")
            for f in core_files[:5]
        ]
        detail_lines.append("- **Core modules:** " + ", ".join(mod_lines))
    if routes:
        sample_routes = ", ".join(f"`{r['method']} {r['path']}`" for r in routes[:8])
        detail_lines.append(f"- **Key API endpoints ({len(routes)} found):** {sample_routes}")
    if models:
        model_bits = [
            f"`{m['name']}` ({', '.join((m.get('fields') or [])[:4])})" if m.get("fields") else f"`{m['name']}`"
            for m in models[:6]
        ]
        detail_lines.append("- **Data models:** " + ", ".join(model_bits))
    if readme_details:
        detail_lines.append("- **Additional features noted in README:** " + "; ".join(readme_details[:2]))
    if context.get("docker_services"):
        detail_lines.append(f"- **Infrastructure:** Docker Compose runs {', '.join(context['docker_services'][:5])}.")

    if detail_lines:
        cov = _describe_scan_coverage_note(context)
        body = "Here's a deeper breakdown of how the project is built:\n\n" + "\n".join(detail_lines)
        if cov:
            body += f"\n\n{cov}"
        return body, [str(f["filename"]) for f in core_files[:4]]

    return _synthesize_natural_overview(repo_name, context, detailed=True), []


def answer_repo_question(
    question: str,
    repo_name: str,
    title: str,
    context: dict[str, Any],
    findings: list[dict[str, Any]],
    history: list[dict[str, str]] | None = None,
) -> tuple[str, str, list[str]]:
    """Answer repository questions naturally with full conversation context (Ollama + aligned fallback)."""
    q = question.strip()
    q_lower = q.lower()
    conv_history = [
        {"role": str(t.get("role", "user")), "content": str(t.get("content", ""))}
        for t in (history or [])
        if t.get("role") in {"user", "assistant"} and str(t.get("content", "")).strip()
    ][-8:]

    # Classify short conversational follow-up first
    followup_kind = _classify_followup_kind(q_lower)
    topic = _infer_topic_from_history(conv_history) if followup_kind and conv_history else ""

    # Try Ollama with full evidence + conversation history
    brief = _build_evidence_brief(repo_name, title, context, findings)
    ollama_messages: list[dict[str, str]] = [
        {"role": "system", "content": _ASSISTANT_SYSTEM_PROMPT},
        {
            "role": "system",
            "content": f"Verified repository evidence for this conversation:\n{json.dumps(brief)}",
        },
    ]
    ollama_messages.extend(conv_history)
    ollama_messages.append({"role": "user", "content": q})

    ollama_ans = _invoke_ollama(ollama_messages)
    if ollama_ans:
        return ollama_ans, "ollama", []

    # Unified deterministic fallback using the exact same intent & conversation-context rules
    if followup_kind and conv_history:
        last_assistant = next(
            (t["content"] for t in reversed(conv_history) if t["role"] == "assistant"),
            "",
        )
        ans, cited = _handle_conversational_followup(
            followup_kind, topic, repo_name, context, findings, last_assistant
        )
        return ans, "ast-engine", cited

    files: list[dict[str, Any]] = context.get("files") or []
    words = set(re.findall(r"[a-z0-9_.-]+", q_lower))
    query_terms = {w for w in words if len(w) >= 2 and w not in _STOPWORDS}

    scored_files = sorted(
        ((_score_file_relevance(f, query_terms), f) for f in files),
        key=lambda pair: pair[0],
        reverse=True,
    )
    top_matched = [f for score, f in scored_files if score >= 5][:3]

    domain_keywords = {
        "repo", "repository", "project", "app", "application", "code", "codebase", "file", "files",
        "function", "functions", "class", "classes", "summary", "summarize", "explain", "overview",
        "about", "purpose", "feature", "features", "highlight", "highlights", "work", "works",
        "workflow", "security", "issue", "issues", "problem", "problems", "bug", "bugs",
        "vulnerability", "vulnerabilities", "finding", "findings", "fix", "fixes", "fixed", "fixing",
        "solution", "risk", "safe", "clean", "merge", "pr", "pull", "reply", "comment", "review", "draft",
        "readme", "stack", "tech", "technology", "technologies", "framework", "frameworks",
        "dependencies", "dependency", "library", "libraries", "package", "packages",
        "language", "languages", "programming", "written", "built", "coded",
        "database", "db", "postgres", "postgresql", "sqlite", "mysql", "mongo", "redis",
        "schema", "model", "models", "table", "tables", "migration", "migrations",
        "auth", "authentication", "authorization", "login", "jwt", "password", "token", "rbac", "admin",
        "improve", "improvement", "improvements", "suggestion", "suggestions", "better", "ready",
        "production", "refactor", "endpoint", "endpoints", "route", "routes", "api",
        "frontend", "backend", "ui", "client", "docker", "deploy", "deployment", "test", "tests",
        "architecture", "structure", "folder", "folders", "module", "modules", "detail", "details",
    }
    is_in_scope = bool(words & domain_keywords) or bool(top_matched)

    if not is_in_scope:
        return _STRICT_REFUSAL, "ast-engine", []

    # 1. PR reply drafting
    if any(k in q_lower for k in ("reply", "comment", "draft", "lgtm", "approve")):
        short_name = repo_name.split("/")[-1] if "/" in repo_name else repo_name
        if not findings:
            return (
                f"Here's a ready-to-post PR reply for {short_name}:\n\n"
                "Automated static checks didn't find any security issues in the scanned Python files. "
                "Ready for normal functional review and merge.",
                "ast-engine",
                [],
            )
        top_lines = [
            f"- [{f['severity']}] `{f['rule_id']}` in `{f['file_path']}:{f['line_number']}`: {f.get('remediation') or f['message']}"
            for f in findings[:4]
        ]
        return (
            f"Here's a ready-to-post PR reply for {short_name}:\n\n"
            f"Thanks for the update! Before merging, please address {len(findings)} security finding(s) flagged in the scan:\n"
            + "\n".join(top_lines),
            "ast-engine",
            sorted({str(f["file_path"]) for f in findings[:4]}),
        )

    # 2. Combined authentication + database question
    asks_auth = any(k in q_lower for k in ("auth", "authentication", "authorization", "login", "jwt", "password", "rbac", "permissions"))
    asks_db = any(k in q_lower for k in ("database", "db", "postgres", "postgresql", "sqlite", "mysql", "mongo", "schema", "models", "tables", "migrations"))
    if asks_auth and asks_db:
        auth_ans, auth_cited = _answer_authentication(repo_name, context, detailed=False)
        db_ans, db_cited = _answer_database(repo_name, context, detailed=False)
        return f"**Authentication:** {auth_ans}\n\n**Database:** {db_ans}", "ast-engine", list(dict.fromkeys(auth_cited + db_cited))[:4]
    if asks_auth:
        ans, cited = _answer_authentication(repo_name, context, detailed="how" in q_lower or "detail" in q_lower)
        return ans, "ast-engine", cited
    if asks_db:
        ans, cited = _answer_database(repo_name, context, detailed="detail" in q_lower or "schema" in q_lower or "model" in q_lower)
        return ans, "ast-engine", cited

    # 3. Security / safe to merge / what needs to be fixed
    if any(k in q_lower for k in ("safe", "merge", "security", "vulnerability", "vulnerabilities", "finding", "findings", "risk", "fix", "fixed", "fixing")):
        ans, cited = _answer_security(repo_name, context, findings, detailed="detail" in q_lower or "all" in q_lower)
        return ans, "ast-engine", cited

    # 4. Main problems (combines real security findings + concrete code-quality issues without inventing)
    if any(k in q_lower for k in ("problem", "problems", "wrong", "weakness", "weaknesses", "issues")):
        if findings:
            ans, cited = _answer_security(repo_name, context, findings, detailed=True)
            return ans, "ast-engine", cited
        ans, cited = _answer_improvements(repo_name, context, findings, detailed=True)
        return ans, "ast-engine", cited

    # 5. Improvements / suggestions
    if any(k in q_lower for k in ("improve", "improvement", "improvements", "suggest", "better", "production", "refactor")):
        ans, cited = _answer_improvements(repo_name, context, findings, detailed="detail" in q_lower)
        return ans, "ast-engine", cited

    # 6. Dedicated frontend question (never dump backend stack when user asks specifically about frontend)
    if any(k in q_lower for k in ("frontend", "front-end", "front end", "ui", "client")) and not any(k in q_lower for k in ("stack", "tech", "backend", "language")):
        ans, cited = _answer_frontend(context)
        return ans, "ast-engine", cited

    # 7. Dedicated programming language question
    if any(k in q_lower for k in ("language", "languages", "programming", "written in", "coded in")) and not any(k in q_lower for k in ("stack", "tech", "framework")):
        ans, cited = _answer_languages(context)
        return ans, "ast-engine", cited

    # 8. Tech stack / dependencies / technologies
    if any(k in q_lower for k in ("stack", "tech", "technology", "technologies", "framework", "frameworks", "built with", "dependencies", "libraries", "backend", "docker")):
        ans, cited = _answer_tech_stack(context)
        return ans, "ast-engine", cited

    # 9. API endpoints / routes
    if any(k in q_lower for k in ("endpoint", "endpoints", "route", "routes", "api")):
        routes = context.get("routes") or []
        if not routes:
            return (
                "No explicit HTTP route decorators were found in the Python files available in this scan.",
                "ast-engine",
                [],
            )
        lines = [
            f"- `{r['method']} {r['path']}` — handled by `{r['handler']}`" + (f" ({r['purpose']})" if r.get("purpose") else "")
            for r in routes[:12]
        ]
        cited = list(dict.fromkeys(str(r["file"]) for r in routes[:12] if r.get("file")))[:4]
        return "Here are the API routes found in the scanned code:\n\n" + "\n".join(lines), "ast-engine", cited

    # 10. General project overview / detailed explanation
    if any(k in q_lower for k in ("what does", "about this", "summary", "summarize", "overview", "purpose", "explain this", "how does this project", "architecture", "structure")):
        is_detailed = any(k in q_lower for k in ("detail", "details", "deep", "architecture", "workflow", "in depth", "structure"))
        return _synthesize_natural_overview(repo_name, context, detailed=is_detailed), "ast-engine", []

    # 10. Specific file, class, or function inquiry
    if top_matched:
        parts = ["Based on the available code, here is how that part works:"]
        cited = []
        for f in top_matched[:2]:
            fname = str(f["filename"])
            cited.append(fname)
            desc = str(f.get("docstring") or "").strip()
            pub_funcs = [fn for fn in (f.get("functions") or []) if not fn.startswith("_")][:5]
            line = f"- `{fname}`: {desc}" if desc else f"- `{fname}`"
            if pub_funcs:
                line += f" (defines {', '.join(f'`{fn}`' for fn in pub_funcs)})"
            file_findings = [item for item in findings if item.get("file_path") == fname]
            if file_findings:
                ff = file_findings[0]
                line += f" — Security note: [{ff['severity']}] `{ff['rule_id']}`: {ff.get('remediation') or ff['message']}"
            parts.append(line)
        return "\n".join(parts), "ast-engine", cited

    # 11. Natural overview fallback
    return _synthesize_natural_overview(repo_name, context, detailed=False), "ast-engine", []

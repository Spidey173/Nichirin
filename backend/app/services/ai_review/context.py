"""AST-based repository context extraction (routes, ORM models, auth, database, and dependencies)."""

from __future__ import annotations

import ast
import json
import re
from typing import Any

from app.services.ai_review.constants import (
    _FRONTEND_DEP_LABELS,
    _MAJOR_TECH_MAP,
    _ROUTE_DECORATOR_METHODS,
)
from app.services.github.models import GitHubPRFile


def _strip_markdown(text: str) -> str:
    """Strip raw Markdown formatting, links, images, and decorative emojis."""
    cleaned = re.sub(r"!\[[^\]]*\]\([^)]+\)", "", text)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned)
    cleaned = re.sub(r"[`*_~#>]+", "", cleaned)
    cleaned = re.sub(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _extract_readme_summary(readme: str) -> dict[str, Any]:
    """Extract clean title, plain-English overview paragraphs, and non-fragment bullet points from README."""
    if not readme.strip():
        return {"title": "", "overview": "", "details": []}

    title = ""
    paragraphs: list[str] = []
    details: list[str] = []
    in_code = False

    for raw_line in readme.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code or not line:
            continue
        if line.startswith("# ") and not title:
            title = _strip_markdown(line[2:])
            continue
        if line.startswith(("|", "---", "===", "![", "[![", "<img", "<div", "<p", "<a ", "#")):
            continue
        if line.startswith(("-", "*", "•")):
            clean_bullet = _strip_markdown(line.lstrip("-*• "))
            if (
                20 <= len(clean_bullet) <= 180
                and not clean_bullet.endswith(":")
                and "/api/" not in clean_bullet.lower()
                and "http" not in clean_bullet.lower()
            ):
                details.append(clean_bullet)
            continue
        if line.endswith(":"):
            continue
        cleaned = _strip_markdown(line)
        cleaned = re.sub(r"\s*[—–-]\s*(Live\s+Storefront|Live\s+Demo).*$", "", cleaned, flags=re.IGNORECASE).strip()
        if len(cleaned) < 25:
            continue
        low = cleaned.lower()
        if low.startswith(("live demo", "live storefront", "table of contents", "license", "http://", "https://")):
            continue
        paragraphs.append(cleaned)
        if len(paragraphs) >= 3:
            break

    # Keep complete sentences for overview
    raw_text = " ".join(paragraphs)
    sentences = [
        s.strip()
        for s in re.split(r"(?<=[.!?])\s+", raw_text)
        if len(s.strip()) >= 20 and not s.strip().endswith(":") and s.strip().endswith((".", "!", "?"))
    ]
    overview = " ".join(sentences[:2]) if sentences else (paragraphs[0] if paragraphs else "")
    return {"title": title, "overview": overview[:420], "details": details[:6]}


def _is_boilerplate_file(filename: str) -> bool:
    low = filename.lower()
    return (
        low.endswith("/__init__.py")
        or low == "__init__.py"
        or "/versions/" in low
        or low.startswith("alembic/")
        or "/migrations/" in low
    )


def _extract_routes_from_ast(tree: ast.AST, filename: str) -> list[dict[str, str]]:
    """Extract HTTP route decorators paired with their handler function names and docstrings."""
    routes: list[dict[str, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        handler_doc = (ast.get_docstring(node) or "").strip().splitlines()[0] if ast.get_docstring(node) else ""
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            method = dec.func.attr.lower()
            if method not in _ROUTE_DECORATOR_METHODS:
                continue
            path = ""
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                path = dec.args[0].value
            else:
                for kw in dec.keywords:
                    if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        path = kw.value.value
            if path:
                routes.append(
                    {
                        "method": method.upper(),
                        "path": path,
                        "handler": node.name,
                        "purpose": handler_doc[:140],
                        "file": filename,
                    }
                )
    return routes


def _extract_models_from_ast(tree: ast.AST, filename: str) -> list[dict[str, Any]]:
    """Extract ORM/database model classes, table names, and relationship clues from AST."""
    models: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        if node.name in {"Base", "DeclarativeBase", "SQLModel", "BaseModel"}:
            continue
        base_names = [
            b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "")
            for b in node.bases
        ]
        tablename = ""
        fields: list[str] = []
        foreign_keys: list[str] = []
        is_orm = any(b in {"Base", "DeclarativeBase", "Model", "SQLModel"} for b in base_names)

        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id == "__tablename__":
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            tablename = stmt.value.value
                            is_orm = True
                    elif isinstance(target, ast.Name) and not target.id.startswith("_"):
                        fields.append(target.id)
                call_src = ast.dump(stmt.value)
                if "ForeignKey" in call_src:
                    for sub in ast.walk(stmt.value):
                        if (
                            isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Name)
                            and sub.func.id == "ForeignKey"
                            and sub.args
                            and isinstance(sub.args[0], ast.Constant)
                            and isinstance(sub.args[0].value, str)
                        ):
                            foreign_keys.append(sub.args[0].value)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if not stmt.target.id.startswith("_"):
                    fields.append(stmt.target.id)
                if stmt.value is not None:
                    for sub in ast.walk(stmt.value):
                        if (
                            isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Name)
                            and sub.func.id == "ForeignKey"
                            and sub.args
                            and isinstance(sub.args[0], ast.Constant)
                            and isinstance(sub.args[0].value, str)
                        ):
                            foreign_keys.append(sub.args[0].value)

        if is_orm or tablename:
            models.append(
                {
                    "name": node.name,
                    "table": tablename or node.name.lower(),
                    "fields": fields[:10],
                    "foreign_keys": foreign_keys[:5],
                    "file": filename,
                }
            )
    return models


def _parse_dependency_manifests(dependency_files: dict[str, str]) -> dict[str, Any]:
    """Parse requirements.txt, pyproject.toml, package.json, and docker-compose for verified stack evidence."""
    python_deps: list[str] = []
    frontend_deps: list[str] = []
    docker_services: list[str] = []
    databases_from_config: list[str] = []

    for path, content in dependency_files.items():
        low_path = path.lower()
        low_content = content.lower()

        if low_path.endswith("package.json"):
            try:
                pkg = json.loads(content)
                all_pkg_deps = set((pkg.get("dependencies") or {}).keys()) | set((pkg.get("devDependencies") or {}).keys())
                for dep_key, label in _FRONTEND_DEP_LABELS.items():
                    if dep_key in all_pkg_deps and label not in frontend_deps:
                        frontend_deps.append(label)
            except ValueError:
                pass
        elif low_path.endswith(("requirements.txt", "pyproject.toml")):
            for pkg_key, label in _MAJOR_TECH_MAP.items():
                if re.search(rf"\b{re.escape(pkg_key)}\b", low_content) and label not in python_deps:
                    python_deps.append(label)
        elif "docker-compose" in low_path:
            if "postgres" in low_content and "PostgreSQL" not in databases_from_config:
                databases_from_config.append("PostgreSQL")
            if "redis" in low_content and "Redis" not in databases_from_config:
                databases_from_config.append("Redis")
            if "mysql" in low_content and "MySQL" not in databases_from_config:
                databases_from_config.append("MySQL")
            if "mongo" in low_content and "MongoDB" not in databases_from_config:
                databases_from_config.append("MongoDB")
            in_services = False
            for line in content.splitlines():
                if re.match(r"^services:\s*$", line):
                    in_services = True
                    continue
                if re.match(r"^[a-zA-Z0-9_-]+:", line):
                    in_services = False
                    continue
                if in_services:
                    svc_match = re.match(r"^\s{2}([a-zA-Z0-9_-]+):\s*$", line)
                    if svc_match:
                        svc = svc_match.group(1)
                        if svc not in docker_services:
                            docker_services.append(svc)

    return {
        "python_deps": python_deps[:12],
        "frontend_deps": frontend_deps[:8],
        "docker_services": docker_services[:8],
        "databases_from_config": databases_from_config,
    }


def _detect_auth_evidence(files: list[dict[str, Any]], routes: list[dict[str, str]]) -> dict[str, Any]:
    """Extract verified authentication & authorization mechanisms from actual code."""
    mechanisms: list[str] = []
    guards: list[str] = []
    auth_routes: list[str] = []
    auth_files: list[str] = []

    for f in files:
        excerpt = str(f.get("excerpt") or "")
        low = excerpt.lower()
        fname = str(f.get("filename") or "")
        funcs = [str(fn) for fn in (f.get("functions") or [])]

        file_has_auth = False
        if any(k in low for k in ("jwt.encode", "jwt.decode", "create_access_token", "decode_access_token", "jose", "pyjwt")):
            if "JWT bearer tokens" not in mechanisms:
                mechanisms.append("JWT bearer tokens")
            file_has_auth = True
        if "argon2" in low or "passwordhasher" in low:
            if "Argon2 password hashing" not in mechanisms:
                mechanisms.append("Argon2 password hashing")
            file_has_auth = True
        elif "pbkdf2" in low:
            if "PBKDF2 password hashing" not in mechanisms:
                mechanisms.append("PBKDF2 password hashing")
            file_has_auth = True
        elif "bcrypt" in low:
            if "bcrypt password hashing" not in mechanisms:
                mechanisms.append("bcrypt password hashing")
            file_has_auth = True
        if "oauth2passwordbearer" in low or "httpbearer" in low:
            if "HTTP Bearer / OAuth2 token extraction" not in mechanisms:
                mechanisms.append("HTTP Bearer / OAuth2 token extraction")
            file_has_auth = True
        if "session[" in low or "cookie" in low and ("login" in low or "auth" in low):
            if "session/cookie authentication" not in mechanisms:
                mechanisms.append("session/cookie authentication")
            file_has_auth = True

        for fn in funcs:
            fn_low = fn.lower()
            if any(g in fn_low for g in ("get_current_user", "require_admin", "require_role", "verify_token", "authenticate")):
                if fn not in guards:
                    guards.append(fn)
                file_has_auth = True

        if file_has_auth and fname not in auth_files:
            auth_files.append(fname)

    for r in routes:
        if any(tok in r["path"].lower() or tok in r["handler"].lower() for tok in ("auth", "login", "register", "signup", "token", "logout", "/me")):
            auth_routes.append(f"{r['method']} {r['path']} ({r['handler']})")

    return {
        "mechanisms": mechanisms,
        "guards": guards[:6],
        "auth_routes": auth_routes[:8],
        "auth_files": auth_files[:4],
    }


def _detect_database_evidence(
    files: list[dict[str, Any]],
    models: list[dict[str, Any]],
    dep_info: dict[str, Any],
    repo_file_paths: list[str],
    readme: str,
) -> dict[str, Any]:
    """Extract verified database engine, ORM, migration, and schema evidence."""
    engines: list[str] = list(dep_info.get("databases_from_config") or [])
    orm_tools: list[str] = []
    evidence_notes: list[str] = []

    all_imports_lower = {
        str(imp).lower()
        for f in files
        for imp in (f.get("imports") or [])
    }
    combined_code = "\n".join(str(f.get("excerpt") or "") for f in files).lower()
    python_deps_lower = " ".join(str(d).lower() for d in (dep_info.get("python_deps") or []))

    if (
        any(k in all_imports_lower for k in ("asyncpg", "psycopg", "psycopg2"))
        or "postgresql" in combined_code
        or "postgresql" in python_deps_lower
    ):
        if "PostgreSQL" not in engines:
            engines.append("PostgreSQL")
        if "asyncpg" in all_imports_lower or "asyncsession" in combined_code or "asyncpg" in python_deps_lower:
            evidence_notes.append("Uses async PostgreSQL access (asyncpg / AsyncSession)")
    if (
        ("sqlite3" in all_imports_lower or "sqlite:///" in combined_code)
        and "sqlite" in combined_code
        and "rejects sqlite" not in combined_code
        and "must use postgresql" not in combined_code
        and "SQLite" not in engines
    ):
        engines.append("SQLite")
    if (
        ("pymysql" in all_imports_lower or "mysql://" in combined_code or "mysql" in python_deps_lower)
        and "MySQL" not in engines
    ):
        engines.append("MySQL")
    if (
        ("pymongo" in all_imports_lower or "motor" in all_imports_lower or "mongodb" in python_deps_lower)
        and "MongoDB" not in engines
    ):
        engines.append("MongoDB")
    if (
        ("redis" in all_imports_lower or "redis" in python_deps_lower)
        and "Redis" not in engines
    ):
        engines.append("Redis")

    if "sqlalchemy" in all_imports_lower or "sqlalchemy" in python_deps_lower:
        orm_tools.append("SQLAlchemy")
    if (
        "alembic" in all_imports_lower
        or "alembic" in python_deps_lower
        or any("alembic" in p.lower() or "/migrations/" in p.lower() for p in repo_file_paths)
    ):
        orm_tools.append("Alembic migrations")
    if "django" in all_imports_lower:
        orm_tools.append("Django ORM")

    if not engines and re.search(r"\bpostgresql\b|\bpostgres\b", readme.lower()):
        engines.append("PostgreSQL (referenced in README)")

    migration_count = sum(
        1 for p in repo_file_paths
        if ("/versions/" in p.lower() or "/migrations/" in p.lower()) and p.endswith(".py")
    )
    if migration_count:
        evidence_notes.append(f"Includes {migration_count} database migration file(s)")

    return {
        "engines": engines,
        "orm_tools": orm_tools,
        "models": models[:10],
        "notes": evidence_notes,
    }


def build_repo_context(
    files: list[GitHubPRFile],
    readme_content: str | None = None,
    dependency_files: dict[str, str] | None = None,
    repo_file_paths: list[str] | None = None,
    is_pr_scan: bool = False,
) -> dict[str, Any]:
    """Build a rich, strictly verified repository evidence snapshot for both Ollama and fallback Q&A."""
    dep_files = dependency_files or {}
    all_paths = repo_file_paths or [f.filename for f in files]
    readme_str = (readme_content or "")[:4000]

    file_entries: list[dict[str, Any]] = []
    all_imports: set[str] = set()
    all_routes: list[dict[str, str]] = []
    all_models: list[dict[str, Any]] = []

    for idx, item in enumerate(files):
        functions: list[str] = []
        classes: list[str] = []
        imports: list[str] = []
        long_functions: list[str] = []
        bare_excepts = 0
        print_calls = 0
        docstring = ""

        try:
            tree = ast.parse(item.content, filename=item.filename)
            raw_doc = ast.get_docstring(tree) or ""
            docstring = raw_doc.strip().splitlines()[0] if raw_doc.strip() else ""
            all_routes.extend(_extract_routes_from_ast(tree, item.filename))
            all_models.extend(_extract_models_from_ast(tree, item.filename))

            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    classes.append(node.name)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.append(node.name)
                    if hasattr(node, "end_lineno") and node.end_lineno and (node.end_lineno - node.lineno) > 55:
                        long_functions.append(f"{node.name} ({node.end_lineno - node.lineno} lines)")
                elif isinstance(node, ast.ExceptHandler) and node.type is None:
                    bare_excepts += 1
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                    print_calls += 1
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        imports.append(top)
                        all_imports.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    imports.append(top)
                    all_imports.add(top)
        except SyntaxError:
            pass

        file_entries.append(
            {
                "filename": item.filename,
                "lines": len(item.content.splitlines()),
                "docstring": docstring[:200],
                "classes": classes[:15],
                "functions": functions[:25],
                "imports": sorted(set(imports))[:20],
                "long_functions": long_functions[:5],
                "bare_excepts": bare_excepts,
                "print_calls": print_calls,
                "excerpt": item.content[:2500] if idx < 40 else item.content[:400],
            }
        )

    dep_info = _parse_dependency_manifests(dep_files)
    auth_info = _detect_auth_evidence(file_entries, all_routes)
    db_info = _detect_database_evidence(file_entries, all_models, dep_info, all_paths, readme_str)
    readme_info = _extract_readme_summary(readme_str)

    # Combine verified tech stack from imports + dependency manifests (never guessing)
    tech_stack: list[str] = []
    seen_tech: set[str] = set()
    for imp in sorted(all_imports):
        label = _MAJOR_TECH_MAP.get(imp.lower())
        if label and label.lower() not in seen_tech:
            tech_stack.append(label)
            seen_tech.add(label.lower())
    for label in dep_info["python_deps"] + dep_info["frontend_deps"]:
        if label.lower() not in seen_tech:
            tech_stack.append(label)
            seen_tech.add(label.lower())

    ext_lang_map = {
        ".py": "Python",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".js": "JavaScript",
        ".jsx": "JavaScript",
        ".html": "HTML",
        ".css": "CSS",
        ".scss": "SCSS",
        ".sql": "SQL",
        ".go": "Go",
        ".rs": "Rust",
        ".java": "Java",
        ".sh": "Shell",
    }
    lang_counts: dict[str, int] = {}
    for p in all_paths:
        low_p = p.lower()
        for ext, lang in ext_lang_map.items():
            if low_p.endswith(ext):
                lang_counts[lang] = lang_counts.get(lang, 0) + 1
                break
    if file_entries and "Python" not in lang_counts:
        lang_counts["Python"] = len(file_entries)
    languages = [lang for lang, _ in sorted(lang_counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    frontend_files = [
        p for p in all_paths
        if p.lower().endswith((".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss", ".js"))
        and not p.lower().startswith((".", "node_modules/"))
    ][:8]
    total_py_in_repo = sum(1 for p in all_paths if p.endswith(".py"))
    has_frontend = bool(dep_info["frontend_deps"]) or bool(frontend_files)
    has_tests = any(
        p.lower().startswith("tests/") or "/tests/" in p.lower() or p.lower().rsplit("/", 1)[-1].startswith("test_")
        for p in all_paths
    )
    has_docker = any("dockerfile" in p.lower() or "docker-compose" in p.lower() for p in all_paths)

    return {
        "scan_scope": "pull_request" if is_pr_scan else "repository",
        "file_count": len(file_entries),
        "total_python_files": max(len(file_entries), total_py_in_repo),
        "languages": languages[:8],
        "has_frontend": has_frontend,
        "frontend_stack": dep_info["frontend_deps"],
        "frontend_files": frontend_files,
        "has_tests": has_tests,
        "has_docker": has_docker,
        "docker_services": dep_info["docker_services"],
        "readme": readme_str,
        "readme_summary": readme_info,
        "imports": sorted(all_imports)[:40],
        "tech_stack": tech_stack[:10],
        "routes": all_routes[:25],
        "models": all_models[:12],
        "auth": auth_info,
        "database": db_info,
        "files": file_entries,
    }

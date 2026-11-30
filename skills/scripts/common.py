"""Shared file walking and route extraction for the audit scripts.

Stdlib only. Each check script can also be read on its own; this module
exists so the route parsers do not drift apart.
"""

from __future__ import annotations

import os
import re

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".pytest_cache",
}

TEXT_EXTENSIONS = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".py",
    ".sql",
    ".rules",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".env",
    ".html",
    ".vue",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".txt",
}

# Words that mean "this handler actually checks the caller".
# jwt.encode / jwt.sign are intentionally absent: issuing a token is not a check.
AUTH_MARKERS = (
    "authorization",
    "req.user",
    "request.user",
    "jwt.verify",
    "jwt.decode",
    "getuser(",
    "getsession(",
    "context.auth",
    "requireauth",
    "require_admin",
    "requireadmin",
    "login_required",
    "current_user",
    "supabase.auth",
    "passport.authenticate",
    "isauthenticated",
    "verifytoken",
    "auth.uid(",
    "ctx.auth",
)

EXPRESS_ROUTE = re.compile(
    r"""(?P<recv>\b(?:app|router))\.(?P<method>get|post|put|patch|delete|all)"""
    r"""\(\s*['"](?P<path>[^'"]+)['"]""",
    re.I,
)

FLASK_ROUTE = re.compile(
    r"""@[\w.]+\.route\(\s*['"](?P<path>[^'"]+)['"](?P<extra>[^)]*)\)"""
)

NEXT_EXPORT = re.compile(
    r"""export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b"""
)

FIREBASE_CALL = re.compile(
    r"""exports\.(\w+)\s*=\s*functions\.https\.on(Call|Request)\s*\("""
)


def rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace("\\", "/")


def read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def iter_files(root: str):
    """Yield (absolute_path, relative_path, text) for source and config files."""
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for name in filenames:
            if name == "EXPECTED_FINDINGS.md":
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_EXTENSIONS and not name.startswith(".env") and name not in {
                "Dockerfile",
                "requirements.txt",
                "Pipfile",
                "Gemfile",
            }:
                continue
            # Markdown is documentation. Secrets pasted into a README still
            # matter, but the agent is told to open those files itself so the
            # script does not flag this suite's own write-ups.
            if ext == ".md":
                continue
            path = os.path.join(dirpath, name)
            if os.path.getsize(path) > 1_000_000:
                continue
            text = read_text(path)
            if not text:
                continue
            yield path, rel(root, path), text


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def enclosing_body(text: str, open_brace: int) -> str:
    depth = 0
    for index in range(open_brace, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace : index + 1]
    return text[open_brace:]


def has_auth(body: str) -> bool:
    lowered = body.lower()
    return any(marker in lowered for marker in AUTH_MARKERS)


def extract_express_routes(text: str):
    routes = []
    for match in EXPRESS_ROUTE.finditer(text):
        brace = text.find("{", match.end())
        body = enclosing_body(text, brace) if brace != -1 else ""
        routes.append(
            {
                "method": match.group("method").upper(),
                "path": match.group("path"),
                "line": line_of(text, match.start()),
                "body": body,
                "kind": "express",
            }
        )
    return routes


def extract_flask_routes(text: str):
    lines = text.splitlines()
    routes = []
    for index, line in enumerate(lines):
        match = FLASK_ROUTE.search(line)
        if not match:
            continue
        methods = re.findall(r"GET|POST|PUT|PATCH|DELETE", match.group("extra"), re.I)
        if not methods:
            methods = ["GET"]
        end = index + 1
        while end < len(lines) and not lines[end].startswith("def "):
            end += 1
        body_lines = []
        if end < len(lines):
            body_lines.append(lines[end])
            cursor = end + 1
            while cursor < len(lines):
                current = lines[cursor]
                if current and not current.startswith((" ", "\t", "#", "@")):
                    break
                body_lines.append(current)
                cursor += 1
        routes.append(
            {
                "method": "/".join(method.upper() for method in methods),
                "methods": [method.upper() for method in methods],
                "path": match.group("path"),
                "line": index + 1,
                "body": "\n".join(body_lines),
                "kind": "flask",
            }
        )
    return routes


def next_api_path(relative: str) -> str | None:
    normalized = relative.replace("\\", "/")
    if normalized.startswith("app/") and "/route." in normalized:
        part = normalized.split("app/", 1)[1]
        part = part.split("/route.", 1)[0]
        return "/" + part
    if normalized.startswith("pages/api/"):
        part = normalized[len("pages/") :]
        part = re.sub(r"\.(js|jsx|ts|tsx)$", "", part)
        if part.endswith("/index"):
            part = part[: -len("/index")]
        return "/" + part
    return None


def extract_next_routes(relative: str, text: str):
    api_path = next_api_path(relative)
    if not api_path:
        return []
    method_lines = {
        match.group(1).upper(): line_of(text, match.start()) for match in NEXT_EXPORT.finditer(text)
    }
    if not method_lines:
        return []
    methods = list(method_lines)
    return [
        {
            "method": "/".join(methods),
            "methods": methods,
            "method_lines": method_lines,
            "path": api_path,
            "line": method_lines[methods[0]],
            "body": text,
            "kind": "next",
        }
    ]


def extract_firebase_functions(text: str):
    routes = []
    for match in FIREBASE_CALL.finditer(text):
        brace = text.find("{", match.end())
        body = enclosing_body(text, brace) if brace != -1 else ""
        kind = match.group(2)
        routes.append(
            {
                "method": "CALL" if kind == "Call" else "HTTP",
                "path": match.group(1),
                "line": line_of(text, match.start()),
                "body": body,
                "kind": "firebase-" + kind.lower(),
            }
        )
    return routes


def is_direct_client_file(relative: str, text: str) -> bool:
    normalized = relative.replace("\\", "/").lower()
    parts = normalized.split("/")
    if "use client" in text:
        return True
    if "functions" in parts:
        return False
    if any(part in {"components", "pages", "public", "static"} for part in parts):
        return True
    if "src" in parts:
        return True
    return False


def resolve_relative_import(src_file: str, spec: str) -> str | None:
    if not spec.startswith("."):
        return None
    base = os.path.dirname(src_file)
    raw = os.path.normpath(os.path.join(base, spec))
    candidates = [
        raw,
        raw + ".js",
        raw + ".jsx",
        raw + ".ts",
        raw + ".tsx",
        raw + ".mjs",
        os.path.join(raw, "index.js"),
        os.path.join(raw, "index.jsx"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


IMPORT_SPEC = re.compile(
    r"""(?:from\s+['"](\.[^'"]+)['"]|require\(\s*['"](\.[^'"]+)['"]\s*\))"""
)


def client_shipped_files(files) -> set[str]:
    """Files that ship to a browser, including modules they import."""
    by_path = {os.path.abspath(path): (relative, text) for path, relative, text in files}
    graph: dict[str, list[str]] = {}
    direct: set[str] = set()
    for path, (relative, text) in by_path.items():
        if is_direct_client_file(relative, text):
            direct.add(path)
        imported = []
        for match in IMPORT_SPEC.finditer(text):
            spec = match.group(1) or match.group(2)
            resolved = resolve_relative_import(path, spec)
            if resolved and resolved in by_path:
                imported.append(resolved)
        graph[path] = imported

    shipped = set(direct)
    stack = list(direct)
    while stack:
        current = stack.pop()
        for child in graph.get(current, []):
            if child not in shipped:
                shipped.add(child)
                stack.append(child)
    return shipped

#!/usr/bin/env python3
"""Flag sensitive handlers that never check who is calling.

Usage:
    python3 skills/scripts/check_auth.py <project-root>

GET /health, GET /, and GET /products are treated as public catalogs.
Every other route is sensitive. A handler counts as checked only when its
body contains a real auth call (see common.AUTH_MARKERS). Defining a
middleware in another file and never mounting it does not count.
"""

from __future__ import annotations

import os
import re
import sys
import json

from common import (
    extract_express_routes,
    extract_firebase_functions,
    extract_flask_routes,
    extract_next_routes,
    has_auth,
    iter_files,
)

PUBLIC_GET = {"/", "/health", "/healthz", "/products", "/favicon.ico", "/status"}


def sensitive(method: str, path: str) -> bool:
    if method.upper() != "GET":
        return True
    return path.rstrip("/") not in PUBLIC_GET


def title_for(method: str, path: str, body: str) -> tuple[str, str]:
    lowered = body.lower()
    if "jwt.encode" in lowered or "jwt.sign" in lowered:
        return (
            "high",
            f"{method} {path} mints a session token without checking credentials",
        )
    privileged_write = (
        (".delete(" in lowered or ".remove(" in lowered or ".insert(" in lowered)
        and ("admin." in lowered or "supabaseadmin" in lowered or "service_role" in lowered or "servicerole" in lowered)
    )
    if (
        privileged_write
        or method.upper() == "DELETE"
        or "admin" in path.lower()
        or "supabaseadmin" in lowered
        or "service_role" in lowered
        or "servicerole" in lowered
    ):
        return ("critical", f"{method} {path} has no authentication check")
    return ("high", f"{method} {path} has no authentication check")


def add_route_findings(findings, relative, route, methods, text):
    body = route["body"]
    if has_auth(body):
        return
    for method in methods:
        if not sensitive(method, route["path"]):
            continue
        severity, title = title_for(method, route["path"], body)
        line = route.get("method_lines", {}).get(method, route["line"])
        source = text.splitlines()[line - 1].strip() if text.splitlines() else ""
        findings.append(
            {
                "category": "auth",
                "severity": severity,
                "file": relative,
                "line": line,
                "method": method,
                "path": route["path"],
                "title": title,
                "evidence": source[:180],
            }
        )


def debug_finding(relative: str, text: str):
    if not relative.endswith(".py"):
        return None
    if not re.search(r"\bdebug\s*=\s*True\b", text):
        return None
    if "app.run" not in text and "Flask(" not in text:
        return None
    exposed = bool(re.search(r"""host\s*=\s*['"]0\.0\.0\.0['"]""", text))
    line = 1
    for number, content in enumerate(text.splitlines(), 1):
        if "debug" in content and "True" in content:
            line = number
            break
    return {
        "category": "auth",
        "severity": "critical" if exposed else "high",
        "file": relative,
        "line": line,
        "title": "Flask debug mode is enabled"
        + (" on a public interface" if exposed else ""),
        "evidence": text.splitlines()[line - 1].strip()[:180],
    }


def check(root: str) -> dict:
    findings = []
    for _path, relative, text in iter_files(root):
        for route in extract_express_routes(text):
            add_route_findings(findings, relative, route, [route["method"]], text)
        for route in extract_flask_routes(text):
            add_route_findings(findings, relative, route, route["methods"], text)
        for route in extract_next_routes(relative, text):
            add_route_findings(findings, relative, route, route["methods"], text)
        for route in extract_firebase_functions(text):
            add_route_findings(findings, relative, route, [route["method"]], text)
        debug = debug_finding(relative, text)
        if debug:
            findings.append(debug)
    return {"tool": "check_auth", "root": os.path.abspath(root), "findings": findings}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_auth.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(check(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

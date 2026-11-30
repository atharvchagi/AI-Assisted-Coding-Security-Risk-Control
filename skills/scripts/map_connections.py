#!/usr/bin/env python3
"""List endpoints, data stores, env vars, SDKs, dependencies, and rule files.

Usage:
    python3 skills/scripts/map_connections.py <project-root>
"""

from __future__ import annotations

import json
import os
import re
import sys

from common import (
    extract_express_routes,
    extract_firebase_functions,
    extract_flask_routes,
    extract_next_routes,
    iter_files,
)

SDK_PATTERNS = [
    ("supabase", re.compile(r"@supabase/|supabase-js|createClient\s*\(", re.I)),
    ("firebase", re.compile(r"firebase-admin|firebase/app|firebase-functions|initializeApp\s*\(", re.I)),
    ("stripe", re.compile(r"\bstripe\b", re.I)),
    ("twilio", re.compile(r"\btwilio\b", re.I)),
    ("openai", re.compile(r"\bopenai\b", re.I)),
    ("aws", re.compile(r"aws-sdk|@aws-sdk/")),
    ("postgres", re.compile(r"\bfrom\s+['\"]pg['\"]|require\(\s*['\"]pg['\"]|psycopg|sqlite3")),
    ("mongodb", re.compile(r"\bmongoose\b|\bmongodb\b", re.I)),
    ("prisma", re.compile(r"@prisma/client|\bPrismaClient\b")),
    ("jwt", re.compile(r"jsonwebtoken|\bpyjwt\b|import jwt|require\(\s*['\"]jsonwebtoken['\"]")),
    ("lodash", re.compile(r"require\(\s*['\"]lodash['\"]|from\s+['\"]lodash['\"]")),
    ("axios", re.compile(r"require\(\s*['\"]axios['\"]|from\s+['\"]axios['\"]")),
]

DB_PATTERNS = [
    ("supabase-table", re.compile(r"""\.from\(\s*['"]([A-Za-z0-9_]+)['"]\s*\)""")),
    ("firestore-collection", re.compile(r"""\.collection\(\s*['"]([A-Za-z0-9_]+)['"]\s*\)""")),
    ("sql-statement", re.compile(r"""(?i)\b(select|insert|update|delete)\b.{0,40}\bfrom\b""")),
    ("mongo-model", re.compile(r"""mongoose\.model\(\s*['"]([A-Za-z0-9_]+)['"]""")),
]

ENV_PATTERNS = [
    re.compile(r"""process\.env\.([A-Z0-9_]+)"""),
    re.compile(r"""process\.env\[\s*['"]([A-Z0-9_]+)['"]\s*\]"""),
    re.compile(r"""os\.environ(?:\.get)?\(\s*['"]([A-Z0-9_]+)['"]"""),
    re.compile(r"""os\.getenv\(\s*['"]([A-Z0-9_]+)['"]"""),
    re.compile(r"""import\.meta\.env\.([A-Z0-9_]+)"""),
    re.compile(r"""\b(NEXT_PUBLIC_[A-Z0-9_]+|VITE_[A-Z0-9_]+|REACT_APP_[A-Z0-9_]+)\b"""),
]

RULE_NAMES = {
    "firestore.rules": "firestore",
    "storage.rules": "firebase-storage",
    "database.rules.json": "firebase-rtdb",
}


def dependencies_of(relative: str, text: str):
    found = []
    if relative.endswith("package.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return found
        for field in ("dependencies", "devDependencies", "peerDependencies"):
            for name, version in (data.get(field) or {}).items():
                found.append(
                    {
                        "ecosystem": "npm",
                        "package": name,
                        "version": str(version).lstrip("^~"),
                        "file": relative,
                        "field": field,
                    }
                )
    if os.path.basename(relative) in {"requirements.txt", "requirements-dev.txt"}:
        for line_no, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"([A-Za-z0-9_.\-]+)\s*([=<>!~]=+\s*\S+)?", line)
            if not match:
                continue
            version = ""
            pinned = re.search(r"==\s*([^\s,;]+)", line)
            if pinned:
                version = pinned.group(1)
            found.append(
                {
                    "ecosystem": "PyPI",
                    "package": match.group(1),
                    "version": version,
                    "file": relative,
                    "line": line_no,
                }
            )
    return found


def map_project(root: str) -> dict:
    endpoints = []
    databases = []
    env_vars = []
    sdks = []
    dependencies = []
    rule_files = []
    seen_env = set()

    for path, relative, text in iter_files(root):
        base = os.path.basename(relative)
        if base in RULE_NAMES or relative.endswith(".rules"):
            kind = RULE_NAMES.get(base)
            if kind is None and "cloud.firestore" in text:
                kind = "firestore"
            elif kind is None and "firebase.storage" in text:
                kind = "firebase-storage"
            if kind:
                rule_files.append({"file": relative, "kind": kind})
        if relative.endswith(".sql") or "enable row level security" in text.lower():
            if relative.endswith(".sql"):
                rule_files.append({"file": relative, "kind": "sql"})

        for route in extract_express_routes(text):
            endpoints.append({k: route[k] for k in ("method", "path", "line", "kind")} | {"file": relative})
        for route in extract_flask_routes(text):
            for method in route["methods"]:
                endpoints.append(
                    {
                        "method": method,
                        "path": route["path"],
                        "line": route["line"],
                        "kind": "flask",
                        "file": relative,
                    }
                )
        for route in extract_next_routes(relative, text):
            for method in route["methods"]:
                endpoints.append(
                    {
                        "method": method,
                        "path": route["path"],
                        "line": route.get("method_lines", {}).get(method, route["line"]),
                        "kind": "next",
                        "file": relative,
                    }
                )
        for route in extract_firebase_functions(text):
            endpoints.append({k: route[k] for k in ("method", "path", "line", "kind")} | {"file": relative})

        for kind, pattern in DB_PATTERNS:
            for match in pattern.finditer(text):
                detail = match.group(1) if match.lastindex else match.group(0)[:80]
                databases.append(
                    {
                        "file": relative,
                        "line": text.count("\n", 0, match.start()) + 1,
                        "kind": kind,
                        "detail": detail,
                    }
                )

        for pattern in ENV_PATTERNS:
            for match in pattern.finditer(text):
                name = match.group(1)
                key = (name, relative)
                if key in seen_env:
                    continue
                seen_env.add(key)
                env_vars.append(
                    {
                        "name": name,
                        "file": relative,
                        "line": text.count("\n", 0, match.start()) + 1,
                    }
                )

        for name, pattern in SDK_PATTERNS:
            match = pattern.search(text)
            if match:
                sdks.append(
                    {
                        "name": name,
                        "file": relative,
                        "line": text.count("\n", 0, match.start()) + 1,
                    }
                )

        dependencies.extend(dependencies_of(relative, text))

    return {
        "tool": "map_connections",
        "root": os.path.abspath(root),
        "endpoints": endpoints,
        "databases": databases,
        "env_vars": env_vars,
        "sdks": sdks,
        "dependencies": dependencies,
        "rule_files": rule_files,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: map_connections.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(map_project(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

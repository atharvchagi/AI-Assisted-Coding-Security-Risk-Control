#!/usr/bin/env python3
"""Run every helper and print one JSON document.

Usage:
    python3 skills/scripts/run_all.py <project-root>

The agent still has to read the code. These scripts are heuristics: drop
false positives and add anything the patterns missed before writing the report.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import audit_deps  # noqa: E402
import check_auth  # noqa: E402
import check_cors_input  # noqa: E402
import check_db_rules  # noqa: E402
import map_connections  # noqa: E402
import scan_secrets  # noqa: E402


def run(root: str) -> dict:
    mapped = map_connections.map_project(root)
    secrets = scan_secrets.scan(root)
    database = check_db_rules.check(root)
    auth = check_auth.check(root)
    cors_input = check_cors_input.check(root)
    deps = audit_deps.audit(root)
    findings = []
    for section in (secrets, database, auth, cors_input, deps):
        findings.extend(section["findings"])
    return {
        "tool": "run_all",
        "root": os.path.abspath(root),
        "connection_map": mapped,
        "findings": findings,
        "observations": secrets.get("observations", []),
        "unchecked_dependencies": deps.get("unchecked", []),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: run_all.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(run(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

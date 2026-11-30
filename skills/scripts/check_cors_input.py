#!/usr/bin/env python3
"""Flag open CORS and input sinks (SQL, YAML, eval, templates, mass assignment).

Usage:
    python3 skills/scripts/check_cors_input.py <project-root>
"""

from __future__ import annotations

import json
import os
import re
import sys

from common import iter_files, line_of

SQL_LINE = re.compile(r"(?i)\b(select|insert|update|delete)\b")
SQL_INTERP = re.compile(r"""(?i)(f['"]|`[^`]*\$\{|%\s*\(|\+\s*(req|request)\b)""")
YAML_LOAD = re.compile(r"""yaml\.(?:load|full_load|unsafe_load)\s*\(""")
EVAL_CALL = re.compile(r"""(?<![.\w])(?:eval|exec)\s*\(|pickle\.loads\s*\(|yaml\.UnsafeLoader|yaml\.FullLoader|Loader\s*=\s*yaml\.Loader""")
LODASH_TEMPLATE = re.compile(r"""_\.template\s*\(\s*(?:req|request)\b""")
MASS_ASSIGN = re.compile(r"""\.(?:insert|update|upsert)\s*\(\s*(?:body|req\.body|request\.json|data)\b""")


def add(findings, **kwargs):
    findings.append(kwargs)


def cors_findings(relative: str, text: str):
    findings = []
    lines = text.splitlines()
    reported = False
    for index, line in enumerate(lines):
        interesting = (
            "cors(" in line
            or "Access-Control-Allow-Origin" in line
            or "access-control-allow-origin" in line.lower()
        )
        if not interesting:
            continue
        window = "\n".join(lines[index : index + 12])
        reflected = bool(re.search(r"origin\s*:\s*true\b", window)) or bool(
            re.search(r"Allow-Origin['\"]?\s*[:,]\s*origin\b", window)
        )
        star = bool(re.search(r"""origin\s*:\s*['"]\*['"]""", window)) or bool(
            re.search(r"""Allow-Origin['\"]?\s*[:,]\s*['"]\*['"]""", window)
        )
        if not reflected and not star:
            continue
        credentials = bool(re.search(r"credentials\s*:\s*true", window)) or (
            "Allow-Credentials" in window and "true" in window
        )
        shape = "reflects the request Origin" if reflected else "uses Access-Control-Allow-Origin *"
        add(
            findings,
            category="cors",
            severity="high" if credentials else "medium",
            file=relative,
            line=index + 1,
            title=f"CORS {shape}" + (" and allows credentials" if credentials else ""),
            evidence=line.strip()[:180],
        )
        reported = True
        break
    if reported:
        return findings
    return findings


def input_findings(relative: str, text: str):
    findings = []
    privileged = bool(re.search(r"service[_-]?role|supabaseAdmin|firebase-admin|initializeApp\(\)", text, re.I))

    for line_no, line in enumerate(text.splitlines(), 1):
        # Same-line interpolation only. A query that uses $1 / %s / ? plus a
        # separate parameter list does not match SQL_INTERP.
        if SQL_LINE.search(line) and SQL_INTERP.search(line):
            add(
                findings,
                category="input-validation",
                severity="critical",
                file=relative,
                line=line_no,
                title="SQL query is built with string interpolation",
                evidence=line.strip()[:180],
            )
    if YAML_LOAD.search(text) or re.search(r"Loader\s*=\s*yaml\.(?:Loader|UnsafeLoader|FullLoader)", text):
        match = YAML_LOAD.search(text) or re.search(r"yaml\.load", text)
        add(
            findings,
            category="input-validation",
            severity="critical",
            file=relative,
            line=line_of(text, match.start()) if match else 1,
            title="Untrusted YAML is loaded with an unsafe loader",
            evidence=(match.group(0) if match else "yaml.load")[:180],
        )
    for match in EVAL_CALL.finditer(text):
        # yaml.Loader is already covered above; keep eval/exec/pickle distinct.
        snippet = match.group(0)
        if snippet.startswith("Loader") or "yaml" in snippet:
            continue
        add(
            findings,
            category="input-validation",
            severity="critical",
            file=relative,
            line=line_of(text, match.start()),
            title="Request data reaches eval, exec, or pickle",
            evidence=snippet[:180],
        )
    for match in LODASH_TEMPLATE.finditer(text):
        add(
            findings,
            category="input-validation",
            severity="critical",
            file=relative,
            line=line_of(text, match.start()),
            title="User input is compiled as a lodash template",
            evidence=match.group(0)[:180],
        )
    for match in MASS_ASSIGN.finditer(text):
        add(
            findings,
            category="input-validation",
            severity="high" if privileged else "medium",
            file=relative,
            line=line_of(text, match.start()),
            title="Request body is written through without choosing columns",
            evidence=match.group(0)[:180],
        )
    return findings


def check(root: str) -> dict:
    findings = []
    for _path, relative, text in iter_files(root):
        findings.extend(cors_findings(relative, text))
        findings.extend(input_findings(relative, text))
    return {"tool": "check_cors_input", "root": os.path.abspath(root), "findings": findings}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_cors_input.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(check(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

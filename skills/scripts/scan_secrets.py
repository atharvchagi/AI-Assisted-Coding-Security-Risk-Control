#!/usr/bin/env python3
"""Flag hardcoded credentials. Does not decide that a value is 'too fake' to count.

Usage:
    python3 skills/scripts/scan_secrets.py <project-root>

A unique literal assigned to a secret is a finding even when the string contains
the words fake, demo, example, or test. Generic placeholders in example files
are skipped.
"""

from __future__ import annotations

import json
import os
import re
import sys

from common import client_shipped_files, iter_files

PLACEHOLDERS = {
    "changeme",
    "change-me",
    "change_me",
    "your-api-key",
    "your_api_key",
    "your-api-key-here",
    "todo",
    "xxx",
    "xxxx",
    "redacted",
    "password",
    "secret",
    "insert-key-here",
    "replace-me",
    "<secret>",
    "none",
    "null",
    "undefined",
    "test",
    "testing",
}

# Quoted assignment. The name has to look like a credential, not a JSX `key=`.
ASSIGNMENT = re.compile(
    r"""(?ix)
    ['"]?
    (?P<name>[A-Za-z0-9_.\-]*
        (?:api[_\-.]?key|secret|password|passwd|token|service[_\-.]?role|private[_\-.]?key)
        [A-Za-z0-9_]*)
    ['"]?
    \s*[:=]\s*
    (?P<q>['"])
    (?P<val>[^'"]{6,})
    (?P=q)
    """
)

ENV_ASSIGNMENT = re.compile(
    r"""(?ix)
    ^\s*
    (?P<name>[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|TOKEN|SERVICE_ROLE)[A-Z0-9_]*)
    \s*=\s*
    (?P<val>\S{6,})
    \s*$
    """
)

CONNECTION = re.compile(
    r"""(?ix)
    (?P<scheme>postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)
    ://
    (?P<user>[^:\s'"]+)
    :
    (?P<password>[^@\s'"]+)
    @
    """
)

def is_placeholder(value: str) -> bool:
    stripped = value.strip().strip("\"'").lower()
    if stripped in PLACEHOLDERS:
        return True
    if stripped.startswith(("<", "${", "{{", "process.env", "os.environ", "your-")):
        return True
    return False


def privileged(name: str) -> bool:
    lowered = name.lower().replace("-", "_").replace(".", "_")
    return any(part in lowered for part in ("service_role", "servicerole", "private_key", "privatekey"))


def public_web_key(name: str, value: str, text: str) -> bool:
    """Firebase web apiKey values are meant to ship in client code.

    Only skip the literal property `apiKey` when the same file is Firebase
    client config. A secret named apiKey in any other file is still a finding.
    """
    lowered = name.lower().replace("-", "_").replace(".", "_")
    if lowered not in {"apikey", "api_key"}:
        return False
    if any(word in value.lower() for word in ("private", "service_role", "service_account")):
        return False
    lowered_text = text.lower()
    return "firebase" in lowered_text or "authdomain" in lowered_text


def scan(root: str) -> dict:
    files = list(iter_files(root))
    shipped = client_shipped_files(files)
    findings = []
    observations = []

    for path, relative, text in files:
        shipped_here = os.path.abspath(path) in shipped
        lines = text.splitlines()

        for match in CONNECTION.finditer(text):
            password = match.group("password")
            if is_placeholder(password):
                continue
            findings.append(
                {
                    "category": "secrets",
                    "severity": "high",
                    "file": relative,
                    "line": text.count("\n", 0, match.start()) + 1,
                    "title": "Database password embedded in a connection string",
                    "name": "connection_string",
                    "evidence": match.group(0)[:180],
                    "client_shipped": shipped_here,
                }
            )

        seen_lines = {item["line"] for item in findings if item["file"] == relative}

        matches = list(ASSIGNMENT.finditer(text))
        if relative.startswith(".env") or os.path.basename(relative).startswith(".env"):
            for line_no, line in enumerate(lines, 1):
                env_match = ENV_ASSIGNMENT.match(line)
                if env_match:
                    matches.append(env_match)

        for match in matches:
            name = match.group("name")
            value = match.group("val")
            line_no = text.count("\n", 0, match.start()) + 1 if match.string is text else None
            if line_no is None:
                # ENV_ASSIGNMENT is applied per line; recover the line from the value.
                line_no = next(
                    (number for number, line in enumerate(lines, 1) if value in line and name in line),
                    1,
                )
            if line_no in seen_lines:
                continue
            if is_placeholder(value):
                continue
            if public_web_key(name, value, text):
                observations.append(
                    {
                        "category": "secrets",
                        "severity": "info",
                        "file": relative,
                        "line": line_no,
                        "title": "Public client API key (not a secret by itself)",
                        "name": name,
                        "evidence": lines[line_no - 1].strip()[:180],
                    }
                )
                continue
            if "anon" in name.lower() and not privileged(name):
                observations.append(
                    {
                        "category": "secrets",
                        "severity": "info",
                        "file": relative,
                        "line": line_no,
                        "title": "Supabase anon or publishable key in source. Confirm row-level security; do not file this alone as a leaked secret.",
                        "name": name,
                        "evidence": lines[line_no - 1].strip()[:180],
                    }
                )
                continue

            severity = "high"
            title = f"Hardcoded credential `{name}`"
            if privileged(name) and shipped_here:
                severity = "critical"
                title = f"Privileged key `{name}` is in code that ships to the browser"
            elif privileged(name):
                severity = "high"
                title = f"Privileged key `{name}` is hardcoded"
            elif shipped_here and not relative.startswith(".env"):
                severity = "critical"
                title = f"Secret `{name}` is hardcoded in code that ships to the browser"

            findings.append(
                {
                    "category": "secrets",
                    "severity": severity,
                    "file": relative,
                    "line": line_no,
                    "title": title,
                    "name": name,
                    "evidence": lines[line_no - 1].strip()[:180],
                    "client_shipped": shipped_here,
                }
            )
            seen_lines.add(line_no)

    return {
        "tool": "scan_secrets",
        "root": os.path.abspath(root),
        "findings": findings,
        "observations": observations,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: scan_secrets.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(scan(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    raise SystemExit(main(sys.argv))

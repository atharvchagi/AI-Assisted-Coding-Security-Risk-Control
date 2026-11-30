#!/usr/bin/env python3
"""Check SQL row-level security and Firebase read/write rules.

Usage:
    python3 skills/scripts/check_db_rules.py <project-root>
"""

from __future__ import annotations

import json
import os
import re
import sys

from common import iter_files

CREATE_TABLE = re.compile(
    r"""create\s+table\s+(?:if\s+not\s+exists\s+)?([A-Za-z0-9_."]+(?:\.[A-Za-z0-9_."]+)?)""",
    re.I,
)
ENABLE_RLS = re.compile(
    r"""alter\s+table\s+([A-Za-z0-9_."]+(?:\.[A-Za-z0-9_."]+)?)\s+enable\s+row\s+level\s+security""",
    re.I,
)
POLICY = re.compile(
    r"""create\s+policy\s+(?:"[^"]+"|'[^']+'|\S+)\s+on\s+([A-Za-z0-9_."]+(?:\.[A-Za-z0-9_."]+)?)"""
    r"""(.*?)(?=create\s+policy\b|alter\s+table\b|create\s+table\b|\Z)""",
    re.I | re.S,
)
ALLOW = re.compile(r"""allow\s+([^:]+):\s*if\s+([^;]+);""", re.I)


def unqualified(name: str) -> str:
    cleaned = name.replace('"', "").replace("'", "")
    return cleaned.split(".")[-1].lower()


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*?$", "", text, flags=re.M)
    text = re.sub(r"--.*?$", "", text, flags=re.M)
    return text


def sql_findings(relative: str, text: str):
    # Search the original text so line numbers stay aligned with the file.
    # SQL comments that start with -- are not CREATE TABLE statements.
    if not CREATE_TABLE.search(text) and "row level security" not in text.lower():
        return []
    tables = []
    for match in CREATE_TABLE.finditer(text):
        tables.append(
            {
                "raw": match.group(1),
                "name": unqualified(match.group(1)),
                "line": text.count("\n", 0, match.start()) + 1,
            }
        )
    enabled = {unqualified(match.group(1)) for match in ENABLE_RLS.finditer(text)}
    findings = []
    for table in tables:
        if table["name"] in enabled:
            continue
        findings.append(
            {
                "category": "database-rules",
                "severity": "critical",
                "file": relative,
                "line": table["line"],
                "table": table["name"],
                "title": f"Table `{table['name']}` is created without row-level security",
                "evidence": f"CREATE TABLE {table['raw']} has no ENABLE ROW LEVEL SECURITY",
            }
        )
    for match in POLICY.finditer(text):
        table = unqualified(match.group(1))
        body = match.group(2)
        using_true = re.search(r"\busing\s*\(\s*true\s*\)", body, re.I)
        check_true = re.search(r"\bwith\s+check\s*\(\s*true\s*\)", body, re.I)
        if not using_true and not check_true:
            continue
        operation = "all"
        op_match = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", body, re.I)
        if op_match:
            operation = op_match.group(1).lower()
        write = operation in {"all", "insert", "update", "delete"} or check_true
        findings.append(
            {
                "category": "database-rules",
                "severity": "critical" if write else "high",
                "file": relative,
                "line": text.count("\n", 0, match.start()) + 1,
                "table": table,
                "title": f"Policy on `{table}` allows `{operation}` when the condition is true",
                "evidence": " ".join(body.split())[:180],
            }
        )
    return findings


def rules_language_findings(relative: str, text: str):
    if "allow " not in text.lower():
        return []
    if "cloud.firestore" in text:
        product = "Firestore"
    elif "firebase.storage" in text:
        product = "Firebase Storage"
    else:
        product = "Firebase rules"
    cleaned = strip_comments(text)
    findings = []
    for match in ALLOW.finditer(cleaned):
        actions = match.group(1).strip().lower()
        condition = match.group(2).strip()
        if condition != "true":
            continue
        writes = any(word in actions for word in ("write", "create", "update", "delete"))
        findings.append(
            {
                "category": "database-rules",
                "severity": "critical" if writes else "high",
                "file": relative,
                "line": text.count("\n", 0, match.start()) + 1,
                "title": f"{product} allows `{actions}` if true",
                "evidence": match.group(0).strip()[:180],
            }
        )
    return findings


def walk_rtdb(node, trail, hits):
    if isinstance(node, dict):
        read = node.get(".read")
        write = node.get(".write")
        where = "/".join(trail) or "(root)"
        if read is True or write is True:
            hits.append((where, read is True, write is True))
        for key, value in node.items():
            if key in {".read", ".write"}:
                continue
            walk_rtdb(value, trail + [str(key)], hits)
    return hits


def rtdb_findings(relative: str, text: str):
    if '".read"' not in text and '".write"' not in text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rules = data.get("rules", data)
    hits = walk_rtdb(rules, [], [])
    line = 1
    for number, content in enumerate(text.splitlines(), 1):
        if '".read"' in content or '".write"' in content:
            line = number
            break
    findings = []
    for where, can_read, can_write in hits:
        if can_read and can_write:
            title = f"Realtime Database `{where}` allows public read and write"
            severity = "critical"
        elif can_write:
            title = f"Realtime Database `{where}` allows public write"
            severity = "critical"
        else:
            title = f"Realtime Database `{where}` allows public read"
            severity = "high"
        findings.append(
            {
                "category": "database-rules",
                "severity": severity,
                "file": relative,
                "line": line,
                "title": title,
                "evidence": json.dumps({".read": can_read, ".write": can_write}),
            }
        )
    return findings


def check(root: str) -> dict:
    findings = []
    for _path, relative, text in iter_files(root):
        if relative.endswith(".sql"):
            findings.extend(sql_findings(relative, text))
        if relative.endswith(".rules") or "service cloud.firestore" in text or "service firebase.storage" in text:
            findings.extend(rules_language_findings(relative, text))
        if relative.endswith("database.rules.json") or '".read"' in text or '".write"' in text:
            # Avoid treating package.json locks as rules unless the keys exist.
            if '".read"' in text or '".write"' in text:
                findings.extend(rtdb_findings(relative, text))
    return {"tool": "check_db_rules", "root": os.path.abspath(root), "findings": findings}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_db_rules.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(check(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

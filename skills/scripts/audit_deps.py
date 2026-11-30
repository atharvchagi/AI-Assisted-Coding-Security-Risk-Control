#!/usr/bin/env python3
"""Compare package.json and requirements.txt to the teaching advisory list.

Usage:
    python3 skills/scripts/audit_deps.py <project-root>

Versions not in skills/scripts/advisories.json are reported as unchecked.
Query https://api.osv.dev/v1/query for those. See dependency-vulnerabilities/SKILL.md.
"""

from __future__ import annotations

import json
import os
import re
import sys

from common import iter_files

HERE = os.path.dirname(os.path.abspath(__file__))


def version_tuple(value: str) -> tuple:
    parts = []
    for piece in re.split(r"[.\-+]", value.strip()):
        if piece.isdigit():
            parts.append(int(piece))
        elif piece:
            break
    return tuple(parts) or (0,)


def older(left: str, right: str) -> bool:
    a = version_tuple(left)
    b = version_tuple(right)
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return a < b


def at_least(left: str, right: str) -> bool:
    return not older(left, right)


def load_advisories():
    with open(os.path.join(HERE, "advisories.json"), "r", encoding="utf-8") as handle:
        return json.load(handle)["advisories"]


def ranges_of(advisory: dict) -> list[dict]:
    if advisory.get("ranges"):
        return advisory["ranges"]
    return [{"introduced": advisory.get("introduced", "0"), "fixed": advisory["fixed"]}]


def affected(version: str, advisory: dict) -> bool:
    if not version or version in {"*", "latest"}:
        return False
    cleaned = re.sub(r"^[~^<>=\s]+", "", version)
    cleaned = cleaned.split()[0].strip(",")
    if not re.match(r"^\d", cleaned):
        return False
    for span in ranges_of(advisory):
        if at_least(cleaned, span.get("introduced", "0")) and older(cleaned, span["fixed"]):
            return True
    return False


def manifest_packages(relative: str, text: str):
    packages = []
    if relative.endswith("package.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return packages
        for field in ("dependencies", "devDependencies"):
            for name, version in (data.get(field) or {}).items():
                line = 1
                needle = f'"{name}"'
                for number, content in enumerate(text.splitlines(), 1):
                    if needle in content:
                        line = number
                        break
                packages.append(
                    {
                        "ecosystem": "npm",
                        "package": name.lower(),
                        "version": str(version).lstrip("^~= "),
                        "file": relative,
                        "line": line,
                    }
                )
    base = os.path.basename(relative)
    if base in {"requirements.txt", "requirements-dev.txt"}:
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"([A-Za-z0-9_.\-]+)\s*==\s*([^\s,;]+)", line)
            if not match:
                continue
            packages.append(
                {
                    "ecosystem": "PyPI",
                    "package": match.group(1).lower().replace("_", "-") if False else match.group(1).lower(),
                    "version": match.group(2),
                    "file": relative,
                    "line": number,
                }
            )
    return packages


def normalize_pypi(name: str) -> str:
    return name.lower().replace("_", "-")


def audit(root: str) -> dict:
    advisories = load_advisories()
    findings = []
    unchecked = []
    known = {(item["ecosystem"].lower(), normalize_pypi(item["package"])) for item in advisories}
    for _path, relative, text in iter_files(root):
        for package in manifest_packages(relative, text):
            key = (package["ecosystem"].lower(), normalize_pypi(package["package"]))
            hits = [
                advisory
                for advisory in advisories
                if advisory["ecosystem"].lower() == package["ecosystem"].lower()
                and normalize_pypi(advisory["package"]) == key[1]
                and affected(package["version"], advisory)
            ]
            if hits:
                for advisory in hits:
                    findings.append(
                        {
                            "category": "dependencies",
                            "severity": advisory["severity"],
                            "file": package["file"],
                            "line": package["line"],
                            "package": package["package"],
                            "version": package["version"],
                            "advisory": advisory["id"],
                            "title": f"{package['package']} {package['version']} matches {advisory['id']}",
                            "evidence": advisory["summary"],
                        }
                    )
            elif key not in known and package["version"]:
                unchecked.append(
                    {
                        "ecosystem": package["ecosystem"],
                        "package": package["package"],
                        "version": package["version"],
                        "file": package["file"],
                        "line": package["line"],
                    }
                )
    return {
        "tool": "audit_deps",
        "root": os.path.abspath(root),
        "findings": findings,
        "unchecked": unchecked,
        "advisory_note": "Teaching subset only. Query OSV for unchecked packages.",
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: audit_deps.py <project-root>", file=sys.stderr)
        return 2
    print(json.dumps(audit(argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

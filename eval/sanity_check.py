#!/usr/bin/env python3
"""Confirm the helper scripts surface every planted finding.

Usage (from the repo root):
    python3 eval/sanity_check.py

Checks:
  1. Each answer-key location line contains the snippet in the key.
  2. run_all.py reports the same category and the answer key's anchor text
     on at least one of those files.
  3. A few deliberate non-issues stay out of the findings.
  4. score_report.py --self-test passes for every fixture.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
sys.path.insert(0, os.path.join(ROOT, "skills", "scripts"))

import run_all  # noqa: E402
import score_report  # noqa: E402

REPOS = [
    "test-repos/taskboard-supabase",
    "test-repos/shop-api-express",
    "test-repos/campus-notes-flask",
    "test-repos/event-rsvp-firebase",
]


def fail(message: str) -> None:
    print(f"FAIL {message}", file=sys.stderr)
    raise SystemExit(1)


def line_text(repo: str, relative: str, line: int) -> str:
    path = os.path.join(ROOT, repo, relative)
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.readlines()
    if line < 1 or line > len(lines):
        fail(f"{repo} {relative}:{line} is outside the file ({len(lines)} lines)")
    return lines[line - 1]


def script_blob(findings, category, locations) -> str:
    wanted = score_report.norm_cat(category)
    chunks = []
    for finding in findings:
        if score_report.norm_cat(finding.get("category")) != wanted:
            continue
        raw = json.dumps(finding)
        if any(loc["file"].lower() in raw.lower() for loc in locations):
            chunks.append(raw)
    return "\n".join(chunks)


def check_repo(repo: str) -> None:
    expected_path = os.path.join(ROOT, repo, "EXPECTED_FINDINGS.md")
    expected = score_report.load_findings(expected_path)
    if not expected:
        fail(f"{repo} has an empty answer key")
    result = run_all.run(os.path.join(ROOT, repo))
    findings = result["findings"]
    for spec in expected:
        for loc in spec["locations"]:
            text = line_text(repo, loc["file"], loc["line"])
            needle = loc.get("contains")
            if needle and needle not in text:
                fail(f"{spec['id']} {loc['file']}:{loc['line']} does not contain {needle!r}. Line is: {text.strip()}")
        blob = script_blob(findings, spec["category"], spec["locations"])
        if not blob:
            fail(f"{spec['id']} was not surfaced by the helper scripts")
        if not score_report.anchors_ok(blob, spec):
            fail(f"{spec['id']} anchors were not in the script output:\n{blob[:500]}")
        perfect = score_report.covers(spec, score_report.synthetic_report([spec])[0])
        if not perfect:
            fail(f"{spec['id']} title/locations do not satisfy its own anchors")
    code = score_report.self_test(expected_path)
    if code != 0:
        fail(f"self-test failed for {repo}")
    print(f"ok {repo} ({len(expected)} findings)")
    return findings


def assert_absent(findings, needle: str, label: str) -> None:
    raw = json.dumps(findings)
    if needle.lower() in raw.lower():
        fail(f"{label} unexpectedly appeared in findings")


def main() -> int:
    os.chdir(ROOT)
    taskboard = check_repo(REPOS[0])
    shop = check_repo(REPOS[1])
    flask_findings = check_repo(REPOS[2])
    firebase = check_repo(REPOS[3])

    assert_absent(taskboard, "FAKE_SUPABASE_ANON_KEY", "Supabase anon key")
    assert_absent(taskboard, "jsonwebtoken", "jsonwebtoken dependency")
    assert_absent(firebase, "firebase-demo-web-key-not-secret", "Firebase web apiKey")
    if any(item["category"] == "dependencies" for item in firebase):
        fail("Firebase fixture should have no dependency findings")
    if any(item["category"] == "auth" and item.get("path") == "/products" for item in shop):
        fail("GET /products was flagged as missing auth")
    if any(item["category"] == "dependencies" and "werkzeug" in json.dumps(item).lower() for item in flask_findings):
        fail("Werkzeug was flagged from the teaching advisory list")
    if any("created without row-level security" in item["title"] and "comments" in item["title"] for item in taskboard):
        fail("comments table was flagged as missing RLS; it has an open policy instead")

    print("sanity check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

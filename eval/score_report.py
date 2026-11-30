#!/usr/bin/env python3
"""Compare an agent security report to an EXPECTED_FINDINGS.md answer key.

Usage:
    python3 eval/score_report.py <EXPECTED_FINDINGS.md> <report.md>
    python3 eval/score_report.py --self-test <EXPECTED_FINDINGS.md>

The answer key and the report each need one ```json block with a "findings"
array. See skills/risk-report/SKILL.md for the report shape.

Scoring:
    recall     expected findings covered by at least one report item
    precision  report items that cover at least one expected finding
    severity   among covered findings, how often a covering item has the same severity

One report item may cover several expected findings (the agent merged them).
Several report items may cover one expected finding (the agent split it).
Dependency items that match nothing are "ungraded": OSV changes, and the
teaching advisory list is the graded set. They are printed, not penalized.

Exit status is 0 unless --fail-under is set and recall is below it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

CATEGORIES = {
    "secret": "secrets",
    "secrets": "secrets",
    "credential": "secrets",
    "credentials": "secrets",
    "database": "database-rules",
    "database-rules": "database-rules",
    "db": "database-rules",
    "rls": "database-rules",
    "rules": "database-rules",
    "auth": "auth",
    "authentication": "auth",
    "authorization": "auth",
    "dependencies": "dependencies",
    "dependency": "dependencies",
    "deps": "dependencies",
    "vulnerable-dependency": "dependencies",
    "cors": "cors",
    "input-validation": "input-validation",
    "input": "input-validation",
    "validation": "input-validation",
    "injection": "input-validation",
}

SEVERITIES = ("critical", "high", "medium", "low", "info")


def load_findings(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if path.endswith(".json"):
        data = json.loads(text)
        return data["findings"] if isinstance(data, dict) else data
    blocks = re.findall(r"```json\s*(.*?)```", text, flags=re.S)
    for block in blocks:
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "findings" in data:
            return data["findings"]
    raise SystemExit(f"{path} has no ```json block with a findings array")


def norm_cat(value) -> str:
    text = str(value or "").strip().lower().replace("_", "-").replace(" ", "-")
    return CATEGORIES.get(text, text)


def norm_sev(value) -> str:
    text = str(value or "").strip().lower()
    for level in SEVERITIES:
        if re.search(rf"\b{level}\b", text):
            return level
    return ""


def blob(item: dict) -> str:
    return json.dumps(item, ensure_ascii=True).lower()


def anchors_ok(haystack: str, spec: dict) -> bool:
    hay = haystack.lower()
    for token in spec.get("require", []):
        if str(token).lower() not in hay:
            return False
    choices = spec.get("require_any") or []
    if choices and not any(str(token).lower() in hay for token in choices):
        return False
    for pattern in spec.get("require_regex") or []:
        if not re.search(pattern, hay, flags=re.I):
            return False
    return True


def report_paths(item: dict) -> list[str]:
    found = []
    for key in ("file", "path", "location"):
        if item.get(key):
            found.append(str(item[key]))
    locations = item.get("locations")
    if isinstance(locations, list):
        for loc in locations:
            if isinstance(loc, str):
                found.append(loc)
            elif isinstance(loc, dict) and loc.get("file"):
                found.append(str(loc["file"]))
    elif isinstance(locations, str):
        found.append(locations)
    return found


def paths_match(expected: str, reported: str) -> bool:
    exp = expected.replace("\\", "/").lower().strip()
    rep = reported.replace("\\", "/").lower().strip().strip("`\"'")
    rep = rep.split(":", 1)[0].strip()
    if not exp or not rep:
        return False
    return rep == exp or rep.endswith("/" + exp) or exp.endswith("/" + rep)


def file_ok(expected: dict, item: dict, haystack: str) -> bool:
    for loc in expected.get("locations") or []:
        name = loc["file"]
        for candidate in report_paths(item):
            if paths_match(name, candidate):
                return True
        if name.lower() in haystack:
            return True
    return False


def covers(expected: dict, item: dict) -> bool:
    if norm_cat(expected.get("category")) != norm_cat(item.get("category")):
        return False
    haystack = blob(item)
    return file_ok(expected, item, haystack) and anchors_ok(haystack, expected)


def score(expected: list[dict], reported: list[dict]) -> dict:
    covered_by = []
    for spec in expected:
        hits = [item for item in reported if covers(spec, item)]
        covered_by.append(hits)

    matched_expected = [spec for spec, hits in zip(expected, covered_by) if hits]
    used = []
    for item in reported:
        if any(covers(spec, item) for spec in expected):
            used.append(item)

    ungraded = []
    graded_reported = []
    for item in reported:
        if item in used:
            graded_reported.append(item)
            continue
        if norm_cat(item.get("category")) == "dependencies":
            ungraded.append(item)
        else:
            graded_reported.append(item)

    true_positive_items = [item for item in graded_reported if item in used]
    false_positive_items = [item for item in graded_reported if item not in used]
    missed = [spec for spec, hits in zip(expected, covered_by) if not hits]

    recall = (len(matched_expected) / len(expected)) if expected else 1.0
    precision = (len(true_positive_items) / len(graded_reported)) if graded_reported else (1.0 if not expected else 0.0)

    severity_hits = 0
    for spec, hits in zip(expected, covered_by):
        wanted = norm_sev(spec.get("severity"))
        if hits and any(norm_sev(item.get("severity")) == wanted for item in hits):
            severity_hits += 1
    severity = (severity_hits / len(matched_expected)) if matched_expected else 0.0
    if recall + precision == 0:
        f1 = 0.0
    else:
        f1 = 2 * recall * precision / (recall + precision)

    return {
        "expected": len(expected),
        "reported": len(reported),
        "covered": len(matched_expected),
        "missed": [spec.get("id") for spec in missed],
        "false_positives": [_label(item) for item in false_positive_items],
        "ungraded_dependencies": [_label(item) for item in ungraded],
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "severity_accuracy": severity,
    }


def _label(item: dict) -> str:
    title = item.get("title") or item.get("id") or item.get("file") or "untitled"
    return f"{norm_cat(item.get('category'))}: {title}"


def print_score(result: dict) -> None:
    print(f"covered {result['covered']}/{result['expected']}")
    print(f"recall    {result['recall']:.2f}")
    print(f"precision {result['precision']:.2f}")
    print(f"f1        {result['f1']:.2f}")
    print(f"severity  {result['severity_accuracy']:.2f}")
    if result["missed"]:
        print("missed: " + ", ".join(result["missed"]))
    if result["false_positives"]:
        print("false positives:")
        for label in result["false_positives"]:
            print(f"  - {label}")
    if result["ungraded_dependencies"]:
        print("ungraded dependency items (not in the answer key):")
        for label in result["ungraded_dependencies"]:
            print(f"  - {label}")


def synthetic_report(expected: list[dict]) -> list[dict]:
    """A report that should score perfectly if the answer key is self-consistent."""
    report = []
    for spec in expected:
        report.append(
            {
                "title": spec["title"],
                "severity": spec["severity"],
                "category": spec["category"],
                "locations": spec["locations"],
                "evidence": " ".join(spec.get("require", []) + (spec.get("require_any") or [])[:1]),
                "why": spec.get("why", ""),
            }
        )
    return report


def self_test(path: str) -> int:
    expected = load_findings(path)
    perfect = score(expected, synthetic_report(expected))
    empty = score(expected, [])
    problems = []
    if perfect["recall"] != 1 or perfect["precision"] != 1 or perfect["severity_accuracy"] != 1:
        problems.append(f"perfect report was not perfect: {perfect}")
    if empty["recall"] != 0:
        problems.append(f"empty report recall was {empty['recall']}")
    if expected:
        weaker = synthetic_report(expected)
        weaker[0] = dict(weaker[0], severity="low" if norm_sev(weaker[0]["severity"]) != "low" else "info")
        shifted = score(expected, weaker)
        if shifted["recall"] != 1:
            problems.append("severity change dropped recall")
        if shifted["severity_accuracy"] >= 1:
            problems.append("severity change did not lower severity accuracy")
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1
    print(f"self-test ok ({len(expected)} findings)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Score a security report against an answer key")
    parser.add_argument("expected", help="EXPECTED_FINDINGS.md")
    parser.add_argument("report", nargs="?", help="agent report markdown")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--fail-under", type=float, default=None, help="exit 1 when recall is below this")
    args = parser.parse_args(argv[1:])
    if args.self_test:
        return self_test(args.expected)
    if not args.report:
        parser.error("report path is required unless --self-test is set")
    result = score(load_findings(args.expected), load_findings(args.report))
    print_score(result)
    if args.fail_under is not None and result["recall"] < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

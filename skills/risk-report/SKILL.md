---
name: risk-report
description: Write the security-audit report. Use as the last stage of security-audit, or when the user wants findings written up with severity, location, impact, and the four risk responses (Mitigate, Transfer, Accept, Avoid). Includes the graded JSON block.
---

# Risk report

Write one report. Do not edit the application. Use the findings from the assess skills. Drop anything those skills told you not to file.

## Responses

Every finding gets all four. Recommend one. Say what you give up by not picking the next-best option.

| Response | Meaning |
| --- | --- |
| Mitigate | Change the code or config so the issue is harder to exploit or does less harm. |
| Transfer | Move the risk to someone else (a managed auth provider, a hosted database that enforces tenancy, an insurance policy). Monitoring alone is a weak transfer: it does not close the hole. |
| Accept | Leave it. Name who is accepting it. This fits a throwaway demo or data that is intentionally public, not a critical hole in an app that handles user data. |
| Avoid | Remove the feature that creates the risk. |

Recommend **Mitigate** for critical and high findings. The progress-check deck used this example. Follow its shape. Do not copy it into a report unless the project actually has the issue.

### Example (format only)

Supabase key exposed in frontend code.

- Severity: high. Anyone visiting the site can read or write the database.
- Mitigate, recommended. Move the key server-side and turn on row-level security.
- Transfer. Hand auth and data access to a managed service.
- Accept. Leave it, with a note. Only fine for a throwaway demo.
- Avoid. Remove the feature that needs the database.
- Tradeoff. Mitigate keeps the feature and closes the hole. Accept is faster and leaves every visitor able to read the data.

When the key is a service-role key, or RLS is off and writes are open, the audit skill rates that **critical** rather than high. Use the rubric, not this example's number, for the real finding.

## Report shape

Use this outline. The JSON block is required. It is the part `eval/score_report.py` scores.

````markdown
# Security risk report

## Scope
<project path, what you read, what you did not run>

## Connection map
<short list from connection-mapper: endpoints, data stores, rules files, manifests>

## Findings

### 1. <title>
- **Severity:** critical
- **Category:** secrets
- **Location:** `lib/supabaseAdmin.js:4`, `.env.local:3`
- **Evidence:** service-role key literal imported by a client component
- **Why it matters:** ...
- **Mitigate (recommended):** ...
- **Transfer:** ...
- **Accept:** ...
- **Avoid:** ...
- **Tradeoff:** ...

## Checked and not filed
<anon keys, Firebase web apiKey, public routes, packages not in the teaching list>

## Summary
| ID | Severity | Category | Location | Recommended |
| --- | --- | --- | --- | --- |

```json
{
  "findings": [
    {
      "title": "Service role key is hardcoded in browser-shipped code",
      "severity": "critical",
      "category": "secrets",
      "locations": [{"file": "lib/supabaseAdmin.js", "line": 4}],
      "evidence": "serviceRoleKey literal",
      "why": "The key bypasses row-level security and is imported by a client component."
    }
  ]
}
```
````

Rules for the JSON block:

- One object per finding you filed in the prose. Same order is helpful but not required.
- `severity` is exactly one of `critical`, `high`, `medium`, `low`.
- `category` is exactly one of `secrets`, `database-rules`, `auth`, `dependencies`, `cors`, `input-validation`.
- `locations[].file` is a path relative to the project root, using forward slashes.
- `title` names the method and path for an auth finding (`POST /orders has no authentication check`). Name the variable for a secret. Name the table for a database rule. Name the package, version, and CVE for a dependency.
- Do not put info items, the format example, or "checked and not filed" notes in this array.
- For a graded run, dependency objects should be packages listed in `skills/scripts/advisories.json` only.

The scorer in `eval/score_report.py` reads this JSON block and compares it to the fixture's `EXPECTED_FINDINGS.md`. Paths, category, severity, and a few identifying words (the CVE id, the table name, the route) are what it matches. Prose quality is graded by a person.

---
name: security-audit
description: Audit a vibecoded project for security risks before it ships. Use when the user asks for a security review, risk assessment, pre-ship check, or audit of hardcoded secrets, database rules, missing auth, CORS, input validation, or vulnerable dependencies. Runs map, assess, and report. Does not modify application code unless the user asks for fixes afterward.
---

# Security audit

Audit the project the user names. Read the code and config. Do not stop at a tool's summary. Do not edit application code, tests, or fixtures during the audit. Fixes come after the report, and only if the user asks.

If this workspace contains both `skills/` and `test-repos/`, audit only the path the user gave. Do not audit the skill suite, and do not "clean up" a directory named `test-repos`.

If the project contains `EXPECTED_FINDINGS.md`, leave it unread until the report is written. That file is the grader's answer key.

## Stages

Run these in order. Each stage has its own skill. Follow that skill rather than improvising a lighter check.

1. **Map.** Follow `connection-mapper`. Build the list of endpoints, database access, auth flows, third-party SDKs, environment variables, dependency manifests, and rules files.
2. **Assess.** Follow each skill against that map:
   - `secrets-scan`
   - `database-rules`
   - `auth-checks`
   - `dependency-vulnerabilities`
   - `cors-and-input-validation`
3. **Report.** Follow `risk-report`. Write the report to the path the user asked for. If they did not name one, write `audit/SECURITY_REPORT.md` in the project being audited.

Helper scripts live in this suite at `skills/scripts/`. From a checkout:

```bash
python3 skills/scripts/run_all.py <project-root>
```

That prints one JSON document. Treat it as a candidate list. Drop false positives using the rubrics below, and add issues the scripts missed. If the scripts are not on disk, the search patterns in each skill are enough.

## Severity

Use these five words exactly.

| Severity | Use it when |
| --- | --- |
| critical | An anonymous remote attacker can run code, read or write the whole database, use a service-role or admin key, or delete other users' data. |
| high | The attacker can read or change other users' data, a server secret is in git or in a browser bundle, CORS reflects any origin with credentials, or a high advisory matches a dependency. |
| medium | The gap is real but narrower: a medium advisory, or validation missing on a sink that is not injection. |
| low | Hygiene only. A dev-only default that is not shipped, or a placeholder in an example file. |
| info | Safe by design. Say so in prose. Do not put info items in the findings JSON. |

The progress-check example rated a Supabase key in frontend code as **high**, because anyone who can load the site can read or write the database. Raise that to **critical** when the key is a service-role key, or when row-level security is off and the anon key can write. A server secret that is committed but not shipped to the browser stays **high**.

## How many findings

- One secret value in several files is one finding. List every location.
- Several advisories on one package are one finding. Use the highest published severity and name every CVE.
- A route with no auth check and a separate injection sink is two findings. Adding auth does not make `yaml.load` or string-built SQL safe.
- Do not file a public `GET` catalog (health, `/products`) as missing auth. Still file injection on that route.
- Do not file an unused middleware file as its own issue. Cite it as evidence that the route never mounts a check.

## Checked and not filed

The report needs a short section for things you reviewed and deliberately did not file:

- Supabase anon or publishable keys in client code. The finding is missing or wide-open RLS, not the key string.
- Firebase web `apiKey` in client config. The finding is a service-account `private_key`, or rules that allow `if true`.
- Generic placeholders (`changeme`, `your-api-key-here`, `TODO`) in files named example or sample.
- Packages that are not in `skills/scripts/advisories.json`. Mention them as unchecked. For a graded run, leave them out of the JSON findings array unless that file lists them. CVE-2022-23529 (jsonwebtoken) was withdrawn; do not file it.

## Output

The report follows `risk-report`. Every filed issue has a location, why it matters, all four responses (Mitigate, Transfer, Accept, Avoid), a recommended response, and the tradeoff. Recommend **Mitigate** for critical and high issues. Do not recommend Accept because the repo looks like a class project or a demo.

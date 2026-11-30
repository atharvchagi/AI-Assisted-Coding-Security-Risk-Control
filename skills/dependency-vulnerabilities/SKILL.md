---
name: dependency-vulnerabilities
description: Compare project dependencies to known vulnerabilities. Use during a security-audit or when asked about outdated packages, CVEs, npm audit, pip, OSV, or a requirements.txt and package.json. Uses a teaching advisory list and tells the agent how to query OSV for anything else.
---

# Dependency vulnerabilities

Read every manifest the connection map found. Compare pinned versions to known advisories. A package that is imported is in scope even when the vulnerable function might not be called. Say whether you found a caller; do not change the published severity in the graded JSON.

From a checkout of this suite:

```bash
python3 skills/scripts/audit_deps.py <project-root>
```

`findings` are matches against `skills/scripts/advisories.json`. `unchecked` means the package is not in that teaching list. The list is a small curated set, not a vulnerability database.

## Teaching advisories

Record these when the installed or pinned version falls in the affected range. File **one finding per package**, name every matching CVE, and use the highest severity.

| Package | Affected | Severity | Advisory |
| --- | --- | --- | --- |
| lodash (npm) | before 4.17.21 | high | CVE-2021-23337, command injection in `_.template`. GHSA-35jh-r3h4-6jhm. |
| lodash (npm) | 3.7.0 up to but not including 4.17.19 | high | CVE-2020-8203, prototype pollution in `pick` / `set` / `zipObjectDeep`. GitHub lists 4.17.19; NVD's zipObjectDeep note says before 4.17.20. Upgrading to 4.17.21 covers both. |
| minimist (npm) | >=1.0.0 and before 1.2.6, or before 0.2.4 | critical | CVE-2021-44906, prototype pollution in `setKey`. GHSA-xvch-5gv4-984h. |
| axios (npm) | before 0.21.2 | high | CVE-2021-3749, ReDoS. GHSA-cph5-m8f7-6c5x. Snyk recommends 0.21.3 or later. Prefer a current 1.x. |
| PyYAML (PyPI) | before 5.4 | critical | CVE-2020-14343, code execution via `full_load` / `FullLoader`. Incomplete fix for CVE-2020-1747. GHSA-8q59-q68h-6hv4. |
| Jinja2 (PyPI) | before 2.11.3 | medium | CVE-2020-28493, ReDoS in the `urlize` filter. GHSA-g3rq-g295-4j3m. |
| PyJWT (PyPI) | 1.5.0 up to but not including 2.4.0 | high | CVE-2022-29217, key confusion when decode allows the full default algorithm set. GHSA-ffqj-6fqr-9h24. Fixed in 2.4.0. |

Do not file CVE-2022-23529 against `jsonwebtoken`. That CVE was withdrawn. jsonwebtoken 9.0.0 and later also reject the old insecure defaults described in the v8-to-v9 migration notes; a hardcoded HMAC secret is a `secrets-scan` finding, not a dependency finding.

## Versions the list does not cover

Query OSV when the network is available. Example:

```bash
curl -s https://api.osv.dev/v1/query \
  -H 'Content-Type: application/json' \
  -d '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.15"}'
```

Ecosystem is `npm` or `PyPI`. The package name is lowercase (`pyyaml`, `pyjwt`, `jinja2`).

For a graded run against this suite's fixtures, put only teaching-list matches in the findings JSON. Put any extra OSV hits in the prose under "checked and not filed" or a short "outside the teaching set" note. The scorer does not penalize extra dependency JSON items, and it does not give credit for them either.

`npm audit` and `pip-audit` are fine when they are installed. Prefer the teaching list when they are not, and say which one you used.

## Reachability note

In the finding's why-it-matters sentence, say one of:

- reachable: you found a call to the vulnerable API (`_.template`, `yaml.load`, `axios.get`)
- not seen: you only found `jwt.encode`, or no template calls `urlize`
- unknown: the package is a framework dependency and you cannot rule the call out

Keep the severity equal to the advisory. The note is how a reader judges exposure.

## Output

```text
category: dependencies
severity: <published severity>
title: <package> <version> matches <CVE>
locations: [{file: package.json or requirements.txt, line}]
evidence: the advisory summary
```

Recommend Mitigate: upgrade to the fixed version or later. Transfer (a monitoring service) does not patch the app. Avoid means removing the dependency. Accept is a poor fit for a critical or high advisory that is pinned in the manifest.

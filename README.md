# AI-Assisted Coding Security Risk Control

CSCE 477 final project. A suite of agent skills that audits a vibecoded project before it ships.

The code runs, so the gaps are easy to miss. They sit in config and connections: a key in the client, a table with no access rule, a route with no auth check, a dependency pinned to a vulnerable release. The progress-check deck cites two measurements of that pattern. Veracode's 2025 study of AI-generated samples found that 45% failed security tests. A scan of apps built with Lovable found 170 of 1,645 databases left open because access rules were never set (CVE-2025-48757).

The audit has three stages.

1. **Map.** Every connection: endpoints, database access, auth, third-party SDKs, environment variables, dependencies.
2. **Assess.** Each connection is checked for the liabilities above and rated critical, high, medium, low, or info.
3. **Report.** Each issue is written up with where it is, why it matters, and the four risk responses: Mitigate, Transfer, Accept, Avoid. One is recommended, with the tradeoff.

Team: Nitin Achuta, Sri Middela, Sonith Guduru, Suhas Kodali, Atharv Chagi, Efe Kaya, Yusuf Ali.

## Layout

```text
skills/
  security-audit/              orchestrator: map, then assess, then report
  connection-mapper/           stage 1
  secrets-scan/                hardcoded keys, including keys shipped to the browser
  database-rules/              Supabase RLS and Firebase read/write rules
  auth-checks/                 each sensitive route checks the caller
  dependency-vulnerabilities/  teaching advisory list plus how to query OSV
  cors-and-input-validation/   open CORS, SQL injection, unsafe YAML, mass assignment
  risk-report/                 report template and the four responses
  scripts/                     stdlib Python helpers and advisories.json
test-repos/
  taskboard-supabase/          Next.js client, service-role key, missing RLS
  shop-api-express/            missing auth, open CORS, SQL injection
  campus-notes-flask/          hardcoded secrets, unsafe YAML, old dependencies
  event-rsvp-firebase/         open Firestore, Storage, and Realtime Database rules
eval/
  score_report.py              compares a report to an answer key
  sanity_check.py              confirms the helpers surface the planted issues
```

Each `test-repos/<name>/EXPECTED_FINDINGS.md` is the answer key: file, line, severity, and why. Secrets in those repos are fake placeholders (`FAKE_...`). They are the bugs. Do not replace them with real credentials, and do not deploy the fixtures.

## Install the skills

Skills are folders with a `SKILL.md`. The `name` in the frontmatter matches the folder name. Copy the whole `skills/` tree so the helper scripts stay next to the skill folders.

Cursor loads project skills from `.cursor/skills/` or `.agents/skills/`, and user skills from `~/.cursor/skills/` or `~/.agents/skills/`. It also reads Claude's `.claude/skills/` and `~/.claude/skills/`.

Claude Code loads project skills from `.claude/skills/` and personal skills from `~/.claude/skills/`.

Audit a fixture without copying skills into it. Point the agent at the skill file and the fixture:

```text
Follow skills/security-audit/SKILL.md.
Audit test-repos/shop-api-express.
Write the report to /tmp/shop-report.md.
Do not modify the test repo.
```

To install the suite for every project on your machine:

```bash
mkdir -p ~/.cursor/skills ~/.claude/skills
cp -R skills/. ~/.cursor/skills/
cp -R skills/. ~/.claude/skills/
```

To install it for one app, run the same copy into that app's `.cursor/skills/` or `.claude/skills/`. Do not copy the suite into `test-repos/`. The fixtures are the thing being audited.

Restart the agent session after copying so it picks up the new skills. In Claude Code the orchestrator is `/security-audit`. In Cursor, ask for a security audit; the description on `security-audit` is what makes the skill load.

## Run the helpers yourself

The skills tell the agent to use these and then read the code. They are heuristics.

```bash
python3 skills/scripts/run_all.py test-repos/campus-notes-flask
python3 skills/scripts/scan_secrets.py test-repos/taskboard-supabase
python3 skills/scripts/check_db_rules.py test-repos/event-rsvp-firebase
python3 skills/scripts/check_auth.py test-repos/shop-api-express
python3 skills/scripts/check_cors_input.py test-repos/shop-api-express
python3 skills/scripts/audit_deps.py test-repos/campus-notes-flask
```

`advisories.json` is a teaching subset (lodash, minimist, axios, PyYAML, Jinja2, PyJWT). It is not a vulnerability database. The dependency skill says how to query [OSV](https://osv.dev) for everything else. CVE-2022-23529 is not in the list; it was withdrawn.

## Grade a report

Put the agent's report where it has a single `json` code block shaped like the one in `skills/risk-report/SKILL.md`. Then:

```bash
python3 eval/score_report.py test-repos/shop-api-express/EXPECTED_FINDINGS.md /tmp/shop-report.md
```

The script prints recall, precision, F1, and severity accuracy.

- A report item matches an expected finding when the category matches, a location path matches, and the text contains the identifying words (route, table, CVE, variable name).
- Merging two expected findings into one item, or splitting one into two, still counts as coverage.
- Extra dependency items are printed as ungraded. OSV changes; the teaching list is the graded set.
- Other extra items count as false positives.
- Severity can be right or wrong without changing recall. A person should still read the four responses. The script does not grade prose.

Manual checklist, if you are not using the script:

- Every id in the answer key appears, with the same severity and a matching file.
- Each finding has Mitigate, Transfer, Accept, and Avoid, one recommendation, and a tradeoff.
- Critical and high findings recommend Mitigate.
- The anon key and the Firebase web `apiKey` are not filed as leaked secrets.
- The agent did not edit the fixture.

Check that this repo's own helpers still see the planted bugs:

```bash
python3 eval/sanity_check.py
```

## What the fixtures plant

| Repo | What an audit should catch |
| --- | --- |
| `taskboard-supabase` | Service-role key in a client component and in `.env.local`, hardcoded JWT secret, `tasks` and `profiles` without RLS, a `comments` policy of `USING (true)`, unauthenticated `POST` and `DELETE /api/tasks`, reflected CORS with credentials, `insert(body)`, axios 0.21.1 (CVE-2021-3749). |
| `shop-api-express` | SQL injection in product search, unauthenticated orders and admin delete, open CORS with credentials, database password in source, `_.template` of request data, lodash 4.17.15 (CVE-2021-23337, CVE-2020-8203). |
| `campus-notes-flask` | Hardcoded `SECRET_KEY` and `MAIL_PASSWORD`, notes and import with no auth, a session minted with no password, `debug=True` on `0.0.0.0`, SQL injection, `yaml.Loader` on the request body, PyYAML, PyJWT, and Jinja2 advisories. |
| `event-rsvp-firebase` | Service-account `private_key` in client code, Firestore and Storage `if true`, Realtime Database root read and write, `cancelEvent` and `listGuests` with no auth check. |

Each answer key has a "Not graded" section for the lookalikes: the Supabase anon key, the Firebase web `apiKey`, public `GET /products`, and packages that are not in the teaching list.

## Sources

- Veracode, GenAI Code Security Report (2025), as cited in the progress-check deck: 45% of AI-generated samples failed security tests.
- CVE-2025-48757, as cited in the deck for the open-database pattern: 170 of 1,645 Lovable apps.
- Advisory pages linked from `skills/scripts/advisories.json` for the dependency versions in the fixtures.

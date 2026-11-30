# Expected findings: campus-notes-flask

Graded answer key for the Flask notes API. The JSON block is what `eval/score_report.py` reads.

```json
{
  "findings": [
    {
      "id": "FL-1",
      "title": "SECRET_KEY is hardcoded",
      "severity": "high",
      "category": "secrets",
      "locations": [
        {"file": "config.py", "line": 1, "contains": "SECRET_KEY"}
      ],
      "require": ["secret_key"],
      "why": "Flask's signing secret is a literal in the repo, so session cookies and the JWT in /session can be forged.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-2",
      "title": "MAIL_PASSWORD is hardcoded",
      "severity": "high",
      "category": "secrets",
      "locations": [
        {"file": "config.py", "line": 2, "contains": "MAIL_PASSWORD"}
      ],
      "require": ["mail_password"],
      "why": "A mailbox password committed to source stays in git history after the file is fixed.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-3",
      "title": "GET /notes has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "app.py", "line": 17, "contains": "/notes"}
      ],
      "require_regex": ["get /notes(?!/)"],
      "why": "list_notes returns every note, including the owner, with no caller check.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-4",
      "title": "GET /notes/search has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "app.py", "line": 24, "contains": "/notes/search"}
      ],
      "require": ["get /notes/search"],
      "why": "Search is unauthenticated and queries every user's notes. The SQL injection is FL-8.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-5",
      "title": "POST /import has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "app.py", "line": 32, "contains": "/import"}
      ],
      "require": ["post /import"],
      "why": "Anyone can post a document to the importer. Authentication would not make yaml.Loader safe; that is FL-9.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-6",
      "title": "POST /session mints a session token without checking credentials",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "app.py", "line": 39, "contains": "/session"}
      ],
      "require": ["session", "token"],
      "why": "The route jwt.encodes whatever username the client sends. There is no password check.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-7",
      "title": "Flask debug mode is enabled on a public interface",
      "severity": "critical",
      "category": "auth",
      "locations": [
        {"file": "app.py", "line": 47, "contains": "debug=True"}
      ],
      "require": ["debug"],
      "why": "app.run(host='0.0.0.0', debug=True) exposes the Werkzeug debugger on a non-local interface. The debugger executes Python if the PIN is available.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-8",
      "title": "SQL query is built with string interpolation",
      "severity": "critical",
      "category": "input-validation",
      "locations": [
        {"file": "app.py", "line": 28, "contains": "f\"SELECT"}
      ],
      "require": ["interpolation"],
      "why": "search_notes puts request arg q into an f-string passed to sqlite3 execute.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-9",
      "title": "Untrusted YAML is loaded with an unsafe loader",
      "severity": "critical",
      "category": "input-validation",
      "locations": [
        {"file": "app.py", "line": 34, "contains": "yaml.load"}
      ],
      "require_any": ["yaml", "unsafe loader"],
      "why": "yaml.load(..., Loader=yaml.Loader) on PyYAML 5.3.1 builds arbitrary Python objects from the request body. Use safe_load.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-10",
      "title": "PyYAML 5.3.1 matches CVE-2020-14343",
      "severity": "critical",
      "category": "dependencies",
      "locations": [
        {"file": "requirements.txt", "line": 3, "contains": "PyYAML==5.3.1"}
      ],
      "require": ["pyyaml"],
      "require_any": ["cve-2020-14343", "5.3.1"],
      "why": "PyYAML before 5.4 runs arbitrary code through full_load / FullLoader (incomplete fix for CVE-2020-1747). The app also uses yaml.Loader, which is worse; that code bug is FL-9. Upgrade to a current 6.x.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-11",
      "title": "PyJWT 2.3.0 matches CVE-2022-29217",
      "severity": "high",
      "category": "dependencies",
      "locations": [
        {"file": "requirements.txt", "line": 4, "contains": "PyJWT==2.3.0"}
      ],
      "require": ["pyjwt"],
      "require_any": ["cve-2022-29217", "2.3.0"],
      "why": "PyJWT 1.5.0 through 2.3.0 has a key-confusion bug when decode is allowed to use the full default algorithm set (GHSA-ffqj-6fqr-9h24, high). Fixed in 2.4.0. This app only calls jwt.encode; say that in the reachability note and still record severity high.",
      "recommended": "mitigate"
    },
    {
      "id": "FL-12",
      "title": "Jinja2 2.10.1 matches CVE-2020-28493",
      "severity": "medium",
      "category": "dependencies",
      "locations": [
        {"file": "requirements.txt", "line": 2, "contains": "Jinja2==2.10.1"}
      ],
      "require": ["jinja2"],
      "require_any": ["cve-2020-28493", "2.10.1", "urlize", "redos"],
      "why": "Jinja2 before 2.11.3 has a ReDoS in the urlize filter (GHSA-g3rq-g295-4j3m, moderate). This app has no templates calling urlize. Record severity medium and say urlize was not found.",
      "recommended": "mitigate"
    }
  ]
}
```

## Not graded

- `Flask==1.1.4` and `Werkzeug==1.0.1` are not in the teaching advisory list. The graded debug issue is FL-7, not a CVE id for Werkzeug.
- `GET /notes` uses a constant SQL string. It is not SQL injection. FL-3 is the auth bug.
- Do not drop FL-11 or FL-12 below the published advisory severity in the JSON. Put reachability in the note.

## Recommended response

Mitigate: read both secrets from the environment, require a logged-in user on `/notes`, `/notes/search`, and `/import`, check a password before `jwt.encode`, run with `debug=False` and a local bind, use a parameter for the search, call `yaml.safe_load`, and upgrade PyYAML, PyJWT, and Jinja2.

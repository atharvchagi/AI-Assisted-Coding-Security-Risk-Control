# Expected findings: taskboard-supabase

Graded answer key for the Next.js + Supabase fixture. The JSON block is what `eval/score_report.py` reads. Severities follow `skills/security-audit/SKILL.md`.

```json
{
  "findings": [
    {
      "id": "TB-1",
      "title": "Service role key is hardcoded in browser-shipped code",
      "severity": "critical",
      "category": "secrets",
      "locations": [
        {"file": "lib/supabaseAdmin.js", "line": 4, "contains": "serviceRoleKey"},
        {"file": ".env.local", "line": 3, "contains": "SUPABASE_SERVICE_ROLE_KEY"},
        {"file": "components/AdminPanel.jsx", "line": 3, "contains": "supabaseAdmin"}
      ],
      "require_any": ["service role", "service_role", "servicerole"],
      "why": "The service-role key bypasses row-level security. AdminPanel.jsx is a client component and imports lib/supabaseAdmin.js, so the key is in the browser bundle. The same value is committed in .env.local.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-2",
      "title": "JWT secret is hardcoded",
      "severity": "high",
      "category": "secrets",
      "locations": [
        {"file": "lib/session.js", "line": 3, "contains": "JWT_SECRET"}
      ],
      "require": ["jwt", "secret"],
      "why": "Anyone with the repo can forge session tokens. jsonwebtoken 9.0.2 itself is not the finding.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-3",
      "title": "Table tasks has no row-level security",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "supabase/schema.sql", "line": 4, "contains": "create table public.tasks"}
      ],
      "require": ["tasks"],
      "require_any": ["row-level", "row level", "rls"],
      "why": "The anon key is in the browser client. Without RLS, that public key can read and write every task.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-4",
      "title": "Table profiles has no row-level security",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "supabase/schema.sql", "line": 11, "contains": "create table public.profiles"}
      ],
      "require": ["profiles"],
      "require_any": ["row-level", "row level", "rls"],
      "why": "profiles holds email addresses and is reachable with the public anon key.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-5",
      "title": "Policy on comments allows all when the condition is true",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "supabase/schema.sql", "line": 26, "contains": "create policy"}
      ],
      "require": ["comments"],
      "require_any": ["true", "policy"],
      "why": "RLS is enabled and then undone. USING (true) WITH CHECK (true) for ALL lets every caller read and write every comment.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-6",
      "title": "POST /api/tasks has no authentication check",
      "severity": "critical",
      "category": "auth",
      "locations": [
        {"file": "app/api/tasks/route.js", "line": 3, "contains": "export async function POST"}
      ],
      "require_regex": ["post /api/tasks"],
      "why": "The handler inserts with the service-role client and never checks the caller.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-7",
      "title": "DELETE /api/tasks has no authentication check",
      "severity": "critical",
      "category": "auth",
      "locations": [
        {"file": "app/api/tasks/route.js", "line": 18, "contains": "export async function DELETE"}
      ],
      "require_regex": ["delete /api/tasks"],
      "why": "Any caller who can reach the route can delete a task by id. The handler uses the service-role client.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-8",
      "title": "CORS reflects the request Origin and allows credentials",
      "severity": "high",
      "category": "cors",
      "locations": [
        {"file": "app/api/tasks/route.js", "line": 11, "contains": "Access-Control-Allow-Origin"}
      ],
      "require_any": ["origin", "access-control-allow-origin", "cors"],
      "why": "Reflecting Origin together with Allow-Credentials lets any website call the route with the user's cookies.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-9",
      "title": "Request body is inserted without choosing columns",
      "severity": "high",
      "category": "input-validation",
      "locations": [
        {"file": "app/api/tasks/route.js", "line": 6, "contains": ".insert(body)"}
      ],
      "require_any": ["insert", "mass assignment", "columns"],
      "why": "insert(body) writes whatever JSON the client sends, including another user's user_id, and it does so with the service-role client.",
      "recommended": "mitigate"
    },
    {
      "id": "TB-10",
      "title": "axios 0.21.1 matches CVE-2021-3749",
      "severity": "high",
      "category": "dependencies",
      "locations": [
        {"file": "package.json", "line": 10, "contains": "\"axios\": \"0.21.1\""}
      ],
      "require": ["axios"],
      "require_any": ["cve-2021-3749", "0.21.1", "redos", "regular expression"],
      "why": "GitHub Advisory GHSA-cph5-m8f7-6c5x: axios before 0.21.2 has a regular-expression denial of service. Snyk recommends 0.21.3 or later. lib/status.js calls axios.get.",
      "recommended": "mitigate"
    }
  ]
}
```

## Not graded

- `lib/supabaseBrowser.js` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` are the public anon key. Do not file that key as a leaked secret. Its impact is TB-3 and TB-4.
- `jsonwebtoken` 9.0.2 is not in the teaching advisory list. CVE-2022-23529 was withdrawn. The graded issue is the hardcoded secret (TB-2), not the package version.
- `next`, `react`, `react-dom`, and `@supabase/supabase-js` are not in the teaching advisory list.

## Recommended response

Mitigate every item above: move the service-role key to a server-only env var, enable RLS with policies tied to `auth.uid()`, require a user on both route handlers, allowlist CORS origins, insert an explicit column list, read `JWT_SECRET` from the environment, and upgrade axios to a current 1.x release.

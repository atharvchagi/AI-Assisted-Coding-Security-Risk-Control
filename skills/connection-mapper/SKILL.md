---
name: connection-mapper
description: Map a project's connections before a security audit. Use when asked what a codebase talks to, or as stage 1 of security-audit. Lists HTTP endpoints, database access, auth flows, third-party SDKs, environment variables, dependency manifests, and security-rules files.
---

# Connection mapper

Read the project. Produce a connection map the other checks can walk. Do not rate severity here. Do not propose fixes here.

From a checkout of this suite:

```bash
python3 skills/scripts/map_connections.py <project-root>
```

Review the JSON. The script misses dynamic routes and anything built by string concatenation. Open the files it names and add what it skipped.

## What to list

### Endpoints

Record method, path, file, and line.

- Express and similar: `app.get(`, `app.post(`, `router.put(`, `router.delete(`, `router.patch(`. Include the handler name when the route points at one (`app.post('/orders', createOrder)`).
- Flask: `@app.route("/path", methods=["POST"])` and the function under it. Blueprints count.
- FastAPI: `@app.get`, `@router.post`.
- Next.js App Router: `app/api/**/route.js` exports `GET`, `POST`, `PUT`, `PATCH`, `DELETE`. The path is the directory under `app/`.
- Next.js Pages Router: `pages/api/**`.
- Firebase: `functions.https.onCall` and `functions.https.onRequest`. The export name is the function name.

Search:

```bash
rg -n -g '!node_modules' -g '!.git' -e 'app\.(get|post|put|patch|delete)\(' -e 'router\.(get|post|put|patch|delete)\(' -e '@app\.route' -e '@router\.(get|post|put|patch|delete)' -e 'export async function (GET|POST|PUT|PATCH|DELETE)' -e 'functions\.https\.on(Call|Request)'
```

### Database access

- `supabase.from('table')`, `.rpc(`
- `firestore().collection('name')`, Firebase `collection(`
- `mongoose.model`, `prisma.`, `pool.query`, `sqlite3`, `db.execute`
- SQL files: `create table`

```bash
rg -n -g '!node_modules' -e '\.from\(' -e '\.collection\(' -e 'pool\.query' -e 'db\.execute' -e 'create table' -e 'mongoose\.model'
```

### Auth flows

Note where auth is implemented, not only where it is missing. The missing-auth decision is the `auth-checks` skill.

- `requireAuth`, `login_required`, `passport`, `jwt.verify`, `supabase.auth`, `context.auth`, `req.user`
- Middleware files that exist but are never passed to `app.use` or to a route. Record them as "defined, not mounted."

### Third-party SDKs

Imports and requires of supabase, firebase, stripe, twilio, openai, aws-sdk, `pg`, prisma, lodash, axios, PyYAML, PyJWT.

### Environment variables

- `process.env.NAME`, `process.env['NAME']`, `os.environ`, `os.getenv`
- `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` (these are compiled into the browser)
- Files whose names start with `.env`, including `.env.local`

```bash
rg -n -g '!node_modules' -e 'process\.env' -e 'os\.environ' -e 'os\.getenv' -e 'NEXT_PUBLIC_' -e 'VITE_' -e 'REACT_APP_'
```

### Dependencies

- `package.json` dependencies and devDependencies
- `requirements.txt`, `Pipfile`, `pyproject.toml`
- `go.mod`, `Gemfile`, `composer.json`

### Rules files

- `supabase/**/*.sql`, migrations, `ENABLE ROW LEVEL SECURITY`
- `firestore.rules`, `storage.rules`, `database.rules.json`, `firebase.json`

## Output

Return a markdown list or the script's JSON, with one entry per connection:

```text
endpoint   POST /orders     server.js:13     handler createOrder in routes/orders.js
database   table tasks      supabase/schema.sql:4
database   supabase.from    components/TaskList.jsx
env        SUPABASE_SERVICE_ROLE_KEY   .env.local:3
sdk        @supabase/supabase-js        package.json
rules      firestore.rules
dependency lodash 4.17.15   package.json
```

Hand this map to the assess skills. Every endpoint and every table in the map must show up in the assess notes as checked, filed, or explicitly public.

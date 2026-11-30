---
name: auth-checks
description: Check that each sensitive endpoint verifies the caller. Use during a security-audit or when asked about missing auth, unprotected routes, IDOR, admin routes, or a debug server. Uses the connection map and rates routes that mutate data or return other users' records with no check.
---

# Auth checks

Walk every endpoint from the connection map. For each one, open the handler (not only the line that registers the route) and decide whether it checks who is calling.

From a checkout of this suite:

```bash
python3 skills/scripts/check_auth.py <project-root>
```

The script treats `GET /`, `GET /health`, `GET /healthz`, `GET /products`, and `GET /status` as public. It does not follow every named handler across files. If a route is `app.post('/orders', createOrder)`, open `createOrder`. A middleware file that is never mounted is evidence, not a separate finding.

## What counts as a check

The handler, or middleware actually mounted on that route, must do one of these before it touches data:

- Read and verify `Authorization`, then reject a missing or bad token (`jwt.verify`, `supabase.auth.getUser`, `context.auth`, `req.user` set by real middleware).
- Compare the resource owner to the caller (`auth.uid() == user_id`, `req.params.userId === req.user.id`).
- Flask: `@login_required` or an equivalent abort when the session is empty.

These do **not** count:

- A function named `requireAdmin` that no route passes in.
- `jwt.encode` / `jwt.sign` by themselves. Issuing a token is not a check. If the route issues a token without checking a password, file it.
- A comment that says TODO.
- CORS headers.

## What to file

File one finding per method and path. Title it `METHOD /path has no authentication check`, or `METHOD /path mints a session token without checking credentials` when it signs a token for a user-supplied name.

| Route | Severity |
| --- | --- |
| Unauthenticated admin or delete, or a handler that writes through a service-role / admin SDK client | critical |
| Unauthenticated read or write of a specific user's data (`/orders/:userId`, notes, guests, tasks) | high |
| Mints a session for any username with no password check | high |
| `Flask` `app.run(..., debug=True)` bound to `0.0.0.0` | critical |
| `debug=True` on localhost only | high |
| Public catalog `GET` with no user data | do not file |

Object-level gaps: if the handler checks that some user is logged in but then loads `req.params.id` without comparing it to that user, file **high** (IDOR).

Firebase callables must read `context.auth` (or `request.auth` on the 2nd-gen API) before using `admin.firestore()`. An HTTP function must check its own credential. The admin SDK bypasses security rules, so a missing check is **critical** when the function deletes or overwrites data and **high** when it only returns other users' records.

## Search

Use the map first. To find handlers the map may have missed:

```bash
rg -n -g '!node_modules' -e 'app\.(get|post|put|patch|delete)\(' -e '@app\.route' -e 'export async function (GET|POST|PUT|PATCH|DELETE)' -e 'functions\.https\.on(Call|Request)' -e 'debug\s*=\s*True'
```

## Output

```text
category: auth
severity: critical|high
title: METHOD /path has no authentication check
locations: [{file, line}]   # route registration and the handler, if they differ
evidence: the route line or the first line of the handler
```

Recommend Mitigate: require the caller and compare owner ids on the server. Do not recommend Accept for an unauthenticated delete. Avoid means deleting the endpoint.

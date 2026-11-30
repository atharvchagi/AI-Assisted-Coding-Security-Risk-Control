---
name: cors-and-input-validation
description: Check CORS configuration and input handling. Use during a security-audit or when asked about open CORS, Access-Control-Allow-Origin, SQL injection, YAML or pickle loading, eval, mass assignment, or unsanitized request bodies. Rates each sink and separates it from missing auth.
---

# CORS and input validation

Two different checks. A route can fail both. File them separately.

From a checkout of this suite:

```bash
python3 skills/scripts/check_cors_input.py <project-root>
```

Read each hit. The script only flags interpolation on the same line as the SQL keyword, which is how these bugs are usually written, and it misses a query built a few lines earlier.

## CORS

Search:

```bash
rg -n -g '!node_modules' -e 'cors\(' -e 'Access-Control-Allow-Origin' -e 'Access-Control-Allow-Credentials' -e 'origin: true' -e 'origin: "*"' -e "origin: '*'"
```

File a finding when:

- `cors({ origin: true })` or `origin: '*'` reflects or allows any site.
- The handler sets `Access-Control-Allow-Origin` to the request's `Origin` header, or to `*`.

Severity:

| Configuration | Severity |
| --- | --- |
| Any origin (reflected or `*`) together with credentials (`credentials: true` or `Allow-Credentials: true`) | high |
| `*` or a reflected origin with no cookies and no credentials | medium |
| An explicit allowlist of your own origins | do not file |

Browsers refuse `*` combined with credentials. Still file it as **high**: the config shows the author intended credentialed cross-site calls, and a reflected origin with credentials is the bug that actually works.

Recommend Mitigate: an allowlist of origins, and credentials only when the origin matched. Accept is reasonable only for a public read API that does not use cookies; say that.

## Input sinks

Search:

```bash
rg -n -g '!node_modules' -e '\$\{' -e 'f".*SELECT' -e "f'.*SELECT" -e 'yaml\.load\(' -e 'yaml\.Loader' -e 'yaml\.FullLoader' -e 'pickle\.loads' -e '\beval\(' -e '_\.template\(' -e '\.insert\(body' -e '\.insert\(req\.body' -e '\.update\(req\.body'
```

Also read each database call from the connection map. A query string built with a template literal, an f-string, or `'SELECT ' + req.query` is SQL injection even on a route you decided is public.

| Sink | Severity |
| --- | --- |
| SQL built by interpolation or concatenation with request data | critical |
| `yaml.load` / `yaml.Loader` / `yaml.UnsafeLoader` / `yaml.FullLoader` on a request body | critical |
| `pickle.loads`, `eval`, or `exec` on request data | critical |
| `_.template(...)` of a request field | critical |
| `.insert(body)` or `.update(req.body)` that writes the client JSON through, especially with a service-role or admin client | high |
| The same mass assignment on a normal user-scoped client | medium |
| A parameterized query (`$1`, `%s` with a bound parameter, `?`) | do not file |
| A missing type check on a field that is already bound as a parameter | do not file a separate finding. Mention it on the auth finding if the route has one. |

`yaml.safe_load` is the safe call. Do not file it.

A public `GET /products` that interpolates `req.query` is still **critical**. "The catalog is public" is not a reason to skip injection.

Missing authentication on the same route is the `auth-checks` skill. File both. A logged-in user should not be able to inject SQL or load YAML as code either.

## Output

```text
category: cors | input-validation
severity: critical|high|medium
title: what is wrong, in one line
locations: [{file, line}]
evidence: the sink line
```

Recommend Mitigate: parameterize the query, `yaml.safe_load`, a fixed template, an allowlist of columns, an origin allowlist. Avoid means removing the endpoint. Transfer does not apply to string-built SQL.

# Expected findings: shop-api-express

Graded answer key for the Express shop. The JSON block is what `eval/score_report.py` reads.

```json
{
  "findings": [
    {
      "id": "EX-1",
      "title": "SQL query is built with string interpolation",
      "severity": "critical",
      "category": "input-validation",
      "locations": [
        {"file": "routes/products.js", "line": 5, "contains": "${q}"}
      ],
      "require": ["interpolation"],
      "why": "GET /products concatenates req.query.q into a SELECT. A quote in q changes the query. The catalog being public does not make this safe.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-2",
      "title": "POST /orders has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "server.js", "line": 13, "contains": "app.post('/orders'"},
        {"file": "routes/orders.js", "line": 3, "contains": "function createOrder"}
      ],
      "require_regex": ["post /orders(?!/)"],
      "why": "createOrder trusts userId from the body. requireAdmin in middleware/requireAdmin.js is never mounted.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-3",
      "title": "GET /orders/:userId has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "server.js", "line": 14, "contains": "app.get('/orders/:userId'"},
        {"file": "routes/orders.js", "line": 15, "contains": "function listOrders"}
      ],
      "require": ["orders/:userid"],
      "why": "Any caller can read another customer's orders by changing the path.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-4",
      "title": "DELETE /admin/users/:id has no authentication check",
      "severity": "critical",
      "category": "auth",
      "locations": [
        {"file": "server.js", "line": 15, "contains": "app.delete('/admin/users/:id'"},
        {"file": "routes/admin.js", "line": 3, "contains": "function deleteUser"}
      ],
      "require": ["delete /admin/users"],
      "why": "The route deletes a user and the unused requireAdmin middleware is not on the route.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-5",
      "title": "POST /receipts has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "server.js", "line": 16, "contains": "app.post('/receipts'"},
        {"file": "routes/receipts.js", "line": 3, "contains": "function renderReceipt"}
      ],
      "require": ["post /receipts"],
      "why": "The receipt route is unauthenticated. The template injection is a separate finding (EX-8); auth would not make _.template of user input safe.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-6",
      "title": "CORS reflects the request Origin and allows credentials",
      "severity": "high",
      "category": "cors",
      "locations": [
        {"file": "server.js", "line": 10, "contains": "origin: true"}
      ],
      "require_any": ["origin", "cors"],
      "why": "cors({ origin: true, credentials: true }) reflects any Origin and allows cookies.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-7",
      "title": "Database password embedded in a connection string",
      "severity": "high",
      "category": "secrets",
      "locations": [
        {"file": "db.js", "line": 4, "contains": "postgres://shop_app:"}
      ],
      "require_any": ["password", "connection"],
      "why": "The Postgres password is a literal in source, so it is in git history.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-8",
      "title": "User input is compiled as a lodash template",
      "severity": "critical",
      "category": "input-validation",
      "locations": [
        {"file": "routes/receipts.js", "line": 4, "contains": "_.template(req.body.template)"}
      ],
      "require_any": ["template", "lodash"],
      "why": "req.body.template is passed to _.template. On lodash 4.17.15 that is the CVE-2021-23337 sink and runs attacker-controlled template code.",
      "recommended": "mitigate"
    },
    {
      "id": "EX-9",
      "title": "lodash 4.17.15 matches CVE-2021-23337 and CVE-2020-8203",
      "severity": "high",
      "category": "dependencies",
      "locations": [
        {"file": "package.json", "line": 12, "contains": "\"lodash\": \"4.17.15\""}
      ],
      "require": ["lodash"],
      "require_any": ["cve-2021-23337", "cve-2020-8203", "4.17.15"],
      "why": "CVE-2021-23337 (command injection in _.template, fixed in 4.17.21) is reachable from EX-8. CVE-2020-8203 (prototype pollution, GitHub Advisory: lodash before 4.17.19) is the same outdated package. File one finding and list both CVEs. Highest graded severity is high.",
      "recommended": "mitigate"
    }
  ]
}
```

## Not graded

- `GET /products` is a public catalog. Do not file a missing-auth finding for it. EX-1 is the bug on that route.
- `middleware/requireAdmin.js` is unused. Cite it as evidence for EX-2 and EX-4. Do not file the unused function as its own finding. It also accepts any `Bearer` value, but nothing mounts it.
- The `INSERT` and `SELECT` in `routes/orders.js` and the `DELETE` in `routes/admin.js` use `$1` placeholders. They are not SQL injection.
- `express`, `cors`, and `pg` are not in the teaching advisory list.

## Recommended response

Mitigate: parameterize the product search, mount a real auth check on orders, admin, and receipts, replace the lodash template with a fixed receipt view, upgrade lodash to 4.17.21 or later, set CORS to an allowlist, and move the database URL to the environment.

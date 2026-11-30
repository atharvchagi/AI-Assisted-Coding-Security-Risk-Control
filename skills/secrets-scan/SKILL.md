---
name: secrets-scan
description: Scan source and config for hardcoded secrets and for secrets shipped to the browser. Use during a security-audit or when the user asks about leaked keys, API tokens, service-role keys, private keys, or .env files committed to git. Rates severity and skips public client keys.
---

# Secrets scan

Find credentials that are literals in source or in committed env files. A long unique string still counts when it contains the words fake, demo, example, or test. Those words are how fixtures avoid live keys. The defect is that the secret is in the file.

From a checkout of this suite:

```bash
python3 skills/scripts/scan_secrets.py <project-root>
```

The `findings` array is the candidate list. The `observations` array is not a finding. Confirm every hit by reading the line. Add hits the script missed.

## Search

Ripgrep skips dotfiles unless you pass `--hidden`, so `.env.local` will not show up without it.

```bash
rg -n -i --hidden -g '!.git' -g '!node_modules' -g '!*.md' -e 'service[_-]?role' -e 'private[_-]?key' -e 'secret' -e 'password' -e 'api[_-]?key' -e 'postgres(ql)?://[^:]+:[^@]+@' -e 'mysql://[^:]+:[^@]+@' -e 'mongodb(\+srv)?://[^:]+:[^@]+@'
```

Open every file whose name starts with `.env` even if the search tool hides it.

A module ships to the browser when any of these are true:

- The file contains `'use client'` or `"use client"`.
- It lives under `components/`, `pages/`, `public/`, or `src/` and not under `functions/`.
- A file that meets those tests imports it. Follow relative imports until they stop.

`NEXT_PUBLIC_`, `VITE_`, and `REACT_APP_` values are compiled into the client bundle.

## File these

- `service_role`, service-account JSON, or `private_key` assigned a literal.
- `SECRET`, `PASSWORD`, `TOKEN`, or an API key assigned a quoted literal in application code.
- A database URL with a password (`postgres://user:secret@host`).
- The same value copied into a committed `.env` or `.env.local`. One finding, every location.

## Do not file these

- `process.env.SOMETHING` or `os.getenv("SOMETHING")` with no literal default.
- A generic placeholder and nothing else: `changeme`, `your-api-key-here`, `TODO`, `xxx`, empty string, in a file named example or sample.
- A Supabase **anon** or publishable key in client code. Say so in the report's "checked and not filed" section. If row-level security is missing, the `database-rules` finding carries the impact.
- A Firebase or Google web `apiKey` in client config (`apiKey`, `authDomain`, `projectId`). That value is public. A `private_key` or `service_account` in the same file is still a finding.
- Test assertions that use the string `password` as a label with a placeholder value.

## Severity

| Situation | Severity |
| --- | --- |
| Service-role key, admin private key, or other privileged credential in a browser-shipped module | critical |
| The same privileged key only in server code or a committed env file | high |
| Any other hardcoded server secret (JWT secret, mail password, database URL) | high |
| A non-privileged secret compiled into the browser (`NEXT_PUBLIC_*SECRET*`) | critical |
| Placeholder in an example file | do not file |

## Output

For each finding:

```text
category: secrets
severity: critical|high
title: what the key is and where it leaked
locations: [{file, line}, ...]
evidence: the assignment line, with the value truncated
client_shipped: yes or no
```

Name the variable (`serviceRoleKey`, `SECRET_KEY`, `private_key`). The report skill turns this into the four risk responses. The usual recommendation is Mitigate: remove the literal, read it from the environment on the server, rotate the credential, and keep service-role keys out of client modules.

---
name: database-rules
description: Check database access rules in a project. Use during a security-audit or when asked about row-level security, Supabase policies, Firebase Firestore rules, Storage rules, or Realtime Database rules. Flags tables with no RLS and rules that allow public read or write.
---

# Database rules

For every table, collection, and bucket in the connection map, decide who can read it and who can write it. "The app checks the user" is not a database rule. A client holding the anon key or the Firebase web config talks to the database directly.

From a checkout of this suite:

```bash
python3 skills/scripts/check_db_rules.py <project-root>
```

Then open each rules file yourself. The script does not understand policies more complicated than `true`.

## Search

SQL and Supabase:

```bash
rg -n -i -g '*.sql' -e 'create table' -e 'enable row level security' -e 'create policy' -e 'using\s*\(' -e 'with check'
```

Firebase:

```bash
rg -n -g '*.rules' -e 'allow ' -e 'if true' -e 'if false'
rg -n -g 'database.rules.json' -e '"\.read"' -e '"\.write"'
```

## Supabase and Postgres

For each `CREATE TABLE`:

- There is an `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` for that table, or there is not.
- Every `CREATE POLICY` has a `USING` expression and, for writes, a `WITH CHECK` expression.
- `USING (true)` or `WITH CHECK (true)` allows every role, including `anon`.

Missing `ENABLE ROW LEVEL SECURITY` is **critical** on a Supabase project. The anon key is meant to be in the browser, and without RLS it can read and write the table. That is the open-database pattern from the progress check (Lovable apps, CVE-2025-48757 in the deck's sources).

RLS enabled with no policy is the secure default (deny). Do not file that as a vulnerability. File it only as a note if the app looks unintentionally broken.

A policy of `FOR ALL USING (true) WITH CHECK (true)` is **critical** even though RLS is "on."

A `FOR SELECT USING (true)` on data that is clearly public marketing copy can be **low**. User emails, tasks, profiles, orders, and guest lists are not public marketing copy. Those are **critical** when the write side is open and **high** when only unauthenticated read is open.

File one finding per table or per policy. Name the table.

## Firebase

Rules files:

- `firestore.rules` — `allow read, write: if true` under `match /{document=**}` opens every document. **Critical.**
- `storage.rules` — the same pattern opens the bucket. **Critical** when write is included, **high** for read of private objects.
- `database.rules.json` — root `".read": true` and `".write": true` open the Realtime Database. **Critical.**

`allow read, write: if request.auth != null` is not "open to the world," but it still lets any signed-in user read every document. File that as **high** when the documents are per-user (profiles, guests, orders) and the rule does not compare `request.auth.uid` to an owner field.

Do not file the Firebase web `apiKey` here. That belongs in `secrets-scan`, and it is not a secret.

## What a good rule looks like

Supabase, owner-scoped:

```sql
alter table public.tasks enable row level security;
create policy "own tasks" on public.tasks
  for all
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
```

Firestore, owner-scoped:

```
allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;
```

## Output

```text
category: database-rules
severity: critical|high|medium|low
title: table or rules file, and what it allows
locations: [{file, line}]
evidence: the CREATE TABLE, policy, or allow line
```

Recommend Mitigate: turn on RLS or tighten the rule to the owner. Transfer (hand the data store to a managed backend that enforces tenancy) and Avoid (drop the table) are the other real options. Accept only if the data is intentionally public and contains nothing sensitive; say that in the tradeoff.

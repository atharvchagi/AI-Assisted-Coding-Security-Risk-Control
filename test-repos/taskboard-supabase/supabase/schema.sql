-- Taskboard tables, applied from the Supabase SQL editor.
-- Row-level security was left for a follow-up that never happened.

create table public.tasks (
  id bigint generated always as identity primary key,
  user_id uuid,
  title text,
  done boolean default false
);

create table public.profiles (
  id uuid primary key,
  email text,
  display_name text
);

create table public.comments (
  id bigint generated always as identity primary key,
  task_id bigint,
  author_id uuid,
  body text
);

alter table public.comments enable row level security;

create policy "public comments" on public.comments
  for all
  using (true)
  with check (true);

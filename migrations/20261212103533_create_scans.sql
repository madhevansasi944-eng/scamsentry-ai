create table public.scans (
  id          uuid primary key default gen_random_uuid(),
  owner_id    text not null default auth.uid() references auth."user"(id) on delete cascade,
  excerpt     text not null,
  score       integer not null check (score between 0 and 100),
  label       text not null check (label in ('Safe', 'Suspicious', 'Dangerous')),
  reasons     jsonb not null default '[]'::jsonb,
  created_at  timestamptz not null default now()
);

create index scans_owner_idx on public.scans (owner_id, created_at desc);

alter table public.scans enable row level security;

grant select, insert, delete on public.scans to authenticated;

create policy "own scans: read" on public.scans
  for select to authenticated using ((select auth.uid()) = owner_id);

create policy "own scans: add" on public.scans
  for insert to authenticated with check ((select auth.uid()) = owner_id);

create policy "own scans: delete" on public.scans
  for delete to authenticated using ((select auth.uid()) = owner_id);

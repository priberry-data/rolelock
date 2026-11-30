-- A notes app with nothing privileged: no role, plan or approval column, no secret key. Rolelock's CLEAR fixture.
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  body text not null default ''
);
alter table public.notes enable row level security;
create policy own_notes on public.notes for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

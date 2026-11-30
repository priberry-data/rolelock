-- Fake demo app: a coffee-shop loyalty card. Every person and number here is made up.

create table public.members (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null default '',
  points integer not null default 0,
  tier text not null default 'bronze' check (tier in ('bronze', 'silver', 'gold')),
  is_staff boolean not null default false
);

create table public.rewards (
  id bigint generated always as identity primary key,
  title text not null,
  cost_points integer not null
);

create table public.visits (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.members (id),
  visited_at timestamptz not null default now()
);

-- Rolelock knows this shape: a loop over the public tables that only turns Row Level Security on.
do $$
declare
  r record;
begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
  end loop;
end
$$;

create policy "Members read their own card"
  on public.members for select
  to authenticated
  using (id = auth.uid());

create policy "Members update their own card"
  on public.members for update
  to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

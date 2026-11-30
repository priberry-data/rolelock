-- Admins are whoever has role = 'admin' in profiles. Users can set that column themselves (see the first migration).

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

create table public.appointments (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles (id),
  doctor_name text not null,
  starts_at timestamptz not null,
  notes text,
  status text not null default 'booked'
);

alter table public.appointments enable row level security;

create policy "Patients see their own appointments"
  on public.appointments for select
  to authenticated
  using (patient_id = auth.uid());

create policy "Patients book for themselves"
  on public.appointments for insert
  to authenticated
  with check (patient_id = auth.uid());

create policy "Admins see every appointment"
  on public.appointments for select
  to authenticated
  using (public.is_admin());

create policy "Admins change any appointment"
  on public.appointments for update
  to authenticated
  using (public.is_admin())
  with check (public.is_admin());

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles (id),
  amount_cents integer not null check (amount_cents > 0),
  status text not null default 'paid',
  created_at timestamptz not null default now()
);

alter table public.orders enable row level security;

create policy "Patients see their own orders"
  on public.orders for select
  to authenticated
  using (patient_id = auth.uid());

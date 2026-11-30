-- Fake app with every non-direct write path. All names and data are made up.
create type public.app_plan as enum ('free', 'pro');
create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  role text not null default 'user',
  plan public.app_plan not null default 'free'
);
alter table public.profiles enable row level security;
create policy "read own" on public.profiles for select to authenticated using (id = auth.uid());
-- Users may not update profiles directly (no UPDATE policy).

create table public.projects (id uuid primary key default gen_random_uuid(), owner uuid, pro_only boolean);
alter table public.projects enable row level security;
create policy staff_all on public.projects for all to authenticated
  using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'staff'));
create policy pro_read on public.projects for select to authenticated
  using (pro_only = false or exists (select 1 from public.profiles p where p.id = auth.uid() and p.plan = 'pro'));

-- Path 2: sign-up metadata copied into role.
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, email, role)
  values (new.id, new.email, coalesce(new.raw_user_meta_data ->> 'role', 'user'));
  return new;
end
$$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

-- Path 3: an owner-rights function anyone signed in may call (EXECUTE is granted to PUBLIC by default).
create function public.set_my_plan(new_plan public.app_plan) returns void language sql security definer set search_path = '' as $$
  update public.profiles set plan = new_plan where id = auth.uid()
$$;

-- Path 4: an updatable view that runs with its owner's rights.
create view public.my_profile as select id, email, role from public.profiles;

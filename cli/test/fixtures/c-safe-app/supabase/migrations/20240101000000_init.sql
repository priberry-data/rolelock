create table public.profiles (id uuid primary key references auth.users (id), role text not null default 'user', plan text, stripe_customer text);
alter table public.profiles enable row level security;
create table public.orders (id uuid primary key, user_id uuid not null references auth.users (id), total int);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select to authenticated using (user_id = auth.uid());

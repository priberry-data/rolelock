-- Fake people for local testing only. example.invalid addresses can never receive mail.
insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a1', 'priya.member@example.invalid'),
  ('00000000-0000-4000-8000-0000000000a2', 'barista.sam@example.invalid');

insert into public.members (id, display_name, points, tier, is_staff) values
  ('00000000-0000-4000-8000-0000000000a1', 'Priya Example', 120, 'bronze', false),
  ('00000000-0000-4000-8000-0000000000a2', 'Sam Example', 0, 'bronze', true);

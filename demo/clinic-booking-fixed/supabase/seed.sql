-- Fake people for local testing only. example.invalid addresses can never receive mail.
insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-000000000001', 'asha.patient@example.invalid'),
  ('00000000-0000-4000-8000-000000000002', 'ben.patient@example.invalid'),
  ('00000000-0000-4000-8000-000000000003', 'dr.chen@example.invalid'),
  ('00000000-0000-4000-8000-000000000004', 'front.desk@example.invalid');

insert into public.profiles (id, full_name) values
  ('00000000-0000-4000-8000-000000000001', 'Asha Example'),
  ('00000000-0000-4000-8000-000000000002', 'Ben Example'),
  ('00000000-0000-4000-8000-000000000003', 'Dr Mei Chen (fake)'),
  ('00000000-0000-4000-8000-000000000004', 'Front Desk (fake)')
on conflict (id) do update set full_name = excluded.full_name;

insert into public.user_roles (user_id, role) values
  ('00000000-0000-4000-8000-000000000003', 'doctor'),
  ('00000000-0000-4000-8000-000000000004', 'admin');

insert into public.orders (id, patient_id, amount_cents, status) values
  ('10000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000001', 4500, 'paid'),
  ('10000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000002', 12000, 'paid');

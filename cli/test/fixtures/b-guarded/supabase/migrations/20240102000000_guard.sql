-- Fake guard (PRD US-2): raises when role is set or changed by anyone but the service role.
create function public.guard_role() returns trigger language plpgsql as $$
begin
  if auth.role() = 'service_role' then
    return new;
  end if;
  if new.role is distinct from old.role then
    raise exception 'role can only be changed by the service role';
  end if;
  return new;
end
$$;
create trigger guard_role before insert or update on public.profiles for each row execute function public.guard_role();

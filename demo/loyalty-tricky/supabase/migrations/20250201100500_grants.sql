-- The tricky part: a grant built from text at run time.
-- This loop lets signed-in users update every column of members except id. That includes points, tier and
-- is_staff, so any member could make themselves staff. But which columns it opens is only known when the
-- migration runs, so a file scan can't read it. Rolelock says NOT CHECKED here instead of guessing.
do $$
declare
  col text;
begin
  for col in
    select column_name from information_schema.columns
    where table_schema = 'public' and table_name = 'members' and column_name <> 'id'
  loop
    execute format('grant update (%I) on public.members to authenticated', col);
  end loop;
end
$$;

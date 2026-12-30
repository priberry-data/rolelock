// A table made in the Supabase dashboard is in no migration. The advice has to say that, not "rewrite the statement".
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj } from "./helpers.mjs";
import { hintFor, render } from "../src/io/output.mjs";

for (const [name, sql] of Object.entries({
  policy: 'create policy "p" on public.made_by_hand for select using (true);',
  alter: "alter table public.made_by_hand add column role text;",
  trigger: "create function public.f() returns trigger language plpgsql as $$ begin return new; end $$; create trigger t before update on public.made_by_hand for each row execute function public.f();",
  grant: "grant update on public.made_by_hand to authenticated;",
})) {
  test(`a ${name} on a table no migration creates: not checked, and the advice names the dashboard`, async () => {
    const r = await scanObj({ "supabase/migrations/20260101000000_a.sql": sql });
    assert.equal(r.verdict, "NOT CHECKED");
    const n = r.notChecked.find((x) => /unknown-relation/.test(x.detail));
    assert.match(hintFor(n), /Supabase dashboard/);
    assert.match(render(r), /made in the Supabase dashboard/);
    assert.doesNotMatch(render(r), /replace the statement with plain CREATE/);
  });
}

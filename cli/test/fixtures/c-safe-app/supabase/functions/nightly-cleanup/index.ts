import { admin } from "../_shared/admin.ts";

Deno.serve(async (req) => {
  if (req.headers.get("x-cron-secret") !== Deno.env.get("CRON_SECRET")) return new Response("no", { status: 401 });
  const { olderThan } = await req.json();
  await admin.from("orders").delete().eq("id", olderThan);
  return new Response("ok");
});

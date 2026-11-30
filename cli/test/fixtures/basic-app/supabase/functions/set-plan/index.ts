import { admin } from "../_shared/admin.ts";

Deno.serve(async (req) => {
  const { userId, plan } = await req.json();
  await admin.from("profiles").update({ plan }).eq("id", userId);
  return new Response("ok");
});

import { admin } from "../_shared/admin.ts";
import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const user = await requireUser(req);
  const { orderId } = await req.json();
  const { data } = await admin.from("orders").select("*").eq("id", orderId).eq("user_id", user.id).single();
  return Response.json(data);
});

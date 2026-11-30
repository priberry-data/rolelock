import { admin } from "../_shared/admin.ts";

Deno.serve(async (req) => {
  const token = req.headers.get("Authorization")!.replace("Bearer ", "");
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("sign in", { status: 401 });
  const { userId, orderId } = await req.json();
  if (userId !== user.id) return new Response("forbidden", { status: 403 });
  const { data } = await admin.from("orders").select("*").eq("id", orderId).single();
  return Response.json(data);
});

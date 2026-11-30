import { admin } from "../_shared/admin.ts";

Deno.serve(async (req) => {
  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (!user) return new Response("sign in", { status: 401 });
  const { data: profile } = await admin.from("profiles").select("role").eq("id", user.id).single();
  if (profile?.role !== "admin") return new Response("forbidden", { status: 403 });
  const { targetId } = await req.json();
  const { data } = await admin.from("orders").select("*").eq("user_id", targetId);
  return Response.json(data);
});

// Fake demo: asks for a refund on one of the caller's own orders.
// Fixed: it finds out who is calling from their sign-in token, stops with 401 if that fails, and only touches an
// order whose patient_id is the caller's own id, in the same query.
import { createClient } from "npm:@supabase/supabase-js@2";

const url = Deno.env.get("SUPABASE_URL")!;
const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });

  const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("Sign in first", { status: 401 });

  const asCaller = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: authHeader } },
  });
  const { data: auth, error: authError } = await asCaller.auth.getUser();
  if (authError || !auth.user) return new Response("Sign in first", { status: 401 });

  const { orderId } = await req.json();
  if (typeof orderId !== "string") return new Response("orderId is required", { status: 400 });

  const { data, error } = await admin
    .from("orders")
    .update({ status: "refund_requested" })
    .eq("id", orderId)
    .eq("patient_id", auth.user.id)
    .select()
    .single();

  if (error) return new Response("No such order", { status: 404 });
  return Response.json({ requested: data.id });
});

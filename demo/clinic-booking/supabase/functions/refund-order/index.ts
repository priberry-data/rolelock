// Fake demo: refunds a clinic order.
// The hole: it uses the secret key, which skips every database rule, and refunds whatever orderId the request sends.
// It never checks that the order belongs to the person calling.
import { createClient } from "npm:@supabase/supabase-js@2";

const admin = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });

  const { orderId } = await req.json();
  if (typeof orderId !== "string") return new Response("orderId is required", { status: 400 });

  const { data, error } = await admin
    .from("orders")
    .update({ status: "refunded" })
    .eq("id", orderId)
    .select()
    .single();

  if (error) return new Response("Refund failed", { status: 500 });
  return Response.json({ refunded: data.id });
});

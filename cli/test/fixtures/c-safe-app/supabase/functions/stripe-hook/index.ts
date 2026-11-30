import Stripe from "npm:stripe@14";
import { admin } from "../_shared/admin.ts";

const stripe = new Stripe(Deno.env.get("STRIPE_API_KEY")!);

Deno.serve(async (req) => {
  const raw = await req.text();
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(raw, req.headers.get("stripe-signature")!, Deno.env.get("STRIPE_WEBHOOK_SECRET")!);
  } catch {
    return new Response("bad signature", { status: 400 });
  }
  await admin.from("profiles").update({ plan: "pro" }).eq("stripe_customer", event.data.object.customer);
  return new Response("ok");
});

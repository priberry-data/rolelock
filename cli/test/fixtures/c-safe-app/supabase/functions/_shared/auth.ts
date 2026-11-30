import { admin } from "./admin.ts";

// Throws when there is no signed-in caller, so callers never get a user back without one.
export async function requireUser(req: Request) {
  const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
  const { data: { user }, error } = await admin.auth.getUser(token);
  if (error || !user) throw new Error("not signed in");
  return user;
}

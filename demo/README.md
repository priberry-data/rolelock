# Rolelock demo apps

Three small, made-up Supabase projects. Every person, email and number in them is fake: emails use
`example.invalid`, which can never receive mail, and no file holds a key. Nothing here is a real app.

Run all three and see an HTML report (needs Docker), from `products/rolelock`:

```bash
docker compose up
```

Then open http://127.0.0.1:8088/. Or scan one at a time without Docker:

```bash
npx rolelock@0.1.0 demo/clinic-booking
```

## What the report shows

The report shows what your copy of Rolelock actually returns; it never shows a made-up verdict. Checks B and C
will keep improving. If a check is switched off in your build, every app also lists "This check isn't built yet"
and ends NOT CHECKED: Rolelock never says CLEAR for a check it hasn't run.

What holds whether or not the checks are on, tested in `cli/test/demo.test.mjs`:
- `clinic-booking` and `clinic-booking-fixed` are read completely. The only "not checked" items they can have are
  checks that are switched off.
- `clinic-booking` is never CLEAR, and `clinic-booking-fixed` is never BLOCKED.
- `loyalty-tricky` is NOT CHECKED because of its grant loop, and only because of it.

## 1. `clinic-booking`: two holes

A clinic booking site. Patients book appointments; admins see and change every appointment.

- **B, a user can raise their own role.** `profiles.role` decides who is an admin. The policy "Users can update
  their own profile" lets a signed-in user update every column of their own row, and Supabase's default grants
  give them table-level UPDATE. So anyone who signs up can set their own `role` to `admin`. The `is_admin()`
  function trusts that column, and the appointment policies trust `is_admin()`.
  Files: `supabase/migrations/20250110090000_profiles.sql`, `20250110090500_appointments.sql`.
- **C, the secret key with an id from the request.** The edge function `refund-order` builds a client with
  `SUPABASE_SERVICE_ROLE_KEY`, reads `orderId` from the request body, and marks that order refunded. It never
  checks who is calling, so anyone who can call it can refund anyone's order.
  File: `supabase/functions/refund-order/index.ts`.

**What it is built to show, with both checks on:** FINDINGS, with a B finding on `public.profiles.role` and a C
finding on `orderId` in `refund-order`, each with a fix prompt. Not BLOCKED: no rule blocks until it is measured.

## 2. `clinic-booking-fixed`: the same app, fixed

- Roles moved out of `profiles` into `user_roles`, Supabase's recommended design. Signed-in users can read their own
  roles but can't write the table: insert, update and delete are revoked, and there is no write policy.
  `is_admin()` now reads `user_roles`.
- The edge function is now `request-refund`. It gets the caller from their sign-in token, returns 401 if that
  fails, and filters the update with `.eq("patient_id", auth.user.id)` in the same query. It still uses the secret
  key, but only for a row the caller owns.

**What it is built to show, with both checks on:** NOTHING FOUND, "no hole found in 3 places that could have one" (the edge function and the two `user_roles` columns),
with the edge function's secret-key call on the review list as cleared (the caller's own id and an owner filter),
and the guards and revokes the result depends on.

## 3. `loyalty-tricky`: a migration no file scan can read

A coffee-shop loyalty card. Members have `points`, a `tier` and an `is_staff` flag.

- The first migration turns Row Level Security on with a loop over the public tables. Rolelock knows that shape
  and reads it.
- The second migration grants UPDATE on every column of `members` except `id`, in a loop over
  `information_schema.columns`, using `EXECUTE format(...)`. That includes `points`, `tier` and `is_staff`, so any
  member could make themselves staff. But which columns it opens is only known when the migration runs.

**Always, whatever the checks find:** NOT CHECKED, naming `supabase/migrations/20250201100500_grants.sql`, line 13. Rolelock refuses to guess
what dynamic SQL does. Once the checks are on it may also list findings for the columns it can read, and the
verdict stays NOT CHECKED. The fix is to write the grants as plain statements, and to give users UPDATE only on
the columns they may change (revoking table-level UPDATE first).

## Seed data

Each app has a `supabase/seed.sql` with fake users at `example.invalid`. Rolelock reads `seed.sql` as a separate
view: it may add findings there, but a revoke or guard that exists only in `seed.sql` never clears one, because
the seed runs only on your local database.

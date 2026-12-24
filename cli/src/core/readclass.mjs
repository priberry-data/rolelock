// Couldn't read vs couldn't prove (decision 27, round 11, 30 Nov 2026). docs/CONTRACT.md §9
// holds the same table with the reason for each borderline entry; keep the two in step (test/ledger-r11.test.mjs).
//
//   unread    part of the project couldn't be read: a file or statement that didn't parse, a file or folder that
//             wasn't opened, migrations whose order can't be known, an import or import map that can't be resolved,
//             code outside the project (a remote library holding the client, a remote token verifier), SQL whose text
//             is only known when it runs (EXECUTE, a driver call), a relation the files never create, a check that
//             didn't run, a budget or depth cut. A hole could sit in code Rolelock never enumerated, so the verdict is
//             NOT CHECKED (exit 2).
//   unproven  the code was read and the place is known (a file and line Rolelock lists), but Rolelock couldn't prove
//             the value or shape safe: an unproven value at a privileged write or a secret-key call, the key handed to
//             code it doesn't model, a client kept in a Map or called through bind. The place goes on the NOTHING FOUND
//             review list (exit 0), never on NOT CHECKED.
//
// Anything not named here is unread: a new cause can only move a verdict toward NOT CHECKED, never toward exit 0.

// Edge-function reading limits (fa.partial reasons, reported as edge-function-partial[<reason>]) that are "unproven".
export const UNPROVEN_EDGE = new Set([
  "sink-value-unproven", // the id at a secret-key call comes from a value Rolelock can't prove (the call is listed)
  "privileged-escape", // the secret key handed to code Rolelock doesn't model, in code it read (the hand-off is listed)
  "callback-value-not-followed", // a value from a callback's parameter whose caller Rolelock can't follow
  "value-built-by-property-writes", // an object filled by nested writes or Object.assign
  "this-value-not-followed", // a value read from `this`
  "value-from-context-store", // a value a middleware stored under a name Rolelock can't resolve
  "dynamic-property-on-client", // client[name] with a computed name
  "db-call-shape-unfollowed", // a client kept in a Map / WeakRef / array, or called through bind, call or apply
  "client-not-followed", // a database-shaped call whose client Rolelock couldn't follow to its key (the call is listed)
  "client-stored-in-object", // a privileged client written into an object property
  "query-built-in-steps", // a query handle carried across statements
  "secret-key-request-unclassified", // a request with the secret key to a target Rolelock can't name (the call is listed)
  "storage-call-not-read", // a storage method Rolelock doesn't know on a privileged client
]);

// SQL details under function-body-unread / unknown-effect / call-edge-unfollowed / rule-partial that are "unproven".
const UNPROVEN_SQL_DETAIL = new Set([
  "trigger-sets-column", // a trigger sets the column from a value Rolelock can't follow (the trigger is listed)
  "write-through-view", // a function writes a privileged column through an updatable view
  "owner-is-api-role", // ALTER ... OWNER TO an API role: read, effect not modelled
  "relation-change-on-privileged-table", // ATTACH PARTITION / INHERIT on a table with a privileged column
  "arguments", // a call whose arguments don't match the callee's signature
  "variadic", // a call to a VARIADIC function
]);

// Top-level causes that are always "unproven".
const UNPROVEN_CAUSE = new Set([
  "privileged-write-value-unproven",
  "user-writable-column", // users can set a role, plan or approval that nothing in supabase/ gates on (the column is listed)
]);
// Causes whose detail decides (the detail's first word, or the part after "<name>: ").
const BY_DETAIL = new Set(["edge-function-partial", "function-body-unread", "unknown-effect", "call-edge-unfollowed", "rule-partial"]);

const detailCode = (d) => {
  const s = String(d ?? "");
  const tail = s.lastIndexOf(": ") >= 0 ? s.slice(s.lastIndexOf(": ") + 2) : s;
  return [s, s.split(" ")[0], tail.split(" ")[0]];
};

// readClass(entry or {cause, detail}) -> "unread" | "unproven"
export function readClass(n) {
  const cause = String(n?.cause ?? "");
  if (UNPROVEN_CAUSE.has(cause)) return "unproven";
  if (!BY_DETAIL.has(cause)) return "unread";
  const codes = detailCode(n?.detail);
  if (cause === "edge-function-partial") return codes.some((c) => UNPROVEN_EDGE.has(c)) ? "unproven" : "unread";
  return codes.some((c) => UNPROVEN_SQL_DETAIL.has(c)) ? "unproven" : "unread";
}

// The class of a ledger disposition's cause (d.k), for a touch point's row.
export function dispositionClass(d) {
  if (!d || d.d !== "not-checked") return null;
  if (UNPROVEN_EDGE.has(d.k) || UNPROVEN_CAUSE.has(d.k)) return "unproven";
  if (d.k === "call-edge-unfollowed" || d.k === "unknown-effect" || d.k === "function-body-unread") return readClass({ cause: d.k, detail: d.detail });
  return "unread";
}

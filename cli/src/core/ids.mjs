// Finding ids (ARCHITECTURE A.6, PRD §6): a hash of the rule, the object (table, column or function), the tainted
// field or column, and the sink's position within its function (an ordinal, never a line number, so unrelated
// edits above it don't change the id). An ignore line stops matching as soon as any part changes. Since Hunt round 2
// (H2-13, H2-14) Check B's field names the write path (direct with its operations, sign-up trigger, owner-rights
// function, view, edge function, owner-rights trigger) and Check C's sink names the call (operation and target), so
// an ignore line written for one path or call doesn't hide a different one on the same column or ordinal. Since the
// ledger re-check (30 Nov 2026, verifier r2 v13/v14) the sink part also carries the hole's reach: B's API roles and
// open policies (own-row, any-row, partly pinned), C's filter and write columns and caller, so an ignore line
// written for a narrower hole stops matching once it widens. Never source text: unrelated edits keep the id.
import { sha256Hex } from "./util.mjs";

export const ID_PATTERN = /^rolelock:[a-z]{1,8}:[0-9a-f]{16}$/;

// parts: { object, field?, sink? } (strings or numbers chosen by the rule), or an array of strings/numbers.
export function findingId(check, ruleId, parts = {}) {
  const list = Array.isArray(parts) ? parts.map((x) => String(x ?? "")) : [String(parts?.object ?? ""), String(parts?.field ?? ""), String(parts?.sink ?? "")];
  const payload = JSON.stringify(["rolelock/1", ruleId, ...list]);
  return `rolelock:${check}:${sha256Hex(payload).slice(0, 16)}`;
}

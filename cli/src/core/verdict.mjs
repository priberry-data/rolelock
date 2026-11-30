// The five verdicts (decision 27, 30 Nov 2026; docs/CONTRACT.md). Rolelock is a finder, not a certifier.
//   BLOCKED        any unignored finding at or above the fail-on severity (default high) AND likely or confirmed  -> exit 1
//   NOT CHECKED    otherwise, if part of the project couldn't be read (readclass.mjs "unread")                    -> exit 2
//   FINDINGS       otherwise, at least one unignored finding at any confidence                                     -> exit 0
//   NOTHING FOUND  otherwise, if there is at least one privileged touch point: no hole found in them; they are
//                  listed as a review list (read but unproven places included)                                     -> exit 0
//   CLEAR          zero findings, zero privileged touch points, everything read: nothing privileged to check       -> exit 0
// BLOCKED > NOT CHECKED > FINDINGS > NOTHING FOUND > CLEAR.
import { CONFIDENCES, SEVERITIES, confRank, sevRank } from "./util.mjs";

export const EXIT = Object.freeze({ CLEAR: 0, "NOTHING FOUND": 0, FINDINGS: 0, BLOCKED: 1, "NOT CHECKED": 2 });
const BLOCKING_CONFIDENCE = new Set(["likely", "confirmed"]);

export function isBlocking(f, failOn = "high") {
  return sevRank(f.severity) >= sevRank(failOn) && BLOCKING_CONFIDENCE.has(f.confidence);
}

export function decideVerdict({ findings, notChecked, touchPointCount = 0, failOn = "high" }) {
  if (!SEVERITIES.includes(failOn)) throw new Error(`fail-on must be one of ${SEVERITIES.join(", ")}`);
  const blocking = findings.filter((f) => isBlocking(f, failOn));
  const n = (k, word) => `${k} ${word}${k === 1 ? "" : "s"}`;
  if (blocking.length) return { verdict: "BLOCKED", exitCode: 1, headline: `BLOCKED: ${n(blocking.length, "finding")} block`, blocking };
  // NOT CHECKED must never hide findings (ROOT-CAUSE 4.3, 30 Nov 2026): the headline counts them, and the text output
  // lists them before the unread parts. The exit code is unchanged.
  if (notChecked.length) {
    const parts = n(notChecked.length, "part");
    return { verdict: "NOT CHECKED", exitCode: 2, headline: findings.length ? `NOT CHECKED (${n(findings.length, "finding")} to review, ${parts} unread)` : `NOT CHECKED (${parts} unread)`, blocking };
  }
  if (findings.length) return { verdict: "FINDINGS", exitCode: 0, headline: `FINDINGS: ${n(findings.length, "finding")} to review; none block yet`, blocking };
  if (touchPointCount > 0) return { verdict: "NOTHING FOUND", exitCode: 0, headline: `NOTHING FOUND: no hole found in ${n(touchPointCount, "place")} that could have one; review them`, blocking };
  return { verdict: "CLEAR", exitCode: 0, headline: "CLEAR: nothing privileged to check in the files read", blocking };
}

// Outside signals (replay, Security Advisor, Greenlit --mine, any AI step) may only add or raise (A.6, SR-10).
// merge(existing, incoming) returns a finding whose severity and confidence are each the higher of the two.
// There is no code path that lowers, removes or clears.
export function raiseOnly(existing, incoming) {
  if (!existing) return incoming ?? null;
  if (!incoming) return existing;
  const sev = sevRank(incoming.severity) > sevRank(existing.severity) ? incoming.severity : existing.severity;
  const conf = confRank(incoming.confidence) > confRank(existing.confidence) ? incoming.confidence : existing.confidence;
  return { ...existing, severity: sev, confidence: conf, notes: [...(existing.notes ?? []), ...(incoming.notes ?? [])] };
}

export function mergeSignals(findings, signals) {
  const byId = new Map(findings.map((f) => [f.id, f]));
  for (const s of signals ?? []) {
    if (!s || typeof s.id !== "string") continue;
    const cur = byId.get(s.id);
    // Only known severities/confidences may raise; anything else ("resolved", "ignored", "not real") is ignored.
    const incoming = { severity: SEVERITIES.includes(s.severity) ? s.severity : "low", confidence: CONFIDENCES.includes(s.confidence) ? s.confidence : "possible", notes: [] };
    if (cur) byId.set(s.id, raiseOnly(cur, incoming));
  }
  return [...byId.values()];
}

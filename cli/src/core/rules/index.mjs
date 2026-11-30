// Rule registry. Order matters: B runs first (over every model view), then C, which reads B's candidates
// through ctx.bFindings for "C via B". Each rule owns its file, its shapes and its prompt text.
import * as b from "./b-self-promotion.mjs";
import * as c from "./c-secret-request-id.mjs";

export const RULES = Object.freeze([b, c]);

export function shapeFor(rule, shape) {
  const s = rule.shapes && Object.hasOwn(rule.shapes, shape) ? rule.shapes[shape] : null;
  return s ?? null;
}

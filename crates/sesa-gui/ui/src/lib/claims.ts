// Claim constraints of workload grants (mirror of sesa-core::oidc; the daemon validates).
import type { ClaimConstraint, OidcCaller } from './types';

/** Claims proposed as constraints, in this order, only if the token carries them. */
export const PROPOSED_CLAIMS = ['project_path', 'ref_protected', 'environment'];

/** Longest grant of a workload when `[oidc] max_grant` is not known (the default). */
export const WORKLOAD_MAX_SECS = 30 * 86400;

/** `(claim, value)` rows for the approval: the issuer's display claims that are present. */
export function displayRows(o: OidcCaller): [string, string][] {
  return o.display.filter((k) => k in o.claims).map((k) => [k, o.claims[k]]);
}

/** One editable row of the constraint editor. */
export interface ClaimRow {
  claim: string;
  pattern: string;
  on: boolean;
}

/** Proposed constraints pre-checked, then the other displayed claims unchecked. A literal `*` becomes `?`. */
export function initClaimRows(o: OidcCaller): ClaimRow[] {
  const rows: ClaimRow[] = [];
  for (const k of PROPOSED_CLAIMS) {
    const v = o.claims[k];
    if (v) rows.push({ claim: k, pattern: v.replace(/\*/g, '?'), on: true });
  }
  for (const [k, v] of displayRows(o)) {
    if (!rows.some((r) => r.claim === k) && v) rows.push({ claim: k, pattern: v.replace(/\*/g, '?'), on: false });
  }
  return rows;
}

const NAME = /^[A-Za-z0-9_.:-]{1,64}$/;

/** Problems of the checked rows (empty = fine). */
export function claimProblems(rows: ClaimRow[]): string[] {
  const out: string[] = [];
  const on = rows.filter((r) => r.on);
  if (on.length === 0) out.push('select at least one constraint');
  for (const r of on) {
    if (!NAME.test(r.claim.trim())) out.push(`invalid claim name "${r.claim}"`);
    if (r.pattern.trim() === '') out.push(`${r.claim}: the pattern is empty`);
  }
  return out;
}

/** `claim=pattern` strings of the checked rows (the form the daemon accepts). */
export function claimStrings(rows: ClaimRow[]): string[] {
  return rows.filter((r) => r.on).map((r) => `${r.claim.trim()}=${r.pattern.trim()}`);
}

/** Text of constraints, as the `claims:` line of the mirror and the CLI: `a=b; c=d`. */
export function constraintsText(c: ClaimConstraint[] | undefined): string {
  return (c ?? []).map((x) => `${x.claim}=${x.pattern}`).join('; ');
}

/** Parses whitespace-separated `claim=pattern` entries; `null` if one is malformed. */
export function parseConstraints(text: string): ClaimConstraint[] | null {
  const out: ClaimConstraint[] = [];
  for (const e of text.split(/\s+/).filter(Boolean)) {
    const i = e.indexOf('=');
    if (i <= 0 || i === e.length - 1 || !NAME.test(e.slice(0, i))) return null;
    out.push({ claim: e.slice(0, i), pattern: e.slice(i + 1) });
  }
  return out;
}

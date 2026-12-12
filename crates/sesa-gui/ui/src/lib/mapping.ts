// Mapping editor model: each available field is a row that can be included or not and whose
// target (environment variable) name can be edited. The Rust side validates and builds the
// canonical mapping string (`mapping_build`).
import type { MapEntry } from './types';

export interface Row {
  selector: string;
  target: string;
  included: boolean;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function validTarget(t: string): boolean {
  return ENV_NAME.test(t.trim());
}

/**
 * Rows for all selectable fields. Fields in `requested` are included with the requested
 * target; the others are unchecked with the suggested target. Requested selectors that are
 * not among the item's fields (e.g. `*` or unknown item) are kept as included rows.
 */
export function initRows(selectors: string[], requested: MapEntry[], suggested: MapEntry[]): Row[] {
  const req = new Map(requested.map((e) => [e.selector, e.target]));
  const sug = new Map(suggested.map((e) => [e.selector, e.target]));
  const rows: Row[] = selectors.map((selector) => ({
    selector,
    target: req.get(selector) ?? sug.get(selector) ?? '',
    included: req.has(selector),
  }));
  for (const e of requested) {
    if (!selectors.includes(e.selector)) rows.push({ selector: e.selector, target: e.target, included: true });
  }
  return rows;
}

export function toggle(rows: Row[], selector: string): Row[] {
  return rows.map((r) => (r.selector === selector ? { ...r, included: !r.included } : r));
}

/** Assigns a field to a fixed target (`''` = not used); the target moves away from another field. */
export function assignTarget(rows: Row[], selector: string, target: string): Row[] {
  return rows.map((r) => {
    if (r.selector === selector) return { ...r, target: target === '' ? r.target : target, included: target !== '' };
    return target !== '' && r.included && r.target === target ? { ...r, included: false } : r;
  });
}

export function rename(rows: Row[], selector: string, target: string): Row[] {
  return rows.map((r) => (r.selector === selector ? { ...r, target } : r));
}

/** Per-row problems for included rows (invalid or duplicate target names). */
export function problems(rows: Row[]): Map<string, string> {
  const out = new Map<string, string>();
  const seen = new Map<string, string>();
  for (const r of rows.filter((x) => x.included)) {
    const t = r.target.trim();
    if (!validTarget(t)) {
      out.set(r.selector, 'Use letters, digits and underscore; do not start with a digit');
    } else if (seen.has(t)) {
      out.set(r.selector, `Target "${t}" is already used`);
    } else {
      seen.set(t, r.selector);
    }
  }
  return out;
}

/** Included rows as entries (trimmed targets). */
export function toEntries(rows: Row[]): MapEntry[] {
  return rows.filter((r) => r.included).map((r) => ({ target: r.target.trim(), selector: r.selector }));
}

/** True if the editor result differs from what the agent requested. */
export function isEdited(rows: Row[], requested: MapEntry[]): boolean {
  const cur = toEntries(rows);
  if (cur.length !== requested.length) return true;
  return cur.some((e) => !requested.some((q) => q.selector === e.selector && q.target === e.target));
}

/** Human-readable `TARGET <- selector` list (names only). */
export function describe(entries: MapEntry[]): string {
  return entries.map((e) => `${e.target} ← ${e.selector}`).join(', ');
}

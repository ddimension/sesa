// Mapping builder of the field picker: target rows (environment variable names) that fields are
// assigned to by click or drag and drop. The Rust side validates and builds the canonical
// mapping (`mapping_build`); this model gives immediate feedback.
import type { MapEntry } from './types';

export interface Target {
  /** Stable row id. */
  id: number;
  name: string;
  /** Assigned field selector, or `null` for an empty row. */
  selector: string | null;
}

export interface Builder {
  rows: Target[];
  next: number;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function validName(name: string): boolean {
  return ENV_NAME.test(name.trim());
}

export function emptyBuilder(): Builder {
  return { rows: [], next: 1 };
}

export function fromEntries(entries: MapEntry[]): Builder {
  return { rows: entries.map((e, i) => ({ id: i + 1, name: e.target, selector: e.selector })), next: entries.length + 1 };
}

/** Suggested target name for `selector` (from `mapping_suggest`), made unique among the rows. */
export function suggestName(b: Builder, selector: string, suggested: MapEntry[]): string {
  const base = suggested.find((s) => s.selector === selector)?.target || selector.replace(/[^A-Za-z0-9_]/g, '_').toUpperCase();
  const taken = new Set(b.rows.map((r) => r.name.trim()));
  let name = /^[A-Za-z_]/.test(base) ? base : `_${base}`;
  for (let i = 2; taken.has(name); i++) name = `${base}_${i}`;
  return name;
}

/** Click on a field: add a new row for it (or do nothing if it is already mapped). */
export function addField(b: Builder, selector: string, suggested: MapEntry[]): Builder {
  if (b.rows.some((r) => r.selector === selector)) return b;
  const row: Target = { id: b.next, name: suggestName(b, selector, suggested), selector };
  return { rows: [...b.rows, row], next: b.next + 1 };
}

/** Adds an empty row (target name to be filled, field dropped on it later). */
export function addEmptyRow(b: Builder, name = ''): Builder {
  return { rows: [...b.rows, { id: b.next, name, selector: null }], next: b.next + 1 };
}

/**
 * Drop of a field on a row. The row keeps its name unless it is empty or still carries the
 * suggestion of its previous field. A field is mapped once: it moves from its old row.
 */
export function assign(b: Builder, rowId: number, selector: string, suggested: MapEntry[]): Builder {
  const target = b.rows.find((r) => r.id === rowId);
  if (!target) return b;
  const sugName = (s: string | null) => (s ? suggested.find((x) => x.selector === s)?.target : undefined);
  const keepName = target.name.trim() !== '' && target.name !== sugName(target.selector);
  const rows = b.rows
    .map((r) => (r.id !== rowId && r.selector === selector ? { ...r, selector: null } : r))
    .map((r) =>
      r.id === rowId ? { ...r, selector, name: keepName ? r.name : sugName(selector) ?? r.name } : r,
    );
  return { ...b, rows };
}

export function rename(b: Builder, rowId: number, name: string): Builder {
  return { ...b, rows: b.rows.map((r) => (r.id === rowId ? { ...r, name } : r)) };
}

export function removeRow(b: Builder, rowId: number): Builder {
  return { ...b, rows: b.rows.filter((r) => r.id !== rowId) };
}

/** Problems per row id (invalid or duplicate names, unassigned rows). */
export function problems(b: Builder): Map<number, string> {
  const out = new Map<number, string>();
  const seen = new Set<string>();
  for (const r of b.rows) {
    const n = r.name.trim();
    if (!validName(n)) out.set(r.id, 'Use letters, digits and underscore; do not start with a digit');
    else if (seen.has(n)) out.set(r.id, `Target "${n}" is already used`);
    else if (r.selector === null) out.set(r.id, 'Drop a field on this row');
    seen.add(n);
  }
  return out;
}

export function isValid(b: Builder): boolean {
  return b.rows.length > 0 && problems(b).size === 0;
}

export function toEntries(b: Builder): MapEntry[] {
  return b.rows.filter((r) => r.selector !== null).map((r) => ({ target: r.name.trim(), selector: r.selector as string }));
}

/** `TARGET=selector,...` preview (the daemon-side canonical form comes from `mapping_build`). */
export function previewMap(b: Builder): string {
  return toEntries(b).map((e) => `${e.target}=${e.selector}`).join(', ');
}

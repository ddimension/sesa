// Settings editor (G1, ADR 0025): pure logic behind the form that is rendered from the schema of
// config.toml (`Api.settingsSchema`). Components keep the state; everything that can be tested
// without a DOM lives here.
import type { Api } from './api';
import { formatSecs, parseSecs } from './duration';
import type { ApplyOutcome, EnumOption, FieldError, PendingConfig, SettingChange, SettingSchema, SettingsSchema, SettingsSnapshot } from './types';

/** Desired effective values of the edited keys (a key is present once it was edited). */
export type Edits = Record<string, unknown>;

/** What the user typed in text-like controls (kept until the edit is saved or discarded). */
export type Raw = Record<string, string>;

export function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
}

/** `policy.max_grant_secs` -> `Max grant`. */
export function labelOf(spec: SettingSchema): string {
  // keys below a sub-table (`review.llm.model`) keep the sub-table in the label
  const parts = spec.key.split('.');
  const last = (parts.length > 2 ? parts.slice(1) : parts.slice(-1)).join(' ');
  const words = last.replace(/_secs$/, '').replace(/_/g, ' ').replace(/^llm\b/, 'LLM').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function plural(n: number, unit: string): string {
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

/** Value as shown in the input of a text-like control. */
export function formatValue(spec: SettingSchema, v: unknown): string {
  if (v === null || v === undefined) return '';
  const k = spec.kind;
  switch (k.type) {
    case 'secs':
      return typeof v === 'number' ? (v === 0 && k.zero ? k.zero : formatSecs(v)) : String(v);
    case 'string_list':
    case 'path_list':
      return Array.isArray(v) ? v.join('\n') : '';
    case 'int':
      return String(v);
    default:
      return typeof v === 'string' ? v : JSON.stringify(v);
  }
}

/** Placeholder of an empty input: the default (or what an unset value means). */
export function defaultText(spec: SettingSchema): string {
  const d = spec.default;
  if (d === null || d === undefined) return spec.null_label ?? 'not set';
  if (Array.isArray(d)) return d.length === 0 ? 'none' : d.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(', ');
  if (typeof d === 'boolean') return d ? 'on' : 'off';
  if (spec.kind.type === 'int' && spec.unit) return `${d} ${spec.unit}`;
  return formatValue(spec, d);
}

export type Parsed = { ok: true; value: unknown } | { ok: false; error: string };

const bounds = (lo: number, hi: number, f: (n: number) => string) => `must be between ${f(lo)} and ${f(hi)}`;

/** Checks an already typed value like the backend does (type, range, options). `null` = fine. */
export function checkValue(spec: SettingSchema, v: unknown): string | null {
  if (v === null || v === undefined) return null;
  const k = spec.kind;
  switch (k.type) {
    case 'bool':
      return typeof v === 'boolean' ? null : 'expected on or off';
    case 'int':
    case 'secs': {
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) return 'expected a whole number';
      if (v < k.min || v > k.max) return k.type === 'secs' ? bounds(k.min, k.max, formatSecs) : bounds(k.min, k.max, String);
      return null;
    }
    case 'duration': {
      if (typeof v !== 'string') return 'expected a duration like 10m';
      if (k.allow_once && v.trim() === 'once') return null;
      // zero switches a setting with `min: 0` off
      const n = k.min === 0 && /^\s*0[smh]?\s*$/.test(v) ? 0 : parseSecs(v);
      if (n === null) return `not a duration (use <n>[smhd], ${k.allow_once ? 'once or ' : ''}${formatSecs(k.min)} to ${formatSecs(k.max)})`;
      return n < k.min || n > k.max ? `must be ${k.allow_once ? 'once or ' : ''}${formatSecs(k.min)} to ${formatSecs(k.max)}` : null;
    }
    case 'enum':
      return typeof v === 'string' && k.options.some((o) => o.value === v) ? null : `must be one of: ${k.options.map((o) => o.value).join(', ')}`;
    case 'enum_list': {
      if (!Array.isArray(v)) return 'expected a list';
      const bad = v.find((x) => !k.options.some((o) => o.value === x));
      return bad === undefined ? null : `\`${String(bad)}\` is not one of: ${k.options.map((o) => o.value).join(', ')}`;
    }
    case 'path':
      return typeof v === 'string' && v.startsWith('/') ? null : 'must be an absolute path';
    case 'text':
      return typeof v === 'string' && v.trim() !== '' ? null : 'must not be empty';
    case 'string_list':
      return Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim() !== '') ? null : 'entries must not be empty';
    case 'path_list':
      return Array.isArray(v) && v.every((x) => typeof x === 'string' && x.startsWith('/')) ? null : 'every path must be absolute';
    case 'tables': {
      if (!Array.isArray(v)) return 'expected a list of entries';
      for (const [i, row] of v.entries()) {
        for (const f of k.fields) {
          const x = (row as Record<string, unknown>)[f.key];
          if (f.required && (typeof x !== 'string' || x.trim() === '')) return `entry ${i + 1}: ${f.label.toLowerCase()} is required`;
        }
      }
      return null;
    }
  }
}

/** Parses what the user typed into the value of a setting; empty text means the default. */
export function parseInput(spec: SettingSchema, text: string): Parsed {
  const t = text.trim();
  const k = spec.kind;
  const done = (value: unknown): Parsed => {
    const e = checkValue(spec, value);
    return e ? { ok: false, error: e } : { ok: true, value };
  };
  if (k.type === 'string_list' || k.type === 'path_list') {
    const items = text.split('\n').map((x) => x.trim()).filter((x) => x !== '');
    return done(items);
  }
  if (t === '') return { ok: true, value: spec.default };
  switch (k.type) {
    case 'int':
      return /^\d+$/.test(t) ? done(Number(t)) : { ok: false, error: 'expected a whole number' };
    case 'secs': {
      if (k.zero && t === k.zero) return done(0);
      if (/^\d+$/.test(t)) return done(Number(t));
      const n = parseSecs(t);
      return n === null ? { ok: false, error: 'expected seconds or a duration like 10m' } : done(n);
    }
    case 'duration':
      return done(t);
    default:
      return done(t);
  }
}

export function currentValue(spec: SettingSchema, snap: SettingsSnapshot, edits: Edits): unknown {
  if (spec.key in edits) return edits[spec.key];
  return spec.key in snap.values ? snap.values[spec.key] : spec.default;
}

/** True if the file sets the key explicitly (after the pending edits). */
export function isSet(spec: SettingSchema, snap: SettingsSnapshot, edits: Edits): boolean {
  if (spec.key in edits) return !deepEqual(edits[spec.key], spec.default);
  return snap.set.includes(spec.key);
}

/** The changes to send: keys whose desired value differs from the stored one. A value equal to the default removes the key. */
export function buildChanges(schema: SettingsSchema, snap: SettingsSnapshot, edits: Edits): SettingChange[] {
  const out: SettingChange[] = [];
  for (const spec of schema.settings) {
    if (!(spec.key in edits)) continue;
    const want = edits[spec.key];
    if (deepEqual(want, snap.values[spec.key])) continue;
    out.push({ key: spec.key, value: deepEqual(want, spec.default) ? null : want });
  }
  return out;
}

export interface FieldView {
  spec: SettingSchema;
  key: string;
  label: string;
  help: string;
  control: 'bool' | 'select' | 'text' | 'order' | 'lines' | 'tables';
  value: unknown;
  /** Text of the input (text-like controls). */
  text: string;
  placeholder: string;
  options: EnumOption[];
  isSet: boolean;
  modified: boolean;
  /** Shows a "reset to default" action. */
  canReset: boolean;
  guarded: boolean;
  /** Why the field cannot be edited, or `null`. */
  readOnly: string | null;
  restart: boolean;
  unit: string | null;
  error: string | null;
}

export function controlOf(spec: SettingSchema): FieldView['control'] {
  switch (spec.kind.type) {
    case 'bool':
      return 'bool';
    case 'enum':
      return 'select';
    case 'enum_list':
      return 'order';
    case 'string_list':
    case 'path_list':
      return 'lines';
    case 'tables':
      return 'tables';
    default:
      return 'text';
  }
}

export function readOnlyReason(spec: SettingSchema, snap: SettingsSnapshot): string | null {
  if (snap.read_only_source) return `Read-only here: edit it on ${snap.read_only_source} itself.`;
  if (spec.relay_only && !snap.relay_mode) return 'Belongs to remote hosts that run sesad --relay; edit it there.';
  return null;
}

export function fieldView(spec: SettingSchema, snap: SettingsSnapshot, edits: Edits, raw: Raw = {}, errors: Record<string, string> = {}): FieldView {
  const value = currentValue(spec, snap, edits);
  const set = isSet(spec, snap, edits);
  const control = controlOf(spec);
  const options = spec.kind.type === 'enum' || spec.kind.type === 'enum_list' ? spec.kind.options : [];
  return {
    spec,
    key: spec.key,
    label: labelOf(spec),
    help: spec.help,
    control,
    value,
    text: raw[spec.key] ?? (control === 'text' || control === 'lines' ? (set || control === 'lines' ? formatValue(spec, value) : '') : ''),
    placeholder: defaultText(spec),
    options,
    isSet: set,
    modified: spec.key in edits && !deepEqual(edits[spec.key], snap.values[spec.key]),
    canReset: set && !deepEqual(value, spec.default),
    guarded: spec.guarded,
    readOnly: readOnlyReason(spec, snap),
    restart: spec.restart,
    unit: spec.unit,
    error: errors[spec.key] ?? null,
  };
}

export interface SectionView {
  id: string;
  title: string;
  help: string;
  fields: FieldView[];
  /** Fields with unsaved edits. */
  changed: number;
}

/** Settings that have their own control on the page (immediate effect). */
export const SPECIAL_KEYS = ['ssh_agent.enabled'];

/** True if the setting matches a search text (key, label, help, section title, option names). */
export function matchesQuery(spec: SettingSchema, sectionTitle: string, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (q === '') return true;
  const hay = [spec.key, labelOf(spec), spec.help, sectionTitle, ...(spec.kind.type === 'enum' || spec.kind.type === 'enum_list' ? spec.kind.options.flatMap((o) => [o.value, o.help]) : [])]
    .join('\n')
    .toLowerCase();
  return q.split(/\s+/).every((w) => hay.includes(w));
}

/** Sections with their visible fields for a search text; sections without a match are dropped. */
/** Settings that only have an effect on Windows; hidden elsewhere. */
/** Settings that only apply on Windows (Windows Hello) and macOS (Touch ID). */
export const WINDOWS_ONLY_KEYS = ['approver.hello_confirm'];

export function sectionViews(schema: SettingsSchema, snap: SettingsSnapshot, edits: Edits, query = '', raw: Raw = {}, errors: Record<string, string> = {}, windows = false): SectionView[] {
  const out: SectionView[] = [];
  for (const sec of schema.sections) {
    const specs = schema.settings.filter((s) => s.section === sec.id && !SPECIAL_KEYS.includes(s.key) && (windows || !WINDOWS_ONLY_KEYS.includes(s.key)));
    const fields = specs.filter((s) => matchesQuery(s, sec.title, query)).map((s) => fieldView(s, snap, edits, raw, errors));
    if (fields.length === 0) continue;
    out.push({ id: sec.id, title: sec.title, help: sec.help, fields, changed: fields.filter((f) => f.modified).length });
  }
  return out;
}

export function errorMap(errors: FieldError[]): Record<string, string> {
  const m: Record<string, string> = {};
  for (const e of errors) if (e.key) m[e.key] = m[e.key] ? `${m[e.key]}; ${e.message}` : e.message;
  return m;
}

/** Errors without a key (a problem of the file as a whole). */
export function fileErrors(errors: FieldError[]): string[] {
  return errors.filter((e) => !e.key).map((e) => e.message);
}

// --- guarded settings and the save flow --------------------------------------------------------

/** `key: accepted -> requested` lines for the confirm dialog. */
export function weakeningLines(p: PendingConfig): string[] {
  return p.weakenings.map((w) => `${w.key}: ${w.accepted} → ${w.requested}`);
}

export function weakeningMessage(p: PendingConfig): string {
  const n = p.weakenings.length;
  return `These changes weaken security: ${n === 1 ? 'this setting stays' : `these ${n} settings stay`} at the accepted value until you confirm. Confirm only if you made the change yourself.`;
}

/** Changes that put the file back to the values before the save for the held settings (after "cancel"). */
export function revertChanges(p: PendingConfig, schema: SettingsSchema, before: SettingsSnapshot): SettingChange[] {
  const out: SettingChange[] = [];
  for (const w of p.weakenings) {
    const spec = schema.settings.find((s) => s.guard_key === w.key);
    if (!spec) continue; // instance / account settings are not edited here
    out.push({ key: spec.key, value: before.set.includes(spec.key) ? before.values[spec.key] : null });
  }
  return out;
}

export type SaveResult =
  | { kind: 'errors'; errors: FieldError[] }
  | { kind: 'saved'; note: string | null }
  | { kind: 'held'; pending: PendingConfig; note: string | null };

/** Writes the changes; the result says whether the daemon holds them as weakening. */
export async function saveChanges(api: Pick<Api, 'settingsApply'>, changes: SettingChange[]): Promise<SaveResult> {
  const out: ApplyOutcome = await api.settingsApply(changes);
  if (out.errors.length > 0) return { kind: 'errors', errors: out.errors };
  if (out.pending) return { kind: 'held', pending: out.pending, note: out.note };
  return { kind: 'saved', note: out.note };
}

export type DecideResult = { kind: 'accepted' } | { kind: 'rejected' } | { kind: 'conflict'; message: string } | { kind: 'failed'; message: string };

/** Confirms (`accept`) or rejects the held change; a `conflict` means the file changed meanwhile. */
export async function decideHeld(api: Pick<Api, 'configDecide'>, p: PendingConfig, accept: boolean): Promise<DecideResult> {
  try {
    await api.configDecide(p.hash, accept);
    return accept ? { kind: 'accepted' } : { kind: 'rejected' };
  } catch (e) {
    const message = String(e).replace(/^Error:\s*/, '');
    return /conflict/i.test(message) ? { kind: 'conflict', message } : { kind: 'failed', message };
  }
}

export const conflictText = 'The configuration file changed in the meantime (another editor or `sesa config`). The form was reloaded; review the values and save again.';

/** Number of keys that the unsaved edits change (for the save bar). */
export function changeCount(schema: SettingsSchema, snap: SettingsSnapshot, edits: Edits): number {
  return buildChanges(schema, snap, edits).length;
}

export function saveBarText(n: number): string {
  return `${plural(n, 'unsaved change')}`;
}

/** `edit=a.b=1,c.d=true` of the mock harness: typed edits for a preview. */
export function presetEdits(schema: SettingsSchema, spec: string): Edits {
  const out: Edits = {};
  for (const part of spec.split(',')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const key = part.slice(0, i);
    const s = schema.settings.find((x) => x.key === key);
    if (!s) continue;
    const t = part.slice(i + 1);
    if (s.kind.type === 'bool') out[key] = t === 'true';
    else {
      const p = parseInput(s, t);
      out[key] = p.ok ? p.value : /^\d+$/.test(t) ? Number(t) : t;
    }
  }
  return out;
}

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

// --- selector knowledge (mirror of `sesa_core::selector` / `mapping::auto_target`; used by the mock API and tests) ---

export const CARD_FIELDS = ['cardholder', 'brand', 'number', 'exp_month', 'exp_year', 'code', 'expiry'] as const;
export const IDENTITY_FIELDS = [
  'title', 'first_name', 'middle_name', 'last_name', 'address1', 'address2', 'address3', 'city', 'state', 'postal_code',
  'country', 'company', 'email', 'phone', 'ssn', 'username', 'passport_number', 'license_number',
] as const;

/** Normalizes a card/identity selector (`card.holder` -> `card.cardholder`); `null` if it is not a known one. */
export function normalizeCardIdentitySelector(sel: string): string | null {
  const s = sel.trim().toLowerCase();
  if (s === 'card.holder') return 'card.cardholder';
  if (s.startsWith('card.') && (CARD_FIELDS as readonly string[]).includes(s.slice(5))) return s;
  if (s.startsWith('identity.') && (IDENTITY_FIELDS as readonly string[]).includes(s.slice(9))) return s;
  return null;
}

/** Uppercase environment-name slug (`db-prod` -> `DB_PROD`). */
export function envSlug(s: string): string {
  const out = s.replace(/[^A-Za-z0-9]+/g, '_').toUpperCase().replace(/^_+|_+$/g, '');
  return /^[0-9]/.test(out) ? `_${out}` : out;
}

/** True for `attachment:<file name>` and `attachment#<id>` selectors (delivered as files, never as values). */
export function isAttachmentSelector(sel: string): boolean {
  return sel.startsWith('attachment:') || sel.startsWith('attachment#');
}

/** File name of an `attachment:<name>` selector (quotes removed); `null` for other selectors. */
export function attachmentName(sel: string): string | null {
  if (!sel.startsWith('attachment:')) return null;
  const rest = sel.slice('attachment:'.length);
  if (rest.startsWith('"') && rest.endsWith('"') && rest.length >= 2) return rest.slice(1, -1).replace(/\\(.)/g, '$1');
  return rest;
}

/** Mirror of `sesa_core::mapping::attachment_target_suffix` (the real GUI asks the Rust core; this is for the mock and tests). */
export function attachmentSuffix(fileName: string): string {
  const lower = fileName.toLowerCase();
  const dot = lower.lastIndexOf('.');
  const [stem, ext] = dot > 0 ? [lower.slice(0, dot), lower.slice(dot + 1)] : [lower, ''];
  if (lower.includes('kubeconfig') || lower.includes('kube.config')) return 'KUBECONFIG';
  const slug = envSlug(stem);
  let kind = 'FILE';
  if (['pem', 'crt', 'cer', 'der', 'cert'].includes(ext)) kind = stem.includes('key') ? 'KEY_FILE' : 'CERT_FILE';
  else if (ext === 'key') kind = 'KEY_FILE';
  else if (ext === 'p12' || ext === 'pfx') kind = 'PKCS12_FILE';
  else if (ext === 'ppk') kind = 'SSH_KEY_FILE';
  else if (['gpg', 'asc', 'pgp'].includes(ext)) kind = 'GPG_FILE';
  else if (ext === '' && stem.startsWith('id_')) kind = 'SSH_KEY_FILE';
  if (slug === '') return kind;
  if (kind.startsWith(slug)) return kind;
  return `${slug}_${kind}`;
}

/** Conventional target-name suffix of a selector (`password` -> `PASS`, `card.number` -> `CARD_NUMBER`). */
export function selectorSuffix(sel: string): string {
  const card = normalizeCardIdentitySelector(sel);
  if (card?.startsWith('card.')) {
    const f = card.slice(5);
    return `CARD_${f === 'cardholder' ? 'HOLDER' : f.toUpperCase()}`;
  }
  if (card) return `IDENTITY_${card.slice(9).toUpperCase()}`;
  const fixed: Record<string, string> = { username: 'USER', password: 'PASS', totp: 'TOTP', notes: 'NOTES', 'ssh.private_key': 'SSH_PRIVATE_KEY', 'ssh.public_key': 'SSH_PUBLIC_KEY', 'ssh.sign': 'SSH_SIGN' };
  if (fixed[sel]) return fixed[sel];
  const uri = /^uri(?:\[(\d+)\])?$/.exec(sel);
  if (uri) return !uri[1] || uri[1] === '0' ? 'URI' : `URI_${uri[1]}`;
  const att = attachmentName(sel);
  if (att !== null) return attachmentSuffix(att);
  if (sel.startsWith('attachment#')) return `FILE_${envSlug(sel.slice(11))}`;
  if (sel.startsWith('field:')) return envSlug(sel.slice(6).replace(/^"|"$/g, ''));
  return envSlug(sel);
}

/** Suggested target for `selector` below `prefix` (`netbox`, `card.number` -> `NETBOX_CARD_NUMBER`). */
export function autoTarget(prefix: string, selector: string): string {
  return [envSlug(prefix), selectorSuffix(selector)].filter((x) => x !== '').join('_');
}

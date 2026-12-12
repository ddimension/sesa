// The automatic grant of an agent-created secret in the place dialogs (ADR 0032): preselection,
// the choices offered and the request field. Pure logic; no values anywhere.
import { formatSecs } from './duration';
import type { AutoGrantAdjust, AutoGrantInfo, AutoGrantMode, InboxEntry } from './types';

export interface ExpiryOption {
  value: string;
  label: string;
}

/** Offered expiries; `never` = no time limit. */
export const EXPIRIES: ExpiryOption[] = [
  { value: 'never', label: 'Never' },
  { value: '1h', label: '1 hour' },
  { value: '8h', label: '8 hours' },
  { value: '1d', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
];

export interface GrantForm {
  keep: boolean;
  /** One of the `EXPIRIES` values or a configured value such as `2h`. */
  expiry: string;
  confirm: boolean;
}

/** The entry has an automatic grant that the dialog can adjust. */
export function hasAutoGrant(e: InboxEntry): boolean {
  return !!e.auto_grant && e.auto_grant.status === 'active';
}

/** `[inbox] auto_grant = off`: the agent got no grant, nothing to adjust. */
export function isOff(e: InboxEntry): boolean {
  return !e.auto_grant && e.auto_grant_setting?.mode === 'off';
}

/** `<n>[smhd]` of a number of seconds (`7200` -> `2h`). */
export function expiryOfSecs(secs: number): string {
  return formatSecs(secs);
}

/** The options to show: the presets, plus the configured value when it is not a preset. */
export function expiryOptions(extra: string | null): ExpiryOption[] {
  if (!extra || EXPIRIES.some((o) => o.value === extra)) return EXPIRIES;
  return [...EXPIRIES, { value: extra, label: `${extra} (configured)` }];
}

/**
 * Preselection of an entry: new item -> per `[inbox] auto_grant` (unlimited: keep, never;
 * until_placed: revoke); existing item -> keep with `existing_item_grant_expiry`.
 */
export function defaultGrantForm(e: InboxEntry): GrantForm {
  const mode: AutoGrantMode = e.auto_grant_setting?.mode ?? 'unlimited';
  if (e.kind === 'existing') {
    const secs = e.auto_grant_setting?.existing_expiry_secs ?? 86400;
    return { keep: true, expiry: expiryOfSecs(secs), confirm: false };
  }
  return { keep: mode !== 'until_placed', expiry: 'never', confirm: false };
}

/** The configured expiry of an existing-item entry when it is not one of the presets. */
export function configuredExpiry(e: InboxEntry): string | null {
  return e.auto_grant_setting ? expiryOfSecs(e.auto_grant_setting.existing_expiry_secs) : null;
}

/** The `auto_grant` field of a placement; absent when the entry has no automatic grant. */
export function buildAutoGrant(e: InboxEntry, f: GrantForm): AutoGrantAdjust | undefined {
  if (!hasAutoGrant(e)) return undefined;
  if (!f.keep) return { keep: false };
  return { keep: true, expires_in: f.expiry === 'never' ? 'unlimited' : f.expiry, confirm_each_use: f.confirm };
}

/** Read-only text of the bindings of the grant. */
export function bindingsText(g: AutoGrantInfo): string {
  const s = (g.bindings_summary ?? '').trim();
  if (s) return s;
  const b = g.bindings;
  const parts: string[] = [];
  if (b.cwd_prefix) parts.push(`cwd=${b.cwd_prefix}`);
  if (b.anchor_exe) parts.push(`exe=${b.anchor_exe}`);
  if (b.host) parts.push(`host=${b.host}`);
  if (b.container) parts.push('container');
  return parts.join(' ') || 'none (any caller of the agent)';
}

/** Current expiry of the grant as text. */
export function currentExpiryText(g: AutoGrantInfo): string {
  return g.expires_at ? `until ${g.expires_at.replace('T', ' ').slice(0, 16)}` : 'unlimited';
}

/** Why a section is not shown / what the setting is. */
export function offText(): string {
  return 'No automatic grant (setting auto_grant = off). The agent has to request access with the secret id.';
}

/** Hint under the bulk choice when the preselection differs between the entries. */
export function mixedHint(entries: InboxEntry[]): string | null {
  const withGrant = entries.filter(hasAutoGrant);
  const forms = withGrant.map(defaultGrantForm);
  const distinct = new Set(forms.map((f) => `${f.keep}|${f.expiry}`));
  if (distinct.size <= 1) return null;
  const nw = withGrant.find((e) => e.kind === 'new');
  const ex = withGrant.find((e) => e.kind === 'existing');
  const newPart = nw ? (defaultGrantForm(nw).keep ? 'new items: keep, never expires' : 'new items: revoke') : null;
  const exPart = ex ? `existing items: keep, expires after ${defaultGrantForm(ex).expiry}` : null;
  return `The preselection differs per entry (${[newPart, exPart].filter(Boolean).join('; ')}). Your choice below applies to all selected entries.`;
}

/** Initial choice of the bulk dialog: the preselection of the first entry with a grant. */
export function bulkDefault(entries: InboxEntry[]): GrantForm {
  const first = entries.find(hasAutoGrant);
  return first ? defaultGrantForm(first) : { keep: true, expiry: 'never', confirm: false };
}

/** Expiry values to offer for a set of entries (presets plus the configured value). */
export function bulkExpiryOptions(entries: InboxEntry[]): ExpiryOption[] {
  const extra = entries.find((e) => e.kind === 'existing' && hasAutoGrant(e));
  return expiryOptions(extra ? configuredExpiry(extra) : null);
}

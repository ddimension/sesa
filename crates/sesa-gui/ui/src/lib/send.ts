// Editing helpers of the send approval (P2.12): expiry units, limit checks, display texts.
// The daemon and the Rust side validate again; this only keeps the form consistent.
import type { SendDecisionInput, SendDeliver, SendInfo, SendKind, SendState } from './types';

export type ExpiryUnit = 'm' | 'h' | 'd';
const UNIT_SECS: Record<ExpiryUnit, number> = { m: 60, h: 3600, d: 86400 };
export const EXPIRY_UNITS: { value: ExpiryUnit; label: string }[] = [
  { value: 'm', label: 'minutes' },
  { value: 'h', label: 'hours' },
  { value: 'd', label: 'days' },
];

export interface SendEdit {
  max: number;
  expValue: number;
  expUnit: ExpiryUnit;
  password: boolean;
  hideEmail: boolean;
  deliver: SendDeliver;
}

/** Largest exact unit of a number of seconds (`86400` -> 1 day, `5400` -> 90 minutes). */
export function splitExpiry(secs: number): { value: number; unit: ExpiryUnit } {
  if (secs >= UNIT_SECS.d && secs % UNIT_SECS.d === 0) return { value: secs / UNIT_SECS.d, unit: 'd' };
  if (secs >= UNIT_SECS.h && secs % UNIT_SECS.h === 0) return { value: secs / UNIT_SECS.h, unit: 'h' };
  return { value: Math.max(1, Math.ceil(secs / 60)), unit: 'm' };
}

export function expirySecs(e: Pick<SendEdit, 'expValue' | 'expUnit'>): number {
  return Math.round(e.expValue * UNIT_SECS[e.expUnit]);
}

/** Initial form values: what the agent requested. */
export function initSendEdit(k: SendKind): SendEdit {
  const { value, unit } = splitExpiry(k.expires_in_secs);
  return { max: k.max_access_count, expValue: value, expUnit: unit, password: k.password_protect, hideEmail: k.hide_email, deliver: k.deliver };
}

/** Problems that disable "Create Send link" (empty = ok). */
export function sendProblems(k: SendKind, e: SendEdit): string[] {
  const out: string[] = [];
  if (!Number.isInteger(e.max) || e.max < 1 || e.max > k.max_access_cap) out.push(`maximum accesses must be between 1 and ${k.max_access_cap}`);
  const secs = Number.isFinite(e.expValue) ? expirySecs(e) : 0;
  if (!Number.isInteger(e.expValue) || e.expValue < 1 || secs < 1 || secs > k.max_expiry_secs) out.push(`expiry must be between 1 and ${formatExpiry(k.max_expiry_secs)}`);
  return out;
}

export function toDecision(e: SendEdit): SendDecisionInput {
  return { max_access_count: e.max, expires_in_secs: expirySecs(e), password_protect: e.password, hide_email: e.hideEmail, deliver: e.deliver };
}

/** `90 minutes`, `1 day`, `7 days`. */
export function formatExpiry(secs: number): string {
  const { value, unit } = splitExpiry(secs);
  const name = { m: 'minute', h: 'hour', d: 'day' }[unit];
  return `${value} ${name}${value === 1 ? '' : 's'}`;
}

/** The delivery choices the approver is offered: `agent` only if requested and allowed (downgrade only). */
export function deliverOptions(k: SendKind): SendDeliver[] {
  return k.url_to_agent && k.deliver === 'agent' ? ['agent', 'approver'] : ['approver'];
}

/** Display text of a field label list or an attachment (`attachment:<name>` -> `<name>`). */
export function shareFieldLabel(f: string): string {
  return f.startsWith('attachment:') ? f.slice('attachment:'.length) : f;
}

export const SEND_STATE_CLASS: Record<SendState, string> = { active: 'ok', expired: 'warn', exhausted: 'warn', revoked: 'bad', gone: 'bad' };

/** `n/max` access counter (`?/max` when the server count is unknown). */
export function accessText(s: Pick<SendInfo, 'access_count' | 'max_access_count'>): string {
  return `${s.access_count ?? '?'}/${s.max_access_count}`;
}

/** What the result dialog tells about the delivery. */
export function deliverNote(d: SendDeliver): string {
  return d === 'agent' ? 'The agent received the URL.' : 'The agent only got the send id.';
}

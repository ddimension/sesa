// Helpers of the status page: formatting, and the audit classification that mirrors
// `crates/sesad/src/stats.rs` so that a problem counter and the Activity filter it links to
// agree (the Activity page shows the last events only).
import type { AuditEvent, NotificationsReason, ProblemCounts, StatusAccount, StatusWindow } from './types';

export const WINDOWS: StatusWindow[] = ['1h', '24h', '7d'];

export type CountClass =
  | 'access' | 'run' | 'ssh_sign' | 'credential_helper' | 'verify' | 'send' | 'files'
  | keyof ProblemCounts;

export const PROBLEM_KEYS: (keyof ProblemCounts)[] = ['denied', 'timed_out', 'errors', 'relay_bypass_rejected', 'mirror_failed', 'rate_limited'];

export const PROBLEM_LABELS: Record<keyof ProblemCounts, string> = {
  denied: 'Denied',
  timed_out: 'Timed out',
  errors: 'Errors',
  relay_bypass_rejected: 'Relay bypass rejected',
  mirror_failed: 'Mirror write failed',
  rate_limited: 'Rate-limited verifies',
};

export function isProblemKey(s: string | null | undefined): s is keyof ProblemCounts {
  return !!s && (PROBLEM_KEYS as string[]).includes(s);
}

/** Value of `key=value` in a free-form audit detail. */
export function token(detail: string | null | undefined, key: string): string | null {
  for (const w of (detail ?? '').split(/\s+/)) {
    if (w.startsWith(key + '=')) return w.slice(key.length + 1);
  }
  return null;
}

/** Which counters an audit event belongs to (same rules as the daemon). */
export function auditClasses(e: Pick<AuditEvent, 'kind' | 'detail'>): CountClass[] {
  const d = e.detail ?? '';
  const outcome = token(d, 'outcome');
  switch (e.kind) {
    case 'access_allowed': {
      const mode = token(d, 'mode');
      if (mode === 'helper') return [];
      const out: CountClass[] = [mode === 'exec' || d.startsWith('capture_command') ? 'run' : 'access'];
      if (Number(token(d, 'files') ?? 0) > 0) out.push('files');
      return out;
    }
    case 'access_denied':
    case 'approval_denied':
    case 'use_denied':
      return ['denied'];
    case 'approval_timed_out':
      return ['timed_out'];
    case 'ssh_sign':
      if (outcome === 'signed') return ['ssh_sign'];
      if (outcome === 'denied' || outcome === 'denied_by_policy' || outcome === 'unknown_key') return ['denied'];
      if (outcome === 'timed_out') return ['timed_out'];
      return ['errors'];
    case 'credential_helper':
      if (token(d, 'op') === 'get' && outcome === 'found') return ['credential_helper'];
      if (outcome === 'denied') return ['denied'];
      if (outcome === 'error' || outcome === 'config_error' || outcome === 'store_failed') return ['errors'];
      return [];
    case 'secret_verified':
      if (outcome === 'match' || outcome === 'no_match') return token(d, 'many_compares') === '1' ? ['verify', 'rate_limited'] : ['verify'];
      return outcome === 'error' ? ['errors'] : [];
    case 'send_created':
      return ['send'];
    case 'relay_bypass_rejected':
      return ['relay_bypass_rejected'];
    case 'mirror_failed':
      return ['mirror_failed'];
    default:
      return [];
  }
}

export function matchesFilter(e: AuditEvent, filter: string | null): boolean {
  return !filter || (auditClasses(e) as string[]).includes(filter);
}

/** `45 s`, `12 min`, `3 h 5 min`, `2 d 4 h`. */
export function durationLabel(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min`;
  return `${s} s`;
}

/** `3 min ago`, `never` for null. */
export function agoLabel(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return 'never';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const s = (nowMs - t) / 1000;
  return s < 5 ? 'just now' : `${durationLabel(s)} ago`;
}

/** `next attempt in 3 min`, rounded up; null without a scheduled attempt. */
function nextAttempt(iso: string | null | undefined, nowMs: number): string | null {
  if (!iso) return null;
  const s = Math.ceil((new Date(iso).getTime() - nowMs) / 1000);
  if (Number.isNaN(s)) return null;
  if (s <= 0) return 'next attempt now';
  return `next attempt in ${durationLabel(s >= 60 ? Math.ceil(s / 60) * 60 : s)}`;
}

const REASON_LABELS: Record<NotificationsReason, string> = {
  locked: 'off: locked',
  signed_out: 'off: signed out',
  session_expired: 'off: session expired',
  no_hub: 'unavailable: server has no notification hub',
};

export function notificationsLabel(
  a: Pick<StatusAccount, 'notifications' | 'notifications_reason' | 'next_retry_at'>,
  nowMs: number,
): string {
  if (a.notifications === 'connected') return 'live (connected)';
  const base = a.notifications_reason ? REASON_LABELS[a.notifications_reason] : a.notifications === 'reconnecting' ? 'reconnecting' : 'off';
  const next = nextAttempt(a.next_retry_at, nowMs);
  return next ? `${base}, ${next}` : base;
}

/** The Reconnect button: only where an attempt can be made now (unlocked and not connected). */
export function canReconnect(a: Pick<StatusAccount, 'status' | 'notifications' | 'session_expired'>): boolean {
  return a.status === 'unlocked' && !a.session_expired && a.notifications !== 'connected';
}

/**
 * One line about the sync mode of an unlocked account, or null when everything is normal
 * (`live`) or unknown: `Live updates unavailable (websocket: HTTP error: 502 Bad Gateway),
 * polling every 5 min`.
 */
export function syncModeNote(
  a: Pick<StatusAccount, 'status' | 'sync_mode' | 'hub_error' | 'poll_interval_secs' | 'notifications_reason' | 'next_retry_at'> & { hub_failures?: number },
  nowMs: number = Date.now(),
): string | null {
  if (a.status !== 'unlocked' || a.sync_mode !== 'polling') return null;
  const noHub = a.notifications_reason === 'no_hub';
  // A manual reconnect resets the failure count: not transient while the hub is known missing.
  if (!noHub && isTransientHub(a)) return null;
  const why = noHub ? ': server has no notification hub' : a.hub_error ? ` (${a.hub_error})` : '';
  const every = a.poll_interval_secs ? `, polling every ${durationLabel(a.poll_interval_secs)}` : ', polling';
  const next = nextAttempt(a.next_retry_at, nowMs);
  return `Live updates unavailable${why}${every}${next ? `, ${next}` : ''}`;
}

/**
 * A websocket reset that has not failed twice in a row is a transient reconnect, not a problem
 * (older daemons do not report `hub_failures`: never transient there).
 */
export function isTransientHub(a: { hub_failures?: number }): boolean {
  return a.hub_failures !== undefined && a.hub_failures < 2;
}

/** How long a resolved error is shown as history. */
export const RECOVERED_SHOW_MS = 3600_000;

/** `Recovered 14:02 after: <error>` while the history is fresh and no current error exists, else null. */
export function recoveredNote(
  a: { last_error: string | null; recovered_error?: string | null; recovered_at?: string | null },
  nowMs: number,
): string | null {
  if (a.last_error || !a.recovered_error || !a.recovered_at) return null;
  const t = new Date(a.recovered_at).getTime();
  if (Number.isNaN(t) || nowMs - t > RECOVERED_SHOW_MS) return null;
  const hhmm = new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return `Recovered ${hhmm} after: ${a.recovered_error}`;
}

/** `3 full syncs, 17 item refreshes, 2 server errors`; null when the daemon reports no counters. */
export function syncCounters(a: Pick<StatusAccount, 'full_syncs' | 'item_refreshes' | 'server_errors'>): string | null {
  if (a.full_syncs === undefined && a.item_refreshes === undefined && a.server_errors === undefined) return null;
  const n = (v: number | undefined, one: string, many: string) => `${v ?? 0} ${v === 1 ? one : many}`;
  return [n(a.full_syncs, 'full sync', 'full syncs'), n(a.item_refreshes, 'item refresh', 'item refreshes'), n(a.server_errors, 'server error', 'server errors')].join(', ');
}

/** Pill class of the notifications state: only an unlocked account should be connected. */
export function notificationsClass(a: Pick<StatusAccount, 'notifications' | 'status'> & { hub_failures?: number }): 'ok' | 'warn' | '' {
  if (a.status !== 'unlocked') return '';
  if (a.notifications === 'reconnecting' && isTransientHub(a)) return '';
  return a.notifications === 'connected' ? 'ok' : 'warn';
}

export function trustLabel(t: string): string {
  return t === 'legacy' ? 'personal (legacy)' : t;
}

/** Total of a counter group. */
export function sum(o: object): number {
  return Object.values(o as Record<string, number>).reduce((a, b) => a + b, 0);
}

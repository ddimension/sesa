// Helpers of the status page: formatting, and the audit classification that mirrors
// `crates/sesad/src/stats.rs` so that a problem counter and the Activity filter it links to
// agree (the Activity page shows the last events only).
import type { AuditEvent, NotificationsState, ProblemCounts, StatusAccount, StatusWindow } from './types';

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

export function notificationsLabel(n: NotificationsState): string {
  return n === 'connected' ? 'live (connected)' : n === 'reconnecting' ? 'reconnecting' : 'off';
}

/** Pill class of the notifications state: only an unlocked account should be connected. */
export function notificationsClass(a: Pick<StatusAccount, 'notifications' | 'status'>): 'ok' | 'warn' | '' {
  if (a.status !== 'unlocked') return '';
  return a.notifications === 'connected' ? 'ok' : 'warn';
}

export function trustLabel(t: string): string {
  return t === 'legacy' ? 'personal (legacy)' : t;
}

/** Total of a counter group. */
export function sum(o: object): number {
  return Object.values(o as Record<string, number>).reduce((a, b) => a + b, 0);
}

// Grant durations and renew intervals (mirror of sesa-core::duration; the daemon validates).

export interface DurationOption {
  value: string;
  label: string;
}

export const DURATIONS: DurationOption[] = [
  { value: 'once', label: 'Once (single use)' },
  { value: '15m', label: '15 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '8h', label: '8 hours' },
  { value: '1d', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: 'unlimited', label: 'Unlimited' },
];

export const DEFAULT_DURATION = '1h';
/** Suggested duration of docker / git credential-helper requests (docker asks per image pull). */
export const HELPER_DURATION = '8h';
export const MIN_RENEW_SECS = 60;
export const MAX_RENEW_SECS = 30 * 24 * 3600;

export function needsUnlimitedConfirm(duration: string): boolean {
  return duration === 'unlimited';
}

const UNITS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };

/** Parses `<n>[smhd]` into seconds; `null` if invalid. */
export function parseSecs(s: string): number | null {
  const m = /^\s*(\d+)\s*([smhd])\s*$/.exec(s);
  if (!m) return null;
  const n = Number(m[1]) * UNITS[m[2]];
  return n > 0 ? n : null;
}

/** Parses a renew interval and checks the global bounds (1 min to 30 days). */
export function parseRenew(s: string): number | null {
  const v = parseSecs(s);
  return v !== null && v >= MIN_RENEW_SECS && v <= MAX_RENEW_SECS ? v : null;
}

/** Formats seconds with the largest exact unit (`3600` -> `1h`). */
export function formatSecs(secs: number): string {
  for (const [u, k] of [['d', 86400], ['h', 3600], ['m', 60]] as const) {
    if (secs >= k && secs % k === 0) return `${secs / k}${u}`;
  }
  return `${secs}s`;
}

/**
 * Duration preselected when a grant is extended (the daemon sets the grant's expiry anew, it
 * cannot "keep" it): the smallest offered duration that covers the grant's remaining time, so a
 * long-lived grant does not silently become `once` or a short one. A `once` grant stays `once`;
 * an unlimited one gets `unlimited` when offered, else the longest offered duration (`once` when no timed one is offered).
 */
export function extensionDuration(
  grant: { once: boolean; expires_at: string | null },
  offered: string[],
  nowMs: number,
): string {
  if (grant.once) return 'once';
  const timed = offered
    .filter((v) => v !== 'once' && v !== 'unlimited')
    .map((v) => ({ v, s: parseSecs(v) ?? 0 }))
    .filter((o) => o.s > 0)
    .sort((a, b) => a.s - b.s);
  const longest = timed.length > 0 ? timed[timed.length - 1].v : 'once';
  if (grant.expires_at === null) return offered.includes('unlimited') ? 'unlimited' : longest;
  const left = Math.max(0, (Date.parse(grant.expires_at) - nowMs) / 1000);
  return timed.find((o) => o.s >= left)?.v ?? longest;
}

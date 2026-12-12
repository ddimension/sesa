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

/** Whether the Approve button may be enabled (1 s debounce against type-ahead). */
export function approveEnabled(shownAtMs: number, nowMs: number, debounceMs = 1000): boolean {
  return nowMs - shownAtMs >= debounceMs;
}

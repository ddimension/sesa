// Presentation helpers of the Hosts page.
import { clean, relativeTime } from './format';
import type { HostInfo } from './types';

/** Case-insensitive match on name, destination, user and system. */
export function filterHosts<T extends HostInfo>(rows: T[], query: string): T[] {
  const q = query.trim().toLowerCase();
  if (!q) return rows;
  return rows.filter((h) => [h.name, h.hostname, `${h.hostname}:${h.port}`, h.user ?? '', h.facts?.os_pretty_name ?? '', h.key_item ?? '', h.password_item ?? '', ...(h.su_items ?? []).map((s) => s.item)].some((s) => s.toLowerCase().includes(q)));
}

/** Full stored host keys, one per line (tooltip). */
export function hostKeysText(h: HostInfo): string {
  return h.host_keys.map((k) => `${clean(k.key_type)} ${clean(k.fingerprint)}`).join('\n');
}

/** Short operating system label (`Debian GNU/Linux 12`), `-` when unknown. */
/** `Windows (cmd)` for a host whose login shell is Windows'; empty otherwise. */
function windowsShell(h: HostInfo): string {
  const s = h.facts?.shell;
  return s === 'cmd' || s === 'powershell' ? `Windows (${s})` : '';
}

export function hostOs(h: HostInfo): string {
  const n = clean(h.facts?.os_pretty_name ?? h.facts?.uname ?? windowsShell(h));
  return n || (h.facts_error ? 'unknown' : '-');
}

/** `2 h ago`, `-` when never used. */
export function hostLastUsed(h: HostInfo, now: number = Date.now()): string {
  return h.last_seen ? relativeTime(h.last_seen.at, now) : '-';
}

/** The text the Grants page is filtered with for a host (what grants of this host contain). */
export function grantsQueryFor(h: HostInfo): string {
  return h.hostname;
}

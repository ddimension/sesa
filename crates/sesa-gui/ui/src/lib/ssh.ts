// Helpers of the ssh signature approval (ADR 0012): host restriction of remembered approvals and
// the texts of the approval view. Pure functions; every string is shown through `clean`.
import { clean } from './format';
import { globMatch } from './pattern';
import type { SshSignInfo } from './types';

/** "Limit to" choices of a remembered ssh approval. */
export type SshLimit = 'any' | 'host' | 'hostkey';

/** A value usable inside a glob pattern: non-empty, no whitespace and no glob characters. */
const literal = (v: string | null | undefined): v is string => !!v && !/[\s*?]/.test(v);

/** Choices offered for this request: "any host" always, the others only when the value is known. */
export function availableLimits(info: Pick<SshSignInfo, 'host' | 'host_key'>): SshLimit[] {
  const out: SshLimit[] = ['any'];
  if (literal(info.host)) out.push('host');
  if (literal(info.host_key)) out.push('hostkey');
  return out;
}

/** The most specific choice available: the verified host key, then the host name, else any host.
 * A name reported by a relay is unverified and never the default. */
export function defaultLimit(info: Pick<SshSignInfo, 'host' | 'host_key'> & { host_reported?: boolean }): SshLimit {
  const a = availableLimits(info);
  if (a.includes('hostkey')) return 'hostkey';
  return a.includes('host') && !info.host_reported ? 'host' : 'any';
}

/** A signature on a forwarded agent (F1) without a verified onward host key (no session-bind) can
 * only be approved once: nothing but the client-reported destination name would bind a remembered
 * approval. The daemon refuses a remembered one. */
export function signOnceOnly(info: Pick<SshSignInfo, 'host_key'> & { forwarded_via?: string | null }): boolean {
  return !!info.forwarded_via && !info.host_key;
}

/** How the destination of a forwarded signature is labelled: verified only when sesad checked the
 * destination's host key through the session-bind of the execution's own login. */
export function forwardedViaText(info: { forwarded_via?: string | null; forwarded_via_verified?: boolean }): string {
  const via = clean(info.forwarded_via);
  return info.forwarded_via_verified ? via : `${via} (reported by the client, not verified)`;
}

/** Command pattern to send for a choice (`undefined` = any host). A signature on a forwarded agent
 * (F1) is always bound to the forwarding destination: `ssh-sign-fwd <via> <host> <hostkey>`. */
export function sshPattern(
  limit: SshLimit,
  info: Pick<SshSignInfo, 'host' | 'host_key'> & { forwarded_via?: string | null },
): string | undefined {
  if (literal(info.forwarded_via)) {
    const via = info.forwarded_via;
    if (limit === 'host' && literal(info.host)) return `ssh-sign-fwd ${via} ${info.host} *`;
    if (limit === 'hostkey' && literal(info.host_key)) return `ssh-sign-fwd ${via} * ${info.host_key}`;
    return `ssh-sign-fwd ${via} * *`;
  }
  if (limit === 'host' && literal(info.host)) return `ssh-sign ${info.host} *`;
  if (limit === 'hostkey' && literal(info.host_key)) return `ssh-sign * ${info.host_key}`;
  return undefined;
}

/** True if the pattern is valid for the request (the daemon refuses one that never matches). */
export function sshPatternMatches(pattern: string | undefined, info: Pick<SshSignInfo, 'command'>): boolean {
  return pattern === undefined || globMatch(pattern, info.command);
}

export function limitLabel(limit: SshLimit, info: Pick<SshSignInfo, 'host' | 'host_key'> & { host_reported?: boolean }): string {
  switch (limit) {
    case 'any':
      return 'Any host';
    case 'host':
      return info.host_reported ? `This host name: ${clean(info.host)} (UNVERIFIED, reported by relay)` : `This host name: ${clean(info.host)}`;
    case 'hostkey':
      return `This host key: ${clean(info.host_key)}`;
  }
}

/** Destination host as a line of text. */
export function hostText(info: Pick<SshSignInfo, 'host' | 'host_key'> & { host_reported?: boolean }): string {
  if (info.host) return info.host_reported ? `${clean(info.host)} (reported by relay, unverified)` : clean(info.host);
  if (info.host_key) return 'unknown name';
  return 'unknown (no session-bind: not an ssh login)';
}

/** What is being signed, in plain words. */
export function signText(info: Pick<SshSignInfo, 'data_kind' | 'user' | 'namespace'>): string {
  if (info.data_kind === 'ssh_userauth') return `Login as ${clean(info.user ?? 'unknown user')}`;
  if (info.data_kind === 'sshsig') return `Signature in namespace ${clean(info.namespace ?? 'unknown')}`;
  return 'Unknown data (not an ssh login and not a file/commit signature)';
}

/** Single-quotes a path for a POSIX shell (only when needed, like `sesa ssh-agent env`). */
export function shQuote(v: string): string {
  return /^[A-Za-z0-9/._+:@%-]+$/.test(v) ? v : `'${v.replace(/'/g, `'\\''`)}'`;
}

/** The line to put into a shell to use the sesa ssh-agent. */
export function envLine(socket: string): string {
  return `export SSH_AUTH_SOCK=${shQuote(socket)}`;
}

/** Request summary of a command approval (ssh_exec, ssh_copy): where the login comes from. */
export function commandLogin(vaultLogin: string | null | undefined, localAgent?: boolean): string {
  return clean(vaultLogin).trim() || (localAgent ? 'local ssh-agent key' : 'no vault item');
}

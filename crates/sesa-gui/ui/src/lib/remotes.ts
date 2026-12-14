// Helpers of the remote hosts section on the Status page (R1b).
import type { DaemonState, RemoteAddOutcome, RemoteStep, RemoteView } from './types';
import { agoLabel } from './status';

/** Host name or ssh alias exactly as for `ssh <host>`: no user, no options (the CLI validates the same). */
export function validHost(s: string): boolean {
  return /^[A-Za-z0-9._:][A-Za-z0-9._:-]*$/.test(s);
}

export function validName(s: string): boolean {
  return s === '' || validHost(s);
}

export function versionLabel(r: Pick<RemoteView, 'version'>): string {
  return r.version ?? 'unknown';
}

/** Forward column: the forward only exists while an ssh session with the managed `RemoteForward` is open. */
export function forwardLabel(r: Pick<RemoteView, 'connected' | 'paired'>): { text: string; cls: string } {
  if (!r.paired) return { text: 'unknown', cls: '' };
  return r.connected ? { text: 'live', cls: 'ok' } : { text: 'no ssh session', cls: '' };
}

export function pairingLabel(
  r: Pick<RemoteView, 'paired' | 'trust'>,
  daemon: boolean,
  daemonState?: DaemonState,
): { text: string; cls: string } {
  if (daemonState === 'presence_required') return { text: 'unknown \u2013 presence needed', cls: 'warn' };
  if (!daemon) return { text: 'daemon not running', cls: 'warn' };
  if (!r.paired) return { text: 'not paired', cls: 'bad' };
  const t = r.trust === 'legacy' ? 'personal (legacy)' : (r.trust ?? 'paired');
  return { text: t, cls: r.trust === 'shared' ? 'warn' : 'ok' };
}

export function lastSeenLabel(r: Pick<RemoteView, 'last_seen'>, nowMs: number): string {
  return agoLabel(r.last_seen, nowMs);
}

/** The plan changes the user's ssh config file: the dialog needs an explicit confirmation. */
export function touchesSshConfig(plan: RemoteAddOutcome): boolean {
  return plan.steps.some((s) => s.id === 'ssh_include');
}

export function warnings(steps: RemoteStep[]): RemoteStep[] {
  return steps.filter((s) => s.state === 'warning');
}

/** Short one-line summary of a result for a toast/banner. */
export function resultSummary(r: RemoteAddOutcome): string {
  const paired = r.already_paired ? 'already paired' : `paired${r.trust ? ` (${r.trust})` : ''}`;
  return `${r.name}: ${paired}${r.version ? `, sesa ${r.version}` : ''}`;
}

/** Remotes whose relay is among the daemon's relay reports: hidden from the generic relay table. */
export function recordedRelayIds(remotes: Pick<RemoteView, 'relay_id'>[]): Set<string> {
  return new Set(remotes.map((r) => r.relay_id).filter((x): x is string => !!x));
}

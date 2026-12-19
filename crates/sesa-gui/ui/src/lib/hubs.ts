// Presentation helpers for attached hubs (ADR 0028): state labels and the hint for each state.
import type { HubTarget } from './types';

export function stateLabel(t: HubTarget): string {
  switch (t.state) {
    case 'attached':
      return t.locked === true ? 'hub locked' : 'attached';
    case 'ssh_down':
      return 'ssh down';
    case 'vault_locked':
      return 'vault locked';
    case 'not_enrolled':
      return 'key not enrolled';
    case 'refused':
      return 'refused';
    default:
      return 'connecting';
  }
}

export function stateClass(t: HubTarget): string {
  if (t.state === 'attached') return t.locked === true ? 'warn' : 'ok';
  if (t.state === 'connecting') return '';
  return 'bad';
}

/** What the user can do about the state. */
export function stateHint(t: HubTarget, publicKey: string | null): string {
  switch (t.state) {
    case 'ssh_down':
      return `The ssh connection to the hub is down. Check that "ssh sesa-hub-${t.name}" works from a terminal (passphrase, host key, network); the link retries by itself.`;
    case 'vault_locked':
      return 'The approver key of this desktop lives in your vault, which is locked. Unlock the vault on this computer; the link connects by itself afterwards.';
    case 'not_enrolled':
      return `The hub does not know this desktop's approver key. On the hub's terminal run: sesa hub approver add ${t.approver_name} --pubkey '${publicKey ?? '<public key>'}' and confirm it with sesa config accept.`;
    case 'refused':
      return 'The hub refused the connection (changed hub identity or protocol error). Detach and attach the hub again after you checked that it is the right host.';
    case 'connecting':
      return 'Connecting to the hub ...';
    default:
      return t.locked === true ? 'The hub is locked: unlock an account below (needs the can_unlock right).' : '';
  }
}

export const NAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
export const DEST_RE = /^(?!-)[A-Za-z0-9._:@[\]-]{1,200}$/;

/** `ssh-ed25519 AAAA...` with an optional comment that cannot break out of a quoted shell word (same rule as the CLI). */
export const PUBKEY_RE = /^ssh-ed25519 [A-Za-z0-9+/=]+( [^'"\\$`\p{Cc}]*)?$/u;

/** The command that enrolls this desktop on the hub; `null` when a part is not safe to put on a command line. */
export function enrollRemote(approver: string, pubkey: string | null, canUnlock: boolean): string | null {
  if (!NAME_RE.test(approver) || !pubkey || !PUBKEY_RE.test(pubkey)) return null;
  return `sesa hub approver add '${approver}' --pubkey '${pubkey}'${canUnlock ? ' --can-unlock' : ''} && sesa config accept`;
}

/** The line to paste into a terminal of this computer (the remote command is double-quoted: the validated parts contain no `"`, `$`, backtick or backslash). */
export function enrollLine(dest: string, approver: string, pubkey: string | null, canUnlock: boolean): string | null {
  const c = enrollRemote(approver, pubkey, canUnlock);
  return c && DEST_RE.test(dest) ? `ssh -t ${dest} "${c}"` : null;
}

export type WizardPhase = 'input' | 'checking' | 'plan' | 'running' | 'enroll' | 'done' | 'error';
export type StepState = 'todo' | 'current' | 'done';

/** The four steps of the attach wizard with their state for a phase. */
export function wizardSteps(phase: WizardPhase): { label: string; state: StepState }[] {
  const at = { input: 0, checking: 0, plan: 1, running: 2, enroll: 3, done: 4, error: -1 }[phase];
  const labels = ['Destination', 'Preview', 'Attach', 'Enroll'];
  return labels.map((label, i) => ({ label, state: at < 0 ? 'todo' : i < at ? 'done' : i === at ? 'current' : 'todo' }));
}

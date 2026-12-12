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

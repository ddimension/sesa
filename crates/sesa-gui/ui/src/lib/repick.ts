// The manual choice of an ssh login in an approval (`decide_repick`).
import type { Repick } from './types';

/** Button label of one choice. */
export function repickLabel(r: Repick): string {
  const host = r.hop === undefined || r.hop === null ? '' : ` (jump host ${r.hop + 1})`;
  switch (r.what) {
    case 'key':
      return `Pick another SSH key${host}`;
    case 'password':
      return `Pick another password login${host}`;
    case 'local_agent':
      return `Use my ssh-agent${host}`;
    case 'su_password':
      return 'Pick the su password item';
    case 'enable_password':
      return 'Pick the enable password item';
    default:
      return 'Choose again';
  }
}

/** Tooltip of one choice: what happens after the click. */
export function repickHint(r: Repick): string {
  const again = 'This request is withdrawn and comes back with the new login; nothing runs before you approve it.';
  switch (r.what) {
    case 'local_agent':
      return `Use the caller's own ssh-agent instead of a vault login. ${again}`;
    case 'key':
    case 'password':
      return `You pick any item of the vault; it is used alone, and a user the agent named stays the ssh user. ${again}`;
    default:
      return `You pick any login item of the vault. ${again}`;
  }
}

/** The choices of a request in display order: the destination first, then the jump hosts. */
export function repickChoices(repick: Repick[] | undefined | null): Repick[] {
  return [...(repick ?? [])].sort((a, b) => (a.hop ?? -1) - (b.hop ?? -1));
}

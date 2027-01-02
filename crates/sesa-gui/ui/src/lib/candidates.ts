// Wording of the offered items of an item-less request (`PickItem`). The daemon says what its
// `candidates` are; they are never called matches otherwise, and an empty list never stands for
// "everything matches".
import type { CandidatesKind } from './types';
import type { PickTarget } from './pickGroups';

export interface CandidatesInfo {
  uri?: string | null;
  /** Number of candidates the daemon sent (0 or absent: any item can be picked). */
  count: number;
  kind?: CandidatesKind | null;
  /** The pick chooses the login of an ssh execution: candidates only rank. */
  login: boolean;
  targets: PickTarget[];
  hint?: string | null;
}

/** What the login pick is looking for, by target name. */
function loginWhat(targets: PickTarget[]): string {
  switch (targets[0]?.target) {
    case 'SSH_KEY':
      return 'SSH key';
    case 'SU_PASSWORD':
      return 'su password';
    case 'ENABLE_PASSWORD':
      return 'enable password';
    default:
      return 'login password';
  }
}

/** Candidates that limit the choice (a login pick's candidates do not). */
export function isRestricted(c: Pick<CandidatesInfo, 'count' | 'login'>): boolean {
  return c.count > 0 && !c.login;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The note above the picker; `null` when there is nothing to say. */
export function candidatesNote(c: CandidatesInfo): string | null {
  const n = c.count;
  const uri = c.uri ?? '';
  if (n === 0) {
    const search = c.hint ? ' (the search is prefilled with the host name; clear it to see all items)' : '';
    if (c.login) {
      const what = loginWhat(c.targets);
      if (what === 'SSH key') return `Search the vault for the SSH key of this host${search}.`;
      return `No login item has an ssh:// URI for this host. Search the vault for the item with the ${what}${search}.`;
    }
    if (c.targets.some((t) => t.selector === 'passkey')) {
      return `No passkey${c.hint ? ` for ${c.hint}` : ''} was found. Deny the request.`;
    }
    return c.uri ? `No item matches ${uri}. Search the vault for the item the agent means${search}.` : null;
  }
  if (c.login) {
    if (c.kind === 'uri_matches') return `${plural(n, 'login item matches', 'login items match')} ${uri} (listed first). Any other item can be picked.`;
    const what = c.kind === 'ssh_keys' ? plural(n, 'SSH key is', 'SSH keys are') : plural(n, 'item is', 'items are');
    return `${what} suggested for this host (listed first). Any other item can be picked.`;
  }
  const what =
    c.kind === 'uri_matches'
      ? `${uri}: ${plural(n, 'item matches', 'items match')}`
      : c.kind === 'same_name'
        ? plural(n, 'item has this name', 'items have this name')
        : c.kind === 'passkey'
          ? `${plural(n, 'item has', 'items have')} a passkey${c.hint ? ` for ${c.hint}` : ''}`
          : plural(n, 'item is offered', 'items are offered');
  return `${what} (only these are offered). Deny the request if the right item is not listed.`;
}

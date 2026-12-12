// "Confirm every use" of an item (`sesa_policy`) and of a request that needs a light confirmation.
import { accountOf } from './grants';
import type { ConfirmUse, ListedItem, PendingApproval } from './types';

/** The listed item a `vw://instance/account/scope/id` reference points at; null when it is not loaded. */
export function findItemByRef(items: ListedItem[], itemRef: string): ListedItem | null {
  const id = itemRef.split('/').pop() ?? '';
  const { account } = accountOf(itemRef);
  if (!id || !account) return null;
  return items.find((i) => i.item.id === id && i.account === account) ?? null;
}

/** Policy value the toggle button sets (the opposite of the current state). */
export function nextPolicy(li: Pick<ListedItem, 'confirm_always'>): 'always' | 'off' {
  return li.confirm_always ? 'off' : 'always';
}

export function policyButtonLabel(li: Pick<ListedItem, 'confirm_always'>): string {
  return li.confirm_always ? 'Stop confirming every use' : 'Confirm every use';
}

/** The light confirmation of a request covered by a live grant (`why: confirm_use`), or null. */
export function useConfirmation(p: Pick<PendingApproval, 'kind'>): ConfirmUse | null {
  return p.kind.type === 'access' && p.kind.why === 'confirm_use' ? (p.kind.confirm_use ?? { grant_id: '', reason: 'grant_flag' }) : null;
}

export function isUseConfirmation(p: Pick<PendingApproval, 'kind'>): boolean {
  return useConfirmation(p) !== null;
}

/** First characters of a grant id (`Use grant <short id> now?`). */
export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function useConfirmQuestion(c: ConfirmUse): string {
  return c.grant_id ? `Use grant ${shortId(c.grant_id)} now?` : 'Use the grant now?';
}

export function useConfirmReason(c: ConfirmUse): string {
  return c.reason === 'item_policy' ? 'The item asks for confirmation of every use.' : 'The grant asks for confirmation of every use.';
}

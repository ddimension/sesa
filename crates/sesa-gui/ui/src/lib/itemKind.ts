// Item types (Bitwarden cipher kinds) as shown in the pickers: a short label and a glyph.
// Candidate filtering for `uri:` requests (PickItem with `candidates`).
import type { ListedItem } from './types';

export type ItemKindName = 'login' | 'secure_note' | 'card' | 'identity' | 'ssh_key' | 'other';

export interface KindInfo {
  kind: ItemKindName;
  label: string;
}

const KINDS: Record<ItemKindName, KindInfo> = {
  login: { kind: 'login', label: 'login' },
  secure_note: { kind: 'secure_note', label: 'note' },
  card: { kind: 'card', label: 'card' },
  identity: { kind: 'identity', label: 'identity' },
  ssh_key: { kind: 'ssh_key', label: 'ssh key' },
  other: { kind: 'other', label: 'other' },
};

/** Display info of an item kind string; unknown kinds are `other`. */
export function kindInfo(kind: string | null | undefined): KindInfo {
  return KINDS[(kind ?? 'other') as ItemKindName] ?? KINDS.other;
}

/** `vw://<instance>/<account>/<uuid>` (a scope segment before the uuid is tolerated). */
export function parseCandidate(ref: string): { account: string; id: string } | null {
  if (!ref.startsWith('vw://')) return null;
  const parts = ref.slice('vw://'.length).split('/').filter((p) => p !== '');
  if (parts.length < 3) return null;
  return { account: parts[1], id: parts[parts.length - 1].toLowerCase() };
}

/**
 * Keeps only the items named by `candidates` (account + uuid). Without candidates the list is
 * unchanged (an ordinary item-less request).
 */
export function filterCandidates(items: ListedItem[], candidates: string[] | null | undefined): ListedItem[] {
  if (!candidates || candidates.length === 0) return items;
  const keep = candidates.map(parseCandidate).filter((c): c is { account: string; id: string } => c !== null);
  return items.filter((li) => keep.some((k) => k.account === li.account && k.id === li.item.id.toLowerCase()));
}

// Field picker glue: profiles (save / load) and selection helpers on top of the API.
import type { Api } from './api';
import { fromEntries, toEntries, type Builder } from './builder';
import type { ListedItem, PickOutput, ProfileView } from './types';

export interface Selection {
  account: string;
  itemId: string;
}

/** Saves the current selection as profile `name` (validated and written by Rust). */
export async function saveProfile(api: Api, name: string, sel: Selection, b: Builder, reason: string): Promise<PickOutput> {
  const out = await api.pickOutput(sel.account, sel.itemId, toEntries(b), reason);
  await api.profileSave(name.trim(), out.item_ref, out.map, reason.trim() || undefined);
  return out;
}

export interface Loaded {
  selection: Selection | null;
  builder: Builder;
  reason: string;
  /** Set if the profile's item is not in the current item list (account locked or item gone). */
  warning: string | null;
}

/** Loads profile `name` and resolves its item among `items`. */
export async function loadProfile(api: Api, name: string, items: ListedItem[]): Promise<Loaded> {
  const p: ProfileView = await api.profileLoad(name);
  const li = items.find(
    (x) => x.item.id === p.item_id && (p.account === null || x.account === p.account),
  );
  return {
    selection: li ? { account: li.account, itemId: li.item.id } : null,
    builder: fromEntries(p.entries),
    reason: p.reason ?? '',
    warning: li ? null : 'The item of this profile is not available (is its account unlocked?). The mapping is shown anyway.',
  };
}

// Item-less requests (`pick_item`, and the `pick_targets` of a `multi` request): the approver
// chooses an item and maps targets to its fields; targets may come from several items (groups).
import type { Api } from './api';
import { initRows, toEntries, type Row } from './mapping';
import { pickableFields } from './tree';
import type { DecideInput, ListedItem, MapEntry, PendingPart, PickGroup } from './types';

const ENABLE_TARGET = 'ENABLE_PASSWORD';
const ENABLE_FIELDS = ['enable_password', 'enable', 'enable_secret'];

/** The custom field holding an enable password, in the daemon's order of preference. */
function enableField(item: ListedItem): string | undefined {
  for (const name of ENABLE_FIELDS) {
    const f = item.item.fields.find((x) => x.selector.toLowerCase() === `field:${name}`);
    if (f) return f.selector;
  }
  return undefined;
}

export interface PickTarget {
  target: string;
  selector?: string | null;
}

/** Targets mapped from one item. */
export interface ChosenGroup {
  account: string;
  itemId: string;
  itemName: string;
  reprompt: boolean;
  entries: MapEntry[];
}

/** Targets that no group covers yet (in the agent's order). */
export function unmappedTargets(targets: PickTarget[], groups: ChosenGroup[]): PickTarget[] {
  const used = new Set(groups.flatMap((g) => g.entries.map((e) => e.target)));
  return targets.filter((t) => !used.has(t.target));
}

/** Every target in exactly one group, no extra targets, no empty group. */
export function pickComplete(targets: PickTarget[], groups: ChosenGroup[]): boolean {
  if (targets.length === 0) return true;
  if (groups.length === 0 || groups.some((g) => g.entries.length === 0)) return false;
  const all = groups.flatMap((g) => g.entries.map((e) => e.target));
  const want = new Set(targets.map((t) => t.target));
  return all.length === want.size && new Set(all).size === all.length && all.every((t) => want.has(t));
}

/** Rows for the mapping step: the item's non-empty fields; suggested ones are pre-assigned to open targets. */
export function initPickRows(item: ListedItem, open: PickTarget[], suggested: MapEntry[]): Row[] {
  const selectors = pickableFields(item.item.fields, open.some((t) => t.selector === 'passkey')).map((f) => f.selector);
  const rows = initRows(selectors, [], suggested).map((r) => ({ ...r, included: false }));
  const taken = new Set<string>();
  const assign = (selector: string, target: string) => {
    const r = rows.find((x) => x.selector === selector);
    if (!r || r.included || taken.has(target)) return;
    r.included = true;
    r.target = target;
    taken.add(target);
  };
  // 1. selectors the agent asked for, 2. convention-based suggestions whose name is an open target
  for (const t of open) if (t.selector && !(t.target === ENABLE_TARGET && enableField(item))) assign(t.selector, t.target);
  // A device's enable password may be a custom field of the login item (the daemon types it).
  for (const t of open) {
    const f = t.target === ENABLE_TARGET ? enableField(item) : undefined;
    if (f) assign(f, t.target);
  }
  // A target that asked for a field never gets a different one.
  for (const t of open.filter((x) => !x.selector)) {
    const s = suggested.find((e) => e.target === t.target);
    if (s) assign(s.selector, t.target);
  }
  return rows;
}

/** Targets that ask for a field the item does not have (or has only empty). */
export function missingFields(item: ListedItem, open: PickTarget[]): PickTarget[] {
  const have = new Set(item.item.fields.map((f) => f.selector));
  return open.filter((t) => t.selector && !have.has(t.selector) && !(t.target === ENABLE_TARGET && enableField(item)));
}

/** A group from the mapping rows of one item. */
export function groupFrom(item: ListedItem, rows: Row[]): ChosenGroup {
  return { account: item.account, itemId: item.item.id, itemName: item.item.name, reprompt: item.item.reprompt, entries: toEntries(rows) };
}

export function groupSummary(g: ChosenGroup): string {
  return g.entries.map((e) => `${e.target} ← ${e.selector}`).join(', ');
}

/** `DecideInput` part for the chosen groups: one group is `item` + `mapping`, several are `groups`. */
export async function pickDecision(
  groups: ChosenGroup[],
  build: Api['mappingBuild'],
  multi: boolean,
): Promise<Pick<DecideInput, 'item' | 'mapping' | 'groups'>> {
  if (groups.length === 0) return {};
  const built: PickGroup[] = [];
  for (const g of groups) built.push({ item: g.itemId, mapping: await build(g.entries) });
  if (built.length === 1 && !multi) return { item: built[0].item, mapping: built[0].mapping };
  return { groups: built };
}

/** Parts of a multi request that need a decision / are already covered. */
export function splitParts(parts: PendingPart[]): { open: PendingPart[]; covered: PendingPart[] } {
  return { open: parts.filter((p) => p.why), covered: parts.filter((p) => !p.why) };
}

/** Re-prompt items among the chosen groups and the open parts (names shown as a hint). */
export function repromptNames(groups: ChosenGroup[], parts: PendingPart[], items: ListedItem[]): string[] {
  const names = new Set(groups.filter((g) => g.reprompt).map((g) => g.itemName));
  for (const p of parts.filter((x) => x.why)) {
    const li = items.find((i) => i.item.id === p.item || p.item.endsWith(`/${i.item.id}`) || i.item.name === p.item || i.item.name === p.item_display);
    if (li?.item.reprompt) names.add(li.item.name);
  }
  return [...names];
}

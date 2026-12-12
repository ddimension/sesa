// Search scope picker logic (ADR 0011): the catalog tree, entry editing, coverage and a
// client-side preview that mirrors `sesa_core::scope` (used by the mock API and the tests; the
// real preview comes from the daemon). Names and placement only, never values.
import type { CatalogAccount, CatalogItem, ScopeEntry, ScopePreview, ScopeTarget } from './types';

export type ScopeNodeKind = 'instance' | 'account' | 'vault' | 'org' | 'collection' | 'folder' | 'item' | 'label';

export interface ScopeNode {
  id: string;
  kind: ScopeNodeKind;
  label: string;
  /** Absent for pure path labels (a `Infra/Switches` level that has no folder of its own). */
  target?: ScopeTarget;
  note?: string;
  /** Item nodes: the item kind (`login`, `card`, ...). */
  itemKind?: string;
  children: ScopeNode[];
}

/** `all`: the node and everything below; `direct`: only the items directly in it. */
export type Cover = 'all' | 'direct' | null;

export const isTree = (t: ScopeTarget) => t.type === 'folder' || t.type === 'collection';

/** Stable identity of a target (ignores `this_level_only`). */
export function targetKey(t: ScopeTarget): string {
  switch (t.type) {
    case 'instance': return `instance:${t.instance}`;
    case 'account': return `account:${t.account}`;
    case 'vault': return `vault:${t.account}`;
    case 'org': return `org:${t.account}:${t.org}`;
    case 'collection': return `collection:${t.account}:${t.org}:${t.collection}`;
    case 'folder': return `folder:${t.account}:${t.folder}`;
    case 'item': return `item:${t.account}:${t.item}`;
  }
}

export function findEntry(entries: ScopeEntry[], t: ScopeTarget): ScopeEntry | undefined {
  const k = targetKey(t);
  return entries.find((e) => targetKey(e) === k);
}

/** Adds the target (recursive by default) or removes it. */
export function toggleTarget(entries: ScopeEntry[], t: ScopeTarget): ScopeEntry[] {
  if (findEntry(entries, t)) return removeTarget(entries, t);
  return [...entries, { ...t }];
}

export function removeTarget(entries: ScopeEntry[], t: ScopeTarget): ScopeEntry[] {
  const k = targetKey(t);
  return entries.filter((e) => targetKey(e) !== k);
}

/** Switches `this_level_only` of a folder/collection entry. */
export function setLevelOnly(entries: ScopeEntry[], t: ScopeTarget, on: boolean): ScopeEntry[] {
  const k = targetKey(t);
  return entries.map((e) => {
    if (targetKey(e) !== k) return e;
    const { this_level_only: _drop, ...rest } = e;
    return (on ? { ...rest, this_level_only: true } : rest) as ScopeEntry;
  });
}

/** Cover of a child given the cover of its parent and the parent's own entry. */
export function childCover(cover: Cover, parent: ScopeNode, child: ScopeNode, entries: ScopeEntry[]): Cover {
  const own = parent.target ? findEntry(entries, parent.target) : undefined;
  const ownCover: Cover = own ? (own.this_level_only ? 'direct' : 'all') : null;
  const eff: Cover = cover === 'all' || ownCover === 'all' ? 'all' : cover === 'direct' || ownCover === 'direct' ? 'direct' : null;
  if (eff === 'all') return 'all';
  if (eff === 'direct') return child.kind === 'item' ? 'all' : null;
  return null;
}

/** Cover of a root node (no parent). */
export const rootCover = (): Cover => null;

const cmp = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: 'base' }) || (a < b ? -1 : a > b ? 1 : 0);

interface TrieHost {
  node: ScopeNode;
  byPath: Map<string, ScopeNode>;
}

/** Adds `name` (`A/B/C`) below the host as nested nodes; the last one gets `make`'s result. */
function addPath(host: TrieHost, name: string, idPrefix: string, make: (label: string) => ScopeNode): ScopeNode {
  const parts = name.split('/');
  let parent = host.node;
  let path = '';
  let last = parent;
  parts.forEach((p, i) => {
    path = i === 0 ? p : `${path}/${p}`;
    const isLast = i === parts.length - 1;
    let n = host.byPath.get(path);
    if (!n || (isLast && n.kind === 'label')) {
      const made = isLast ? make(p) : { id: `${idPrefix}/${path}`, kind: 'label' as const, label: p, children: [] as ScopeNode[] };
      if (n) {
        // A label placeholder that now has a real folder/collection of the same name.
        made.children = n.children;
        parent.children[parent.children.indexOf(n)] = made;
      } else {
        parent.children.push(made);
      }
      n = made;
      host.byPath.set(path, n);
    }
    parent = n;
    last = n;
  });
  return last;
}

function itemNode(a: CatalogAccount, i: CatalogItem, parentId: string): ScopeNode {
  return { id: `${parentId}/item:${i.id}`, kind: 'item', label: i.name, note: i.kind.replace('_', ' '), itemKind: i.kind, target: { type: 'item', account: a.account, item: i.id }, children: [] };
}

function sortTree(n: ScopeNode) {
  n.children.sort((x, y) => (x.kind === 'item' ? 1 : 0) - (y.kind === 'item' ? 1 : 0) || cmp(x.label, y.label));
  n.children.forEach(sortTree);
}

/** instance > account > Personal vault (folders nested by `/`) and organizations (collections nested by `/`) > items. */
export function buildScopeTree(catalog: CatalogAccount[]): ScopeNode[] {
  const roots: ScopeNode[] = [];
  for (const a of catalog) {
    let inst = roots.find((r) => r.id === `i:${a.instance}`);
    if (!inst) {
      inst = { id: `i:${a.instance}`, kind: 'instance', label: a.instance, target: { type: 'instance', instance: a.instance }, children: [] };
      roots.push(inst);
    }
    const acc: ScopeNode = { id: `${inst.id}/a:${a.account}`, kind: 'account', label: a.account, target: { type: 'account', account: a.account }, note: a.unlocked ? undefined : 'locked', children: [] };
    inst.children.push(acc);
    if (!a.unlocked) continue;
    const vault: ScopeNode = { id: `${acc.id}/vault`, kind: 'vault', label: 'Personal vault', target: { type: 'vault', account: a.account }, children: [] };
    acc.children.push(vault);
    const vhost: TrieHost = { node: vault, byPath: new Map() };
    const folderNodes = new Map<string, ScopeNode>();
    [...a.folders].sort((x, y) => cmp(x.name, y.name)).forEach((f) => {
      const n = addPath(vhost, f.name, `${vault.id}/f`, (label) => ({ id: `${vault.id}/f:${f.id}`, kind: 'folder', label, target: { type: 'folder', account: a.account, folder: f.id }, children: [] }));
      folderNodes.set(f.id, n);
    });
    for (const i of a.items.filter((x) => !x.org)) {
      const parent = (i.folder && folderNodes.get(i.folder)) || vault;
      parent.children.push(itemNode(a, i, parent.id));
    }
    for (const o of a.orgs) {
      const org: ScopeNode = { id: `${acc.id}/o:${o.id}`, kind: 'org', label: o.name, target: { type: 'org', account: a.account, org: o.id }, children: [] };
      acc.children.push(org);
      const ohost: TrieHost = { node: org, byPath: new Map() };
      const colNodes = new Map<string, ScopeNode>();
      a.collections.filter((c) => c.org_id === o.id).sort((x, y) => cmp(x.name, y.name)).forEach((c) => {
        const n = addPath(ohost, c.name, `${org.id}/c`, (label) => ({ id: `${org.id}/c:${c.id}`, kind: 'collection', label, target: { type: 'collection', account: a.account, org: o.id, collection: c.id }, children: [] }));
        colNodes.set(c.id, n);
      });
      for (const i of a.items.filter((x) => x.org === o.id)) {
        const cols = i.collections.map((c) => colNodes.get(c)).filter((n): n is ScopeNode => !!n);
        if (cols.length === 0) org.children.push(itemNode(a, i, org.id));
        for (const c of cols) c.children.push(itemNode(a, i, c.id));
      }
    }
  }
  roots.forEach(sortTree);
  return roots;
}

/** Search: a node stays when it or a descendant matches; a matching container keeps its subtree. */
export function filterScopeTree(nodes: ScopeNode[], query: string): ScopeNode[] {
  const q = query.trim().toLowerCase();
  if (!q) return nodes;
  const walk = (n: ScopeNode): ScopeNode | null => {
    if (n.label.toLowerCase().includes(q)) return n;
    const kids = n.children.map(walk).filter((c): c is ScopeNode => c !== null);
    return kids.length > 0 ? { ...n, children: kids } : null;
  };
  return nodes.map(walk).filter((n): n is ScopeNode => n !== null);
}

/** True if `candidate` is `base` or below it (`base/...`); `levelOnly` limits it to `base`. */
export function nameInTree(base: string, candidate: string, levelOnly: boolean): boolean {
  return candidate === base || (!levelOnly && candidate.startsWith(base + '/'));
}

/** Items covered by the entries, mirroring `sesa_core::scope::SearchScope::resolve`. */
export function previewScope(catalog: CatalogAccount[], entries: ScopeEntry[], limit = 100): ScopePreview {
  const hits: { account: string; item: CatalogItem; path: string }[] = [];
  for (const a of catalog) {
    if (!a.unlocked) continue;
    const mine = entries.filter((e) => ('account' in e && e.account === a.account) || (e.type === 'instance' && e.instance === a.instance));
    if (mine.length === 0) continue;
    const all = mine.some((e) => e.type === 'instance' || e.type === 'account');
    const personal = mine.some((e) => e.type === 'vault');
    const orgs = new Set(mine.filter((e) => e.type === 'org').map((e) => (e as { org: string }).org));
    const items = new Set(mine.filter((e) => e.type === 'item').map((e) => (e as { item: string }).item));
    const folders = new Set<string>();
    const cols = new Set<string>();
    for (const e of mine) {
      if (e.type === 'folder') {
        const base = a.folders.find((f) => f.id === e.folder);
        if (base) a.folders.filter((f) => nameInTree(base.name, f.name, !!e.this_level_only)).forEach((f) => folders.add(f.id));
      } else if (e.type === 'collection') {
        const base = a.collections.find((c) => c.id === e.collection);
        if (base) a.collections.filter((c) => c.org_id === e.org && nameInTree(base.name, c.name, !!e.this_level_only)).forEach((c) => cols.add(c.id));
      }
    }
    const orgName = (id: string) => a.orgs.find((o) => o.id === id)?.name ?? id;
    for (const i of a.items) {
      const ok = all || items.has(i.id) || (i.org === null ? personal || (i.folder !== null && folders.has(i.folder)) : orgs.has(i.org) || i.collections.some((c) => cols.has(c)));
      if (!ok) continue;
      const colNames = i.collections.map((c) => a.collections.find((x) => x.id === c)?.name ?? '').sort().join(', ');
      const where = i.org === null ? ['Personal vault', i.folder ? (a.folders.find((f) => f.id === i.folder)?.name ?? '') : ''] : [orgName(i.org), colNames];
      hits.push({ account: a.account, item: i, path: [a.instance, a.account, ...where.filter(Boolean)].join(' › ') });
    }
  }
  hits.sort((x, y) => cmp(x.item.name, y.item.name) || cmp(x.item.id, y.item.id));
  return { total: hits.length, items: hits.slice(0, limit).map((h) => ({ account: h.account, id: h.item.id, name: h.item.name, path: h.path })) };
}

/** Short label of an entry kind. */
export const KIND_LABEL: Record<ScopeNodeKind, string> = {
  instance: 'server', account: 'account', vault: 'vault', org: 'organization', collection: 'collection', folder: 'folder', item: 'item', label: '',
};

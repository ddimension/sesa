// Item tree of the field picker: instance > account > personal / organization > collection >
// item > fields. Only names and types are shown, never values; `agent_*` fields and `*` are hidden.
import { formatSize } from './format';
import type { AccountStatus, FieldDescriptor, ListedItem, VaultScope } from './types';

export type NodeKind = 'instance' | 'account' | 'scope' | 'collection' | 'item' | 'field';

export interface TreeNode {
  id: string;
  kind: NodeKind;
  label: string;
  /** Extra text (account status, field type). */
  note?: string;
  children: TreeNode[];
  item?: ListedItem;
  field?: FieldDescriptor;
  account?: string;
  status?: AccountStatus['status'];
  /** Lowercase label, computed once in `buildTree` (items only). */
  lc?: string;
  /** Pickable fields of an item and their lowercase labels; the field nodes are built on demand (`fieldNodes`). */
  pf?: FieldDescriptor[];
  flc?: string[];
  fieldCache?: TreeNode[];
  /** Search result item whose `children` are only the matching fields. */
  matched?: boolean;
}

export function isAgentField(selector: string): boolean {
  return /^field:"?agent_/i.test(selector);
}

/** Attachment fields (`attachment:<file name>`): delivered as files, never as environment values. */
export function isAttachment(f: FieldDescriptor): boolean {
  return f.selector.startsWith('attachment:') || f.selector.startsWith('attachment#');
}

/** Regular fields first, then the attachments (stable within both groups). */
export function groupFields(fields: FieldDescriptor[]): { fields: FieldDescriptor[]; attachments: FieldDescriptor[] } {
  return { fields: fields.filter((f) => !isAttachment(f)), attachments: fields.filter(isAttachment) };
}

export function pickableFields(fields: FieldDescriptor[], passkey = false): FieldDescriptor[] {
  // a passkey (ADR 0046) is never a value of a mapping: offered only to a passkey request
  const g = groupFields(fields.filter((f) => f.selector !== '*' && !isAgentField(f.selector) && (passkey || f.selector !== 'passkey')));
  return [...g.fields, ...g.attachments];
}

/** Short type of a field for display (`secret` fields are marked, values are never shown). */
export function fieldType(f: FieldDescriptor): string {
  if (isAttachment(f)) return f.size != null ? `attachment, ${formatSize(f.size)}` : 'attachment';
  const base = f.linked_to ? `linked -> ${f.linked_to}` : f.selector.startsWith('field:') ? 'custom' : f.selector.replace(/\[\d+\]$/, '');
  return f.secret ? `${base}, secret` : base;
}

/** Human name of a field: card and identity fields carry a label (`Card number`), others show the selector. */
export function fieldName(kind: string, f: FieldDescriptor): string {
  if (isAttachment(f)) return f.label.replace(/^Attachment: /, '') || f.selector;
  return (kind === 'card' || kind === 'identity' || f.linked_to) && f.label ? f.label : f.selector;
}

function scopeKeys(s: VaultScope): { scope: string; collection: string | null } {
  if (s === 'personal') return { scope: 'Personal', collection: null };
  return { scope: `Organization ${s.org.org}`, collection: s.org.collection ?? '(no collection)' };
}

function child(index: Map<string, TreeNode>, parent: TreeNode, id: string, kind: NodeKind, label: string): TreeNode {
  let n = index.get(id);
  if (!n) {
    n = { id, kind, label, children: [] };
    index.set(id, n);
    parent.children.push(n);
  }
  return n;
}

const collator = new Intl.Collator();

/** Builds the tree from the item list and the account status (which also supplies the instance). */
export function buildTree(items: ListedItem[], accounts: AccountStatus[]): TreeNode[] {
  const roots: TreeNode[] = [];
  const root = { id: '', kind: 'instance' as const, label: '', children: roots };
  const index = new Map<string, TreeNode>();
  for (const a of accounts) {
    const inst = child(index, root, `i:${a.instance}`, 'instance', a.instance);
    const acc = child(index, inst, `a:${a.account}`, 'account', a.account);
    acc.account = a.account;
    acc.status = a.status;
    acc.note = a.status.replace('_', ' ');
  }
  const accountNode = new Map<string, TreeNode>();
  for (const a of accounts) {
    const acc = index.get(`a:${a.account}`);
    if (acc) accountNode.set(a.account, acc);
  }
  for (const li of items) {
    const acc = accountNode.get(li.account);
    if (!acc) continue;
    const { scope, collection } = scopeKeys(li.item.scope);
    const sn = child(index, acc, `${acc.id}/s:${scope}`, 'scope', scope);
    const parent = collection === null ? sn : child(index, sn, `${sn.id}/c:${collection}`, 'collection', collection);
    const pf = pickableFields(li.item.fields);
    parent.children.push({
      id: `${parent.id}/n:${li.item.id}`,
      kind: 'item',
      label: li.item.name,
      lc: li.item.name.toLowerCase(),
      note: li.item.kind,
      item: li,
      account: li.account,
      children: [],
      pf,
      flc: pf.map((f) => fieldName(li.item.kind, f).toLowerCase()),
    });
  }
  const sort = (ns: TreeNode[]) => {
    ns.sort((a, b) => collator.compare(a.label, b.label));
    for (const n of ns) if (n.kind !== 'item') sort(n.children);
  };
  sort(roots);
  return roots;
}

/** Field nodes of an item (built on first use and cached). */
export function fieldNodes(n: TreeNode, only?: (i: number) => boolean): TreeNode[] {
  if (n.kind !== 'item' || !n.item || !n.pf) return [];
  const li = n.item;
  const make = (f: FieldDescriptor): TreeNode => ({
    id: `${n.id}/f:${f.selector}`,
    kind: 'field',
    label: fieldName(li.item.kind, f),
    note: fieldType(f),
    field: f,
    item: li,
    account: li.account,
    children: [],
  });
  if (only) return n.pf.flatMap((f, i) => (only(i) ? [make(f)] : []));
  return (n.fieldCache ??= n.pf.map(make));
}

/** Queries shorter than this (trimmed) do not filter. */
export const MIN_QUERY = 2;
export const DEFAULT_RESULT_LIMIT = 200;

export interface FilterResult {
  nodes: TreeNode[];
  /** Matching items in the whole tree. */
  total: number;
  /** Matching items included in `nodes` (at most the limit). */
  shown: number;
}

/**
 * Finds items whose name (or, with `fields`, a field label) contains `query` (case-insensitive).
 * Container names (instance, account, scope, collection) are not matched, so they do not pull in
 * their subtree. The result keeps the path to at most `limit` matching items in tree order; an item
 * that matched through field labels carries only those fields (`matched`). Queries shorter than
 * `MIN_QUERY` return the tree unchanged.
 */
export function filterTree(nodes: TreeNode[], query: string, opts: { limit?: number; fields?: boolean } = {}): FilterResult {
  const q = query.trim().toLowerCase();
  if (q.length < MIN_QUERY) return { nodes, total: 0, shown: 0 };
  const limit = opts.limit ?? DEFAULT_RESULT_LIMIT;
  const withFields = opts.fields ?? true;
  let total = 0;
  let shown = 0;
  const walk = (ns: TreeNode[]): TreeNode[] => {
    const out: TreeNode[] = [];
    for (const n of ns) {
      if (n.kind === 'item') {
        const byName = (n.lc ?? n.label.toLowerCase()).includes(q);
        let hits: number[] | null = null;
        if (withFields && n.flc) {
          for (let i = 0; i < n.flc.length; i++) {
            if (n.flc[i].includes(q)) (hits ??= []).push(i);
          }
        }
        if (!byName && !hits) continue;
        total++;
        if (shown >= limit) continue;
        shown++;
        if (hits) {
          const set = new Set(hits);
          out.push({ ...n, matched: true, children: fieldNodes(n, (i) => set.has(i)) });
        } else out.push(n);
      } else if (n.children.length > 0) {
        const kids = walk(n.children);
        if (kids.length > 0) out.push({ ...n, children: kids });
      }
    }
    return out;
  };
  const result = walk(nodes);
  return { nodes: result, total, shown };
}

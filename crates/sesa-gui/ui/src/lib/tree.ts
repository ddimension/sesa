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

export function pickableFields(fields: FieldDescriptor[]): FieldDescriptor[] {
  const g = groupFields(fields.filter((f) => f.selector !== '*' && !isAgentField(f.selector)));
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

function child(parent: TreeNode, id: string, kind: NodeKind, label: string): TreeNode {
  let n = parent.children.find((c) => c.id === id);
  if (!n) {
    n = { id, kind, label, children: [] };
    parent.children.push(n);
  }
  return n;
}

/** Builds the tree from the item list and the account status (which also supplies the instance). */
export function buildTree(items: ListedItem[], accounts: AccountStatus[]): TreeNode[] {
  const roots: TreeNode[] = [];
  const root = { id: '', kind: 'instance' as const, label: '', children: roots };
  for (const a of accounts) {
    const inst = child(root, `i:${a.instance}`, 'instance', a.instance);
    const acc = child(inst, `a:${a.account}`, 'account', a.account);
    acc.account = a.account;
    acc.status = a.status;
    acc.note = a.status.replace('_', ' ');
  }
  const instanceOf = new Map(accounts.map((a) => [a.account, a.instance]));
  for (const li of items) {
    const inst = instanceOf.get(li.account);
    if (inst === undefined) continue;
    const acc = roots.find((r) => r.id === `i:${inst}`)?.children.find((c) => c.id === `a:${li.account}`);
    if (!acc) continue;
    const { scope, collection } = scopeKeys(li.item.scope);
    const sn = child(acc, `${acc.id}/s:${scope}`, 'scope', scope);
    const parent = collection === null ? sn : child(sn, `${sn.id}/c:${collection}`, 'collection', collection);
    const node: TreeNode = {
      id: `${parent.id}/n:${li.item.id}`,
      kind: 'item',
      label: li.item.name,
      note: li.item.kind,
      item: li,
      account: li.account,
      children: pickableFields(li.item.fields).map((f) => ({
        id: `${parent.id}/n:${li.item.id}/f:${f.selector}`,
        kind: 'field' as const,
        label: fieldName(li.item.kind, f),
        note: fieldType(f),
        field: f,
        item: li,
        account: li.account,
        children: [],
      })),
    };
    parent.children.push(node);
  }
  const sort = (ns: TreeNode[]) => {
    ns.sort((a, b) => (a.kind === 'field' ? 0 : a.label.localeCompare(b.label)));
    ns.forEach((n) => sort(n.children));
  };
  sort(roots);
  return roots;
}

/**
 * Keeps nodes that match `query` (case-insensitive substring of label) or have a matching
 * descendant. A matching node keeps its whole subtree. Empty query returns the tree unchanged.
 */
export function filterTree(nodes: TreeNode[], query: string): TreeNode[] {
  const q = query.trim().toLowerCase();
  if (!q) return nodes;
  const walk = (ns: TreeNode[]): TreeNode[] =>
    ns.flatMap((n) => {
      if (n.label.toLowerCase().includes(q)) return [n];
      const kids = walk(n.children);
      return kids.length > 0 ? [{ ...n, children: kids }] : [];
    });
  return walk(nodes);
}

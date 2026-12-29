import { describe, expect, it } from 'vitest';
import { buildTree, fieldNodes, filterTree, isAgentField, pickableFields, type TreeNode } from './tree';
import type { AccountStatus, ListedItem } from './types';

const accounts: AccountStatus[] = [
  { account: 'alice', instance: 'home', status: 'unlocked' },
  { account: 'bob', instance: 'work', status: 'locked' },
];
const item = (id: string, name: string, scope: ListedItem['item']['scope'], account = 'alice'): ListedItem => ({
  account,
  item: {
    id,
    name,
    scope,
    kind: 'login',
    reprompt: false,
    writable: true,
    revision: '2026-01-01T00:00:00Z',
    fields: [
      { selector: 'username', label: 'Username', secret: false },
      { selector: 'password', label: 'Password', secret: true },
      { selector: 'field:agent_grants', label: 'agent', secret: false },
      { selector: '*', label: 'all', secret: false },
    ],
  },
});
const items = [
  item('1', 'GitHub', 'personal'),
  item('2', 'Deploy key', { org: { org: 'acme', collection: 'ci' } }),
  item('3', 'Wiki', { org: { org: 'acme', collection: null } }),
];

describe('item tree', () => {
  const tree = buildTree(items, accounts);

  it('nests instance > account > scope > collection > item > fields', () => {
    expect(tree.map((n) => n.label)).toEqual(['home', 'work']);
    const alice = tree[0].children[0];
    expect(alice).toMatchObject({ label: 'alice', status: 'unlocked' });
    expect(alice.children.map((n) => n.label)).toEqual(['Organization acme', 'Personal']);
    const acme = alice.children[0];
    expect(acme.children.map((n) => n.label).sort()).toEqual(['(no collection)', 'ci']);
    const gh = alice.children[1].children[0];
    expect(gh.kind).toBe('item');
    // Field nodes are built lazily; agent_* and `*` are hidden, types are shown, values never exist here.
    expect(gh.children).toEqual([]);
    const fields = fieldNodes(gh);
    expect(fields.map((f) => f.label)).toEqual(['username', 'password']);
    expect(fields[1].note).toBe('password, secret');
    expect(fieldNodes(gh)).toBe(fields);
  });

  it('keeps locked accounts without items', () => {
    expect(tree[1].children[0]).toMatchObject({ label: 'bob', status: 'locked', children: [] });
  });

  it('filters items by name and field label and keeps the path', () => {
    const f = filterTree(tree, 'deploy');
    expect(f.nodes).toHaveLength(1);
    expect(f.nodes[0].children[0].children[0].children[0].label).toBe('ci');
    expect(f).toMatchObject({ total: 1, shown: 1 });
    // A field label match keeps the item with only the matching fields.
    const p = filterTree(tree, 'PASSWORD');
    expect(p.total).toBe(3);
    const gh = p.nodes[0].children[0].children[1].children[0];
    expect(gh.matched).toBe(true);
    expect(gh.children.map((c) => c.label)).toEqual(['password']);
    expect(filterTree(tree, 'nomatch').nodes).toEqual([]);
    // Without field matching (pickers that hide fields) only names count.
    expect(filterTree(tree, 'password', { fields: false }).nodes).toEqual([]);
  });

  it('does not filter short queries', () => {
    expect(filterTree(tree, '  ').nodes).toBe(tree);
    expect(filterTree(tree, ' a ').nodes).toBe(tree);
  });

  it('container names do not pull in their subtree', () => {
    expect(filterTree(tree, 'acme').nodes).toEqual([]);
    expect(filterTree(tree, 'alice').total).toBe(0);
  });

  it('caps the matching items in tree order and counts all', () => {
    const r = filterTree(tree, 'password', { limit: 2 });
    expect(r).toMatchObject({ total: 3, shown: 2 });
    const names: string[] = [];
    const walk = (ns: TreeNode[]) => ns.forEach((n) => (n.kind === 'item' ? names.push(n.label) : walk(n.children)));
    walk(r.nodes);
    expect(names).toHaveLength(2);
  });

  it('detects agent fields', () => {
    expect(isAgentField('field:agent_status')).toBe(true);
    expect(isAgentField('field:"Agent_x"')).toBe(true);
    expect(isAgentField('field:other')).toBe(false);
  });
});

describe('large vault', () => {
  const big: ListedItem[] = [];
  const bigAccounts: AccountStatus[] = ['a1', 'a2', 'a3'].map((account) => ({ account, instance: 'corp', status: 'unlocked' as const }));
  for (let i = 0; i < 20000; i++) {
    const li = item(`id${i}`, `Item ${i}`, { org: { org: 'org', collection: `col${i % 20}` } }, bigAccounts[i % 3].account);
    li.item.fields = Array.from({ length: 8 }, (_, k) => ({ selector: `field:f${k}`, label: `Field ${k}`, secret: k === 0 }));
    big.push(li);
  }

  it('builds fast and bounds the rendered nodes of a broad query', () => {
    let t0 = performance.now();
    const tree = buildTree(big, bigAccounts);
    const buildMs = performance.now() - t0;
    t0 = performance.now();
    const r = filterTree(tree, 'it');
    const filterMs = performance.now() - t0;
    console.log(`buildTree ${buildMs.toFixed(0)} ms, filterTree ${filterMs.toFixed(0)} ms`);
    expect(buildMs).toBeLessThan(1500);
    expect(filterMs).toBeLessThan(500);
    expect(r.total).toBe(20000);
    expect(r.shown).toBe(200);
    let nodes = 0;
    const count = (ns: TreeNode[]) => ns.forEach((n) => { nodes++; count(n.children); });
    count(r.nodes);
    // 200 items plus their path (instance, account, scope, collection); items carry no field children.
    expect(nodes).toBeLessThan(200 + 3 * 20 + 20);
  });
});

describe('passkey field (ADR 0046)', () => {
  it('is only pickable for a passkey request', () => {
    const fields = [
      { selector: 'password', label: 'Password', secret: true },
      { selector: 'passkey', label: 'Passkey', secret: true },
    ];
    expect(pickableFields(fields).map((f) => f.selector)).toEqual(['password']);
    expect(pickableFields(fields, true).map((f) => f.selector)).toEqual(['password', 'passkey']);
  });
});

import { describe, expect, it } from 'vitest';
import { buildTree, filterTree, isAgentField } from './tree';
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
    // agent_* and `*` are hidden; types are shown, values never exist here.
    expect(gh.children.map((f) => f.label)).toEqual(['username', 'password']);
    expect(gh.children[1].note).toBe('password, secret');
  });

  it('keeps locked accounts without items', () => {
    expect(tree[1].children[0]).toMatchObject({ label: 'bob', status: 'locked', children: [] });
  });

  it('filters by any level and keeps the path', () => {
    const f = filterTree(tree, 'deploy');
    expect(f).toHaveLength(1);
    expect(f[0].children[0].children[0].children[0].label).toBe('ci');
    expect(filterTree(tree, 'PASSWORD')[0].children[0].children[0].children[0].children).toHaveLength(1);
    expect(filterTree(tree, 'nomatch')).toEqual([]);
    expect(filterTree(tree, '  ')).toBe(tree);
    // A matching container keeps its whole subtree.
    expect(filterTree(tree, 'acme')[0].children[0].children[0].children).toHaveLength(2);
  });

  it('detects agent fields', () => {
    expect(isAgentField('field:agent_status')).toBe(true);
    expect(isAgentField('field:"Agent_x"')).toBe(true);
    expect(isAgentField('field:other')).toBe(false);
  });
});

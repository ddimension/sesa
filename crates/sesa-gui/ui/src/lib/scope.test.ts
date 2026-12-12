import { describe, expect, it } from 'vitest';
import { buildScopeTree, childCover, filterScopeTree, findEntry, nameInTree, previewScope, removeTarget, setLevelOnly, toggleTarget, type ScopeNode } from './scope';
import type { CatalogAccount, ScopeEntry, ScopeTarget } from './types';

const catalog: CatalogAccount[] = [
  {
    account: 'alice',
    instance: 'home',
    unlocked: true,
    folders: [
      { id: 'f1', name: 'Infra' },
      { id: 'f2', name: 'Infra/Switches' },
      { id: 'f3', name: 'Infra/Switches/Core' },
      { id: 'f4', name: 'Infrastructure' },
      { id: 'f5', name: 'Deep/Only/Leaf' },
    ],
    orgs: [{ id: 'o1', name: 'Acme' }],
    collections: [
      { id: 'c1', org_id: 'o1', name: 'Infra', writable: true },
      { id: 'c2', org_id: 'o1', name: 'Infra/Switches', writable: true },
      { id: 'c3', org_id: 'o1', name: 'Infra/Switches/Core', writable: true },
    ],
    items: [
      { id: 'i1', name: 'Mail', kind: 'login', folder: null, org: null, collections: [] },
      { id: 'i2', name: 'Router', kind: 'login', folder: 'f2', org: null, collections: [] },
      { id: 'i3', name: 'Core switch', kind: 'login', folder: 'f3', org: null, collections: [] },
      { id: 'i4', name: 'Infrastructure wiki', kind: 'login', folder: 'f4', org: null, collections: [] },
      { id: 'i5', name: 'NetBox', kind: 'login', folder: null, org: 'o1', collections: ['c1'] },
      { id: 'i6', name: 'Edge', kind: 'login', folder: null, org: 'o1', collections: ['c2', 'c3'] },
    ],
  },
  { account: 'bob', instance: 'work', unlocked: false, folders: [], orgs: [], collections: [], items: [] },
];
const folder = (id: string): ScopeTarget => ({ type: 'folder', account: 'alice', folder: id });
const coll = (id: string): ScopeTarget => ({ type: 'collection', account: 'alice', org: 'o1', collection: id });
const names = (e: ScopeEntry[]) => previewScope(catalog, e).items.map((i) => i.name);

describe('scope preview', () => {
  it('folders are recursive by prefix and respect the slash boundary', () => {
    expect(names([{ ...folder('f1') }])).toEqual(['Core switch', 'Router']);
    expect(names([{ ...folder('f1'), this_level_only: true }])).toEqual([]);
    expect(names([{ ...folder('f2'), this_level_only: true }])).toEqual(['Router']);
  });
  it('collections dedupe items in several matching collections', () => {
    expect(names([{ ...coll('c1') }])).toEqual(['Edge', 'NetBox']);
    expect(names([{ ...coll('c2') }, { ...coll('c3') }])).toEqual(['Edge']);
    expect(previewScope(catalog, [{ ...coll('c2') }]).total).toBe(1);
  });
  it('instance, account, vault, org and item entries', () => {
    expect(previewScope(catalog, [{ type: 'instance', instance: 'home' }]).total).toBe(6);
    expect(previewScope(catalog, [{ type: 'account', account: 'bob' }]).total).toBe(0);
    expect(names([{ type: 'vault', account: 'alice' }])).toEqual(['Core switch', 'Infrastructure wiki', 'Mail', 'Router']);
    expect(names([{ type: 'org', account: 'alice', org: 'o1' }])).toEqual(['Edge', 'NetBox']);
    expect(names([{ type: 'item', account: 'alice', item: 'i1' }])).toEqual(['Mail']);
  });
  it('the preview shows the path', () => {
    expect(previewScope(catalog, [{ type: 'item', account: 'alice', item: 'i6' }]).items[0].path).toBe('home › alice › Acme › Infra/Switches, Infra/Switches/Core');
  });
  it('limits the list but not the total', () => {
    const p = previewScope(catalog, [{ type: 'instance', instance: 'home' }], 2);
    expect(p.total).toBe(6);
    expect(p.items).toHaveLength(2);
  });
});

describe('entry editing', () => {
  it('toggles, switches the level and removes', () => {
    let e = toggleTarget([], folder('f1'));
    expect(e).toEqual([folder('f1')]);
    e = setLevelOnly(e, folder('f1'), true);
    expect(findEntry(e, folder('f1'))?.this_level_only).toBe(true);
    e = setLevelOnly(e, folder('f1'), false);
    expect('this_level_only' in e[0]).toBe(false);
    expect(toggleTarget(e, folder('f1'))).toEqual([]);
    expect(removeTarget([{ ...folder('f1') }, { ...folder('f2') }], folder('f1'))).toHaveLength(1);
  });
  it('name rule', () => {
    expect(nameInTree('Infra', 'Infra/A', false)).toBe(true);
    expect(nameInTree('Infra', 'Infra/A', true)).toBe(false);
    expect(nameInTree('Infra', 'Infrastructure', false)).toBe(false);
  });
});

describe('scope tree', () => {
  const tree = buildScopeTree(catalog);
  const find = (n: ScopeNode[], label: string): ScopeNode | undefined => {
    for (const x of n) {
      if (x.label === label) return x;
      const c = find(x.children, label);
      if (c) return c;
    }
  };
  it('nests folders and collections by name and lists items below them', () => {
    const acc = tree[0].children[0];
    const vault = acc.children.find((c) => c.kind === 'vault')!;
    const infra = vault.children.find((c) => c.label === 'Infra')!;
    expect(infra.kind).toBe('folder');
    expect(infra.children.map((c) => c.label)).toEqual(['Switches']);
    expect(find([infra], 'Core')?.children.map((c) => c.label)).toEqual(['Core switch']);
    const org = acc.children.find((c) => c.kind === 'org')!;
    expect(org.children.map((c) => c.label)).toEqual(['Infra']);
    // an item in two collections appears under both
    expect(find([org], 'Switches')?.children.some((c) => c.label === 'Edge')).toBe(true);
    expect(find([org], 'Core')?.children.some((c) => c.label === 'Edge')).toBe(true);
  });
  it('path levels without a folder are plain labels', () => {
    const only = find(tree, 'Only')!;
    expect(only.kind).toBe('label');
    expect(only.target).toBeUndefined();
    expect(find(tree, 'Leaf')?.kind).toBe('folder');
  });
  it('locked accounts have no children', () => {
    expect(tree[1].children[0].children).toEqual([]);
    expect(tree[1].children[0].note).toBe('locked');
  });
  it('search keeps paths and the subtree of a match', () => {
    const f = filterScopeTree(tree, 'switches');
    expect(f.length).toBe(1);
    expect(find(f, 'Core switch')).toBeDefined();
    expect(find(f, 'Mail')).toBeUndefined();
    expect(filterScopeTree(tree, 'zzz')).toEqual([]);
  });
  it('coverage flows down, this-level-only covers only direct items', () => {
    const infra = find(tree[0].children[0].children.filter((c) => c.kind === 'vault'), 'Infra')!;
    const sw = infra.children[0];
    expect(childCover(null, infra, sw, [{ ...folder('f1') }])).toBe('all');
    expect(childCover(null, infra, sw, [{ ...folder('f1'), this_level_only: true }])).toBe(null);
    const router = sw.children.find((c) => c.kind === 'item')!;
    const core = sw.children.find((c) => c.kind === 'folder')!;
    expect(childCover(null, sw, router, [{ ...folder('f2'), this_level_only: true }])).toBe('all');
    expect(childCover(null, sw, core, [{ ...folder('f2'), this_level_only: true }])).toBe(null);
    expect(childCover('all', sw, router, [])).toBe('all');
    expect(childCover(null, sw, router, [])).toBe(null);
  });
});

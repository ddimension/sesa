import { describe, expect, it } from 'vitest';
import { filterCandidates, kindInfo, parseCandidate, isHostInventory } from './itemKind';
import type { ListedItem } from './types';

const li = (account: string, id: string, kind = 'login'): ListedItem =>
  ({ account, item: { id, name: id, kind, scope: 'personal', fields: [], reprompt: false, writable: true, revision: '1' } }) as ListedItem;

describe('kindInfo', () => {
  it('labels every kind and falls back to other', () => {
    expect(['login', 'secure_note', 'card', 'identity', 'ssh_key', 'weird'].map((k) => kindInfo(k).label)).toEqual(['login', 'note', 'card', 'identity', 'ssh key', 'other']);
  });
});

describe('candidates', () => {
  const items = [li('alice', 'aaa'), li('alice', 'bbb'), li('bob', 'aaa'), li('alice', 'ccc')];

  it('parses refs with and without scope segment', () => {
    expect(parseCandidate('vw://home/alice/AAA')).toEqual({ account: 'alice', id: 'aaa' });
    expect(parseCandidate('vw://home/alice/personal/aaa')).toEqual({ account: 'alice', id: 'aaa' });
    expect(parseCandidate('vw://home')).toBeNull();
    expect(parseCandidate('secret:x')).toBeNull();
  });

  it('matches on account and uuid', () => {
    const out = filterCandidates(items, ['vw://home/alice/aaa', 'vw://home/alice/ccc']);
    expect(out.map((x) => `${x.account}/${x.item.id}`)).toEqual(['alice/aaa', 'alice/ccc']);
  });

  it('keeps everything without candidates and nothing for unparsable ones', () => {
    expect(filterCandidates(items, undefined)).toBe(items);
    expect(filterCandidates(items, [])).toBe(items);
    expect(filterCandidates(items, ['garbage'])).toEqual([]);
  });
});

describe('host inventory notes', () => {
  const f = (selector: string) => ({ selector, label: selector, secret: false });
  it('is a secure note with the inventory field', () => {
    expect(isHostInventory({ kind: 'secure_note', fields: [f('field:inventory_format')] })).toBe(true);
    expect(isHostInventory({ kind: 'secure_note', fields: [f('notes')] })).toBe(false);
    expect(isHostInventory({ kind: 'login', fields: [f('field:inventory_format')] })).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { groupFrom, groupSummary, initPickRows, pickComplete, pickDecision, repromptNames, splitParts, unmappedTargets, type ChosenGroup } from './pickGroups';
import type { ListedItem } from './types';

const item = (id: string, name: string, selectors: string[], reprompt = false): ListedItem => ({
  account: 'acc',
  item: { id, name, scope: 'personal', kind: 'login', reprompt, writable: true, revision: '1', fields: selectors.map((s) => ({ selector: s, label: s, secret: false })) },
});
const netbox = item('n1', 'NetBox', ['username', 'password', 'field:token', 'field:agent_note']);
const group = (itemId: string, entries: [string, string][]): ChosenGroup => ({
  account: 'acc', itemId, itemName: itemId, reprompt: false, entries: entries.map(([target, selector]) => ({ target, selector })),
});
const targets = [{ target: 'NB_USER' }, { target: 'NB_TOKEN', selector: 'field:token' }, { target: 'SW_PASS' }];

describe('pick groups', () => {
  it('tracks unmapped targets and completeness', () => {
    expect(pickComplete(targets, [])).toBe(false);
    const g1 = group('n1', [['NB_USER', 'username'], ['NB_TOKEN', 'field:token']]);
    expect(unmappedTargets(targets, [g1]).map((t) => t.target)).toEqual(['SW_PASS']);
    expect(pickComplete(targets, [g1])).toBe(false);
    const g2 = group('s1', [['SW_PASS', 'password']]);
    expect(pickComplete(targets, [g1, g2])).toBe(true);
    // extra or duplicate target
    expect(pickComplete(targets, [g1, group('s1', [['SW_PASS', 'password'], ['OTHER', 'username']])])).toBe(false);
    expect(pickComplete(targets, [g1, group('s1', [['SW_PASS', 'password'], ['NB_USER', 'username']])])).toBe(false);
    expect(pickComplete(targets, [g1, { ...g2, entries: [] }])).toBe(false);
    expect(pickComplete([], [])).toBe(true);
  });
  it('preassigns requested selectors and suggestions, offers only pickable fields', () => {
    const rows = initPickRows(netbox, targets, [{ target: 'NB_USER', selector: 'username' }, { target: 'PASSWORD', selector: 'password' }]);
    expect(rows.map((r) => r.selector)).toEqual(['username', 'password', 'field:token']);
    expect(rows.filter((r) => r.included).map((r) => [r.selector, r.target])).toEqual([['username', 'NB_USER'], ['field:token', 'NB_TOKEN']]);
    const g = groupFrom(netbox, rows);
    expect(groupSummary(g)).toBe('NB_USER ← username, NB_TOKEN ← field:token');
  });
  it('builds the decision: one group is item + mapping, several are groups, multi always groups', async () => {
    const build = async (e: { target: string; selector: string }[]) => e.map((x) => `${x.target}=${x.selector}`).join(',');
    const g1 = group('n1', [['A', 'username']]);
    const g2 = group('s1', [['B', 'password']]);
    expect(await pickDecision([g1], build, false)).toEqual({ item: 'n1', mapping: 'A=username' });
    expect(await pickDecision([g1, g2], build, false)).toEqual({ groups: [{ item: 'n1', mapping: 'A=username' }, { item: 's1', mapping: 'B=password' }] });
    expect(await pickDecision([g1], build, true)).toEqual({ groups: [{ item: 'n1', mapping: 'A=username' }] });
    expect(await pickDecision([], build, true)).toEqual({});
  });
  it('splits multi parts and finds re-prompt items', () => {
    const parts = [
      { item: 'u1', mapping: 'A=password' },
      { item: 'vw://i/acc/personal/n1', mapping: 'B=password', why: 'no_grant' as const },
      { item: 'Other', item_display: 'Other', mapping: 'C=password', why: 'no_grant' as const },
    ];
    const s = splitParts(parts);
    expect(s.covered.length).toBe(1);
    expect(s.open.length).toBe(2);
    const items = [item('n1', 'NetBox', ['password'], true), item('u1', 'Covered', ['password'], true), item('o1', 'Other', ['password'])];
    expect(repromptNames([], parts, items)).toEqual(['NetBox']);
    expect(repromptNames([{ ...group('o1', [['X', 'password']]), reprompt: true, itemName: 'Other' }], parts, items)).toEqual(['Other', 'NetBox']);
  });
});

import { describe, expect, it } from 'vitest';
import { NO_FILTERS, NO_PROJECT, PERSONAL, applyFilters, bulkForm, bulkSummary, canPlace, filterChoices, groupByProject, pruneSelection, reviewRows, runSequential, selectionState, setIds, toggleId, defaultCollections, orgCollections, buildPlacement, diffInfo, filterByName, filterEntries, findTargetItem, initialForm, itemPath, originInfo, validateForm, writableCollections } from './inbox';
import type { AccountPlacements, InboxEntry, ListedItem } from './types';

const OPTS: AccountPlacements[] = [
  {
    account: 'home',
    folders: [{ id: 'f1', name: 'Network' }],
    orgs: [{ id: 'o1', name: 'Infra Team' }],
    collections: [
      { id: 'c1', org_id: 'o1', name: 'Switches', writable: true },
      { id: 'c2', org_id: 'o1', name: 'Read only', writable: false },
    ],
  },
  { account: 'work', folders: [], orgs: [], collections: [] },
];

const entry = (over: Partial<InboxEntry> = {}): InboxEntry => ({
  secret: { secret_id: 's1', selector: 'password', account: 'work', item_id: 'i1', item_name: 'Switch admin', status: 'inbox', origin: 'generated' },
  kind: 'new',
  agent_name: 'agent',
  proposal: {
    name: 'Switch admin',
    kind: 'login',
    username: 'admin',
    uris: [{ uri: 'ssh://sw1', match_type: 'host' }],
    fields: [{ name: 'site', value: 'dc1', kind: 'text' }],
    hints: { account: 'home', org: 'infra team', collections: ['switches', 'nope'], folder: 'Network' },
  },
  ...over,
});

const target = (fields: string[]): ListedItem => ({
  account: 'home',
  item: { id: 'abc', name: 'NetBox', scope: { org: { org: 'Infra Team', collection: 'Switches' } }, kind: 'login', reprompt: false, writable: true, revision: '1', fields: fields.map((s) => ({ selector: s, label: s, secret: true })) },
});

describe('originInfo', () => {
  it('warns only for agent-supplied', () => {
    expect(originInfo('generated').tone).toBe('ok');
    expect(originInfo('captured').tone).toBe('ok');
    expect(originInfo('agent_supplied').tone).toBe('warn');
    expect(originInfo('agent_supplied').hint).toContain('model context');
  });
  it('credential helper origins are labelled and not a warning', () => {
    for (const o of ['docker_login', 'git_credential', 'docker_config_import'] as const) {
      expect(originInfo(o).tone).toBe('ok');
      expect(originInfo(o).label).not.toContain('unknown');
    }
  });
});

describe('diff', () => {
  const e = entry({ kind: 'existing', target_item: 'vw://x/home/org/abc', target_field: 'field:api_token', proposal: null });
  it('finds the target by id', () => {
    expect(findTargetItem(e, [target([])])?.item.id).toBe('abc');
    expect(itemPath(target([]))).toBe('home / Infra Team / Switches');
  });
  it('replace vs add', () => {
    expect(diffInfo(e, target(['password', 'field:api_token']))).toMatchObject({ kind: 'replace', text: 'replaces `api_token` (old value kept in password history)' });
    expect(diffInfo(e, target(['password']))).toMatchObject({ kind: 'add', text: 'adds field `api_token`' });
    expect(diffInfo(e, null).kind).toBe('unknown');
  });
});

describe('initialForm', () => {
  it('resolves hints', () => {
    const f = initialForm(entry(), OPTS);
    expect(f).toMatchObject({ account: 'home', vault: 'o1', collections: ['c1'], folder: 'f1', name: 'Switch admin', username: 'admin', uris: 'ssh://sw1' });
  });
  it('defaults to the inbox account and offers creating an unknown folder', () => {
    const e = entry();
    e.proposal!.hints = { folder: 'New one' };
    const f = initialForm(e, OPTS);
    expect(f.account).toBe('work');
    expect(f.vault).toBe(PERSONAL);
    expect(f.folder).toBe('new:New one');
  });
  it('does not preselect read-only collections', () => {
    const e = entry();
    e.proposal!.hints = { org: 'Infra Team', collections: ['Read only'] };
    expect(initialForm(e, OPTS).collections).toEqual([]);
    expect(writableCollections(OPTS[0], 'o1').map((c) => c.id)).toEqual(['c1']);
    expect(orgCollections(OPTS[0], 'o1').map((c) => c.id)).toEqual(['c1', 'c2']);
    expect(defaultCollections(OPTS[0], 'o1')).toEqual(['c1']);
  });
});

describe('validateForm', () => {
  it('requires collections for an organization', () => {
    const f = initialForm(entry(), OPTS);
    f.collections = [];
    expect(validateForm(f, OPTS[0]).has('collections')).toBe(true);
    f.vault = PERSONAL;
    expect(validateForm(f, OPTS[0]).size).toBe(0);
  });
  it('checks name, uris and fields', () => {
    const f = initialForm(entry(), OPTS);
    f.name = ' ';
    f.uris = 'a b';
    f.fields = [{ name: 'a', value: '', kind: 'text' }, { name: 'A', value: '', kind: 'text' }, { name: 'agent_x', value: '', kind: 'text' }, { name: '', value: '', kind: 'text' }];
    const e = validateForm(f, OPTS[0]);
    expect([...e.keys()].sort()).toEqual(['field:1', 'field:2', 'field:3', 'name', 'uris']);
  });
  it('needs an account', () => {
    const f = initialForm(entry(), []);
    expect(validateForm(f, null).has('account')).toBe(true);
  });
});

describe('buildPlacement', () => {
  it('untouched form sends no edits', () => {
    const f = initialForm(entry(), OPTS);
    expect(buildPlacement(entry(), f)).toEqual({ account: 'home', org: 'o1', collections: ['c1'], folder: 'f1' });
  });
  it('sends only changed edits and keeps the uri match type', () => {
    const f = initialForm(entry(), OPTS);
    f.name = 'Switch admin 2';
    f.uris = 'ssh://sw1\nssh://sw2';
    f.fields[0].value = 'dc2';
    f.fields.push({ name: 'flag', value: 'true', kind: 'boolean' });
    f.vault = PERSONAL;
    f.folder = 'new: Lab ';
    const p = buildPlacement(entry(), f);
    expect(p.org).toBeUndefined();
    expect(p.folder).toBe('Lab');
    expect(p.create_folder).toBe(true);
    expect(p.edits).toEqual({
      name: 'Switch admin 2',
      uris: [{ uri: 'ssh://sw1', match_type: 'host' }, { uri: 'ssh://sw2' }],
      set_fields: [{ name: 'site', value: 'dc2', kind: 'text' }, { name: 'flag', value: 'true', kind: 'boolean' }],
    });
  });
});

describe('lists', () => {
  it('filters', () => {
    expect(filterByName(OPTS[0].collections, 'SWIT').length).toBe(1);
    const e = entry();
    e.secret.purpose = 'Replace the admin password';
    expect(filterEntries([e], 'admin pass').length).toBe(1);
    expect(filterEntries([e], 'zzz').length).toBe(0);
  });
});

// --- bulk review (P2.13c) ---------------------------------------------------------------------

const mk = (id: string, over: Partial<InboxEntry> = {}, origin: InboxEntry['secret']['origin'] = 'generated'): InboxEntry => {
  const e = entry(over);
  e.secret = { ...e.secret, secret_id: id, origin };
  return e;
};
const PROJECTS: Record<string, string | null> = { a1: '/p/alpha', a2: '/p/alpha', b1: '/p/beta', n1: null };
const projectOf = (e: InboxEntry) => PROJECTS[e.agent_id ?? ''] ?? null;
const withAgent = (id: string, agent: string, over: Partial<InboxEntry> = {}, origin: InboxEntry['secret']['origin'] = 'generated') => ({ ...mk(id, over, origin), agent_id: agent, agent_name: `agent-${agent}` });

describe('filters and grouping', () => {
  const list = [
    withAgent('s1', 'a1'),
    withAgent('s2', 'a2', { kind: 'existing', target: 'X / password', target_item: 'x', target_field: 'password', proposal: null }, 'agent_supplied'),
    withAgent('s3', 'b1'),
    withAgent('s4', 'n1', {}, 'captured'),
  ];
  it('combines the select filters with the search', () => {
    expect(applyFilters(list, '', NO_FILTERS, projectOf).length).toBe(4);
    expect(applyFilters(list, '', { ...NO_FILTERS, project: '/p/alpha' }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s1', 's2']);
    expect(applyFilters(list, '', { ...NO_FILTERS, project: NO_PROJECT }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s4']);
    expect(applyFilters(list, '', { ...NO_FILTERS, kind: 'existing' }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s2']);
    expect(applyFilters(list, '', { ...NO_FILTERS, origin: 'captured' }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s4']);
    expect(applyFilters(list, '', { ...NO_FILTERS, agent: 'agent-b1' }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s3']);
    expect(applyFilters(list, 'agent-a', { ...NO_FILTERS, kind: 'new' }, projectOf).map((e) => e.secret.secret_id)).toEqual(['s1']);
  });
  it('offers distinct filter values', () => {
    const c = filterChoices(list, projectOf);
    expect(c.projects).toEqual(['(no project)', '/p/alpha', '/p/beta']);
    expect(c.origins).toEqual(['agent_supplied', 'captured', 'generated']);
  });
  it('groups by project, the group without project last', () => {
    const g = groupByProject(list, projectOf);
    expect(g.map((x) => [x.label, x.entries.length])).toEqual([['alpha', 2], ['beta', 1], ['(no project)', 1]]);
    expect(g[2].key).toBe('');
  });
});

describe('selection', () => {
  it('toggles, sets and reports the state without mutating', () => {
    const s0 = new Set<string>();
    const s1 = toggleId(s0, 'a');
    expect(s0.size).toBe(0);
    expect([...toggleId(s1, 'a')]).toEqual([]);
    const s2 = setIds(s1, ['a', 'b', 'c'], true);
    expect(selectionState(['a', 'b', 'c'], s2)).toBe('all');
    expect(selectionState(['a', 'z'], s2)).toBe('some');
    expect(selectionState(['z'], s2)).toBe('none');
    expect([...setIds(s2, ['a', 'b'], false)]).toEqual(['c']);
  });
  it('prunes ids that left the inbox and keeps the set identity when nothing changed', () => {
    const l = [mk('s1'), mk('s2')];
    const s = new Set(['s1', 's2']);
    expect(pruneSelection(s, l)).toBe(s);
    expect([...pruneSelection(new Set(['s1', 'gone']), l)]).toEqual(['s1']);
  });
});

describe('bulk placement', () => {
  const common = { account: 'home', vault: 'o1', collections: ['c1'], folder: '', newCollections: [] as string[], confirm: false };
  const items: ListedItem[] = [target(['username', 'password', 'field:api_token'])];
  const existing = (id: string, field: string, origin: InboxEntry['secret']['origin'] = 'generated') =>
    mk(id, { kind: 'existing', target: `NetBox / ${field}`, target_item: 'vw://x/home/org/abc', target_field: field, proposal: null }, origin);
  const input = (over = {}) => ({ common, useProposals: false, options: OPTS, items, names: {}, ...over });

  it('applies the common placement to new entries', () => {
    const e = mk('s1');
    e.proposal!.hints = {};
    const [r] = reviewRows([e], input());
    expect(r.error).toBeNull();
    expect(r.target).toBe('home / Infra Team / Switches');
    expect(r.placement).toEqual({ account: 'home', org: 'o1', collections: ['c1'] });
    expect(r.needsConfirm).toBe(false);
  });
  it('uses proposals only where present and fills the gaps with the common placement', () => {
    const withHints = mk('s1');
    const without = mk('s2');
    without.proposal!.hints = {};
    const personal = { account: 'work', vault: PERSONAL, collections: [], folder: '' };
    const rows = reviewRows([withHints, without], input({ common: personal, useProposals: true }));
    expect(rows[0].target).toBe('home / Infra Team / Switches / Network');
    expect(rows[1].target).toBe('work / Personal');
    const off = reviewRows([withHints], input({ common: personal, useProposals: false }));
    expect(off[0].target).toBe('work / Personal');
    // a hinted account without a hinted vault drops the common vault of another account
    const f = bulkForm({ ...mk('s3'), proposal: { ...mk('s3').proposal!, hints: { account: 'home' } }, hints: {} }, { common: { account: 'work', vault: 'ox', collections: ['cx'], folder: 'fx', newCollections: [], confirm: false }, useProposals: true, options: OPTS });
    expect([f.account, f.vault, f.collections, f.folder]).toEqual(['home', PERSONAL, [], '']);
  });
  it('reports a row error instead of a placement, e.g. an organization without collection', () => {
    const e = mk('s1');
    e.proposal!.hints = {};
    const [r] = reviewRows([e], input({ common: { ...common, collections: [] } }));
    expect(r.placement).toBeNull();
    expect(r.error).toContain('collection');
  });
  it('applies edited names', () => {
    const e = mk('s1');
    e.proposal!.hints = {};
    const [r] = reviewRows([e], input({ names: { s1: 'Renamed' } }));
    expect(r.name).toBe('Renamed');
    expect(r.placement?.edits?.name).toBe('Renamed');
  });
  it('flags overwrites and agent-supplied values and tells replace from add', () => {
    const rows = reviewRows(
      [existing('e1', 'field:api_token'), existing('e2', 'field:other'), mk('n1', {}, 'agent_supplied'), mk('n2')],
      input({ useProposals: true }),
    );
    expect(rows[0]).toMatchObject({ overwrite: true, needsConfirm: true, change: 'replaces `api_token`', target: 'home / Infra Team / Switches', name: 'NetBox' });
    expect(rows[1]).toMatchObject({ overwrite: false, needsConfirm: false, change: 'adds field `other`' });
    expect(rows[2]).toMatchObject({ agentSupplied: true, needsConfirm: true, overwrite: false });
    expect(rows[3].needsConfirm).toBe(false);
    expect(rows[0].placement).toEqual({});
  });
  it('enables placing only when every included highlighted row is ticked', () => {
    const rows = reviewRows([existing('e1', 'field:api_token'), mk('n1', {}, 'agent_supplied'), mk('n2')], input({ useProposals: true }));
    expect(canPlace(rows, new Set(), new Set())).toBe(false);
    expect(canPlace(rows, new Set(), new Set(['e1']))).toBe(false);
    expect(canPlace(rows, new Set(), new Set(['e1', 'n1']))).toBe(true);
    expect(canPlace(rows, new Set(['e1', 'n1']), new Set())).toBe(true);
    expect(canPlace(rows, new Set(['e1', 'n1', 'n2']), new Set(['e1', 'n1']))).toBe(false);
    const bad = reviewRows([mk('n3')], input({ common: { ...common, collections: [] }, useProposals: false }));
    expect(canPlace(bad, new Set(), new Set())).toBe(false);
    expect(canPlace(bad, new Set(['n3']), new Set())).toBe(false);
  });
  it('runs one entry after the other and reports failures', async () => {
    const order: string[] = [];
    let running = 0;
    let overlap = false;
    const prog: string[] = [];
    const out = await runSequential(
      [{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }, { id: 'c', name: 'C' }],
      async (id) => {
        if (++running > 1) overlap = true;
        await new Promise((r) => setTimeout(r, 2));
        order.push(id);
        running--;
        if (id === 'b') throw new Error('conflict: item changed');
      },
      (d, t) => prog.push(`${d}/${t}`),
    );
    expect(order).toEqual(['a', 'b', 'c']);
    expect(overlap).toBe(false);
    expect(prog).toEqual(['0/3', '1/3', '2/3', '3/3']);
    expect(out.map((o) => o.ok)).toEqual([true, false, true]);
    expect(out[1].error).toBe('conflict: item changed');
    expect(bulkSummary(out)).toBe('2 placed, 1 failed');
    expect(bulkSummary(out, 'discarded')).toBe('2 discarded, 1 failed');
  });
});

describe('new folder / collection and confirm every use', () => {
  it('a new collection satisfies the required collection of an organization', () => {
    const f = initialForm(entry({ proposal: { ...entry().proposal!, hints: { account: 'home', org: 'Infra Team', collections: ['nope'] } } }), OPTS);
    f.collections = [];
    expect(validateForm(f, OPTS[0]).get('collections')).toMatch(/at least one/);
    f.newCollections = ['Infra/Lab'];
    expect(validateForm(f, OPTS[0]).has('collections')).toBe(false);
    f.newCollections = ['a//b'];
    expect(validateForm(f, OPTS[0]).get('collections')).toMatch(/\/\//);
  });
  it('validates the name of a new folder', () => {
    const f = initialForm(entry(), OPTS);
    f.folder = 'new:/bad';
    expect(validateForm(f, OPTS[0]).get('folder')).toBeTruthy();
    f.folder = 'new:Lab/Rack';
    expect(validateForm(f, OPTS[0]).has('folder')).toBe(false);
  });
  it('builds new_collections, create_folder and confirm into the placement', () => {
    const f = initialForm(entry(), OPTS);
    f.newCollections = ['Infra/Lab'];
    f.folder = 'new:Lab';
    f.confirm = true;
    expect(buildPlacement(entry(), f)).toMatchObject({ org: 'o1', collections: ['c1'], new_collections: ['Infra/Lab'], folder: 'Lab', create_folder: true, confirm: 'always' });
    expect(buildPlacement(entry(), initialForm(entry(), OPTS)).confirm).toBeUndefined();
  });
  it('bulk rows take confirm per row and the common new collection', () => {
    const common = { ...initialForm(entry({ proposal: { ...entry().proposal!, hints: {} } }), OPTS), account: 'home', vault: 'o1', collections: [], newCollections: ['Infra/Lab'] };
    const e = entry({ proposal: { ...entry().proposal!, hints: {} } });
    const rows = reviewRows([e], { common, useProposals: false, options: OPTS, items: [], names: {}, confirms: new Set(['s1']) });
    expect(rows[0].error).toBeNull();
    expect(rows[0].placement).toMatchObject({ org: 'o1', new_collections: ['Infra/Lab'], confirm: 'always' });
    expect(rows[0].target).toContain('new collection Infra/Lab');
    const none = reviewRows([e], { common, useProposals: false, options: OPTS, items: [], names: {} });
    expect(none[0].placement?.confirm).toBeUndefined();
    expect(bulkForm(e, { common, useProposals: false, options: OPTS }).newCollections).toEqual(['Infra/Lab']);
  });
});

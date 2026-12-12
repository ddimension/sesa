import { describe, expect, it } from 'vitest';
import { PERSONAL, defaultCollections, orgCollections, buildPlacement, diffInfo, filterByName, filterEntries, findTargetItem, initialForm, itemPath, originInfo, validateForm, writableCollections } from './inbox';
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

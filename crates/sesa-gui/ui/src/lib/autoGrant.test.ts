import { describe, expect, it } from 'vitest';
import {
  EXPIRIES,
  bindingsText,
  buildAutoGrant,
  bulkDefault,
  bulkExpiryOptions,
  defaultGrantForm,
  expiryOptions,
  hasAutoGrant,
  isOff,
  mixedHint,
} from './autoGrant';
import type { AutoGrantMode, InboxEntry } from './types';

const grant = { grant_id: 'g1', status: 'active' as const, expires_at: null, confirm_each_use: false, output_mode: 'masked' as const, bindings: { cwd_prefix: null, anchor_exe: null, host: null }, bindings_summary: '' };

const entry = (kind: 'new' | 'existing', mode: AutoGrantMode = 'unlimited', withGrant = true, secs = 86400): InboxEntry => ({
  secret: { secret_id: `s-${kind}`, selector: 'password', account: 'work', item_id: 'i1', item_name: 'x', status: 'inbox', origin: 'generated' },
  kind,
  agent_name: 'agent',
  auto_grant: withGrant ? { ...grant } : null,
  auto_grant_setting: { mode, existing_expiry_secs: secs },
});

describe('preselection', () => {
  it('new item follows the setting', () => {
    expect(defaultGrantForm(entry('new', 'unlimited'))).toEqual({ keep: true, expiry: 'never', confirm: false });
    expect(defaultGrantForm(entry('new', 'until_placed')).keep).toBe(false);
  });
  it('existing item keeps with the configured expiry, whatever the mode', () => {
    for (const m of ['unlimited', 'until_placed'] as const) {
      expect(defaultGrantForm(entry('existing', m, true, 7200))).toEqual({ keep: true, expiry: '2h', confirm: false });
    }
    expect(defaultGrantForm(entry('existing', 'unlimited', true, 86400)).expiry).toBe('1d');
  });
  it('older daemons without the setting behave like unlimited', () => {
    const e = { ...entry('new'), auto_grant_setting: undefined };
    expect(defaultGrantForm(e)).toEqual({ keep: true, expiry: 'never', confirm: false });
  });
});

describe('request field', () => {
  it('keep carries expiry and confirmation, never maps to unlimited text wrongly', () => {
    const e = entry('new');
    expect(buildAutoGrant(e, { keep: true, expiry: 'never', confirm: false })).toEqual({ keep: true, expires_in: 'unlimited', confirm_each_use: false });
    expect(buildAutoGrant(e, { keep: true, expiry: '7d', confirm: true })).toEqual({ keep: true, expires_in: '7d', confirm_each_use: true });
  });
  it('revoke sends nothing else', () => {
    expect(buildAutoGrant(entry('new'), { keep: false, expiry: '1d', confirm: true })).toEqual({ keep: false });
  });
  it('no grant (setting off) sends no adjustment', () => {
    const e = entry('new', 'off', false);
    expect(hasAutoGrant(e)).toBe(false);
    expect(isOff(e)).toBe(true);
    expect(buildAutoGrant(e, { keep: true, expiry: '1d', confirm: false })).toBeUndefined();
  });
  it('a revoked grant is not adjusted', () => {
    const e = entry('new');
    e.auto_grant!.status = 'revoked';
    expect(hasAutoGrant(e)).toBe(false);
  });
});

describe('options and hints', () => {
  it('a configured expiry that is no preset is offered', () => {
    expect(expiryOptions('1d')).toEqual(EXPIRIES);
    expect(expiryOptions('2h').map((o) => o.value)).toContain('2h');
    expect(bulkExpiryOptions([entry('existing', 'unlimited', true, 7200)]).map((o) => o.value)).toContain('2h');
  });
  it('the bulk hint appears only when the preselection is mixed', () => {
    expect(mixedHint([entry('new'), entry('new')])).toBeNull();
    expect(mixedHint([entry('existing'), entry('existing')])).toBeNull();
    const h = mixedHint([entry('new'), entry('existing', 'unlimited', true, 3600)]);
    expect(h).toContain('new items: keep, never expires');
    expect(h).toContain('existing items: keep, expires after 1h');
    expect(mixedHint([entry('new', 'until_placed'), entry('existing')])).toContain('new items: revoke');
  });
  it('the bulk default is the first entry with a grant', () => {
    expect(bulkDefault([entry('new', 'off', false), entry('existing', 'unlimited', true, 3600)]).expiry).toBe('1h');
    expect(bulkDefault([]).keep).toBe(true);
  });
  it('bindings are shown read-only', () => {
    const g = { ...grant, bindings_summary: 'cwd=/work' };
    expect(bindingsText(g)).toBe('cwd=/work');
    expect(bindingsText({ ...grant, bindings: { cwd_prefix: '/p', anchor_exe: null, host: 'build-1' } })).toBe('cwd=/p host=build-1');
    expect(bindingsText(grant)).toContain('none');
  });
});

import { describe, expect, it } from 'vitest';
import { KEEP, buildChanges, editable, formFromGrant, hasChanges, parseMapping } from './grantEdit';
import type { Grant } from './types';

const g: Grant = {
  id: 'g1',
  agent_id: 'a',
  item: { item_ref: 'vw://h/acc/personal/x', display_name: 'X' },
  mapping: 'A=username,B=field:k',
  reason: 'deploy',
  granted_at: '2026-01-01T00:00:00Z',
  granted_by: 'gui',
  expires_at: null,
  once: false,
  uses: 0,
  last_access_at: null,
  bindings: { cwd_prefix: '/work', anchor_exe: null, host: null },
  status: 'active',
  output_mode: 'masked',
  command_pattern: 'psql *',
};

describe('buildChanges', () => {
  it('sends nothing for an untouched form', () => {
    const c = buildChanges(g, formFromGrant(g));
    expect(c).toEqual({});
    expect(hasChanges(c)).toBe(false);
  });
  it('sends only changed fields', () => {
    const f = { ...formFromGrant(g), duration: '8h', reason: 'new', outputMode: 'none' as const };
    expect(buildChanges(g, f)).toEqual({ expires: '8h', reason: 'new', output_mode: 'none' });
  });
  it('keeps the expiry when duration is KEEP and sends once/unlimited explicitly', () => {
    expect(buildChanges(g, { ...formFromGrant(g), duration: KEEP }).expires).toBeUndefined();
    expect(buildChanges(g, { ...formFromGrant(g), duration: 'unlimited' }).expires).toBe('unlimited');
    expect(buildChanges(g, { ...formFromGrant(g), duration: 'once' }).expires).toBe('once');
  });
  it('clears pattern and cwd with null, sets new values, leaves unchanged absent', () => {
    expect(buildChanges(g, { ...formFromGrant(g), claims: '' }).claims).toBeUndefined();
    expect(buildChanges(g, { ...formFromGrant(g), commandPattern: '', cwdPrefix: '' })).toEqual({ command_pattern: null, cwd_prefix: null });
    expect(buildChanges(g, { ...formFromGrant(g), commandPattern: ' ls * ', cwdPrefix: '/x' })).toEqual({ command_pattern: 'ls *', cwd_prefix: '/x' });
  });
  it('does not send null for an already empty pattern', () => {
    const n = { ...g, command_pattern: null, bindings: { ...g.bindings, cwd_prefix: null } };
    expect(buildChanges(n, formFromGrant(n))).toEqual({});
  });
  it('sends a changed mapping', () => {
    expect(buildChanges(g, { ...formFromGrant(g), mapping: 'A=username' })).toEqual({ mapping: 'A=username' });
  });
});

describe('helpers', () => {
  it('parses mappings', () => {
    expect(parseMapping('A=username, B=field:k=v')).toEqual([
      { target: 'A', selector: 'username' },
      { target: 'B', selector: 'field:k=v' },
    ]);
  });
  it('editable only for active/expired', () => {
    expect(editable(g)).toBe(true);
    expect(editable({ ...g, status: 'revoked' })).toBe(false);
    expect(editable({ ...g, status: 'consumed' })).toBe(false);
  });
});

describe('host binding in the change set', () => {
  const remote: Grant = { ...g, bindings: { ...g.bindings, host: 'build-1' } };
  it('is untouched by default', () => {
    expect(buildChanges(remote, formFromGrant(remote))).toEqual({});
    expect(formFromGrant(g).host).toBe('');
  });
  it('widens to any host with * and clears to local only with null', () => {
    expect(buildChanges(remote, { ...formFromGrant(remote), host: '*' })).toEqual({ host: '*' });
    expect(buildChanges(remote, { ...formFromGrant(remote), host: '' })).toEqual({ host: null });
    expect(buildChanges(g, { ...formFromGrant(g), host: 'build-2' })).toEqual({ host: 'build-2' });
  });
});

describe('confirm every use in the change set', () => {
  it('is absent when unchanged and sent only when toggled', () => {
    expect(formFromGrant(g).confirmEachUse).toBe(false);
    expect(buildChanges(g, formFromGrant(g)).confirm_each_use).toBeUndefined();
    expect(buildChanges(g, { ...formFromGrant(g), confirmEachUse: true })).toEqual({ confirm_each_use: true });
    const on: Grant = { ...g, confirm_each_use: true };
    expect(formFromGrant(on).confirmEachUse).toBe(true);
    expect(buildChanges(on, formFromGrant(on))).toEqual({});
    expect(buildChanges(on, { ...formFromGrant(on), confirmEachUse: false })).toEqual({ confirm_each_use: false });
  });
});

import { describe, expect, it } from 'vitest';
import { blankForm, createInput, differences, duplicateForm } from './grantCreate';
import type { Grant } from './types';

const grant = (over: Partial<Grant> = {}): Grant => ({
  id: 'g1',
  agent_id: 'a1',
  item: { item_ref: 'vw://i/a/personal/u1', display_name: 'Item' },
  mapping: 'U=username,P=password',
  reason: 'why',
  granted_at: '2026-01-01T00:00:00Z',
  granted_by: 'gui',
  expires_at: '2026-01-02T00:00:00Z',
  once: false,
  uses: 0,
  last_access_at: null,
  bindings: { cwd_prefix: '/p', anchor_exe: null, host: null },
  status: 'active',
  output_mode: 'exit_code_only',
  command_pattern: 'psql *',
  ...over,
});

describe('create grant input', () => {
  it('blank form uses defaults and omits empty optionals', () => {
    const f = { ...blankForm(), mapping: ' A=password ', reason: ' r ' };
    expect(createInput('a1', 'u1', f)).toEqual({ agent_id: 'a1', item: 'u1', mapping: 'A=password', reason: 'r', expires: '1h', output_mode: 'masked' });
  });
  it('duplicate copies everything and the change set shows differences', () => {
    const g = grant();
    const f = duplicateForm(g);
    expect(createInput('a1', g.item.item_ref, f)).toEqual({
      agent_id: 'a1',
      item: g.item.item_ref,
      mapping: g.mapping,
      reason: 'why',
      expires: '1h',
      output_mode: 'exit_code_only',
      command_pattern: 'psql *',
      cwd_prefix: '/p',
    });
    expect(differences(g, f)).toEqual([]);
    expect(differences(g, { ...f, commandPattern: 'psql -c *', mapping: 'U=username' })).toEqual(['fields', 'command pattern']);
    expect(differences(g, { ...f, commandPattern: '' })).toEqual(['command pattern']);
  });
  it('keeps once and unlimited durations', () => {
    expect(duplicateForm(grant({ once: true, expires_at: null })).duration).toBe('once');
    expect(duplicateForm(grant({ expires_at: null })).duration).toBe('unlimited');
  });
});

describe('host binding of new and duplicated grants', () => {
  it('omits the host by default and sends it when set', () => {
    expect(createInput('a1', 'u1', { ...blankForm(), mapping: 'A=password', reason: 'r' }).host).toBeUndefined();
    expect(createInput('a1', 'u1', { ...blankForm(), mapping: 'A=password', reason: 'r', host: '*' }).host).toBe('*');
  });
  it('a duplicate keeps the host of the original', () => {
    const g = grant({ bindings: { cwd_prefix: null, anchor_exe: null, host: 'build-1' } });
    const f = duplicateForm(g);
    expect(f.host).toBe('build-1');
    expect(createInput('a1', 'u1', { ...f, mapping: g.mapping, reason: g.reason }).host).toBe('build-1');
    expect(differences(g, { ...f, mapping: g.mapping })).toEqual([]);
    expect(differences(g, { ...f, mapping: g.mapping, host: '*' })).toEqual(['host']);
  });
});

describe('confirm every use of new and duplicated grants', () => {
  it('is omitted by default and passed through when set', () => {
    const base = { ...blankForm(), mapping: 'A=password', reason: 'r' };
    expect(createInput('a1', 'u1', base).confirm_each_use).toBeUndefined();
    expect(createInput('a1', 'u1', { ...base, confirmEachUse: true }).confirm_each_use).toBe(true);
  });
  it('a duplicate keeps the flag of the original', () => {
    const g = grant({ confirm_each_use: true });
    const f = duplicateForm(g);
    expect(f.confirmEachUse).toBe(true);
    expect(differences(g, { ...f, mapping: g.mapping })).toEqual([]);
    expect(differences(g, { ...f, mapping: g.mapping, confirmEachUse: false })).toEqual(['confirmation']);
  });
});

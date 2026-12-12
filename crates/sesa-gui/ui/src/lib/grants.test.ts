import { describe, expect, it } from 'vitest';
import { outputLabel, accountOf, filterGrants, grantCounts, grantRows, targets } from './grants';
import type { AgentInfo, Grant } from './types';

const g = (id: string, agent: string, status: Grant['status'], name: string): Grant => ({
  id,
  agent_id: agent,
  item: { item_ref: 'vw://home/alice/personal/x', display_name: name },
  mapping: 'A=username,B=field:key',
  reason: 'deploy',
  granted_at: '2026-01-01T00:00:00Z',
  granted_by: 'gui',
  expires_at: null,
  once: false,
  uses: 0,
  last_access_at: null,
  bindings: { cwd_prefix: null, anchor_exe: null, host: null },
  status,
  output_mode: 'masked',
  command_pattern: null,
});
const agents = [{ id: 'a1', display_name: 'Claude', lease_expires_at: '2026-01-02T00:00:00Z' }] as AgentInfo[];

describe('grants table helpers', () => {
  it('extracts targets and account', () => {
    expect(targets('A=username,B=field:key')).toBe('A, B');
    expect(accountOf('vw://home/al%20ice/personal/x')).toEqual({ instance: 'home', account: 'al ice' });
    expect(accountOf('garbage')).toEqual({ instance: '', account: '' });
  });

  it('filters by text and status', () => {
    const rows = grantRows([g('1', 'a1', 'active', 'GitHub'), g('2', 'zz', 'revoked', 'Wiki')], agents);
    expect(rows[0].agent).toBe('Claude');
    expect(rows[1].agent).toBe('zz');
    expect(filterGrants(rows, 'github', false)).toHaveLength(1);
    expect(filterGrants(rows, '', true)).toHaveLength(1);
    expect(filterGrants(rows, 'revoked', false)[0].grant.id).toBe('2');
    expect(filterGrants(rows, 'alice', false)).toHaveLength(2);
  });

  it('counts active grants per agent', () => {
    expect(grantCounts([g('1', 'a1', 'active', 'x'), g('2', 'a1', 'active', 'y'), g('3', 'a1', 'revoked', 'z')]).get('a1')).toBe(2);
  });
});

describe('outputLabel', () => {
  it('shortens output modes', () => {
    expect(outputLabel('exit_code_only')).toBe('exit');
    expect(outputLabel('masked')).toBe('masked');
    expect(outputLabel('none')).toBe('none');
  });
});

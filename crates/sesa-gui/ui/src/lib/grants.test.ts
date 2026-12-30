import { describe, expect, it } from 'vitest';
import { groupRows, outputLabel, accountOf, filterGrants, grantCounts, grantRows, isSshGrant, targets, hostLabel, hostPill, hostOptions, remoteHostOf, commandScope } from './grants';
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

describe('groupRows', () => {
  it('puts grants of one agent and item next to each other', () => {
    const mk = (id: string, agent: string, ref: string) =>
      ({ grant: { id, agent_id: agent, item: { item_ref: ref, display_name: ref } }, agent, item: ref }) as never;
    const g = groupRows([mk('1', 'a', 'x'), mk('2', 'a', 'y'), mk('3', 'a', 'x'), mk('4', 'b', 'x')]);
    expect(g.map((x) => x.rows.map((r) => r.grant.id))).toEqual([['1', '3'], ['2'], ['4']]);
  });
});

describe('exec grants', () => {
  it('have no item, account or targets', () => {
    const e: Grant = { ...g('e1', 'a1', 'active', '(command only, no secret access)'), kind: 'exec', command_pattern: 'kubectl *' };
    const [r] = grantRows([e], agents);
    expect(r.exec).toBe(true);
    expect(r.targets).toBe('');
    expect(r.account).toBe('');
    expect(grantRows([g('s1', 'a1', 'active', 'x')], agents)[0].exec).toBe(false);
  });
});

describe('ssh grants', () => {
  it('recognises ssh.sign mappings and shows them as such', () => {
    expect(isSshGrant('SSH_SIGN=ssh.sign')).toBe(true);
    expect(isSshGrant('A=username,B=field:key')).toBe(false);
    const gr = { ...g('s', 'a1', 'active', 'deploy key'), mapping: 'SSH_SIGN=ssh.sign', command_pattern: 'ssh-sign host.example *' };
    expect(grantRows([gr], [])[0].targets).toBe('ssh.sign');
  });
});

describe('host binding helpers (relay)', () => {
  it('labels the three binding kinds', () => {
    expect(hostLabel(null)).toBe('local only');
    expect(hostLabel('*')).toBe('any host');
    expect(hostLabel('build-1')).toBe('remote: build-1');
    expect(hostPill(null)).toBe('');
    expect(hostPill('*')).toBe('any host');
    expect(hostPill('build-1')).toBe('remote: build-1');
  });
  it('offers bound host, any host and local only (create: default)', () => {
    expect(hostOptions('build-1', false).map((o) => o.value)).toEqual(['build-1', '*', '']);
    expect(hostOptions(null, false).map((o) => o.value)).toEqual(['*', '']);
    expect(hostOptions('*', false).map((o) => o.value)).toEqual(['*', '']);
    expect(hostOptions(null, true).find((o) => o.value === '')?.label).toMatch(/Default/);
  });
  it('detects the remote marker of an audit caller', () => {
    expect(remoteHostOf('claude-code in /srv/app [remote: build-1]')).toBe('build-1');
    expect(remoteHostOf('claude-code in /srv/app')).toBeNull();
  });
});

describe('commandScope', () => {
  it('shows the pattern, or the exact command on one shortened line', () => {
    expect(commandScope({ command_pattern: null })).toBeNull();
    expect(commandScope({ command_pattern: 'psql *' })).toBe('psql *');
    expect(commandScope({ command_pattern: null, command_exact: 'ssh web1 a\nb' })).toBe('exactly this command (once): ssh web1 a b');
    const long = commandScope({ command_pattern: null, command_exact: `ssh web1 ${'x'.repeat(600)}` });
    expect(long?.endsWith('\u2026')).toBe(true);
    expect(long!.length).toBeLessThan(160);
  });
});

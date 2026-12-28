import { describe, expect, it } from 'vitest';
import { filterHosts, grantsQueryFor, hostLastUsed, hostOs } from './hostList';
import type { HostInfo } from './types';

const h = (o: Partial<HostInfo>): HostInfo => ({ name: 'web1', hostname: 'web1.example.org', port: 22, host_keys: [{ key_type: 'ssh-ed25519', fingerprint: 'SHA256:' + 'A'.repeat(43) }], local_agent: false, ...o });

describe('hosts list helpers', () => {
  const rows = [h({ user: 'deploy' }), h({ name: 'db', hostname: '10.0.0.5', port: 2222, user: 'root', facts: { os_pretty_name: 'Debian 12' } })];
  it('filters by name, destination, user and system', () => {
    expect(filterHosts(rows, '')).toHaveLength(2);
    expect(filterHosts(rows, 'WEB1')).toHaveLength(1);
    expect(filterHosts(rows, '10.0.0.5:2222')).toHaveLength(1);
    expect(filterHosts(rows, 'root')).toHaveLength(1);
    expect(filterHosts(rows, 'debian')).toHaveLength(1);
    expect(filterHosts(rows, 'nothing')).toHaveLength(0);
  });
  it('labels system and last use', () => {
    expect(hostOs(h({}))).toBe('-');
    expect(hostOs(h({ facts_error: 'x' }))).toBe('unknown');
    expect(hostOs(h({ facts: { os_pretty_name: 'Debian 12' } }))).toBe('Debian 12');
    expect(hostOs(h({ facts: { shell: 'cmd' } }))).toBe('Windows (cmd)');
    expect(hostLastUsed(h({}))).toBe('-');
    const now = Date.parse('2026-12-24T12:00:00Z');
    expect(hostLastUsed(h({ last_seen: { at: '2026-12-24T10:00:00Z', agent: 'a', machine: 'm' } }), now)).toBe('2 h ago');
    expect(grantsQueryFor(h({}))).toBe('web1.example.org');
  });
});

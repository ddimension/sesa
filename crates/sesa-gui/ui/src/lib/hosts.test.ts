import { describe, expect, it, vi } from 'vitest';
import { MockApi } from './mockApi';

// The mock API behind the Hosts page (ADR 0038): inventory, forget, rekey with confirmation, probe.
describe('hosts mock API', () => {
  const mk = (q = '?mock') => {
    vi.stubGlobal('location', { search: q });
    return new MockApi();
  };

  it('lists hosts with facts, keys and a host without facts', async () => {
    const hosts = await mk().hostsList();
    expect(hosts.length).toBeGreaterThanOrEqual(3);
    expect(hosts.some((h) => h.facts?.os_id === 'debian')).toBe(true);
    expect(hosts.some((h) => h.facts_error)).toBe(true);
    expect(hosts.some((h) => h.local_agent)).toBe(true);
    expect(await mk('?mock&emptyhosts').hostsList()).toEqual([]);
  });

  it('forgets a host', async () => {
    const api = mk();
    await api.hostForget('web1.example.org:22');
    expect((await api.hostsList()).some((h) => h.name === 'web1')).toBe(false);
    await expect(api.hostForget('nope:22')).rejects.toThrow(/not_found/);
  });

  it('rekeys only with the fingerprints the user saw', async () => {
    const api = mk('?mock&rekey');
    const pv = await api.hostRekeyPreview('web1.example.org:22');
    expect(pv.new[0].fingerprint).not.toBe(pv.old[0].fingerprint);
    await expect(api.hostRekey('web1.example.org:22', ['SHA256:other'])).rejects.toThrow(/conflict/);
    await api.hostRekey('web1.example.org:22', pv.new.map((k) => k.fingerprint));
    const after = (await api.hostsList()).find((h) => h.name === 'web1')!;
    expect(after.host_keys[0].fingerprint).toBe(pv.new[0].fingerprint);
  });

  it('probes and records a failure', async () => {
    const api = mk();
    await api.hostProbe('10.20.30.40:2222');
    const h = (await api.hostsList()).find((x) => x.name === 'db-backup')!;
    expect(h.facts?.os_id).toBe('debian');
    expect(h.facts_error).toBeNull();
    const bad = mk('?mock&probefail');
    await bad.hostProbe('web1.example.org:22');
    expect((await bad.hostsList()).find((x) => x.name === 'web1')?.facts_error).toMatch(/timed out/);
  });
});

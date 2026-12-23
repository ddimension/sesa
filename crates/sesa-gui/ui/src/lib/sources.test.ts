import { describe, expect, it, vi } from 'vitest';
import { ALL, LOCAL, bySource, eventSource, gather, multiSource, newestFirst, pillLabel, sourcesOf, tag } from './sources';
import { hubReachGate, onDaemonEvents } from './live';
import type { HubTarget } from './types';

const hub = (name: string, state = 'attached', canUnlock = true): HubTarget => ({
  name,
  state,
  locked: false,
  can_unlock: canUnlock,
  pending: 0,
  hub_id: null,
  ssh: null,
  approver_name: 'laptop',
  socket: '/x',
  remote_socket: '/y',
  last_error: null,
  since: null,
});

describe('sourcesOf', () => {
  it('lists this computer first and marks unreachable hubs', () => {
    const s = sourcesOf([hub('office'), hub('lab', 'ssh_down', false)]);
    expect(s.map((x) => x.id)).toEqual([LOCAL, 'office', 'lab']);
    expect(s.map((x) => x.reachable)).toEqual([true, true, false]);
    expect(s[2].why).toBe('ssh down');
    expect(s[2].canUnlock).toBe(false);
    expect(multiSource(s)).toBe(true);
    expect(multiSource(sourcesOf([]))).toBe(false);
  });
  it('knows when the local daemon is down', () => {
    expect(sourcesOf([], false)[0].reachable).toBe(false);
  });
});

describe('gather', () => {
  const sources = sourcesOf([hub('office'), hub('lab', 'ssh_down')]);
  it('tags and merges rows of all reachable sources in parallel', async () => {
    const calls: string[] = [];
    const g = await gather(sources, async (s) => {
      calls.push(s);
      return [{ n: s === LOCAL ? 1 : 2 }];
    });
    expect(g.rows).toEqual([{ n: 1, source: LOCAL }, { n: 2, source: 'office' }]);
    expect(calls.sort()).toEqual([LOCAL, 'office']);
    // the unreachable hub is reported without a call
    expect(Object.keys(g.errors)).toEqual(['lab']);
    expect(g.errors.lab).toContain('ssh down');
  });
  it('a failing source never blocks the rest', async () => {
    const g = await gather(sources.slice(0, 2), async (s) => {
      if (s === 'office') throw new Error('this remote approver may not unlock or write to the vault (can_unlock)');
      return [{ id: 'a' }];
    });
    expect(g.rows).toEqual([{ id: 'a', source: LOCAL }]);
    expect(g.errors.office).toContain('can_unlock');
    expect(g.errors.office.startsWith('office: ')).toBe(true);
  });
  it('sorts all rows together when asked', async () => {
    const g = await gather(
      sources.slice(0, 2),
      async (s) => (s === LOCAL ? [{ t: '2026-01-02' }, { t: '2026-01-01' }] : [{ t: '2026-01-03' }]),
      newestFirst((r) => r.t),
    );
    expect(g.rows.map((r) => `${r.source}:${r.t}`)).toEqual(['office:2026-01-03', 'local:2026-01-02', 'local:2026-01-01']);
  });
  it('does not report the local daemon being down as a hub error', async () => {
    const g = await gather(sourcesOf([], false), async () => [{ a: 1 }]);
    expect(g.rows).toEqual([]);
    expect(g.errors).toEqual({});
  });
});

describe('filter and labels', () => {
  const rows = tag('local', [{ a: 1 }]).concat(tag('office', [{ a: 2 }, { a: 3 }]));
  it('filters by source', () => {
    expect(bySource(rows, ALL)).toHaveLength(3);
    expect(bySource(rows, 'office').map((r) => r.a)).toEqual([2, 3]);
    expect(bySource(rows, LOCAL).map((r) => r.a)).toEqual([1]);
    expect(bySource(rows, 'gone')).toEqual([]);
  });
  it('names the source in pills', () => {
    expect(pillLabel(LOCAL)).toBe('local');
    expect(pillLabel('office')).toBe('office');
  });
  it('reads the source of an event', () => {
    expect(eventSource({ type: 'audit' })).toBe(LOCAL);
    expect(eventSource({ type: 'hub', hub: 'office' })).toBe('office');
  });
});

describe('onDaemonEvents', () => {
  it('reloads for events of a hub like for local ones', async () => {
    vi.useFakeTimers();
    let cb: ((ev: never) => void) | undefined;
    const api = { onEvent: async (c: (ev: never) => void) => ((cb = c), () => {}) } as never;
    const reload = vi.fn();
    await onDaemonEvents(api, ['grant_changed'], reload, 10);
    cb!({ type: 'hub', hub: 'office', event: { type: 'grant_changed', grant_id: 'g', status: 'active' } } as never);
    cb!({ type: 'hub', hub: 'office', event: { type: 'audit' } } as never);
    vi.advanceTimersByTime(20);
    expect(reload).toHaveBeenCalledTimes(1);
    cb!({ type: 'grant_changed' } as never);
    vi.advanceTimersByTime(20);
    expect(reload).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });
});

describe('dedupeBy / rowKey', () => {
  const row = (source: string, id: string) => ({ source, secret: { secret_id: id } });
  const key = (r: { secret: { secret_id: string } }) => r.secret.secret_id;

  it('keeps one row per id, prefers local and records the other sources', async () => {
    const { dedupeBy } = await import('./sources');
    const out = dedupeBy([row('office', 'a'), row('office', 'b'), row(LOCAL, 'a')], key);
    expect(out.map((r) => [r.secret.secret_id, r.source, r.alsoIn])).toEqual([
      ['a', LOCAL, ['office']],
      ['b', 'office', []],
    ]);
  });

  it('keeps hub-only entries and handles two hubs', async () => {
    const { dedupeBy } = await import('./sources');
    const out = dedupeBy([row(LOCAL, 'a'), row('h1', 'a'), row('h2', 'a'), row('h1', 'x'), row('h2', 'x'), row('h2', 'y')], key);
    expect(out.map((r) => [r.secret.secret_id, r.source, r.alsoIn])).toEqual([
      ['a', LOCAL, ['h1', 'h2']],
      ['x', 'h1', ['h2']],
      ['y', 'h2', []],
    ]);
  });

  it('bySource also matches the other sources of a shared row; rowKey separates sources', async () => {
    const { dedupeBy, rowKey } = await import('./sources');
    const out = dedupeBy([row(LOCAL, 'a'), row('office', 'a')], key);
    expect(bySource(out, 'office')).toHaveLength(1);
    expect(bySource(out, 'lab')).toHaveLength(0);
    expect(rowKey(LOCAL, '1')).not.toBe(rowKey('office', '1'));
  });
});

describe('hubReachGate', () => {
  it('fires only when a hub becomes attached, at most once per gap', () => {
    let t = 0;
    const gate = hubReachGate(5000, () => t);
    expect(gate('office', 'connecting')).toBe(false);
    expect(gate('office', 'attached')).toBe(true);
    // repeated attached events (lock/pending refreshes) do not reload
    expect(gate('office', 'attached')).toBe(false);
    // a flapping hub: down, up within the gap does not reload again
    t = 1300;
    expect(gate('office', 'ssh_down')).toBe(false);
    expect(gate('office', 'attached')).toBe(false);
    t = 2600;
    expect(gate('office', 'ssh_down')).toBe(false);
    expect(gate('office', 'attached')).toBe(false);
    // after the gap a real recovery reloads
    t = 9000;
    expect(gate('office', 'ssh_down')).toBe(false);
    expect(gate('office', 'attached')).toBe(true);
  });
});

import { describe, expect, it, vi } from 'vitest';
import { whyText } from './format';
import { MockApi } from './mockApi';
import type { PendingKind } from './types';

describe('A1: compare-only, outside scope, not found', () => {
  it('describes the many-compares reason', () => {
    expect(whyText('many_compares')).toMatch(/many compares/i);
  });

  it('mock approvals carry the new variants', async () => {
    const kinds = new Map<string, PendingKind>();
    for (const k of ['verify', 'verifymany', 'outscope', 'notfound', 'stale']) {
      vi.stubGlobal('location', { search: `?mock&view=approval&kind=${k}` });
      const q = new MockApi();
      const p = (await q.listPending())[0];
      kinds.set(k, p.kind);
    }
    const v = kinds.get('verify')!;
    expect(v.type === 'access' && v.mode === 'verify' && v.verify?.many_compares === false).toBe(true);
    const m = kinds.get('verifymany')!;
    expect(m.type === 'access' && m.verify?.many_compares === true && m.why === 'many_compares').toBe(true);
    const o = kinds.get('outscope')!;
    expect(o.type === 'access' && o.outside_scope === true).toBe(true);
    const n = kinds.get('notfound')!;
    expect(n.type === 'pick_item' && n.not_found === 'netbox prod' && n.stale_id === false).toBe(true);
    const s = kinds.get('stale')!;
    expect(s.type === 'pick_item' && s.stale_id === true).toBe(true);
  });

  it('flags items outside the agent scope for the picker', async () => {
    vi.stubGlobal('location', { search: '?mock' });
    const api = new MockApi();
    const items = await api.listItems(undefined, '0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10');
    expect(items.some((i) => i.outside_scope)).toBe(true);
    expect(items.some((i) => !i.outside_scope)).toBe(true);
  });
});

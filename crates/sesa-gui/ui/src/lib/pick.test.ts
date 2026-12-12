import { describe, expect, it, vi } from 'vitest';
import type { Api } from './api';
import { fromEntries } from './builder';
import { loadProfile, saveProfile } from './pick';
import type { ListedItem } from './types';

const ID = '6f1d3a64-5f6c-4c1e-9d0e-3f4c0f3a9b11';
const items = [{ account: 'alice', item: { id: ID, name: 'GitHub', fields: [] } }] as unknown as ListedItem[];

function mockApi(over: Partial<Api> = {}): Api {
  return {
    pickOutput: vi.fn(async (_a: string, _i: string, e: { target: string; selector: string }[]) => ({
      item_ref: `vw://home/alice/personal/${ID}`,
      map: e.map((x) => `${x.target}=${x.selector}`).join(','),
      run: '',
      mcp: { item: '', mapping: '', reason: '' },
    })),
    profileSave: vi.fn(async () => {}),
    profileLoad: vi.fn(async (name: string) => ({
      name,
      item: `vw://home/alice/personal/${ID}`,
      map: 'GH=password',
      reason: 'ci',
      account: 'alice',
      item_id: ID,
      entries: [{ target: 'GH', selector: 'password' }],
    })),
    ...over,
  } as unknown as Api;
}

describe('profiles through the api', () => {
  it('saves the selection with item reference, map and reason', async () => {
    const api = mockApi();
    const b = fromEntries([{ target: 'GH', selector: 'password' }]);
    await saveProfile(api, ' gh ', { account: 'alice', itemId: ID }, b, ' ci ');
    expect(api.pickOutput).toHaveBeenCalledWith('alice', ID, [{ target: 'GH', selector: 'password' }], ' ci ');
    expect(api.profileSave).toHaveBeenCalledWith('gh', `vw://home/alice/personal/${ID}`, 'GH=password', 'ci');
  });

  it('does not save when the backend refuses the mapping', async () => {
    const api = mockApi({ pickOutput: vi.fn(async () => Promise.reject('invalid target')) });
    await expect(saveProfile(api, 'x', { account: 'alice', itemId: ID }, fromEntries([]), '')).rejects.toBe('invalid target');
    expect(api.profileSave).not.toHaveBeenCalled();
  });

  it('loads a profile and resolves its item', async () => {
    const l = await loadProfile(mockApi(), 'gh', items);
    expect(l.selection).toEqual({ account: 'alice', itemId: ID });
    expect(l.builder.rows.map((r) => r.name)).toEqual(['GH']);
    expect(l.reason).toBe('ci');
    expect(l.warning).toBeNull();
  });

  it('warns when the item is not available', async () => {
    const l = await loadProfile(mockApi(), 'gh', []);
    expect(l.selection).toBeNull();
    expect(l.warning).toMatch(/not available/);
    expect(l.builder.rows).toHaveLength(1);
  });
});

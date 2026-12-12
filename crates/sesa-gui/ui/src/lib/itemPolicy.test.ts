import { describe, expect, it } from 'vitest';
import { findItemByRef, isUseConfirmation, nextPolicy, policyButtonLabel, shortId, useConfirmQuestion, useConfirmReason, useConfirmation } from './itemPolicy';
import type { ListedItem, PendingApproval } from './types';

const li = (account: string, id: string, confirm_always?: boolean): ListedItem => ({
  account,
  confirm_always,
  item: { id, name: id, scope: { type: 'personal' } as never, kind: 'login', fields: [], reprompt: false, writable: true, revision: '1' },
});

const pend = (kind: Record<string, unknown>): PendingApproval =>
  ({ id: 'r', agent_name: 'a', caller: {} as never, created_at: '', expires_at: '', kind: kind as never }) as PendingApproval;

describe('findItemByRef', () => {
  const items = [li('acc1', 'u1'), li('acc2', 'u1'), li('acc1', 'u2')];
  it('matches account and id', () => {
    expect(findItemByRef(items, 'vw://host/acc2/personal/u1')).toBe(items[1]);
    expect(findItemByRef(items, 'vw://host/acc1/personal/u2')).toBe(items[2]);
  });
  it('returns null for unknown or malformed references', () => {
    expect(findItemByRef(items, 'vw://host/acc3/personal/u1')).toBeNull();
    expect(findItemByRef(items, 'nonsense')).toBeNull();
  });
});

describe('policy toggle', () => {
  it('sets the opposite value', () => {
    expect(nextPolicy(li('a', 'x'))).toBe('always');
    expect(nextPolicy(li('a', 'x', true))).toBe('off');
    expect(policyButtonLabel(li('a', 'x', true))).toContain('Stop');
  });
});

describe('use confirmation', () => {
  const access = (extra: Record<string, unknown>) => pend({ type: 'access', why: 'confirm_use', ...extra });
  it('detects the confirm_use variant', () => {
    expect(isUseConfirmation(access({ confirm_use: { grant_id: 'abcdef123456', reason: 'item_policy' } }))).toBe(true);
    expect(isUseConfirmation(pend({ type: 'access', why: 'no_grant' }))).toBe(false);
    expect(isUseConfirmation(pend({ type: 'pairing', code: '1' }))).toBe(false);
  });
  it('falls back to the grant flag without details', () => {
    expect(useConfirmation(access({}))?.reason).toBe('grant_flag');
  });
  it('texts', () => {
    expect(shortId('abcdef123456')).toBe('abcdef12');
    expect(useConfirmQuestion({ grant_id: 'abcdef123456', reason: 'grant_flag' })).toBe('Use grant abcdef12 now?');
    expect(useConfirmReason({ grant_id: 'g', reason: 'item_policy' })).toMatch(/item/);
    expect(useConfirmReason({ grant_id: 'g', reason: 'grant_flag' })).toMatch(/grant/);
  });
});

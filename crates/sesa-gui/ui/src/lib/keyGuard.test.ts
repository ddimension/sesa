import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { APPROVE_ARM_MS, CLICK_GUARD_MS, KEY_GUARD_MS, createKeyGuard } from './keyGuard';

describe('key guard', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('is open until the window is shown', () => {
    const g = createKeyGuard();
    expect(g.keysBlocked()).toBe(false);
    expect(g.clickBlocked({ detail: 1 })).toBe(false);
  });
  it('blocks keys for 1.5 s and mouse clicks for 0.5 s after the window appears', () => {
    const g = createKeyGuard();
    g.shown();
    expect(g.keysBlocked()).toBe(true);
    expect(g.clickBlocked({ detail: 1 })).toBe(true);
    vi.advanceTimersByTime(CLICK_GUARD_MS);
    expect(g.clickBlocked({ detail: 1 })).toBe(false);
    expect(g.keysBlocked()).toBe(true);
    vi.advanceTimersByTime(KEY_GUARD_MS - CLICK_GUARD_MS - 1);
    expect(g.keysBlocked()).toBe(true);
    vi.advanceTimersByTime(1);
    expect(g.keysBlocked()).toBe(false);
  });
  it('keyboard-activated clicks follow the key guard', () => {
    const g = createKeyGuard();
    g.shown();
    vi.advanceTimersByTime(CLICK_GUARD_MS);
    expect(g.clickBlocked({ detail: 0 })).toBe(true);
    expect(g.clickBlocked({ detail: 1 })).toBe(false);
    vi.advanceTimersByTime(KEY_GUARD_MS);
    expect(g.clickBlocked({ detail: 0 })).toBe(false);
  });
  it('gaining focus blocks keys again but not mouse clicks', () => {
    const g = createKeyGuard();
    vi.advanceTimersByTime(10_000);
    g.focused();
    expect(g.keysBlocked()).toBe(true);
    expect(g.clickBlocked({ detail: 1 })).toBe(false);
    vi.advanceTimersByTime(KEY_GUARD_MS);
    expect(g.keysBlocked()).toBe(false);
  });
  it('Approve stays blocked for the arming period even for mouse clicks', () => {
    const g = createKeyGuard();
    g.shown();
    vi.advanceTimersByTime(CLICK_GUARD_MS);
    expect(g.clickBlocked({ detail: 1 }, 'deny')).toBe(false);
    expect(g.clickBlocked({ detail: 1 }, 'approve')).toBe(true);
    vi.advanceTimersByTime(APPROVE_ARM_MS - CLICK_GUARD_MS);
    expect(g.clickBlocked({ detail: 1 }, 'approve')).toBe(false);
    // keyboard activation of Approve still follows the longer key guard
    expect(g.clickBlocked({ detail: 0 }, 'approve')).toBe(true);
  });
  it('reports the time left to arm (for the visible progress)', () => {
    const g = createKeyGuard();
    expect(g.remaining('approve')).toBe(0);
    g.shown();
    expect(g.remaining('approve')).toBe(APPROVE_ARM_MS);
    expect(g.remaining('deny')).toBe(CLICK_GUARD_MS);
    vi.advanceTimersByTime(CLICK_GUARD_MS);
    expect(g.remaining('deny')).toBe(0);
    expect(g.remaining('approve')).toBe(APPROVE_ARM_MS - CLICK_GUARD_MS);
    vi.advanceTimersByTime(APPROVE_ARM_MS);
    expect(g.remaining('approve')).toBe(0);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CLICK_GUARD_MS, KEY_GUARD_MS, createKeyGuard } from './keyGuard';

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
});

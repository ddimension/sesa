import { describe, expect, it } from 'vitest';
import { bannerText, settingsLabel, shortHash } from './configGuard';
import type { PendingConfig } from './types';

const one: PendingConfig = {
  hash: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  weakenings: [{ key: 'policy.allow_reveal', accepted: 'false', requested: 'true' }],
  requested_at: '2026-12-11T12:00:00Z',
};

describe('configGuard', () => {
  it('counts settings', () => {
    expect(settingsLabel(one)).toBe('1 guarded setting');
    expect(settingsLabel({ ...one, weakenings: [...one.weakenings, ...one.weakenings] })).toBe('2 guarded settings');
  });
  it('shortens the hash', () => {
    expect(shortHash(one.hash)).toBe('ba7816bf8f01');
  });
  it('words the banner', () => {
    expect(bannerText(one)).toContain('1 guarded setting');
    expect(bannerText(one)).toContain('previous values stay in effect');
  });
});

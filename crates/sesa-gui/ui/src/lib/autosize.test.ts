import { describe, expect, it } from 'vitest';
import { targetHeight } from './autosize';

describe('targetHeight', () => {
  it('clamps to the minimum', () => expect(targetHeight(100, 1080)).toBe(360));
  it('uses the natural height in between', () => expect(targetHeight(500.4, 1080)).toBe(500));
  it('caps at the default height', () => expect(targetHeight(2000, 1080)).toBe(820));
  it('caps at 90% of a small screen', () => expect(targetHeight(2000, 600)).toBe(540));
  it('never goes below the minimum on tiny screens', () => expect(targetHeight(2000, 200)).toBe(360));
});

import { describe, expect, it } from 'vitest';
import { MIN_COL_WIDTH, clampWidth, parseStored, serialize, setWidth, sumWidths, widthsFor, withWidths, withoutWidths } from './columns';

describe('clampWidth', () => {
  it('enforces the minimum', () => expect(clampWidth(10)).toBe(MIN_COL_WIDTH));
  it('caps huge values', () => expect(clampWidth(99999)).toBe(2000));
  it('rounds', () => expect(clampWidth(100.6)).toBe(101));
  it('handles NaN', () => expect(clampWidth(NaN)).toBe(MIN_COL_WIDTH));
});

describe('stored widths', () => {
  it('round-trips', () => {
    const m = withWidths({}, 3, [100, 200, 300]);
    expect(parseStored(serialize(m))).toEqual({ '3': [100, 200, 300] });
  });
  it('rejects malformed input', () => {
    expect(parseStored(null)).toEqual({});
    expect(parseStored('nope')).toEqual({});
    expect(parseStored('[1,2]')).toEqual({});
    expect(parseStored('{"2":[100]}')).toEqual({}); // length does not match the count
    expect(parseStored('{"2":[100,"x"]}')).toEqual({});
    expect(parseStored('{"abc":[1]}')).toEqual({});
  });
  it('clamps stored values', () => expect(parseStored('{"2":[1,99999]}')).toEqual({ '2': [48, 2000] }));
  it('ignores widths of another column count', () => {
    const m = withWidths({}, 3, [100, 100, 100]);
    expect(widthsFor(m, 4)).toBeNull();
    expect(widthsFor(m, 3)).toEqual([100, 100, 100]);
  });
  it('keeps layouts of different counts side by side and can drop one', () => {
    const m = withWidths(withWidths({}, 3, [60, 60, 60]), 4, [70, 70, 70, 70]);
    expect(Object.keys(withoutWidths(m, 3))).toEqual(['4']);
  });
});

describe('setWidth / sumWidths', () => {
  it('replaces one column, clamped, without mutating', () => {
    const a = [100, 100, 100];
    expect(setWidth(a, 1, 5)).toEqual([100, 48, 100]);
    expect(a).toEqual([100, 100, 100]);
  });
  it('sums', () => expect(sumWidths([1, 2, 3])).toBe(6));
});

import { describe, expect, it } from 'vitest';
import { freshKeys, holdWanted, resolveShown } from './pin';

describe('resolveShown', () => {
  it('shows the first request when nothing is selected', () => {
    expect(resolveShown(['a', 'b'], null, 0)).toBe('a');
    expect(resolveShown([], null, 0)).toBeNull();
  });
  it('keeps the selected request when another one sorts before it', () => {
    expect(resolveShown(['new', 'a', 'b'], 'a', 0)).toBe('a');
  });
  it('moves to the request that took its place when the shown one is decided', () => {
    expect(resolveShown(['a', 'c'], 'b', 1)).toBe('c');
    expect(resolveShown(['a', 'b'], 'c', 2)).toBe('b');
    expect(resolveShown(['x'], 'a', 5)).toBe('x');
  });
  it('shows nothing for an empty queue', () => {
    expect(resolveShown([], 'a', 0)).toBeNull();
  });
});

describe('freshKeys', () => {
  it('lists the requests that arrived after the window opened', () => {
    expect(freshKeys(['a', 'b', 'c'], new Set(['a', 'b']))).toEqual(['c']);
    expect(freshKeys(['a'], new Set(['a']))).toEqual([]);
  });
});

describe('holdWanted', () => {
  it('holds a request that is not queued yet, until it shows up or times out', () => {
    expect(holdWanted(['a/1'], 'b/2', 1000, 1100)).toEqual({ wanted: 'b/2', hold: true });
    expect(holdWanted(['a/1', 'b/2'], 'b/2', 1000, 1100)).toEqual({ wanted: null, hold: false });
    expect(holdWanted(['a/1'], 'b/2', 1000, 6001)).toEqual({ wanted: null, hold: false });
    expect(holdWanted(['a/1'], null, 0, 10)).toEqual({ wanted: null, hold: false });
  });
});

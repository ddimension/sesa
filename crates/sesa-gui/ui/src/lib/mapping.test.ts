import { describe, expect, it } from 'vitest';
import { describe as describeMap, initRows, isEdited, problems, rename, toEntries, toggle, validTarget } from './mapping';

const selectors = ['username', 'password', 'totp'];
const requested = [{ target: 'DB_PASS', selector: 'password' }];
const suggested = [
  { target: 'DB_USER', selector: 'username' },
  { target: 'DB_PASS', selector: 'password' },
  { target: 'DB_TOTP', selector: 'totp' },
];

describe('mapping editor', () => {
  it('includes requested fields and suggests names for the others', () => {
    const rows = initRows(selectors, requested, suggested);
    expect(rows.map((r) => [r.selector, r.target, r.included])).toEqual([
      ['username', 'DB_USER', false],
      ['password', 'DB_PASS', true],
      ['totp', 'DB_TOTP', false],
    ]);
    expect(toEntries(rows)).toEqual(requested);
    expect(isEdited(rows, requested)).toBe(false);
  });

  it('keeps requested selectors the item does not list (e.g. *)', () => {
    const rows = initRows([], [{ target: 'X', selector: '*' }], []);
    expect(toEntries(rows)).toEqual([{ target: 'X', selector: '*' }]);
  });

  it('toggles and renames without mutating', () => {
    const rows = initRows(selectors, requested, suggested);
    const a = toggle(rows, 'username');
    expect(rows[0].included).toBe(false);
    expect(a[0].included).toBe(true);
    const b = rename(a, 'username', ' APP_USER ');
    expect(toEntries(b)).toContainEqual({ target: 'APP_USER', selector: 'username' });
    expect(isEdited(b, requested)).toBe(true);
    expect(isEdited(toggle(a, 'username'), requested)).toBe(false);
  });

  it('reports invalid and duplicate targets only for included rows', () => {
    let rows = initRows(selectors, requested, suggested);
    rows = toggle(rows, 'username');
    rows = rename(rows, 'username', 'DB_PASS');
    expect(problems(rows).get('username')).toBeUndefined();
    expect(problems(rows).get('password')).toMatch(/already used/);
    rows = rename(rows, 'username', '1bad');
    expect(problems(rows).get('username')).toMatch(/letters/);
    rows = rename(rows, 'totp', '1bad'); // not included: ignored
    expect(problems(rows).has('totp')).toBe(false);
  });

  it('validates env names', () => {
    expect(validTarget('A_1')).toBe(true);
    expect(validTarget('_x')).toBe(true);
    expect(validTarget('1x')).toBe(false);
    expect(validTarget('a-b')).toBe(false);
    expect(validTarget('')).toBe(false);
  });

  it('describes names only', () => {
    expect(describeMap(requested)).toBe('DB_PASS ← password');
  });
});

import { assignTarget } from './mapping';
describe('assignTarget', () => {
  it('moves a target to the chosen field and clears it again', () => {
    const rows = [
      { selector: 'username', target: 'U', included: true },
      { selector: 'password', target: '', included: false },
    ];
    const moved = assignTarget(rows, 'password', 'U');
    expect(moved.map((r) => [r.selector, r.included, r.target])).toEqual([['username', false, 'U'], ['password', true, 'U']]);
    expect(assignTarget(moved, 'password', '')[1].included).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { globMatch, patternSuggestions, resolvePattern } from './pattern';

describe('command patterns', () => {
  it('suggests exact command and first word + " *"', () => {
    expect(patternSuggestions('npm run build')).toEqual({ exact: 'npm run build', first: 'npm *' });
    expect(patternSuggestions('ls')).toEqual({ exact: 'ls' });
    expect(patternSuggestions(null)).toEqual({});
    expect(patternSuggestions('  ')).toEqual({});
  });
  it('resolves the choice to the pattern to send', () => {
    const c = "psql -c 'select 1'";
    expect(resolvePattern('any', c, '')).toBeUndefined();
    expect(resolvePattern('exact', c, '')).toBe(c);
    expect(resolvePattern('first', c, '')).toBe('psql *');
    expect(resolvePattern('first', 'ls', '')).toBe('ls');
    expect(resolvePattern('custom', c, '  git * ')).toBe('git *');
    expect(resolvePattern('custom', c, '  ')).toBeUndefined();
    expect(resolvePattern('exact', null, '')).toBeUndefined();
  });
  it('matches like the daemon glob (only * and ? are special)', () => {
    expect(globMatch('psql *', "psql -c 'select 1'")).toBe(true);
    expect(globMatch('psql *', 'mysql -e x')).toBe(false);
    expect(globMatch('a?c', 'abc')).toBe(true);
    expect(globMatch('a.c', 'abc')).toBe(false);
    expect(globMatch('ls (x)', 'ls (x)')).toBe(true);
  });
});

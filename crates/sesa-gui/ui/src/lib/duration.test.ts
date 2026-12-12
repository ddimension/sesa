import { describe, expect, it } from 'vitest';
import { DURATIONS, HELPER_DURATION, approveEnabled, formatSecs, needsUnlimitedConfirm, parseRenew, parseSecs } from './duration';

describe('durations', () => {
  it('offers the documented choices, unlimited last', () => {
    expect(DURATIONS.map((d) => d.value)).toEqual(['once', '15m', '1h', '8h', '1d', '7d', '30d', 'unlimited']);
  });
  it('suggests 8 hours for credential helper requests, an offered choice', () => {
    expect(DURATIONS.map((d) => d.value)).toContain(HELPER_DURATION);
    expect(HELPER_DURATION).toBe('8h');
  });
  it('only unlimited needs the extra confirmation', () => {
    expect(DURATIONS.filter((d) => needsUnlimitedConfirm(d.value)).map((d) => d.value)).toEqual(['unlimited']);
  });
  it('parses and formats renew intervals', () => {
    expect(parseSecs('15m')).toBe(900);
    expect(parseSecs(' 2 h ')).toBe(7200);
    expect(parseSecs('0m')).toBeNull();
    expect(parseSecs('abc')).toBeNull();
    expect(parseRenew('30s')).toBeNull();
    expect(parseRenew('1m')).toBe(60);
    expect(parseRenew('31d')).toBeNull();
    expect(parseRenew('30d')).toBe(2592000);
    expect(formatSecs(3600)).toBe('1h');
    expect(formatSecs(5400)).toBe('90m');
    expect(formatSecs(90)).toBe('90s');
    expect(formatSecs(86400)).toBe('1d');
  });
  it('debounces the approve button for one second', () => {
    expect(approveEnabled(1000, 1999)).toBe(false);
    expect(approveEnabled(1000, 2000)).toBe(true);
  });
});

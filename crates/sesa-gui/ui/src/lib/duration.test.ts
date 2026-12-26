import { describe, expect, it } from 'vitest';
import { DURATIONS, extensionDuration, HELPER_DURATION, formatSecs, needsUnlimitedConfirm, parseRenew, parseSecs } from './duration';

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
});

describe('extensionDuration (extending a grant keeps its lifetime class)', () => {
  const all = DURATIONS.map((d) => d.value);
  const now = Date.parse('2026-01-01T00:00:00Z');
  const at = (s: number) => new Date(now + s * 1000).toISOString();
  it('keeps once and unlimited', () => {
    expect(extensionDuration({ once: true, expires_at: null }, all, now)).toBe('once');
    expect(extensionDuration({ once: false, expires_at: null }, all, now)).toBe('unlimited');
    expect(extensionDuration({ once: false, expires_at: null }, all.filter((v) => v !== 'unlimited'), now)).toBe('30d');
  });
  it('falls back to once when no timed duration is offered', () => {
    expect(extensionDuration({ once: false, expires_at: at(600) }, ['once'], now)).toBe('once');
    expect(extensionDuration({ once: false, expires_at: null }, ['once'], now)).toBe('once');
  });
  it('picks the smallest offered duration covering the remaining time', () => {
    expect(extensionDuration({ once: false, expires_at: at(600) }, all, now)).toBe('15m');
    expect(extensionDuration({ once: false, expires_at: at(3 * 86400) }, all, now)).toBe('7d');
    expect(extensionDuration({ once: false, expires_at: at(3 * 86400) }, ['once', '1h', '1d'], now)).toBe('1d');
    expect(extensionDuration({ once: false, expires_at: at(-5) }, all, now)).toBe('15m');
  });
});

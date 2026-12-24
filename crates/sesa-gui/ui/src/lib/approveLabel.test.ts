import { describe, expect, it } from 'vitest';
import { approveLabel, durationPhrase, scopeLabel } from './approveLabel';

describe('approve label', () => {
  it('says once', () => expect(approveLabel('once', 'this command')).toBe('Approve once'));
  it('names duration and scope', () => {
    expect(approveLabel('1h', scopeLabel('exact', true))).toBe('Approve for 1 hour \u00b7 this command');
    expect(approveLabel('8h', scopeLabel('host', true))).toBe('Approve for 8 hours \u00b7 this host');
    expect(approveLabel('1h', scopeLabel('any', true))).toBe('Approve for 1 hour \u00b7 any command');
    expect(approveLabel('30d', scopeLabel('custom', true))).toBe('Approve for 30 days \u00b7 matching commands');
  });
  it('leaves the scope out without a command', () => {
    expect(scopeLabel('any', false)).toBeNull();
    expect(approveLabel('1h', null)).toBe('Approve for 1 hour');
  });
  it('knows unlimited', () => expect(durationPhrase('unlimited')).toBe('unlimited time'));
});

import { describe, expect, it } from 'vitest';
import { accessText, deliverOptions, expirySecs, formatExpiry, initSendEdit, sendProblems, splitExpiry, toDecision } from './send';
import type { SendKind } from './types';

const kind = (o: Partial<SendKind> = {}): SendKind => ({
  type: 'send', agent_id: 'a', item: 'i', item_display: 'Item', fields: ['password'], recipient_hint: 'Alice', reason: 'r',
  max_access_count: 1, expires_in_secs: 86400, password_protect: false, hide_email: true, deliver: 'approver',
  max_expiry_secs: 7 * 86400, max_access_cap: 10, url_to_agent: false, ...o,
});

describe('send editing', () => {
  it('splits and joins expiry', () => {
    expect(splitExpiry(86400)).toEqual({ value: 1, unit: 'd' });
    expect(splitExpiry(7200)).toEqual({ value: 2, unit: 'h' });
    expect(splitExpiry(5400)).toEqual({ value: 90, unit: 'm' });
    expect(expirySecs({ expValue: 3, expUnit: 'h' })).toBe(10800);
    expect(formatExpiry(7 * 86400)).toBe('7 days');
    expect(formatExpiry(86400)).toBe('1 day');
  });
  it('checks the policy limits', () => {
    const k = kind();
    const e = initSendEdit(k);
    expect(sendProblems(k, e)).toEqual([]);
    expect(sendProblems(k, { ...e, max: 0 })).toHaveLength(1);
    expect(sendProblems(k, { ...e, max: 11 })).toHaveLength(1);
    expect(sendProblems(k, { ...e, max: 1.5 })).toHaveLength(1);
    expect(sendProblems(k, { ...e, expValue: 8, expUnit: 'd' })).toHaveLength(1);
    expect(sendProblems(k, { ...e, expValue: 0 })).toHaveLength(1);
    expect(sendProblems(k, { ...e, expValue: Number.NaN })).toHaveLength(1);
  });
  it('offers agent delivery only as a downgrade', () => {
    expect(deliverOptions(kind())).toEqual(['approver']);
    expect(deliverOptions(kind({ url_to_agent: true, deliver: 'approver' }))).toEqual(['approver']);
    expect(deliverOptions(kind({ url_to_agent: true, deliver: 'agent' }))).toEqual(['agent', 'approver']);
  });
  it('builds the decision', () => {
    expect(toDecision({ ...initSendEdit(kind()), password: true })).toEqual({ max_access_count: 1, expires_in_secs: 86400, password_protect: true, hide_email: true, deliver: 'approver' });
  });
  it('formats the access counter', () => {
    expect(accessText({ access_count: 2, max_access_count: 5 })).toBe('2/5');
    expect(accessText({ access_count: null, max_access_count: 5 })).toBe('?/5');
  });
});

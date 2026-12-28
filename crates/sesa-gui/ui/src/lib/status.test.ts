import { describe, expect, it } from 'vitest';
import type { AuditEvent } from './types';
import { agoLabel, auditClasses, canReconnect, durationLabel, matchesFilter, notificationsClass, notificationsLabel, recoveredNote, sum, syncCounters, syncModeNote, token, trustLabel } from './status';

const ev = (kind: AuditEvent['kind'], detail: string | null): AuditEvent => ({ timestamp: '2026-12-10T09:00:00Z', kind, agent_id: null, grant_id: null, item: null, caller: null, detail });

describe('status helpers', () => {
  it('formats durations and ages', () => {
    expect(durationLabel(30)).toBe('30 s');
    expect(durationLabel(125)).toBe('2 min');
    expect(durationLabel(3 * 3600 + 300)).toBe('3 h 5 min');
    expect(durationLabel(90000)).toBe('1 d 1 h');
    const now = Date.parse('2026-12-10T10:00:00Z');
    expect(agoLabel(null, now)).toBe('never');
    expect(agoLabel('2026-12-10T09:55:00Z', now)).toBe('5 min ago');
    expect(agoLabel('2026-12-10T09:59:59Z', now)).toBe('just now');
  });

  it('reads detail tokens', () => {
    expect(token('outcome=signed fingerprint=x', 'outcome')).toBe('signed');
    expect(token('x', 'outcome')).toBeNull();
    expect(token(null, 'outcome')).toBeNull();
  });

  it('classifies like the daemon', () => {
    expect(auditClasses(ev('access_allowed', 'targets=A mode=exec files=2'))).toEqual(['run', 'files']);
    expect(auditClasses(ev('access_allowed', 'targets=A mode=reveal files=0'))).toEqual(['access']);
    expect(auditClasses(ev('access_allowed', 'targets=A'))).toEqual(['access']);
    expect(auditClasses(ev('access_allowed', 'targets=A mode=helper files=0'))).toEqual([]);
    expect(auditClasses(ev('access_allowed', 'capture_command (exec grant) captures=1'))).toEqual(['run']);
    expect(auditClasses(ev('ssh_sign', 'outcome=signed fingerprint=x'))).toEqual(['ssh_sign']);
    expect(auditClasses(ev('ssh_sign', 'outcome=denied_by_policy'))).toEqual(['denied']);
    expect(auditClasses(ev('ssh_sign', 'outcome=account is locked'))).toEqual(['errors']);
    expect(auditClasses(ev('credential_helper', 'helper=git op=get target=h outcome=found'))).toEqual(['credential_helper']);
    expect(auditClasses(ev('credential_helper', 'helper=git op=store outcome=stored'))).toEqual([]);
    expect(auditClasses(ev('secret_verified', 'outcome=no_match many_compares=1'))).toEqual(['verify', 'rate_limited']);
    expect(auditClasses(ev('approval_timed_out', null))).toEqual(['timed_out']);
    expect(auditClasses(ev('mirror_failed', 'x'))).toEqual(['mirror_failed']);
    expect(auditClasses(ev('relay_bypass_rejected', 'x'))).toEqual(['relay_bypass_rejected']);
    expect(auditClasses(ev('unlocked', 'x'))).toEqual([]);
  });

  it('filters activity by problem key', () => {
    expect(matchesFilter(ev('access_denied', 'no grant'), 'denied')).toBe(true);
    expect(matchesFilter(ev('access_denied', 'no grant'), 'errors')).toBe(false);
    expect(matchesFilter(ev('unlocked', null), null)).toBe(true);
  });

  it('labels', () => {
    expect(trustLabel('legacy')).toBe('personal (legacy)');
    expect(trustLabel('shared')).toBe('shared');
    expect(notificationsClass({ notifications: 'connected', status: 'unlocked' })).toBe('ok');
    expect(notificationsClass({ notifications: 'reconnecting', status: 'unlocked' })).toBe('warn');
    expect(notificationsClass({ notifications: 'off', status: 'locked' })).toBe('');
    expect(sum({ a: 1, b: 2 })).toBe(3);
  });

  it('explains the polling fallback', () => {
    const polling = { status: 'unlocked', sync_mode: 'polling' as const, hub_error: 'websocket: HTTP error: 502 Bad Gateway', poll_interval_secs: 300 };
    expect(syncModeNote(polling)).toBe('Live updates unavailable (websocket: HTTP error: 502 Bad Gateway), polling every 5 min');
    expect(syncModeNote({ ...polling, hub_error: null, poll_interval_secs: null })).toBe('Live updates unavailable, polling');
    expect(syncModeNote({ ...polling, sync_mode: 'live' as const })).toBeNull();
    expect(syncModeNote({ ...polling, status: 'locked' })).toBeNull();
    expect(syncModeNote({ status: 'unlocked' })).toBeNull();
  });

  it('hides transient websocket resets and shows recovered errors as history', () => {
    const polling = { status: 'unlocked', sync_mode: 'polling' as const, hub_error: 'websocket: reset', poll_interval_secs: 300 };
    expect(syncModeNote({ ...polling, hub_failures: 1 })).toBeNull();
    expect(syncModeNote({ ...polling, hub_failures: 2 })).toContain('Live updates unavailable');
    expect(notificationsClass({ notifications: 'reconnecting', status: 'unlocked', hub_failures: 1 })).toBe('');
    expect(notificationsClass({ notifications: 'reconnecting', status: 'unlocked', hub_failures: 3 })).toBe('warn');
    const at = '2026-12-10T09:00:00Z';
    const base = Date.parse(at);
    const a = { last_error: null, recovered_error: 'network error: reset', recovered_at: at };
    expect(recoveredNote(a, base + 60_000)).toMatch(/^Recovered \d\d?[:.]\d\d.* after: network error: reset$/);
    expect(recoveredNote(a, base + 2 * 3600_000)).toBeNull();
    expect(recoveredNote({ ...a, last_error: 'again' }, base + 60_000)).toBeNull();
    expect(recoveredNote({ last_error: null }, base)).toBeNull();
  });

  it('formats the sync counters', () => {
    expect(syncCounters({ full_syncs: 3, item_refreshes: 17, server_errors: 2 })).toBe('3 full syncs, 17 item refreshes, 2 server errors');
    expect(syncCounters({ full_syncs: 1, item_refreshes: 1, server_errors: 0 })).toBe('1 full sync, 1 item refresh, 0 server errors');
    expect(syncCounters({})).toBeNull();
  });
});

describe('live updates', () => {
  const now = Date.parse('2026-01-01T12:00:00Z');
  const due = new Date(now + 179_000).toISOString();

  it('says why they are off and when the next attempt is', () => {
    expect(notificationsLabel({ notifications: 'connected' }, now)).toBe('live (connected)');
    expect(notificationsLabel({ notifications: 'off', notifications_reason: 'locked' }, now)).toBe('off: locked');
    expect(notificationsLabel({ notifications: 'reconnecting', next_retry_at: due }, now)).toBe('reconnecting, next attempt in 3 min');
    expect(notificationsLabel({ notifications: 'reconnecting', notifications_reason: 'no_hub' }, now)).toBe(
      'unavailable: server has no notification hub',
    );
    expect(
      syncModeNote({ status: 'unlocked', sync_mode: 'polling', notifications_reason: 'no_hub', poll_interval_secs: 300, next_retry_at: due, hub_failures: 0 }, now),
    ).toBe('Live updates unavailable: server has no notification hub, polling every 5 min, next attempt in 3 min');
  });

  it('offers Reconnect only for an unlocked account that is not connected', () => {
    expect(canReconnect({ status: 'unlocked', notifications: 'reconnecting' })).toBe(true);
    expect(canReconnect({ status: 'unlocked', notifications: 'connected' })).toBe(false);
    expect(canReconnect({ status: 'locked', notifications: 'off' })).toBe(false);
    expect(canReconnect({ status: 'unlocked', notifications: 'off', session_expired: true })).toBe(false);
  });
});

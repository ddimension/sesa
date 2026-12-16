import { describe, expect, it } from 'vitest';
import { isFinished, onLoginEvent, quickOutcome, quickSubmitted, startLogin, startQuick, submitFailed, submitted, validPin, validTotp, waitingSession } from './login';
import type { LoginEvent } from './types';

const ev = (kind: LoginEvent['kind'], extra: Partial<LoginEvent> = {}): LoginEvent => ({
  account: 'alice',
  kind,
  session: null,
  url: null,
  message: null,
  ...extra,
});

describe('login dialog state machine', () => {
  it('password -> totp -> done', () => {
    let s = startLogin('alice');
    s = onLoginEvent(s, ev('master_password', { session: 's1' }));
    expect(s).toMatchObject({ phase: 'master_password', session: 's1', submitting: false });
    expect(waitingSession(s)).toBe('s1');
    s = submitted(s);
    expect(s).toMatchObject({ submitting: true });
    s = onLoginEvent(s, ev('totp', { session: 's2' }));
    expect(s).toMatchObject({ phase: 'totp', session: 's2', submitting: false });
    s = onLoginEvent(s, ev('done'));
    expect(s.phase).toBe('done');
    expect(isFinished(s)).toBe(true);
    expect(waitingSession(s)).toBeNull();
  });

  it('browser flow shows the url, then finishes', () => {
    let s = onLoginEvent(startLogin('alice'), ev('open_browser', { url: 'https://sso.example/x', session: 'b1' }));
    expect(s).toEqual({ phase: 'open_browser', account: 'alice', url: 'https://sso.example/x', session: 'b1' });
    // closing the dialog cancels the wait on the daemon
    expect(waitingSession(s)).toBe('b1');
    expect(waitingSession(onLoginEvent(startLogin('alice'), ev('open_browser', { url: 'https://x' })))).toBeNull();
    s = onLoginEvent(s, ev('failed', { message: 'denied' }));
    expect(s).toEqual({ phase: 'failed', account: 'alice', message: 'denied' });
  });

  it('ignores other accounts and events after the end', () => {
    const s = startLogin('alice');
    expect(onLoginEvent(s, ev('done', { account: 'bob' }))).toBe(s);
    const done = onLoginEvent(s, ev('done'));
    expect(onLoginEvent(done, ev('failed', { message: 'late' }))).toBe(done);
  });

  it('a prompt without a session fails, submit errors fail', () => {
    expect(onLoginEvent(startLogin('alice'), ev('totp')).phase).toBe('failed');
    const s = onLoginEvent(startLogin('alice'), ev('totp', { session: 'x' }));
    expect(submitFailed(submitted(s), 'boom')).toEqual({ phase: 'failed', account: 'alice', message: 'boom' });
    // The state never holds the secret: only phase/session/flags.
    expect(Object.keys(submitted(s)).sort()).toEqual(['account', 'phase', 'session', 'submitting']);
  });

  it('validates TOTP codes', () => {
    expect(validTotp('123456')).toBe(true);
    expect(validTotp(' 123456 ')).toBe(true);
    expect(validTotp('12345')).toBe(false);
    expect(validTotp('12345a')).toBe(false);
  });

  it('choose method and device approval prompts carry the session', () => {
    let s = onLoginEvent(startLogin('alice'), ev('choose_method', { session: 'c1', methods: ['password', 'device', 'bogus'] }));
    expect(s).toEqual({ phase: 'choose_method', account: 'alice', session: 'c1', methods: ['password', 'device'] });
    expect(waitingSession(s)).toBe('c1');
    s = onLoginEvent(startLogin('alice'), ev('device_approval', { session: 'd1', fingerprint: 'a-b-c-d-e', timeout_secs: 120 }));
    expect(s).toEqual({ phase: 'device_approval', account: 'alice', session: 'd1', fingerprint: 'a-b-c-d-e', timeoutSecs: 120 });
    expect(waitingSession(s)).toBe('d1'); // closing the dialog cancels the wait
    expect(onLoginEvent(s, ev('done')).phase).toBe('done');
    expect(onLoginEvent(startLogin('alice'), ev('device_approval')).phase).toBe('failed');
    expect(onLoginEvent(startLogin('alice'), ev('choose_method', { session: 'x', methods: [] })).phase).toBe('failed');
  });

  it('quick unlock outcomes', () => {
    const q = { method: 'pin', available: true, needs_pin: false, lifetime_secs: 86400, attempts_left: 5 } as const;
    let s = startQuick('alice', q);
    expect(s).toMatchObject({ phase: 'quick', method: 'pin', attemptsLeft: 5, submitting: false });
    s = quickSubmitted(s);
    expect(s).toMatchObject({ submitting: true });
    let r = quickOutcome(s, { type: 'wrong_pin', attempts_left: 4 });
    expect(r.state).toMatchObject({ phase: 'quick', attemptsLeft: 4, submitting: false, message: 'Wrong PIN, 4 attempts left.' });
    expect(r.fullLogin).toBe(false);
    expect((quickOutcome(r.state, { type: 'wrong_pin', attempts_left: 1 }).state as { message: string }).message).toBe('Wrong PIN, 1 attempt left.');
    r = quickOutcome(s, { type: 'denied', message: 'no match' });
    expect(r.state).toMatchObject({ phase: 'quick', message: 'no match' });
    expect(quickOutcome(s, { type: 'unlocked' }).state).toEqual({ phase: 'done', account: 'alice' });
    // wiped / unavailable fall back to the full login, with a notice
    r = quickOutcome(s, { type: 'wiped', reason: 'too many attempts' });
    expect(r).toMatchObject({ state: { phase: 'starting', account: 'alice' }, fullLogin: true });
    expect(r.notice).toContain('too many attempts');
    expect(quickOutcome(s, { type: 'unavailable', message: 'x' }).fullLogin).toBe(true);
    // the state never holds the PIN
    expect(Object.keys(s).sort()).toEqual(['account', 'attemptsLeft', 'message', 'method', 'phase', 'submitting']);
  });

  it('validates PINs', () => {
    expect(validPin('1234')).toBe(true);
    expect(validPin('123')).toBe(false);
    expect(validPin('x'.repeat(64))).toBe(true);
    expect(validPin('x'.repeat(65))).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { isFinished, onLoginEvent, startLogin, submitFailed, submitted, validTotp, waitingSession } from './login';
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
    let s = onLoginEvent(startLogin('alice'), ev('open_browser', { url: 'https://sso.example/x' }));
    expect(s).toEqual({ phase: 'open_browser', account: 'alice', url: 'https://sso.example/x' });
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
});

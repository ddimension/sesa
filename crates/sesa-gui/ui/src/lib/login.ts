// State machine of the login dialog. It is driven by the daemon's login prompts; secrets
// (master password, TOTP) are never part of the state: the input components own them and clear
// them right after submit.
import type { LoginEvent, QuickMethod, QuickUnlockInfo, QuickUnlockOutcome, UnlockMethod } from './types';

export type LoginState =
  | { phase: 'starting'; account: string }
  | { phase: 'master_password'; account: string; session: string; submitting: boolean }
  | { phase: 'totp'; account: string; session: string; submitting: boolean }
  | { phase: 'open_browser'; account: string; url: string; session: string | null }
  | { phase: 'quick'; account: string; method: QuickMethod; attemptsLeft: number; submitting: boolean; message: string | null }
  | { phase: 'choose_method'; account: string; session: string; methods: UnlockMethod[] }
  | { phase: 'device_approval'; account: string; session: string; fingerprint: string; timeoutSecs: number }
  | { phase: 'done'; account: string }
  | { phase: 'failed'; account: string; message: string };

export function startLogin(account: string): LoginState {
  return { phase: 'starting', account };
}

/** Applies a daemon prompt/result event. Events of other accounts are ignored. */
export function onLoginEvent(s: LoginState, ev: LoginEvent): LoginState {
  if (ev.account !== s.account || s.phase === 'done' || s.phase === 'failed') return s;
  switch (ev.kind) {
    case 'master_password':
    case 'totp':
      return ev.session
        ? { phase: ev.kind, account: s.account, session: ev.session, submitting: false }
        : { phase: 'failed', account: s.account, message: 'invalid prompt from the daemon' };
    case 'open_browser':
      return { phase: 'open_browser', account: s.account, url: ev.url ?? '', session: ev.session ?? null };
    case 'choose_method': {
      const methods = (ev.methods ?? []).filter((m): m is UnlockMethod => m === 'password' || m === 'device');
      return ev.session && methods.length > 0
        ? { phase: 'choose_method', account: s.account, session: ev.session, methods }
        : { phase: 'failed', account: s.account, message: 'invalid prompt from the daemon' };
    }
    case 'device_approval':
      return ev.session && ev.fingerprint
        ? { phase: 'device_approval', account: s.account, session: ev.session, fingerprint: ev.fingerprint, timeoutSecs: ev.timeout_secs ?? 300 }
        : { phase: 'failed', account: s.account, message: 'invalid prompt from the daemon' };
    case 'done':
      return { phase: 'done', account: s.account };
    case 'failed':
      return { phase: 'failed', account: s.account, message: ev.message ?? 'login failed' };
  }
}

/** The user submitted the current prompt (the value itself is sent to Rust, not kept here). */
export function submitted(s: LoginState): LoginState {
  return s.phase === 'master_password' || s.phase === 'totp' ? { ...s, submitting: true } : s;
}

/** Sending the input failed. */
export function submitFailed(s: LoginState, message: string): LoginState {
  return { phase: 'failed', account: s.account, message };
}

export function isFinished(s: LoginState): boolean {
  return s.phase === 'done' || s.phase === 'failed';
}

/** A TOTP code is exactly six digits. */
export function validTotp(code: string): boolean {
  return /^\d{6}$/.test(code.trim());
}

/** Session of the prompt that is waiting, for cancel when the dialog closes. */
export function waitingSession(s: LoginState): string | null {
  // The SSO wait has a session too: closing the dialog must end the wait on the daemon (and free
  // its login lock and, for a hub login, the listener catching the redirect).
  if (s.phase === 'open_browser') return s.session;
  return s.phase === 'master_password' || s.phase === 'totp' || s.phase === 'choose_method' || s.phase === 'device_approval' ? s.session : null;
}

// --- quick unlock (ADR 0010) ---------------------------------------------------------------

/** The dialog starts with the quick unlock prompt when the daemon holds a wrapped key. */
export function startQuick(account: string, q: QuickUnlockInfo): LoginState {
  return { phase: 'quick', account, method: q.method, attemptsLeft: q.attempts_left, submitting: false, message: null };
}

export function quickSubmitted(s: LoginState): LoginState {
  return s.phase === 'quick' ? { ...s, submitting: true, message: null } : s;
}

/** A PIN has 4 to 64 characters. */
export function validPin(pin: string): boolean {
  return pin.length >= 4 && pin.length <= 64;
}

/**
 * Applies the answer of a quick unlock attempt. `fullLogin` = the wrapped key is gone: continue
 * with the normal login and show `notice` above it.
 */
export function quickOutcome(s: LoginState, o: QuickUnlockOutcome): { state: LoginState; fullLogin: boolean; notice: string | null } {
  if (s.phase !== 'quick') return { state: s, fullLogin: false, notice: null };
  switch (o.type) {
    case 'unlocked':
      return { state: { phase: 'done', account: s.account }, fullLogin: false, notice: null };
    case 'wrong_pin':
      return { state: { ...s, submitting: false, attemptsLeft: o.attempts_left, message: `Wrong PIN, ${o.attempts_left} attempt${o.attempts_left === 1 ? '' : 's'} left.` }, fullLogin: false, notice: null };
    case 'denied':
      return { state: { ...s, submitting: false, message: o.message }, fullLogin: false, notice: null };
    case 'wiped':
      return { state: startLogin(s.account), fullLogin: true, notice: `Quick unlock is no longer possible: ${o.reason}` };
    case 'unavailable':
      return { state: startLogin(s.account), fullLogin: true, notice: `Quick unlock is not available: ${o.message}` };
  }
}

/** Short label of a quick unlock method for buttons and tables. */
export function quickLabel(m: QuickMethod): string {
  return m === 'pin' ? 'PIN' : m === 'polkit' ? 'system authentication (polkit)' : m === 'hello' ? 'Windows Hello' : m === 'touch_id' ? 'Touch ID' : 'fingerprint';
}

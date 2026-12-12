// State machine of the login dialog. It is driven by the daemon's login prompts; secrets
// (master password, TOTP) are never part of the state: the input components own them and clear
// them right after submit.
import type { LoginEvent } from './types';

export type LoginState =
  | { phase: 'starting'; account: string }
  | { phase: 'master_password'; account: string; session: string; submitting: boolean }
  | { phase: 'totp'; account: string; session: string; submitting: boolean }
  | { phase: 'open_browser'; account: string; url: string }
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
      return { phase: 'open_browser', account: s.account, url: ev.url ?? '' };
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
  return s.phase === 'master_password' || s.phase === 'totp' ? s.session : null;
}

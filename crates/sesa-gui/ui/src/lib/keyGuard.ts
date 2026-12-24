// Guard against input meant for another window: the approval window appears by itself while
// the user types elsewhere. Keys are ignored for KEY_GUARD_MS after the window appears or
// gains focus; clicks on Deny for CLICK_GUARD_MS after it appears; Approve (by any means) for
// APPROVE_ARM_MS. The window shows this "arming" period (see `remaining`) so it never feels dead.

export const KEY_GUARD_MS = 1500;
export const CLICK_GUARD_MS = 500;
export const APPROVE_ARM_MS = 1000;

export type Decision = 'approve' | 'deny';

export interface KeyGuard {
  /** The window (or a new request) just became visible: guards keys and clicks. */
  shown(): void;
  /** The window just gained focus: guards keys. */
  focused(): void;
  /** Keyboard input is to be ignored now. */
  keysBlocked(): boolean;
  /** A click on a decision button is to be ignored now (`detail === 0` = keyboard activation). */
  clickBlocked(e: Pick<MouseEvent, 'detail'>, decision?: Decision): boolean;
  /** Milliseconds until a mouse click on the decision is accepted (0 = armed). */
  remaining(decision: Decision): number;
}

export function createKeyGuard(now: () => number = Date.now): KeyGuard {
  let keysUntil = 0;
  let clicksUntil = 0;
  let approveUntil = 0;
  return {
    shown() {
      keysUntil = now() + KEY_GUARD_MS;
      clicksUntil = now() + CLICK_GUARD_MS;
      approveUntil = now() + APPROVE_ARM_MS;
    },
    focused() {
      keysUntil = Math.max(keysUntil, now() + KEY_GUARD_MS);
    },
    keysBlocked: () => now() < keysUntil,
    clickBlocked(e, decision = 'deny') {
      if (decision === 'approve' && now() < approveUntil) return true;
      if (e.detail === 0) return now() < keysUntil; // Enter / Space on a focused button
      return now() < clicksUntil;
    },
    remaining(decision) {
      return Math.max(0, (decision === 'approve' ? approveUntil : clicksUntil) - now());
    },
  };
}

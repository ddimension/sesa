// Pure helpers of the usability hints (restart, tray, locked hubs, setup check).
import type { DoctorCheck, HubTarget } from './types';

/** `0.2.10` -> [0, 2, 10]; text after the numbers (`+abc`, ` (build)`) is ignored; `null` when there is no version. */
export function versionParts(v: string | null | undefined): number[] | null {
  const m = /^v?(\d+(?:\.\d+)*)/.exec((v ?? '').trim());
  return m ? m[1].split('.').map(Number) : null;
}

/** The daemon is newer than this GUI: the installed GUI was upgraded while the old window kept running. */
export function guiIsOlder(daemon: string | null | undefined, gui: string | null | undefined): boolean {
  const d = versionParts(daemon);
  const g = versionParts(gui);
  if (!d || !g) return false;
  for (let i = 0; i < Math.max(d.length, g.length); i++) {
    const a = d[i] ?? 0;
    const b = g[i] ?? 0;
    if (a !== b) return a > b;
  }
  return false;
}

/** Why the GUI offers a restart, or `null`. */
export function restartReason(replaced: boolean, daemon: string | null | undefined, gui: string | null | undefined): string | null {
  if (replaced) return 'A new version of sesa-gui is installed.';
  if (guiIsOlder(daemon, gui)) return `The running daemon (${daemon}) is newer than this window (${gui}).`;
  return null;
}

export const TRAY_NOTICE = 'No tray icon: GNOME needs the AppIndicator extension.';
export const TRAY_NOTICE_WINDOWS = 'The tray icon could not be created; the dashboard and notifications work without it.';
export const TRAY_NOTICE_MACOS = 'The menu bar icon could not be created; the dashboard and notifications work without it.';
export const TRAY_FIX = ['sudo apt install gnome-shell-extension-appindicator', 'gnome-extensions enable ubuntu-appindicators@ubuntu.com', '# then log out and in again'].join('\n');

export const showTrayNotice = (missing: boolean, dismissed: boolean): boolean => missing && !dismissed;

/** Attached hubs whose vault is locked and that this desktop may unlock. */
export const lockedHubs = (hubs: HubTarget[]): HubTarget[] => hubs.filter((h) => h.state === 'attached' && h.locked === true && h.can_unlock);

export const SESSION_EXPIRED_LABEL = 'session expired \u2014 sign in again';

/** Locked, logged out, or unlocked with an expired session. */
export const needsLogin = (a: { status: string; session_expired?: boolean }): boolean => a.status !== 'unlocked' || !!a.session_expired;

/** Accounts that "Unlock all" works through, in list order (a logged-out account needs a login too). */
export const unlockQueue = (accounts: { account: string; status: string; session_expired?: boolean }[]): string[] => accounts.filter(needsLogin).map((a) => a.account);

export type CheckTone = 'ok' | 'warn' | 'bad' | 'muted';
export const checkTone = (status: string): CheckTone => (status === 'ok' ? 'ok' : status === 'warn' ? 'warn' : status === 'fail' || status === 'error' ? 'bad' : 'muted');

/** One line for the result list: counts by status. */
export function doctorSummary(checks: DoctorCheck[]): string {
  const n = (s: string) => checks.filter((c) => c.status === s).length;
  const bad = n('fail') + n('error');
  if (bad + n('warn') === 0) return `All ${checks.length} checks passed.`;
  return `${bad} failed, ${n('warn')} to look at, ${n('ok')} fine.`;
}

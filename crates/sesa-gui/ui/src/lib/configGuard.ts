// Held configuration changes (ADR 0024): text helpers for the banner and the status card.
import type { PendingConfig } from './types';

/** `2 guarded settings` / `1 guarded setting`. */
export function settingsLabel(p: PendingConfig): string {
  const n = p.weakenings.length;
  return `${n} guarded setting${n === 1 ? '' : 's'}`;
}

/** First characters of the file hash, enough to tell two pending changes apart. */
export function shortHash(hash: string): string {
  return hash.slice(0, 12);
}

/** Banner text shown on every page while a change waits. */
export function bannerText(p: PendingConfig): string {
  return `The configuration file weakens ${settingsLabel(p)}. The previous values stay in effect until you confirm.`;
}

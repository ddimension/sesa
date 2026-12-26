// Which request of the queue the approval window shows. The request being read must not be
// replaced when another one arrives (it would reset the form and re-arm the guards under the
// user's hands): the shown request is pinned; new ones only change the counter.

/**
 * The key to show: the selected one while it is still queued; otherwise (nothing selected yet,
 * or it was decided) the one that took its place in the queue (`lastIndex`), else the first.
 */
export function resolveShown(keys: string[], selected: string | null, lastIndex: number): string | null {
  if (keys.length === 0) return null;
  if (selected !== null && keys.includes(selected)) return selected;
  if (selected === null) return keys[0];
  return keys[Math.max(0, Math.min(lastIndex, keys.length - 1))];
}

/** Keys that arrived while the window was open and were not shown yet. */
export function freshKeys(keys: string[], known: ReadonlySet<string>): string[] {
  return keys.filter((k) => !known.has(k));
}

export const WANTED_TIMEOUT_MS = 5000;

/**
 * A request the window was asked to show (clicked on the Approvals page) may not be in the queue
 * yet. It stays "wanted" until it appears or the timeout passes; meanwhile the fallback that is
 * shown must not be written back into the selection (it would forget the wish).
 */
export function holdWanted(
  keys: string[],
  wanted: string | null,
  wantedAt: number,
  now: number,
  timeoutMs: number = WANTED_TIMEOUT_MS,
): { wanted: string | null; hold: boolean } {
  if (wanted === null || keys.includes(wanted) || now - wantedAt >= timeoutMs) return { wanted: null, hold: false };
  return { wanted, hold: true };
}

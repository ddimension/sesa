// Auto height of the approval window: fit the content on open, within sensible bounds.
export const MIN_WIDTH = 520;
export const MIN_HEIGHT = 360;
export const DEFAULT_HEIGHT = 820;

/** Clamps the content height between the minimum and the smaller of default height and 90% of the screen. */
export function targetHeight(natural: number, screenAvail: number, min = MIN_HEIGHT, dflt = DEFAULT_HEIGHT): number {
  const max = Math.max(min, Math.min(dflt, Math.floor(screenAvail * 0.9)));
  return Math.round(Math.min(max, Math.max(min, natural)));
}

/** Resizes the current Tauri window (inner size); no-op outside Tauri and in mock mode; never throws. */
export async function fitWindow(natural: number): Promise<void> {
  if (typeof window === 'undefined' || !window.__TAURI_INTERNALS__ || new URLSearchParams(location.search).has('mock')) return;
  try {
    const { getCurrentWindow, LogicalSize } = await import('@tauri-apps/api/window');
    const h = targetHeight(natural, window.screen.availHeight || DEFAULT_HEIGHT);
    if (Math.abs(h - window.innerHeight) < 4) return;
    await getCurrentWindow().setSize(new LogicalSize(Math.max(MIN_WIDTH, window.innerWidth), h));
  } catch {
    /* resizing is cosmetic */
  }
}

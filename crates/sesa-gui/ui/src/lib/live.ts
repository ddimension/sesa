import type { Api, Unsubscribe } from './api';
import type { DaemonEvent } from './types';

/**
 * Calls `reload` (debounced) when a daemon event of one of the `types` arrives; returns the
 * unsubscribe. Events of attached hubs arrive wrapped (`hub`) and count like the local ones: a
 * page that shows all sources reloads all of them (package A1b).
 */
export async function onDaemonEvents(
  api: Api,
  types: DaemonEvent['type'][],
  reload: () => void,
  delayMs = 150,
): Promise<Unsubscribe> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const un = await api.onEvent((ev) => {
    const inner = ev.type === 'hub' ? ev.event : ev;
    if (!types.includes(inner.type) && !types.includes(ev.type)) return;
    clearTimeout(timer);
    timer = setTimeout(reload, delayMs);
  });
  return () => {
    clearTimeout(timer);
    un();
  };
}

/**
 * Decides which `hub_state` events deserve a reload of a page whose requests an older hub may
 * not know: only the transition of a hub to `attached` (from anything else, or first seen), and
 * at most once per `minGapMs`. A flapping hub (attached, dropped, attached, ...) therefore cannot
 * make the page call it in a loop. `now` is injectable for tests.
 */
export function hubReachGate(minGapMs = 5000, now: () => number = Date.now): (hub: string, state: string) => boolean {
  const last = new Map<string, string>();
  let lastFire = -Infinity;
  return (hub, state) => {
    const prev = last.get(hub);
    last.set(hub, state);
    if (state !== 'attached' || prev === 'attached') return false;
    const t = now();
    if (t - lastFire < minGapMs) return false;
    lastFire = t;
    return true;
  };
}

/**
 * Like `onDaemonEvents`, but `hub_state` reloads only through `hubReachGate`: for pages that send
 * requests an older hub does not know (the Hosts page). The other `types` reload as usual.
 */
export async function onDaemonEventsGated(
  api: Api,
  types: DaemonEvent['type'][],
  reload: () => void,
  delayMs = 150,
  minGapMs = 5000,
): Promise<Unsubscribe> {
  const gate = hubReachGate(minGapMs);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const un = await api.onEvent((ev) => {
    const inner = ev.type === 'hub' ? ev.event : ev;
    if (ev.type === 'hub_state') {
      if (!types.includes('hub_state') || !gate(ev.target.name, ev.target.state)) return;
    } else if (!types.includes(inner.type) && !types.includes(ev.type)) {
      return;
    }
    clearTimeout(timer);
    timer = setTimeout(reload, delayMs);
  });
  return () => {
    clearTimeout(timer);
    un();
  };
}

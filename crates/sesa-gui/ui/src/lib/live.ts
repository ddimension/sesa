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

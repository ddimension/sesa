import type { Api, Unsubscribe } from './api';
import type { DaemonEvent } from './types';

/** Calls `reload` (debounced) when a daemon event of one of the `types` arrives; returns the unsubscribe. */
export async function onDaemonEvents(
  api: Api,
  types: DaemonEvent['type'][],
  reload: () => void,
  delayMs = 150,
): Promise<Unsubscribe> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const un = await api.onEvent((ev) => {
    if (!types.includes(ev.type)) return;
    clearTimeout(timer);
    timer = setTimeout(reload, delayMs);
  });
  return () => {
    clearTimeout(timer);
    un();
  };
}

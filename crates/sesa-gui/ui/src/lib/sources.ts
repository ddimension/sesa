// Sources (package A1b): this computer and every attached hub are operated in parallel and shown
// in one view. A page loads each reachable source, tags every row with its source, merges and
// sorts them, and collects one error per source so that a broken source never blocks the rest.
import { LOCAL, type Api } from './api';
import { stateLabel } from './hubs';
import type { HubTarget } from './types';

export { LOCAL };

export interface Source {
  /** `local` or the hub name. */
  id: string;
  /** Text for pills, filters and headings. */
  label: string;
  kind: 'local' | 'hub';
  /** The source can be asked now (a hub needs the state `attached`). */
  reachable: boolean;
  /** Why it cannot be asked (hubs only). */
  why: string | null;
  /** The hub's enrolled approver may unlock and use the inbox. */
  canUnlock: boolean;
}

/** An element of a merged list. */
export type Tagged<T> = T & { source: string };

export function tag<T extends object>(source: string, rows: T[]): Tagged<T>[] {
  return rows.map((r) => ({ ...r, source }));
}

/** This computer first, then the attached hubs in the order given. */
export function sourcesOf(hubs: HubTarget[], localConnected = true): Source[] {
  return [
    { id: LOCAL, label: 'This computer', kind: 'local', reachable: localConnected, why: localConnected ? null : 'sesad is not running', canUnlock: true },
    ...hubs.map(
      (h): Source => ({
        id: h.name,
        label: h.name,
        kind: 'hub',
        reachable: h.state === 'attached',
        why: h.state === 'attached' ? null : stateLabel(h),
        canUnlock: h.can_unlock,
      }),
    ),
  ];
}

/** Short pill text of a source: "local" or the hub name. */
export function pillLabel(source: string): string {
  return source === LOCAL ? 'local' : source;
}

export interface Gathered<T> {
  rows: Tagged<T>[];
  /** Error text by source id (unreachable sources and failed loads). */
  errors: Record<string, string>;
}

/**
 * Calls `load` for every reachable source in parallel and merges the rows. Unreachable sources
 * are reported as errors without a call; a failing source adds its error and no rows. The order
 * of the result is the order of `sources` (stable), or sorted by `compare` over all rows.
 */
export async function gather<T extends object>(
  sources: Source[],
  load: (api: string) => Promise<T[]>,
  compare?: (a: Tagged<T>, b: Tagged<T>) => number,
): Promise<Gathered<T>> {
  const errors: Record<string, string> = {};
  const parts = await Promise.all(
    sources.map(async (s) => {
      if (!s.reachable) {
        // The local daemon being down is shown by the global banner; hubs get a note.
        if (s.kind === 'hub') errors[s.id] = `${s.label}: ${s.why ?? 'not reachable'}`;
        return [] as Tagged<T>[];
      }
      try {
        return tag(s.id, await load(s.id));
      } catch (e) {
        errors[s.id] = `${s.label}: ${String(e)}`;
        return [] as Tagged<T>[];
      }
    }),
  );
  const rows = parts.flat();
  if (compare) rows.sort(compare);
  return { rows, errors };
}

/** Convenience: `gather` with the call made on the source-bound API. */
export function gatherApi<T extends object>(
  api: Api,
  sources: Source[],
  call: (a: Api) => Promise<T[]>,
  compare?: (a: Tagged<T>, b: Tagged<T>) => number,
): Promise<Gathered<T>> {
  return gather(sources, (id) => call(api.forSource(id)), compare);
}

/** Filter value of a page: `all` or one source id. */
export const ALL = 'all';

export function bySource<T extends { source: string; alsoIn?: string[] }>(rows: T[], filter: string): T[] {
  return filter === ALL ? rows : rows.filter((r) => r.source === filter || (r.alsoIn?.includes(filter) ?? false));
}

/** A row that several sources list (the same underlying object), shown once. */
export type Shared<T> = Tagged<T> & {
  /** The other sources that list the same row; the row's `source` is the one actions go to. */
  alsoIn: string[];
};

/**
 * Collapses rows that several sources list under the same identity (e.g. the inbox, which lives in
 * the vault: the same account on this computer and on a hub gives the same entries). One row per
 * key: the local source wins, otherwise the first source in the order of `rows`. The sources that
 * list the same row are recorded in `alsoIn`. Row order follows the first occurrence of each key.
 */
export function dedupeBy<T extends object>(rows: Tagged<T>[], key: (r: Tagged<T>) => string): Shared<T>[] {
  const out = new Map<string, Shared<T>>();
  for (const r of rows) {
    const k = key(r);
    const cur = out.get(k);
    if (!cur) {
      out.set(k, { ...r, alsoIn: [] });
    } else if (r.source !== cur.source && !cur.alsoIn.includes(r.source)) {
      if (r.source === LOCAL) {
        out.set(k, { ...r, alsoIn: [cur.source, ...cur.alsoIn] });
      } else {
        cur.alsoIn.push(r.source);
      }
    }
  }
  return [...out.values()];
}

/** Collision-safe key for keyed `{#each}` blocks over rows of several sources. */
export function rowKey(source: string, id: string): string {
  return `${source}:${id}`;
}

/** The filter is only offered (and a source column shown) when a hub is attached. */
export function multiSource(sources: Source[]): boolean {
  return sources.length > 1;
}

/** One line per source error, for a small banner. */
export function errorLines(errors: Record<string, string>): string[] {
  return Object.values(errors);
}

/** Newest first by an ISO timestamp; stable for equal or missing stamps. */
export function newestFirst<T>(stamp: (r: T) => string | null | undefined): (a: T, b: T) => number {
  return (a, b) => (stamp(b) ?? '').localeCompare(stamp(a) ?? '');
}

/** Reads the source of a daemon event: events of a hub arrive wrapped, with the hub name. */
export function eventSource(ev: { type: string; hub?: string }): string {
  return ev.type === 'hub' && ev.hub ? ev.hub : LOCAL;
}

// New folder / new collection while placing an inbox entry: name validation (mirrors the daemon),
// the proposal for the name and the Placement fields built from the picker state.
import type { Placement } from './types';

/** A folder id of the form `new:<name>` stands for a folder that is created on placement. */
export const NEW_FOLDER_PREFIX = 'new:';
export const MAX_NAME_LEN = 200;

/** Error text for a folder / collection name (`Parent/Child` nests), or null when valid. */
export function validateContainerName(name: string): string | null {
  const n = name.trim();
  if (!n) return 'The name must not be empty.';
  if ([...n].length > MAX_NAME_LEN) return `The name must not be longer than ${MAX_NAME_LEN} characters.`;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f]/.test(n)) return 'The name must not contain control characters.';
  if (n.startsWith('/') || n.endsWith('/')) return 'The name must not start or end with "/".';
  if (n.includes('//')) return 'The name must not contain "//".';
  if (n.split('/').some((s) => !s.trim())) return 'A path segment of the name must not be empty.';
  return null;
}

/**
 * Proposed name: the agent's placement hint, else the project, else the agent name; nested under
 * the currently selected folder / collection (`Parent/Child`).
 */
export function proposeContainerName(o: { hint?: string | null; project?: string | null; agentName?: string | null; parent?: string | null }): string {
  const base = [o.hint, o.project, o.agentName].map((x) => (x ?? '').trim()).find((x) => x) ?? '';
  const parent = (o.parent ?? '').trim();
  if (!base) return parent;
  return parent && !base.toLowerCase().startsWith(parent.toLowerCase() + '/') ? `${parent}/${base}` : base;
}

/** The existing name equal to `name` (trimmed, case-insensitive), if any. */
export function findDuplicate(name: string, existing: string[]): string | null {
  const n = name.trim().toLowerCase();
  return existing.find((e) => e.trim().toLowerCase() === n) ?? null;
}

export function isDuplicate(name: string, existing: string[]): boolean {
  return findDuplicate(name, existing) !== null;
}

/** Picker state that decides what is created. */
export interface ContainerState {
  vault: string;
  collections: string[];
  /** Names of collections to create in the organization. */
  newCollections: string[];
  /** '' = none, a folder id, or `new:<name>`. */
  folder: string;
  /** Stores the item policy "confirm every use" with the item. */
  confirm: boolean;
}

export const newFolderName = (folder: string): string | null => (folder.startsWith(NEW_FOLDER_PREFIX) ? folder.slice(NEW_FOLDER_PREFIX.length) : null);

/** The Placement fields (org, collections, new_collections, folder, create_folder, confirm) of the picker state. */
export function containerPlacement(s: ContainerState, personal = ''): Pick<Placement, 'org' | 'collections' | 'new_collections' | 'folder' | 'create_folder' | 'confirm'> {
  const pl: ReturnType<typeof containerPlacement> = {};
  if (s.vault !== personal) {
    pl.org = s.vault;
    pl.collections = [...s.collections];
    if (s.newCollections.length > 0) pl.new_collections = s.newCollections.map((n) => n.trim());
  }
  const nf = newFolderName(s.folder);
  if (nf !== null) {
    pl.folder = nf.trim();
    pl.create_folder = true;
  } else if (s.folder) {
    pl.folder = s.folder;
  }
  if (s.confirm) pl.confirm = 'always';
  return pl;
}

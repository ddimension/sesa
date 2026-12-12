// Containers as callers (ADR 0031): what the approval window offers and how bindings are edited.
import type { CallerContext, ContainerBinding, ContainerInfo } from './types';

/** One way to bind a grant to the caller's container. */
export interface ContainerOption {
  key: 'compose' | 'devcontainer' | 'image';
  label: string;
  binding: ContainerBinding;
}

const nonEmpty = (v: string | null | undefined): v is string => !!v && v.trim() !== '';

/** Image reference without tag and digest (`ghcr.io/x/y:1.2` -> `ghcr.io/x/y`); a registry port is kept. */
export function imageWithoutTag(image: string): string {
  const noDigest = image.split('@')[0];
  const slash = noDigest.lastIndexOf('/');
  const head = slash < 0 ? '' : noDigest.slice(0, slash + 1);
  const last = slash < 0 ? noDigest : noDigest.slice(slash + 1);
  return head + last.split(':')[0];
}

/** The binding options of a container, best default first: compose service, devcontainer folder, image. */
export function containerOptions(c: ContainerInfo | null | undefined): ContainerOption[] {
  if (!c || c.reported || !c.inspected) return [];
  const out: ContainerOption[] = [];
  if (nonEmpty(c.compose_service)) {
    out.push({
      key: 'compose',
      label: `this compose service (${nonEmpty(c.compose_project) ? `${c.compose_project}/` : ''}${c.compose_service})`,
      binding: { compose_project: nonEmpty(c.compose_project) ? c.compose_project : null, compose_service: c.compose_service },
    });
  }
  if (nonEmpty(c.devcontainer_folder)) {
    out.push({ key: 'devcontainer', label: `this devcontainer (${c.devcontainer_folder})`, binding: { devcontainer_folder: c.devcontainer_folder } });
  }
  if (nonEmpty(c.image)) {
    const img = imageWithoutTag(c.image);
    out.push({ key: 'image', label: `this image, any tag (${img})`, binding: { image: img } });
  }
  return out;
}

/** The option that is checked by default: the first one (compose service, else devcontainer, else image). */
export function defaultOption(opts: ContainerOption[]): ContainerOption | null {
  return opts[0] ?? null;
}

/** The binding of the checked options: they combine (all of them must match). `undefined` = none checked. */
export function combineBindings(opts: ContainerOption[], checked: Set<string>): ContainerBinding | undefined {
  const out: ContainerBinding = {};
  let any = false;
  for (const o of opts) {
    if (!checked.has(o.key)) continue;
    any = true;
    Object.assign(out, o.binding);
  }
  return any ? out : undefined;
}

/** `compose shop/web, image ghcr.io/x/y` style text of a binding. */
export function bindingText(b: ContainerBinding | null | undefined): string {
  if (!b) return '';
  const p: string[] = [];
  if (nonEmpty(b.compose_service)) p.push(`compose ${nonEmpty(b.compose_project) ? `${b.compose_project}/` : ''}${b.compose_service}`);
  else if (nonEmpty(b.compose_project)) p.push(`compose project ${b.compose_project}`);
  if (nonEmpty(b.devcontainer_folder)) p.push(`devcontainer ${b.devcontainer_folder}`);
  if (nonEmpty(b.image)) p.push(`image ${b.image}`);
  if (nonEmpty(b.image_id)) p.push(`digest ${b.image_id.slice(0, 19)}`);
  return p.join(', ');
}

/** True if the binding restricts nothing. */
export function emptyBinding(b: ContainerBinding | null | undefined): boolean {
  return !b || !(nonEmpty(b.image) || nonEmpty(b.image_id) || nonEmpty(b.compose_project) || nonEmpty(b.compose_service) || nonEmpty(b.devcontainer_folder));
}

/** Short text for the container of a caller: `docker 0123456789ab shop-web-1`. */
export function containerLabel(c: ContainerInfo): string {
  return [c.runtime, c.id, c.name ?? ''].filter(Boolean).join(' ');
}

/** Directory line of the approval window: both paths when the container path was translated. */
export function dirLines(caller: CallerContext): { host: string | null; inside: string | null; internal: boolean } {
  const inside = caller.container?.cwd_inside ?? null;
  const host = caller.cwd;
  return { host, inside, internal: !!inside && !host };
}

// Change-set builder for the grant edit dialog: only changed attributes are sent.
import { parseConstraints } from './claims';
import { emptyBinding } from './container';
import type { ContainerBinding, Grant, GrantChanges, MapEntry, OutputMode } from './types';

/** Duration value meaning "leave the expiry as it is". */
export const KEEP = '';

export interface GrantForm {
  /** `KEEP` or a duration value (`once`, `1h`, `unlimited`, ...). */
  duration: string;
  mapping: string;
  reason: string;
  outputMode: OutputMode;
  /** Empty text clears the pattern (when the grant has one). */
  commandPattern: string;
  cwdPrefix: string;
  /** Host binding: `''` = local only (create: default), `*` = any host, else a relay host. */
  host: string;
  /** Every use of the grant needs a fresh confirmation. */
  confirmEachUse: boolean;
  /** Workload grants: whitespace-separated `claim=pattern` constraints (empty = none). */
  claims: string;
  /** Container binding (ADR 0031): empty texts = no restriction on that attribute. */
  ctImage: string;
  ctImageId: string;
  ctProject: string;
  ctService: string;
  ctDevcontainer: string;
}

/** The container fields of a form with no restriction. */
export const NO_CONTAINER = { ctImage: '', ctImageId: '', ctProject: '', ctService: '', ctDevcontainer: '' };

/** Container form fields of a binding. */
export function containerFields(b: ContainerBinding | null | undefined) {
  return {
    ctImage: b?.image ?? '',
    ctImageId: b?.image_id ?? '',
    ctProject: b?.compose_project ?? '',
    ctService: b?.compose_service ?? '',
    ctDevcontainer: b?.devcontainer_folder ?? '',
  };
}

/** The binding a form describes; `null` when nothing is restricted. */
export function containerBinding(f: GrantForm): ContainerBinding | null {
  const t = (v: string) => (v.trim() === '' ? null : v.trim());
  const b: ContainerBinding = {
    image: t(f.ctImage),
    image_id: t(f.ctImageId),
    compose_project: t(f.ctProject),
    compose_service: t(f.ctService),
    devcontainer_folder: t(f.ctDevcontainer),
  };
  return emptyBinding(b) ? null : b;
}

function sameBinding(a: ContainerBinding | null, b: ContainerBinding | null): boolean {
  const k = (x: ContainerBinding | null) => [x?.image, x?.image_id, x?.compose_project, x?.compose_service, x?.devcontainer_folder].map((v) => v ?? '').join('\u0000');
  return k(a) === k(b);
}

function claimsText(g: Grant): string {
  return (g.bindings.claims ?? []).map((c) => `${c.claim}=${c.pattern}`).join(' ');
}

/** Whether the claims text of a form is well-formed. */
export function claimsValid(f: GrantForm): boolean {
  return parseConstraints(f.claims) !== null;
}

export function formFromGrant(g: Grant): GrantForm {
  return {
    duration: KEEP,
    mapping: g.mapping,
    reason: g.reason,
    outputMode: g.output_mode,
    commandPattern: g.command_pattern ?? '',
    cwdPrefix: g.bindings.cwd_prefix ?? '',
    host: g.bindings.host ?? '',
    confirmEachUse: !!g.confirm_each_use,
    claims: claimsText(g),
    ...containerFields(g.bindings.container),
  };
}

/** Parses `TARGET=selector,...` (selector may contain `=`; split at the first one). */
export function parseMapping(m: string): MapEntry[] {
  return m
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean)
    .map((e) => {
      const i = e.indexOf('=');
      return i < 0 ? { target: e, selector: '' } : { target: e.slice(0, i).trim(), selector: e.slice(i + 1).trim() };
    });
}

/** Set/clear semantics: unchanged -> undefined, emptied -> null, otherwise the new text. */
function setOrClear(orig: string | null, text: string): string | null | undefined {
  const t = text.trim();
  if (t === (orig ?? '')) return undefined;
  return t === '' ? null : t;
}

export function buildChanges(g: Grant, f: GrantForm): GrantChanges {
  const c: GrantChanges = {};
  if (f.duration !== KEEP) c.expires = f.duration;
  if (f.mapping.trim() !== g.mapping) c.mapping = f.mapping.trim();
  if (f.reason !== g.reason) c.reason = f.reason;
  if (f.outputMode !== g.output_mode) c.output_mode = f.outputMode;
  const p = setOrClear(g.command_pattern, f.commandPattern);
  if (p !== undefined) c.command_pattern = p;
  const d = setOrClear(g.bindings.cwd_prefix, f.cwdPrefix);
  if (d !== undefined) c.cwd_prefix = d;
  if (f.host !== (g.bindings.host ?? '')) c.host = f.host === '' ? null : f.host;
  if (f.confirmEachUse !== !!g.confirm_each_use) c.confirm_each_use = f.confirmEachUse;
  const claims = parseConstraints(f.claims);
  if (claims && claims.map((x) => `${x.claim}=${x.pattern}`).join(' ') !== claimsText(g)) c.claims = claims;
  const ct = containerBinding(f);
  if (!sameBinding(ct, emptyBinding(g.bindings.container) ? null : (g.bindings.container ?? null))) c.container = ct;
  return c;
}

export function hasChanges(c: GrantChanges): boolean {
  return Object.keys(c).length > 0;
}

/** Whether a grant can still be edited (revoked and consumed grants cannot). */
export function editable(g: Grant): boolean {
  return g.status === 'active' || g.status === 'expired';
}

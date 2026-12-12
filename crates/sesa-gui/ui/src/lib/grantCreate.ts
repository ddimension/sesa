// "New grant" and "Duplicate grant": a grant without a request (`create_grant`).
import { NO_CONTAINER, containerBinding, containerFields, parseMapping, type GrantForm } from './grantEdit';
import { emptyBinding } from './container';
import type { CreateGrantInput, Grant } from './types';

/** Default duration of a new grant. */
export const NEW_DURATION = '1h';

/** Blank form of the "New grant" dialog. */
export function blankForm(): GrantForm {
  return { duration: NEW_DURATION, mapping: '', reason: '', outputMode: 'masked', commandPattern: '', cwdPrefix: '', host: '', confirmEachUse: false, claims: '', ...NO_CONTAINER };
}

/**
 * Prefilled form of "Duplicate": everything of the original; the duration cannot be copied
 * (it is relative), so `once` and `unlimited` are kept and anything else becomes the default.
 */
export function duplicateForm(g: Grant): GrantForm {
  return {
    duration: g.once ? 'once' : g.expires_at === null ? 'unlimited' : NEW_DURATION,
    mapping: g.mapping,
    reason: g.reason,
    outputMode: g.output_mode,
    commandPattern: g.command_pattern ?? '',
    cwdPrefix: g.bindings.cwd_prefix ?? '',
    host: g.bindings.host ?? '',
    confirmEachUse: !!g.confirm_each_use,
    // a duplicate of a workload grant keeps its claim constraints
    claims: (g.bindings.claims ?? []).map((c) => `${c.claim}=${c.pattern}`).join(' '),
    ...containerFields(g.bindings.container),
  };
}

/** `create_grant` input; empty optional texts are omitted (any command / any directory). */
export function createInput(agentId: string, item: string, f: GrantForm): CreateGrantInput {
  const out: CreateGrantInput = {
    agent_id: agentId,
    item,
    mapping: f.mapping.trim(),
    reason: f.reason.trim(),
    expires: f.duration || NEW_DURATION,
    output_mode: f.outputMode,
  };
  if (f.commandPattern.trim()) out.command_pattern = f.commandPattern.trim();
  if (f.cwdPrefix.trim()) out.cwd_prefix = f.cwdPrefix.trim();
  if (f.host) out.host = f.host;
  if (f.confirmEachUse) out.confirm_each_use = true;
  if (f.claims.trim()) out.claims = f.claims.trim().split(/\s+/);
  const ct = containerBinding(f);
  if (ct) out.container = ct;
  return out;
}

/** What differs between a duplicate and its original (shown as a hint; the new grant is always created). */
export function differences(g: Grant, f: GrantForm): string[] {
  const out: string[] = [];
  const norm = (m: string) => parseMapping(m).map((e) => `${e.target}=${e.selector}`).sort().join(',');
  if (norm(f.mapping) !== norm(g.mapping)) out.push('fields');
  if (f.outputMode !== g.output_mode) out.push('output');
  if ((f.commandPattern.trim() || null) !== g.command_pattern) out.push('command pattern');
  if ((f.cwdPrefix.trim() || null) !== g.bindings.cwd_prefix) out.push('directory');
  if (f.reason.trim() !== g.reason) out.push('reason');
  if (f.host !== (g.bindings.host ?? '')) out.push('host');
  if (f.confirmEachUse !== !!g.confirm_each_use) out.push('confirmation');
  const orig = emptyBinding(g.bindings.container) ? null : g.bindings.container;
  if (JSON.stringify(containerBinding(f) ?? null) !== JSON.stringify(orig ? { image: orig.image ?? null, image_id: orig.image_id ?? null, compose_project: orig.compose_project ?? null, compose_service: orig.compose_service ?? null, devcontainer_folder: orig.devcontainer_folder ?? null } : null)) out.push('container');
  return out;
}

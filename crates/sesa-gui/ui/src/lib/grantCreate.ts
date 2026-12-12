// "New grant" and "Duplicate grant": a grant without a request (`create_grant`).
import { parseMapping, type GrantForm } from './grantEdit';
import type { CreateGrantInput, Grant } from './types';

/** Default duration of a new grant. */
export const NEW_DURATION = '1h';

/** Blank form of the "New grant" dialog. */
export function blankForm(): GrantForm {
  return { duration: NEW_DURATION, mapping: '', reason: '', outputMode: 'masked', commandPattern: '', cwdPrefix: '' };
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
  return out;
}

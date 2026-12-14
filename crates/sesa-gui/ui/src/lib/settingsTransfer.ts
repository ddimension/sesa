// Display helpers of the settings export/import dialogs (ADR 0034). The merge itself is computed by
// the daemon-side Rust code (sesa-client settings_transfer); nothing here decides what changes.

import type { ImportOpts, ImportPlan, ImportPlanItem } from './types';

export const DEFAULT_IMPORT_OPTS: ImportOpts = { overwrite: false, include_host_specific: false, ignore_unknown: false };

export const KIND_LABEL: Record<ImportPlanItem['kind'], string> = { server: 'Server', account: 'Account', setting: 'Setting' };

export const STATUS_LABEL: Record<ImportPlanItem['status'], string> = {
  added: 'added',
  changed: 'changed',
  unchanged: 'unchanged',
  skipped: 'skipped',
};

/** Counts per status, for the summary line. */
export function counts(plan: ImportPlan): Record<ImportPlanItem['status'], number> {
  const c = { added: 0, changed: 0, unchanged: 0, skipped: 0 };
  for (const i of plan.items) c[i.status]++;
  return c;
}

export function summaryText(plan: ImportPlan): string {
  const c = counts(plan);
  return `${c.added} added, ${c.changed} changed, ${c.unchanged} unchanged, ${c.skipped} skipped`;
}

/** `old -> new` for a changed entry, else the imported value; the note in parentheses. */
export function changeText(i: ImportPlanItem): string {
  if (i.status === 'unchanged') return '';
  const v = i.old !== null && i.new !== null ? `${i.old} → ${i.new}` : (i.new ?? '');
  return i.note ? `${v}${v ? '  ' : ''}(${i.note})` : v;
}

/** Entries to show first: what changes, then what is skipped, then the unchanged ones. */
export function sortedItems(plan: ImportPlan): ImportPlanItem[] {
  const rank = { added: 0, changed: 0, skipped: 1, unchanged: 2 } as const;
  return plan.items.map((i, n) => ({ i, n })).sort((a, b) => rank[a.i.status] - rank[b.i.status] || a.n - b.n).map((x) => x.i);
}

/** Lines for the weaker-settings hint of the preview. */
export function heldLines(plan: ImportPlan): string[] {
  return (plan.held ?? []).map((h) => `${h.key}: ${h.accepted} → ${h.requested}`);
}

/** The text of an error of the preview that names unknown keys: offer to ignore them. */
export function mentionsUnknownKeys(message: string): boolean {
  return message.includes('--ignore-unknown');
}

/** Follow-up steps after an import. */
export function nextSteps(plan: ImportPlan): string[] {
  const steps = plan.login_accounts.map((a) => `Log in to account ${a} (Servers & Accounts, or \`sesa login ${a}\`).`);
  steps.push('Pair your agents and relays anew on this host: agents, grants and pairings are not part of an export.');
  return steps;
}

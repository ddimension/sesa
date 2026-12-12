import type { ApprovalReason, AuditEvent, CallerContext, OutputMode } from './types';

/** Replaces control characters in agent-supplied strings. */
export function clean(s: string | null | undefined): string {
  return (s ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
}

export function whyText(why: ApprovalReason): string {
  switch (why) {
    case 'no_grant':
      return 'No grant for this item yet';
    case 'lease_expired':
      return 'Agent lease expired (renewal)';
    case 'grant_expired':
      return 'Previous grant expired';
    case 'fields_not_covered':
      return 'Requested fields are not covered by the existing grant';
    case 'binding_mismatch':
      return 'Caller does not match the grant bindings';
    case 'command_not_covered':
      return 'The command is not covered by the existing (command-bound) grant';
  }
}

export const OUTPUT_MODES: { value: OutputMode; label: string }[] = [
  { value: 'masked', label: 'Masked output (agent sees masked stdout/stderr)' },
  { value: 'exit_code_only', label: 'Exit code only' },
  { value: 'none', label: 'None (success/failure only)' },
];

export function anchorLabel(c: CallerContext): string {
  return clean(c.anchor_label ?? c.anchor_exe ?? 'unknown');
}

export function ts(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export function auditLine(e: AuditEvent): string {
  return [e.kind.replace(/_/g, ' '), e.item, e.detail].filter(Boolean).map((s) => clean(s)).join(' – ');
}

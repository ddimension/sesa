import type { ApprovalReason, AuditEvent, CallerContext, OutputMode } from './types';

/** Replaces control characters in agent-supplied strings. */
export function clean(s: string | null | undefined): string {
  return (s ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
}

/** Like [`clean`] but keeps line breaks and tabs (diffs, multi-line details). */
export function cleanMultiline(s: string | null | undefined): string {
  return (s ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '?');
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
    case 'confirm_use':
      return 'This use of an existing grant needs a fresh confirmation';
    case 'many_compares':
      return 'Many compares of this field within the hour (an agent could be probing the value)';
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

const AUDIT_LABELS: Partial<Record<AuditEvent['kind'], string>> = {
  send_created: 'send link created',
  send_revoked: 'send link revoked',
  relay_bypass_rejected: 'ssh-forwarded connection rejected',
};

export function auditLine(e: AuditEvent): string {
  return [AUDIT_LABELS[e.kind] ?? e.kind.replace(/_/g, ' '), e.item, e.detail].filter(Boolean).map((s) => clean(s)).join(' – ');
}

/** Human-readable byte size (`1.2 KiB`, `512 B`). */
export function formatSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '?';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = bytes / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u]}`;
}

/** Compact age (`just now`, `5 min ago`, `2 h ago`, `3 d ago`); older than 30 days or unparsable: the full timestamp. */
export function relativeTime(iso: string, now: number = Date.now()): string {
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const s = Math.floor((now - t) / 1000);
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(s / 3600);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(s / 86400);
  return d <= 30 ? `${d} d ago` : ts(iso);
}

// Presentation of the advisory review findings (ADR 0037). Findings never decide anything; the UI
// shows them only when there are some (no "all clear" state). Texts are re-sanitized here because
// they may quote agent-controlled text.
import { clean } from './format';
import type { ReviewFinding, ReviewSeverity, ReviewSource, ReviewState } from './types';

const RANK: Record<ReviewSeverity, number> = { high: 0, warn: 1, info: 2 };

/** Highest severity first; stable within one severity. */
export function sortedFindings(f: ReviewFinding[] | undefined | null): ReviewFinding[] {
  return [...(f ?? [])].sort((a, b) => RANK[a.severity] - RANK[b.severity]);
}

export function severityLabel(s: ReviewSeverity): string {
  return s === 'high' ? 'High' : s === 'warn' ? 'Warning' : 'Note';
}

export function sourceLabel(s: ReviewSource): string {
  return s === 'llm' ? 'local model' : 'rules';
}

/** The most severe severity, or null without findings. */
export function worstSeverity(f: ReviewFinding[] | undefined | null): ReviewSeverity | null {
  const s = sortedFindings(f);
  return s.length > 0 ? s[0].severity : null;
}

/** Text of the badge on the approvals list (`2 findings`), null without findings. */
export function badgeText(f: ReviewFinding[] | undefined | null): string | null {
  const n = f?.length ?? 0;
  return n === 0 ? null : `${n} finding${n === 1 ? '' : 's'}`;
}

/** The message with control characters removed, cut at a sane length. */
export function findingMessage(f: ReviewFinding): string {
  const m = clean(f.message);
  return m.length > 400 ? `${m.slice(0, 400)}…` : m;
}

export function findingCode(f: ReviewFinding): string {
  return clean(f.code).slice(0, 40);
}

/** The local model (R2) has not answered yet; its findings follow live. */
export function isReviewing(s: ReviewState | undefined | null): boolean {
  return s === 'running';
}

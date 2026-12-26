// Presentation of the advisory review findings (ADR 0037). Findings never decide anything; the UI
// shows them only when there are some (no "all clear" state). Texts are re-sanitized here because
// they may quote agent-controlled text.
import { clean } from './format';
import type { PendingApproval, ReviewDetail, ReviewFinding, ReviewFit, ReviewSeverity, ReviewSource, ReviewState } from './types';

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

/** Findings of the rules / first model and of the deep review together. */
export function allFindings(p: Pick<PendingApproval, 'findings' | 'deep'> | undefined | null): ReviewFinding[] {
  return [...(p?.findings ?? []), ...(p?.deep?.findings ?? [])];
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

// --- R3: summary, fit, evidence, narrower hint, deep review ---------------------------------------

/** Text of the fit badge. */
export function fitLabel(f: ReviewFit | undefined | null): string | null {
  return f === 'match' ? 'Fits the reason' : f === 'partial' ? 'Partly fits' : f === 'mismatch' ? 'Does not fit the reason' : null;
}

/** Model text shown to the approver: control characters removed, cut at `max`. */
export function proseText(s: string | undefined | null, max = 1500): string {
  const t = clean(s ?? '').trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

/** The quote of a finding, or null when the model quoted nothing (shown as unverified). */
export function evidenceText(f: ReviewFinding): string | null {
  const e = proseText(f.evidence, 300);
  return e === '' ? null : e;
}

/** A finding of the model without a verified quote. */
export function isUnverified(f: ReviewFinding): boolean {
  return f.source === 'llm' && evidenceText(f) === null;
}

/** The narrower hint (`Narrower: ...`), or null. */
export function narrowerText(d: ReviewDetail | undefined | null): string | null {
  const t = proseText(d?.narrower, 600);
  return t === '' ? null : t;
}

/** True when a review detail has anything to show. */
export function hasDetail(d: ReviewDetail | undefined | null): boolean {
  return !!d && (!!d.summary || !!d.fit || !!d.narrower || (d.findings?.length ?? 0) > 0);
}

/** The "Deep review" button is offered: a deep model is configured and none runs now. */
export function canDeepReview(p: Pick<PendingApproval, 'deep_available' | 'deep_state'> | undefined | null): boolean {
  return !!p?.deep_available && p.deep_state !== 'running';
}

/** Marker for text that the model wrote: an attacker can steer it, so it is never a verdict. */
export const MODEL_TEXT = 'model, unverified';

/** Label of the deep result box: `Deep review (model)`. */
export function deepTitle(d: ReviewDetail | undefined | null): string {
  const m = proseText(d?.model, 80);
  return m === '' ? 'Deep review' : `Deep review (${m})`;
}

/** Note about findings the daemon dropped because their quote is not in the request. */
export function droppedNote(d: ReviewDetail | undefined | null): string | null {
  const n = d?.dropped ?? 0;
  return n > 0 ? `${n} model finding${n === 1 ? '' : 's'} dropped: the quoted text is not in the request` : null;
}

// --- compact presentation: sticky header, collapsed findings ------------------------------------

/** Findings that stay expanded when the list is collapsed: severity High. */
export function expandedFindings(f: ReviewFinding[] | undefined | null): ReviewFinding[] {
  return sortedFindings(f).filter((x) => x.severity === 'high');
}

export interface SeverityGroup {
  severity: ReviewSeverity;
  count: number;
  /** First message of the group (the one-line summary quotes it). */
  first: string;
}

/** The findings below High, one group per severity (most severe first). */
export function collapsedGroups(f: ReviewFinding[] | undefined | null): SeverityGroup[] {
  const out: SeverityGroup[] = [];
  for (const x of sortedFindings(f)) {
    if (x.severity === 'high') continue;
    const g = out.find((o) => o.severity === x.severity);
    if (g) g.count += 1;
    else out.push({ severity: x.severity, count: 1, first: findingMessage(x) });
  }
  return out;
}

/** `2 Warnings`, `1 Note`, `1 High`. */
export function groupLabel(severity: ReviewSeverity, count: number): string {
  const word = severity === 'high' ? 'High' : severity === 'warn' ? (count === 1 ? 'Warning' : 'Warnings') : count === 1 ? 'Note' : 'Notes';
  return `${count} ${word}`;
}

export interface ReviewHeader {
  fit: ReviewFit | null;
  worst: ReviewSeverity | null;
  count: number;
}

/** What the sticky header of a long request shows about its review; `null` without a review. */
export function reviewHeader(p: Pick<PendingApproval, 'findings' | 'review' | 'deep'> | undefined | null): ReviewHeader | null {
  if (!p) return null;
  const fit = p.deep?.fit ?? p.review?.fit ?? null;
  const all = allFindings(p);
  const count = all.length;
  if (!fit && count === 0) return null;
  return { fit, worst: worstSeverity(all), count };
}

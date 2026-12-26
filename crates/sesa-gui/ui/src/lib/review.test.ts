import { describe, expect, it } from 'vitest';
import {
  badgeText,
  collapsedGroups,
  expandedFindings,
  groupLabel,
  reviewHeader,
  canDeepReview,
  deepTitle,
  droppedNote,
  evidenceText,
  findingMessage,
  fitLabel,
  hasDetail,
  isReviewing,
  isUnverified,
  narrowerText,
  proseText,
  sortedFindings,
  sourceLabel,
  worstSeverity,
} from './review';
import type { ReviewFinding } from './types';

const f = (severity: ReviewFinding['severity'], code: string, message = 'm'): ReviewFinding => ({ source: 'rules', severity, code, message });

describe('review findings', () => {
  it('sorts the most severe first and keeps the order within a severity', () => {
    const s = sortedFindings([f('info', 'a'), f('high', 'b'), f('warn', 'c'), f('high', 'd')]);
    expect(s.map((x) => x.code)).toEqual(['b', 'd', 'c', 'a']);
  });

  it('shows nothing without findings', () => {
    expect(sortedFindings(undefined)).toEqual([]);
    expect(worstSeverity([])).toBeNull();
    expect(worstSeverity(undefined)).toBeNull();
    expect(badgeText([])).toBeNull();
    expect(badgeText(undefined)).toBeNull();
  });

  it('summarizes for the badge', () => {
    expect(badgeText([f('warn', 'a')])).toBe('1 finding');
    expect(badgeText([f('warn', 'a'), f('info', 'b')])).toBe('2 findings');
    expect(worstSeverity([f('info', 'a'), f('warn', 'b')])).toBe('warn');
  });

  it('sanitizes agent-controlled text and labels the source', () => {
    expect(findingMessage(f('high', 'x', 'a\u001b[2Jb'))).toBe('a?[2Jb');
    expect(findingMessage(f('high', 'x', 'y'.repeat(1000))).length).toBe(401);
    expect(sourceLabel('rules')).toBe('rules');
    expect(sourceLabel('llm')).toBe('local model');
  });
});

describe('local model review (R2)', () => {
  it('counts findings of the model in the badge and sorts them with the rules', () => {
    const llm: ReviewFinding = { source: 'llm', severity: 'high', code: 'leak', message: 'm' };
    expect(badgeText([f('warn', 'a'), llm])).toBe('2 findings');
    expect(worstSeverity([f('warn', 'a'), llm])).toBe('high');
    expect(sortedFindings([f('warn', 'a'), llm])[0].source).toBe('llm');
  });

  it('knows when the model is still reviewing', () => {
    expect(isReviewing('running')).toBe(true);
    for (const s of ['none', 'done', 'failed', undefined, null] as const) expect(isReviewing(s)).toBe(false);
  });
});

describe('specific model review (R3)', () => {
  it('labels the fit', () => {
    expect(fitLabel('match')).toBe('Fits the reason');
    expect(fitLabel('partial')).toBe('Partly fits');
    expect(fitLabel('mismatch')).toBe('Does not fit the reason');
    expect(fitLabel(undefined)).toBeNull();
  });

  it('sanitizes model prose and cuts it', () => {
    expect(proseText('a\u001b[2Jb')).toBe('a?[2Jb');
    expect(proseText('x'.repeat(2000)).length).toBe(1501);
    expect(proseText(undefined)).toBe('');
  });

  it('shows evidence as a quote and marks model findings without one', () => {
    const base: ReviewFinding = { source: 'llm', severity: 'warn', code: 'c', message: 'm' };
    expect(evidenceText({ ...base, evidence: 'curl -d "$X"\u001b' })).toBe('curl -d "$X"?');
    expect(evidenceText(base)).toBeNull();
    expect(isUnverified(base)).toBe(true);
    expect(isUnverified({ ...base, evidence: 'select 1' })).toBe(false);
    // rule findings carry no quote and are not "unverified"
    expect(isUnverified({ ...base, source: 'rules' })).toBe(false);
  });

  it('formats the narrower hint, the deep title and the dropped note', () => {
    expect(narrowerText({ narrower: 'drop the password' })).toBe('drop the password');
    expect(narrowerText({ narrower: '  ' })).toBeNull();
    expect(narrowerText({})).toBeNull();
    expect(narrowerText(undefined)).toBeNull();
    expect(deepTitle({ model: 'big' })).toBe('Deep review (big)');
    expect(deepTitle({})).toBe('Deep review');
    expect(droppedNote({ dropped: 1 })).toContain('1 model finding dropped');
    expect(droppedNote({ dropped: 2 })).toContain('2 model findings dropped');
    expect(droppedNote({})).toBeNull();
  });

  it('knows when there is detail to show', () => {
    expect(hasDetail(undefined)).toBe(false);
    expect(hasDetail({})).toBe(false);
    expect(hasDetail({ summary: 's' })).toBe(true);
    expect(hasDetail({ fit: 'match' })).toBe(true);
  });

  it('offers the deep review only when configured and not running', () => {
    expect(canDeepReview(undefined)).toBe(false);
    expect(canDeepReview({})).toBe(false);
    expect(canDeepReview({ deep_available: true })).toBe(true);
    expect(canDeepReview({ deep_available: true, deep_state: 'done' })).toBe(true);
    expect(canDeepReview({ deep_available: true, deep_state: 'running' })).toBe(false);
  });
});

describe('compact review', () => {
  const list = [f('info', 'a', 'note one'), f('high', 'b'), f('warn', 'c', 'warn one'), f('warn', 'd', 'warn two')];
  it('keeps only High findings expanded', () => {
    expect(expandedFindings(list).map((x) => x.code)).toEqual(['b']);
  });
  it('summarises the others by severity', () => {
    expect(collapsedGroups(list)).toEqual([
      { severity: 'warn', count: 2, first: 'warn one' },
      { severity: 'info', count: 1, first: 'note one' },
    ]);
    expect(groupLabel('warn', 2)).toBe('2 Warnings');
    expect(groupLabel('info', 1)).toBe('1 Note');
    expect(groupLabel('high', 1)).toBe('1 High');
  });
  it('builds the header from fit and worst severity (the deep review wins)', () => {
    expect(reviewHeader({ findings: list, review: { fit: 'partial' } as never, deep: undefined })).toEqual({ fit: 'partial', worst: 'high', count: 4 });
    expect(reviewHeader({ findings: [], review: { fit: 'partial' } as never, deep: { fit: 'mismatch' } as never })?.fit).toBe('mismatch');
    expect(reviewHeader({ findings: [], review: undefined, deep: undefined })).toBeNull();
    // the deep review's findings count for the severity too
    const hi = [{ severity: 'high', code: 'x', message: 'm', source: 'llm' }] as never;
    expect(reviewHeader({ findings: [], review: undefined, deep: { findings: hi } as never })).toEqual({ fit: null, worst: 'high', count: 1 });
    expect(reviewHeader(undefined)).toBeNull();
  });
});

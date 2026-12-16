import { describe, expect, it } from 'vitest';
import { badgeText, findingMessage, isReviewing, sortedFindings, sourceLabel, worstSeverity } from './review';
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

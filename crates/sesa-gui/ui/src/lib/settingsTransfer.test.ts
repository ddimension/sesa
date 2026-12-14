import { describe, expect, it } from 'vitest';
import { changeText, counts, heldLines, mentionsUnknownKeys, nextSteps, sortedItems, summaryText } from './settingsTransfer';
import type { ImportPlan, ImportPlanItem } from './types';

const item = (status: ImportPlanItem['status'], extra: Partial<ImportPlanItem> = {}): ImportPlanItem => ({
  kind: 'setting',
  key: 'k',
  status,
  old: null,
  new: null,
  note: null,
  guarded: false,
  restart: false,
  ...extra,
});

const plan = (items: ImportPlanItem[]): ImportPlan => ({
  items,
  ignored_unknown: [],
  source_host: 'laptop',
  source_version: '0.2.3',
  login_accounts: ['alice'],
  held: [{ key: 'policy.allow_reveal', accepted: 'false', requested: 'true' }],
  changed: true,
});

describe('settings transfer', () => {
  it('counts and summarises', () => {
    const p = plan([item('added'), item('changed'), item('changed'), item('unchanged'), item('skipped')]);
    expect(counts(p)).toEqual({ added: 1, changed: 2, unchanged: 1, skipped: 1 });
    expect(summaryText(p)).toBe('1 added, 2 changed, 1 unchanged, 1 skipped');
  });
  it('shows old and new, the note, and nothing for unchanged', () => {
    expect(changeText(item('changed', { old: 'false', new: 'true' }))).toBe('false → true');
    expect(changeText(item('added', { new: '5m' }))).toBe('5m');
    expect(changeText(item('skipped', { new: 'x', note: 'host-specific' }))).toBe('x  (host-specific)');
    expect(changeText(item('unchanged', { new: 'x' }))).toBe('');
  });
  it('lists changes first, unchanged last, keeping the order inside a group', () => {
    const p = plan([item('unchanged', { key: 'a' }), item('skipped', { key: 'b' }), item('added', { key: 'c' }), item('changed', { key: 'd' })]);
    expect(sortedItems(p).map((i) => i.key)).toEqual(['c', 'd', 'b', 'a']);
  });
  it('formats held weakenings, unknown-key hint and next steps', () => {
    expect(heldLines(plan([]))).toEqual(['policy.allow_reveal: false → true']);
    expect(mentionsUnknownKeys('keys this sesa does not know ... Use --ignore-unknown to skip them.')).toBe(true);
    expect(mentionsUnknownKeys('invalid value')).toBe(false);
    const steps = nextSteps(plan([]));
    expect(steps[0]).toContain('alice');
    expect(steps.at(-1)).toContain('Pair your agents');
  });
});

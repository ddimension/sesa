import { describe, expect, it } from 'vitest';
import { claimProblems, claimStrings, constraintsText, displayRows, initClaimRows, parseConstraints } from './claims';
import type { OidcCaller } from './types';

const o: OidcCaller = {
  issuer: 'gitlab',
  subject: 's',
  identity: 'infra/switches',
  claims: { project_path: 'infra/switches', ref_protected: 'true', ref: 'main', environment: 'prod*' },
  display: ['project_path', 'ref', 'ref_protected', 'environment', 'missing'],
  exp: '2030-01-01T00:00:00Z',
};

describe('claims', () => {
  it('shows only the present display claims', () => {
    expect(displayRows(o).map(([k]) => k)).toEqual(['project_path', 'ref', 'ref_protected', 'environment']);
  });
  it('pre-checks the proposed claims and escapes a literal star', () => {
    const rows = initClaimRows(o);
    expect(rows.filter((r) => r.on).map((r) => `${r.claim}=${r.pattern}`)).toEqual(['project_path=infra/switches', 'ref_protected=true', 'environment=prod?']);
    expect(rows.find((r) => r.claim === 'ref')?.on).toBe(false);
  });
  it('needs one checked row and valid entries', () => {
    const rows = initClaimRows(o).map((r) => ({ ...r, on: false }));
    expect(claimProblems(rows)).toHaveLength(1);
    rows[0].on = true;
    rows[0].pattern = ' ';
    expect(claimProblems(rows)).toHaveLength(1);
    rows[0].pattern = 'x/*';
    expect(claimProblems(rows)).toEqual([]);
    expect(claimStrings(rows)).toEqual(['project_path=x/*']);
  });
  it('parses and prints constraints', () => {
    const c = parseConstraints('ref=main  project_path=infra/*');
    expect(constraintsText(c!)).toBe('ref=main; project_path=infra/*');
    expect(parseConstraints('nonsense')).toBeNull();
    expect(parseConstraints('a=')).toBeNull();
  });
});

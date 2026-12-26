import { describe, expect, it } from 'vitest';
import { denyMessage, fitBadge, fromAgent, pendingCommand, pendingKey, pendingReason, pruneKeys, riskBadge } from './approvalsList';
import { relativeTime } from './format';
import type { PendingApproval } from './types';

const base = { id: 'r1', agent_name: 'a', caller: {} as never, created_at: '', expires_at: '' };
const cap = (command: string, reason = 'why'): PendingApproval => ({ ...base, kind: { type: 'capture_command', agent_id: 'x', command, captures: [], reason } });

describe('approvals list', () => {
  it('extracts a one-line command and the reason', () => {
    expect(pendingCommand(cap('ls\u0007 -l'))).toBe('ls? -l');
    expect(pendingCommand(cap('  '))).toBeNull();
    expect(pendingReason(cap('x', 'because'))).toBe('because');
    expect(pendingCommand({ ...base, kind: { type: 'pairing', code: '123' } as never })).toBeNull();
    expect(pendingReason({ ...base, kind: { type: 'pairing', code: '123' } as never })).toBeNull();
  });

  it('shows a risk badge only for High and Warning', () => {
    const f = (severity: 'high' | 'warn' | 'info') => ({ source: 'rules' as const, severity, code: 'c', message: 'm' });
    expect(riskBadge({ findings: [f('info'), f('high')] })).toEqual({ severity: 'high', label: 'High risk' });
    expect(riskBadge({ findings: [f('warn')] })?.label).toBe('Warning');
    expect(riskBadge({ findings: [f('info')] })).toBeNull();
    expect(riskBadge({})).toBeNull();
    // findings of the deep review count as well
    expect(riskBadge({ findings: [], deep: { findings: [f('high')] } as never })?.label).toBe('High risk');
  });

  it('shows a fit badge only for partial and mismatch, deep review wins', () => {
    expect(fitBadge({ review: { fit: 'match' } })).toBeNull();
    expect(fitBadge({ review: { fit: 'partial' } })?.label).toBe('Partly fits');
    expect(fitBadge({ review: { fit: 'match' }, deep: { fit: 'mismatch' } })?.label).toBe('Does not fit');
    expect(fitBadge({})).toBeNull();
  });

  it('selects per agent and source, prunes decided requests', () => {
    const rows = [
      { source: 'local', id: '1', agent_name: 'a' },
      { source: 'local', id: '2', agent_name: 'b' },
      { source: 'hub', id: '1', agent_name: 'a' },
    ];
    expect(fromAgent(rows, rows[0]).map(pendingKey)).toEqual(['local/1']);
    const sel = new Set(['local/1', 'hub/9']);
    expect([...pruneKeys(sel, rows)]).toEqual(['local/1']);
    const same = new Set(['local/2']);
    expect(pruneKeys(same, rows)).toBe(same);
  });

  it('names the count in the confirmation', () => {
    expect(denyMessage(1)).toContain('1 pending request?');
    expect(denyMessage(3, 'claude')).toContain('3 pending requests from claude');
  });
});

describe('relativeTime', () => {
  const now = Date.parse('2026-12-24T12:00:00Z');
  it('compacts ages', () => {
    expect(relativeTime('2026-12-24T11:59:50Z', now)).toBe('just now');
    expect(relativeTime('2026-12-24T11:55:00Z', now)).toBe('5 min ago');
    expect(relativeTime('2026-12-24T10:00:00Z', now)).toBe('2 h ago');
    expect(relativeTime('2026-12-21T12:00:00Z', now)).toBe('3 d ago');
    expect(relativeTime('nonsense', now)).toBe('nonsense');
    expect(relativeTime('2026-10-01T12:00:00Z', now)).not.toContain('ago');
  });

  it('groups "deny all" by agent id, not by display name', () => {
    const k = (id: string) => ({ type: 'access', agent_id: id });
    const rows = [
      { source: 'local', id: '1', agent_name: 'Claude', kind: k('A') },
      { source: 'local', id: '2', agent_name: 'Claude', kind: k('B') },
      { source: 'local', id: '3', agent_name: 'Claude', kind: { type: 'pairing' } },
      { source: 'local', id: '4', agent_name: 'Claude', kind: k('A') },
    ];
    expect(fromAgent(rows, rows[0]).map(pendingKey)).toEqual(['local/1', 'local/4']);
    expect(fromAgent(rows, rows[2]).map(pendingKey)).toEqual(['local/3']);
  });
});

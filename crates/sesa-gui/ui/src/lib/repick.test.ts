import { describe, expect, it } from 'vitest';
import { repickChoices, repickHint, repickLabel } from './repick';
import { mockPending } from './mockApi';
import type { Repick } from './types';

describe('manual choice of an ssh login', () => {
  it('labels every choice', () => {
    expect(repickLabel({ what: 'key' })).toBe('Pick another SSH key');
    expect(repickLabel({ what: 'password' })).toBe('Pick another password login');
    expect(repickLabel({ what: 'local_agent' })).toBe('Use my ssh-agent');
    expect(repickLabel({ what: 'su_password' })).toBe('Pick the su password item');
    expect(repickLabel({ what: 'enable_password' })).toBe('Pick the enable password item');
    expect(repickLabel({ what: 'key', hop: 0 })).toBe('Pick another SSH key (jump host 1)');
    expect(repickLabel({ what: 'password', hop: 2 })).toBe('Pick another password login (jump host 3)');
  });
  it('says that nothing runs and that the named user stays', () => {
    for (const what of ['key', 'password', 'local_agent', 'su_password', 'enable_password'] as const) {
      expect(repickHint({ what })).toContain('nothing runs before you approve');
    }
    expect(repickHint({ what: 'password' })).toContain('a user the agent named stays the ssh user');
  });
  it('orders the destination before the jump hosts and tolerates no choices', () => {
    const r: Repick[] = [{ what: 'key', hop: 1 }, { what: 'key' }, { what: 'password', hop: 0 }, { what: 'su_password' }];
    expect(repickChoices(r)).toEqual([{ what: 'key' }, { what: 'su_password' }, { what: 'password', hop: 0 }, { what: 'key', hop: 1 }]);
    expect(repickChoices(undefined)).toEqual([]);
    expect(repickChoices(null)).toEqual([]);
  });
  it('is offered by the ssh mock approvals and by nothing else', () => {
    expect(mockPending('sshexec').repick).toEqual([{ what: 'key' }, { what: 'password' }, { what: 'local_agent' }]);
    expect(mockPending('sshsession').repick).toEqual([{ what: 'key' }, { what: 'password' }, { what: 'local_agent' }, { what: 'enable_password' }]);
    expect(mockPending('sshsuchain').repick).toContainEqual({ what: 'su_password' });
    expect(mockPending('access').repick).toBeUndefined();
    expect(mockPending('pairing').repick).toBeUndefined();
  });
});

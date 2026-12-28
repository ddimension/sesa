import { describe, expect, it } from 'vitest';
import { checkTone, doctorSummary, guiIsOlder, lockedHubs, restartReason, showTrayNotice, unlockQueue, versionParts } from './hints';
import { enrollLine, enrollRemote, wizardSteps } from './hubs';
import type { HubTarget } from './types';

const KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIdummy+/= sesa-approver@laptop';

describe('versions and restart', () => {
  it('parses leading numbers', () => {
    expect(versionParts('0.2.8+abc123')).toEqual([0, 2, 8]);
    expect(versionParts('v1.10')).toEqual([1, 10]);
    expect(versionParts('dev')).toBeNull();
    expect(versionParts(null)).toBeNull();
  });
  it('compares numerically, not as text', () => {
    expect(guiIsOlder('0.2.10', '0.2.9')).toBe(true);
    expect(guiIsOlder('0.2.9', '0.2.10')).toBe(false);
    expect(guiIsOlder('0.3', '0.3.0')).toBe(false);
    expect(guiIsOlder('unknown', '0.3.0')).toBe(false);
  });
  it('gives a reason only when a restart helps', () => {
    expect(restartReason(true, '0.2.8', '0.2.8')).toMatch(/new version/);
    expect(restartReason(false, '0.2.9', '0.2.8')).toMatch(/newer/);
    expect(restartReason(false, '0.2.8', '0.2.9')).toBeNull();
    expect(restartReason(false, '0.2.8', '0.2.8')).toBeNull();
  });
});

describe('notices and hubs', () => {
  it('shows the tray notice once', () => {
    expect(showTrayNotice(true, false)).toBe(true);
    expect(showTrayNotice(true, true)).toBe(false);
    expect(showTrayNotice(false, false)).toBe(false);
  });
  const hub = (o: Partial<HubTarget>): HubTarget => ({ name: 'h', state: 'attached', locked: true, can_unlock: true, pending: 0, hub_id: null, ssh: null, approver_name: 'a', socket: '', remote_socket: '', last_error: null, since: null, ...o });
  it('lists locked hubs that can be unlocked', () => {
    const l = lockedHubs([hub({ name: 'a' }), hub({ name: 'b', locked: false }), hub({ name: 'c', can_unlock: false }), hub({ name: 'd', state: 'ssh_down' })]);
    expect(l.map((h) => h.name)).toEqual(['a']);
  });
  it('queues the accounts that are not unlocked', () => {
    expect(unlockQueue([{ account: 'x', status: 'unlocked' }, { account: 'y', status: 'locked' }, { account: 'z', status: 'logged_out' }])).toEqual(['y', 'z']);
    // unlocked keys with a refused refresh token still need a sign-in
    expect(unlockQueue([{ account: 'x', status: 'unlocked', session_expired: true }])).toEqual(['x']);
  });
});

describe('doctor', () => {
  it('summarizes', () => {
    const c = (status: string) => ({ id: status, status, title: '', detail: '', fix: null });
    expect(doctorSummary([c('ok'), c('ok')])).toBe('All 2 checks passed.');
    expect(doctorSummary([c('ok'), c('warn'), c('fail')])).toBe('1 failed, 1 to look at, 1 fine.');
    expect(checkTone('fail')).toBe('bad');
    expect(checkTone('skip')).toBe('muted');
  });
});

describe('enrollment line', () => {
  it('builds the command like the CLI', () => {
    expect(enrollRemote('laptop', KEY, true)).toBe(`sesa hub approver add 'laptop' --pubkey '${KEY}' --can-unlock && sesa config accept`);
    expect(enrollRemote('laptop', KEY, false)).not.toContain('--can-unlock');
    expect(enrollLine('admin@hub.example.org', 'laptop', KEY, true)).toBe(`ssh -t admin@hub.example.org "sesa hub approver add 'laptop' --pubkey '${KEY}' --can-unlock && sesa config accept"`);
  });
  it('refuses anything that could break out of the quotes', () => {
    for (const bad of ["ssh-ed25519 AAAA c'x", 'ssh-ed25519 AAAA $(x)', 'ssh-ed25519 AAAA `x`', 'ssh-ed25519 AAAA "x"', 'ssh-ed25519 AAAA a\\b', 'ssh-rsa AAAA', 'ssh-ed25519 AAAA;x', 'ssh-ed25519 AAAA a\nb']) {
      expect(enrollRemote('laptop', bad, true)).toBeNull();
    }
    expect(enrollRemote("a'b", KEY, true)).toBeNull();
    expect(enrollRemote('laptop', null, true)).toBeNull();
    expect(enrollLine('-oProxyCommand=x', 'laptop', KEY, true)).toBeNull();
  });
});

describe('wizard steps', () => {
  it('moves through the four steps', () => {
    const s = (p: Parameters<typeof wizardSteps>[0]) => wizardSteps(p).map((x) => x.state).join(',');
    expect(s('input')).toBe('current,todo,todo,todo');
    expect(s('plan')).toBe('done,current,todo,todo');
    expect(s('enroll')).toBe('done,done,done,current');
    expect(s('done')).toBe('done,done,done,done');
    expect(s('error')).toBe('todo,todo,todo,todo');
  });
});

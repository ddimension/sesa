import { describe, expect, it } from 'vitest';
import { limitLabel, envLine, shQuote, availableLimits, defaultLimit, hostText, signText, sshPattern, sshPatternMatches, signOnceOnly, forwardedViaText, commandLogin } from './ssh';

const full = { host: 'host.example', host_key: 'SHA256:abc', command: 'ssh-sign host.example SHA256:abc' };
const none = { host: null, host_key: null, command: 'ssh-sign - -' };

describe('ssh host restriction', () => {
  it('offers only what is known', () => {
    expect(availableLimits(full)).toEqual(['any', 'host', 'hostkey']);
    expect(availableLimits(none)).toEqual(['any']);
    expect(availableLimits({ host: 'h', host_key: null })).toEqual(['any', 'host']);
    expect(availableLimits({ host: 'a*', host_key: 'x y' })).toEqual(['any']);
  });
  it('preselects the most specific choice', () => {
    expect(defaultLimit(full)).toBe('hostkey');
    expect(defaultLimit({ host: 'h', host_key: null })).toBe('host');
    expect(defaultLimit(none)).toBe('any');
  });
  it('never preselects an unverified (relay-reported) host name', () => {
    expect(defaultLimit({ host: 'h', host_key: 'SHA256:abc', host_reported: true })).toBe('hostkey');
    expect(defaultLimit({ host: 'h', host_key: null, host_reported: true })).toBe('any');
    expect(sshPattern(defaultLimit({ ...full, host_reported: true }), full)).toBe('ssh-sign * SHA256:abc');
    expect(limitLabel('host', { ...full, host_reported: true })).toContain('UNVERIFIED');
  });
  it('builds patterns the daemon matches', () => {
    expect(sshPattern('any', full)).toBeUndefined();
    expect(sshPattern('host', full)).toBe('ssh-sign host.example *');
    expect(sshPattern('hostkey', full)).toBe('ssh-sign * SHA256:abc');
    expect(sshPattern('host', none)).toBeUndefined();
    for (const l of ['any', 'host', 'hostkey'] as const) expect(sshPatternMatches(sshPattern(l, full), full)).toBe(true);
    expect(sshPatternMatches('ssh-sign other *', full)).toBe(false);
  });
  it('binds a forwarded signature to the forwarding destination (F1)', () => {
    const fwd = { ...full, forwarded_via: 'build1', command: 'ssh-sign-fwd build1 host.example SHA256:abc' };
    expect(sshPattern('any', fwd)).toBe('ssh-sign-fwd build1 * *');
    expect(sshPattern('host', fwd)).toBe('ssh-sign-fwd build1 host.example *');
    expect(sshPattern('hostkey', fwd)).toBe('ssh-sign-fwd build1 * SHA256:abc');
    for (const l of ['any', 'host', 'hostkey'] as const) expect(sshPatternMatches(sshPattern(l, fwd), fwd)).toBe(true);
    // a local pattern never matches a forwarded request and the reverse
    expect(sshPatternMatches('ssh-sign host.example *', fwd)).toBe(false);
    expect(sshPatternMatches('ssh-sign-fwd build1 * *', full)).toBe(false);
  });
  it('describes host and data', () => {
    expect(hostText(full)).toBe('host.example');
    expect(hostText({ host: null, host_key: 'SHA256:abc' })).toBe('unknown name');
    expect(hostText(none)).toContain('no session-bind');
    expect(hostText({ ...full, host_reported: true })).toBe('host.example (reported by relay, unverified)');
    expect(signText({ data_kind: 'ssh_userauth', user: 'root' })).toBe('Login as root');
    expect(signText({ data_kind: 'sshsig', namespace: 'git' })).toBe('Signature in namespace git');
    expect(signText({ data_kind: 'unknown' })).toContain('Unknown data');
    expect(signText({ data_kind: 'ssh_userauth', user: 'a\u001bb' })).toBe('Login as a?b');
  });
  it('quotes the socket path for the shell', () => {
    expect(shQuote('/run/user/1000/sesa/ssh-agent.sock')).toBe('/run/user/1000/sesa/ssh-agent.sock');
    expect(shQuote('/a b/s')).toBe("'/a b/s'");
    expect(shQuote("/it's")).toBe("'/it'\\''s'");
    expect(envLine('/x/y.sock')).toBe('export SSH_AUTH_SOCK=/x/y.sock');
  });
});

describe('forwarded signatures (F1) without an onward host key', () => {
  it('can only be approved once, and the destination label says whether it is verified', () => {
    expect(signOnceOnly({ host_key: null, forwarded_via: 'build1' })).toBe(true);
    expect(signOnceOnly({ host_key: 'SHA256:abc', forwarded_via: 'build1' })).toBe(false);
    expect(signOnceOnly({ host_key: null })).toBe(false);
    expect(forwardedViaText({ forwarded_via: 'build1' })).toBe('build1 (reported by the client, not verified)');
    expect(forwardedViaText({ forwarded_via: 'build1', forwarded_via_verified: true })).toBe('build1');
  });
});

describe('command request summary', () => {
  it('names the vault login and says so when there is none', () => {
    expect(commandLogin('password: web1 root')).toBe('password: web1 root');
    expect(commandLogin(null)).toBe('no vault item');
    expect(commandLogin(undefined)).toBe('no vault item');
    expect(commandLogin(undefined, true)).toBe('local ssh-agent key');
    expect(commandLogin('key: deploy key', true)).toBe('key: deploy key');
  });
});

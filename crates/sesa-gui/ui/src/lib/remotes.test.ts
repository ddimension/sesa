import { describe, expect, it } from 'vitest';
import { cleanMultiline } from './format';
import type { RemoteAddOutcome } from './types';
import { forwardLabel, pairingLabel, recordedRelayIds, resultSummary, touchesSshConfig, validHost, validName, warnings } from './remotes';

const outcome = (ids: string[]): RemoteAddOutcome => ({
  name: 'build',
  host: 'build',
  steps: ids.map((id) => ({ id, state: id === 'ssh_config' ? 'warning' : 'planned', title: id, detail: null })),
});

describe('remote helpers', () => {
  it('validates host and name like the CLI', () => {
    expect(validHost('build.example.org')).toBe(true);
    expect(validHost('my-alias')).toBe(true);
    expect(validHost('me@build')).toBe(false);
    expect(validHost('-oProxyCommand=x')).toBe(false);
    expect(validHost('a b')).toBe(false);
    expect(validHost('')).toBe(false);
    expect(validName('')).toBe(true);
    expect(validName('x y')).toBe(false);
  });

  it('labels forward and pairing', () => {
    expect(forwardLabel({ paired: true, connected: true })).toEqual({ text: 'live', cls: 'ok' });
    expect(forwardLabel({ paired: true, connected: false }).text).toBe('no ssh session');
    expect(forwardLabel({ paired: false, connected: null }).text).toBe('unknown');
    expect(pairingLabel({ paired: true, trust: 'shared' }, true)).toEqual({ text: 'shared', cls: 'warn' });
    expect(pairingLabel({ paired: true, trust: 'legacy' }, true).text).toBe('personal (legacy)');
    expect(pairingLabel({ paired: false, trust: null }, true).cls).toBe('bad');
    expect(pairingLabel({ paired: false, trust: null }, false).text).toBe('daemon not running');
    expect(pairingLabel({ paired: null, trust: null }, true, 'presence_required')).toEqual({ text: 'unknown \u2013 presence needed', cls: 'warn' });
    expect(pairingLabel({ paired: false, trust: null }, false, 'not_running').text).toBe('daemon not running');
    expect(pairingLabel({ paired: true, trust: 'shared' }, true, 'running').text).toBe('shared');
  });

  it('detects the ssh config change and warnings', () => {
    expect(touchesSshConfig(outcome(['probe', 'ssh_include']))).toBe(true);
    expect(touchesSshConfig(outcome(['probe', 'ssh_managed']))).toBe(false);
    expect(warnings(outcome(['probe', 'ssh_config']).steps).map((s) => s.id)).toEqual(['ssh_config']);
  });

  it('summarises results and collects relay ids', () => {
    expect(resultSummary({ ...outcome([]), trust: 'shared', version: '0.0.1+a' })).toBe('build: paired (shared), sesa 0.0.1+a');
    expect(resultSummary({ ...outcome([]), already_paired: true })).toBe('build: already paired');
    expect([...recordedRelayIds([{ relay_id: 'a' }, { relay_id: null }])]).toEqual(['a']);
  });
});

describe('cleanMultiline', () => {
  it('keeps line breaks, replaces other control characters', () => {
    expect(cleanMultiline('a\nb\tc\u001b[2J')).toBe('a\nb\tc?[2J');
    expect(cleanMultiline(null)).toBe('');
  });
});

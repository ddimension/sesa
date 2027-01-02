import { describe, expect, it } from 'vitest';
import { candidatesNote, isRestricted, type CandidatesInfo } from './candidates';

const login: CandidatesInfo = {
  uri: 'ssh://fw.example.invalid:22',
  count: 0,
  login: true,
  targets: [{ target: 'SU_PASSWORD', selector: 'password' }],
  hint: 'fw.example.invalid',
};
const uri: CandidatesInfo = { uri: 'https://x.example.invalid', count: 0, login: false, targets: [{ target: 'X', selector: 'password' }], hint: 'x.example.invalid' };

describe('candidates note', () => {
  it('never claims matches for an empty list', () => {
    for (const c of [login, uri, { ...login, targets: [{ target: 'SSH_KEY' }] }, { ...uri, targets: [{ target: 'PASSKEY', selector: 'passkey' }] }]) {
      expect(candidatesNote(c)).not.toMatch(/matching|only these/);
    }
    expect(candidatesNote(login)).toBe(
      'No login item has an ssh:// URI for this host. Search the vault for the item with the su password (the search is prefilled with the host name; clear it to see all items).',
    );
    expect(candidatesNote(uri)).toMatch(/^No item matches https:\/\/x\.example\.invalid\. Search the vault/);
    expect(candidatesNote({ ...uri, uri: null, hint: null })).toBeNull();
    expect(candidatesNote({ ...uri, targets: [{ target: 'PASSKEY', selector: 'passkey' }], hint: 'x.example.invalid' })).toBe(
      'No passkey for x.example.invalid was found. Deny the request.',
    );
  });
  it('names what the candidates are', () => {
    const note = (c: Partial<CandidatesInfo>) => candidatesNote({ ...uri, count: 2, ...c });
    expect(note({ kind: 'uri_matches' })).toBe('https://x.example.invalid: 2 items match (only these are offered). Deny the request if the right item is not listed.');
    expect(note({ kind: 'same_name', uri: null })).toMatch(/^2 items have this name .*Deny/);
    expect(note({ kind: 'passkey' })).toMatch(/^2 items have a passkey for x\.example\.invalid/);
    expect(note({ kind: undefined })).toMatch(/^2 items are offered/);
    expect(candidatesNote({ ...login, count: 1, kind: 'uri_matches' })).toBe('1 login item matches ssh://fw.example.invalid:22 (listed first). Any other item can be picked.');
    expect(candidatesNote({ ...login, count: 3, kind: 'ssh_keys' })).toMatch(/^3 SSH keys are suggested/);
  });
  it('restricts only outside login picks', () => {
    expect(isRestricted({ count: 2, login: false })).toBe(true);
    expect(isRestricted({ count: 2, login: true })).toBe(false);
    expect(isRestricted({ count: 0, login: false })).toBe(false);
  });
});

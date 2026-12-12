import { describe, expect, it } from 'vitest';
import { containerPlacement, findDuplicate, isDuplicate, newFolderName, proposeContainerName, validateContainerName } from './newPlacement';

describe('validateContainerName', () => {
  it('accepts plain and nested names', () => {
    expect(validateContainerName('Network')).toBeNull();
    expect(validateContainerName(' Infra/Switches ')).toBeNull();
    expect(validateContainerName('a'.repeat(200))).toBeNull();
  });
  it('rejects empty names', () => {
    expect(validateContainerName('')).toMatch(/empty/);
    expect(validateContainerName('   ')).toMatch(/empty/);
  });
  it('rejects leading / trailing slash, double slash and empty segments', () => {
    expect(validateContainerName('/a')).toMatch(/start or end/);
    expect(validateContainerName('a/')).toMatch(/start or end/);
    expect(validateContainerName('a//b')).toMatch(/\/\//);
    expect(validateContainerName('a/ /b')).toMatch(/segment/);
  });
  it('rejects control characters and overlong names', () => {
    expect(validateContainerName('a\u0007b')).toMatch(/control/);
    expect(validateContainerName('a\nb')).toMatch(/control/);
    expect(validateContainerName('a'.repeat(201))).toMatch(/200/);
  });
});

describe('proposeContainerName', () => {
  it('prefers the hint, then the project, then the agent name', () => {
    expect(proposeContainerName({ hint: 'Hint', project: 'proj', agentName: 'agent' })).toBe('Hint');
    expect(proposeContainerName({ hint: ' ', project: 'proj', agentName: 'agent' })).toBe('proj');
    expect(proposeContainerName({ project: null, agentName: 'agent' })).toBe('agent');
    expect(proposeContainerName({})).toBe('');
  });
  it('nests under the selected parent', () => {
    expect(proposeContainerName({ hint: 'Lab', parent: 'Network' })).toBe('Network/Lab');
    expect(proposeContainerName({ project: 'proj', parent: 'Infra ' })).toBe('Infra/proj');
    expect(proposeContainerName({ parent: 'Network' })).toBe('Network');
  });
  it('does not nest twice when the hint already starts with the parent', () => {
    expect(proposeContainerName({ hint: 'Network/Lab', parent: 'network' })).toBe('Network/Lab');
  });
});

describe('isDuplicate', () => {
  it('compares trimmed and case-insensitive', () => {
    expect(isDuplicate(' network ', ['Network', 'Other'])).toBe(true);
    expect(isDuplicate('Lab', ['Network'])).toBe(false);
    expect(findDuplicate('NETWORK', ['Network'])).toBe('Network');
    expect(findDuplicate('x', [])).toBeNull();
  });
});

describe('containerPlacement', () => {
  const base = { vault: '', collections: [], newCollections: [], folder: '', confirm: false };
  it('personal vault without anything', () => {
    expect(containerPlacement(base)).toEqual({});
  });
  it('new folder creates it, existing folder is only selected', () => {
    expect(containerPlacement({ ...base, folder: 'new: Lab/Rack ' })).toEqual({ folder: 'Lab/Rack', create_folder: true });
    expect(containerPlacement({ ...base, folder: 'f1' })).toEqual({ folder: 'f1' });
    expect(newFolderName('new:x')).toBe('x');
    expect(newFolderName('f1')).toBeNull();
  });
  it('organization with existing and new collections', () => {
    expect(containerPlacement({ ...base, vault: 'o1', collections: ['c1'], newCollections: [' Infra/New '] })).toEqual({ org: 'o1', collections: ['c1'], new_collections: ['Infra/New'] });
    expect(containerPlacement({ ...base, vault: 'o1', newCollections: ['X'] })).toEqual({ org: 'o1', collections: [], new_collections: ['X'] });
  });
  it('new collections are ignored in the personal vault', () => {
    expect(containerPlacement({ ...base, newCollections: ['X'] }).new_collections).toBeUndefined();
  });
  it('confirm every use', () => {
    expect(containerPlacement({ ...base, confirm: true })).toEqual({ confirm: 'always' });
  });
});

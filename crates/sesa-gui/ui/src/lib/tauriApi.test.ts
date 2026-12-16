import { beforeEach, describe, expect, it, vi } from 'vitest';

const invoke = vi.fn(async (_cmd: string, _args?: Record<string, unknown>) => undefined);
vi.mock('@tauri-apps/api/core', () => ({ invoke: (c: string, a?: Record<string, unknown>) => invoke(c, a) }));
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => {} }));

import { TauriApi } from './tauriApi';

beforeEach(() => invoke.mockClear());

describe('source routing of TauriApi', () => {
  it('sends targetable calls of this computer with source null', async () => {
    await new TauriApi().listGrants();
    expect(invoke).toHaveBeenCalledWith('list_grants', { source: null });
  });
  it('sends targetable calls of a hub with its name, next to the other arguments', async () => {
    const hub = new TauriApi().forSource('office');
    expect(hub.source).toBe('office');
    await hub.revoke('g1');
    await hub.decide({ request_id: 'r1', approve: false }, true);
    expect(invoke).toHaveBeenCalledWith('revoke', { grantId: 'g1', source: 'office' });
    expect(invoke).toHaveBeenCalledWith('decide', { input: { request_id: 'r1', approve: false }, confirmReveal: true, source: 'office' });
  });
  it('unlocks an account of a hub through the same login command', async () => {
    await new TauriApi().forSource('office').loginStart('vault');
    expect(invoke).toHaveBeenCalledWith('login_start', { account: 'vault', source: 'office' });
  });
  it('refuses local-only calls for a hub without invoking anything', async () => {
    const hub = new TauriApi().forSource('office');
    for (const call of [() => hub.settingsApply([]), () => hub.serversList(), () => hub.hubDetach('x'), () => hub.listSends(), () => hub.setItemPolicy('i', 'off'), () => hub.sshAgentInfo()]) {
      await expect(call()).rejects.toThrow(/only available for this computer/);
    }
    expect(invoke).not.toHaveBeenCalled();
  });
  it('lets local-only calls through for this computer, without a source argument', async () => {
    await new TauriApi().serversList();
    expect(invoke).toHaveBeenCalledWith('servers_list', undefined);
  });
  it('keeps pure helpers available for every source', async () => {
    await new TauriApi().forSource('office').mappingBuild([]);
    expect(invoke).toHaveBeenCalledWith('mapping_build', { entries: [] });
  });
});

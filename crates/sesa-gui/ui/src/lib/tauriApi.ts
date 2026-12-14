import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { AccountInput, Api, Unsubscribe } from './api';
import type { ConnState, DaemonVersionStatus, InboxEntry, PlacedItem, Placement, AccountPlacements, CreateGrantInput, DaemonEvent, PendingConfig, Grant, GrantChanges, LoginEvent, MapEntry, PendingApproval, QuickMethod, QuickUnlockOutcome, SendDecisionInput, SendInfo, SendResult, HubTargets, HubAttachPlan, HubAttachResult, StatusReport } from './types';

function on<T>(name: string, cb: (payload: T) => void): Promise<Unsubscribe> {
  return listen<T>(name, (e) => cb(e.payload));
}

/** Desktop implementation: Tauri commands and events of `sesa-gui`. */
export class TauriApi implements Api {
  connection = () => invoke<ConnState>('connection');
  status = () => invoke<Awaited<ReturnType<Api['status']>>>('status');
  listPending = () => invoke<PendingApproval[]>('list_pending');
  approvalContext = (requestId: string) => invoke<Awaited<ReturnType<Api['approvalContext']>>>('approval_context', { requestId });
  decideSend = (requestId: string, input: SendDecisionInput) => invoke<SendResult>('decide_send', { requestId, input });
  listSends = () => invoke<SendInfo[]>('list_sends');
  revokeSend = (id: string) => invoke<void>('revoke_send', { id });
  releaseApproval = () => invoke<void>('release_approval');
  decide = (input: Parameters<Api['decide']>[0], confirmReveal = false) =>
    invoke<void>('decide', { input, confirmReveal });
  statusReport = (window?: Parameters<Api['statusReport']>[0]) => invoke<Awaited<ReturnType<Api['statusReport']>>>('status_report', { window: window ?? null });
  configPending = () => invoke<PendingConfig | null>('config_pending');
  configDecide = (hash: string, accept: boolean) => invoke<PendingConfig | null>('config_decide', { hash, accept });
  remotesList = () => invoke<Awaited<ReturnType<Api['remotesList']>>>('remotes_list');
  remoteAddPlan = (host: string, name?: string) => invoke<Awaited<ReturnType<Api['remoteAddPlan']>>>('remote_add_plan', { host, name: name ?? null });
  remoteAdd = (host: string, name?: string) => invoke<Awaited<ReturnType<Api['remoteAdd']>>>('remote_add', { host, name: name ?? null });
  remoteUpgrade = (name: string) => invoke<void>('remote_upgrade', { name });
  remoteRemove = (name: string, uninstall: boolean) => invoke<void>('remote_remove', { name, uninstall });
  auditTail = (n: number) => invoke<Awaited<ReturnType<Api['auditTail']>>>('audit_tail', { n });
  listItems = (account?: string, scopeOf?: string) =>
    invoke<Awaited<ReturnType<Api['listItems']>>>('list_items', { account: account ?? null, scopeOf: scopeOf ?? null });
  scopeCatalog = () => invoke<Awaited<ReturnType<Api['scopeCatalog']>>>('scope_catalog');
  scopePreview = (entries: Parameters<Api['scopePreview']>[0], limit?: number) =>
    invoke<Awaited<ReturnType<Api['scopePreview']>>>('scope_preview', { entries, limit: limit ?? null });
  agentSetScope = (agentId: string, entries?: Parameters<Api['agentSetScope']>[1], showUriHosts?: boolean, restrictRequests?: boolean) =>
    invoke<void>('agent_set_scope', { agentId, entries: entries ?? null, showUriHosts: showUriHosts ?? null, restrictRequests: restrictRequests ?? null });
  lock = (account?: string) => invoke<void>('lock', { account: account ?? null });
  mappingBuild = (entries: Parameters<Api['mappingBuild']>[0]) => invoke<string>('mapping_build', { entries });
  mappingSuggest = (prefix: string, selectors: string[]) =>
    invoke<Awaited<ReturnType<Api['mappingSuggest']>>>('mapping_suggest', { prefix, selectors });
  listGrants = () => invoke<Awaited<ReturnType<Api['listGrants']>>>('list_grants');
  revoke = (grantId: string) => invoke<void>('revoke', { grantId });
  updateGrant = (grantId: string, changes: GrantChanges) => invoke<Grant>('update_grant', { grantId, changes });
  createGrant = (input: CreateGrantInput) => invoke<Grant>('create_grant', { input });
  listAgents = () => invoke<Awaited<ReturnType<Api['listAgents']>>>('list_agents');
  agentSetRenew = (agentId: string, renewSecs: number) => invoke<void>('agent_set_renew', { agentId, renewSecs });
  agentSetRelayTrust = (agentId: string, trust: string) => invoke<void>('agent_set_relay_trust', { agentId, trust });
  agentSetRemoteTrust = (agentId: string, trust: string) => invoke<void>('agent_set_remote_trust', { agentId, trust });
  agentRemove = (agentId: string) => invoke<void>('agent_remove', { agentId });
  pickOutput = (account: string, itemId: string, entries: MapEntry[], reason: string) =>
    invoke<Awaited<ReturnType<Api['pickOutput']>>>('pick_output', { account, itemId, entries, reason });
  profileList = () => invoke<string[]>('profile_list');
  profileLoad = (name: string) => invoke<Awaited<ReturnType<Api['profileLoad']>>>('profile_load', { name });
  profileSave = (name: string, item: string, map: string, reason?: string) =>
    invoke<void>('profile_save', { name, item, map, reason: reason ?? null });
  profileDelete = (name: string) => invoke<void>('profile_delete', { name });
  serversList = () => invoke<Awaited<ReturnType<Api['serversList']>>>('servers_list');
  serverProbe = (url: string) => invoke<Awaited<ReturnType<Api['serverProbe']>>>('server_probe', { url });
  serverAdd = (id: string, url: string, sso: boolean) => invoke<string>('server_add', { id, url, sso });
  serverEdit = (id: string, url?: string, sso?: boolean) =>
    invoke<string>('server_edit', { id, url: url ?? null, sso: sso ?? null });
  serverRemove = (id: string) => invoke<string>('server_remove', { id });
  accountAdd = (a: AccountInput) => invoke<string>('account_add', { ...a });
  accountEdit = (a: AccountInput) => invoke<string>('account_edit', { ...a });
  accountRemove = (id: string) => invoke<string>('account_remove', { id });
  loginStart = (account: string, hub?: string) => invoke<void>('login_start', { account, hub: hub ?? null });
  hubTargets = () => invoke<HubTargets>('hub_targets');
  hubPending = () => invoke<Record<string, PendingApproval[]>>('hub_pending');
  hubStatus = (hub: string) => invoke<StatusReport>('hub_status', { hub });
  hubDecide = (hub: string, requestId: string, approve: boolean) => invoke<void>('hub_decide', { hub, requestId, approve });
  hubLock = (hub: string, account?: string) => invoke<void>('hub_lock', { hub, account: account ?? null });
  hubAttachPlan = (name: string, ssh: string) => invoke<HubAttachPlan>('hub_attach_plan', { name, ssh });
  hubAttach = (name: string, ssh: string) => invoke<HubAttachResult>('hub_attach', { name, ssh });
  hubDetach = (name: string) => invoke<void>('hub_detach', { name });
  onHubPending = (cb: (m: Record<string, PendingApproval[]>) => void) => on<Record<string, PendingApproval[]>>('sesa://hub_pending', cb);
  loginInput = (session: string, value: string) => invoke<void>('login_input', { session, value });
  loginCancel = (session: string) => invoke<void>('login_cancel', { session });
  quickUnlock = (account: string, pin: string | null) => invoke<QuickUnlockOutcome>('quick_unlock', { account, pin });
  setQuickUnlock = (account: string, enable: boolean, method?: QuickMethod, pin?: string, lifetimeSecs?: number) =>
    invoke<void>('set_quick_unlock', { account, enable, method: method ?? null, pin: pin ?? null, lifetimeSecs: lifetimeSecs ?? null });
  openUrl = (url: string) => invoke<void>('open_url', { url });
  settingsInfo = () => invoke<Awaited<ReturnType<Api['settingsInfo']>>>('settings_info');
  settingsSchema = () => invoke<Awaited<ReturnType<Api['settingsSchema']>>>('settings_schema');
  settingsGet = () => invoke<Awaited<ReturnType<Api['settingsGet']>>>('settings_get');
  settingsExport = (path: string, includeHostSpecific: boolean) => invoke<Awaited<ReturnType<Api['settingsExport']>>>('settings_export', { path, includeHostSpecific });
  settingsImportPreview = (text: string, opts: Parameters<Api['settingsImportPreview']>[1]) => invoke<Awaited<ReturnType<Api['settingsImportPreview']>>>('settings_import_preview', { text, opts });
  settingsImportApply = (text: string, opts: Parameters<Api['settingsImportApply']>[1]) => invoke<Awaited<ReturnType<Api['settingsImportApply']>>>('settings_import_apply', { text, opts });
  settingsApply = (changes: Parameters<Api['settingsApply']>[0]) => invoke<Awaited<ReturnType<Api['settingsApply']>>>('settings_apply', { changes });
  autostartSet = (enabled: boolean) => invoke<void>('autostart_set', { enabled });
  sshAgentSetEnabled = (enabled: boolean) => invoke<string>('ssh_agent_set_enabled', { enabled });
  sshAgentInfo = () => invoke<Awaited<ReturnType<Api['sshAgentInfo']>>>('ssh_agent_info');
  startDaemon = () => invoke<void>('start_sesad');
  daemonVersionStatus = () => invoke<DaemonVersionStatus>('daemon_version_status');
  restartDaemon = () => invoke<void>('restart_daemon');
  inboxList = () => invoke<InboxEntry[]>('inbox_list');
  placementOptions = (account?: string) => invoke<AccountPlacements[]>('placement_options', { account: account ?? null });
  setItemPolicy = (item: string, confirm: 'always' | 'off') => invoke<void>('set_item_policy', { item, confirm });
  inboxPlace = (secretId: string, placement: Placement) => invoke<PlacedItem>('inbox_place', { secretId, placement });
  inboxDiscard = (secretId: string) => invoke<void>('inbox_discard', { secretId });
  openDashboard = () => invoke<void>('open_dashboard');
  openApproval = () => invoke<void>('open_approval');
  onEvent = (cb: (ev: DaemonEvent) => void) => on<DaemonEvent>('sesa://event', cb);
  onPending = (cb: (l: PendingApproval[]) => void) => on<PendingApproval[]>('sesa://pending', cb);
  onLogin = (cb: (e: LoginEvent) => void) => on<LoginEvent>('sesa://login', cb);
  onConnection = (cb: (c: ConnState) => void) => on<ConnState>('sesa://connection', cb);
}

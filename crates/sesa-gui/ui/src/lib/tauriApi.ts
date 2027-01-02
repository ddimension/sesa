import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { LOCAL, type AccountInput, type ApprovalFocus, type Api, type Unsubscribe } from './api';
import type { HostInfo, RekeyPreview, ConnState, DaemonVersionStatus, InboxEntry, PlacedItem, Placement, AccountPlacements, CreateGrantInput, DaemonEvent, PendingConfig, Grant, GrantChanges, Repick, LoginEvent, MapEntry, PendingApproval, QuickMethod, QuickUnlockOutcome, ReconnectResult, SendDecisionInput, SendInfo, SendResult, HubTargets, HubAttachPlan, HubAttachResult, SelfStatus, DoctorCheck, StatusReport, GrantsRekeyed, GrantsAdoptReport, AdoptSelection, PurgedGrant, UpdateInfo } from './types';

function on<T>(name: string, cb: (payload: T) => void): Promise<Unsubscribe> {
  return listen<T>(name, (e) => cb(e.payload));
}

/** Desktop implementation: Tauri commands and events of `sesa-gui`. */
export class TauriApi implements Api {
  constructor(readonly source: string = LOCAL) {}

  forSource = (source: string): Api => new TauriApi(source);

  /** Targetable command: answered by this instance's source (`source: null` is this computer). */
  private t<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    return invoke<T>(cmd, { ...args, source: this.source === LOCAL ? null : this.source });
  }

  /** Local-only command: refused for any other source, so a hub view can never change this computer by mistake. */
  private l<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    if (this.source !== LOCAL) return Promise.reject(new Error(`${cmd} is only available for this computer`));
    return invoke<T>(cmd, args);
  }

  /** Command without a daemon (pure helpers, GUI state): the same for every source. */
  private p<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    return invoke<T>(cmd, args);
  }

  connection = () => this.l<ConnState>('connection');
  status = () => this.t<Awaited<ReturnType<Api['status']>>>('status');
  listPending = () => this.t<PendingApproval[]>('list_pending');
  approvalContext = (requestId: string) => this.t<Awaited<ReturnType<Api['approvalContext']>>>('approval_context', { requestId });
  decideSend = (requestId: string, input: SendDecisionInput) => this.t<SendResult>('decide_send', { requestId, input });
  listSends = () => this.l<SendInfo[]>('list_sends');
  revokeSend = (id: string) => this.l<void>('revoke_send', { id });
  releaseApproval = () => this.l<void>('release_approval');
  decide = (input: Parameters<Api['decide']>[0], confirmReveal = false) =>
    this.t<void>('decide', { input, confirmReveal });
  reviewDeep = (requestId: string) => this.t<void>('review_deep', { requestId });
  decideRepick = (requestId: string, repick: Repick) => this.t<void>('decide_repick', { requestId, repick });
  statusReport = (window?: Parameters<Api['statusReport']>[0]) => this.t<Awaited<ReturnType<Api['statusReport']>>>('status_report', { window: window ?? null });
  configPending = () => this.t<PendingConfig | null>('config_pending');
  configDecide = (hash: string, accept: boolean) => this.t<PendingConfig | null>('config_decide', { hash, accept });
  remotesList = () => this.l<Awaited<ReturnType<Api['remotesList']>>>('remotes_list');
  remoteAddPlan = (host: string, name?: string) => this.l<Awaited<ReturnType<Api['remoteAddPlan']>>>('remote_add_plan', { host, name: name ?? null });
  remoteAdd = (host: string, name?: string) => this.l<Awaited<ReturnType<Api['remoteAdd']>>>('remote_add', { host, name: name ?? null });
  remoteUpgrade = (name: string) => this.l<void>('remote_upgrade', { name });
  remoteCheck = (name: string) => this.l<void>('remote_check', { name });
  remoteRemove = (name: string, uninstall: boolean) => this.l<void>('remote_remove', { name, uninstall });
  auditTail = (n: number) => this.t<Awaited<ReturnType<Api['auditTail']>>>('audit_tail', { n });
  listItems = (account?: string, scopeOf?: string) =>
    this.t<Awaited<ReturnType<Api['listItems']>>>('list_items', { account: account ?? null, scopeOf: scopeOf ?? null });
  scopeCatalog = () => this.t<Awaited<ReturnType<Api['scopeCatalog']>>>('scope_catalog');
  scopePreview = (entries: Parameters<Api['scopePreview']>[0], limit?: number) =>
    this.t<Awaited<ReturnType<Api['scopePreview']>>>('scope_preview', { entries, limit: limit ?? null });
  agentSetScope = (agentId: string, entries?: Parameters<Api['agentSetScope']>[1], showUriHosts?: boolean, restrictRequests?: boolean) =>
    this.t<void>('agent_set_scope', { agentId, entries: entries ?? null, showUriHosts: showUriHosts ?? null, restrictRequests: restrictRequests ?? null });
  lock = (account?: string) => this.t<void>('lock', { account: account ?? null });
  reconnect = (account?: string) => this.t<ReconnectResult[]>('reconnect', { account: account ?? null });
  mappingBuild = (entries: Parameters<Api['mappingBuild']>[0]) => this.p<string>('mapping_build', { entries });
  mappingSuggest = (prefix: string, selectors: string[]) =>
    this.p<Awaited<ReturnType<Api['mappingSuggest']>>>('mapping_suggest', { prefix, selectors });
  listGrants = () => this.t<Awaited<ReturnType<Api['listGrants']>>>('list_grants');
  revoke = (grantId: string) => this.t<void>('revoke', { grantId });
  grantsRekey = (account: string | null, dropPrevious: boolean) => this.t<GrantsRekeyed>('grants_rekey', { account, dropPrevious });
  grantsAdopt = (account: string | null, rows: AdoptSelection[] | null) => this.t<GrantsAdoptReport>('grants_adopt', { account, rows });
  grantsPurgeInvalid = (account: string | null) => this.t<PurgedGrant[]>('grants_purge_invalid', { account });
  updateGrant = (grantId: string, changes: GrantChanges) => this.t<Grant>('update_grant', { grantId, changes });
  createGrant = (input: CreateGrantInput) => this.t<Grant>('create_grant', { input });
  listAgents = () => this.t<Awaited<ReturnType<Api['listAgents']>>>('list_agents');
  agentSetRenew = (agentId: string, renewSecs: number) => this.t<void>('agent_set_renew', { agentId, renewSecs });
  agentSetRelayTrust = (agentId: string, trust: string) => this.t<void>('agent_set_relay_trust', { agentId, trust });
  agentSetRemoteTrust = (agentId: string, trust: string) => this.t<void>('agent_set_remote_trust', { agentId, trust });
  agentRemove = (agentId: string) => this.t<void>('agent_remove', { agentId });
  pickOutput = (account: string, itemId: string, entries: MapEntry[], reason: string) =>
    this.t<Awaited<ReturnType<Api['pickOutput']>>>('pick_output', { account, itemId, entries, reason });
  profileList = () => this.l<string[]>('profile_list');
  profileLoad = (name: string) => this.l<Awaited<ReturnType<Api['profileLoad']>>>('profile_load', { name });
  profileSave = (name: string, item: string, map: string, reason?: string) =>
    this.l<void>('profile_save', { name, item, map, reason: reason ?? null });
  profileDelete = (name: string) => this.l<void>('profile_delete', { name });
  serversList = () => this.l<Awaited<ReturnType<Api['serversList']>>>('servers_list');
  serverProbe = (url: string) => this.l<Awaited<ReturnType<Api['serverProbe']>>>('server_probe', { url });
  serverAdd = (id: string, url: string, sso: boolean) => this.l<string>('server_add', { id, url, sso });
  serverEdit = (id: string, url?: string, sso?: boolean) =>
    this.l<string>('server_edit', { id, url: url ?? null, sso: sso ?? null });
  serverRemove = (id: string) => this.l<string>('server_remove', { id });
  accountAdd = (a: AccountInput) => this.l<string>('account_add', { ...a });
  accountEdit = (a: AccountInput) => this.l<string>('account_edit', { ...a });
  accountRemove = (id: string) => this.l<string>('account_remove', { id });
  loginStart = (account: string) => this.t<void>('login_start', { account });
  hubTargets = () => this.l<HubTargets>('hub_targets');
  hubPending = () => this.l<Record<string, PendingApproval[]>>('hub_pending');
  hubAttachPlan = (name: string, ssh: string, approver?: string) => this.l<HubAttachPlan>('hub_attach_plan', { name, ssh, approver: approver ?? null });
  hubAttach = (name: string, ssh: string, approver?: string) => this.l<HubAttachResult>('hub_attach', { name, ssh, approver: approver ?? null });
  hubEnrollTerminal = (ssh: string, approver: string, pubkey: string, canUnlock: boolean) => this.l<string>('hub_enroll_terminal', { ssh, approver, pubkey, canUnlock });
  appSelfStatus = () => this.l<SelfStatus>('app_self_status');
  dismissHint = (name: string) => this.l<void>('dismiss_hint', { name });
  appRestart = () => this.l<void>('app_restart');
  doctorRun = () => this.l<DoctorCheck[]>('doctor_run');
  hubDetach = (name: string) => this.l<void>('hub_detach', { name });
  onHubPending = (cb: (m: Record<string, PendingApproval[]>) => void) => on<Record<string, PendingApproval[]>>('sesa://hub_pending', cb);
  loginInput = (session: string, value: string) => this.p<void>('login_input', { session, value });
  loginCancel = (session: string) => this.t<void>('login_cancel', { session });
  quickUnlock = (account: string, pin: string | null) => this.l<QuickUnlockOutcome>('quick_unlock', { account, pin });
  setQuickUnlock = (account: string, enable: boolean, method?: QuickMethod, pin?: string, lifetimeSecs?: number) =>
    this.l<void>('set_quick_unlock', { account, enable, method: method ?? null, pin: pin ?? null, lifetimeSecs: lifetimeSecs ?? null });
  openUrl = (url: string) => this.p<void>('open_url', { url });
  updateInfo = () => this.l<UpdateInfo | null>('update_info');
  updateInstall = () => this.l<void>('update_install');
  settingsInfo = () => this.l<Awaited<ReturnType<Api['settingsInfo']>>>('settings_info');
  settingsSchema = () => this.p<Awaited<ReturnType<Api['settingsSchema']>>>('settings_schema');
  settingsGet = () => this.t<Awaited<ReturnType<Api['settingsGet']>>>('settings_get');
  settingsExport = (path: string, includeHostSpecific: boolean) => this.l<Awaited<ReturnType<Api['settingsExport']>>>('settings_export', { path, includeHostSpecific });
  settingsImportPreview = (text: string, opts: Parameters<Api['settingsImportPreview']>[1]) => this.l<Awaited<ReturnType<Api['settingsImportPreview']>>>('settings_import_preview', { text, opts });
  settingsImportApply = (text: string, opts: Parameters<Api['settingsImportApply']>[1]) => this.l<Awaited<ReturnType<Api['settingsImportApply']>>>('settings_import_apply', { text, opts });
  settingsApply = (changes: Parameters<Api['settingsApply']>[0]) => this.l<Awaited<ReturnType<Api['settingsApply']>>>('settings_apply', { changes });
  autostartSet = (enabled: boolean) => this.l<void>('autostart_set', { enabled });
  sshAgentSetEnabled = (enabled: boolean) => this.l<string>('ssh_agent_set_enabled', { enabled });
  sshAgentInfo = () => this.l<Awaited<ReturnType<Api['sshAgentInfo']>>>('ssh_agent_info');
  startDaemon = () => this.l<void>('start_sesad');
  daemonVersionStatus = () => this.l<DaemonVersionStatus>('daemon_version_status');
  restartDaemon = () => this.l<void>('restart_daemon');
  inboxList = () => this.t<InboxEntry[]>('inbox_list');
  hostsList = () => this.t<HostInfo[]>('hosts_list');
  hostForget = (host: string) => this.t<void>('host_forget', { host });
  hostRekeyPreview = (host: string) => this.t<RekeyPreview>('host_rekey_preview', { host });
  hostRekey = (host: string, confirmed: string[]) => this.t<void>('host_rekey', { host, confirmed });
  hostProbe = (host: string) => this.l<void>('host_probe', { host });
  placementOptions = (account?: string) => this.t<AccountPlacements[]>('placement_options', { account: account ?? null });
  setItemPolicy = (item: string, confirm: 'always' | 'off') => this.l<void>('set_item_policy', { item, confirm });
  inboxPlace = (secretId: string, placement: Placement) => this.t<PlacedItem>('inbox_place', { secretId, placement });
  inboxDiscard = (secretId: string) => this.t<void>('inbox_discard', { secretId });
  openDashboard = () => this.l<void>('open_dashboard');
  openApproval = (focus?: ApprovalFocus) =>
    this.l<void>('open_approval', { focusSource: focus?.source ?? null, focusId: focus?.request_id ?? null });
  approvalFocus = () => this.p<ApprovalFocus | null>('approval_focus');
  onApprovalFocus = (cb: (f: ApprovalFocus) => void) => on<ApprovalFocus>('sesa://approval_focus', cb);
  onApprovalShown = (cb: () => void) => on<null>('sesa://approval_shown', () => cb());
  onEvent = (cb: (ev: DaemonEvent) => void) => on<DaemonEvent>('sesa://event', cb);
  onPending = (cb: (l: PendingApproval[]) => void) => on<PendingApproval[]>('sesa://pending', cb);
  onLogin = (cb: (e: LoginEvent) => void) => on<LoginEvent>('sesa://login', cb);
  onConnection = (cb: (c: ConnState) => void) => on<ConnState>('sesa://connection', cb);
}

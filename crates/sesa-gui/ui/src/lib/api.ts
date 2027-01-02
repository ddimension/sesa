// Abstract API layer: the UI only talks to `Api`. `TauriApi` is used inside the desktop app;
// a web implementation (HTTP/WebSocket against the daemon's web UI) follows later.
import type {
  HostInfo,
  RekeyPreview,
  SelfStatus,
  DoctorCheck,
  AccountStatus,
  AgentInfo,
  AuthMethod,
  Grant,
  GrantChanges,
  LoginEvent,
  PickOutput,
  QuickMethod,
  ReconnectResult,
  QuickUnlockOutcome,
  ProbeView,
  ProfileView,
  ServersView,
  SettingsView,
  GrantsRekeyed,
  GrantsAdoptReport,
  AdoptSelection,
  PurgedGrant,
  SettingsSchema,
  SettingsSnapshot,
  SettingChange,
  ApplyOutcome,
  ExportOutcome,
  ImportOpts,
  ImportOutcome,
  ImportPlan,
  SshAgentStatus,
  StatusReport,
  StatusWindow,
  AccountPlacements,
  ApprovalContext,
  DaemonVersionStatus,
  InboxEntry,
  PlacedItem,
  Placement,
  AuditEvent,
  ConnState,
  CreateGrantInput,
  DaemonEvent,
  PendingConfig,
  DecideInput,
  ListedItem,
  CatalogAccount,
  ScopeEntry,
  ScopePreview,
  MapEntry,
  PendingApproval,
  RelayTrustLevel,
  SendDecisionInput,
  SendInfo,
  SendResult,
  RemoteAddOutcome,
  RemotesList,
  UpdateInfo,
  HubTargets,
  HubAttachPlan,
  HubAttachResult,
  Repick,
} from './types';

export type Unsubscribe = () => void;

export interface AccountInput {
  id: string;
  instance: string;
  email: string;
  auth: AuthMethod | null;
  default: boolean;
}

/** The source of this computer's own daemon; every other source is the name of an attached hub (package A1b). */
export const LOCAL = 'local';

/** A request of a source, by its id. */
export interface ApprovalFocus {
  source: string;
  request_id: string;
}

export interface Api {
  /**
   * The source this API instance talks to: `local` or the name of an attached hub. Targetable calls
   * (status, approvals, grants, agents, activity, items, inbox, settings read) go to that source;
   * local-only calls reject for any other source.
   */
  readonly source: string;
  /** The same API bound to another source. */
  forSource(source: string): Api;
  connection(): Promise<ConnState>;
  status(): Promise<AccountStatus[]>;
  listPending(): Promise<PendingApproval[]>;
  approvalContext(requestId: string): Promise<ApprovalContext>;
  decide(input: DecideInput, confirmReveal?: boolean): Promise<void>;
  /** Starts the deep model review of an open request; the result arrives with the request update (R3). */
  reviewDeep(requestId: string): Promise<void>;
  /** Answers the approval of an ssh execution with "choose another login" (one of its `repick` entries): it is withdrawn and comes back after the choice. */
  decideRepick(requestId: string, repick: Repick): Promise<void>;
  /** Approves a send request with the chosen limits and creates the Send (P2.12); the result holds URL and password. */
  decideSend(requestId: string, input: SendDecisionInput): Promise<SendResult>;
  /** Sends created through sesa (metadata only), newest first. */
  listSends(): Promise<SendInfo[]>;
  /** Deletes a Send on the server; the link stops working at once. */
  revokeSend(id: string): Promise<void>;
  /** The Send result dialog was closed: the approval window may close again. */
  releaseApproval(): Promise<void>;
  auditTail(n: number): Promise<AuditEvent[]>;
  /** Status page (G2): daemon, accounts, relays, active agents, counters of `window`, endpoints. */
  statusReport(window?: StatusWindow): Promise<StatusReport>;
  /** The configuration change held for a confirmation, if any (ADR 0024). */
  configPending(): Promise<PendingConfig | null>;
  /** Accepts or rejects the held change `hash`; resolves with the change still pending afterwards. */
  configDecide(hash: string, accept: boolean): Promise<PendingConfig | null>;
  /** Remote hosts set up with `sesa remote add` (R1b): records, relay state, upgrade hint. */
  remotesList(): Promise<RemotesList>;
  /** Dry run of `sesa remote add`: probes the host and returns every planned change (nothing is changed). */
  remoteAddPlan(host: string, name?: string): Promise<RemoteAddOutcome>;
  /** Runs `sesa remote add` (installs, configures, writes the managed ssh config, pairs; waits for the pairing approval). */
  remoteAdd(host: string, name?: string): Promise<RemoteAddOutcome>;
  remoteUpgrade(name: string): Promise<void>;
  /** `sesa remote status`: reads the version and the `managed` flag from the host. */
  remoteCheck(name: string): Promise<void>;
  /** `uninstall`: also delete the binaries, key and relay config on the remote host. */
  remoteRemove(name: string, uninstall: boolean): Promise<void>;
  /** Attached hubs with their state and the public key of this desktop (ADR 0028). */
  hubTargets(): Promise<HubTargets>;
  /** Approvals waiting on the attached hubs, by hub name. */
  hubPending(): Promise<Record<string, PendingApproval[]>>;
  /** Dry run of `sesa hub attach`: the managed ssh block and the public key. */
  hubAttachPlan(name: string, ssh: string, approver?: string): Promise<HubAttachPlan>;
  hubAttach(name: string, ssh: string, approver?: string): Promise<HubAttachResult>;
  /** Opens a terminal that runs the enrollment on the hub (best effort); resolves with the terminal's name. */
  hubEnrollTerminal(ssh: string, approver: string, pubkey: string, canUnlock: boolean): Promise<string>;
  /** Executable replaced? tray missing? (package U4) */
  appSelfStatus(): Promise<SelfStatus>;
  /** Dismisses a notice for good (`tray`). */
  dismissHint(name: string): Promise<void>;
  /** Starts the installed sesa-gui and exits this one. */
  appRestart(): Promise<void>;
  /** Runs the setup check (`sesa doctor`). */
  doctorRun(): Promise<DoctorCheck[]>;
  hubDetach(name: string): Promise<void>;
  onHubPending(cb: (m: Record<string, PendingApproval[]>) => void): Promise<Unsubscribe>;
  /** `scopeOf`: only items inside that agent's search scope (picker for restricted agents). */
  listItems(account?: string, scopeOf?: string): Promise<ListedItem[]>;
  /** Names and placement of all items per account, for the scope picker. */
  scopeCatalog(): Promise<CatalogAccount[]>;
  /** Items the entries cover now (count and the first `limit` names). */
  scopePreview(entries: ScopeEntry[], limit?: number): Promise<ScopePreview>;
  /** Sets the search scope and/or its options of an agent (undefined = unchanged). */
  agentSetScope(agentId: string, entries?: ScopeEntry[], showUriHosts?: boolean, restrictRequests?: boolean): Promise<void>;
  lock(account?: string): Promise<void>;
  /** Connects the live updates now instead of at the next scheduled attempt. */
  reconnect(account?: string): Promise<ReconnectResult[]>;
  mappingBuild(entries: MapEntry[]): Promise<string>;
  mappingSuggest(prefix: string, selectors: string[]): Promise<MapEntry[]>;
  listGrants(): Promise<Grant[]>;
  revoke(grantId: string): Promise<void>;
  /** Rotates the grant signing key of an account (all if null), or drops the previous key (ADR 0039). */
  grantsRekey(account: string | null, dropPrevious: boolean): Promise<GrantsRekeyed>;
  /** Lists (`ids` null) or adopts (signs) the unsigned grant rows of an account (ADR 0039). */
  grantsAdopt(account: string | null, rows: AdoptSelection[] | null): Promise<GrantsAdoptReport>;
  /** Deletes the grant rows that do not verify (ADR 0039). */
  grantsPurgeInvalid(account: string | null): Promise<PurgedGrant[]>;
  /** Edits an active grant (P2.5b); resolves with the updated grant. */
  updateGrant(grantId: string, changes: GrantChanges): Promise<Grant>;
  /** Creates a grant for an agent without a request (P2.6b); resolves with the new grant. */
  createGrant(input: CreateGrantInput): Promise<Grant>;
  listAgents(): Promise<AgentInfo[]>;
  agentSetRenew(agentId: string, renewSecs: number): Promise<void>;
  agentSetRelayTrust(agentId: string, trust: RelayTrustLevel): Promise<void>;
  /** Sets or clears (`inherit`) the trust override of an agent for requests through a relay (ADR 0033). */
  agentSetRemoteTrust(agentId: string, trust: RelayTrustLevel | 'inherit'): Promise<void>;
  agentRemove(agentId: string): Promise<void>;
  pickOutput(account: string, itemId: string, entries: MapEntry[], reason: string): Promise<PickOutput>;
  profileList(): Promise<string[]>;
  profileLoad(name: string): Promise<ProfileView>;
  profileSave(name: string, item: string, map: string, reason?: string): Promise<void>;
  profileDelete(name: string): Promise<void>;
  serversList(): Promise<ServersView>;
  serverProbe(url: string): Promise<ProbeView>;
  serverAdd(id: string, url: string, sso: boolean): Promise<string>;
  serverEdit(id: string, url?: string, sso?: boolean): Promise<string>;
  serverRemove(id: string): Promise<string>;
  accountAdd(a: AccountInput): Promise<string>;
  accountEdit(a: AccountInput): Promise<string>;
  accountRemove(id: string): Promise<string>;
  /** Starts a login; progress arrives via `onLogin`. */
  loginStart(account: string): Promise<void>;
  /** Master password / TOTP: flows into Rust only; the caller clears its input afterwards. */
  loginInput(session: string, value: string): Promise<void>;
  /** Aborts the prompt / the wait for the other device ("login with device"). */
  loginCancel(session: string): Promise<void>;
  /** Quick unlock of a locked account: `pin` for the PIN method, `null` for polkit / fingerprint. */
  quickUnlock(account: string, pin: string | null): Promise<QuickUnlockOutcome>;
  /** Enables/disables quick unlock; a `pin` wraps the key now (account must be unlocked). */
  setQuickUnlock(account: string, enable: boolean, method?: QuickMethod, pin?: string, lifetimeSecs?: number): Promise<void>;
  openUrl(url: string): Promise<void>;
  /** A newer release, if the update check is on and knows one (ADR 0041). */
  updateInfo(): Promise<UpdateInfo | null>;
  /** Windows MSI installs only: installs it; returns only on failure. */
  updateInstall(): Promise<void>;
  settingsInfo(): Promise<SettingsView>;
  /** Schema of config.toml (sections, types, defaults, help, guarded flags). */
  settingsSchema(): Promise<SettingsSchema>;
  /** Effective values, explicitly set keys and the file hash. For a hub source: its effective settings, read-only (`SettingsGet`). */
  settingsGet(): Promise<SettingsSnapshot>;
  /** Validates and writes setting changes, reloads the daemon and reports a held (weakening) change. */
  settingsApply(changes: SettingChange[]): Promise<ApplyOutcome>;
  /** Writes the settings export (servers, accounts without login data, settings) to a file, mode 0600 (ADR 0034). */
  settingsExport(path: string, includeHostSpecific: boolean): Promise<ExportOutcome>;
  /** Preview of importing an export file: what is added, changed, unchanged or skipped. Writes nothing. */
  settingsImportPreview(text: string, opts: ImportOpts): Promise<ImportPlan>;
  /** Imports an export file (merge), reloads the daemon; a weakening is held by the daemon (ADR 0024). */
  settingsImportApply(text: string, opts: ImportOpts): Promise<ImportOutcome>;
  autostartSet(enabled: boolean): Promise<void>;
  /** Enables/disables the ssh-agent in the config file and reloads the daemon (ADR 0012); resolves with a note. */
  sshAgentSetEnabled(enabled: boolean): Promise<string>;
  /** State and keys of the ssh-agent (read only, public data). */
  sshAgentInfo(): Promise<SshAgentStatus>;
  startDaemon(): Promise<void>;
  /** Version of the running daemon against this GUI (P2.8); `mismatch` shows the banner. */
  daemonVersionStatus(): Promise<DaemonVersionStatus>;
  /** Restarts the daemon (P2.8); accounts must be unlocked again afterwards. */
  restartDaemon(): Promise<void>;
  /** Open inbox entries of agent-created secrets (metadata only, never values). */
  inboxList(): Promise<InboxEntry[]>;
  /** Host inventory of ssh_exec (ADR 0038): destinations, host key fingerprints, remembered key, facts. */
  hostsList(): Promise<HostInfo[]>;
  /** Removes a host from the inventory (`host`: `hostname:port` of a row). */
  hostForget(host: string): Promise<void>;
  /** Re-scans a host: stored and offered host keys (nothing is changed). */
  hostRekeyPreview(host: string): Promise<RekeyPreview>;
  /** Replaces the stored keys by the offered ones; `confirmed` are the fingerprints the user saw. */
  hostRekey(host: string, confirmed: string[]): Promise<void>;
  /** Collects the system facts again (read-only ssh run from THIS computer; local only). */
  hostProbe(host: string): Promise<void>;
  /** Folders, organizations and writable collections of the unlocked accounts. */
  placementOptions(account?: string): Promise<AccountPlacements[]>;
  /** Sets or clears the item policy "confirm every use" (`sesa_policy`). */
  setItemPolicy(item: string, confirm: 'always' | 'off'): Promise<void>;
  inboxPlace(secretId: string, placement: Placement): Promise<PlacedItem>;
  /** Deletes the staged value permanently and revokes its grants. */
  inboxDiscard(secretId: string): Promise<void>;
  openDashboard(): Promise<void>;
  /** Opens the approval window, at one request when given (clicked on the Approvals page). */
  openApproval(focus?: ApprovalFocus): Promise<void>;
  /** The request the window was asked to show (taken once). */
  approvalFocus(): Promise<ApprovalFocus | null>;
  onApprovalFocus(cb: (f: ApprovalFocus) => void): Promise<Unsubscribe>;
  /** The (reused) approval window was just shown again: the page re-arms its input guard. */
  onApprovalShown(cb: () => void): Promise<Unsubscribe>;
  onEvent(cb: (ev: DaemonEvent) => void): Promise<Unsubscribe>;
  onPending(cb: (list: PendingApproval[]) => void): Promise<Unsubscribe>;
  onLogin(cb: (e: LoginEvent) => void): Promise<Unsubscribe>;
  onConnection(cb: (c: ConnState) => void): Promise<Unsubscribe>;
}

declare global {
  interface Window {
    __SESA_VIEW__?: 'approval' | 'dashboard';
    __TAURI_INTERNALS__?: unknown;
  }
}

let instance: Api | undefined;

/** The API for the current environment. */
export async function getApi(): Promise<Api> {
  if (!instance) {
    if (import.meta.env.VITE_SESA_MOCK || (typeof location !== 'undefined' && new URLSearchParams(location.search).has('mock'))) {
      // Layout test harness (scripts/gui-screenshots.sh); loaded lazily, never used inside Tauri.
      const { MockApi } = await import('./mockApi');
      instance = new MockApi();
    } else if (typeof window !== 'undefined' && window.__TAURI_INTERNALS__) {
      const { TauriApi } = await import('./tauriApi');
      instance = new TauriApi();
    } else {
      throw new Error('No API available: the web implementation is not part of this build.');
    }
  }
  return instance;
}

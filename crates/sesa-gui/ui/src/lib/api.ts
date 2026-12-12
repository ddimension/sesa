// Abstract API layer: the UI only talks to `Api`. `TauriApi` is used inside the desktop app;
// a web implementation (HTTP/WebSocket against the daemon's web UI) follows later.
import type {
  AccountStatus,
  AgentInfo,
  AuthMethod,
  Grant,
  LoginEvent,
  PickOutput,
  ProbeView,
  ProfileView,
  ServersView,
  SettingsView,
  ApprovalContext,
  AuditEvent,
  ConnState,
  DaemonEvent,
  DecideInput,
  ListedItem,
  MapEntry,
  PendingApproval,
} from './types';

export type Unsubscribe = () => void;

export interface AccountInput {
  id: string;
  instance: string;
  email: string;
  auth: AuthMethod | null;
  default: boolean;
}

export interface Api {
  connection(): Promise<ConnState>;
  status(): Promise<AccountStatus[]>;
  listPending(): Promise<PendingApproval[]>;
  approvalContext(requestId: string): Promise<ApprovalContext>;
  decide(input: DecideInput, confirmReveal?: boolean): Promise<void>;
  auditTail(n: number): Promise<AuditEvent[]>;
  listItems(account?: string): Promise<ListedItem[]>;
  lock(account?: string): Promise<void>;
  mappingBuild(entries: MapEntry[]): Promise<string>;
  mappingSuggest(prefix: string, selectors: string[]): Promise<MapEntry[]>;
  listGrants(): Promise<Grant[]>;
  revoke(grantId: string): Promise<void>;
  listAgents(): Promise<AgentInfo[]>;
  agentSetRenew(agentId: string, renewSecs: number): Promise<void>;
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
  loginCancel(session: string): Promise<void>;
  openUrl(url: string): Promise<void>;
  settingsInfo(): Promise<SettingsView>;
  autostartSet(enabled: boolean): Promise<void>;
  startDaemon(): Promise<void>;
  openDashboard(): Promise<void>;
  openApproval(): Promise<void>;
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
    if (typeof window !== 'undefined' && window.__TAURI_INTERNALS__) {
      const { TauriApi } = await import('./tauriApi');
      instance = new TauriApi();
    } else {
      throw new Error('No API available: the web implementation is not part of this build.');
    }
  }
  return instance;
}

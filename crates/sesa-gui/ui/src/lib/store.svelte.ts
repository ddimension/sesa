// Reactive state shared by the windows (Svelte 5 runes), fed by the API layer.
import type { Api, Unsubscribe } from './api';
import type { AuditEvent, ConnState, DaemonVersionStatus, HubTarget, InboxEntry, PendingApproval, PendingConfig } from './types';

export class Store {
  conn = $state<ConnState>({ state: 'connecting' });
  pending = $state<PendingApproval[]>([]);
  audit = $state<AuditEvent[]>([]);
  /** Open inbox entries (agent-created secrets), kept live via `inbox_changed`. */
  inbox = $state<InboxEntry[]>([]);
  /** Last error of loading the inbox (e.g. the inbox account is still locked). */
  inboxError = $state<string | null>(null);
  version = $state<DaemonVersionStatus | null>(null);
  /** Configuration change held by the daemon until an approver confirms it (ADR 0024). */
  configPending = $state<PendingConfig | null>(null);
  /** Attached hubs (ADR 0028) and the public key of this desktop's approver key. */
  hubs = $state<HubTarget[]>([]);
  hubKey = $state<string | null>(null);
  /** Approvals waiting on the attached hubs, by hub name; shown in the list tagged "hub: <name>". */
  hubPending = $state<Record<string, PendingApproval[]>>({});
  error = $state<string | null>(null);
  /** The settings form has unsaved edits: leaving the page asks first (G1). */
  settingsDirty = $state(false);
  /** An ssh client asked for a key of a locked account (ADR 0012); shown as a dismissible banner. */
  unlockNeeded = $state<{ account: string } | null>(null);
  private unlockTimer: ReturnType<typeof setTimeout> | undefined;
  private unsubs: Unsubscribe[] = [];

  constructor(private api: Api) {}

  /** Number of approvals waiting on all attached hubs. */
  get hubPendingCount(): number {
    return Object.values(this.hubPending).reduce((n, l) => n + l.length, 0);
  }

  async loadHubs(): Promise<void> {
    try {
      const t = await this.api.hubTargets();
      this.hubs = t.targets;
      this.hubKey = t.public_key;
      this.hubPending = await this.api.hubPending();
    } catch {
      this.hubs = [];
    }
  }

  async start(): Promise<void> {
    this.unsubs.push(
      await this.api.onConnection((c) => {
        this.conn = c;
        if (c.state === 'connected') {
          void this.loadAudit();
          void this.loadInbox();
          void this.loadVersion();
          void this.loadConfigPending();
          void this.loadHubs();
        }
      }),
      await this.api.onPending((l) => (this.pending = l)),
      await this.api.onHubPending((m) => (this.hubPending = m)),
      await this.api.onEvent((ev) => {
        if (ev.type === 'audit') this.audit = [ev.event, ...this.audit].slice(0, 500);
        if (ev.type === 'inbox_changed') void this.loadInbox();
        if (ev.type === 'hub_state') {
          const t = ev.target;
          this.hubs = this.hubs.some((h) => h.name === t.name) ? this.hubs.map((h) => (h.name === t.name ? t : h)) : [...this.hubs, t];
        }
        if (ev.type === 'config_pending_changed') this.configPending = ev.pending;
        if (ev.type === 'unlock_needed') this.showUnlockNeeded(ev.account);
        if (ev.type === 'lock_state_changed' && ev.status === 'unlocked' && this.unlockNeeded?.account === ev.account) this.unlockNeeded = null;
        // The inbox lives in a vault: it can only be listed once the inbox account is unlocked.
        if (ev.type === 'lock_state_changed') void this.loadInbox();
      }),
    );
    this.conn = await this.api.connection();
    this.pending = await this.api.listPending();
    if (this.conn.state === 'connected') {
      await this.loadAudit();
      await this.loadInbox();
      await this.loadVersion();
      await this.loadConfigPending();
      await this.loadHubs();
    }
  }

  showUnlockNeeded(account: string): void {
    this.unlockNeeded = { account };
    clearTimeout(this.unlockTimer);
    this.unlockTimer = setTimeout(() => (this.unlockNeeded = null), 5 * 60_000);
  }

  /** Reloads the open inbox entries; on errors the list is kept and the error is exposed. */
  async loadInbox(): Promise<void> {
    try {
      this.inbox = await this.api.inboxList();
      this.inboxError = null;
    } catch (e) {
      this.inboxError = String(e);
    }
  }

  async loadConfigPending(): Promise<void> {
    try {
      this.configPending = await this.api.configPending();
    } catch {
      this.configPending = null;
    }
  }

  async loadVersion(): Promise<void> {
    try {
      this.version = await this.api.daemonVersionStatus();
    } catch {
      this.version = null;
    }
  }

  async loadAudit(): Promise<void> {
    try {
      this.audit = (await this.api.auditTail(200)).slice().reverse();
    } catch (e) {
      this.error = String(e);
    }
  }

  stop(): void {
    clearTimeout(this.unlockTimer);
    this.unsubs.forEach((u) => u());
    this.unsubs = [];
  }
}

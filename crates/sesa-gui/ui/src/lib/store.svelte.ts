// Reactive state shared by the windows (Svelte 5 runes), fed by the API layer.
import { LOCAL, type Api, type Unsubscribe } from './api';
import { dedupeBy, gatherApi, newestFirst, sourcesOf, tag, type Shared, type Source, type Tagged } from './sources';
import type { AuditEvent, ConnState, DaemonEvent, DaemonVersionStatus, HubTarget, InboxEntry, PendingApproval, PendingConfig, SelfStatus } from './types';

/** Entries kept per source in the activity list. */
const AUDIT_KEEP = 500;

export class Store {
  conn = $state<ConnState>({ state: 'connecting' });
  pending = $state<PendingApproval[]>([]);
  /** Recent activity of all sources (package A1b), newest first; every row carries its source. */
  audit = $state<Tagged<AuditEvent>[]>([]);
  /** Open inbox entries (agent-created secrets) of all sources, kept live via `inbox_changed`. */
  inbox = $state<Shared<InboxEntry>[]>([]);
  /** Errors of loading the inbox by source (e.g. the inbox account is still locked). */
  inboxErrors = $state<Record<string, string>>({});
  /** Load errors of the activity list by source. */
  auditErrors = $state<Record<string, string>>({});
  /** Configuration changes held by attached hubs, by hub name (the local one is `configPending`). */
  hubConfigPending = $state<Record<string, PendingConfig>>({});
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
  /** The GUI looking at itself: replaced executable, missing tray (package U4); refreshed every minute. */
  self = $state<SelfStatus | null>(null);
  /** Hub whose section the Status page scrolls to (set by the "hub is locked" banner). */
  focusHub = $state<string | null>(null);
  private selfTimer: ReturnType<typeof setInterval> | undefined;
  private unlockTimer: ReturnType<typeof setTimeout> | undefined;
  private unsubs: Unsubscribe[] = [];
  /** The approval window needs only the queues and the hub list: no audit, inbox, version or settings (and no hub round trips for them). */
  private light = false;

  constructor(private api: Api) {}

  /** This computer and the attached hubs (package A1b). */
  get sources(): Source[] {
    return sourcesOf(this.hubs, this.conn.state === 'connected');
  }

  /** Last error of loading the inbox, all sources joined. */
  get inboxError(): string | null {
    const l = Object.values(this.inboxErrors);
    return l.length > 0 ? l.join('; ') : null;
  }

  /** Approvals of this computer and all attached hubs in one queue, oldest first; each carries its source. */
  get allPending(): Tagged<PendingApproval>[] {
    const all = [...tag(LOCAL, this.pending), ...Object.entries(this.hubPending).flatMap(([h, l]) => tag(h, l))];
    return all.sort((a, b) => a.created_at.localeCompare(b.created_at));
  }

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
      // rows of detached hubs leave the lists
      const known = new Set(t.targets.map((h) => h.name));
      this.audit = this.audit.filter((e) => e.source === LOCAL || known.has(e.source));
      this.inbox = this.inbox.filter((e) => e.source === LOCAL || known.has(e.source));
      this.hubConfigPending = Object.fromEntries(Object.entries(this.hubConfigPending).filter(([h]) => known.has(h)));
    } catch {
      this.hubs = [];
    }
  }

  /** Reads the configuration change a hub holds (a failing hub has none). */
  async loadHubConfigPending(hub: string): Promise<void> {
    try {
      const p = await this.api.forSource(hub).configPending();
      const { [hub]: _gone, ...rest } = this.hubConfigPending;
      this.hubConfigPending = p ? { ...rest, [hub]: p } : rest;
    } catch {
      /* unreachable hub: keep what is known */
    }
  }

  /** One event of the local daemon or, wrapped in `hub`, of an attached hub. */
  private handleEvent(ev: DaemonEvent, source: string = LOCAL): void {
    if (ev.type === 'hub') {
      this.handleEvent(ev.event, ev.hub);
      return;
    }
    if (this.light && ev.type !== 'hub_state') return;
    if (ev.type === 'audit') this.audit = [{ ...ev.event, source }, ...this.audit].slice(0, AUDIT_KEEP * this.sources.length);
    if (ev.type === 'inbox_changed') void this.loadInbox();
    if (ev.type === 'hub_state') {
      const t = ev.target;
      this.hubs = this.hubs.some((h) => h.name === t.name) ? this.hubs.map((h) => (h.name === t.name ? t : h)) : [...this.hubs, t];
      if (t.state === 'attached' && !this.light) {
        void this.loadAudit();
        void this.loadInbox();
        void this.loadHubConfigPending(t.name);
      }
    }
    if (ev.type === 'config_pending_changed') {
      if (source === LOCAL) this.configPending = ev.pending;
      else {
        const { [source]: _gone, ...rest } = this.hubConfigPending;
        this.hubConfigPending = ev.pending ? { ...rest, [source]: ev.pending } : rest;
      }
    }
    if (ev.type === 'unlock_needed' && source === LOCAL) this.showUnlockNeeded(ev.account);
    if (ev.type === 'lock_state_changed') {
      if (ev.status === 'unlocked' && source === LOCAL && this.unlockNeeded?.account === ev.account) this.unlockNeeded = null;
      // The inbox lives in a vault: it can only be listed once the inbox account is unlocked.
      void this.loadInbox();
    }
  }

  /**
   * Subscribes to the daemon and loads the queues. With `light` (approval window) the window can
   * show the local queue as soon as it is known: the hub list and everything else of the dashboard
   * is neither awaited nor loaded.
   */
  async start(opts: { light?: boolean } = {}): Promise<void> {
    this.light = opts.light === true;
    this.unsubs.push(
      await this.api.onConnection((c) => {
        this.conn = c;
        if (c.state === 'connected') void (this.light ? this.loadHubs() : this.loadAll());
      }),
      await this.api.onPending((l) => (this.pending = l)),
      await this.api.onHubPending((m) => (this.hubPending = m)),
      await this.api.onEvent((ev) => this.handleEvent(ev)),
    );
    if (!this.light) {
      void this.loadSelf();
      this.selfTimer = setInterval(() => void this.loadSelf(), 60_000);
    }
    this.conn = await this.api.connection();
    this.pending = await this.api.listPending();
    if (this.conn.state !== 'connected') return;
    if (this.light) void this.loadHubs();
    else await this.loadAll();
  }

  /** Everything the shell shows, for this computer and the attached hubs (the hubs first: they define the sources). */
  async loadAll(): Promise<void> {
    await this.loadHubs();
    await Promise.all([
      this.loadAudit(),
      this.loadInbox(),
      this.loadVersion(),
      this.loadConfigPending(),
      ...this.hubs.filter((h) => h.state === 'attached').map((h) => this.loadHubConfigPending(h.name)),
    ]);
  }

  showUnlockNeeded(account: string): void {
    this.unlockNeeded = { account };
    clearTimeout(this.unlockTimer);
    this.unlockTimer = setTimeout(() => (this.unlockNeeded = null), 5 * 60_000);
  }

  /** Reloads the open inbox entries of all sources; a failing source keeps its error and shows no entries. */
  async loadInbox(): Promise<void> {
    const g = await gatherApi(this.api, this.sources, (a) => a.inboxList());
    // The inbox lives in the vault: the same account on this computer and a hub lists the same entries.
    this.inbox = dedupeBy(g.rows, (r) => r.secret.secret_id);
    this.inboxErrors = g.errors;
  }

  async loadConfigPending(): Promise<void> {
    try {
      this.configPending = await this.api.configPending();
    } catch {
      this.configPending = null;
    }
  }

  async loadSelf(): Promise<void> {
    try {
      this.self = await this.api.appSelfStatus();
    } catch {
      /* keep the last answer */
    }
  }

  async dismissTrayNotice(): Promise<void> {
    await this.api.dismissHint('tray');
    if (this.self) this.self = { ...this.self, tray_dismissed: true };
  }

  async loadVersion(): Promise<void> {
    try {
      this.version = await this.api.daemonVersionStatus();
    } catch {
      this.version = null;
    }
  }

  /** Reloads the activity of all sources, newest first. */
  async loadAudit(): Promise<void> {
    const g = await gatherApi(
      this.api,
      this.sources,
      async (a) => (await a.auditTail(200)).slice().reverse(),
      newestFirst((e) => e.timestamp),
    );
    this.audit = g.rows;
    this.auditErrors = g.errors;
    // local problems keep their banner (the page shows hub problems per source)
    this.error = g.errors[LOCAL] ?? null;
  }

  stop(): void {
    clearTimeout(this.unlockTimer);
    clearInterval(this.selfTimer);
    this.unsubs.forEach((u) => u());
    this.unsubs = [];
  }
}

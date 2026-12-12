// Reactive state shared by the windows (Svelte 5 runes), fed by the API layer.
import type { Api, Unsubscribe } from './api';
import type { AuditEvent, ConnState, PendingApproval } from './types';

export class Store {
  conn = $state<ConnState>({ state: 'connecting' });
  pending = $state<PendingApproval[]>([]);
  audit = $state<AuditEvent[]>([]);
  error = $state<string | null>(null);
  private unsubs: Unsubscribe[] = [];

  constructor(private api: Api) {}

  async start(): Promise<void> {
    this.unsubs.push(
      await this.api.onConnection((c) => {
        this.conn = c;
        if (c.state === 'connected') void this.loadAudit();
      }),
      await this.api.onPending((l) => (this.pending = l)),
      await this.api.onEvent((ev) => {
        if (ev.type === 'audit') this.audit = [ev.event, ...this.audit].slice(0, 500);
      }),
    );
    this.conn = await this.api.connection();
    this.pending = await this.api.listPending();
    if (this.conn.state === 'connected') await this.loadAudit();
  }

  async loadAudit(): Promise<void> {
    try {
      this.audit = (await this.api.auditTail(200)).slice().reverse();
    } catch (e) {
      this.error = String(e);
    }
  }

  stop(): void {
    this.unsubs.forEach((u) => u());
    this.unsubs = [];
  }
}

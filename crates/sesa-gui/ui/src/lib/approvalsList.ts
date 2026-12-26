// Presentation and selection logic of the Approvals list: command, review badges, bulk deny.
// Bulk actions only ever deny; approving stays a per-request decision in the approval window.
import { clean } from './format';
import { allFindings, worstSeverity } from './review';
import type { PendingApproval, ReviewFit, ReviewSeverity } from './types';

/** A pending request tagged with the source (this computer or a hub) that holds it. */
export interface SourcedPending extends PendingApproval {
  source: string;
}

/** Stable key of a request across sources (ids are only unique per source). */
export const pendingKey = (p: { source: string; id: string }): string => `${p.source}/${p.id}`;

/** The command a request wants to run, one line; null when the request has none. */
export function pendingCommand(p: PendingApproval): string | null {
  const k = p.kind;
  let c: string | null | undefined = null;
  if (k.type === 'access') c = k.command ?? k.ssh?.command ?? k.helper?.command;
  else if (k.type === 'pick_item' || k.type === 'multi') c = k.command ?? (k.type === 'pick_item' ? k.helper?.command : null);
  else if (k.type === 'capture_command') c = k.command;
  const t = clean(c).trim();
  return t === '' ? null : t;
}

/** The agent's stated reason, or null. */
export function pendingReason(p: PendingApproval): string | null {
  const k = p.kind;
  const r = k.type === 'pairing' ? null : k.reason;
  const t = clean(r).trim();
  return t === '' ? null : t;
}

export interface RiskBadge {
  severity: Exclude<ReviewSeverity, 'info'>;
  label: string;
}

/** `High risk` / `Warning` from the most severe finding; notes alone show no badge. */
export function riskBadge(p: Pick<PendingApproval, 'findings' | 'deep'>): RiskBadge | null {
  const s = worstSeverity(allFindings(p));
  if (s === 'high') return { severity: 'high', label: 'High risk' };
  if (s === 'warn') return { severity: 'warn', label: 'Warning' };
  return null;
}

export interface FitBadge {
  fit: Exclude<ReviewFit, 'match'>;
  label: string;
}

/** Badge when the model review says the command does not (fully) serve the reason; a match shows nothing. */
export function fitBadge(p: Pick<PendingApproval, 'review' | 'deep'>): FitBadge | null {
  const f = p.deep?.fit ?? p.review?.fit;
  if (f === 'mismatch') return { fit: 'mismatch', label: 'Does not fit' };
  if (f === 'partial') return { fit: 'partial', label: 'Partly fits' };
  return null;
}

type AgentRow = { source: string; id?: string; agent_name: string; kind?: { type: string; agent_id?: string } };

/**
 * Identity of the agent behind a row: the agent id (a display name is chosen by the agent and
 * can be claimed by anyone, a pairing even has no agent yet, so it only matches itself).
 */
export function agentKey(r: AgentRow): string {
  const k = r.kind;
  if (k && k.type !== 'pairing' && k.agent_id) return `${r.source}/agent/${k.agent_id}`;
  if (k?.type === 'pairing') return `${r.source}/pairing/${r.id ?? r.agent_name}`;
  return `${r.source}/name/${r.agent_name}`; // rows without kind (tests)
}

/** Requests of the same agent on the same source (the "Deny all from this agent" target). */
export function fromAgent<T extends AgentRow>(rows: T[], like: AgentRow): T[] {
  const key = agentKey(like);
  return rows.filter((r) => agentKey(r) === key);
}

/** Drops keys of requests that are no longer pending (decided elsewhere). */
export function pruneKeys(sel: Set<string>, rows: { source: string; id: string }[]): Set<string> {
  const have = new Set(rows.map(pendingKey));
  const n = new Set([...sel].filter((k) => have.has(k)));
  return n.size === sel.size ? sel : n;
}

/** Confirmation text of a bulk deny; names the count and, for one agent, the agent. */
export function denyMessage(count: number, agent?: string): string {
  const what = `${count} pending request${count === 1 ? '' : 's'}`;
  return agent
    ? `Deny ${what} from ${clean(agent)}? The agent is told that access was denied. This cannot be undone.`
    : `Deny ${what}? The agents are told that access was denied. This cannot be undone.`;
}

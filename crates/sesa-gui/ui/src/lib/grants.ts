// Grants and agents table helpers.
import { bindingText } from './container';
import type { AgentInfo, Grant, GrantHandle } from './types';

/** Targets of a mapping string: `A=username,B=field:x` -> `A, B`. */
export function targets(mapping: string): string {
  return mapping
    .split(',')
    .map((e) => e.split('=')[0].trim())
    .filter(Boolean)
    .join(', ');
}

/** A grant for ssh signatures (field `ssh.sign`, ADR 0012); its pattern is a host pattern. */
export function isSshGrant(mapping: string): boolean {
  return mapping.split(',').some((e) => e.slice(e.indexOf('=') + 1).trim() === 'ssh.sign');
}

/** Account and instance of a `vw://instance/account/...` reference. */
export function accountOf(itemRef: string): { instance: string; account: string } {
  const m = /^vw:\/\/([^/]+)\/([^/]+)\//.exec(itemRef);
  const dec = (s: string) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  };
  return m ? { instance: dec(m[1]), account: dec(m[2]) } : { instance: '', account: '' };
}

export function expiryText(g: Grant): string {
  if (g.once) return 'once';
  return g.expires_at === null ? 'unlimited' : new Date(g.expires_at).toLocaleString();
}

export interface GrantRow {
  /** `local` or the attached hub the grant lives on (package A1b). */
  source: string;
  grant: Grant;
  agent: string;
  item: string;
  account: string;
  instance: string;
  targets: string;
  leaseExpires: string | null;
  /** Remembered approval of capture-only commands (no item, no secret access). */
  exec: boolean;
}

export function grantRows(grants: Grant[], agents: AgentInfo[], source = 'local'): GrantRow[] {
  const byId = new Map(agents.map((a) => [a.id, a]));
  return grants.map((g) => {
    const a = byId.get(g.agent_id);
    return {
      source,
      grant: g,
      agent: a?.display_name ?? g.agent_id.slice(0, 8),
      item: g.kind === 'exec' ? 'Command approval' : g.item.display_name,
      ...(g.kind === 'exec' ? { instance: '', account: '' } : accountOf(g.item.item_ref)),
      targets: g.kind === 'exec' ? '' : isSshGrant(g.mapping) ? 'ssh.sign' : targets(g.mapping),
      leaseExpires: a?.lease_expires_at ?? null,
      exec: g.kind === 'exec',
    };
  });
}

/** Case-insensitive search over agent, item, account, targets, reason and status. */
export function filterGrants(rows: GrantRow[], query: string, onlyActive: boolean): GrantRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (onlyActive && r.grant.status !== 'active') return false;
    if (!q) return true;
    return [r.agent, r.item, r.account, r.instance, r.targets, r.grant.reason, r.grant.status, r.source, commandScope(r.grant) ?? '', bindingText(r.grant.bindings.container)]
      .some((s) => s.toLowerCase().includes(q));
  });
}

/** Agents with the number of their active grants. */
export function grantCounts(grants: Grant[]): Map<string, number> {
  const m = new Map<string, number>();
  for (const g of grants) if (g.status === 'active') m.set(g.agent_id, (m.get(g.agent_id) ?? 0) + 1);
  return m;
}

/** Short label for the narrow Output column (the full text goes into the tooltip). */
export function outputLabel(mode: string): string {
  return mode === 'exit_code_only' ? 'exit' : mode;
}

export interface GrantGroup {
  key: string;
  agent: string;
  item: string;
  rows: GrantRow[];
}

/**
 * Groups rows by agent + item (several grants on one item are adjacent, in order of the first
 * occurrence); the original order is kept inside a group.
 */
export function groupRows(rows: GrantRow[]): GrantGroup[] {
  const groups = new Map<string, GrantGroup>();
  for (const r of rows) {
    const key = `${r.source}\u0000${r.grant.agent_id}\u0000${r.grant.item.item_ref}`;
    let g = groups.get(key);
    if (!g) {
      g = { key, agent: r.agent, item: r.item, rows: [] };
      groups.set(key, g);
    }
    g.rows.push(r);
  }
  return [...groups.values()];
}

/** Longest part of an exact command shown (mirror of `command_scope` in sesa-core). */
const SCOPE_SHOWN_CHARS = 120;

/** The command scope of a grant as shown to a person; `null` = any command. */
export function commandScope(g: { command_pattern: string | null; command_exact?: string | null }): string | null {
  if (g.command_exact == null) return g.command_pattern;
  const chars = [...g.command_exact.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')];
  const shown = chars.length > SCOPE_SHOWN_CHARS ? `${chars.slice(0, SCOPE_SHOWN_CHARS).join('')}\u2026` : chars.join('');
  return `exactly this command (once): ${shown}`;
}

/** One-line description of a grant handle (existing grant offered for "extend"). */
export function handleText(h: GrantHandle): string {
  const exp = h.once ? 'once' : h.expires_at === null ? 'unlimited' : `until ${new Date(h.expires_at).toLocaleString()}`;
  return `${h.targets.join(', ')} · ${commandScope(h) ?? 'any command'} · ${outputLabel(h.output_mode)} · ${exp}`;
}

/** Host binding as text: `local only`, `any host` or `remote: <host>`. */
export function hostLabel(host: string | null | undefined): string {
  return host == null || host === '' ? 'local only' : host === '*' ? 'any host' : `remote: ${host}`;
}

/** Short pill text, empty for the common local-only case. */
export function hostPill(host: string | null | undefined): string {
  return host == null || host === '' ? '' : host === '*' ? 'any host' : `remote: ${host}`;
}

export interface HostOption {
  /** `''` = local only / default, `*` = any host, otherwise a relay host. */
  value: string;
  label: string;
}

/**
 * Choices for the host binding: the grant's bound host (kept), any host, and local only
 * (`create` = new grant: the empty choice means "default of the daemon" instead).
 */
export function hostOptions(orig: string | null | undefined, create: boolean): HostOption[] {
  const out: HostOption[] = [];
  if (orig && orig !== '*') out.push({ value: orig, label: `Bound to host ${orig}` });
  out.push({ value: '*', label: 'Any host (widen)' });
  out.push({ value: '', label: create ? 'Default (like the agent)' : 'Local only' });
  return out;
}

/** The audit caller summary marks remote callers with `[remote: <host>]`. */
export function remoteHostOf(caller: string): string | null {
  const m = /\[remote: ([^\]]*)\]/.exec(caller);
  return m ? m[1] : null;
}

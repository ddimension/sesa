// Grants and agents table helpers.
import type { AgentInfo, Grant } from './types';

/** Targets of a mapping string: `A=username,B=field:x` -> `A, B`. */
export function targets(mapping: string): string {
  return mapping
    .split(',')
    .map((e) => e.split('=')[0].trim())
    .filter(Boolean)
    .join(', ');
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
  grant: Grant;
  agent: string;
  item: string;
  account: string;
  instance: string;
  targets: string;
  leaseExpires: string | null;
}

export function grantRows(grants: Grant[], agents: AgentInfo[]): GrantRow[] {
  const byId = new Map(agents.map((a) => [a.id, a]));
  return grants.map((g) => {
    const a = byId.get(g.agent_id);
    return {
      grant: g,
      agent: a?.display_name ?? g.agent_id.slice(0, 8),
      item: g.item.display_name,
      ...accountOf(g.item.item_ref),
      targets: targets(g.mapping),
      leaseExpires: a?.lease_expires_at ?? null,
    };
  });
}

/** Case-insensitive search over agent, item, account, targets, reason and status. */
export function filterGrants(rows: GrantRow[], query: string, onlyActive: boolean): GrantRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (onlyActive && r.grant.status !== 'active') return false;
    if (!q) return true;
    return [r.agent, r.item, r.account, r.instance, r.targets, r.grant.reason, r.grant.status, r.grant.command_pattern ?? '']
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

<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import { constraintsText } from '../lib/claims';
  import { LOCAL, type Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { ALL, bySource, gather, multiSource, rowKey } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourceErrors from './SourceErrors.svelte';
  import SourcePill from './SourcePill.svelte';
  import { expiryText, filterGrants, grantRows, groupRows, hostLabel, hostPill, outputLabel } from '../lib/grants';
  import { bindingText } from '../lib/container';
  import { onDaemonEvents } from '../lib/live';
  import { findItemByRef, nextPolicy, policyButtonLabel } from '../lib/itemPolicy';
  import { clean, ts } from '../lib/format';
  import type { AgentInfo, Grant, ListedItem, SettingsView } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import GrantCreateDialog from './GrantCreateDialog.svelte';
  import GrantEditDialog from './GrantEditDialog.svelte';
  import SendsSection from './SendsSection.svelte';

  let { api, store, initialQuery = '' }: { api: Api; store: Store; initialQuery?: string } = $props();

  let rows = $state<ReturnType<typeof grantRows>>([]);
  let mirrorOn = $state<boolean | null>(null);
  // svelte-ignore state_referenced_locally
  let query = $state(initialQuery);
  let onlyActive = $state(true);
  let error = $state<string | null>(null);
  let toRevoke = $state<Grant | null>(null);
  let toRevokeSource = $state(LOCAL);
  let editing = $state<string | null>(null);
  // agents by source (the "New grant" dialog offers the agents of the chosen source)
  let agentsOf = $state<Record<string, AgentInfo[]>>({});
  let srcFilter = $state(ALL);
  let createSource = $state(LOCAL);
  let sourceErrors = $state<Record<string, string>>({});
  const showSource = $derived(multiSource(store.sources));
  const apiFor = (s: string) => api.forSource(s);
  const agents = $derived(agentsOf[createSource] ?? []);
  let items = $state<ListedItem[]>([]);
  // `creating`: the "New grant" dialog; `duplicating`: "Duplicate" of that grant id
  let creating = $state(false);
  let duplicating = $state<string | null>(null);
  let collapsed = $state(new Set<string>());
  const dupRow = $derived(rows.find((r) => r.grant.id === duplicating) ?? null);
  const dupAgents = $derived(dupRow ? (agentsOf[dupRow.source] ?? []) : []);
  const editRow = $derived(rows.find((r) => r.grant.id === editing) ?? null);
  // Screenshot harness: `?mock&edit=<grant id>` opens the edit dialog directly.
  const q = new URLSearchParams(location.search);
  if (q.has('mock') && q.get('edit')) editing = q.get('edit');
  if (q.has('mock') && q.has('new')) creating = true;
  if (q.has('mock') && q.get('dup')) duplicating = q.get('dup');
  const shown = $derived(filterGrants(bySource(rows, srcFilter), query, onlyActive));
  const cols = $derived(12 + (showSource ? 1 : 0));
  const groups = $derived(groupRows(shown));
  function toggleGroup(key: string) {
    const n = new Set(collapsed);
    if (n.has(key)) n.delete(key);
    else n.add(key);
    collapsed = n;
  }

  async function load() {
    const byAgents: Record<string, AgentInfo[]> = {};
    const g = await gather(store.sources, async (s) => {
      const a = apiFor(s);
      const [gr, ag] = await Promise.all([a.listGrants(), a.listAgents()]);
      byAgents[s] = ag;
      return grantRows(gr, ag, s);
    });
    rows = g.rows;
    agentsOf = byAgents;
    sourceErrors = g.errors;
    error = null;
    // for the item policy toggle of the group headers (item policy is local only); hidden without it
    items = await api.listItems().catch(() => items);
  }
  void load();
  onMount(() => {
    api.settingsInfo().then((s: SettingsView) => (mirrorOn = s.mirror.enabled)).catch(() => {});
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['grant_changed', 'approval_resolved', 'hub_state'], load).then((u) => (off = u));
    return () => off?.();
  });

  async function saved() {
    editing = null;
    await load();
  }
  async function created() {
    creating = false;
    duplicating = null;
    await load();
  }

  async function revoke() {
    const g = toRevoke;
    toRevoke = null;
    if (!g) return;
    try {
      await apiFor(toRevokeSource).revoke(g.id);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  async function togglePolicy(li: ListedItem) {
    try {
      await api.setItemPolicy(li.item.id, nextPolicy(li));
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  const statusClass = (s: string) => (s === 'active' ? 'ok' : s === 'revoked' ? 'bad' : 'warn');
</script>

<h1>Grants</h1>
<div class="toolbar">
  <input type="search" placeholder="Search agent, item, account, field, reason…" aria-label="Search grants" bind:value={query} />
  <label><input type="checkbox" bind:checked={onlyActive} /> Active only</label>
  <SourceFilter sources={store.sources} bind:value={srcFilter} />
  <button onclick={load}>Refresh</button>
  {#if showSource}<SourceFilter sources={store.sources.filter((s) => s.reachable)} bind:value={createSource} all={false} label="Source of the new grant" />{/if}
  <button class="primary" onclick={() => (creating = true)} disabled={agents.length === 0} title={agents.length === 0 ? 'No agents are paired yet' : ''}>New grant</button>
</div>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
<SourceErrors errors={sourceErrors} />
{#if shown.length === 0}
  <p class="muted">No grants{rows.length > 0 ? ' match the filter' : ''}.</p>
{:else}
  <div class="scroll" style="min-height: 7rem">
  <table class="data fixed" use:resizableColumns={'grants'} style="min-width: {showSource ? 99 : 92}rem">
    <colgroup>
      {#if showSource}<col style="width: 7rem" />{/if}
      <col style="width: 10.5rem" /><col style="width: 14rem" /><col style="width: 8rem" /><col style="width: 15rem" />
      <col style="width: 8rem" /><col style="width: 9rem" /><col style="width: 6.5rem" /><col style="width: 9rem" />
      <col style="width: 3.5rem" /><col style="width: 4rem" /><col style="width: 5.5rem" /><col style="width: 14rem" />
    </colgroup>
    <thead>
      <tr>
        {#if showSource}<th>Source</th>{/if}
        <th>Agent</th><th>Item</th><th>Account</th><th>Targets</th><th>Expires</th><th>Lease expires</th>
        <th>Output</th><th>Command / host</th><th>Uses</th><th>Mirror</th><th>Status</th><th class="act"></th>
      </tr>
    </thead>
    <tbody>
      {#each groups as gr (gr.key)}
        {@const multi = gr.rows.length > 1}
        {#if multi}
          {@const li = gr.rows[0].source === LOCAL ? findItemByRef(items, gr.rows[0].grant.item.item_ref) : undefined}
          <tr class="grouphead">
            <td colspan={cols} class="cut">
              <button class="twisty" aria-expanded={!collapsed.has(gr.key)} aria-label="Toggle {gr.item}" onclick={() => toggleGroup(gr.key)}>{collapsed.has(gr.key) ? '▸' : '▾'}</button>
              <strong>{clean(gr.agent)}</strong> · {clean(gr.item)} <span class="pill">{gr.rows.length} grants</span>
              {#if li?.confirm_always}<span class="pill warn" title="Every use of this item needs a fresh confirmation">confirm every use</span>{/if}
              {#if li}<button type="button" class="small" onclick={() => void togglePolicy(li)} title="Item policy: every use of the item asks for a confirmation">{policyButtonLabel(li)}</button>{/if}
              {#if collapsed.has(gr.key)}<span class="muted">{gr.rows.map((r) => r.grant.command_pattern ?? 'any').join(' | ')}</span>{/if}
            </td>
          </tr>
        {/if}
        {#each multi && collapsed.has(gr.key) ? [] : gr.rows as r (rowKey(r.source, r.grant.id))}
          <tr class="clickable" class:child={multi} onclick={() => (editing = r.grant.id)}>
            {#if showSource}<td><SourcePill source={r.source} /></td>{/if}
            <td class="cut" title="{clean(r.agent)} ({hostLabel(r.grant.bindings.host)})">{multi ? '↳' : clean(r.agent)}{#if hostPill(r.grant.bindings.host)} <span class="pill rem" title="Host binding: {hostLabel(r.grant.bindings.host)}">{r.grant.bindings.host === '*' ? 'any host' : 'remote'}</span>{/if}{#if r.grant.bindings.container} <span class="pill" title="Bound to a container: {clean(bindingText(r.grant.bindings.container))}">container</span>{/if}</td>
            <td class="cut" title="{clean(r.item)}: {clean(r.grant.reason)}">
              {#if multi}
                <span class="mono">{r.grant.command_pattern ?? 'any command'}</span>
                <span class="pill out">{outputLabel(r.grant.output_mode)}</span>
                {#if r.grant.confirm_each_use}<span class="pill warn conf" title="Every use of this grant needs a fresh confirmation">confirm each use</span>{/if}
              {:else if r.exec}<span class="pill exec" title="Remembered approval of capture-only commands: no item, never grants secret access">exec</span> <span class="muted">command only, no secret access</span>
              {:else}{clean(r.item)}{#if r.grant.confirm_each_use} <span class="pill warn conf" title="Every use of this grant needs a fresh confirmation">confirm each use</span>{/if}{/if}
              <div class="muted">{clean(r.grant.reason)}</div>
              {#if (r.grant.bindings.claims?.length ?? 0) > 0}<div class="muted mono" title="Claim constraints: the CI token must match all of them">claims: {clean(constraintsText(r.grant.bindings.claims))}</div>{/if}
            </td>
            <td class="cut" title="{r.account} ({r.instance})">{#if !r.exec}{r.account}<div class="muted">{r.instance}</div>{/if}</td>
            <td class="mono cut" title={r.targets}>{r.targets}</td>
            <td class="cut" title={expiryText(r.grant)}>{expiryText(r.grant)}</td>
            <td class="cut">{r.leaseExpires ? ts(r.leaseExpires) : ''}</td>
            <td>{#if !r.exec}<span class="pill out" title={r.grant.output_mode.replace(/_/g, ' ')}>{outputLabel(r.grant.output_mode)}</span>{/if}</td>
            <td class="mono cut" title={r.grant.command_pattern ?? 'any'}>{r.grant.command_pattern ?? 'any'}</td>
            <td>{r.grant.uses}</td>
            <td title="Per-grant mirror state is not exposed by the daemon yet; this is the global setting.">
              {mirrorOn === null ? '' : mirrorOn ? 'on' : 'off'}
            </td>
            <td><span class="pill {statusClass(r.grant.status)}">{r.grant.status}</span></td>
            <td class="act">
              <button class="small" onclick={(e) => { e.stopPropagation(); editing = r.grant.id; }}>{r.grant.status === 'active' || r.grant.status === 'expired' ? 'Edit' : 'View'}</button>
              {#if !r.exec}<button class="small" onclick={(e) => { e.stopPropagation(); duplicating = r.grant.id; }}>Duplicate</button>{/if}
              {#if r.grant.status === 'active'}
                <button class="small danger" onclick={(e) => { e.stopPropagation(); toRevoke = r.grant; toRevokeSource = r.source; }}>Revoke</button>
              {/if}
            </td>
          </tr>
        {/each}
      {/each}
    </tbody>
  </table>
  </div>
{/if}
<SendsSection {api} />
{#if editRow}
  <GrantEditDialog api={apiFor(editRow.source)} row={editRow} mirrorOn={editRow.source === LOCAL ? mirrorOn : null} onclose={() => (editing = null)} onsaved={saved} />
{/if}
{#if creating && agents.length > 0}
  <GrantCreateDialog api={apiFor(createSource)} {agents} onclose={() => (creating = false)} oncreated={created} />
{/if}
{#if dupRow}
  <GrantCreateDialog api={apiFor(dupRow.source)} agents={dupAgents} source={dupRow} onclose={() => (duplicating = null)} oncreated={created} />
{/if}
{#if toRevoke}
  <ConfirmDialog
    title="Revoke grant"
    message={toRevoke.kind === 'exec'
      ? `Revoke the remembered approval of “${clean(toRevoke.command_pattern ?? 'any command')}”? The agent needs a new approval to run it again.`
      : `Revoke access to “${clean(toRevoke.item.display_name)}”? The agent needs a new approval to use it again.`}
    confirmLabel="Revoke"
    onconfirm={revoke}
    oncancel={() => (toRevoke = null)}
  />
{/if}

<style>
  tr.clickable { cursor: pointer; }
  tr.clickable:hover td { background: var(--hover, rgba(127, 127, 127, .08)); }
  tr.grouphead td { background: var(--panel); border-bottom: 1px solid var(--border); padding: .3rem .5rem; }
  tr.child td:first-child { color: var(--muted); padding-left: 1rem; }
  .twisty { border: 0; background: transparent; padding: 0 .25rem; width: 1.5rem; }
  .pill.exec { font-size: .75rem; padding: 0 .4rem; }
  .pill.out { font-size: .75rem; padding: 0 .4rem; }
  .pill.conf { font-size: .75rem; padding: 0 .4rem; }
  .pill.rem { font-size: .75rem; padding: 0 .4rem; color: var(--danger); }
</style>

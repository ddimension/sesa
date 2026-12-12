<script lang="ts">
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { expiryText, filterGrants, grantRows } from '../lib/grants';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import type { Grant, SettingsView } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api }: { api: Api } = $props();

  let rows = $state<ReturnType<typeof grantRows>>([]);
  let mirrorOn = $state<boolean | null>(null);
  let query = $state('');
  let onlyActive = $state(true);
  let error = $state<string | null>(null);
  let toRevoke = $state<Grant | null>(null);
  const shown = $derived(filterGrants(rows, query, onlyActive));

  async function load() {
    try {
      const [g, a] = await Promise.all([api.listGrants(), api.listAgents()]);
      rows = grantRows(g, a);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }
  void load();
  onMount(() => {
    api.settingsInfo().then((s: SettingsView) => (mirrorOn = s.mirror.enabled)).catch(() => {});
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['grant_changed', 'approval_resolved'], load).then((u) => (off = u));
    return () => off?.();
  });

  async function revoke() {
    const g = toRevoke;
    toRevoke = null;
    if (!g) return;
    try {
      await api.revoke(g.id);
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
  <button onclick={load}>Refresh</button>
</div>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if shown.length === 0}
  <p class="muted">No grants{rows.length > 0 ? ' match the filter' : ''}.</p>
{:else}
  <table class="data">
    <thead>
      <tr>
        <th>Agent</th><th>Item</th><th>Account</th><th>Targets</th><th>Expires</th><th>Lease expires</th>
        <th>Output</th><th>Command</th><th>Uses</th><th>Mirror</th><th>Status</th><th></th>
      </tr>
    </thead>
    <tbody>
      {#each shown as r (r.grant.id)}
        <tr>
          <td>{clean(r.agent)}</td>
          <td>{clean(r.item)}<div class="muted">{clean(r.grant.reason)}</div></td>
          <td>{r.account}<div class="muted">{r.instance}</div></td>
          <td class="mono">{r.targets}</td>
          <td>{expiryText(r.grant)}</td>
          <td>{r.leaseExpires ? ts(r.leaseExpires) : ''}</td>
          <td>{r.grant.output_mode.replace(/_/g, ' ')}</td>
          <td class="mono">{r.grant.command_pattern ?? 'any'}</td>
          <td>{r.grant.uses}</td>
          <td title="Per-grant mirror state is not exposed by the daemon yet; this is the global setting.">
            {mirrorOn === null ? '' : mirrorOn ? 'on' : 'off'}
          </td>
          <td><span class="pill {statusClass(r.grant.status)}">{r.grant.status}</span></td>
          <td>
            {#if r.grant.status === 'active'}
              <button class="small danger" onclick={() => (toRevoke = r.grant)}>Revoke</button>
            {/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
{/if}
{#if toRevoke}
  <ConfirmDialog
    title="Revoke grant"
    message="Revoke access to “{clean(toRevoke.item.display_name)}”? The agent needs a new approval to use it again."
    confirmLabel="Revoke"
    onconfirm={revoke}
    oncancel={() => (toRevoke = null)}
  />
{/if}

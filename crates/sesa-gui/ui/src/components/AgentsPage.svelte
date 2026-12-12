<script lang="ts">
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { MAX_RENEW_SECS, MIN_RENEW_SECS, formatSecs, parseRenew } from '../lib/duration';
  import { grantCounts } from '../lib/grants';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import type { AgentInfo } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api }: { api: Api } = $props();

  const PRESETS = ['5m', '15m', '1h', '4h', '1d', '7d', '30d'];
  let agents = $state<AgentInfo[]>([]);
  let counts = $state(new Map<string, number>());
  let error = $state<string | null>(null);
  let editing = $state<AgentInfo | null>(null);
  let renewText = $state('');
  let toRemove = $state<AgentInfo | null>(null);
  const renewSecs = $derived(parseRenew(renewText));

  async function load() {
    try {
      const [a, g] = await Promise.all([api.listAgents(), api.listGrants()]);
      agents = a;
      counts = grantCounts(g);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }
  void load();
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['grant_changed', 'approval_resolved'], load).then((u) => (off = u));
    return () => off?.();
  });

  function edit(a: AgentInfo) {
    editing = a;
    renewText = formatSecs(a.renew_interval_secs);
  }
  async function saveRenew() {
    if (!editing || renewSecs === null) return;
    const id = editing.id;
    try {
      await api.agentSetRenew(id, renewSecs);
      editing = null;
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  async function remove() {
    const a = toRemove;
    toRemove = null;
    if (!a) return;
    try {
      await api.agentRemove(a.id);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
</script>

<h1>Agents</h1>
<p class="muted">
  Pair a new agent from its machine with <code>sesa pair --name &lt;name&gt;</code>; the request appears under Approvals.
</p>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if agents.length === 0}
  <p class="muted">No agents paired yet.</p>
{:else}
  <div class="scroll">
  <table class="data fixed" style="min-width: 62rem">
    <colgroup>
      <col style="width: 12rem" /><col style="width: 5.5rem" /><col style="width: 5rem" /><col /><col style="width: 6rem" />
      <col style="width: 9rem" /><col style="width: 4rem" /><col style="width: 3.5rem" /><col style="width: 11rem" />
    </colgroup>
    <thead>
      <tr><th>Name</th><th>Id</th><th>Auth</th><th>Project</th><th>Renew interval</th><th>Lease expires</th><th>Last seen</th><th>Grants</th><th class="act"></th></tr>
    </thead>
    <tbody>
      {#each agents as a (a.id)}
        <tr>
          <td class="cut" title={clean(a.display_name)}>{clean(a.display_name)}</td>
          <td class="mono cut" title={a.id}>{a.id.slice(0, 8)}</td>
          <td class="cut">{a.auth || 'unknown'}</td>
          <td class="mono cut" title={a.project ? clean(a.project) : ''}>{a.project ? clean(a.project) : ''}</td>
          <td class="cut">{formatSecs(a.renew_interval_secs)}</td>
          <td class="cut">{ts(a.lease_expires_at)}</td>
          <td class="muted" title="The daemon does not record when an agent was last seen; the lease renews on every contact.">n/a</td>
          <td>{counts.get(a.id) ?? 0}</td>
          <td class="act">
            <button class="small" onclick={() => edit(a)}>Renew interval</button>
            <button class="small danger" onclick={() => (toRemove = a)}>Remove</button>
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
  </div>
{/if}

{#if editing}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label="Renew interval" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && (editing = null)}>
      <h2>Renew interval of {clean(editing.display_name)}</h2>
      <p class="muted">The agent must renew its lease this often (1 minute to 30 days). An expired lease needs an approval.</p>
      <div class="field">
        <label for="renew">Interval (<code>&lt;n&gt;[smhd]</code>)</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="renew" type="text" autofocus bind:value={renewText} aria-invalid={renewSecs === null} />
        {#if renewSecs === null}<span class="err" role="alert">Enter a value between {formatSecs(MIN_RENEW_SECS)} and {formatSecs(MAX_RENEW_SECS)}.</span>{/if}
      </div>
      <div class="toolbar">
        {#each PRESETS as p (p)}<button class="small" onclick={() => (renewText = p)}>{p}</button>{/each}
      </div>
      <div class="actions">
        <button onclick={() => (editing = null)}>Cancel</button>
        <button class="primary" disabled={renewSecs === null} onclick={saveRenew}>Save</button>
      </div>
    </div>
  </div>
{/if}
{#if toRemove}
  <ConfirmDialog
    title="Remove agent"
    message="Remove “{clean(toRemove.display_name)}”? The daemon revokes all its grants ({counts.get(toRemove.id) ?? 0} active) and the agent must be paired again."
    confirmLabel="Remove agent"
    onconfirm={remove}
    oncancel={() => (toRemove = null)}
  />
{/if}

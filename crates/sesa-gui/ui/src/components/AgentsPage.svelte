<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { ALL, bySource, gather, multiSource, type Tagged } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourceErrors from './SourceErrors.svelte';
  import SourcePill from './SourcePill.svelte';
  import { MAX_RENEW_SECS, MIN_RENEW_SECS, formatSecs, parseRenew } from '../lib/duration';
  import { grantCounts, hostLabel, hostPill } from '../lib/grants';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import type { AgentInfo, Grant, RelayTrustLevel, ScopeEntry } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import ScopePicker from './ScopePicker.svelte';

  let { api, store }: { api: Api; store: Store } = $props();
  const apiFor = (s: string) => api.forSource(s);
  type TAgent = Tagged<AgentInfo>;

  const PRESETS = ['5m', '15m', '1h', '4h', '1d', '7d', '30d'];
  let agents = $state<TAgent[]>([]);
  let srcFilter = $state(ALL);
  let sourceErrors = $state<Record<string, string>>({});
  const showSource = $derived(multiSource(store.sources));
  const shown = $derived(bySource(agents, srcFilter));
  let counts = $state(new Map<string, number>());
  let error = $state<string | null>(null);
  let editing = $state<TAgent | null>(null);
  let renewText = $state('');
  let toRemove = $state<TAgent | null>(null);
  let trustFor = $state<TAgent | null>(null);
  const trustLabel = (a: AgentInfo) => (a.relay?.trust ?? 'personal (legacy)');
  async function setTrust(t: RelayTrustLevel) {
    const a = trustFor;
    trustFor = null;
    if (!a) return;
    try {
      await apiFor(a.source).agentSetRelayTrust(a.id, t);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  // per-agent trust override for requests through a relay (ADR 0033)
  let remoteFor = $state<TAgent | null>(null);
  const remoteLabel = (a: AgentInfo) => (a.remote_trust ? `${a.remote_trust} (agent override)` : 'inherit (the relay level applies)');
  async function setRemoteTrust(t: RelayTrustLevel | 'inherit') {
    const a = remoteFor;
    remoteFor = null;
    if (!a) return;
    try {
      await apiFor(a.source).agentSetRemoteTrust(a.id, t);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  const remoteTrustable = (a: AgentInfo) => !a.relay && !a.workload && (!!hostPill(a.bindings.host) || !!a.remote_trust);
  const renewSecs = $derived(parseRenew(renewText));
  // search scope editor (ADR 0011)
  let scopeFor = $state<TAgent | null>(null);
  let scopeEntries = $state<ScopeEntry[]>([]);
  let showHosts = $state(false);
  let restrict = $state(false);
  let scopeBusy = $state(false);
  let scopeError = $state<string | null>(null);

  function editScope(a: TAgent) {
    scopeFor = a;
    scopeEntries = (a.scope ?? []).map((i) => ({ ...i.entry }));
    showHosts = a.show_uri_hosts ?? false;
    restrict = a.restrict_requests ?? false;
    scopeError = null;
  }
  async function saveScope() {
    if (!scopeFor || scopeBusy) return;
    scopeBusy = true;
    scopeError = null;
    try {
      await apiFor(scopeFor.source).agentSetScope(scopeFor.id, $state.snapshot(scopeEntries) as ScopeEntry[], showHosts, restrict);
      scopeFor = null;
      await load();
    } catch (e) {
      scopeError = String(e);
    } finally {
      scopeBusy = false;
    }
  }
  const scopeText = (a: AgentInfo) => {
    const n = a.scope?.length ?? 0;
    return n === 0 ? 'none' : `${n} entr${n === 1 ? 'y' : 'ies'}${a.restrict_requests ? ', warns outside scope' : ''}`;
  };

  async function load() {
    const grants: Grant[] = [];
    const g = await gather(store.sources, async (s) => {
      const a = apiFor(s);
      const [ag, gr] = await Promise.all([a.listAgents(), a.listGrants()]);
      grants.push(...gr);
      return ag;
    });
    agents = g.rows;
    counts = grantCounts(grants);
    sourceErrors = g.errors;
    error = null;
  }
  void load();
  // Screenshot harness: `?mock&scope=<agent index>` opens the scope editor directly.
  if (new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('scope')) {
    const idx = Number(new URLSearchParams(location.search).get('scope')) || 0;
    void load().then(() => agents[idx] && editScope(agents[idx]));
  }
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['grant_changed', 'approval_resolved', 'hub_state'], load).then((u) => (off = u));
    return () => off?.();
  });

  function edit(a: TAgent) {
    editing = a;
    renewText = formatSecs(a.renew_interval_secs);
  }
  async function saveRenew() {
    if (!editing || renewSecs === null) return;
    const id = editing.id;
    try {
      await apiFor(editing.source).agentSetRenew(id, renewSecs);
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
      await apiFor(a.source).agentRemove(a.id);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
</script>

<h1>Agents</h1>
<p class="muted">
  Pair a new agent from its machine with <code>sesa pair --name &lt;name&gt;</code>; the request appears under Approvals.
  A <span class="pill rel">relay</span> record is a remote host that forwards requests of its agents; agents paired through it are bound to that host.
</p>
{#if showSource}<div class="toolbar"><SourceFilter sources={store.sources} bind:value={srcFilter} /></div>{/if}
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
<SourceErrors errors={sourceErrors} />
{#if shown.length === 0}
  <p class="muted">No agents paired yet.</p>
{:else}
  <div class="scroll">
  <table class="data fixed" {@attach resizableColumns('agents')} style="min-width: {showSource ? 85 : 78}rem">
    <colgroup>
      {#if showSource}<col style="width: 7rem" />{/if}
      <col style="width: 12rem" /><col style="width: 5.5rem" /><col style="width: 5rem" /><col /><col style="width: 6rem" />
      <col style="width: 9rem" /><col style="width: 4rem" /><col style="width: 3.5rem" /><col style="width: 8rem" /><col style="width: 22rem" />
    </colgroup>
    <thead>
      <tr>{#if showSource}<th>Source</th>{/if}<th>Name</th><th>Id</th><th>Auth</th><th>Project</th><th>Renew interval</th><th>Lease expires</th><th>Last seen</th><th>Grants</th><th>Search scope</th><th class="act"></th></tr>
    </thead>
    <tbody>
      {#each shown as a (a.source + '/' + a.id)}
        <tr>
          {#if showSource}<td><SourcePill source={a.source} /></td>{/if}
          <td class="cut" title={clean(a.display_name)}>{#if a.workload}<span class="pill rel" title="Workload agent: a CI job proved its identity with an OIDC token of issuer {clean(a.workload.issuer)}; no stored secret, every request needs a fresh token">workload</span> {/if}{#if a.relay}<span class="pill rel" title="Paired relay of a remote host: forwards agent requests, never approves">relay</span> {:else if hostPill(a.bindings.host) && !a.workload}<span class="pill rel" title="Bound to {clean(hostLabel(a.bindings.host))}: only requests coming through that relay host match">{a.bindings.host === '*' ? 'any host' : 'remote'}</span> {/if}{#if a.remote_trust}<span class={['pill rel', { shared: a.remote_trust === 'shared' }]} title="Trust override for requests through a relay: {a.remote_trust} (agent override), the relay's own level is ignored for this agent">{a.remote_trust} (override)</span> {/if}{clean(a.display_name)}</td>
          <td class="mono cut" title={a.id}>{a.id.slice(0, 8)}</td>
          <td class="cut">{a.auth || 'unknown'}</td>
          {#if a.relay}
            <td class="cut" title="Self-reported by the relay: host {clean(a.relay.host)}, user {clean(a.relay.user)}, machine id {clean(a.relay.machine_id)}">{clean(a.relay.user)}@{clean(a.relay.host)} <span class="muted">(self-reported)</span> <span class={['pill rel', { shared: a.relay.trust === 'shared' }]} title="Trust level (set on this laptop): shared = other users of the remote account can use the connection, only once/short grants; personal = the remote account is yours alone">{trustLabel(a)}</span></td>
          {:else if a.workload}
            <td class="cut" title="Issuer {clean(a.workload.issuer)}, identity {clean(a.workload.identity)}">{clean(a.workload.issuer)}: <span class="mono">{clean(a.workload.identity)}</span></td>
          {:else}
            <td class="mono cut" title={a.project ? clean(a.project) : ''}>{a.project ? clean(a.project) : ''}</td>
          {/if}
          <td class="cut">{formatSecs(a.renew_interval_secs)}</td>
          <td class="cut">{ts(a.lease_expires_at)}</td>
          <td class="muted" title="The daemon does not record when an agent was last seen; the lease renews on every contact.">n/a</td>
          <td>{counts.get(a.id) ?? 0}</td>
          <td class="cut" title={scopeText(a)}>{scopeText(a)}</td>
          <td class="act">
            {#if !a.relay}<button class="small" onclick={() => editScope(a)}>Search scope</button>{:else}<button class="small" onclick={() => (trustFor = a)}>Trust level</button>{/if}
            {#if remoteTrustable(a)}<button class="small" onclick={() => (remoteFor = a)}>Remote trust</button>{/if}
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
{#if trustFor}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label="Relay trust level" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && (trustFor = null)}>
      <h2>Trust level of {clean(trustFor.display_name)}</h2>
      <p class="muted">Current: <strong>{trustLabel(trustFor)}</strong>.</p>
      <p><strong>shared</strong>: other users of the remote account can use this connection; requests through it get only <em>once</em> or short grants (15 minutes by default) bound to that host.</p>
      <p><strong>personal</strong>: the remote account is yours alone; grants work as for local agents (bound to the host).</p>
      <div class="actions">
        <button onclick={() => (trustFor = null)}>Cancel</button>
        <button onclick={() => setTrust('shared')}>Shared</button>
        <button class="primary" onclick={() => setTrust('personal')}>Personal</button>
      </div>
    </div>
  </div>
{/if}
{#if remoteFor}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label="Remote trust" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && (remoteFor = null)}>
      <h2>Remote trust of {clean(remoteFor.display_name)}</h2>
      <p class="muted">Current: <strong>{remoteLabel(remoteFor)}</strong>.</p>
      <p>Applies to requests of this agent that arrive through a relay. <strong>inherit</strong>: the trust level of the relay applies. <strong>personal</strong>: treat the agent as a single-user account although the relay is shared; every user of that remote account who can read the agent's token can use its grants. <strong>shared</strong>: limit this agent although the relay is personal.</p>
      <div class="actions">
        <button onclick={() => (remoteFor = null)}>Cancel</button>
        <button onclick={() => setRemoteTrust('inherit')}>Inherit</button>
        <button onclick={() => setRemoteTrust('shared')}>Shared</button>
        <button class="primary" onclick={() => setRemoteTrust('personal')}>Personal</button>
      </div>
    </div>
  </div>
{/if}
{#if scopeFor}
  <div class="overlay" role="presentation">
    <div class="modal wide" role="dialog" aria-modal="true" aria-label="Search scope" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && (scopeFor = null)}>
      <h2>Search scope of {clean(scopeFor.display_name)}</h2>
      <p class="muted">
        What the agent may find with <code>list_items</code> (names, types, field names; never values or notes). Folders and collections include their sub-levels
        (names starting with <code>name/</code>) unless “this level only” is set. Without any entry the agent cannot search; it can still request access without an item.
      </p>
      <ScopePicker api={apiFor(scopeFor.source)} bind:entries={scopeEntries} />
      <div class="switches">
        <label class="check"><input type="checkbox" bind:checked={showHosts} /> Show URI hosts in search results <span class="muted">(host only, never full URIs)</span></label>
        <label class="check"><input type="checkbox" bind:checked={restrict} /> Warn when a request is outside this scope <span class="muted">(the approval shows a prominent warning and can still be approved; the picker lists in-scope items first)</span></label>
      </div>
      {#if scopeError}<p class="banner error" role="alert">{scopeError}</p>{/if}
      <div class="actions">
        <button onclick={() => (scopeFor = null)}>Cancel</button>
        <button class="primary" disabled={scopeBusy} onclick={saveScope}>Save</button>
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

<style>
  .modal.wide { width: min(46rem, 95vw); }
  .switches { display: grid; gap: .3rem; margin-top: .6rem; }
  .pill.rel { font-size: .75rem; padding: 0 .4rem; color: var(--danger); }
  .check { display: flex; gap: .5rem; align-items: baseline; }
</style>

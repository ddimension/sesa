<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  // Status of one attached hub below the local status: state, held configuration change, accounts
  // with unlock / lock (login dialog bound to the hub) and active agents (package A1b).
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import { stateClass, stateHint, stateLabel } from '../lib/hubs';
  import { needsLogin, SESSION_EXPIRED_LABEL, unlockQueue } from '../lib/hints';
  import { agoLabel, durationLabel } from '../lib/status';
  import type { HubTarget, StatusReport } from '../lib/types';
  import HeldConfig from './HeldConfig.svelte';
  import LoginDialog from './LoginDialog.svelte';

  let { api, store, hub }: { api: Api; store: Store; hub: HubTarget } = $props();

  const hubApi = $derived(api.forSource(hub.name));
  let report = $state<StatusReport | null>(null);
  let error = $state<string | null>(null);
  let loginFor = $state<string | null>(null);
  let now = $state(Date.now());

  async function load() {
    if (hub.state !== 'attached') {
      report = null;
      return;
    }
    try {
      report = await hubApi.statusReport('24h');
      error = null;
    } catch (e) {
      error = String(e);
    }
    now = Date.now();
  }
  $effect(() => {
    void hub.state;
    void hub.locked;
    void load();
  });
  onMount(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') void load();
    }, 5000);
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['lock_state_changed', 'hub_state', 'config_pending_changed'], load, 400).then((u) => (off = u));
    return () => {
      clearInterval(timer);
      off?.();
    };
  });

  const held = $derived(store.hubConfigPending[hub.name] ?? null);
  async function decideConfig(hash: string, accept: boolean) {
    try {
      await hubApi.configDecide(hash, accept);
      await store.loadHubConfigPending(hub.name);
    } catch (e) {
      await store.loadHubConfigPending(hub.name);
      throw e;
    }
  }
  async function lockAccount(account: string) {
    try {
      await hubApi.lock(account);
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  // "Unlock all": the same login dialog for one account after the other; cancelling stops the run, nothing is unlocked on its own.
  let queue = $state<string[]>([]);
  const lockedCount = $derived(report ? unlockQueue(report.accounts).length : 0);
  function unlockAll() {
    if (!report) return;
    const q = unlockQueue(report.accounts);
    loginFor = q[0] ?? null;
    queue = q.slice(1);
  }
  function loginClosed() {
    const acc = loginFor;
    loginFor = null;
    void load().then(() => {
      // continue only when the account just handled is unlocked now; a cancel or a failure ends the run
      const now = report?.accounts.find((a) => a.account === acc);
      const done = !!now && !needsLogin(now);
      if (done && queue.length > 0) {
        loginFor = queue[0];
        queue = queue.slice(1);
      } else queue = [];
    });
  }
  // layout harness: `?mock&hublocked` scrolls to the section
  $effect(() => {
    if (store.focusHub === hub.name) {
      document.getElementById(`hub-${hub.name}`)?.scrollIntoView();
      store.focusHub = null;
    }
  });
  const accState = (s: string) => (s === 'unlocked' ? 'ok' : s === 'locked' ? 'warn' : 'bad');
</script>

<section class="card hubsec" id="hub-{hub.name}" aria-label="Hub {clean(hub.name)}">
  <h2>Hub {clean(hub.name)} <span class="pill {stateClass(hub)}">{stateLabel(hub)}</span></h2>
  {#if stateHint(hub, store.hubKey)}<p class="muted">{clean(stateHint(hub, store.hubKey))}</p>{/if}
  {#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
  {#if held}<HeldConfig p={held} where={hub.name} ondecide={decideConfig} />{/if}
  {#if report}
    <dl>
      <dt>Daemon</dt><dd>sesad {clean(report.daemon.version)} <span class="muted">(up {durationLabel(report.daemon.uptime_secs)}, {report.endpoints.pending_approvals} pending, inbox {report.endpoints.inbox})</span></dd>
      {#if report.hub}
        <dt>Mode</dt><dd>{report.hub.desktop ? 'desktop with remote approvers' : 'headless hub'}; approvers: {report.hub.approvers.map((a) => clean(a.name)).join(', ') || 'none'}</dd>
      {/if}
    </dl>
    <h3>Accounts
      {#if lockedCount > 1 && hub.can_unlock}
        <button class="small primary unlockall" disabled={loginFor !== null} onclick={unlockAll}>Unlock all ({lockedCount})</button>
      {/if}
      {#if queue.length > 0}<span class="muted">next: {queue.map(clean).join(', ')}</span>{/if}
    </h3>
    {#if report.accounts.length === 0}
      <p class="muted">No accounts configured on the hub.</p>
    {:else}
      <div class="xscroll"><table class="data fixed" {@attach resizableColumns('hub-status-1')} style="min-width: 30rem">
        <colgroup><col style="width: 22%" /><col /><col style="width: 16%" /><col style="width: 14%" /><col style="width: 12%" /></colgroup>
        <thead><tr><th>Account</th><th>Server</th><th>State</th><th>Last sync</th><th></th></tr></thead>
        <tbody>
          {#each report.accounts as a (a.account)}
            <tr>
              <td class="cut" title={clean(a.account)}>{clean(a.account)}</td>
              <td class="cut mono" title={clean(a.instance_url)}>{clean(a.instance_url)}</td>
              <td class="cut"><span class="pill {a.session_expired ? 'bad' : accState(a.status)}">{a.session_expired ? SESSION_EXPIRED_LABEL : a.status === 'logged_out' ? 'logged out' : a.status}</span></td>
              <td class="cut" title={a.last_sync ? ts(a.last_sync) : ''}>{a.last_sync ? agoLabel(a.last_sync, now) : '-'}</td>
              <td>
                {#if needsLogin(a)}
                  <button class="small primary" disabled={!hub.can_unlock} title={hub.can_unlock ? '' : 'This desktop has no unlock right on the hub (can_unlock)'} onclick={() => (loginFor = a.account)}>{a.session_expired ? 'Sign in' : a.status === 'locked' ? 'Unlock' : 'Log in'}</button>
                {:else}
                  <button class="small" disabled={!hub.can_unlock} title={hub.can_unlock ? '' : 'This desktop has no unlock right on the hub (can_unlock)'} onclick={() => lockAccount(a.account)}>Lock</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {/if}
    <h3>Active agents</h3>
    {#if report.agents.length === 0}
      <p class="muted">No agent with an open connection or an access in the last 15 minutes.</p>
    {:else}
      <div class="xscroll"><table class="data fixed" {@attach resizableColumns('hub-status-2')} style="min-width: 30rem">
        <colgroup><col /><col style="width: 10%" /><col style="width: 24%" /><col style="width: 14%" /></colgroup>
        <thead><tr><th>Agent</th><th>Open</th><th>Last access</th><th>Grants</th></tr></thead>
        <tbody>
          {#each report.agents as a (a.id)}
            <tr>
              <td class="cut" title={clean(a.name)}>{clean(a.name)}</td>
              <td>{a.open_connections}</td>
              <td class="cut" title={a.last_access ? ts(a.last_access) : ''}>{agoLabel(a.last_access, now)}</td>
              <td>{a.active_grants}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {/if}
  {/if}
</section>

{#if loginFor}
  <LoginDialog api={hubApi} account={loginFor} onclose={loginClosed} />
{/if}

<style>
  .hubsec { min-width: 0; }
  .unlockall { margin-left: .5rem; }
  h2 { font-size: 1.05rem; margin: 0 0 .4rem; }
  h3 { font-size: .85rem; margin: .5rem 0 .3rem; color: var(--muted); font-weight: 600; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .2rem .8rem; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; overflow-wrap: anywhere; }
</style>

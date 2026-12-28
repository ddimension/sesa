<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean } from '../lib/format';
  import { guiIsOlder, lockedHubs, restartReason } from '../lib/hints';
  import { bannerText } from '../lib/configGuard';
  import ApprovalsPage from './ApprovalsPage.svelte';
  import ActivityPage from './ActivityPage.svelte';
  import HubsPage from './HubsPage.svelte';
  import StatusPage from './StatusPage.svelte';
  import InboxPage from './InboxPage.svelte';
  import GrantsPage from './GrantsPage.svelte';
  import AgentsPage from './AgentsPage.svelte';
  import HostsPage from './HostsPage.svelte';
  import ItemsPage from './ItemsPage.svelte';
  import ServersPage from './ServersPage.svelte';
  import SettingsPage from './SettingsPage.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  const pages = [
    { id: 'status', label: 'Status' },
    { id: 'approvals', label: 'Approvals' },
    { id: 'hubs', label: 'Hubs' },
    { id: 'inbox', label: 'Inbox' },
    { id: 'grants', label: 'Grants' },
    { id: 'agents', label: 'Agents' },
    { id: 'hosts', label: 'Hosts' },
    { id: 'activity', label: 'Activity' },
    { id: 'items', label: 'Items' },
    { id: 'servers', label: 'Servers & Accounts' },
    { id: 'settings', label: 'Settings' },
  ];
  const q = new URLSearchParams(location.search);
  const initial = q.has('mock') ? q.get('page') : null;
  // svelte-ignore state_referenced_locally
  let page = $state(pages.some((p) => p.id === initial) ? (initial as string) : 'status');
  // Activity filter set by a problem counter of the status page (see lib/status.ts); the mock
  // harness can preset it with `?filter=denied`.
  // svelte-ignore state_referenced_locally
  let activityFilter = $state<string | null>(q.has('mock') ? q.get('filter') : null);
  // Leaving the settings page with unsaved edits asks first (G1).
  let leaveTo = $state<string | null>(null);
  function go(id: string) {
    if (page === 'settings' && id !== 'settings' && store.settingsDirty) leaveTo = id;
    else page = id;
  }
  // Search text the Grants page opens with (set by "Grants" of a host on the Hosts page).
  let grantsQuery = $state('');
  // The query was consumed by the Grants page: leaving it clears the preset, so a later visit
  // through the menu does not start filtered.
  let wasOnGrants = false;
  $effect(() => {
    const on = page === 'grants';
    if (wasOnGrants && !on) grantsQuery = '';
    wasOnGrants = on;
  });
  function openGrants(query: string) {
    grantsQuery = query;
    go('grants');
  }
  function openActivity(filter: string | null) {
    activityFilter = filter;
    go('activity');
  }
  let startError = $state<string | null>(null);

  let restarting = $state(false);
  let restartError = $state<string | null>(null);
  async function restartDaemon() {
    restarting = true;
    restartError = null;
    try {
      await api.restartDaemon();
      await store.loadVersion();
    } catch (e) {
      restartError = String(e);
    } finally {
      restarting = false;
    }
  }

  const guiRestart = $derived(restartReason(!!store.self?.replaced, store.version?.daemon_version, store.version?.gui_version));
  let guiRestarting = $state(false);
  let guiRestartError = $state<string | null>(null);
  async function restartGui() {
    guiRestarting = true;
    guiRestartError = null;
    try {
      await api.appRestart();
    } catch (e) {
      guiRestartError = String(e);
      guiRestarting = false;
    }
  }
  function openHubStatus(name: string) {
    store.focusHub = name;
    go('status');
  }

  async function startDaemon() {
    startError = null;
    try {
      await api.startDaemon();
    } catch (e) {
      startError = String(e);
    }
  }
</script>

<div class="layout">
  <nav aria-label="Pages">
    <h1>sesa</h1>
    <ul>
      {#each pages as p (p.id)}
        <li>
          <button class={['nav', { active: page === p.id }]} aria-current={page === p.id ? 'page' : undefined} onclick={() => go(p.id)}>
            {p.label}
            {#if p.id === 'approvals' && store.pending.length + store.hubPendingCount > 0}
              <span class="badge" aria-label="{store.pending.length + store.hubPendingCount} pending">{store.pending.length + store.hubPendingCount}</span>
            {:else if p.id === 'hubs' && store.hubs.some((h) => h.state !== 'attached' || h.locked)}
              <span class="badge warnb" aria-label="a hub needs attention">!</span>
            {:else if p.id === 'inbox' && store.inbox.length > 0}
              <span class="badge" aria-label="{store.inbox.length} open inbox entries">{store.inbox.length}</span>
            {/if}
          </button>
        </li>
      {/each}
    </ul>
  </nav>
  <main>
    {#if store.conn.state === 'disconnected'}
      <div class="banner warn" role="status">
        <strong>sesad is not running.</strong>
        <span class="muted">{store.conn.error}</span>
        <button onclick={startDaemon}>Start sesad</button>
        {#if startError}<span role="alert">{startError}</span>{/if}
        <div class="muted">Retrying automatically.</div>
      </div>
    {/if}
    {#if guiRestart}
      <div class="banner warn" role="status" aria-label="Restart the GUI">
        <strong>A new version of sesa-gui is installed.</strong>
        {guiRestart}
        <button onclick={restartGui} disabled={guiRestarting}>{guiRestarting ? 'Restarting…' : 'Restart'}</button>
        {#if guiRestartError}<span role="alert">{guiRestartError}</span>{/if}
        <div class="muted">The window closes and opens again; accounts stay unlocked.</div>
      </div>
    {/if}
    {#each lockedHubs(store.hubs) as h (h.name)}
      <div class="banner warn" role="status">
        <strong>{clean(h.name)} is locked.</strong>
        Its accounts need to be unlocked again (screen lock or restart of the hub).
        <button class="small" onclick={() => openHubStatus(h.name)}>Open status</button>
      </div>
    {/each}
    {#if store.conn.state === 'connected' && store.version?.mismatch && !guiIsOlder(store.version.daemon_version, store.version.gui_version)}
      <div class="banner warn" role="status">
        <strong>sesad is outdated.</strong>
        The running daemon is version {store.version.daemon_version ?? 'unknown'}, this GUI is {store.version.gui_version}.
        <button onclick={restartDaemon} disabled={restarting}>{restarting ? 'Restarting…' : 'Restart daemon'}</button>
        {#if restartError}<span role="alert">{restartError}</span>{/if}
        <div class="muted">Restarting locks all accounts: unlock them again afterwards (Servers &amp; Accounts).</div>
      </div>
    {/if}
    {#if store.configPending}
      <div class="banner warn" role="alert">
        <strong>Configuration change waiting for confirmation.</strong>
        {bannerText(store.configPending)}
        <button class="small" onclick={() => go('status')}>Review</button>
      </div>
    {/if}
    {#each Object.keys(store.hubConfigPending) as h (h)}
      <div class="banner warn" role="alert">
        <strong>Configuration change waiting for confirmation on {clean(h)}.</strong>
        {bannerText(store.hubConfigPending[h])}
        <button class="small" onclick={() => go('status')}>Review</button>
      </div>
    {/each}
    {#if store.unlockNeeded}
      <div class="banner warn" role="status">
        <strong>Unlock needed.</strong>
        An ssh client asked for a key of account {clean(store.unlockNeeded.account)}. Unlock it on the Servers &amp; Accounts page.
        <button class="small" onclick={() => go('servers')}>Open</button>
        <button class="small" onclick={() => (store.unlockNeeded = null)}>Dismiss</button>
      </div>
    {/if}
    <div class="page">
    {#if page === 'approvals'}
      <ApprovalsPage {api} {store} />
    {:else if page === 'inbox'}
      <InboxPage {api} {store} />
    {:else if page === 'hubs'}
      <HubsPage {api} {store} />
    {:else if page === 'status'}
      <StatusPage {api} {store} onActivity={openActivity} />
    {:else if page === 'activity'}
      <ActivityPage {store} filter={activityFilter} onClear={() => (activityFilter = null)} />
    {:else if page === 'grants'}
      <GrantsPage {api} {store} initialQuery={grantsQuery} />
    {:else if page === 'agents'}
      <AgentsPage {api} {store} />
    {:else if page === 'hosts'}
      <HostsPage {api} {store} onGrants={openGrants} />
    {:else if page === 'items'}
      <ItemsPage {api} {store} />
    {:else if page === 'servers'}
      <ServersPage {api} />
    {:else if page === 'settings'}
      <SettingsPage {api} {store} onNavigate={go} />
    {/if}
    </div>
  </main>
</div>
{#if leaveTo}
  <ConfirmDialog
    title="Discard unsaved settings?"
    message="The settings page has changes that are not saved. Leaving the page discards them."
    confirmLabel="Discard and leave"
    onconfirm={() => {
      store.settingsDirty = false;
      page = leaveTo ?? page;
      leaveTo = null;
    }}
    oncancel={() => (leaveTo = null)}
  />
{/if}

<style>
  .layout { display: grid; grid-template-columns: 11rem minmax(0, 1fr); height: 100%; overflow: hidden; }
  nav { background: var(--panel); border-right: 1px solid var(--border); padding: .75rem .4rem; overflow-y: auto; min-height: 0; }
  nav h1 { padding: 0 .5rem; }
  ul { list-style: none; margin: 0; padding: 0; }
  button.nav {
    width: 100%; text-align: left; padding: .3rem .5rem; border: 0; border-radius: 6px; background: transparent;
    display: flex; justify-content: space-between; align-items: center;
  }
  button.nav.active { background: var(--bg); font-weight: 600; }
  .badge.warnb { background: var(--warn); }
  .badge { background: var(--danger); color: #fff; border-radius: 999px; padding: 0 .5rem; font-size: .8rem; }
  main { padding: .75rem 1rem; min-width: 0; min-height: 0; overflow: hidden; display: flex; flex-direction: column; }
  main > .banner { flex: none; }
</style>

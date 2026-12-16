<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, ts } from '../lib/format';
  import { stateClass, stateHint, stateLabel } from '../lib/hubs';
  import AttachHubDialog from './AttachHubDialog.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  const q = new URLSearchParams(location.search);
  const mock = q.has('mock');

  // svelte-ignore state_referenced_locally
  let attaching = $state(mock && q.has('attachhub'));
  let detaching = $state<string | null>(null);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  async function detach() {
    const n = detaching;
    detaching = null;
    if (!n) return;
    try {
      await api.hubDetach(n);
      notice = `Hub ${n} detached.`;
    } catch (e) {
      error = String(e);
    } finally {
      await store.loadAll();
    }
  }
</script>

<h1>Hubs</h1>
<div class="toolbar">
  <button class="small primary" onclick={() => (attaching = true)}>Attach hub...</button>
  <span class="muted">An attached hub (for example your office PC) is shown next to this computer on Approvals, Status, Grants, Agents, Activity, Inbox, Items and Settings. This page manages the attachment.</span>
</div>
{#if notice}<p class="banner ok" role="status">{clean(notice)}</p>{/if}
{#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}

<div class="scroll body">
  {#if store.hubs.length === 0}
    <section class="card">
      <h2>No hub attached</h2>
      <p class="muted">The local daemon and its accounts: see the Status page. <b>Attach hub...</b> lets this computer approve, unlock and manage another computer's sesa (the hub) from this window, in parallel with its own.</p>
    </section>
  {/if}
  {#each store.hubs as current (current.name)}
    <section class="card">
      <h2>{clean(current.name)} <span class="pill {stateClass(current)}">{stateLabel(current)}</span>
        {#if (store.hubPending[current.name]?.length ?? 0) > 0}<span class="badge" title="Approvals waiting on this hub">{store.hubPending[current.name].length}</span>{/if}</h2>
      <dl class="kv">
        <dt>ssh</dt><dd class="mono">{current.ssh ? clean(current.ssh) : '(forward managed by you)'}</dd>
        <dt>Approver name</dt><dd class="mono">{clean(current.approver_name)}{current.can_unlock ? '' : ' (no unlock right)'}</dd>
        <dt>Hub id</dt><dd class="mono">{current.hub_id ? clean(current.hub_id) : '(learned at the first connection)'}</dd>
        <dt>Local socket</dt><dd class="mono">{clean(current.socket)}</dd>
        {#if current.since}<dt>Since</dt><dd>{ts(current.since)}</dd>{/if}
        {#if current.last_error}<dt>Last error</dt><dd class="errtext">{clean(current.last_error)}</dd>{/if}
      </dl>
      {#if stateHint(current, store.hubKey)}<p class="banner warn" role="status">{clean(stateHint(current, store.hubKey))}</p>{/if}
      <p class="muted">Accounts, unlock and lock of this hub: Status page.</p>
      <div class="actions">
        <button class="small" onclick={() => (detaching = current.name)}>Detach</button>
      </div>
    </section>
  {/each}
</div>

{#if attaching}
  <AttachHubDialog {api} onclose={() => { attaching = false; void store.loadAll(); }} ondone={() => void store.loadAll()} />
{/if}
{#if detaching}
  <ConfirmDialog title="Detach hub?" message="Detach {detaching}: its ssh block and the attach record are removed. The approver key stays; remove the enrollment on the hub with sesa hub approver remove." confirmLabel="Detach" onconfirm={detach} oncancel={() => (detaching = null)} />
{/if}
<style>
  .badge { background: var(--danger); color: #fff; border-radius: 999px; padding: 0 .4rem; font-size: .75rem; }
  .body { display: grid; gap: .6rem; align-content: start; }
  .kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .15rem .8rem; margin: 0 0 .5rem; }
  .kv dd { margin: 0; overflow-wrap: anywhere; }
  .kv dd.errtext { max-height: 7em; overflow-y: auto; }
  .kv dt { color: var(--muted); }
</style>

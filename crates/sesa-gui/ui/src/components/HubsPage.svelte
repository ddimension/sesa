<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, ts } from '../lib/format';
  import { stateClass, stateHint, stateLabel } from '../lib/hubs';
  import type { StatusReport } from '../lib/types';
  import AttachHubDialog from './AttachHubDialog.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import LoginDialog from './LoginDialog.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  const q = new URLSearchParams(location.search);
  const mock = q.has('mock');

  // Target switcher: `null` is this computer.
  // svelte-ignore state_referenced_locally
  let target = $state<string | null>(mock ? q.get('hub') : null);
  let attaching = $state(mock && q.has('attachhub'));
  let detaching = $state<string | null>(null);
  let unlockFor = $state<string | null>(null);
  let report = $state<StatusReport | null>(null);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  const current = $derived(store.hubs.find((h) => h.name === target) ?? null);

  async function load() {
    if (!current || current.state !== 'attached') {
      report = null;
      return;
    }
    try {
      report = await api.hubStatus(current.name);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }
  $effect(() => {
    void current?.name;
    void current?.state;
    void current?.locked;
    void load();
  });
  $effect(() => {
    if (mock && q.has('unlockhub') && current && !unlockFor) unlockFor = 'vault';
  });

  async function detach() {
    const n = detaching;
    detaching = null;
    if (!n) return;
    try {
      await api.hubDetach(n);
      notice = `Hub ${n} detached.`;
      if (target === n) target = null;
    } catch (e) {
      error = String(e);
    } finally {
      await store.loadHubs();
    }
  }
</script>

<h1>Hubs</h1>
<div class="switch" role="tablist" aria-label="Target">
  <button class="small" role="tab" class:primary={target === null} aria-selected={target === null} onclick={() => (target = null)}>This computer</button>
  {#each store.hubs as h (h.name)}
    <button class="small" role="tab" class:primary={target === h.name} aria-selected={target === h.name} onclick={() => (target = h.name)}>
      {clean(h.name)} <span class="pill {stateClass(h)}">{stateLabel(h)}</span>
      {#if (store.hubPending[h.name]?.length ?? 0) > 0}<span class="badge">{store.hubPending[h.name].length}</span>{/if}
    </button>
  {/each}
  <button class="small" onclick={() => (attaching = true)}>Attach hub...</button>
</div>
{#if notice}<p class="banner ok" role="status">{clean(notice)}</p>{/if}
{#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}

<div class="scroll body">
  {#if current === null}
    <section class="card">
      <h2>This computer</h2>
      <p class="muted">The local daemon and its accounts: see the Status page. {#if store.hubs.length === 0}No hub is attached: <b>Attach hub...</b> lets this computer approve and unlock for a hub.{:else}Choose a hub above to see its state and to unlock it.{/if}</p>
    </section>
  {:else}
    <section class="card">
      <h2>{clean(current.name)} <span class="pill {stateClass(current)}">{stateLabel(current)}</span></h2>
      <dl class="kv">
        <dt>ssh</dt><dd class="mono">{current.ssh ? clean(current.ssh) : '(forward managed by you)'}</dd>
        <dt>Approver name</dt><dd class="mono">{clean(current.approver_name)}{current.can_unlock ? '' : ' (no unlock right)'}</dd>
        <dt>Hub id</dt><dd class="mono">{current.hub_id ? clean(current.hub_id) : '(learned at the first connection)'}</dd>
        <dt>Local socket</dt><dd class="mono">{clean(current.socket)}</dd>
        {#if current.since}<dt>Since</dt><dd>{ts(current.since)}</dd>{/if}
        {#if current.last_error}<dt>Last error</dt><dd class="errtext">{clean(current.last_error)}</dd>{/if}
      </dl>
      {#if stateHint(current, store.hubKey)}<p class="banner warn" role="status">{clean(stateHint(current, store.hubKey))}</p>{/if}
      <div class="actions">
        <button class="small" onclick={() => (detaching = current.name)}>Detach</button>
      </div>
    </section>
    {#if report}
      <section class="card">
        <h2>Accounts on the hub</h2>
        {#if report.accounts.length === 0}
          <p class="muted">No accounts configured on the hub.</p>
        {:else}
          <div class="xscroll"><table class="data fixed" style="min-width: 26rem">
            <thead><tr><th>Account</th><th>State</th><th></th></tr></thead>
            <tbody>
              {#each report.accounts as a (a.account)}
                <tr>
                  <td class="cut" title={clean(a.account)}>{clean(a.account)}</td>
                  <td class="cut"><span class="pill {a.status === 'unlocked' ? 'ok' : 'warn'}">{a.status}</span></td>
                  <td>
                    {#if a.status !== 'unlocked'}
                      <button class="small primary" disabled={!current.can_unlock} title={current.can_unlock ? '' : 'This desktop has no unlock right on the hub'} onclick={() => (unlockFor = a.account)}>Unlock</button>
                    {:else}
                      <button class="small" disabled={!current.can_unlock} onclick={() => api.hubLock(current.name, a.account).then(load)}>Lock</button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table></div>
        {/if}
        {#if report.hub}
          <p class="muted">Gateways: {report.hub.gateways.map((g) => `${clean(g.name)} (${g.state})`).join(', ') || 'none'}. Approvers: {report.hub.approvers.map((a) => clean(a.name)).join(', ') || 'none'}.</p>
        {/if}
      </section>
    {/if}
  {/if}
</div>

{#if attaching}
  <AttachHubDialog {api} onclose={() => { attaching = false; void store.loadHubs(); }} ondone={(n) => { target = n; void store.loadHubs(); }} />
{/if}
{#if detaching}
  <ConfirmDialog title="Detach hub?" message="Detach {detaching}: its ssh block and the attach record are removed. The approver key stays; remove the enrollment on the hub with sesa hub approver remove." confirmLabel="Detach" onconfirm={detach} oncancel={() => (detaching = null)} />
{/if}
{#if unlockFor && current}
  <LoginDialog {api} account={unlockFor} hub={current.name} onclose={() => { unlockFor = null; void load(); }} />
{/if}

<style>
  .switch { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .5rem; }
  .switch .primary .pill { background: var(--bg, #fff); }
  .switch .badge { background: var(--danger); color: #fff; border-radius: 999px; padding: 0 .4rem; font-size: .75rem; }
  .body { display: grid; gap: .6rem; align-content: start; }
  .kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .15rem .8rem; margin: 0 0 .5rem; }
  .kv dd { margin: 0; overflow-wrap: anywhere; }
  .kv dd.errtext { max-height: 7em; overflow-y: auto; }
  .kv dt { color: var(--muted); }
</style>

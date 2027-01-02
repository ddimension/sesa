<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import type { Api } from '../lib/api';
  import { clean, ts } from '../lib/format';
  import { forwardLabel, lastSeenLabel, linkHint, linkLabel, pairingLabel, staleCopyHint, versionLabel, versionSource } from '../lib/remotes';
  import type { RemotesList, RemoteView } from '../lib/types';
  import AddRemoteDialog from './AddRemoteDialog.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api, now, onloaded }: { api: Api; now: number; onloaded?: (ids: string[]) => void } = $props();

  const q = new URLSearchParams(location.search);
  const mock = q.has('mock');

  let data = $state<RemotesList | null>(null);
  let error = $state<string | null>(null);
  // errors of the last action; unlike `error` a reload of the list does not clear them
  let actionError = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let adding = $state(mock && q.has('addremote'));
  let removing = $state<RemoteView | null>(null);
  let removeUninstall = $state(false);

  export async function load() {
    try {
      data = await api.remotesList();
      error = null;
      onloaded?.(data.remotes.map((r) => r.relay_id).filter((x): x is string => !!x));
    } catch (e) {
      error = String(e);
    }
  }

  async function upgrade(r: RemoteView) {
    busy = r.name;
    notice = null;
    actionError = null;
    try {
      await api.remoteUpgrade(r.name);
      notice = `${r.name}: upgraded, relay restarted.`;
    } catch (e) {
      actionError = `Upgrade of ${r.name} failed: ${e}`;
    } finally {
      busy = null;
      void load();
    }
  }

  async function check(r: RemoteView) {
    busy = r.name;
    notice = null;
    actionError = null;
    try {
      await api.remoteCheck(r.name);
    } catch (e) {
      actionError = `Checking ${r.name} failed: ${e}`;
    } finally {
      busy = null;
      void load();
    }
  }

  async function remove() {
    const r = removing;
    if (!r) return;
    removing = null;
    busy = r.name;
    notice = null;
    actionError = null;
    try {
      await api.remoteRemove(r.name, removeUninstall);
      notice = `${r.name} removed${removeUninstall ? ' (remote files deleted)' : ''}.`;
    } catch (e) {
      actionError = `Removing ${r.name} failed: ${e}`;
    } finally {
      busy = null;
      removeUninstall = false;
      void load();
    }
  }

  $effect(() => {
    void load();
    const t = setInterval(() => document.visibilityState === 'visible' && void load(), 5000);
    return () => clearInterval(t);
  });

  $effect(() => {
    if (mock && q.has('removeremote') && data && !removing) removing = data.remotes.find((r) => r.name === q.get('removeremote')) ?? null;
  });
</script>

<section class="card">
  <div class="head">
    <h2>Remote hosts</h2>
    <button class="small primary" onclick={() => (adding = true)}>Add remote…</button>
  </div>
  {#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
  {#if actionError}<p class="banner error" role="alert">{clean(actionError)}</p>{/if}
  {#if notice}<p class="banner warn" role="status">{clean(notice)}</p>{/if}
  {#if !data}
    <p class="muted">Loading…</p>
  {:else if data.remotes.length === 0}
    <p class="muted">No remote host set up. <b>Add remote…</b> installs sesa on a host you reach with ssh and pairs it; or run <span class="mono">sesa remote add &lt;host&gt;</span>.</p>
  {:else}
    <div class="xscroll tbl"><table class="data fixed" {@attach resizableColumns('remotes')} style="min-width: 48rem">
      <colgroup><col style="width: 18%" /><col style="width: 22%" /><col style="width: 14%" /><col style="width: 12%" /><col style="width: 12%" /><col /></colgroup>
      <thead><tr><th>Host</th><th>Version</th><th>Pairing</th><th>Forward</th><th>Last seen</th><th>Actions</th></tr></thead>
      <tbody>
        {#each data.remotes as r (r.name)}
          {const pl = $derived(pairingLabel(r, data.daemon, data.daemon_state))}
          {const fl = $derived(forwardLabel(r))}
          {const ll = $derived(linkLabel(r))}
          {const hint = $derived(linkHint(r))}
          <tr>
            <td class="cut" title="{clean(r.remote_user)}@{clean(r.ssh_host)} (added {ts(r.added_at)})"><b>{clean(r.name)}</b>{#if r.name !== r.ssh_host}<span class="muted"> {clean(r.ssh_host)}</span>{/if}</td>
            <td class="wrap" title="Installed: {versionLabel(r)} ({versionSource(r, ts)}); installable: {data.installable_version ?? 'none found'}">{clean(versionLabel(r))}{#if r.upgrade_available} <span class="pill warn">upgrade available</span>{/if}{#if staleCopyHint(r)}<div class="muted hint">{staleCopyHint(r)}</div>{/if}</td>
            <td class="cut"><span class="pill {pl.cls}">{pl.text}</span></td>
            <td class={ll ? 'wrap' : 'cut'}>
              {#if ll}
                <span class="pill {ll.cls}" title="sesad on this computer holds an ssh link to the host">{ll.text}</span>
                {#if hint}<div class="muted hint">{clean(hint)}</div>{/if}
              {:else}
                <span class="pill {fl.cls}" title="The forward exists while an ssh session to the host is open">{fl.text}</span>
              {/if}
            </td>
            <td class="cut" title={r.last_seen ? ts(r.last_seen) : ''}>{lastSeenLabel(r, now)}</td>
            <td>
              {#if r.managed}
                <span class="muted hint" title="sesa on this host comes from its package manager or runs as a systemd service: update it there (e.g. sudo apt install --only-upgrade sesa)">updated on the host</span>
              {:else}
                <button class="small" disabled={busy !== null || !r.upgrade_available} onclick={() => upgrade(r)} title={r.upgrade_available ? 'Copy the newer static binaries and restart the relay' : 'Already current'}>{busy === r.name ? 'Working…' : 'Upgrade'}</button>
              {/if}
              <button class="small" disabled={busy !== null} onclick={() => check(r)} title="Ask the host over ssh which version it runs">Check</button>
              <button class="small danger" disabled={busy !== null} onclick={() => { removeUninstall = false; removing = r; }}>Remove</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table></div>
    {#if data.daemon_state === 'presence_required'}<p class="muted">Pairing, trust and last seen are unknown: the daemon needs a presence check (<span class="mono">sesa approver unlock</span>).</p>{:else if !data.daemon}<p class="muted">The daemon is not reachable: pairing, trust and last seen are unknown.</p>{/if}
  {/if}
  {#each data?.orphan_relays ?? [] as o (o.relay_id)}
    <p class="muted hint"><span class="mono">{clean(o.user)}@{clean(o.host)}</span>: paired relay without a remote entry (set up by hand, or left over from a removed remote host); if it is not in use, revoke it on the Agents page.</p>
  {/each}
</section>

{#if adding}
  <AddRemoteDialog {api} onclose={() => { adding = false; void load(); }} ondone={(s) => { notice = s; void load(); }} />
{/if}
{#if removing}
  <ConfirmDialog
    title="Remove remote host"
    message="Removes the ssh forward of {removing.name} from the managed ssh config and revokes its relay on this desktop (agents there lose access). Optionally delete sesa from the host as well."
    confirmLabel={removeUninstall ? 'Remove and uninstall' : 'Remove'}
    items={[`${removing.remote_user}@${removing.ssh_host}`]}
    optionLabel="Also delete sesa, its key and the relay config on the host (asks the host over ssh)"
    bind:optionChecked={removeUninstall}
    onconfirm={remove}
    oncancel={() => (removing = null)}
  />
{/if}
<style>
  td.wrap { overflow-wrap: anywhere; }
  .hint { font-size: .8rem; }
  .head { display: flex; justify-content: space-between; align-items: center; gap: .5rem; margin-bottom: .4rem; }
  .head h2 { margin: 0; }
</style>

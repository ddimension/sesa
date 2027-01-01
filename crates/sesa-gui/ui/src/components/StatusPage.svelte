<script lang="ts">
  import { isMacos, isWindows } from '../lib/platform';
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import type { StatusReport, StatusWindow, UnsignedGrant } from '../lib/types';
  import HeldConfig from './HeldConfig.svelte';
  import HubStatusSection from './HubStatusSection.svelte';
  import RemotesSection from './RemotesSection.svelte';
  import SetupCheck from './SetupCheck.svelte';
  import LoginDialog from './LoginDialog.svelte';
  import UpdateBanner from './UpdateBanner.svelte';
  import { needsLogin, SESSION_EXPIRED_LABEL } from '../lib/hints';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import {
    PROBLEM_KEYS, PROBLEM_LABELS, WINDOWS, agoLabel, canReconnect, durationLabel, notificationsClass, notificationsLabel, recoveredNote, sum, syncCounters, syncModeNote, trustLabel,
  } from '../lib/status';

  let { api, store, onActivity }: { api: Api; store: Store; onActivity: (filter: string) => void } = $props();

  // Log in / unlock directly from the status page (same dialog as Servers & Accounts).
  let loginFor = $state<string | null>(null);
  // Rotation of the grant signing key (ADR 0039).
  let rekeyFor = $state<string | null>(null);
  let rekeyNote = $state<string | null>(null);
  async function rekey(account: string) {
    rekeyFor = null;
    try {
      const r = await api.grantsRekey(account, false);
      rekeyNote = r.errors.length > 0 ? r.errors.join('; ') : `New signing key for ${account}: ${r.accounts.map((x) => `${x.resigned} grants signed again`).join(', ')}.`;
    } catch (e) {
      rekeyNote = `Rotation failed: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      void load();
    }
  }

  // Unsigned grants of an upgraded machine: listed, then adopted after the approver confirmed.
  let adoptFor = $state<string | null>(null);
  let adoptRows = $state<UnsignedGrant[]>([]);
  let grantNote = $state<string | null>(null);
  async function reviewAdopt(account: string) {
    try {
      const r = await api.grantsAdopt(account, null);
      adoptRows = r.rows;
      adoptFor = r.rows.length > 0 ? account : null;
      if (r.rows.length === 0) grantNote = `No unsigned grants for ${account}.`;
    } catch (e) {
      grantNote = `Listing failed: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  async function adopt(account: string) {
    // The digests of the listing go back: the daemon refuses a row that changed since.
    const rows = adoptRows.map((r) => ({ id: r.id, digest: r.digest }));
    adoptFor = null;
    try {
      const r = await api.grantsAdopt(account, rows);
      const changed = (r.changed ?? []).length;
      grantNote = r.errors.length > 0 ? r.errors.join('; ') : `${r.adopted} grant(s) of ${account} adopted.${changed > 0 ? ` ${changed} row(s) changed after the listing and were not adopted: review again.` : ''}`;
    } catch (e) {
      grantNote = `Adopting failed: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      void load();
    }
  }
  async function reconnect(account: string) {
    try {
      await api.reconnect(account);
      reconnectError = null;
    } catch (e) {
      reconnectError = `Reconnect failed: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      void load();
    }
  }
  let reconnectError = $state<string | null>(null);
  async function purge(account: string) {
    try {
      const r = await api.grantsPurgeInvalid(account);
      grantNote = `${r.length} invalid grant row(s) of ${account} deleted.`;
    } catch (e) {
      grantNote = `Purge failed: ${e instanceof Error ? e.message : String(e)}`;
    } finally {
      void load();
    }
  }
  const adoptItems = $derived(
    adoptRows.map(
      (r) =>
        `${r.agent} (${r.agent_auth ?? 'unknown'}, agent id ${r.agent_id ?? '?'}, project ${r.agent_project ?? '-'}, created ${r.agent_created ? r.agent_created.slice(0, 10) : '-'}): item "${r.item}" (name from the vault) [${r.fields.join(', ') || 'no fields'}], kind ${r.kind ?? 'secret'}, output ${r.output_mode ?? '-'}, command ${r.command_pattern ?? 'any'}, bindings ${r.bindings ? r.bindings : 'none'}, ${r.expires_at ? 'until ' + r.expires_at : 'unlimited'}${r.once ? ', once' : ''}${r.confirm_each_use ? ', confirm each use' : ''}`,
    ),
  );

  const q = new URLSearchParams(location.search);
  const startWindow = q.has('mock') && WINDOWS.includes(q.get('window') as StatusWindow) ? (q.get('window') as StatusWindow) : '24h';
  // svelte-ignore state_referenced_locally
  let win = $state<StatusWindow>(startWindow);
  let report = $state<StatusReport | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(false);
  let now = $state(Date.now());
  // Relays that belong to a remote set up with `sesa remote add` (listed in the section above).
  let recorded = $state<string[]>([]);
  const otherRelays = $derived(report ? report.relays.filter((r) => !recorded.includes(r.id)) : []);

  // Held configuration change (ADR 0024) of this computer.
  async function decideConfig(hash: string, accept: boolean) {
    try {
      store.configPending = await api.configDecide(hash, accept);
    } catch (e) {
      await store.loadConfigPending();
      throw e;
    } finally {
      void load();
    }
  }
  // layout harness: `?mock&scroll=hub` brings the first hub section into view
  $effect(() => {
    if (store.hubs.length > 0 && new URLSearchParams(location.search).get('scroll') === 'hub') setTimeout(() => document.querySelector('.hubsec')?.scrollIntoView(), 300);
  });
  // layout harness: `?mock&scroll=approver` brings the CLI approver card into view
  $effect(() => {
    if (report && new URLSearchParams(location.search).get('scroll') === 'approver') document.getElementById('cli-approver')?.scrollIntoView();
  });

  async function load() {
    loading = true;
    try {
      report = await api.statusReport(win);
      error = null;
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
      now = Date.now();
    }
  }
  function pick(w: StatusWindow) {
    win = w;
    void load();
  }

  onMount(() => {
    void load();
    // Refresh every 5 s while the window is visible, and on daemon events.
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') void load();
    }, 5000);
    let off: (() => void) | undefined;
    void onDaemonEvents(
      api,
      ['audit', 'lock_state_changed', 'new_approval_request', 'approval_resolved', 'grant_changed', 'inbox_changed', 'config_pending_changed'],
      load,
      400,
    ).then((u) => (off = u));
    return () => {
      clearInterval(timer);
      off?.();
    };
  });

  const stateClass = (s: string) => (s === 'unlocked' ? 'ok' : s === 'locked' ? 'warn' : 'bad');
  const stateLabel = (s: string) => (s === 'logged_out' ? 'logged out' : s);
  const mismatch = $derived(!!store.version?.mismatch);
  const problems = $derived(report ? sum(report.counters.problems) : 0);
</script>

<h1>Status</h1>
<div class="toolbar">
  <div class="seg" role="group" aria-label="Counter window">
    {#each WINDOWS as w (w)}
      <button class={['small', { primary: win === w }]} aria-pressed={win === w} onclick={() => pick(w)}>{w}</button>
    {/each}
  </div>
  <button class="small" onclick={load} disabled={loading}>{loading ? 'Refreshing…' : 'Refresh'}</button>
  {#if report}<span class="muted">Updated {ts(report.generated_at)}; refreshes every 5 s</span>{/if}
</div>
{#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}

<div class="scroll body">
<UpdateBanner {api} />
<SetupCheck {api} {store} />
{#if store.hubs.length > 0}<h2 class="srchead">This computer</h2>{/if}
{#if !report}
  {#if !error}<p class="muted">Loading…</p>{/if}
{:else}
    {#if store.configPending}
      {const p = $derived(store.configPending)}
      <HeldConfig {p} ondecide={decideConfig} />
    {/if}
    {#if report.config?.accept_flag}
      <p class="banner warn" role="alert"><b>Started with <code>--accept-config</code>:</b> the daemon accepted the configuration file without a confirmation of its guarded settings. Restart it normally (<span class="mono">sesa daemon restart</span>) to enable the check again.</p>
    {/if}
    <section class="card">
      <h2>Daemon</h2>
      <dl>
        <dt>Version</dt><dd>sesad {clean(report.daemon.version)} <span class="muted">(protocol {report.daemon.protocol_version})</span></dd>
        <dt>GUI</dt>
        <dd>
          {store.version?.gui_version ?? '?'}
          {#if mismatch}
            <span class="pill warn">differs from the daemon</span>
            <div class="warnline">Restart the daemon to use the installed version: <span class="mono">sesa daemon restart</span> or the <em>Restart daemon</em> button above. Accounts are locked by a restart.</div>
          {:else}
            <span class="pill ok">same version</span>
          {/if}
        </dd>
        <dt>Started</dt><dd>{ts(report.daemon.started_at)} <span class="muted">(up {durationLabel(report.daemon.uptime_secs)})</span></dd>
        <dt>Socket</dt><dd class="mono">{clean(report.daemon.socket)}</dd>
        <dt>Config</dt><dd class="mono">{report.daemon.config_path ? clean(report.daemon.config_path) : '(none)'}</dd>
        <dt>Desktop id</dt><dd class="mono">{clean(report.daemon.desktop_id)}</dd>
      </dl>
    </section>

    <section class="card">
      <h2>Servers &amp; accounts</h2>
      {#if reconnectError}<p class="err">{clean(reconnectError)}</p>{/if}
      {#if report.accounts.length === 0}
        <p class="muted">No accounts configured.</p>
      {:else}
        <div class="xscroll tbl"><table class="data fixed" {@attach resizableColumns('status-1')} style="min-width: 40rem">
          <colgroup><col style="width: 20%" /><col /><col style="width: 10%" /><col style="width: 14%" /><col style="width: 13%" /><col style="width: 15%" /><col style="width: 11%" /></colgroup>
          <thead><tr><th>Account</th><th>Server</th><th>Auth</th><th>State</th><th>Last sync</th><th>Live updates</th><th></th></tr></thead>
          <tbody>
            {#each report.accounts as a (a.account)}
              <tr>
                <td class="cut" title={clean(a.account)}>{clean(a.account)}</td>
                <td class="cut mono" title={clean(a.instance_url)}>{clean(a.instance_url)}</td>
                <td class="cut">{clean(a.auth)}</td>
                <td class="cut" title={a.session_expired ? SESSION_EXPIRED_LABEL : ''}><span class="pill {a.session_expired ? 'bad' : stateClass(a.status)}">{a.session_expired ? SESSION_EXPIRED_LABEL : stateLabel(a.status)}</span>{#if a.status === 'locked' && !a.session_expired && a.quick_unlock?.available} <span class="muted" title="Quick unlock ({a.quick_unlock.method}) is available">quick</span>{/if}</td>
                <td class="cut" title={a.last_sync ? ts(a.last_sync) : ''}>{a.last_sync ? agoLabel(a.last_sync, now) : '-'}</td>
                <td class="cut" title={notificationsLabel(a, now)}><span class="pill {notificationsClass(a)}">{notificationsLabel(a, now)}</span></td>
                <td>{#if needsLogin(a)}<button class="small primary" onclick={() => (loginFor = a.account)}>{a.session_expired ? 'Sign in' : a.status === 'locked' ? 'Unlock' : 'Log in'}</button>{:else if canReconnect(a)}<button class="small" title="Connect the live updates now" onclick={() => reconnect(a.account)}>Reconnect</button>{/if}</td>
              </tr>
              {#if a.status === 'unlocked' && (syncModeNote(a, now) || syncCounters(a))}
                <tr><td colspan="7" class="muted sync-note">
                  {#if syncModeNote(a, now)}<span class="warn-text">{clean(syncModeNote(a, now) ?? '')}.</span>{/if}
                  {#if a.last_revision_check} Revision checked {agoLabel(a.last_revision_check, now)}.{/if}
                  {#if syncCounters(a)} Since unlock: {syncCounters(a)}.{/if}
                </td></tr>
              {/if}
              {#if a.grant_store && (a.grant_store.state === 'unavailable' || a.grant_store.invalid > 0 || (a.grant_store.unexpected_key_items ?? 0) > 0 || (a.grant_store.pending_revocations ?? 0) > 0)}
                <tr><td colspan="7" class="err">
                  Grant store ({clean(a.account)}):
                  {#if a.grant_store.state === 'unavailable'}signing key unavailable, grants are not served. {clean(a.grant_store.detail ?? '')}{/if}
                  {#if a.grant_store.invalid > 0} {a.grant_store.invalid} grant(s) with an invalid signature are not served; approve them again.{/if}
                  {#if (a.grant_store.unexpected_key_items ?? 0) > 0} {a.grant_store.unexpected_key_items} unexpected signing key item(s) in the vault are ignored.{/if}
                  {#if (a.grant_store.pending_revocations ?? 0) > 0} {a.grant_store.pending_revocations} revocation(s) not yet written to the vault (kept locally only until then).{/if}
                  {#if (a.grant_store.unsigned ?? 0) > 0}<button class="small" onclick={() => reviewAdopt(a.account)}>Review {a.grant_store.unsigned} unsigned grant(s)…</button>{/if}
                  {#if a.grant_store.invalid > 0}<button class="small" onclick={() => purge(a.account)}>Delete invalid rows</button>{/if}
                </td></tr>
              {/if}
              {#if a.grant_store?.state === 'ready'}
                <tr><td colspan="7" class="muted sync-note">
                  Grants are signed with key <span class="mono">{clean(a.grant_store.key_id ?? '')}</span>.
                  <button class="small" onclick={() => (rekeyFor = a.account)}>Rotate signing key…</button>
                </td></tr>
              {/if}
              {#if a.last_error}
                <tr><td colspan="7" class="err">Last sync error ({clean(a.account)}): {clean(a.last_error)}</td></tr>
              {:else if recoveredNote(a, now)}
                <tr><td colspan="7" class="muted sync-note">{clean(recoveredNote(a, now) ?? '')}</td></tr>
              {/if}
            {/each}
          </tbody>
        </table></div>
      {/if}
    </section>

    {#if rekeyNote}<p class="muted" role="status">{clean(rekeyNote)}</p>{/if}
    {#if grantNote}<p class="muted" role="status">{clean(grantNote)}</p>{/if}
    <RemotesSection {api} {now} onloaded={(ids) => (recorded = ids)} />

    <section class="card">
      <h2>Other paired relays</h2>
      {#if otherRelays.length === 0}
        <p class="muted">{report.relays.length === 0 ? 'No relay paired.' : 'No other relay: all paired relays belong to the remote hosts above.'} Relays set up by hand (<span class="mono">sesa relay pair</span> on the remote host) are listed here.</p>
      {:else}
        <div class="xscroll tbl"><table class="data fixed" {@attach resizableColumns('status-2')} style="min-width: 40rem">
          <colgroup><col /><col style="width: 14%" /><col style="width: 17%" /><col style="width: 19%" /><col style="width: 17%" /></colgroup>
          <thead><tr><th>Host</th><th>User</th><th>Trust</th><th>Connected</th><th>Last seen</th></tr></thead>
          <tbody>
            {#each otherRelays as r (r.id)}
              <tr>
                <td class="cut" title="{clean(r.host)} (machine {clean(r.machine_id)})">{clean(r.host)}</td>
                <td class="cut">{clean(r.user)}</td>
                <td class="cut"><span class="pill {r.trust === 'shared' ? 'warn' : ''}">{trustLabel(r.trust)}</span></td>
                <td class="cut"><span class="pill {r.connected ? 'ok' : ''}">{r.connected ? `yes (${r.open_connections})` : 'no'}</span></td>
                <td class="cut" title={r.last_seen ? ts(r.last_seen) : ''}>{agoLabel(r.last_seen, now)}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      {/if}
    </section>

    <section class="card">
      <h2>Active agents</h2>
      {#if report.agents.length === 0}
        <p class="muted">No agent with an open connection or an access in the last 15 minutes.</p>
      {:else}
        <div class="xscroll tbl"><table class="data fixed" {@attach resizableColumns('status-3')} style="min-width: 40rem">
          <colgroup><col /><col style="width: 9%" /><col style="width: 19%" /><col style="width: 21%" /><col style="width: 11%" /></colgroup>
          <thead><tr><th>Agent</th><th>Open</th><th>Last access</th><th>Lease</th><th>Grants</th></tr></thead>
          <tbody>
            {#each report.agents as a (a.id)}
              <tr>
                <td class="cut" title={clean(a.name)}>{clean(a.name)}{#if a.relay_host} <span class="pill">remote: {clean(a.relay_host)}</span>{/if}{#if a.container} <span class="pill" title="Container of the last local connection: {clean(a.container)}">container</span> <span class="muted mono">{clean(a.container)}</span>{/if}</td>
                <td>{a.open_connections}</td>
                <td class="cut" title={a.last_access ? ts(a.last_access) : ''}>{agoLabel(a.last_access, now)}</td>
                <td class="cut"><span class="pill {a.lease_active ? 'ok' : 'bad'}" title={ts(a.lease_expires_at)}>{a.lease_active ? 'active' : 'expired'}</span></td>
                <td>{a.active_grants}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      {/if}
    </section>

    <section class="card">
      <h2>Counters <span class="muted">last {report.counters.window}</span></h2>
      <h3>Deliveries</h3>
      <ul class="tiles">
        <li title="Values returned to the caller"><b>{report.counters.deliveries.access}</b><span>access / reveal</span></li>
        <li title="Uses injected into a command (sesa run)"><b>{report.counters.deliveries.run}</b><span>run</span></li>
        <li><b>{report.counters.deliveries.ssh_sign}</b><span>ssh signatures</span></li>
        <li><b>{report.counters.deliveries.credential_helper}</b><span>credential helper</span></li>
        <li title="Reads through the Vault-compatible API (Terraform and other Vault clients)"><b>{report.counters.deliveries.vault_api ?? 0}</b><span>vault api</span></li>
        <li title="Compares with a stored field (match / no match)"><b>{report.counters.deliveries.verify}</b><span>verify</span></li>
        <li><b>{report.counters.deliveries.send}</b><span>sends</span></li>
        <li title="Deliveries that carried an attachment (included in access / run)"><b>{report.counters.deliveries.files}</b><span>files</span></li>
      </ul>
      <h3>Problems {#if problems === 0}<span class="pill ok">none</span>{/if}</h3>
      <ul class="tiles">
        {#each PROBLEM_KEYS as k (k)}
          {const n = $derived(report.counters.problems[k])}
          <li class={{ bad: n > 0 }}>
            {#if n > 0}
              <button class="link" onclick={() => onActivity(k)} title="Show the matching events on the Activity page"><b>{n}</b><span>{PROBLEM_LABELS[k]}</span></button>
            {:else}
              <b>{n}</b><span>{PROBLEM_LABELS[k]}</span>
            {/if}
          </li>
        {/each}
      </ul>
    </section>

    <section class="card">
      <h2>Endpoints</h2>
      <dl>
        <dt>ssh-agent</dt>
        <dd>
          <span class="pill {report.endpoints.ssh_agent.running ? 'ok' : ''}">{report.endpoints.ssh_agent.enabled ? (report.endpoints.ssh_agent.running ? 'listening' : 'enabled, not listening') : 'disabled'}</span>
          {report.endpoints.ssh_agent.identities} {report.endpoints.ssh_agent.identities === 1 ? 'key' : 'keys'}
          <div class="mono muted">{clean(report.endpoints.ssh_agent.socket)}</div>
        </dd>
        {#if report.endpoints.vault_api}
          {const v = $derived(report.endpoints.vault_api)}
          <dt>Vault API</dt>
          <dd>
            <span class="pill {v.running ? 'ok' : ''}">{v.enabled ? (v.running ? 'listening' : 'enabled, not listening') : 'disabled'}</span>
            {v.active_tokens} active {v.active_tokens === 1 ? 'token' : 'tokens'}
            <div class="mono muted">{clean(v.socket)}</div>
            {#if v.tcp}<div class="warnline">TCP listener on {clean(v.tcp)}: any local process can reach it (tokens still need approval).</div>{/if}
          </dd>
        {/if}
        <dt>Credential helpers</dt><dd>{report.endpoints.docker_entries} docker, {report.endpoints.git_entries} git entries in the config <span class="muted">(lookup by URI works without entries)</span></dd>
        <dt>Pending approvals</dt><dd>{report.endpoints.pending_approvals}</dd>
        <dt>Inbox</dt><dd>{report.endpoints.inbox}</dd>
      </dl>
    </section>

    {#if report.approver}
      {const ap = $derived(report.approver)}
      <section class="card" id="cli-approver">
        <h2>CLI approver</h2>
        {#if ap.hello_warning}
          <p class="warnline" role="alert"><b>{isMacos() ? 'Touch ID' : 'Windows Hello'}:</b> {clean(ap.hello_warning)}</p>
        {/if}
        {#if ap.presence_off}
          <p class="warnline" role="alert"><b>Presence check is OFF</b> (<code>[approver] cli_presence = "off"</code>): any process of this user holding <code>approver.key</code> can approve requests. Test and automation mode only.</p>
        {/if}
        <dl>
          <dt>CLI approver</dt>
          <dd><span class="pill {ap.cli_enabled ? '' : 'ok'}">{ap.cli_enabled ? 'enabled' : isWindows() ? 'disabled (default on Windows; only this GUI approves)' : 'disabled (only this GUI approves)'}</span></dd>
          <dt>Sessions</dt>
          <dd>
            {#if ap.sessions.length === 0}
              none open
            {:else}
              {#each ap.sessions as s (s.tty + s.pid)}
                <div>{clean(s.tty)} via {clean(s.method)} (pid {s.pid}), until {ts(s.expires_at)}</div>
              {/each}
            {/if}
          </dd>
        </dl>
      </section>
    {/if}
{/if}
{#each store.hubs as h (h.name)}
  <HubStatusSection {api} {store} hub={h} />
{/each}
</div>

{#if rekeyFor}
  <ConfirmDialog
    title="Rotate the grant signing key?"
    message="A new key is created in your vault and every stored grant of this account is signed again with it. Grants stay valid. Other computers that use this account follow at their next unlock. Grants with an invalid signature are not signed again."
    confirmLabel="Rotate key"
    danger={false}
    onconfirm={() => rekey(rekeyFor ?? '')}
    oncancel={() => (rekeyFor = null)}
  />
{/if}

{#if adoptFor}
  <ConfirmDialog
    title="Adopt these unsigned grants?"
    message="These grants were stored by an older version on this computer and carry no signature, so they are not served. Adopting signs them. Only do this if you recognize every row: anyone who could write the local database could have added them."
    confirmLabel="Adopt"
    danger={false}
    items={adoptItems}
    onconfirm={() => adopt(adoptFor ?? '')}
    oncancel={() => (adoptFor = null)}
  />
{/if}

{#if loginFor}
  <LoginDialog {api} account={loginFor} onclose={() => { loginFor = null; void load(); }} />
{/if}

<style>
  .sync-note { font-size: .85rem; overflow-wrap: anywhere; }
  .warn-text { color: var(--warn); }
  .body { padding: .6rem; display: grid; gap: .6rem; align-content: start; }
  .body section { min-width: 0; }
  h2 { font-size: 1rem; margin: 0 0 .4rem; }
  h2.srchead { font-size: 1.1rem; margin: 0; }
  h3 { font-size: .85rem; margin: .5rem 0 .3rem; color: var(--muted); font-weight: 600; }
  .seg { display: inline-flex; gap: .2rem; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .2rem .8rem; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; overflow-wrap: anywhere; }
  .warnline { color: var(--warn); font-size: .85rem; margin-top: .2rem; }
  .tbl { margin-bottom: 0; }
  .tiles { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(8.5rem, 1fr)); gap: .4rem; }
  .tiles li { border: 1px solid var(--border); border-radius: 8px; padding: .3rem .5rem; display: flex; flex-direction: column; min-width: 0; }
  .tiles li.bad { border-color: var(--danger); }
  .tiles b { font-size: 1.15rem; }
  .tiles span { color: var(--muted); font-size: .8rem; overflow-wrap: anywhere; }
  button.link { all: unset; cursor: pointer; display: flex; flex-direction: column; min-width: 0; }
  button.link b { color: var(--danger); text-decoration: underline; }
  button.link:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
</style>

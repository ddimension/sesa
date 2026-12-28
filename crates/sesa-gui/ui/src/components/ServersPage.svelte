<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { onDaemonEvents } from '../lib/live';
  import type { AccountConfig, AccountStatus, AuthMethod, InstanceConfig, ProbeView, ServersView } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import LoginDialog from './LoginDialog.svelte';
  import { SESSION_EXPIRED_LABEL } from '../lib/hints';

  let { api }: { api: Api } = $props();

  let view = $state<ServersView | null>(null);
  let statuses = $state<AccountStatus[]>([]);
  let error = $state<string | null>(null);
  let note = $state<string | null>(null);
  // Mock harness only: `?login=<account>` opens the login dialog at once (layout screenshots).
  const mockLogin = new URLSearchParams(location.search).has('mock') ? new URLSearchParams(location.search).get('login') : null;
  let loginFor = $state<string | null>(mockLogin);

  async function load() {
    try {
      view = await api.serversList();
      statuses = await api.status().catch(() => []);
    } catch (e) {
      error = String(e);
    }
  }
  void load();
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['lock_state_changed'], load).then((u) => (off = u));
    return () => off?.();
  });

  const statusOf = (id: string) => statuses.find((s) => s.account === id)?.status;
  const expired = (id: string) => !!statuses.find((s) => s.account === id)?.session_expired;
  const label = (s?: string) => (s === 'unlocked' ? 'unlocked' : s === 'locked' ? 'locked' : s === 'logged_out' ? 'logged out' : 'unknown');
  const cls = (s?: string) => (s === 'unlocked' ? 'ok' : s === 'locked' ? 'warn' : 'bad');

  async function run(f: () => Promise<string | void>) {
    error = null;
    try {
      const n = await f();
      if (typeof n === 'string') note = n;
      await load();
      return true;
    } catch (e) {
      error = String(e);
      return false;
    }
  }

  // --- server form ---
  let srv = $state<{ edit: boolean; id: string; url: string; sso: boolean; probe: ProbeView | null; testing: boolean; idTouched: boolean } | null>(null);
  function newServer() {
    srv = { edit: false, id: '', url: '', sso: false, probe: null, testing: false, idTouched: false };
  }
  function editServer(i: InstanceConfig) {
    srv = { edit: true, id: i.id, url: i.url, sso: i.sso, probe: null, testing: false, idTouched: true };
  }
  async function testServer() {
    if (!srv || !srv.url.trim()) return;
    srv.testing = true;
    try {
      const p = await api.serverProbe(srv.url);
      srv.probe = p;
      if (p.probe.sso !== null) srv.sso = p.probe.sso;
      if (!srv.idTouched && !srv.edit) srv.id = p.suggested_id;
    } catch (e) {
      error = String(e);
    } finally {
      if (srv) srv.testing = false;
    }
  }
  async function saveServer() {
    if (!srv) return;
    const s = srv;
    const ok = await run(() => (s.edit ? api.serverEdit(s.id, s.url, s.sso) : api.serverAdd(s.id, s.url, s.sso)));
    if (ok) srv = null;
  }
  let delServer = $state<string | null>(null);

  // --- account form ---
  let acc = $state<{ edit: boolean; id: string; instance: string; email: string; auth: AuthMethod | ''; default: boolean } | null>(null);
  function newAccount() {
    const first = view?.instances[0];
    acc = { edit: false, id: '', instance: first?.id ?? '', email: '', auth: first?.sso ? 'sso' : 'password', default: (view?.accounts.length ?? 0) === 0 };
  }
  function editAccount(a: AccountConfig) {
    acc = { edit: true, id: a.id, instance: a.instance, email: a.email, auth: a.auth ?? '', default: a.default };
  }
  const instSso = (id: string) => view?.instances.find((i) => i.id === id)?.sso ?? false;
  async function saveAccount() {
    if (!acc) return;
    const a = acc;
    const input = { id: a.id, instance: a.instance, email: a.email, auth: a.auth === '' ? null : a.auth, default: a.default };
    const ok = await run(() => (a.edit ? api.accountEdit(input) : api.accountAdd(input)));
    if (ok) acc = null;
  }
  let delAccount = $state<string | null>(null);
  const idOk = (s: string) => /^[A-Za-z0-9_-]+$/.test(s);
</script>

<h1>Servers &amp; Accounts</h1>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if note}<p class="banner warn" role="status">{note}</p>{/if}
{#if view?.error}<p class="banner error" role="alert">Config file problem: {view.error}</p>{/if}

<h2>Servers</h2>
<div class="toolbar"><button class="primary" onclick={newServer}>Add server</button></div>
{#if view && view.instances.length === 0}
  <p class="muted">No servers configured yet.</p>
{:else if view}
  <div class="xscroll"><table class="data fixed" {@attach resizableColumns('servers-instances')} style="min-width: 36rem">
    <colgroup><col style="width: 7rem" /><col /><col style="width: 3.5rem" /><col style="width: 5rem" /><col style="width: 8.5rem" /></colgroup>
    <thead><tr><th>Id</th><th>URL</th><th>SSO</th><th>Accounts</th><th class="act"></th></tr></thead>
    <tbody>
      {#each view.instances as i (i.id)}
        <tr>
          <td class="cut" title={i.id}>{i.id}</td><td class="mono cut" title={i.url}>{i.url}</td><td>{i.sso ? 'yes' : 'no'}</td>
          <td>{view.accounts.filter((a) => a.instance === i.id).length}</td>
          <td class="act">
            <button class="small" onclick={() => editServer(i)}>Edit</button>
            <button class="small danger" onclick={() => (delServer = i.id)}>Remove</button>
          </td>
        </tr>
      {/each}
    </tbody>
  </table></div>
{/if}

<h2 style="margin-top: .75rem">Accounts</h2>
<div class="toolbar"><button class="primary" disabled={!view || view.instances.length === 0} onclick={newAccount}>Add account</button></div>
{#if view && view.accounts.length === 0}
  <p class="muted">No accounts configured yet.</p>
{:else if view}
  <div class="xscroll"><table class="data fixed" {@attach resizableColumns('servers-accounts')} style="min-width: 52rem">
    <colgroup><col style="width: 8rem" /><col style="width: 6rem" /><col /><col style="width: 5rem" /><col style="width: 4.5rem" /><col style="width: 6.5rem" /><col style="width: 12rem" /></colgroup>
    <thead><tr><th>Id</th><th>Server</th><th>Email</th><th>Auth</th><th>Default</th><th>Status</th><th class="act"></th></tr></thead>
    <tbody>
      {#each view.accounts as a (a.id)}
        {const st = $derived(statusOf(a.id))}
        <tr>
          <td class="cut" title={a.id}>{a.id}</td><td class="cut" title={a.instance}>{a.instance}</td><td class="cut" title={a.email}>{a.email}</td><td class="cut">{a.auth ?? (instSso(a.instance) ? 'sso' : 'password')}</td>
          <td>{a.default ? 'yes' : ''}</td>
          <td><span class="pill {expired(a.id) ? 'bad' : cls(st)}">{expired(a.id) ? SESSION_EXPIRED_LABEL : label(st)}</span></td>
          <td class="act">
            {#if st === 'unlocked' && !expired(a.id)}
              <button class="small" onclick={() => run(() => api.lock(a.id))}>Lock</button>
            {:else}
              <button class="small primary" onclick={() => (loginFor = a.id)}>{expired(a.id) ? 'Sign in' : st === 'locked' ? 'Unlock' : 'Log in'}</button>
            {/if}
            <button class="small" onclick={() => editAccount(a)}>Edit</button>
            <button class="small danger" onclick={() => (delAccount = a.id)}>Remove</button>
          </td>
        </tr>
      {/each}
    </tbody>
  </table></div>
{/if}
{#if view}<p class="muted">Config file: <span class="mono">{view.config_file}</span>. Changes are written there and sesad reloads it.</p>{/if}

{#if srv}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label={srv.edit ? 'Edit server' : 'Add server'} tabindex="-1">
      <h2>{srv.edit ? 'Edit server' : 'Add server'}</h2>
      <div class="field">
        <label for="s-url">Server URL</label>
        <div class="toolbar" style="margin: 0">
          <input id="s-url" type="text" style="flex: 1" placeholder="https://vault.example.org" bind:value={srv.url} />
          <button onclick={testServer} disabled={srv.testing || !srv.url.trim()}>{srv.testing ? 'Testing…' : 'Test connection'}</button>
        </div>
      </div>
      {#if srv.probe}
        <p class="banner {srv.probe.probe.reachable ? 'warn' : 'error'}" role="status">
          {#if srv.probe.probe.reachable}
            Reachable{srv.probe.probe.version ? `, version ${srv.probe.probe.version}` : ''}, SSO {srv.probe.probe.sso === null ? 'unknown' : srv.probe.probe.sso ? 'available' : 'not available'}.
          {:else}
            Not reachable: {srv.probe.probe.error ?? 'no answer'}
          {/if}
        </p>
      {/if}
      <div class="field">
        <label for="s-id">Id</label>
        <input id="s-id" type="text" disabled={srv.edit} bind:value={srv.id} oninput={() => srv && (srv.idTouched = true)} />
        {#if srv.id && !idOk(srv.id)}<span class="err">Letters, digits, - and _ only.</span>{/if}
      </div>
      <label><input type="checkbox" bind:checked={srv.sso} /> Server uses SSO</label>
      <div class="actions">
        <button onclick={() => (srv = null)}>Cancel</button>
        <button class="primary" disabled={!srv.url.trim() || !idOk(srv.id)} onclick={saveServer}>Save</button>
      </div>
    </div>
  </div>
{/if}

{#if acc}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label={acc.edit ? 'Edit account' : 'Add account'} tabindex="-1">
      <h2>{acc.edit ? 'Edit account' : 'Add account'}</h2>
      <div class="field">
        <label for="a-id">Id</label>
        <input id="a-id" type="text" disabled={acc.edit} bind:value={acc.id} />
        {#if acc.id && !idOk(acc.id)}<span class="err">Letters, digits, - and _ only.</span>{/if}
      </div>
      <div class="field">
        <label for="a-inst">Server</label>
        <select id="a-inst" bind:value={acc.instance}>
          {#each view?.instances ?? [] as i (i.id)}<option value={i.id}>{i.id}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="a-mail">Email</label>
        <input id="a-mail" type="email" bind:value={acc.email} />
      </div>
      <div class="field">
        <label for="a-auth">Authentication</label>
        <select id="a-auth" bind:value={acc.auth}>
          <option value="password">Master password</option>
          <option value="sso" disabled={!instSso(acc.instance)}>SSO{instSso(acc.instance) ? '' : ' (server has SSO off)'}</option>
        </select>
      </div>
      <label><input type="checkbox" bind:checked={acc.default} /> Default account</label>
      <div class="actions">
        <button onclick={() => (acc = null)}>Cancel</button>
        <button class="primary" disabled={!idOk(acc.id) || !acc.instance || !acc.email.includes('@')} onclick={saveAccount}>Save</button>
      </div>
    </div>
  </div>
{/if}

{#if delServer}
  <ConfirmDialog title="Remove server" message="Remove server “{delServer}” from the config? Remove its accounts first." confirmLabel="Remove"
    onconfirm={() => { const id = delServer!; delServer = null; void run(() => api.serverRemove(id)); }} oncancel={() => (delServer = null)} />
{/if}
{#if delAccount}
  <ConfirmDialog title="Remove account" message="Remove account “{delAccount}” from the config? Grants of its items stay in the daemon until revoked." confirmLabel="Remove"
    onconfirm={() => { const id = delAccount!; delAccount = null; void run(() => api.accountRemove(id)); }} oncancel={() => (delAccount = null)} />
{/if}
{#if loginFor}
  <LoginDialog {api} account={loginFor} onclose={() => { loginFor = null; void load(); }} />
{/if}

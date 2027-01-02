<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { ALL, LOCAL, bySource, dedupeBy, gatherApi, multiSource, rowKey, type Shared } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourceErrors from './SourceErrors.svelte';
  import SourcePill from './SourcePill.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import { onDaemonEventsGated } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import type { HostInfo, RekeyPreview } from '../lib/types';
  import { filterHosts, grantsQueryFor, hostKeysText, hostLastUsed, hostOs } from '../lib/hostList';

  let { api, store, onGrants }: { api: Api; store: Store; onGrants?: (query: string) => void } = $props();
  const apiFor = (s: string) => api.forSource(s);
  type THost = Shared<HostInfo>;

  let hosts = $state<THost[]>([]);
  let srcFilter = $state(ALL);
  let sourceErrors = $state<Record<string, string>>({});
  let error = $state<string | null>(null);
  let note = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let detail = $state<THost | null>(null);
  let toForget = $state<THost | null>(null);
  let rekey = $state<{ host: THost; preview: RekeyPreview } | null>(null);
  const showSource = $derived(multiSource(store.sources));
  // Screenshot harness (mock only): `&search=<text>` prefills the search box, `&hostdetail` opens the details of the first host,
  // `&rekeydlg` opens the rekey confirmation of web1 (together with `&rekey`).
  const mq = new URLSearchParams(location.search);
  const mock = mq.has('mock');
  let query = $state(mock ? (mq.get('search') ?? '') : '');
  let preDone = false;
  const bySrc = $derived(bySource(hosts, srcFilter));
  const shown = $derived(filterHosts(bySrc, query));
  $effect(() => {
    if (!mock || preDone || hosts.length === 0) return;
    preDone = true;
    if (mq.has('hostdetail')) detail = hosts[0];
    if (mq.has('rekeydlg')) void startRekey(hosts[0]);
  });

  /** What the actions send to the daemon: unambiguous even when two entries share a name. */
  const dest = (h: HostInfo) => `${h.hostname}:${h.port}`;
  const target = (h: HostInfo) => (h.port === 22 ? h.hostname : dest(h));
  const keyLabel = (h: HostInfo) => {
    const parts = [
      h.key_item ? clean(h.key_item) : h.local_agent ? 'local ssh-agent' : '',
      h.password_item ? `password: ${clean(h.password_item)}` : '',
      ...(h.su_items ?? []).map((s) => `su ${clean(s.user)}: ${clean(s.item)}`),
    ].filter(Boolean);
    return parts.length ? parts.join(' + ') : '-';
  };

  async function load() {
    const g = await gatherApi(api, store.sources, (a) => a.hostsList());
    // The inventory lives in the vault: the same account on this computer and on a hub lists the same hosts.
    hosts = dedupeBy(g.rows, (r) => `${r.account ?? ''}/${r.item_id ?? dest(r)}`).sort((a, b) => a.name.localeCompare(b.name));
    sourceErrors = g.errors;
    error = null;
    if (detail) {
      const d = detail;
      detail = hosts.find((h) => h.source === d.source && h.item_id === d.item_id) ?? null;
    }
  }
  void load();
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEventsGated(api, ['security_notice', 'hub_state'], load).then((u) => (off = u));
    return () => off?.();
  });

  async function run(h: THost, what: string, f: () => Promise<void>) {
    busy = `${h.source}/${dest(h)}`;
    error = null;
    note = null;
    try {
      await f();
      note = `${what} ${clean(h.name)}`;
      await load();
    } catch (e) {
      error = String(e);
    } finally {
      busy = null;
    }
  }
  const forget = () => {
    const h = toForget;
    toForget = null;
    if (h) void run(h, 'Forgot', () => apiFor(h.source).hostForget(dest(h)));
  };
  async function startRekey(h: THost) {
    busy = `${h.source}/${dest(h)}`;
    error = null;
    note = null;
    try {
      const preview = await apiFor(h.source).hostRekeyPreview(dest(h));
      if (preview.old.map((k) => k.fingerprint).join() === preview.new.map((k) => k.fingerprint).join()) note = `The host keys of ${clean(h.name)} are unchanged.`;
      else rekey = { host: h, preview };
    } catch (e) {
      error = String(e);
    } finally {
      busy = null;
    }
  }
  function confirmRekey() {
    const r = rekey;
    rekey = null;
    if (r)
      void run(r.host, 'Replaced the host keys of', () =>
        apiFor(r.host.source).hostRekey(
          dest(r.host),
          r.preview.new.map((k) => k.fingerprint),
        ),
      );
  }
  const probe = (h: THost) => run(h, 'Collected the facts of', () => apiFor(LOCAL).hostProbe(dest(h)));
</script>

<h1>Hosts</h1>
<p class="muted">
  Hosts that agents reached with <code>ssh_exec</code>. The inventory is kept in your vault (folder <code>sesa hosts</code>), so all your machines share it.
  A host is added only after you approved its first contact (host key fingerprint in the approval); a changed host key blocks the host until you rekey it.
</p>
<div class="toolbar">
  <input type="search" placeholder="Search name, destination, user, system…" aria-label="Search hosts" bind:value={query} />
  {#if showSource}<SourceFilter sources={store.sources} bind:value={srcFilter} />{/if}
  {#if hosts.length > 0}<span class="muted">{shown.length} of {hosts.length}</span>{/if}
</div>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if note}<p class="banner ok" role="status">{note}</p>{/if}
<SourceErrors errors={sourceErrors} />
{#if hosts.length > 0 && shown.length === 0}
  <p class="muted">No host matches the search.</p>
{:else if shown.length === 0}
  <p class="muted">No hosts yet: the first <code>ssh_exec</code> of an agent to a host asks for the approval and adds it.</p>
{:else}
  <div class="scroll">
    <table class="data fixed" {@attach resizableColumns('hosts')} style="min-width: {showSource ? 57 : 50}rem">
      <colgroup>
        {#if showSource}<col style="width: 7rem" />{/if}
        <col style="width: 7rem" /><col style="width: 9rem" /><col style="width: 4.5rem" /><col style="width: 8rem" /><col /><col style="width: 5.5rem" /><col style="width: 12.5rem" />
      </colgroup>
      <thead>
        <tr>{#if showSource}<th>Source</th>{/if}<th>Name</th><th>Destination</th><th>User</th><th>Login</th><th>System</th><th>Last used</th><th class="act"></th></tr>
      </thead>
      <tbody>
        {#each shown as h (rowKey(h.source, `${h.account ?? ''}/${h.item_id ?? dest(h)}`))}
          {const b = $derived(busy === `${h.source}/${dest(h)}`)}
          <tr>
            {#if showSource}<td><SourcePill source={h.source} />{#if h.alsoIn.length}<div class="muted" title="The same host is also listed by {h.alsoIn.join(', ')}">+{h.alsoIn.join(', ')}</div>{/if}</td>{/if}
            <td class="cut" title={clean(h.name)}>{clean(h.name)}</td>
            <td class="mono cut" title="{clean(h.hostname)}:{h.port}">{clean(target(h))}</td>
            <td class="cut" title={clean(h.user)}>{clean(h.user) || '-'}</td>
            <td class="cut" title={h.key_fingerprint ? `${keyLabel(h)} (${h.key_fingerprint})` : keyLabel(h)}>{keyLabel(h)}</td>
            <td class="cut" title={h.facts_error ? `Facts could not be collected: ${clean(h.facts_error)}` : clean(h.facts?.uname)}>{hostOs(h)}</td>
            <td class="cut" title={h.last_seen ? `${ts(h.last_seen.at)} by ${clean(h.last_seen.agent)} on ${clean(h.last_seen.machine)}` : ''}>{hostLastUsed(h)}</td>
            <td class="act">
              <button class="small" onclick={() => (detail = h)}>Details</button>
              <button class="small" disabled={b || h.source !== LOCAL} title={h.source !== LOCAL ? 'The probe runs ssh on this computer; open the host from the local source' : 'Collect the system facts again (read-only ssh run with the remembered key)'} onclick={() => probe(h)}>Probe</button>
              <button class="small subtle" disabled={b} onclick={() => (toForget = h)}>Forget…</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if detail}
  <div class="overlay" role="presentation">
    <div class="modal wide" role="dialog" aria-modal="true" aria-label="Host details" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && (detail = null)}>
      <h2>{clean(detail.name)}</h2>
      <dl class="facts">
        <dt>Destination</dt><dd class="mono">{clean(detail.hostname)}:{detail.port}</dd>
        <dt>User</dt><dd>{clean(detail.user) || '-'}</dd>
        <dt>Host keys</dt><dd class="mono keys">{hostKeysText(detail)}</dd>
        <dt>Login</dt><dd>{keyLabel(detail)}{#if detail.key_fingerprint} <span class="mono muted">({detail.key_fingerprint})</span>{/if}</dd>
        {#if detail.first_seen}<dt>First seen</dt><dd>{ts(detail.first_seen.at)} by {clean(detail.first_seen.agent)} on {clean(detail.first_seen.machine)}</dd>{/if}
        {#if detail.last_seen}<dt>Last used</dt><dd>{ts(detail.last_seen.at)} by {clean(detail.last_seen.agent)} on {clean(detail.last_seen.machine)}</dd>{/if}
        {#if detail.facts}
          <dt>System</dt><dd>{clean(detail.facts.os_pretty_name) || '-'}</dd>
          <dt>OS id / version</dt><dd>{clean(detail.facts.os_id) || '-'} {clean(detail.facts.os_version_id)}</dd>
          <dt>Kernel</dt><dd>{clean(detail.facts.uname) || '-'}</dd>
          <dt>Remote name</dt><dd>{clean(detail.facts.hostname) || '-'}</dd>
          {#if detail.facts.collected_at}<dt>Facts from</dt><dd>{ts(detail.facts.collected_at)}</dd>{/if}
        {/if}
        {#if detail.facts_error}<dt>Facts error</dt><dd class="err">{clean(detail.facts_error)}</dd>{/if}
        {#if detail.account}<dt>Inventory</dt><dd class="muted">vault account {clean(detail.account)}, folder <code>sesa hosts</code></dd>{/if}
      </dl>
      <p class="muted">
        A changed host key blocks the host until you replace the stored keys. Use Rekey only after a deliberate change (reinstalled or re-keyed host); sesa shows the old and the offered fingerprints first.
      </p>
      <div class="actions">
        <!-- `d` follows `detail`: take the host before `detail = null` -->
        {#if detail}{const d = $derived(detail)}<button disabled={busy !== null} title="Re-scan the host and accept its new keys after a deliberate change" onclick={() => { const h = d; detail = null; void startRekey(h); }}>Rekey…</button>{/if}
        {#if detail && onGrants}{const d = $derived(detail)}<button title="Show the grants that mention {clean(grantsQueryFor(d))}" onclick={() => { const h = d; detail = null; onGrants(grantsQueryFor(h)); }}>Grants</button>{/if}
        <button onclick={() => (detail = null)}>Close</button>
      </div>
    </div>
  </div>
{/if}
{#if rekey}
  <ConfirmDialog
    title="Replace host keys of {clean(rekey.host.name)}?"
    message="The host offers other keys than the ones stored. Replace them only if the change is expected (reinstalled or re-keyed host); otherwise someone may be impersonating the host. Stored keys and offered keys:"
    items={[...rekey.preview.old.map((k) => `stored: ${k.key_type} ${k.fingerprint}`), ...rekey.preview.new.map((k) => `offered: ${k.key_type} ${k.fingerprint}`)]}
    confirmLabel="Replace host keys"
    onconfirm={confirmRekey}
    oncancel={() => (rekey = null)}
  />
{/if}
{#if toForget}
  <ConfirmDialog
    title="Forget host"
    message="Remove “{clean(toForget.name)}” from the inventory? The next ssh_exec to it is a first contact again and needs a new approval."
    confirmLabel="Forget host"
    onconfirm={forget}
    oncancel={() => (toForget = null)}
  />
{/if}

<style>
  .toolbar input[type='search'] { min-width: 17rem; max-width: 20rem; }
  .modal.wide { width: min(48rem, 95vw); }
  .facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .25rem .9rem; margin: .4rem 0; }
  .facts dt { color: var(--muted); }
  .facts dd { margin: 0; overflow-wrap: anywhere; }
  .keys { white-space: pre-wrap; }
  .banner.ok { background: var(--panel); border: 1px solid var(--border); padding: .4rem .6rem; border-radius: 4px; }
</style>

<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { LOCAL } from '../lib/api';
  import { ALL, bySource, gather, multiSource, pillLabel } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourcePill from './SourcePill.svelte';
  import { clean, relativeTime, ts } from '../lib/format';
  import {
    NO_FILTERS,
    applyFilters,
    bulkSummary,
    entryIds,
    entryName,
    filterChoices,
    filtersActive,
    groupByProject,
    originInfo,
    projectLabel,
    pruneSelection,
    runSequential,
    selectionState,
    selectorLabel,
    attachmentInfo,
    setIds,
    toggleId,
    type InboxFilters,
  } from '../lib/inbox';
  import type { AgentInfo, InboxEntry } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import BulkPlaceDialog from './BulkPlaceDialog.svelte';
  import PlaceDialog from './PlaceDialog.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  let agents = $state<AgentInfo[]>([]);
  // Screenshot harness (mock only): `&search=<text>` prefills the search box.
  let query = $state(new URLSearchParams(location.search).has('mock') ? (new URLSearchParams(location.search).get('search') ?? '') : '');
  let filters = $state<InboxFilters>({ ...NO_FILTERS });
  let grouped = $state(true);
  let collapsed = $state(new Set<string>());
  let selected = $state(new Set<string>());
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let placing = $state<string | null>(null);
  let toDiscard = $state<InboxEntry | null>(null);
  let bulk = $state<'place' | 'discard' | null>(null);
  // Entries of this computer and the attached hubs share one list; actions go to the entry's source.
  let srcFilter = $state(ALL);
  const showSource = $derived(multiSource(store.sources));
  const apiFor = (s: string) => api.forSource(s);
  const srcById = $derived(new Map(store.inbox.map((e) => [e.secret.secret_id, e.source])));
  const srcOf = (e: InboxEntry) => srcById.get(e.secret.secret_id) ?? LOCAL;
  const alsoOf = (e: InboxEntry) => store.inbox.find((x) => x.secret.secret_id === e.secret.secret_id)?.alsoIn ?? [];
  const entries = $derived(bySource(store.inbox, srcFilter));
  const project = (e: InboxEntry) => agents.find((a) => a.id === e.agent_id)?.project ?? null;
  const shown = $derived(applyFilters(entries, query, filters, project));
  const groups = $derived(groupByProject(shown, project));
  const choices = $derived(filterChoices(entries, project));
  const shownIds = $derived(entryIds(shown));
  const shownState = $derived(selectionState(shownIds, selected));
  const chosen = $derived(store.inbox.filter((e) => selected.has(e.secret.secret_id)));
  const hidden = $derived(chosen.filter((e) => !shownIds.includes(e.secret.secret_id)).length);
  const placeEntry = $derived(store.inbox.find((x) => x.secret.secret_id === placing) ?? null);
  const chosenSources = $derived([...new Set(chosen.map(srcOf))]);
  function bulkPlace() {
    if (chosenSources.length > 1) {
      notice = 'Place entries of one source at a time: the folders and collections differ per source. Select entries of this computer or of one hub.';
      return;
    }
    bulk = 'place';
  }

  // Entries placed or discarded elsewhere leave the selection.
  $effect(() => {
    const p = pruneSelection(selected, store.inbox);
    if (p !== selected) selected = p;
  });

  // Screenshot harness: `?mock&place=<n>` opens the place dialog of the n-th entry;
  // `&sel=1,2,4` selects entries and `&bulk=place|discard` opens the bulk dialog.
  const q = new URLSearchParams(location.search);
  const pre = q.has('mock') ? Number(q.get('place')) : NaN;
  const preSel = q.has('mock') ? (q.get('sel') ?? '').split(',').map(Number).filter((n) => n > 0) : [];
  const preBulk = q.has('mock') ? q.get('bulk') : null;
  let preDone = false;
  $effect(() => {
    if (!Number.isNaN(pre) && placing === null && store.inbox[pre - 1]) placing = store.inbox[pre - 1].secret.secret_id;
    if (!preDone && preSel.length > 0 && store.inbox.length > 0) {
      preDone = true;
      selected = new Set(preSel.map((n) => store.inbox[n - 1]?.secret.secret_id).filter((x): x is string => !!x));
      if (preBulk === 'place' || preBulk === 'discard') bulk = preBulk;
    }
  });

  onMount(() => {
    void store.loadInbox();
    void loadAgents();
  });

  async function loadAgents() {
    agents = (await gather(store.sources, (s) => apiFor(s).listAgents())).rows;
  }
  $effect(() => {
    void store.sources.length;
    void loadAgents();
  });

  function created(e: InboxEntry): string {
    const [t] = (e.secret.created ?? '').split(' by ');
    return t ? ts(t) : '';
  }
  function createdAgo(e: InboxEntry): string {
    const [t] = (e.secret.created ?? '').split(' by ');
    return t ? relativeTime(t) : '';
  }
  async function done(notes: string[] = []) {
    placing = null;
    if (notes.length > 0) notice = notes.join('\n');
    await store.loadInbox();
  }
  async function bulkDone(failed: string[]) {
    bulk = null;
    selected = new Set(failed);
    await store.loadInbox();
  }
  async function bulkDiscard() {
    bulk = null;
    const todo = chosen.map((e) => ({ id: e.secret.secret_id, name: entryName(e) }));
    const out = await runSequential(todo, (id) => apiFor(srcById.get(id) ?? LOCAL).inboxDiscard(id));
    const bad = out.filter((o) => !o.ok);
    selected = new Set(bad.map((o) => o.id));
    notice = bulkSummary(out, 'discarded') + (bad.length ? ` (${[...new Set(bad.map((o) => o.error))].join('; ')})` : '');
    await store.loadInbox();
  }
  function toggleGroup(key: string) {
    collapsed = toggleId(collapsed, key);
  }
  async function discard() {
    const e = toDiscard;
    toDiscard = null;
    if (!e) return;
    try {
      await apiFor(srcOf(e)).inboxDiscard(e.secret.secret_id);
      error = null;
      await store.loadInbox();
    } catch (x) {
      error = String(x);
    }
  }
</script>

<h1>Inbox</h1>
<p class="muted">
  Secrets that agents created (generated by sesa, captured from command output or supplied by the agent) wait here until you decide where they live. The agent can already use them; placing moves them into the vault, discarding deletes them.
</p>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if store.inboxError}
  <p class="banner warn" role="alert">
    Could not load the inbox: {store.inboxError}
    <button class="small" onclick={() => store.loadInbox()}>Retry</button>
  </p>
{/if}
{#if store.inbox.length === 0 && !store.inboxError}
  <div class="card empty">
    <strong>The inbox is empty.</strong>
    <p class="muted">
      When an agent creates a secret (<code>sesa secret new</code> or the MCP tool <code>create_secret</code>), it appears here with the agent's proposal: a new item to place in an account, organization, collections and folder, or a value for a field of an existing item. Nothing is written to a shared organization without your decision.
    </p>
  </div>
{:else}
  <div class="toolbar">
    <input type="search" placeholder="Search agent, purpose, item, origin…" aria-label="Search inbox" bind:value={query} />
    <SourceFilter sources={store.sources} bind:value={srcFilter} />
    <select aria-label="Filter by agent" bind:value={filters.agent}>
      <option value="">All agents</option>
      {#each choices.agents as a (a)}<option value={a}>{clean(a)}</option>{/each}
    </select>
    <select aria-label="Filter by project" bind:value={filters.project}>
      <option value="">All projects</option>
      {#each choices.projects as p (p)}<option value={p}>{p === '(no project)' ? p : projectLabel(p)}</option>{/each}
    </select>
    <select aria-label="Filter by origin" bind:value={filters.origin}>
      <option value="">All origins</option>
      {#each choices.origins as o (o)}<option value={o}>{originInfo(o === 'unknown' ? null : (o as never)).label}</option>{/each}
    </select>
    <select aria-label="Filter by kind" bind:value={filters.kind}>
      <option value="">New and existing</option>
      <option value="new">New items</option>
      <option value="existing">Existing items</option>
    </select>
    {#if filtersActive(filters) || query}
      <button class="small" onclick={() => { filters = { ...NO_FILTERS }; query = ''; }}>Clear filters</button>
    {/if}
    <label class="check"><input type="checkbox" bind:checked={grouped} /> Group by project</label>
    <span class="muted">{shown.length} of {entries.length}</span>
  </div>
  <div class={['selbar', { active: chosen.length > 0 }]} role="region" aria-label="Selection">
    <button class="small" onclick={() => (selected = setIds(selected, shownIds, true))} disabled={shown.length === 0}>Select all filtered ({shown.length})</button>
    <button class="small" onclick={() => (selected = new Set(entryIds(store.inbox)))}>Select all ({store.inbox.length})</button>
    {#if chosen.length > 0}
      <strong class="count">{chosen.length} selected{#if hidden > 0} <span class="muted">({hidden} hidden by filters)</span>{/if}</strong>
      <button class="small" onclick={() => (selected = new Set())}>Clear selection</button>
      <span class="grow"></span>
      <button class="small primary" onclick={bulkPlace}>Place…</button>
      <button class="small danger" onclick={() => (bulk = 'discard')}>Discard…</button>
    {/if}
  </div>
  {#if notice}<p class="banner warn" role="status"><span class="lines">{notice}</span> <button class="small" onclick={() => (notice = null)}>Dismiss</button></p>{/if}
  <div class="scroll">
    <table class="data fixed" {@attach resizableColumns('inbox')} style="min-width: {showSource ? 72 : 65}rem">
      <colgroup>
        <col style="width: 2.25rem" />{#if showSource}<col style="width: 7rem" />{/if}<col style="width: 9rem" /><col /><col style="width: 13rem" /><col style="width: 8rem" /><col style="width: 6.5rem" /><col style="width: 11.5rem" />
      </colgroup>
      <thead>
        <tr>
          <th class="sel"><input type="checkbox" aria-label="Select all filtered entries" checked={shownState === 'all'} indeterminate={shownState === 'some'} disabled={shown.length === 0} onchange={(ev) => (selected = setIds(selected, shownIds, ev.currentTarget.checked))} /></th>
          {#if showSource}<th>Source</th>{/if}<th>Agent</th><th>Purpose</th><th>Target</th><th>Origin</th><th>Created</th><th class="act"></th>
        </tr>
      </thead>
      <tbody>
        {#each groups as g (g.key)}
          {#if grouped}
            {const gids = $derived(entryIds(g.entries))}
            {const gs = $derived(selectionState(gids, selected))}
            <tr class="grp">
              <td class="sel"><input type="checkbox" aria-label="Select project {g.label}" checked={gs === 'all'} indeterminate={gs === 'some'} onchange={(ev) => (selected = setIds(selected, gids, ev.currentTarget.checked))} /></td>
              <td colspan={showSource ? 7 : 6}>
                <button class="twist" aria-expanded={!collapsed.has(g.key)} onclick={() => toggleGroup(g.key)}>{collapsed.has(g.key) ? '▸' : '▾'}</button>
                <strong title={g.key || 'Agents without a project'}>{g.label}</strong>
                <span class="muted">{g.entries.length} {g.entries.length === 1 ? 'entry' : 'entries'}</span>
              </td>
            </tr>
          {/if}
          {#if !grouped || !collapsed.has(g.key)}
            {#each g.entries as e (e.secret.secret_id)}
              {const o = $derived(originInfo(e.secret.origin))}
              <tr class={['clickable', { picked: selected.has(e.secret.secret_id) }]} onclick={() => (placing = e.secret.secret_id)}>
                <td class="sel" onclick={(ev) => ev.stopPropagation()}><input type="checkbox" aria-label="Select {clean(entryName(e))}" checked={selected.has(e.secret.secret_id)} onchange={() => (selected = toggleId(selected, e.secret.secret_id))} /></td>
                {#if showSource}<td><SourcePill source={srcOf(e)} />{#if alsoOf(e).length}<div class="muted" title="The same entry is also listed by {alsoOf(e).map(pillLabel).join(', ')}">+{alsoOf(e).map(pillLabel).join(', ')}</div>{/if}</td>{/if}
                <td class="cut"><div title={clean(e.agent_name)}>{clean(e.agent_name)}</div>{#if project(e) && !grouped}<div class="mono muted" title={clean(project(e))}>{clean(project(e))}</div>{/if}</td>
                <td class="purpose"><div class="clamp3" title={clean(e.secret.purpose)}>{clean(e.secret.purpose) || '-'}</div></td>
                <td class="cut">
                  <div><span class="pill {e.kind === 'new' ? 'ok' : 'warn'}">{e.kind === 'new' ? 'new item' : 'existing item'}</span></div>
                  <div title={clean(e.kind === 'new' ? e.proposal?.name : e.target)}>{clean(e.kind === 'new' ? (e.proposal?.name ?? e.secret.item_name) : (e.target ?? ''))}</div>
                  <div class="mono muted">{e.kind === 'new' ? selectorLabel(e.secret.selector) : attachmentInfo(e) ? selectorLabel(e.target_field ?? e.secret.selector) : `field ${selectorLabel(e.target_field ?? e.secret.selector)}`}{#if e.kind === 'new' && e.proposal?.fields?.length}{' · +'}{e.proposal.fields.length} field{e.proposal.fields.length === 1 ? '' : 's'}{/if}</div>
                  {#if attachmentInfo(e)}<div class="muted">{attachmentInfo(e)}</div>{/if}
                </td>
                <td><span class="pill {o.tone}" title={o.hint}>{o.label}</span>{#if o.tone === 'warn'}<div class="warnText" title={o.hint}>was in model context</div>{/if}</td>
                <td class="cut" title={created(e)}>{createdAgo(e)}</td>
                <td class="act">
                  <button class="small primary" onclick={(ev) => { ev.stopPropagation(); placing = e.secret.secret_id; }}>Review…</button>
                  <button class="small subtle" onclick={(ev) => { ev.stopPropagation(); toDiscard = e; }}>Discard…</button>
                </td>
              </tr>
            {/each}
          {/if}
        {:else}
          <tr><td colspan={showSource ? 8 : 7} class="muted">No entry matches the search and filters.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if placeEntry}
  <PlaceDialog api={apiFor(srcOf(placeEntry))} entry={placeEntry} project={project(placeEntry)} onclose={() => (placing = null)} ondone={done} />
{/if}
{#if bulk === 'place' && chosen.length > 0}
  <BulkPlaceDialog api={apiFor(chosenSources[0] ?? LOCAL)} entries={chosen} onclose={() => (bulk = null)} ondone={bulkDone} />
{/if}
{#if bulk === 'discard' && chosen.length > 0}
  <ConfirmDialog
    title="Discard {chosen.length} inbox {chosen.length === 1 ? 'entry' : 'entries'}"
    message="Discard {chosen.length} selected {chosen.length === 1 ? 'entry' : 'entries'}? The staged values are deleted permanently and the agents' grants for them are revoked. This cannot be undone."
    items={chosen.map((e) => clean(entryName(e)))}
    confirmLabel="Discard {chosen.length} permanently"
    onconfirm={bulkDiscard}
    oncancel={() => (bulk = null)}
  />
{/if}
{#if toDiscard}
  <ConfirmDialog
    title="Discard inbox entry"
    message="Discard “{clean(toDiscard.target ?? toDiscard.proposal?.name ?? toDiscard.secret.item_name)}”? The staged value is deleted permanently and the agent's grants for it are revoked. This cannot be undone."
    confirmLabel="Discard permanently"
    onconfirm={discard}
    oncancel={() => (toDiscard = null)}
  />
{/if}

<style>
  .lines { white-space: pre-line; }
  tr.clickable { cursor: pointer; }
  tr.clickable:hover td { background: var(--bg); }
  .clamp3 { display: -webkit-box; -webkit-line-clamp: 3; line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }
  .warnText { color: var(--warn); font-size: .8rem; }
  .empty p { margin: .3rem 0 0; }
  .toolbar input[type='search'] { max-width: 18rem; }
  .toolbar select { max-width: 11rem; }
  .check { display: inline-flex; gap: .35rem; align-items: center; white-space: nowrap; }
  .selbar { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-bottom: .5rem; padding: .3rem .5rem; border: 1px solid var(--border); border-radius: 6px; }
  .selbar.active { background: color-mix(in srgb, var(--accent) 14%, var(--panel)); border-color: var(--accent); }
  .grow { flex: 1 1 auto; }
  th.sel, td.sel { width: 2.25rem; text-align: center; padding-left: .25rem; padding-right: .25rem; }
  tr.picked td { background: color-mix(in srgb, var(--accent) 14%, var(--panel)); }
  tr.grp td { background: var(--panel); border-bottom: 1px solid var(--border); }
  .twist { border: 0; background: transparent; padding: 0 .35rem; }
</style>

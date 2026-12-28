<script lang="ts">
  import { overflowTitle } from '../lib/columns';
  // Search scope picker (ADR 0011): the Items tree extended to multi-select at every level
  // (server, account, vault, organization, collection, folder, item). Folders and collections
  // are recursive by name unless "this level only" is set. A live preview asks the daemon which
  // items the entries cover. Names and placement only, never values.
  import { onDestroy, onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import {
    KIND_LABEL,
    buildScopeTree,
    childCover,
    filterScopeTree,
    findEntry,
    isTree,
    removeTarget,
    setLevelOnly,
    targetKey,
    toggleTarget,
    type Cover,
    type ScopeNode,
  } from '../lib/scope';
  import KindPill from './KindPill.svelte';
  import type { CatalogAccount, ScopeEntry, ScopePreview, ScopeTarget } from '../lib/types';

  let {
    api,
    entries = $bindable([]),
    compact = false,
  }: { api: Api; entries: ScopeEntry[]; compact?: boolean } = $props();

  let catalog = $state<CatalogAccount[]>([]);
  let query = $state('');
  let open = $state(new Set<string>());
  let error = $state<string | null>(null);
  let loaded = $state(false);
  let preview = $state<ScopePreview | null>(null);

  const tree = $derived(buildScopeTree(catalog));
  const shown = $derived(filterScopeTree(tree, query));
  const searching = $derived(query.trim() !== '');
  // Readable name of every target that exists in the tree (for the selected-entries list).
  const names = $derived.by(() => {
    const m = new Map<string, string>();
    const walk = (n: ScopeNode, path: string[]) => {
      const p = [...path, n.label];
      if (n.target && n.kind !== 'item' && !m.has(targetKey(n.target))) m.set(targetKey(n.target), p.join(' › '));
      else if (n.target && !m.has(targetKey(n.target))) m.set(targetKey(n.target), n.label);
      n.children.forEach((c) => walk(c, p));
    };
    tree.forEach((n) => walk(n, []));
    return m;
  });

  // Servers and accounts are open; so is every path that leads to a selected entry.
  function initialOpen(): Set<string> {
    const o = new Set<string>(tree.flatMap((i) => [i.id, ...i.children.map((a) => a.id)]));
    const walk = (n: ScopeNode, trail: string[]) => {
      if (n.target && findEntry(entries, n.target)) trail.forEach((t) => o.add(t));
      n.children.forEach((c) => walk(c, [...trail, n.id]));
    };
    tree.forEach((n) => walk(n, []));
    return o;
  }

  async function load() {
    try {
      catalog = await api.scopeCatalog();
      error = null;
      if (open.size === 0) open = initialOpen();
    } catch (e) {
      error = String(e);
    }
    loaded = true;
  }
  onMount(() => void load());

  let timer: ReturnType<typeof setTimeout> | undefined;
  let seq = 0;
  $effect(() => {
    const snapshot = $state.snapshot(entries) as ScopeEntry[];
    clearTimeout(timer);
    const mine = ++seq;
    timer = setTimeout(() => {
      api
        .scopePreview(snapshot, 100)
        .then((p) => {
          if (mine === seq) preview = p;
        })
        .catch((e) => {
          if (mine === seq) error = String(e);
        });
    }, 150);
  });
  onDestroy(() => clearTimeout(timer));

  function toggleOpen(id: string) {
    const n = new Set(open);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    open = n;
  }
  const isOpen = (id: string) => searching || open.has(id);
  const entryOf = (t: ScopeTarget | undefined) => (t ? findEntry(entries, t) : undefined);
  const display = (e: ScopeEntry) => names.get(targetKey(e)) ?? `${e.type} ${targetKey(e).split(':').slice(1).join(' / ')} (not found or account locked)`;
</script>

<div class={['scope', { compact }]}>
  {#if error}<p class="banner error" role="alert">{error}</p>{/if}

  <div class="selected" aria-label="Selected scope entries">
    {#if entries.length === 0}
      <span class="muted">No entries: the agent cannot search. Tick servers, accounts, vaults, organizations, collections, folders or single items below.</span>
    {:else}
      <ul>
        {#each entries as e (targetKey(e))}
          <li>
            <span class="pill">{KIND_LABEL[e.type]}</span>
            <span class="name" title={display(e)}>{clean(display(e))}</span>
            {#if isTree(e)}
              <label class="lvl" title="Do not include sub-{e.type === 'folder' ? 'folders' : 'collections'} (names starting with &quot;name/&quot;)">
                <input type="checkbox" checked={!!e.this_level_only} onchange={(ev) => (entries = setLevelOnly(entries, e, ev.currentTarget.checked))} />
                this level only
              </label>
            {/if}
            <button type="button" class="small" aria-label="Remove entry" onclick={() => (entries = removeTarget(entries, e))}>✕</button>
          </li>
        {/each}
      </ul>
    {/if}
  </div>

  <div class="toolbar">
    <input type="search" placeholder="Search servers, accounts, collections, folders, items…" aria-label="Search scope tree" bind:value={query} style="flex: 1" />
    <button type="button" class="small" onclick={load}>Refresh</button>
  </div>

  {#snippet node(n: ScopeNode, depth: number, cover: Cover)}
    {const own = $derived(entryOf(n.target))}
    {const covered = $derived(!own && (cover === 'all' || (cover === 'direct' && n.kind === 'item')))}
    <li>
      <div class="row" style="padding-left: {depth * 0.9}rem">
        <button type="button" class="twisty" aria-expanded={isOpen(n.id)} aria-label="Toggle {n.label}" onclick={() => toggleOpen(n.id)} disabled={n.children.length === 0}>
          {n.children.length === 0 ? '·' : isOpen(n.id) ? '▾' : '▸'}
        </button>
        {#if n.target}
          <label class={['pick', { muted: covered }]}>
            <input type="checkbox" checked={!!own || covered} indeterminate={false} disabled={covered} onchange={() => (entries = toggleTarget(entries, n.target!))} aria-label="Include {n.label}" />
            <span class="lbl">{clean(n.label)}</span>
          </label>
        {:else}
          <span class="lbl muted">{clean(n.label)}</span>
        {/if}
        {#if n.kind !== 'label' && n.kind !== 'item'}<span class="pill kind">{KIND_LABEL[n.kind]}</span>{/if}
        {#if n.note}<span class="pill warn">{n.note}</span>{/if}
        {#if n.kind === 'item' && n.itemKind}<KindPill kind={n.itemKind} />{/if}
        {#if own && isTree(own)}
          <span class="pill ok" title={own.this_level_only ? 'Only this level' : 'Includes every sub-level (names starting with this name and a slash), also new ones'}>{own.this_level_only ? 'this level only' : 'recursive ⟲'}</span>
          <label class="lvl"><input type="checkbox" checked={!!own.this_level_only} onchange={(ev) => (entries = setLevelOnly(entries, n.target!, ev.currentTarget.checked))} /> this level only</label>
        {:else if covered}
          <span class="muted small-note">included</span>
        {/if}
      </div>
      {#if isOpen(n.id) && n.children.length > 0}
        <ul>{#each n.children as c (c.id)}{@render node(c, depth + 1, childCover(cover, n, c, entries))}{/each}</ul>
      {/if}
    </li>
  {/snippet}
  <div class="tree" role="tree" aria-label="Scope tree">
    {#if !loaded}
      <p class="muted">Loading…</p>
    {:else if shown.length === 0}
      <p class="muted">{tree.length === 0 ? 'No accounts yet. Add one under Servers & Accounts.' : 'Nothing matches.'}</p>
    {:else}
      <ul>{#each shown as n (n.id)}{@render node(n, 0, null)}{/each}</ul>
    {/if}
  </div>

  <div class="preview" aria-live="polite">
    <strong>{preview ? preview.total : '…'} item{preview?.total === 1 ? '' : 's'} visible</strong>
    <span class="muted">to the agent now (updates live, includes new sub-folders)</span>
    {#if preview && preview.items.length > 0}
      <details open={!compact}>
        <summary class="muted">{preview.items.length < preview.total ? `first ${preview.items.length} names` : 'names'}</summary>
        <ul class="names">
          {#each preview.items as i (i.account + i.id)}
            <li><span class="n" {@attach overflowTitle}>{clean(i.name)}</span> <span class="muted p" title={i.path}>{clean(i.path)}</span></li>
          {/each}
        </ul>
      </details>
    {/if}
  </div>
</div>

<style>
  .scope { display: grid; gap: .5rem; min-width: 0; }
  ul { list-style: none; margin: 0; padding: 0; }
  .selected { border: 1px solid var(--border); border-radius: 6px; padding: .35rem .5rem; max-height: 8rem; overflow: auto; min-width: 0; }
  .compact .selected { max-height: 5.5rem; }
  .selected li { display: flex; gap: .4rem; align-items: center; padding: .1rem 0; min-width: 0; }
  .selected .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tree { border: 1px solid var(--border); border-radius: 6px; padding: .3rem .4rem; max-height: 16rem; overflow: auto; min-width: 0; }
  .compact .tree { max-height: 10rem; }
  .row { display: flex; align-items: center; gap: .3rem; padding: .05rem 0; flex-wrap: wrap; min-width: 0; }
  .twisty { border: 0; background: transparent; padding: 0 .25rem; width: 1.5rem; }
  .pick { display: inline-flex; align-items: center; gap: .3rem; min-width: 0; }
  .lbl { overflow-wrap: anywhere; min-width: 0; }
  .lvl { display: inline-flex; align-items: center; gap: .25rem; font-size: .85rem; color: var(--muted); white-space: nowrap; }
  .kind { font-size: .75rem; }
  .small-note { font-size: .8rem; }
  .preview { border-top: 1px solid var(--border); padding-top: .4rem; min-width: 0; }
  .names { max-height: 9rem; overflow: auto; margin-top: .3rem; }
  .compact .names { max-height: 6rem; }
  .names li { display: flex; gap: .5rem; min-width: 0; padding: .05rem 0; }
  .names .n { flex: none; max-width: 55%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .names .p { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>

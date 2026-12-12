<script lang="ts">
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { addEmptyRow, addField, assign, emptyBuilder, isValid, problems, removeRow, rename, toEntries, type Builder } from '../lib/builder';
  import { onDaemonEvents } from '../lib/live';
  import { loadProfile, saveProfile, type Selection } from '../lib/pick';
  import { buildTree, filterTree, pickableFields, fieldType, type TreeNode } from '../lib/tree';
  import type { AccountStatus, ListedItem, MapEntry, PickOutput } from '../lib/types';
  import LoginDialog from './LoginDialog.svelte';

  let { api }: { api: Api } = $props();

  let items = $state<ListedItem[]>([]);
  let accounts = $state<AccountStatus[]>([]);
  let error = $state<string | null>(null);
  let query = $state('');
  let open = $state(new Set<string>());
  let loginFor = $state<string | null>(null);

  const tree = $derived(buildTree(items, accounts));
  const shownTree = $derived(filterTree(tree, query));
  const searching = $derived(query.trim() !== '');

  let sel = $state<Selection | null>(null);
  let builder = $state<Builder>(emptyBuilder());
  let suggested = $state<MapEntry[]>([]);
  let reason = $state('');
  let out = $state<PickOutput | null>(null);
  let outError = $state<string | null>(null);
  let copied = $state<string | null>(null);
  let note = $state<string | null>(null);

  let profiles = $state<string[]>([]);
  let profileName = $state('');
  let chosenProfile = $state('');

  const current = $derived(sel ? items.find((i) => i.account === sel!.account && i.item.id === sel!.itemId) : undefined);
  const fields = $derived(current ? pickableFields(current.item.fields) : []);
  const errs = $derived(problems(builder));
  const usedSelectors = $derived(new Set(builder.rows.map((r) => r.selector)));

  async function load() {
    try {
      [items, accounts] = await Promise.all([api.listItems(), api.status()]);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }
  async function loadProfiles() {
    profiles = await api.profileList().catch(() => []);
  }
  void load();
  void loadProfiles();
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['lock_state_changed'], load).then((u) => (off = u));
    return () => off?.();
  });

  async function select(li: ListedItem) {
    if (sel && sel.account === li.account && sel.itemId === li.item.id) return;
    sel = { account: li.account, itemId: li.item.id };
    builder = emptyBuilder();
    out = null;
    note = null;
    const selectors = pickableFields(li.item.fields).map((f) => f.selector);
    suggested = await api.mappingSuggest(li.item.name, selectors).catch(() => []);
  }

  async function clickField(li: ListedItem, selector: string) {
    await select(li);
    builder = addField(builder, selector, suggested);
  }

  function toggle(id: string) {
    const n = new Set(open);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    open = n;
  }
  const isOpen = (id: string) => searching || open.has(id);

  // Preview texts from Rust (validated, canonical); stale answers are dropped.
  let seq = 0;
  $effect(() => {
    const s = sel;
    const entries = toEntries(builder);
    const valid = isValid(builder);
    const r = reason;
    const my = ++seq;
    if (!s || !valid) {
      out = null;
      outError = null;
      return;
    }
    api
      .pickOutput(s.account, s.itemId, entries, r)
      .then((o) => {
        if (my === seq) {
          out = o;
          outError = null;
        }
      })
      .catch((e) => {
        if (my === seq) {
          out = null;
          outError = String(e);
        }
      });
  });

  // --- drag and drop (click works as well) ---
  let dragSelector = $state<string | null>(null);
  function dragStart(e: DragEvent, selector: string) {
    dragSelector = selector;
    e.dataTransfer?.setData('text/plain', selector);
    if (e.dataTransfer) e.dataTransfer.effectAllowed = 'copy';
  }
  function dropOnRow(e: DragEvent, rowId: number) {
    e.preventDefault();
    const s = dragSelector ?? e.dataTransfer?.getData('text/plain') ?? null;
    dragSelector = null;
    if (s && fields.some((f) => f.selector === s)) builder = assign(builder, rowId, s, suggested);
  }
  function dropOnArea(e: DragEvent) {
    e.preventDefault();
    const s = dragSelector ?? e.dataTransfer?.getData('text/plain') ?? null;
    dragSelector = null;
    if (s && fields.some((f) => f.selector === s)) builder = addField(builder, s, suggested);
  }

  async function copy(label: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = label;
      setTimeout(() => copied === label && (copied = null), 1500);
    } catch (e) {
      error = `Clipboard not available: ${e}`;
    }
  }

  async function save() {
    if (!sel) return;
    try {
      await saveProfile(api, profileName, sel, builder, reason);
      note = `Saved profile “${profileName.trim()}”.`;
      chosenProfile = profileName.trim();
      await loadProfiles();
    } catch (e) {
      error = String(e);
    }
  }
  async function loadSelected() {
    if (!chosenProfile) return;
    try {
      const l = await loadProfile(api, chosenProfile, items);
      sel = l.selection;
      builder = l.builder;
      reason = l.reason;
      profileName = chosenProfile;
      note = l.warning;
      const li = l.selection ? items.find((i) => i.account === l.selection!.account && i.item.id === l.selection!.itemId) : undefined;
      suggested = li ? await api.mappingSuggest(li.item.name, pickableFields(li.item.fields).map((f) => f.selector)).catch(() => []) : [];
    } catch (e) {
      error = String(e);
    }
  }
  async function deleteSelected() {
    if (!chosenProfile) return;
    try {
      await api.profileDelete(chosenProfile);
      note = `Deleted profile “${chosenProfile}”.`;
      chosenProfile = '';
      await loadProfiles();
    } catch (e) {
      error = String(e);
    }
  }
</script>

<h1>Items</h1>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
<div class="split grow">
  <section class="pane" aria-label="Item tree">
    <div class="toolbar">
      <input type="search" placeholder="Search servers, accounts, items, fields…" aria-label="Search tree" bind:value={query} style="flex: 1" />
      <button class="small" onclick={load}>Refresh</button>
    </div>
    {#snippet node(n: TreeNode, depth: number)}
      <li>
        <div class="row" style="padding-left: {depth * 1}rem">
          {#if n.kind === 'field'}
            <span class="spacer"></span>
            <button
              class="fieldbtn"
              onclick={() => n.item && n.field && void clickField(n.item, n.field.selector)}
              title="Click to add to the mapping"
            >{n.label} <span class="muted">{n.note}</span></button>
          {:else}
            <button class="twisty" aria-expanded={isOpen(n.id)} aria-label="Toggle {n.label}" onclick={() => toggle(n.id)} disabled={n.children.length === 0}>
              {n.children.length === 0 ? '·' : isOpen(n.id) ? '▾' : '▸'}
            </button>
            {#if n.kind === 'item' && n.item}
              <button class="itembtn" class:active={sel?.itemId === n.item.item.id && sel?.account === n.item.account} onclick={() => n.item && select(n.item)}>{n.label}</button>
              {#if n.item.item.reprompt}<span class="pill warn" title="Master password re-prompt required">re-prompt</span>{/if}
            {:else}
              <span class:muted={n.kind !== 'account'}>{n.label}</span>
            {/if}
            {#if n.kind === 'account'}
              <span class="pill {n.status === 'unlocked' ? 'ok' : n.status === 'locked' ? 'warn' : 'bad'}">{n.note}</span>
              {#if n.status !== 'unlocked' && n.account}
                <button class="small primary" onclick={() => (loginFor = n.account!)}>Log in</button>
              {/if}
            {/if}
          {/if}
        </div>
        {#if n.kind !== 'field' && isOpen(n.id) && n.children.length > 0}
          <ul>{#each n.children as c (c.id)}{@render node(c, depth + 1)}{/each}</ul>
        {/if}
      </li>
    {/snippet}
    {#if shownTree.length === 0}
      <p class="muted">{tree.length === 0 ? 'No accounts yet. Add one under Servers & Accounts.' : 'Nothing matches.'}</p>
    {:else}
      <ul class="tree">{#each shownTree as n (n.id)}{@render node(n, 0)}{/each}</ul>
    {/if}
  </section>

  <section class="pane" aria-label="Mapping builder">
    {#if !current}
      <p class="muted">Select an item in the tree, then click fields (or drag them) to build the mapping. Only names and types are shown, never values.</p>
    {:else}
      <h2>{current.item.name} <span class="muted">({current.account})</span></h2>
      <div class="chips" aria-label="Available fields">
        {#each fields as f (f.selector)}
          <button
            class="chip"
            class:used={usedSelectors.has(f.selector)}
            draggable="true"
            ondragstart={(e) => dragStart(e, f.selector)}
            ondragend={() => (dragSelector = null)}
            onclick={() => (builder = addField(builder, f.selector, suggested))}
            title="Click to add, or drag onto a target row"
          >{f.selector} <span class="muted">{fieldType(f)}</span></button>
        {/each}
        {#if fields.length === 0}<span class="muted">This item has no grantable fields.</span>{/if}
      </div>

      <h2 style="margin-top: .75rem">Targets</h2>
      <div class="dropzone" role="group" aria-label="Target rows" ondragover={(e) => e.preventDefault()} ondrop={dropOnArea}>
        {#if builder.rows.length === 0}<p class="muted">Drop fields here or click them above.</p>{/if}
        {#each builder.rows as r (r.id)}
          <div class="target" role="group" aria-label="Target {r.name}" ondragover={(e) => e.preventDefault()} ondrop={(e) => { e.stopPropagation(); dropOnRow(e, r.id); }}>
            <input type="text" class="mono" aria-label="Target name" aria-invalid={errs.has(r.id)} value={r.name} oninput={(e) => (builder = rename(builder, r.id, e.currentTarget.value))} />
            <span>←</span>
            <span class="mono sel">{r.selector ?? 'drop a field here'}</span>
            <button class="small" aria-label="Remove target {r.name}" onclick={() => (builder = removeRow(builder, r.id))}>✕</button>
            {#if errs.has(r.id)}<div class="err" role="alert">{errs.get(r.id)}</div>{/if}
          </div>
        {/each}
      </div>
      <div class="toolbar" style="margin-top: .5rem">
        <button class="small" onclick={() => (builder = addEmptyRow(builder))}>Add empty target</button>
        <button class="small" onclick={() => { for (const f of fields) builder = addField(builder, f.selector, suggested); }}>Add all fields</button>
        <button class="small" onclick={() => (builder = emptyBuilder())}>Clear</button>
      </div>

      <div class="field">
        <label for="reason">Reason (for the ready command)</label>
        <input id="reason" type="text" bind:value={reason} placeholder="why the agent needs it" />
      </div>

      <h2>Result</h2>
      {#if outError}<p class="err" role="alert">{outError}</p>{/if}
      {#if out}
        <div class="field">
          <label for="o-map">Mapping</label>
          <div class="copyrow"><input id="o-map" type="text" class="mono" readonly value={out.map} /><button class="small" onclick={() => copy('map', out!.map)}>{copied === 'map' ? 'Copied' : 'Copy'}</button></div>
        </div>
        <div class="field">
          <label for="o-run">Command</label>
          <div class="copyrow"><input id="o-run" type="text" class="mono" readonly value={out.run} /><button class="small" onclick={() => copy('run', out!.run)}>{copied === 'run' ? 'Copied' : 'Copy'}</button></div>
        </div>
        <div class="field">
          <label for="o-mcp">MCP arguments (<code>request_access</code>)</label>
          <div class="copyrow"><textarea id="o-mcp" class="mono" readonly rows="4">{JSON.stringify(out.mcp, null, 2)}</textarea><button class="small" onclick={() => copy('mcp', JSON.stringify(out!.mcp, null, 2))}>{copied === 'mcp' ? 'Copied' : 'Copy'}</button></div>
        </div>
      {:else if !outError}
        <p class="muted">Add at least one valid target to see the mapping and commands.</p>
      {/if}
    {/if}

    <h2 style="margin-top: 1rem">Profiles</h2>
    {#if note}<p class="muted" role="status">{note}</p>{/if}
    <div class="toolbar">
      <input type="text" placeholder="profile name" aria-label="Profile name" bind:value={profileName} />
      <button disabled={!sel || !isValid(builder) || profileName.trim() === ''} onclick={save}>Save as profile</button>
    </div>
    <div class="toolbar">
      <select aria-label="Saved profiles" bind:value={chosenProfile}>
        <option value="">(choose)</option>
        {#each profiles as p (p)}<option value={p}>{p}</option>{/each}
      </select>
      <button disabled={!chosenProfile} onclick={loadSelected}>Load</button>
      <button class="danger" disabled={!chosenProfile} onclick={deleteSelected}>Delete</button>
    </div>
  </section>
</div>
{#if loginFor}
  <LoginDialog {api} account={loginFor} onclose={() => { loginFor = null; void load(); }} />
{/if}

<style>
  .split { flex: 1 1 auto; min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: .75rem; align-items: stretch; }
  .pane { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: .6rem .8rem; min-width: 0; min-height: 0; overflow: auto; overflow-wrap: anywhere; }
  ul { list-style: none; margin: 0; padding: 0; }
  .row { display: flex; align-items: center; gap: .35rem; padding: .05rem 0; flex-wrap: wrap; min-width: 0; }
  .twisty { border: 0; background: transparent; padding: 0 .25rem; width: 1.5rem; }
  .spacer { width: 1.5rem; display: inline-block; }
  .itembtn, .fieldbtn { border: 0; background: transparent; padding: .1rem .3rem; text-align: left; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
  .itembtn.active { font-weight: 600; text-decoration: underline; }
  .chips { display: flex; flex-wrap: wrap; gap: .4rem; }
  .chip { border-radius: 999px; padding: .15rem .6rem; cursor: grab; }
  .chip.used { opacity: .55; }
  .dropzone { border: 1px dashed var(--border); border-radius: 8px; padding: .5rem; min-height: 3rem; }
  .target { display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; padding: .25rem; border-radius: 6px; }
  .target:hover { background: var(--bg); }
  .target input { flex: 1 1 8rem; width: auto; min-width: 0; }
  .sel { flex: 1 1 8rem; min-width: 0; }
  .copyrow { display: flex; gap: .4rem; align-items: start; }
  .copyrow input, .copyrow textarea { flex: 1; min-width: 0; font-size: .85rem; padding: .3rem .4rem; max-width: 100%; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: inherit; }
</style>

<script lang="ts">
  import { onMount } from 'svelte';
  import { LOCAL, type Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import SourceFilter from './SourceFilter.svelte';
  import { addEmptyRow, addField, assign, emptyBuilder, isValid, problems, removeRow, rename, toEntries, type Builder } from '../lib/builder';
  import { onDaemonEvents } from '../lib/live';
  import { loadProfile, saveProfile, type Selection } from '../lib/pick';
  import { nextPolicy, policyButtonLabel } from '../lib/itemPolicy';
  import { pickableFields, fieldType, fieldName, isAttachment } from '../lib/tree';
  import type { AccountStatus, ListedItem, MapEntry, PickOutput } from '../lib/types';
  import ItemPicker from './ItemPicker.svelte';
  import KindPill from './KindPill.svelte';
  import LoginDialog from './LoginDialog.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  // The items of one source at a time (default: this computer); everything the page asks of the
  // daemon goes to that source. Profiles and the item policy stay on this computer.
  let src = $state(LOCAL);
  const sapi = $derived(api.forSource(src));
  const hubSource = $derived(src !== LOCAL);

  let items = $state<ListedItem[]>([]);
  let accounts = $state<AccountStatus[]>([]);
  let error = $state<string | null>(null);
  let query = $state('');
  let loginFor = $state<string | null>(null);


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
      [items, accounts] = await Promise.all([sapi.listItems(), sapi.status()]);
      error = null;
    } catch (e) {
      error = String(e);
    }
  }
  async function loadProfiles() {
    profiles = await api.profileList().catch(() => []);
  }
  // Screenshot harness: `?mock&select=<name part>` selects the first matching item.
  const preSelect = new URLSearchParams(location.search).has('mock') ? new URLSearchParams(location.search).get('select') : null;
  async function togglePolicy(li: ListedItem) {
    try {
      await api.setItemPolicy(li.item.id, nextPolicy(li));
      await load();
    } catch (e) {
      error = String(e);
    }
  }
  void load().then(() => {
    const m = preSelect ? items.find((i) => i.item.name.toLowerCase().includes(preSelect.toLowerCase())) : undefined;
    if (m) void select(m);
  });
  void loadProfiles();
  let lastSrc = LOCAL;
  $effect(() => {
    // another source: forget the selection and load its items
    if (src === lastSrc) return;
    lastSrc = src;
    sel = null;
    builder = emptyBuilder();
    out = null;
    items = [];
    accounts = [];
    void load();
  });
  onMount(() => {
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['lock_state_changed', 'hub_state'], load).then((u) => (off = u));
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
    sapi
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
{#if store.sources.length > 1}
  <div class="toolbar"><SourceFilter sources={store.sources} bind:value={src} all={false} label="Source of the items" /></div>
{/if}
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
<div class="split grow">
  <section class="pane" aria-label="Item tree">
    <ItemPicker
      {items}
      {accounts}
      bind:query
      selected={sel}
      onselect={(li) => void select(li)}
      onfield={(li, selector) => void clickField(li, selector)}
      onlogin={(a) => (loginFor = a)}
      onrefresh={load}
    />
  </section>

  <section class="pane" aria-label="Mapping builder">
    {#if !current}
      <p class="muted">Select an item in the tree, then click fields (or drag them) to build the mapping. Only names and types are shown, never values.</p>
    {:else}
      <h2>{current.item.name} <KindPill kind={current.item.kind} /> <span class="muted">({current.account})</span>
        {#if current.item.fields.some((f) => f.selector === 'passkey')}<span class="pill" title="Holds a passkey: agents can sign in with it (passkey_get) after your approval; it is never a field value">passkey</span>{/if}
        {#if current.confirm_always}<span class="pill warn" title="Every use of this item needs a fresh confirmation">confirm every use</span>{/if}</h2>
      {#if !hubSource}<div class="policy">
        <button type="button" class="small" onclick={() => void togglePolicy(current)} title="Stores the policy with the item (sesa_policy): every use of it, also with a live grant, asks for a confirmation">{policyButtonLabel(current)}</button>
      </div>{/if}
      <div class="chips" aria-label="Available fields">
        {#each fields as f (f.selector)}
          <button
            class={['chip', { used: usedSelectors.has(f.selector) }]}
            draggable="true"
            ondragstart={(e) => dragStart(e, f.selector)}
            ondragend={() => (dragSelector = null)}
            onclick={() => (builder = addField(builder, f.selector, suggested))}
            title={isAttachment(f) ? 'Attachment: delivered to the command as a file path, not as a value. Click to add, or drag onto a target row' : 'Click to add, or drag onto a target row'}
          >{fieldName(current.item.kind, f)} <span class="muted">{fieldType(f)}</span></button>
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
  <LoginDialog api={sapi} account={loginFor} onclose={() => { loginFor = null; void load(); }} />
{/if}

<style>
  .split { flex: 1 1 auto; min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr); gap: .75rem; align-items: stretch; }
  .pane { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: .6rem .8rem; min-width: 0; min-height: 0; overflow: auto; overflow-wrap: anywhere; }
  .policy { margin: 0 0 .5rem; }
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

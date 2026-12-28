<script lang="ts">
  // Placement picker shared by the place dialog and the bulk place dialog: account, vault
  // (Personal / organization), collections (read-only ones disabled with the reason) and folder.
  // Edits `form` in place; `errs` carries the validation messages keyed by `account`, `vault`,
  // `collections`, `folder`. Idprefix keeps the element ids unique when two pickers exist.
  import {
    PERSONAL,
    defaultCollections,
    filterByName,
    optionsFor,
    orgCollections,
    type PlacementFields,
  } from '../lib/inbox';
  import { NEW_FOLDER_PREFIX, findDuplicate, proposeContainerName, validateContainerName } from '../lib/newPlacement';
  import type { AccountPlacements } from '../lib/types';

  let {
    options,
    form = $bindable(),
    errs,
    idp = 'pl',
    names = {},
  }: {
    options: AccountPlacements[];
    form: PlacementFields;
    errs: Map<string, string>;
    idp?: string;
    /** Sources of the name proposal for "New folder..." / "New collection...". */
    names?: { folderHint?: string | null; collectionHint?: string | null; project?: string | null; agentName?: string | null };
  } = $props();

  // Inline name field of "New folder..." / "New collection..." (`null` = closed). Screenshot
  // harness: `?mock&pk=folder|collection|newcoll`.
  const pk = new URLSearchParams(location.search).has('mock') ? new URLSearchParams(location.search).get('pk') : null;
  let newField = $state<{ kind: 'folder' | 'collection'; name: string; error: string | null } | null>(null);
  let notes = $state<{ folder: string | null; collection: string | null }>({ folder: null, collection: null });
  let pkDone = false;
  $effect(() => {
    if (pkDone || !pk || !opts) return;
    pkDone = true;
    if (pk === 'folder') openNew('folder');
    if (pk === 'collection') openNew('collection');
    if (pk === 'nocreate') {
      const o = opts.orgs.find((x) => !x.can_create_collections);
      if (o) {
        form.vault = o.id;
        form.collections = [];
      }
    }
    if (pk === 'newcoll') {
      const org = opts.orgs.find((o) => o.can_create_collections);
      if (org) {
        form.vault = org.id;
        form.collections = [];
        form.newCollections = [proposeContainerName({ hint: names.collectionHint, project: names.project, agentName: names.agentName })];
      }
    }
  });

  let collQuery = $state('');
  let folderQuery = $state('');

  const opts = $derived(optionsFor(options, form.account));
  const colls = $derived(orgCollections(opts, form.vault));
  const writableCount = $derived(colls.filter((c) => c.writable).length);
  const shownColls = $derived(filterByName(colls, collQuery));
  const folders = $derived(opts?.folders ?? []);
  const shownFolders = $derived(filterByName(folders, folderQuery));
  const newFolderName = $derived(form.folder.startsWith(NEW_FOLDER_PREFIX) ? form.folder.slice(NEW_FOLDER_PREFIX.length) : null);

  const org = $derived(opts?.orgs.find((o) => o.id === form.vault) ?? null);
  const canCreateColl = $derived(!!org?.can_create_collections);
  const collReason = $derived(org?.create_collections_reason || 'Not allowed to create collections in this organization.');
  const selectedFolderName = $derived(
    form.folder.startsWith(NEW_FOLDER_PREFIX) ? form.folder.slice(NEW_FOLDER_PREFIX.length).trim() : (folders.find((f) => f.id === form.folder)?.name ?? ''),
  );

  function setAccount(a: string) {
    form.account = a;
    form.vault = PERSONAL;
    form.collections = [];
    form.newCollections = [];
    form.folder = '';
    newField = null;
    notes = { folder: null, collection: null };
  }
  function setVault(v: string) {
    form.vault = v;
    form.collections = defaultCollections(opts, v);
    form.newCollections = [];
    collQuery = '';
    if (newField?.kind === 'collection') newField = null;
    notes.collection = null;
  }
  function openNew(kind: 'folder' | 'collection') {
    const parent = kind === 'folder' ? selectedFolderName : (colls.find((c) => form.collections.includes(c.id))?.name ?? form.newCollections[0] ?? '');
    const hint = kind === 'folder' ? names.folderHint : names.collectionHint;
    newField = { kind, name: proposeContainerName({ hint, project: names.project, agentName: names.agentName, parent }), error: null };
    notes[kind] = null;
  }
  function confirmNew() {
    if (!newField) return;
    const { kind } = newField;
    const name = newField.name.trim();
    const err = validateContainerName(name);
    if (err) {
      newField.error = err;
      return;
    }
    if (kind === 'folder') {
      const dup = findDuplicate(name, folders.map((f) => f.name));
      if (dup !== null) {
        form.folder = folders.find((f) => f.name === dup)!.id;
        notes.folder = 'already exists, selected it';
      } else {
        form.folder = NEW_FOLDER_PREFIX + name;
      }
    } else {
      const dup = findDuplicate(name, colls.map((c) => c.name));
      const existing = dup === null ? null : colls.find((c) => c.name === dup)!;
      if (existing && !existing.writable) {
        newField.error = `A collection with this name exists but is not writable: ${existing.reason ?? 'read-only'}`;
        return;
      }
      if (existing) {
        if (!form.collections.includes(existing.id)) form.collections = [...form.collections, existing.id];
        notes.collection = 'already exists, selected it';
      } else if (!form.newCollections.some((n) => n.trim().toLowerCase() === name.toLowerCase())) {
        form.newCollections = [...form.newCollections, name];
      }
    }
    newField = null;
  }
  function toggleColl(id: string) {
    form.collections = form.collections.includes(id) ? form.collections.filter((x) => x !== id) : [...form.collections, id];
  }
</script>

<div class="field">
  <label for="{idp}-acc">Account</label>
  <select id="{idp}-acc" value={form.account} onchange={(ev) => setAccount(ev.currentTarget.value)}>
    {#each options as o (o.account)}<option value={o.account}>{o.account}</option>{/each}
  </select>
  {#if errs.get('account')}<span class="err" role="alert">{errs.get('account')}</span>{/if}
</div>
<div class="field">
  <label for="{idp}-vault">Vault</label>
  <select id="{idp}-vault" value={form.vault} onchange={(ev) => setVault(ev.currentTarget.value)}>
    <option value={PERSONAL}>Personal</option>
    {#each opts?.orgs ?? [] as o (o.id)}<option value={o.id}>Organization: {o.name}</option>{/each}
  </select>
  {#if errs.get('vault')}<span class="err" role="alert">{errs.get('vault')}</span>{/if}
</div>
{#if form.vault !== PERSONAL}
  <div class="field">
    <span class="lbl" id="{idp}-coll-l">Collections <span class="muted">(required; read-only ones are disabled)</span></span>
    {#if colls.length > 0 && writableCount === 0}
      <p class="banner warn" role="status">None of the collections in this organization is writable for you. Pick another vault or ask an organization admin for write access.</p>
    {/if}
    {#if colls.length > 0}<input type="search" aria-label="Search collections" placeholder="Search collections…" bind:value={collQuery} />{/if}
    <div class="list" role="group" aria-labelledby="{idp}-coll-l">
      {#each form.newCollections as n, i (n)}
        <div class="check newrow">
          <input type="checkbox" checked disabled aria-label="New collection {n}" />
          <span class="cname">{n} <span class="pill ok">(new)</span> <span class="muted">will be created</span></span>
          <button type="button" class="small" aria-label="Remove new collection {n}" onclick={() => (form.newCollections = form.newCollections.filter((_, j) => j !== i))}>×</button>
        </div>
      {/each}
      {#each shownColls as c (c.id)}
        <label class={['check', { disabled: !c.writable }]} title={c.writable ? '' : (c.reason ?? 'read-only')}>
          <input type="checkbox" disabled={!c.writable} checked={form.collections.includes(c.id)} onchange={() => toggleColl(c.id)} />
          <span class="cname">{c.name}{#if !c.writable}{" "}<span class="muted">(not writable: {c.reason ?? 'read-only'})</span>{/if}</span>
        </label>
      {:else}
        <span class="muted">{colls.length === 0 ? 'There are no collections in this organization you can write to.' : 'Nothing matches.'}</span>
      {/each}
    </div>
    {#if newField?.kind === 'collection'}
      {@render nameField('collection')}
    {:else}
      <div class="newact">
        <button type="button" class="small" disabled={!canCreateColl} title={canCreateColl ? 'Create a new collection in this organization' : collReason} onclick={() => openNew('collection')}>New collection…</button>
        {#if !canCreateColl}<span class="muted small">{collReason}</span>{/if}
        {#if notes.collection}<span class="muted small" role="status">{notes.collection}</span>{/if}
      </div>
    {/if}
    {#if errs.get('collections')}<span class="err" role="alert">{errs.get('collections')}</span>{/if}
  </div>
{/if}
<div class="field">
  <label for="{idp}-folder">Folder</label>
  {#if folders.length > 5}<input type="search" aria-label="Search folders" placeholder="Search folders…" bind:value={folderQuery} />{/if}
  <select id="{idp}-folder" bind:value={form.folder}>
    <option value="">(no folder)</option>
    {#if newFolderName !== null}<option value={form.folder}>{newFolderName.trim()} (new, will be created)</option>{/if}
    {#each shownFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
    {#each folders.filter((f) => f.id === form.folder && !shownFolders.includes(f)) as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
  </select>
  {#if newField?.kind === 'folder'}
    {@render nameField('folder')}
  {:else}
    <div class="newact">
      <button type="button" class="small" onclick={() => openNew('folder')}>New folder…</button>
      {#if notes.folder}<span class="muted small" role="status">{notes.folder}</span>{/if}
    </div>
  {/if}
  {#if errs.get('folder')}<span class="err" role="alert">{errs.get('folder')}</span>{/if}
</div>

{#snippet nameField(kind: 'folder' | 'collection')}
  {#if newField}
    <div class="newname">
      <input
        type="text"
        aria-label={kind === 'folder' ? 'New folder name' : 'New collection name'}
        aria-invalid={!!newField.error}
        bind:value={newField.name}
        oninput={() => newField && (newField.error = null)}
        onkeydown={(ev) => {
          if (ev.key === 'Enter') {
            ev.preventDefault();
            confirmNew();
          } else if (ev.key === 'Escape') {
            ev.stopPropagation();
            newField = null;
          }
        }}
      />
      <button type="button" class="small primary" onclick={confirmNew}>OK</button>
      <button type="button" class="small" onclick={() => (newField = null)}>Cancel</button>
    </div>
    <span class="muted small">Name of the new {kind}; <span class="mono">Parent/Child</span> nests. It is created when you place.</span>
    {#if newField.error}<span class="err" role="alert">{newField.error}</span>{/if}
  {/if}
{/snippet}

<style>
  .field select, .field input[type='search'] { width: 100%; }
  .lbl { font-weight: 500; }
  .list { border: 1px solid var(--border); border-radius: 6px; padding: .3rem .5rem; max-height: 9rem; overflow: auto; display: grid; gap: .15rem; }
  .check { display: flex; gap: .5rem; align-items: flex-start; }
  .check input { margin-top: .2rem; }
  .cname { min-width: 0; overflow-wrap: anywhere; flex: 1 1 auto; }
  .newrow button { flex: none; }
  .newact { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-top: .3rem; }
  .newact span { min-width: 0; overflow-wrap: anywhere; }
  .newname { display: flex; gap: .4rem; align-items: center; margin-top: .3rem; min-width: 0; }
  .newname input { flex: 1 1 auto; min-width: 0; width: auto; }
  .newname button { flex: none; }
  .small { font-size: .85rem; }
</style>

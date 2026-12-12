<script lang="ts">
  // Placement picker shared by the place dialog and the bulk place dialog: account, vault
  // (Personal / organization), collections (read-only ones disabled with the reason) and folder.
  // Edits `form` in place; `errs` carries the validation messages keyed by `account`, `vault`,
  // `collections`, `folder`. Idprefix keeps the element ids unique when two pickers exist.
  import {
    NEW_FOLDER_PREFIX,
    PERSONAL,
    defaultCollections,
    filterByName,
    optionsFor,
    orgCollections,
    type PlacementFields,
  } from '../lib/inbox';
  import type { AccountPlacements } from '../lib/types';

  let {
    options,
    form = $bindable(),
    errs,
    idp = 'pl',
  }: { options: AccountPlacements[]; form: PlacementFields; errs: Map<string, string>; idp?: string } = $props();

  let collQuery = $state('');
  let folderQuery = $state('');

  const opts = $derived(optionsFor(options, form.account));
  const colls = $derived(orgCollections(opts, form.vault));
  const writableCount = $derived(colls.filter((c) => c.writable).length);
  const shownColls = $derived(filterByName(colls, collQuery));
  const folders = $derived(opts?.folders ?? []);
  const shownFolders = $derived(filterByName(folders, folderQuery));
  const newFolderName = $derived(form.folder.startsWith(NEW_FOLDER_PREFIX) ? form.folder.slice(NEW_FOLDER_PREFIX.length) : null);

  function setAccount(a: string) {
    form.account = a;
    form.vault = PERSONAL;
    form.collections = [];
    form.folder = '';
  }
  function setVault(v: string) {
    form.vault = v;
    form.collections = defaultCollections(opts, v);
    collQuery = '';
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
      {#each shownColls as c (c.id)}
        <label class="check" class:disabled={!c.writable} title={c.writable ? '' : (c.reason ?? 'read-only')}>
          <input type="checkbox" disabled={!c.writable} checked={form.collections.includes(c.id)} onchange={() => toggleColl(c.id)} />
          <span class="cname">{c.name}{#if !c.writable}{" "}<span class="muted">(not writable: {c.reason ?? 'read-only'})</span>{/if}</span>
        </label>
      {:else}
        <span class="muted">{colls.length === 0 ? 'There are no collections in this organization you can write to.' : 'Nothing matches.'}</span>
      {/each}
    </div>
    {#if errs.get('collections')}<span class="err" role="alert">{errs.get('collections')}</span>{/if}
  </div>
{/if}
<div class="field">
  <label for="{idp}-folder">Folder</label>
  {#if folders.length > 5}<input type="search" aria-label="Search folders" placeholder="Search folders…" bind:value={folderQuery} />{/if}
  <select id="{idp}-folder" bind:value={form.folder}>
    <option value="">(no folder)</option>
    {#if newFolderName !== null}<option value={form.folder}>Create folder “{newFolderName.trim()}”</option>{/if}
    {#each shownFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
    {#each folders.filter((f) => f.id === form.folder && !shownFolders.includes(f)) as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
  </select>
  {#if errs.get('folder')}<span class="err" role="alert">{errs.get('folder')}</span>{/if}
</div>

<style>
  .field select, .field input[type='search'] { width: 100%; }
  .lbl { font-weight: 500; }
  .list { border: 1px solid var(--border); border-radius: 6px; padding: .3rem .5rem; max-height: 9rem; overflow: auto; display: grid; gap: .15rem; }
  .check { display: flex; gap: .5rem; align-items: flex-start; }
  .check input { margin-top: .2rem; }
  .cname { min-width: 0; overflow-wrap: anywhere; }
</style>

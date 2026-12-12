<script lang="ts">
  // Detail / place dialog of an inbox entry (P2.7b). New item: account, vault, collections, folder
  // and the editable proposal. Existing item: shows what will change in the target. Never shows
  // values; secret fields are listed by name and secret id.
  import { untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import {
    NEW_FOLDER_PREFIX,
    PERSONAL,
    buildPlacement,
    diffInfo,
    filterByName,
    findTargetItem,
    initialForm,
    itemPath,
    originInfo,
    optionsFor,
    selectorLabel,
    validateForm,
    defaultCollections,
    orgCollections,
    type PlaceForm,
  } from '../lib/inbox';
  import type { AccountPlacements, InboxEntry, ListedItem } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let {
    api,
    entry,
    onclose,
    ondone,
  }: { api: Api; entry: InboxEntry; onclose: () => void; ondone: () => void } = $props();

  const e = untrack(() => entry);
  const isNew = e.kind === 'new';
  const origin = originInfo(e.secret.origin);

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let options = $state<AccountPlacements[]>([]);
  let target = $state<ListedItem | null>(null);
  let form = $state<PlaceForm>(initialForm(e, []));
  const fieldCount = e.proposal?.fields?.length ?? 0;
  let collQuery = $state('');
  let folderQuery = $state('');
  let confirmReplace = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let askDiscard = $state(false);

  const opts = $derived(optionsFor(options, form.account));
  const colls = $derived(orgCollections(opts, form.vault));
  const writableCount = $derived(colls.filter((c) => c.writable).length);
  const shownColls = $derived(filterByName(colls, collQuery));
  const folders = $derived(opts?.folders ?? []);
  const shownFolders = $derived(filterByName(folders, folderQuery));
  const errs = $derived(isNew ? validateForm(form, opts) : new Map<string, string>());
  const diff = $derived(isNew ? null : diffInfo(e, target));
  const needsConfirm = $derived(diff?.kind === 'replace');
  const canSave = $derived(!loading && !busy && !loadError && (isNew ? errs.size === 0 && options.length > 0 : !needsConfirm || confirmReplace));
  const newFolderName = $derived(form.folder.startsWith(NEW_FOLDER_PREFIX) ? form.folder.slice(NEW_FOLDER_PREFIX.length) : null);

  void (async () => {
    try {
      if (isNew) {
        options = await api.placementOptions();
        form = initialForm(e, options);
      } else {
        target = findTargetItem(e, await api.listItems());
      }
    } catch (x) {
      loadError = String(x);
    } finally {
      loading = false;
    }
  })();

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
  function addField() {
    form.fields.push({ name: '', value: '', kind: 'text' });
  }

  async function save() {
    if (!canSave) return;
    busy = true;
    error = null;
    try {
      await api.inboxPlace(e.secret.secret_id, isNew ? buildPlacement(e, form) : {});
      ondone();
    } catch (x) {
      error = String(x);
    } finally {
      busy = false;
    }
  }
  async function discard() {
    askDiscard = false;
    busy = true;
    error = null;
    try {
      await api.inboxDiscard(e.secret.secret_id);
      ondone();
    } catch (x) {
      error = String(x);
    } finally {
      busy = false;
    }
  }
  function reveal(node: HTMLElement) {
    node.scrollIntoView({ block: 'nearest' });
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal place" role="dialog" aria-modal="true" aria-label="Place inbox entry" tabindex="-1" onkeydown={(ev) => ev.key === 'Escape' && !askDiscard && onclose()}>
    <h2>{isNew ? 'Place new item' : 'Write into existing item'}</h2>

    <dl class="info">
      <dt>Agent</dt><dd>{clean(e.agent_name)}</dd>
      {#if e.secret.purpose}<dt>Purpose</dt><dd>{clean(e.secret.purpose)}</dd>{/if}
      <dt>Origin</dt><dd><span class="pill {origin.tone}">{origin.label}</span> <span class:warnText={origin.tone === 'warn'} class="muted">{origin.hint}</span></dd>
      <dt>Secret</dt>
      <dd>
        <span class="mono">{selectorLabel(e.secret.selector)}</span> <span class="muted">(value hidden)</span><br />
        <span class="mono muted" title="secret_id">{e.secret.secret_id}</span>
      </dd>
    </dl>

    {#if loading}
      <p class="muted">Loading…</p>
    {:else if loadError}
      <p class="banner error" role="alert">{loadError}</p>
    {:else if !isNew}
      <div class="card diff">
        <p class="target"><strong>{clean(target?.item.name ?? e.target ?? e.target_item ?? '')}</strong></p>
        <p class="muted path">{target ? itemPath(target) : 'The target item was not found (deleted, moved or its account is locked).'}</p>
        {#if diff}
          <p class="change {diff.kind}" data-testid="diff">This {diff.text}.</p>
        {/if}
        {#if needsConfirm}
          <label class="check warn"><input type="checkbox" bind:checked={confirmReplace} /> I confirm: replace the current value of this field</label>
        {/if}
      </div>
      <p class="muted">The target item is only changed when you save. The agent's grant keeps working.</p>
    {:else if options.length === 0}
      <p class="banner warn" role="status">No unlocked account. Unlock an account under Servers &amp; Accounts, then try again.</p>
    {:else}
      <div class="field">
        <label for="pl-acc">Account</label>
        <select id="pl-acc" value={form.account} onchange={(ev) => setAccount(ev.currentTarget.value)}>
          {#each options as o (o.account)}<option value={o.account}>{o.account}</option>{/each}
        </select>
        {#if errs.get('account')}<span class="err" role="alert">{errs.get('account')}</span>{/if}
      </div>
      <div class="field">
        <label for="pl-vault">Vault</label>
        <select id="pl-vault" value={form.vault} onchange={(ev) => setVault(ev.currentTarget.value)}>
          <option value={PERSONAL}>Personal</option>
          {#each opts?.orgs ?? [] as o (o.id)}<option value={o.id}>Organization: {o.name}</option>{/each}
        </select>
        {#if errs.get('vault')}<span class="err" role="alert">{errs.get('vault')}</span>{/if}
      </div>
      {#if form.vault !== PERSONAL}
        <div class="field">
          <span class="lbl" id="pl-coll-l">Collections <span class="muted">(required; read-only ones are disabled)</span></span>
          {#if colls.length > 0 && writableCount === 0}
            <p class="banner warn" role="status">None of the collections in this organization is writable for you. Pick another vault or ask an organization admin for write access.</p>
          {/if}
          {#if colls.length > 0}<input type="search" aria-label="Search collections" placeholder="Search collections…" bind:value={collQuery} />{/if}
          <div class="list" role="group" aria-labelledby="pl-coll-l">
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
        <label for="pl-folder">Folder</label>
        {#if folders.length > 5}<input type="search" aria-label="Search folders" placeholder="Search folders…" bind:value={folderQuery} />{/if}
        <select id="pl-folder" bind:value={form.folder}>
          <option value="">(no folder)</option>
          {#if newFolderName !== null}<option value={form.folder}>Create folder “{newFolderName.trim()}”</option>{/if}
          {#each shownFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
          {#each folders.filter((f) => f.id === form.folder && !shownFolders.includes(f)) as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
        </select>
        {#if errs.get('folder')}<span class="err" role="alert">{errs.get('folder')}</span>{/if}
      </div>

      <hr />
      <div class="field">
        <label for="pl-name">Name</label>
        <input id="pl-name" type="text" bind:value={form.name} aria-invalid={errs.has('name')} />
        {#if errs.get('name')}<span class="err" role="alert">{errs.get('name')}</span>{/if}
      </div>
      {#if e.proposal?.kind !== 'secure_note'}
        <div class="field">
          <label for="pl-user">Username</label>
          <input id="pl-user" type="text" bind:value={form.username} />
        </div>
        <div class="field">
          <label for="pl-uris">URIs <span class="muted">(one per line)</span></label>
          <textarea id="pl-uris" rows="2" bind:value={form.uris} aria-invalid={errs.has('uris')}></textarea>
          {#if errs.get('uris')}<span class="err" role="alert">{errs.get('uris')}</span>{/if}
        </div>
      {/if}
      <div class="field">
        <label for="pl-notes">Notes</label>
        <textarea id="pl-notes" rows="2" bind:value={form.notes}></textarea>
      </div>
      <div class="field">
        <span class="lbl">Custom fields <span class="muted">(non-secret)</span></span>
        {#each form.fields as fl, i (i)}
          <div class="frow">
            {#if i < fieldCount}
              <span class="fname mono" title={fl.name}>{fl.name}</span>
            {:else}
              <input type="text" class="fname" aria-label="Field name" placeholder="name" bind:value={fl.name} />
            {/if}
            {#if fl.kind === 'boolean'}
              <label class="check"><input type="checkbox" checked={fl.value === 'true'} onchange={(ev) => (fl.value = ev.currentTarget.checked ? 'true' : 'false')} /> {fl.value === 'true' ? 'true' : 'false'}</label>
            {:else}
              <input type="text" class="fval" aria-label="Value of {fl.name}" bind:value={fl.value} />
            {/if}
            {#if i >= fieldCount}<button type="button" class="small" onclick={() => form.fields.splice(i, 1)} aria-label="Remove field">×</button>{/if}
          </div>
          {#if errs.get(`field:${i}`)}<span class="err" role="alert">{errs.get(`field:${i}`)}</span>{/if}
        {/each}
        <div><button type="button" class="small" onclick={addField}>Add field</button></div>
      </div>
      <p class="muted">
        The secret itself (<span class="mono">{selectorLabel(e.secret.selector)}</span>) is stored as proposed; the agent's grant follows the item.
      </p>
    {/if}

    {#if error}<p class="banner error" role="alert" use:reveal>{error}</p>{/if}
    <div class="actions">
      <button type="button" class="danger left" onclick={() => (askDiscard = true)} disabled={busy}>Discard…</button>
      <button type="button" onclick={onclose}>Cancel</button>
      <button type="button" class="primary" onclick={save} disabled={!canSave}>{busy ? 'Saving…' : isNew ? 'Save' : 'Write value'}</button>
    </div>
  </div>
</div>

{#if askDiscard}
  <ConfirmDialog
    title="Discard inbox entry"
    message="Discard “{clean(e.target ?? e.proposal?.name ?? e.secret.item_name)}”? The staged value is deleted permanently and the agent's grants for it are revoked. This cannot be undone."
    confirmLabel="Discard permanently"
    onconfirm={discard}
    oncancel={() => (askDiscard = false)}
  />
{/if}

<style>
  .place { width: min(40rem, 94vw); min-width: 0; }
  .info { display: grid; grid-template-columns: 5rem minmax(0, 1fr); gap: .15rem .6rem; margin: 0 0 .75rem; }
  .info dt { color: var(--muted); }
  .info dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  .warnText { color: var(--warn); }
  .field input[type='text'], .field select, .field textarea, .field input[type='search'] { width: 100%; }
  textarea { padding: .35rem .5rem; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); resize: vertical; min-width: 0; }
  .lbl { font-weight: 500; }
  .list { border: 1px solid var(--border); border-radius: 6px; padding: .3rem .5rem; max-height: 9rem; overflow: auto; display: grid; gap: .15rem; }
  .check { display: flex; gap: .5rem; align-items: flex-start; }
  .check input { margin-top: .2rem; }
  .cname { min-width: 0; overflow-wrap: anywhere; }
  .check.warn { background: var(--warn-bg); color: var(--warn); padding: .35rem .6rem; border-radius: 6px; margin-top: .4rem; }
  hr { border: 0; border-top: 1px solid var(--border); margin: .5rem 0 .75rem; }
  .frow { display: flex; gap: .4rem; align-items: center; min-width: 0; }
  .fname { flex: 0 0 9rem; min-width: 0; overflow-wrap: anywhere; }
  .fval { flex: 1 1 auto; }
  .frow button { flex: none; }
  .diff p { margin: 0 0 .3rem; }
  .path { overflow-wrap: anywhere; }
  .change { font-weight: 600; }
  .change.replace { color: var(--warn); }
  .change.add { color: var(--ok); }
  .left { margin-right: auto; }
</style>

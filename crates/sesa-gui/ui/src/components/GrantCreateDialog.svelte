<script lang="ts">
  // "New grant" (item chosen with the ItemPicker) and "Duplicate grant" (prefilled from an
  // existing grant): both end in `create_grant`, a grant without an approval request.
  import { withoutHostInventory } from '../lib/itemKind';
  import { untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import { DURATIONS, needsUnlimitedConfirm } from '../lib/duration';
  import { OUTPUT_MODES, clean } from '../lib/format';
  import { blankForm, createInput, differences, duplicateForm } from '../lib/grantCreate';
  import { parseMapping } from '../lib/grantEdit';
  import { hostLabel, hostOptions, type GrantRow } from '../lib/grants';
  import { initRows, problems, toEntries, type Row } from '../lib/mapping';
  import { pickableFields } from '../lib/tree';
  import type { AccountStatus, AgentInfo, Grant, ListedItem, MapEntry } from '../lib/types';
  import ItemPicker from './ItemPicker.svelte';
  import MappingEditor from './MappingEditor.svelte';

  let {
    api,
    agents,
    source = null,
    onclose,
    oncreated,
  }: { api: Api; agents: AgentInfo[]; source?: GrantRow | null; onclose: () => void; oncreated: (g: Grant) => void } = $props();

  const orig = untrack(() => source?.grant ?? null);
  // A paired relay record is not an agent: grants are never created for it.
  const choices = untrack(() => agents.filter((a) => !a.relay));
  let agentId = $state(untrack(() => orig?.agent_id ?? choices[0]?.id ?? ''));
  let form = $state(orig ? duplicateForm(orig) : blankForm());
  let confirmUnlimited = $state(false);
  let items = $state<ListedItem[]>([]);
  let accounts = $state<AccountStatus[]>([]);
  let query = $state('');
  let chosen = $state<ListedItem | null>(null);
  let rows = $state<Row[]>([]);
  let fieldsKnown = $state(false);
  let chosenFields = $state<import('../lib/types').FieldDescriptor[] | undefined>(undefined);
  let busy = $state(false);
  let error = $state<string | null>(null);

  const itemRef = $derived(orig ? orig.item.item_ref : chosen ? chosen.item.id : '');
  const itemName = $derived(orig ? source!.item : chosen ? chosen.item.name : '');
  const errs = $derived(problems(rows));
  const mappingText = $derived(fieldsKnown ? toEntries(rows).map((e) => `${e.target}=${e.selector}`).join(',') : form.mapping.trim());
  const diff = $derived(orig ? differences(orig, { ...form, mapping: mappingText }) : []);
  const canSave = $derived(
    !busy && agentId !== '' && itemRef !== '' && mappingText !== '' && errs.size === 0 && form.reason.trim() !== '' && (!needsUnlimitedConfirm(form.duration) || confirmUnlimited),
  );

  async function loadFields(li: ListedItem, requested: ReturnType<typeof parseMapping>) {
    const selectors = pickableFields(li.item.fields).map((f) => f.selector);
    const suggested: MapEntry[] = await api.mappingSuggest(li.item.name, selectors).catch(() => []);
    chosenFields = li.item.fields;
    rows = initRows(selectors, requested, suggested.concat(requested));
    fieldsKnown = true;
  }

  void (async () => {
    try {
      [items, accounts] = await Promise.all([api.listItems(), api.status()]);
      if (orig) {
        const id = orig.item.item_ref.split('/').pop();
        const li = items.find((i) => i.item.id === id);
        if (li) await loadFields(li, parseMapping(orig.mapping));
      }
    } catch (e) {
      error = String(e);
    }
  })();

  async function choose(li: ListedItem) {
    chosen = li;
    rows = [];
    fieldsKnown = false;
    await loadFields(li, []);
  }

  async function save() {
    if (!canSave) return;
    busy = true;
    error = null;
    try {
      const mapping = fieldsKnown ? await api.mappingBuild(toEntries(rows)) : form.mapping;
      oncreated(await api.createGrant(createInput(agentId, itemRef, { ...form, mapping })));
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  // Screenshot harness: `&pickitem` (mock only) chooses an item right away.
  if (new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('pickitem') && !orig) {
    setTimeout(() => {
      const want = new URLSearchParams(location.search).get('pickitem') || 'NetBox';
      const li = items.find((i) => i.item.name.startsWith(want));
      if (li) void choose(li);
    }, 400);
  }

  function reveal(node: HTMLElement) {
    node.scrollIntoView({ block: 'nearest' });
  }
  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') onclose();
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal create" role="dialog" aria-modal="true" aria-label={orig ? 'Duplicate grant' : 'New grant'} tabindex="-1" onkeydown={onKey}>
    <h2>{orig ? 'Duplicate grant' : 'New grant'}</h2>
    <p class="muted note">
      {orig ? 'Creates an additional grant with the settings below; the original stays as it is.' : 'Creates a grant for an agent without an approval request.'}
    </p>
    <fieldset disabled={busy}>
      <div class="field">
        <label for="gc-agent">Agent</label>
        <select id="gc-agent" bind:value={agentId}>
          {#each choices as a (a.id)}<option value={a.id}>{clean(a.display_name)}{a.bindings.host ? ` [${hostLabel(a.bindings.host)}]` : ''}</option>{/each}
        </select>
      </div>

      <div class="field">
        <span class="lbl">Item</span>
        {#if orig || chosen}
          <div class="chosen">
            <strong>{clean(itemName)}</strong>{#if chosen} <span class="muted">[{chosen.account}]</span>{/if}
            {#if !orig}<button type="button" class="small" onclick={() => { chosen = null; rows = []; fieldsKnown = false; }}>Change</button>{/if}
          </div>
        {:else}
          <div class="treebox">
            <ItemPicker items={withoutHostInventory(items)} {accounts} bind:query showFields={false} onselect={(li) => void choose(li)} />
          </div>
        {/if}
      </div>

      {#if orig || chosen}
        <div class="field">
          <span class="lbl">Fields (mapping)</span>
          {#if fieldsKnown && rows.length > 0}
            <MappingEditor bind:rows fields={chosenFields} />
          {:else}
            <input type="text" class="mono" aria-label="Mapping" bind:value={form.mapping} placeholder="TARGET=selector,..." />
            <span class="muted">The item's fields are not available; the mapping is validated by the daemon.</span>
          {/if}
        </div>
      {/if}

      <div class="field">
        <label for="gc-reason">Reason</label>
        <input id="gc-reason" type="text" bind:value={form.reason} />
      </div>
      <div class="field">
        <label for="gc-dur">Duration</label>
        <select id="gc-dur" bind:value={form.duration}>
          {#each DURATIONS as d (d.value)}<option value={d.value}>{d.label}</option>{/each}
        </select>
        {#if needsUnlimitedConfirm(form.duration)}
          <label class="check warn"><input type="checkbox" bind:checked={confirmUnlimited} /> I confirm: unlimited access until revoked</label>
        {/if}
      </div>
      <div class="field">
        <label for="gc-out">Output the agent may see</label>
        <select id="gc-out" bind:value={form.outputMode}>
          {#each OUTPUT_MODES as m (m.value)}<option value={m.value}>{m.label}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="gc-pat">Allowed commands <span class="muted">(empty = any command)</span></label>
        <input id="gc-pat" type="text" class="mono" bind:value={form.commandPattern} placeholder="psql *  (* any text, ? one character)" />
        {#if orig?.command_exact != null && form.commandPattern.trim() === ''}
          <p class="notice" role="note">The original was bound to one exact command, which is not copied: an empty pattern allows any command (never ssh or scp).</p>
        {/if}
      </div>
      <div class="field">
        <label for="gc-cwd">Working directory prefix <span class="muted">(empty = any)</span></label>
        <input id="gc-cwd" type="text" class="mono" bind:value={form.cwdPrefix} />
      </div>
      <div class="field">
        <span class="lbl">Container binding <span class="muted">(the caller must run in a matching container; empty = any caller, also outside containers)</span></span>
        <div class="ctgrid">
          <label for="gc-ct-img">Image <span class="muted">(glob; without a tag = any tag)</span></label>
          <input id="gc-ct-img" type="text" class="mono" bind:value={form.ctImage} placeholder="ghcr.io/acme/app" />
          <label for="gc-ct-proj">Compose project</label>
          <input id="gc-ct-proj" type="text" class="mono" bind:value={form.ctProject} />
          <label for="gc-ct-svc">Compose service</label>
          <input id="gc-ct-svc" type="text" class="mono" bind:value={form.ctService} />
          <label for="gc-ct-dev">Devcontainer folder</label>
          <input id="gc-ct-dev" type="text" class="mono" bind:value={form.ctDevcontainer} />
          {#if form.ctImageId}
            <label for="gc-ct-id">Image digest</label>
            <input id="gc-ct-id" type="text" class="mono" bind:value={form.ctImageId} />
          {/if}
        </div>
        <button type="button" class="small" onclick={() => { form.ctImage = ''; form.ctImageId = ''; form.ctProject = ''; form.ctService = ''; form.ctDevcontainer = ''; }} disabled={!(form.ctImage || form.ctImageId || form.ctProject || form.ctService || form.ctDevcontainer)}>Clear container binding</button>
        <span class="muted">Image, compose and devcontainer names come from the container runtime of your own user: they scope a grant, they are not a security boundary against other processes of yours.</span>
      </div>
      <div class="field">
        <label for="gc-host">Host binding <span class="muted">(which callers match)</span></label>
        <select id="gc-host" bind:value={form.host}>
          {#each hostOptions(orig?.bindings.host, true) as o (o.value)}<option value={o.value}>{clean(o.label)}</option>{/each}
        </select>
        {#if orig?.bindings.host && orig.bindings.host !== '*'}<span class="remote">Remote grant: bound to {clean(orig.bindings.host)}. The duplicate keeps this host unless you change it.</span>{/if}
      </div>
      <div class="field">
        <label class="chk"><input id="gc-conf" type="checkbox" bind:checked={form.confirmEachUse} /> Confirm every use <span class="muted">(each use of this grant asks for a fresh confirmation)</span></label>
      </div>
    </fieldset>

    {#if orig && diff.length > 0}<p class="muted note">Differs from the original: {diff.join(', ')}.</p>{/if}
    {#if error}<p class="banner error" role="alert" {@attach reveal}>{error}</p>{/if}
    <div class="actions">
      <button type="button" onclick={onclose}>Cancel</button>
      <button type="button" class="primary" onclick={save} disabled={!canSave}>{busy ? 'Creating…' : 'Create grant'}</button>
    </div>
  </div>
</div>

<style>
  .ctgrid { display: grid; grid-template-columns: 11rem minmax(0, 1fr); gap: .25rem .6rem; align-items: center; margin-bottom: .35rem; }
  .create { width: min(44rem, 94vw); min-width: 0; }
  .note { margin: 0 0 .5rem; font-size: .9rem; }
  fieldset { border: 0; padding: 0; margin: 0; min-width: 0; }
  .lbl { font-weight: 500; }
  .chk { display: flex; gap: .5rem; align-items: flex-start; }
  .chk input { margin-top: .2rem; }
  .remote { color: var(--danger); font-size: .9rem; }
  .chosen { display: flex; gap: .5rem; align-items: baseline; flex-wrap: wrap; }
  .treebox { max-height: 14rem; overflow: auto; border: 1px solid var(--border); border-radius: 6px; padding: .3rem .5rem; min-width: 0; }
  .check { display: flex; gap: .5rem; align-items: center; }
  .check.warn { background: var(--warn-bg); color: var(--warn); padding: .35rem .6rem; border-radius: 6px; }
  .field input[type='text'], .field select { width: 100%; }
</style>

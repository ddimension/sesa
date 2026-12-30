<script lang="ts">
  import { untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import { DURATIONS, needsUnlimitedConfirm } from '../lib/duration';
  import { KEEP, buildChanges, claimsValid, editable, formFromGrant, hasChanges, parseMapping } from '../lib/grantEdit';
  import { expiryText, hostLabel, hostOptions, isSshGrant, type GrantRow, commandScope } from '../lib/grants';
  import { OUTPUT_MODES, clean, ts } from '../lib/format';
  import { bindingText } from '../lib/container';
  import { initRows, isEdited, problems, toEntries, type Row } from '../lib/mapping';
  import type { Grant } from '../lib/types';
  import MappingEditor from './MappingEditor.svelte';

  let {
    api,
    row,
    onclose,
    onsaved,
  }: { api: Api; row: GrantRow; onclose: () => void; onsaved: (g: Grant) => void } = $props();

  const g = untrack(() => row.grant);
  const canEdit = editable(g);
  let form = $state(formFromGrant(g));
  let confirmUnlimited = $state(false);
  let rows = $state<Row[]>([]);
  let fieldsKnown = $state(false);
  let itemFields = $state<import('../lib/types').FieldDescriptor[] | undefined>(undefined);
  let busy = $state(false);
  let error = $state<string | null>(null);

  const sshGrant = isSshGrant(g.mapping);
  const errs = $derived(problems(rows));
  const mappingEdited = $derived(fieldsKnown && isEdited(rows, parseMapping(g.mapping)));
  const unlimitedBlocked = $derived(needsUnlimitedConfirm(form.duration) && !confirmUnlimited);
  const noFields = $derived(fieldsKnown && rows.length > 0 && toEntries(rows).length === 0);
  const effective = $derived(buildChanges(g, { ...form, mapping: mappingEdited ? '\u0000edited' : form.mapping }));
  const dirty = $derived(hasChanges(effective));
  const canSave = $derived(canEdit && !busy && dirty && !unlimitedBlocked && errs.size === 0 && !noFields && form.reason.trim() !== '' && claimsValid(form) && !(row.exec && form.commandPattern.trim() === ''));

  // Offer only the fields of the item (if the item can be looked up); else free text.
  void (async () => {
    if (row.exec || sshGrant) return;
    try {
      const itemId = g.item.item_ref.split('/').pop();
      const items = await api.listItems(row.account);
      const found = items.find((i) => i.item.id === itemId);
      if (!found) return;
      const selectors = found.item.fields.map((f) => f.selector);
      let suggested = parseMapping(g.mapping);
      try {
        suggested = suggested.concat(await api.mappingSuggest('', selectors));
      } catch {
        /* suggestions are optional */
      }
      itemFields = found.item.fields;
      rows = initRows(selectors, parseMapping(g.mapping), suggested);
      fieldsKnown = true;
    } catch {
      /* free text fallback */
    }
  })();

  async function save() {
    if (!canSave) return;
    busy = true;
    error = null;
    try {
      const mapping = mappingEdited ? await api.mappingBuild(toEntries(rows)) : form.mapping;
      const changes = buildChanges(g, { ...form, mapping });
      const updated = await api.updateGrant(g.id, changes);
      onsaved(updated);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  // Screenshot harness: `&autosave` (mock only) saves a reason change right away, so the
  // server error of the mock API shows up.
  if (new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('autosave')) {
    setTimeout(() => {
      form.reason += ' (edited)';
      setTimeout(() => void save(), 100);
    }, 300);
  }

  function reveal(node: HTMLElement) {
    node.scrollIntoView({ block: 'nearest' });
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') onclose();
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal edit" role="dialog" aria-modal="true" aria-label="Edit grant" tabindex="-1" onkeydown={onKey}>
    <h2>{canEdit ? 'Edit grant' : 'Grant'} <span class="pill {g.status === 'active' ? 'ok' : g.status === 'revoked' ? 'bad' : 'warn'}">{g.status}</span></h2>
    {#if !canEdit}<p class="banner warn">This grant is {g.status} and cannot be edited.</p>{/if}

    <dl class="info">
      <dt>Agent</dt><dd>{clean(row.agent)}</dd>
      <dt>Project</dt><dd class="mono">{g.bindings.cwd_prefix ? clean(g.bindings.cwd_prefix) : '-'}</dd>
      {#if g.bindings.container}<dt>Container</dt><dd class="mono">{clean(bindingText(g.bindings.container))}</dd>{/if}
      <dt>Host</dt><dd><span class={{ remote: !!g.bindings.host }}>{clean(hostLabel(g.bindings.host))}</span></dd>
      {#if row.exec}
        <dt>Kind</dt><dd><span class="pill">exec</span> <span class="muted">remembered approval of capture-only commands; no item, never grants secret access</span></dd>
      {:else}
        <dt>Item</dt><dd>{clean(row.item)}</dd>
        <dt>Account</dt><dd>{row.account} <span class="muted">({row.instance})</span></dd>
      {/if}
      <dt>Granted</dt><dd>{ts(g.granted_at)} by {clean(g.granted_by)}</dd>
      <dt>Expires</dt><dd>{expiryText(g)}</dd>
      <dt>Uses</dt><dd>{g.uses}, last access {g.last_access_at ? ts(g.last_access_at) : 'never'}</dd>
      <dt>Lease expires</dt><dd>{row.leaseExpires ? ts(row.leaseExpires) : '-'}</dd>
    </dl>

    <fieldset disabled={!canEdit || busy}>
      <div class="field">
        <label for="ge-dur">Duration (counted from now)</label>
        <select id="ge-dur" bind:value={form.duration}>
          <option value={KEEP}>Keep current ({expiryText(g)})</option>
          {#each DURATIONS as d (d.value)}<option value={d.value}>{d.label}</option>{/each}
        </select>
        {#if needsUnlimitedConfirm(form.duration)}
          <label class="check warn"><input type="checkbox" bind:checked={confirmUnlimited} /> I confirm: unlimited access until revoked</label>
        {/if}
        {#if g.status === 'expired' && form.duration !== KEEP}<span class="muted">A new expiry reactivates this grant.</span>{/if}
      </div>

      {#if !row.exec}
      <div class="field">
        <span class="lbl">Fields (mapping)</span>
        {#if sshGrant}
          <span class="mono">ssh.sign</span>
          <span class="muted">Signing with the SSH key (no value is released). The fields cannot be edited; the pattern below restricts the host (<span class="mono">ssh-sign &lt;host&gt; &lt;host key&gt;</span>, empty = any host).</span>
        {:else if fieldsKnown && rows.length > 0}
          <MappingEditor bind:rows fields={itemFields} />
        {:else}
          <input type="text" class="mono" aria-label="Mapping" bind:value={form.mapping} placeholder="TARGET=selector,..." />
          <span class="muted">The item's fields are not available; the mapping is validated by the daemon.</span>
        {/if}
      </div>

      {/if}
      <div class="field">
        <label for="ge-reason">Reason</label>
        <input id="ge-reason" type="text" bind:value={form.reason} />
      </div>
      {#if !row.exec && !sshGrant}
      <div class="field">
        <label for="ge-out">Output the agent may see</label>
        <select id="ge-out" bind:value={form.outputMode}>
          {#each OUTPUT_MODES as m (m.value)}<option value={m.value}>{m.label}</option>{/each}
        </select>
      </div>
      {/if}
      <div class="field">
        <label for="ge-pat">{sshGrant ? 'Allowed hosts' : 'Allowed commands'} <span class="muted">{row.exec ? '(must not be empty)' : sshGrant ? '(empty = any host)' : '(empty = any command)'}</span></label>
        <div class="inline">
          <input id="ge-pat" type="text" class="mono" bind:value={form.commandPattern} placeholder="psql *  (* any text, ? one character)" />
          <button type="button" class="small" onclick={() => (form.commandPattern = '')} disabled={form.commandPattern === ''}>Clear</button>
        </div>
        {#if row.grant.command_exact != null}
          <p class="muted mono">{clean(commandScope(row.grant))}</p>
          <p class="muted">A pattern replaces this binding; remembering the grant needs one.</p>
        {/if}
      </div>
      <div class="field">
        <label for="ge-cwd">Working directory prefix <span class="muted">(empty = any)</span></label>
        <div class="inline">
          <input id="ge-cwd" type="text" class="mono" bind:value={form.cwdPrefix} />
          <button type="button" class="small" onclick={() => (form.cwdPrefix = '')} disabled={form.cwdPrefix === ''}>Clear</button>
        </div>
      </div>
      <div class="field">
        <label for="ge-host">Host binding <span class="muted">(which callers match)</span></label>
        <select id="ge-host" bind:value={form.host}>
          {#each hostOptions(g.bindings.host, false) as o (o.value)}<option value={o.value}>{clean(o.label)}</option>{/each}
        </select>
        {#if form.host === '*'}<span class="muted">Any host: callers from every relay host and local callers match. Only widen when you trust all of them.</span>{/if}
      </div>
      <div class="field">
        <span class="lbl">Container binding <span class="muted">(the caller must run in a matching container; empty = any caller, also outside containers)</span></span>
        <div class="ctgrid">
          <label for="ge-ct-img">Image <span class="muted">(glob; without a tag = any tag)</span></label>
          <input id="ge-ct-img" type="text" class="mono" bind:value={form.ctImage} placeholder="ghcr.io/acme/app" />
          <label for="ge-ct-proj">Compose project</label>
          <input id="ge-ct-proj" type="text" class="mono" bind:value={form.ctProject} />
          <label for="ge-ct-svc">Compose service</label>
          <input id="ge-ct-svc" type="text" class="mono" bind:value={form.ctService} />
          <label for="ge-ct-dev">Devcontainer folder</label>
          <input id="ge-ct-dev" type="text" class="mono" bind:value={form.ctDevcontainer} />
          {#if form.ctImageId}
            <label for="ge-ct-id">Image digest</label>
            <input id="ge-ct-id" type="text" class="mono" bind:value={form.ctImageId} />
          {/if}
        </div>
        <button type="button" class="small" onclick={() => { form.ctImage = ''; form.ctImageId = ''; form.ctProject = ''; form.ctService = ''; form.ctDevcontainer = ''; }} disabled={!(form.ctImage || form.ctImageId || form.ctProject || form.ctService || form.ctDevcontainer)}>Clear container binding</button>
        <span class="muted">Image, compose and devcontainer names come from the container runtime of your own user: they scope a grant, they are not a security boundary against other processes of yours.</span>
      </div>
      {#if (g.bindings.claims?.length ?? 0) > 0 || form.claims !== ''}
      <div class="field">
        <label for="ge-claims">Claim constraints <span class="muted">(CI workload: the token's claims must match all of these; <span class="mono">claim=pattern</span>, space separated, <span class="mono">*</span> and <span class="mono">?</span> match)</span></label>
        <div class="inline">
          <input id="ge-claims" type="text" class="mono" bind:value={form.claims} placeholder="project_path=infra/* ref_protected=true" aria-invalid={!claimsValid(form)} />
          <button type="button" class="small" onclick={() => (form.claims = '')} disabled={form.claims === ''}>Clear</button>
        </div>
        {#if !claimsValid(form)}<span class="err">Use claim=pattern entries separated by spaces.</span>
        {:else if form.claims.trim() === ''}<span class="muted">No constraint: any valid token of this identity matches.</span>{/if}
      </div>
      {/if}
      <div class="field">
        <label class="chk"><input id="ge-conf" type="checkbox" bind:checked={form.confirmEachUse} /> Confirm every use <span class="muted">(each use of this grant asks for a fresh confirmation)</span></label>
      </div>
    </fieldset>

    {#if error}<p class="banner error" role="alert" {@attach reveal}>{error}</p>{/if}
    <div class="actions">
      <button type="button" onclick={onclose}>{canEdit ? 'Cancel' : 'Close'}</button>
      {#if canEdit}<button type="button" class="primary" onclick={save} disabled={!canSave}>{busy ? 'Saving…' : 'Save'}</button>{/if}
    </div>
  </div>
</div>

<style>
  .edit { width: min(44rem, 94vw); min-width: 0; }
  .info { display: grid; grid-template-columns: 7rem minmax(0, 1fr); gap: .15rem .6rem; margin: 0 0 .75rem; }
  .info dt { color: var(--muted); }
  .info dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  fieldset { border: 0; padding: 0; margin: 0; min-width: 0; }
  .inline { display: flex; gap: .4rem; min-width: 0; }
  .inline input { flex: 1 1 auto; }
  .inline button { flex: none; white-space: nowrap; }
  .lbl { font-weight: 500; }
  .chk { display: flex; gap: .5rem; align-items: flex-start; }
  .chk input { margin-top: .2rem; }
  .remote { color: var(--danger); }
  .ctgrid { display: grid; grid-template-columns: 11rem minmax(0, 1fr); gap: .25rem .6rem; align-items: center; margin-bottom: .35rem; }
  .check { display: flex; gap: .5rem; align-items: center; }
  .check.warn { background: var(--warn-bg); color: var(--warn); padding: .35rem .6rem; border-radius: 6px; }
  .field input[type='text'], .field select { width: 100%; }
</style>

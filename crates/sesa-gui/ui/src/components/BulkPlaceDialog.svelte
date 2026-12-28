<script lang="ts">
  // Bulk place dialog (P2.13c): one common placement, optional use of the agents' proposals,
  // a review table with one row per entry and sequential execution with a final report.
  // Never shows values; the daemon API stays per entry (`inbox_place`).
  import { untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import {
    bulkSummary,
    hintsOf,
    canPlace,
    initialForm,
    reviewRows,
    runSequential,
    targetText,
    validateForm,
    type BulkOutcome,
    type PlacementFields,
    type PlaceForm,
  } from '../lib/inbox';
  import type { AccountPlacements, InboxEntry, ListedItem } from '../lib/types';
  import { bulkDefault, buildAutoGrant, type GrantForm } from '../lib/autoGrant';
  import AutoGrantSection from './AutoGrantSection.svelte';
  import PlacementPicker from './PlacementPicker.svelte';

  let {
    api,
    entries,
    onclose,
    ondone,
  }: {
    api: Api;
    entries: InboxEntry[];
    onclose: () => void;
    /** Called when the dialog is closed after a run; `failed` = secret ids that stay selected. */
    ondone: (failed: string[]) => void;
  } = $props();

  // The entries are fixed while the dialog is open (the inbox may reload underneath).
  const all = untrack(() => entries.slice());
  const hasNew = all.some((e) => e.kind === 'new');
  const q = new URLSearchParams(location.search);
  const screenshot = q.has('mock');

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let options = $state<AccountPlacements[]>([]);
  let items = $state<ListedItem[]>([]);
  let common = $state<PlaceForm>(initialForm(all.find((e) => e.kind === 'new') ?? all[0], []));
  let useProposals = $state(all.some((e) => e.kind === 'new' && (e.proposal?.hints?.org || e.hints?.org || e.proposal?.hints?.account || e.hints?.account || e.proposal?.hints?.folder || e.hints?.folder)));
  let grant = $state<GrantForm>(bulkDefault(all));
  let names = $state<Record<string, string>>({});
  let excluded = $state(new Set<string>());
  let confirmed = $state(new Set<string>());
  let running = $state(false);
  let progress = $state<[number, number]>([0, 0]);
  let commonOpen = $state(false);
  let report = $state<BulkOutcome[] | null>(null);
  let confirms = $state(new Set<string>());
  let reportNotes = $state<string[]>([]);
  const firstNew = all.find((e) => e.kind === 'new');
  const fh = firstNew ? hintsOf(firstNew) : {};
  const pickerNames = { folderHint: fh.folder, collectionHint: fh.collections?.[0], project: null, agentName: firstNew?.agent_name };

  const fields = $derived<PlacementFields>(common);
  const rows = $derived(reviewRows(all, { common: fields, useProposals, options, items, names, confirms }));
  const included = $derived(rows.filter((r) => !excluded.has(r.id)));
  const ok = $derived(!loading && !loadError && !running && !report && canPlace(rows, excluded, confirmed));
  const pending = $derived(included.filter((r) => r.needsConfirm && !confirmed.has(r.id)).length);
  const errs = $derived(common.account ? validateForm({ ...common, name: 'x' }, options.find((o) => o.account === common.account) ?? null) : new Map<string, string>());
  // Only the common placement errors that matter when no proposal covers the gap.
  const pickerErrs = $derived(useProposals ? new Map<string, string>() : (() => { const m = new Map(errs); m.delete('name'); return m; })());

  void (async () => {
    try {
      const [o, it] = await Promise.all([hasNew ? api.placementOptions() : Promise.resolve([]), api.listItems()]);
      options = o;
      items = it;
      const first = all.find((e) => e.kind === 'new');
      if (first) common = initialForm(first, o);
      commonOpen = reviewRows(all, { common: first ? initialForm(first, o) : common, useProposals, options: o, items: it, names: {} }).some((r) => r.error);
      if (screenshot && q.has('ack')) confirmed = new Set(all.map((e) => e.secret.secret_id));
      if (screenshot && q.has('autorun')) setTimeout(() => void run(), 0);
    } catch (x) {
      loadError = String(x);
    } finally {
      loading = false;
    }
  })();

  function toggle(set: Set<string>, id: string): Set<string> {
    const n = new Set(set);
    if (!n.delete(id)) n.add(id);
    return n;
  }

  async function run() {
    if (running || report) return;
    running = true;
    const todo = rows.filter((r) => !excluded.has(r.id));
    const byId = new Map(todo.map((r) => [r.id, r]));
    progress = [0, todo.length];
    const seen = new Set<string>();
    report = await runSequential(
      todo.map((r) => ({ id: r.id, name: r.name })),
      async (id) => {
        const row = byId.get(id)!;
        const placement = { ...(row.placement ?? {}) };
        const ag = buildAutoGrant(row.entry, grant);
        if (ag) placement.auto_grant = ag;
        const placed = await api.inboxPlace(id, placement);
        for (const n of placed.notes ?? []) seen.add(n);
        reportNotes = [...seen];
      },
      (d, t) => (progress = [d, t]),
    );
    running = false;
  }
  const failed = $derived((report ?? []).filter((x) => !x.ok));
  function close() {
    if (running) return;
    if (report) ondone(failed.map((x) => x.id));
    else onclose();
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal bulk" role="dialog" aria-modal="true" aria-label="Place selected inbox entries" tabindex="-1" onkeydown={(ev) => ev.key === 'Escape' && close()}>
    <h2>Place {all.length} inbox {all.length === 1 ? 'entry' : 'entries'}</h2>

    {#if loading}
      <p class="muted">Loading…</p>
    {:else if loadError}
      <p class="banner error" role="alert">{loadError}</p>
    {:else if report}
      <p class={['summary', { bad: failed.length > 0 }]} data-testid="report" role="status">{bulkSummary(report)}</p>
      {#if reportNotes.length > 0}
        <ul class="notes">{#each reportNotes as n (n)}<li>{n}</li>{/each}</ul>
      {/if}
      {#if failed.length > 0}
        <p class="muted">Failed entries stay selected in the inbox so that you can correct and retry them.</p>
        <ul class="fails">
          {#each failed as f (f.id)}<li><strong>{clean(f.name)}</strong>: <span class="errtext">{clean(f.error)}</span></li>{/each}
        </ul>
      {/if}
    {:else}
      {#if hasNew && options.length === 0}
        <p class="banner warn" role="status">No unlocked account. Unlock an account under Servers &amp; Accounts, then try again.</p>
      {:else if hasNew}
        <details class="common" bind:open={commonOpen}>
          <summary><strong>Common placement (new items):</strong> <span class="mono">{targetText(common, options)}</span></summary>
          <fieldset disabled={running}>
            <div class="pgrid"><PlacementPicker {options} bind:form={common} errs={pickerErrs} idp="bp" names={pickerNames} /></div>
            <label class="check"><input type="checkbox" checked={common.confirm} onchange={(ev) => { common.confirm = ev.currentTarget.checked; confirms = ev.currentTarget.checked ? new Set(all.map((e) => e.secret.secret_id)) : new Set(); }} /> Confirm every use: apply to all rows <span class="muted">(tick or untick single rows below)</span></label>
          </fieldset>
        </details>
        <label class="check useprop"><input type="checkbox" bind:checked={useProposals} disabled={running} /> Use the agents' proposals where present <span class="muted">(the common placement only fills gaps)</span></label>
      {/if}

      <AutoGrantSection entries={all} bind:form={grant} disabled={running} idp="bg" />

      <div class="scroll">
        <table class="data review" aria-label="Review">
          <thead>
            <tr><th>Place</th><th>Name</th><th>Target / change</th><th>Origin</th><th>Confirm</th><th>Every use</th></tr>
          </thead>
          <tbody>
            {#each rows as r (r.id)}
              {const ex = $derived(excluded.has(r.id))}
              <tr class={{ excluded: ex, attn: !ex && r.needsConfirm, rowerr: !ex && !!r.error }} data-testid="row">
                <td class="narrow"><input type="checkbox" aria-label="Place {clean(r.name)}" checked={!ex} disabled={running} onchange={() => (excluded = toggle(excluded, r.id))} /></td>
                <td class="name">
                  {#if r.entry.kind === 'new'}
                    <input type="text" aria-label="Item name" value={r.name} disabled={ex || running} oninput={(ev) => (names = { ...names, [r.id]: ev.currentTarget.value })} />
                  {:else}
                    <span title={clean(r.name)}>{clean(r.name)}</span>
                  {/if}
                  <div class="muted small">{r.entry.kind === 'new' ? 'new item' : 'existing item'} · {clean(r.entry.agent_name)}</div>
                </td>
                <td>
                  <div>{r.target}</div>
                  {#if r.change}<div class={['change', { overwrite: r.overwrite }]}>{r.change}</div>{/if}
                  {#if r.error && !ex}<div class="err" role="alert">{r.error}</div>{/if}
                </td>
                <td><span class="pill {r.origin.tone}" title={r.origin.hint}>{r.origin.label}</span>{#if r.agentSupplied}<div class="warnText small">was in model context</div>{/if}</td>
                <td class="narrow">
                  {#if r.needsConfirm && !ex}
                    <label class="check warn"><input type="checkbox" checked={confirmed.has(r.id)} disabled={running} onchange={() => (confirmed = toggle(confirmed, r.id))} /> {r.overwrite ? 'overwrite' : 'agent value'}</label>
                  {:else}
                    <span class="muted">-</span>
                  {/if}
                </td>
                <td class="narrow">
                  {#if r.entry.kind === 'new'}
                    <label class="check"><input type="checkbox" aria-label="Confirm every use of {clean(r.name)}" checked={confirms.has(r.id)} disabled={ex || running} onchange={() => (confirms = toggle(confirms, r.id))} /> confirm</label>
                  {:else}
                    <span class="muted">-</span>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if pending > 0}<p class="warnText" role="status">{pending} highlighted {pending === 1 ? 'row needs' : 'rows need'} your confirmation tick before you can place.</p>{/if}
      {#if running}<p role="status" aria-live="polite">Placing {progress[0]} of {progress[1]}…</p>{/if}
    {/if}

    <div class="actions">
      {#if report}
        <button type="button" class="primary" onclick={close}>Close</button>
      {:else}
        <button type="button" onclick={close} disabled={running}>Cancel</button>
        <button type="button" class="primary" onclick={run} disabled={!ok}>{running ? `Placing ${progress[0]} of ${progress[1]}…` : `Place ${included.length}`}</button>
      {/if}
    </div>
  </div>
</div>

<style>
  .bulk { width: min(64rem, 96vw); min-width: 0; }
  .common { border: 1px solid var(--border); border-radius: 8px; margin: 0 0 .5rem; padding: .4rem .75rem; min-width: 0; }
  .common summary { cursor: pointer; overflow-wrap: anywhere; }
  .common fieldset { border: 0; padding: .5rem 0 0; margin: 0; min-width: 0; }
  .pgrid { display: grid; grid-template-columns: repeat(auto-fit, minmax(17rem, 1fr)); gap: 0 .75rem; }
  .useprop { margin-bottom: .5rem; }
  .scroll { overflow: auto; max-width: 100%; border: 1px solid var(--border); border-radius: 6px; }
  table.review { min-width: 42rem; }
  .small { font-size: .8rem; }
  .review .pill { white-space: nowrap; }
  .narrow { width: 1%; white-space: nowrap; }
  .name input[type='text'] { width: 100%; min-width: 8rem; }
  .check { display: flex; gap: .5rem; align-items: flex-start; }
  .check input { margin-top: .2rem; }
  .check.warn { color: var(--warn); }
  .warnText { color: var(--warn); }
  tr.attn td { background: var(--warn-bg); }
  tr.rowerr td { background: var(--danger-bg); }
  tr.excluded td { opacity: .5; }
  .change { font-weight: 600; }
  .change.overwrite { color: var(--warn); }
  .summary { font-size: 1.05rem; font-weight: 600; color: var(--ok); }
  .summary.bad { color: var(--danger); }
  .notes { margin: 0 0 .5rem; padding-left: 1.2rem; color: var(--muted); }
  .fails { margin: 0 0 .5rem; padding-left: 1.2rem; }
  .errtext { color: var(--danger); }
</style>

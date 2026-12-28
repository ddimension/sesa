<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, relativeTime, ts, whyText } from '../lib/format';
  import { ALL, bySource, multiSource } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourcePill from './SourcePill.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import { isReviewing } from '../lib/review';
  import { denyMessage, fitBadge, fromAgent, pendingCommand, pendingKey, pendingReason, pruneKeys, riskBadge } from '../lib/approvalsList';
  import { bulkSummary, runSequential, selectionState, setIds, toggleId } from '../lib/inbox';

  let { api, store }: { api: Api; store: Store } = $props();

  // One list of this computer and all attached hubs; Review opens the full approval dialog
  // (a window of its own) at the clicked request, bound to the request's source. Bulk actions
  // only deny; approving always happens in the approval window, one request at a time.
  let filter = $state(ALL);
  const rows = $derived(bySource(store.allPending, filter));
  const multi = $derived(multiSource(store.sources));
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let selected = $state(new Set<string>());
  let toDeny = $state<{ keys: string[]; agent?: string } | null>(null);
  const keys = $derived(rows.map(pendingKey));
  const allState = $derived(selectionState(keys, selected));
  const chosen = $derived(rows.filter((r) => selected.has(pendingKey(r))));

  // Requests decided elsewhere leave the selection.
  $effect(() => {
    const p = pruneKeys(selected, store.allPending);
    if (p !== selected) selected = p;
  });

  // Screenshot harness (mock only): `&bulkdeny` selects the first three requests and opens the confirmation.
  const q = new URLSearchParams(location.search);
  let preDone = false;
  $effect(() => {
    if (q.has('mock') && q.has('bulkdeny') && !preDone && rows.length >= 3) {
      preDone = true;
      selected = new Set(rows.slice(0, 3).map(pendingKey));
      toDeny = { keys: [...selected] };
    }
  });

  async function review(source: string, id: string) {
    error = null;
    try {
      await api.openApproval({ source, request_id: id });
    } catch (e) {
      error = String(e);
    }
  }
  async function deny() {
    const t = toDeny;
    toDeny = null;
    if (!t) return;
    const todo = rows.filter((r) => t.keys.includes(pendingKey(r)));
    const out = await runSequential(
      todo.map((r) => ({ id: pendingKey(r), name: r.agent_name })),
      (k) => {
        const r = todo.find((x) => pendingKey(x) === k)!;
        return api.forSource(r.source).decide({ request_id: r.id, approve: false });
      },
    );
    const bad = out.filter((o) => !o.ok);
    selected = new Set(bad.map((o) => o.id));
    notice = bulkSummary(out, 'denied') + (bad.length ? ` (${[...new Set(bad.map((o) => o.error))].join('; ')})` : '');
  }
  // the live rows behind the confirmation (decided requests drop out, the count follows)
  const denyRows = $derived(toDeny ? rows.filter((r) => toDeny?.keys.includes(pendingKey(r))) : []);
  const agentCount = (r: (typeof rows)[number]) => fromAgent(rows, r).length;
  function denyAgent(r: (typeof rows)[number]) {
    toDeny = { keys: fromAgent(rows, r).map(pendingKey), agent: r.agent_name };
  }
</script>

<h1>Pending approvals</h1>
<div class="toolbar">
  <SourceFilter sources={store.sources} bind:value={filter} />
  {#if rows.length > 0}
    <label class="check"><input type="checkbox" aria-label="Select all requests" checked={allState === 'all'} indeterminate={allState === 'some'} onchange={(ev) => (selected = setIds(selected, keys, ev.currentTarget.checked))} /> Select all</label>
    {#if chosen.length > 0}
      <strong>{chosen.length} selected</strong>
      <button class="small" onclick={() => (selected = new Set())}>Clear</button>
      <button class="small" onclick={() => (toDeny = { keys: chosen.map(pendingKey) })}>Deny selected…</button>
    {/if}
  {/if}
</div>
{#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
{#if notice}<p class="banner warn" role="status">{notice} <button class="small" onclick={() => (notice = null)}>Dismiss</button></p>{/if}
<div class="scroll">
{#if rows.length === 0}
  <p class="muted">No pending requests{filter === ALL ? '' : ' for this source'}.</p>
{:else}
  <ul class="list">
    {#each rows as p (pendingKey(p))}
      {const cmd = $derived(pendingCommand(p))}
      {const why = $derived(pendingReason(p))}
      {const risk = $derived(riskBadge(p))}
      {const fit = $derived(fitBadge(p))}
      <li class={['card', { picked: selected.has(pendingKey(p)) }]}>
        <input type="checkbox" class="sel" aria-label="Select request of {clean(p.agent_name)}" checked={selected.has(pendingKey(p))} onchange={() => (selected = toggleId(selected, pendingKey(p)))} />
        <div class="txt">
          <div class="head">
            {#if multi}<span class="srcpill-wrap"><SourcePill source={p.source} /></span>{/if}
            <strong>{clean(p.agent_name)}</strong>
            {#if p.kind.type === 'access'}
              requests <strong class="name">{clean(p.kind.item_display ?? p.kind.item)}</strong>
            {:else if p.kind.type === 'pick_item'}
              asks for {p.kind.targets.length} secret{p.kind.targets.length === 1 ? '' : 's'} without naming an item
            {:else if p.kind.type === 'multi'}
              requests {p.kind.parts.length + (p.kind.pick_targets?.length ? 1 : 0)} items in one command
            {:else if p.kind.type === 'capture_command'}
              wants to run a command outside its sandbox
            {:else if p.kind.type === 'send'}
              wants to share <strong class="name">{clean(p.kind.item_display)}</strong> through a Send link
            {:else}
              wants to pair (code <span class="mono">{clean(p.kind.code)}</span>)
            {/if}
          </div>
          {#if cmd}<div class="mono cut1" title={cmd}>$ {cmd}</div>{/if}
          {#if why}<div class="muted cut1" title={p.kind.type === 'access' ? `${whyText(p.kind.why)} - ${why}` : why}>{why}</div>{/if}
          <div class="badges">
            {#if risk}<span class="rbadge {risk.severity}" title="Highest severity of the advisory review findings: open the request to read them">{risk.label}</span>{/if}
            {#if fit}<span class="rbadge {fit.fit === 'mismatch' ? 'high' : 'warn'}" title="The local model says the command does not (fully) serve the stated reason">{fit.label}</span>{/if}
            {#if isReviewing(p.review_state)}<span class="muted" title="The local model is still reviewing; its findings appear here when ready">(model reviewing...)</span>{/if}
            <span class="muted" title={ts(p.created_at)}>{relativeTime(p.created_at)}</span>
          </div>
        </div>
        <div class="acts">
          <button class="primary" onclick={() => review(p.source, p.id)}>Review</button>
          {#if agentCount(p) > 1}
            <button class="small subtle" title="Deny all {agentCount(p)} pending requests of {clean(p.agent_name)}" onclick={() => denyAgent(p)}>Deny all from this agent…</button>
          {/if}
        </div>
      </li>
    {/each}
  </ul>
{/if}
</div>
{#if toDeny}
  <ConfirmDialog
    title="Deny {denyRows.length} request{denyRows.length === 1 ? '' : 's'}"
    message={denyMessage(denyRows.length, toDeny.agent)}
    items={denyRows.map((r) => `${clean(r.agent_name)}: ${clean(pendingCommand(r) ?? pendingReason(r) ?? r.kind.type)}`)}
    confirmLabel="Deny {denyRows.length}"
    onconfirm={deny}
    oncancel={() => (toDeny = null)}
  />
{/if}

<style>
  .list { list-style: none; margin: 0; padding: .5rem; display: grid; gap: .5rem; }
  li { display: flex; justify-content: space-between; align-items: center; gap: .75rem; }
  li.picked { border-color: var(--accent); }
  .txt { min-width: 0; flex: 1 1 auto; overflow-wrap: anywhere; display: grid; gap: .15rem; }
  .cut1 { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sel { flex: none; }
  .acts { flex: none; display: grid; gap: .3rem; justify-items: stretch; }
  .check { display: inline-flex; gap: .35rem; align-items: center; white-space: nowrap; }
  .badges { display: flex; gap: .4rem; align-items: center; flex-wrap: wrap; }
  .srcpill-wrap { margin-right: .4rem; }
  .rbadge { display: inline-block; font-size: .75rem; font-weight: 600; padding: 0 .4rem; border-radius: 999px; border: 1px solid currentColor; }
  .rbadge.high { color: var(--danger); background: var(--danger-bg); }
  .rbadge.warn { color: var(--warn); background: var(--warn-bg); }
</style>

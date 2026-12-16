<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, ts, whyText } from '../lib/format';
  import { ALL, bySource, multiSource } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourcePill from './SourcePill.svelte';
  import { badgeText, isReviewing, worstSeverity } from '../lib/review';

  let { api, store }: { api: Api; store: Store } = $props();

  // One list of this computer and all attached hubs; Review opens the full approval dialog
  // (a window of its own) at the clicked request, bound to the request's source.
  let filter = $state(ALL);
  const rows = $derived(bySource(store.allPending, filter));
  const multi = $derived(multiSource(store.sources));
  let error = $state<string | null>(null);
  async function review(source: string, id: string) {
    error = null;
    try {
      await api.openApproval({ source, request_id: id });
    } catch (e) {
      error = String(e);
    }
  }
</script>

<h1>Pending approvals</h1>
<div class="toolbar">
  <SourceFilter sources={store.sources} bind:value={filter} />
</div>
{#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
<div class="scroll">
{#if rows.length === 0}
  <p class="muted">No pending requests{filter === ALL ? '' : ' for this source'}.</p>
{:else}
  <ul class="list">
    {#each rows as p (p.source + '/' + p.id)}
      <li class="card">
        <div class="txt">
          {#if multi}<span class="srcpill-wrap"><SourcePill source={p.source} /></span>{/if}
          <strong>{clean(p.agent_name)}</strong>
          {#if p.kind.type === 'access'}
            requests <strong class="name">{clean(p.kind.item_display ?? p.kind.item)}</strong>
            <div class="muted clamp2" title={clean(p.kind.reason)}>{whyText(p.kind.why)} &middot; {clean(p.kind.reason)}</div>
          {:else if p.kind.type === 'pick_item'}
            asks for {p.kind.targets.length} secret{p.kind.targets.length === 1 ? '' : 's'} without naming an item
            <div class="muted clamp2" title={clean(p.kind.reason)}>{p.kind.targets.map((t) => clean(t.target)).join(', ')} &middot; {clean(p.kind.reason)}</div>
          {:else if p.kind.type === 'multi'}
            requests {p.kind.parts.length + (p.kind.pick_targets?.length ? 1 : 0)} items in one command
            <div class="muted clamp2" title={clean(p.kind.reason)}>{clean(p.kind.reason)}</div>
          {:else if p.kind.type === 'capture_command'}
            wants to run a command outside its sandbox (output captured, no secrets injected)
            <div class="muted clamp2 mono" title={clean(p.kind.command)}>{clean(p.kind.command)} &middot; {clean(p.kind.reason)}</div>
          {:else if p.kind.type === 'send'}
            wants to share <strong class="name">{clean(p.kind.item_display)}</strong> with a third party through a Send link
            <div class="muted clamp2" title={clean(p.kind.reason)}>{clean(p.kind.recipient_hint)} &middot; {clean(p.kind.reason)}</div>
          {:else}
            wants to pair (code <span class="mono">{clean(p.kind.code)}</span>)
          {/if}
          {#if badgeText(p.findings)}
            <span class="rbadge {worstSeverity(p.findings)}" title="Advisory review findings: open the request to read them">! {badgeText(p.findings)}</span>
          {/if}
          {#if isReviewing(p.review_state)}
            <span class="muted" title="The local model is still reviewing; its findings appear here when ready">(model reviewing...)</span>
          {/if}
          <div class="muted">received {ts(p.created_at)}</div>
        </div>
        <button class="primary" onclick={() => review(p.source, p.id)}>Review</button>
      </li>
    {/each}
  </ul>
{/if}
</div>

<style>
  .list { list-style: none; margin: 0; padding: .5rem; display: grid; gap: .5rem; }
  li { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
  .txt { min-width: 0; overflow-wrap: anywhere; }
  li button { flex: none; }
  .srcpill-wrap { margin-right: .4rem; }
  .rbadge { display: inline-block; font-size: .75rem; font-weight: 600; padding: 0 .4rem; border-radius: 999px; border: 1px solid currentColor; margin-top: .2rem; }
  .rbadge.high { color: var(--danger); background: var(--danger-bg); }
  .rbadge.warn { color: var(--warn); background: var(--warn-bg); }
  .rbadge.info { color: var(--muted); }
</style>

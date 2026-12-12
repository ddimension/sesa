<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, ts, whyText } from '../lib/format';

  let { api, store }: { api: Api; store: Store } = $props();
</script>

<h1>Pending approvals</h1>
{#if store.pending.length === 0}
  <p class="muted">No pending requests.</p>
{:else}
  <div class="scroll"><ul class="list">
    {#each store.pending as p (p.id)}
      <li class="card">
        <div class="txt">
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
          <div class="muted">received {ts(p.created_at)}</div>
        </div>
        <button class="primary" onclick={() => api.openApproval()}>Review</button>
      </li>
    {/each}
  </ul></div>
{/if}

<style>
  .list { list-style: none; margin: 0; padding: .5rem; display: grid; gap: .5rem; }
  li { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
  .txt { min-width: 0; overflow-wrap: anywhere; }
  li button { flex: none; }
</style>

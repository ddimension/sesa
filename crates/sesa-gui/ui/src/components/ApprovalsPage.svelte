<script lang="ts">
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean, ts, whyText } from '../lib/format';

  let { api, store }: { api: Api; store: Store } = $props();

  let busy = $state<string | null>(null);
  let hubError = $state<string | null>(null);
  async function hubDecide(hub: string, id: string, approve: boolean) {
    busy = id;
    hubError = null;
    try {
      await api.hubDecide(hub, id, approve);
    } catch (e) {
      hubError = String(e);
    } finally {
      busy = null;
    }
  }
  const hubRows = $derived(Object.entries(store.hubPending).flatMap(([hub, l]) => l.map((p) => ({ hub, p }))));
  function simple(p: (typeof hubRows)[number]['p']): boolean {
    return p.kind.type === 'access' && p.kind.mode !== 'reveal' && !p.kind.ssh;
  }
</script>

<h1>Pending approvals</h1>
{#if hubError}<p class="banner error" role="alert">{clean(hubError)}</p>{/if}
<div class="scroll">
{#if hubRows.length > 0}
  <ul class="list" aria-label="Approvals on attached hubs">
    {#each hubRows as r (r.hub + r.p.id)}
      <li class="card">
        <div class="txt">
          <span class="pill hubtag" title="Waiting on the hub {clean(r.hub)}">hub: {clean(r.hub)}</span>
          <strong>{clean(r.p.agent_name)}</strong>
          {#if r.p.kind.type === 'access'}
            requests <strong class="name">{clean(r.p.kind.item_display ?? r.p.kind.item)}</strong>
            <div class="muted clamp2" title={clean(r.p.kind.reason)}>{whyText(r.p.kind.why)} &middot; {clean(r.p.kind.reason)}</div>
          {:else if r.p.kind.type === 'pairing'}
            wants to pair (code <span class="mono">{clean(r.p.kind.code)}</span>)
          {:else}
            sent a request that needs grant options
          {/if}
          <div class="muted">received {ts(r.p.created_at)}</div>
        </div>
        <div class="btns">
          {#if simple(r.p)}
            <button class="primary" disabled={busy === r.p.id} onclick={() => hubDecide(r.hub, r.p.id, true)}>Approve once</button>
          {:else}
            <span class="muted" title="sesa --hub {clean(r.hub)} approve">use the CLI</span>
          {/if}
          <button disabled={busy === r.p.id} onclick={() => hubDecide(r.hub, r.p.id, false)}>Deny</button>
        </div>
      </li>
    {/each}
  </ul>
{/if}
{#if store.pending.length === 0 && hubRows.length === 0}
  <p class="muted">No pending requests.</p>
{:else if store.pending.length > 0}
  <ul class="list">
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
  </ul>
{/if}
</div>

<style>
  .list { list-style: none; margin: 0; padding: .5rem; display: grid; gap: .5rem; }
  li { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
  .txt { min-width: 0; overflow-wrap: anywhere; }
  li button { flex: none; }
  .btns { display: flex; gap: .4rem; align-items: center; flex: none; }
  .hubtag { margin-right: .4rem; }
</style>

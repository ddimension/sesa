<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  // A configuration change the daemon holds until an approver confirms it (ADR 0024); used for this
  // computer and for attached hubs. Accepting needs a second click.
  import { clean, ts } from '../lib/format';
  import { bannerText, shortHash } from '../lib/configGuard';
  import type { PendingConfig } from '../lib/types';

  let { p, ondecide, where = null }: { p: PendingConfig; ondecide: (hash: string, accept: boolean) => Promise<void>; where?: string | null } = $props();

  let confirming = $state(false);
  let deciding = $state(false);
  let decideError = $state<string | null>(null);
  async function decide(accept: boolean) {
    deciding = true;
    decideError = null;
    try {
      await ondecide(p.hash, accept);
      confirming = false;
    } catch (e) {
      decideError = String(e);
    } finally {
      deciding = false;
    }
  }
</script>

<section class="card held" role="alert" aria-label="Configuration change waiting for confirmation">
  <h2>Configuration change waiting for confirmation{#if where} <span class="muted">on {clean(where)}</span>{/if}</h2>
  <p>{bannerText(p)} Requested {ts(p.requested_at)} <span class="muted">(file hash {shortHash(p.hash)})</span></p>
  <div class="xscroll tbl"><table class="data fixed" {@attach resizableColumns('held-config')} style="min-width: 28rem">
    <colgroup><col style="width: 38%" /><col /><col /></colgroup>
    <thead><tr><th>Setting</th><th>In effect</th><th>Requested</th></tr></thead>
    <tbody>
      {#each p.weakenings as w (w.key)}
        <tr>
          <td class="cut mono" title={clean(w.key)}>{clean(w.key)}</td>
          <td class="cut" title={clean(w.accepted)}>{clean(w.accepted)}</td>
          <td class="cut req" title={clean(w.requested)}>{clean(w.requested)}</td>
        </tr>
      {/each}
    </tbody>
  </table></div>
  {#if decideError}<p class="banner error" role="alert">{clean(decideError)}</p>{/if}
  <div class="actions">
    {#if confirming}
      <span class="warnline">Apply these weaker settings?</span>
      <button class="danger" onclick={() => decide(true)} disabled={deciding}>Yes, apply</button>
      <button onclick={() => (confirming = false)} disabled={deciding}>Cancel</button>
    {:else}
      <button class="primary" onclick={() => (confirming = true)} disabled={deciding}>Accept…</button>
      <button onclick={() => decide(false)} disabled={deciding}>Reject</button>
    {/if}
  </div>
</section>

<style>
  .held { border-color: var(--warn); }
  .held p { margin: 0 0 .4rem; }
  .held .actions { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-top: .5rem; }
  .warnline { color: var(--warn); font-size: .85rem; margin-top: .2rem; }
  .req { color: var(--danger); font-weight: 600; }
</style>

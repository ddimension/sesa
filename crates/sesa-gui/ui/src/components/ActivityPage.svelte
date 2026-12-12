<script lang="ts">
  import type { Store } from '../lib/store.svelte';
  import { auditLine, ts } from '../lib/format';
  import { remoteHostOf } from '../lib/grants';

  let { store }: { store: Store } = $props();
</script>

<h1>Activity</h1>
{#if store.error}<p class="banner error" role="alert">{store.error}</p>{/if}
{#if store.audit.length === 0}
  <p class="muted">No events yet.</p>
{:else}
  <div class="scroll">
  <table class="data fixed">
    <colgroup><col style="width: 10.5rem" /><col /><col style="width: 35%" /></colgroup>
    <thead><tr><th>Time</th><th>Event</th><th>Caller</th></tr></thead>
    <tbody>
      {#each store.audit as e, i (e.timestamp + i)}
        <tr>
          <td class="muted cut">{ts(e.timestamp)}</td>
          <td class="cut" title={auditLine(e)}>{auditLine(e)}</td>
          <td class="muted cut" title={e.caller ?? ''}>{#if remoteHostOf(e.caller ?? '') !== null}<span class="pill rem" title="Remote caller: process details are reported by the relay, not verified">remote</span> {/if}{e.caller ?? ''}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  </div>
{/if}

<style>
  .pill.rem { font-size: .75rem; padding: 0 .4rem; color: var(--danger); }
</style>

<script lang="ts">
  import type { Store } from '../lib/store.svelte';
  import { auditLine, ts } from '../lib/format';

  let { store }: { store: Store } = $props();
</script>

<h1>Activity</h1>
{#if store.error}<p class="banner error" role="alert">{store.error}</p>{/if}
{#if store.audit.length === 0}
  <p class="muted">No events yet.</p>
{:else}
  <table>
    <thead><tr><th>Time</th><th>Event</th><th>Caller</th></tr></thead>
    <tbody>
      {#each store.audit as e, i (e.timestamp + i)}
        <tr>
          <td class="muted">{ts(e.timestamp)}</td>
          <td>{auditLine(e)}</td>
          <td class="muted">{e.caller ?? ''}</td>
        </tr>
      {/each}
    </tbody>
  </table>
{/if}

<style>
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; border-bottom: 1px solid var(--border); padding: .3rem .5rem; }
  td { padding: .3rem .5rem; border-bottom: 1px solid var(--border); vertical-align: top; }
</style>

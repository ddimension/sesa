<script lang="ts">
  // Small banner for sources that could not be read; the rest of the page keeps working.
  import { clean } from '../lib/format';
  let { errors }: { errors: Record<string, string> } = $props();
  const lines = $derived(Object.values(errors));
</script>

{#if lines.length > 0}
  <p class="banner warn" role="status">
    {#each lines as l (l)}<span class="line">{clean(l)}</span>{/each}
  </p>
{/if}

<style>
  .line { display: block; }
</style>

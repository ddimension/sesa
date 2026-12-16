<script lang="ts">
  // Filter "All / This computer / <hub>" of a merged list; hidden while no hub is attached.
  import { clean } from '../lib/format';
  import { ALL, multiSource, type Source } from '../lib/sources';
  let { sources, value = $bindable(ALL), all = true, label = 'Filter by source' }: { sources: Source[]; value?: string; all?: boolean; label?: string } = $props();
</script>

{#if multiSource(sources)}
  <select aria-label={label} bind:value>
    {#if all}<option value={ALL}>All sources</option>{/if}
    {#each sources as s (s.id)}<option value={s.id}>{s.kind === 'local' ? s.label : clean(s.label)}{s.reachable ? '' : ` (${s.why ?? 'unreachable'})`}</option>{/each}
  </select>
{/if}

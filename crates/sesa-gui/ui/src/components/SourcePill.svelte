<script lang="ts">
  // Pill that names the source of a row: "local" or the hub name (package A1b).
  import { clean } from '../lib/format';
  import { LOCAL, pillLabel } from '../lib/sources';
  let { source }: { source: string } = $props();
</script>

<span class={['srcpill', { hub: source !== LOCAL }]} title={source === LOCAL ? 'This computer' : `Attached hub ${clean(source)}`}>{clean(pillLabel(source))}</span>

<style>
  .srcpill { display: inline-block; padding: 0 .4rem; border-radius: 999px; border: 1px solid var(--border); font-size: .72rem; line-height: 1.3; color: var(--muted); white-space: nowrap; max-width: 10rem; overflow: hidden; text-overflow: ellipsis; vertical-align: baseline; flex: none; }
  .srcpill.hub { color: var(--accent); border-color: var(--accent); }
</style>

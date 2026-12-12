<script lang="ts">
  import { problems, rename, toggle, type Row } from '../lib/mapping';

  let { rows = $bindable() }: { rows: Row[] } = $props();
  const errs = $derived(problems(rows));
</script>

<table class="rows">
  <caption class="sr-only">Fields to grant and their target names</caption>
  <thead>
    <tr><th>Grant</th><th>Field</th><th>Target name</th></tr>
  </thead>
  <tbody>
    {#each rows as r (r.selector)}
      <tr>
        <td>
          <input type="checkbox" checked={r.included} aria-label="Grant {r.selector}" onchange={() => (rows = toggle(rows, r.selector))} />
        </td>
        <td class="mono">{r.selector}</td>
        <td>
          <input
            type="text"
            value={r.target}
            disabled={!r.included}
            aria-label="Target name for {r.selector}"
            aria-invalid={errs.has(r.selector)}
            oninput={(e) => (rows = rename(rows, r.selector, e.currentTarget.value))}
          />
          {#if errs.has(r.selector)}<div class="err" role="alert">{errs.get(r.selector)}</div>{/if}
        </td>
      </tr>
    {/each}
  </tbody>
</table>

<style>
  .rows { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 500; color: var(--muted); padding: .2rem .4rem; white-space: nowrap; }
  td { padding: .2rem .4rem; vertical-align: top; }
  .err { color: var(--danger); font-size: .85rem; }
</style>

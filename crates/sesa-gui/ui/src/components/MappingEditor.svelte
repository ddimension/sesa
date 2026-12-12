<script lang="ts">
  import { assignTarget, problems, rename, toggle, type Row } from '../lib/mapping';

  // `targets`: fixed target names (item-less requests): each field is assigned to one of them
  // (or to none) instead of typing a name.
  let { rows = $bindable(), targets = undefined }: { rows: Row[]; targets?: string[] } = $props();
  const errs = $derived(problems(rows));
</script>

<table class="rows">
  <caption class="sr-only">Fields to grant and their target names</caption>
  <thead>
    <tr><th>{targets ? 'Used' : 'Grant'}</th><th>Field</th><th>Target name</th></tr>
  </thead>
  <tbody>
    {#each rows as r (r.selector)}
      <tr>
        <td>
          {#if targets}
            <span class="muted">{r.included ? '✓' : ''}</span>
          {:else}
            <input type="checkbox" checked={r.included} aria-label="Grant {r.selector}" onchange={() => (rows = toggle(rows, r.selector))} />
          {/if}
        </td>
        <td class="mono">{r.selector}</td>
        <td>
          {#if targets}
            <select
              value={r.included ? r.target : ''}
              aria-label="Target for {r.selector}"
              aria-invalid={errs.has(r.selector)}
              onchange={(e) => (rows = assignTarget(rows, r.selector, e.currentTarget.value))}
            >
              <option value="">(not used)</option>
              {#each targets as t (t)}<option value={t}>{t}</option>{/each}
            </select>
          {:else}
          <input
            type="text"
            value={r.target}
            disabled={!r.included}
            aria-label="Target name for {r.selector}"
            aria-invalid={errs.has(r.selector)}
            oninput={(e) => (rows = rename(rows, r.selector, e.currentTarget.value))}
          />
          {/if}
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
  select { width: 100%; min-width: 0; }
  .err { color: var(--danger); font-size: .85rem; }
</style>

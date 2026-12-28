<script lang="ts">
  import { assignTarget, problems, rename, toggle, type Row } from '../lib/mapping';
  import { fieldName, fieldType } from '../lib/tree';
  import { isAttachmentSelector, attachmentName } from '../lib/mapping';
  import { formatSize } from '../lib/format';
  import type { FieldDescriptor } from '../lib/types';

  // `targets`: fixed target names (item-less requests): each field is assigned to one of them
  // (or to none) instead of typing a name.
  // `fields`/`kind`: descriptors of the item, to show human names and the type of each field
  // (`linked -> password`, `secret`).
  let { rows = $bindable(), targets = undefined, fields = undefined, kind = '' }: { rows: Row[]; targets?: string[]; fields?: FieldDescriptor[]; kind?: string } = $props();
  const desc = (sel: string) => fields?.find((f) => f.selector === sel);
  const errs = $derived(problems(rows));
  const hasFile = $derived(rows.some((r) => isAttachmentSelector(r.selector)));
  const sizeOf = (sel: string) => desc(sel)?.size;
</script>

{#if hasFile}
  <p class="muted hint">Attachments are delivered to the command as a file path (the target names the environment variable holding the path), never as a value. <span class="mono">*</span> does not include them.</p>
{/if}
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
        <td class="mono">
          {#if desc(r.selector)}
            {const d = $derived(desc(r.selector)!)}
            {fieldName(kind, d)}{#if fieldType(d) !== fieldName(kind, d)}&nbsp; <span class="muted">{fieldType(d)}</span>{/if}
          {:else if isAttachmentSelector(r.selector)}
            {attachmentName(r.selector) ?? r.selector}&nbsp; <span class="muted">attachment{#if sizeOf(r.selector) != null}, {formatSize(sizeOf(r.selector)!)}{/if}</span>
          {:else}{r.selector}{/if}
        </td>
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
  .hint { margin: .3rem 0 0; font-size: .85rem; overflow-wrap: anywhere; }
  .err { color: var(--danger); font-size: .85rem; }
</style>

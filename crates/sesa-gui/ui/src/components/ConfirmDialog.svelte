<script lang="ts">
  let {
    title,
    message,
    confirmLabel = 'Confirm',
    danger = true,
    items = [],
    optionLabel = '',
    optionChecked = $bindable(false),
    onconfirm,
    oncancel,
  }: { title: string; message: string; confirmLabel?: string; danger?: boolean; items?: string[]; optionLabel?: string; optionChecked?: boolean; onconfirm: () => void; oncancel: () => void } = $props();
</script>

<div class="overlay" role="presentation">
  <div class="modal" role="alertdialog" aria-modal="true" aria-label={title} tabindex="-1" onkeydown={(e) => e.key === 'Escape' && oncancel()}>
    <h2>{title}</h2>
    <p>{message}</p>
    {#if items.length > 0}
      <ul class="names" aria-label="Affected entries">
        {#each items as n, i (i)}<li>{n}</li>{/each}
      </ul>
    {/if}
    {#if optionLabel}
      <label class="opt"><input type="checkbox" bind:checked={optionChecked} /> {optionLabel}</label>
    {/if}
    <div class="actions">
      <!-- svelte-ignore a11y_autofocus -->
      <button autofocus onclick={oncancel}>Cancel</button>
      <button class={danger ? 'danger' : 'primary'} onclick={onconfirm}>{confirmLabel}</button>
    </div>
  </div>
</div>

<style>
  .opt { display: flex; gap: .4rem; align-items: flex-start; margin: .4rem 0; }
  .names { margin: 0 0 .5rem; padding: .3rem .5rem .3rem 1.5rem; max-height: 10rem; overflow: auto; border: 1px solid var(--border); border-radius: 6px; }
  .names li { overflow-wrap: anywhere; }
</style>

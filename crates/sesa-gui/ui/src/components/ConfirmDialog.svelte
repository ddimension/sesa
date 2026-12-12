<script lang="ts">
  let {
    title,
    message,
    confirmLabel = 'Confirm',
    danger = true,
    onconfirm,
    oncancel,
  }: { title: string; message: string; confirmLabel?: string; danger?: boolean; onconfirm: () => void; oncancel: () => void } = $props();
</script>

<div class="overlay" role="presentation">
  <div class="modal" role="alertdialog" aria-modal="true" aria-label={title} tabindex="-1" onkeydown={(e) => e.key === 'Escape' && oncancel()}>
    <h2>{title}</h2>
    <p>{message}</p>
    <div class="actions">
      <!-- svelte-ignore a11y_autofocus -->
      <button autofocus onclick={oncancel}>Cancel</button>
      <button class={danger ? 'danger' : 'primary'} onclick={onconfirm}>{confirmLabel}</button>
    </div>
  </div>
</div>

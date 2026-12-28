<script lang="ts">
  // Text clamped to a few lines with a "more" toggle (long reasons must not push the controls
  // out of the window). The toggle only appears when the text really is cut.
  import { onMount } from 'svelte';

  let { text, lines = 3 }: { text: string; lines?: number } = $props();
  let open = $state(false);
  let cut = $state(false);
  let el = $state<HTMLElement | null>(null);

  function measure() {
    if (!el || open) return;
    cut = el.scrollHeight > el.clientHeight + 1;
  }
  $effect(() => {
    void text;
    void lines;
    queueMicrotask(measure);
  });
  onMount(() => {
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  });
</script>

<div class={['clamp', { open }]} style="--lines: {lines}" bind:this={el}>{text}</div>
{#if cut || open}
  <button type="button" class="small more" aria-expanded={open} onclick={() => (open = !open)}>{open ? 'less' : 'more'}</button>
{/if}

<style>
  .clamp { white-space: pre-wrap; overflow-wrap: anywhere; display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: var(--lines); line-clamp: var(--lines); overflow: hidden; }
  .clamp.open { display: block; -webkit-line-clamp: unset; line-clamp: unset; max-height: 18em; overflow: auto; }
  .more { margin-top: .15rem; }
</style>

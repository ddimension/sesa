<script lang="ts">
  // Advisory review findings of a request (ADR 0037): shown only when there are some; never
  // changes the decision. Severity: high red, warn amber, info muted.
  import type { ReviewFinding, ReviewState } from '../lib/types';
  import { findingCode, findingMessage, severityLabel, isReviewing, sortedFindings, sourceLabel } from '../lib/review';

  let { findings, state }: { findings: ReviewFinding[] | undefined; state?: ReviewState } = $props();
  const list = $derived(sortedFindings(findings));
</script>

{#if list.length > 0 || isReviewing(state)}
  <section class="findings" aria-label="Review findings (advisory)">
    <h2>Review <span class="muted">(advisory, does not decide)</span></h2>
    <ul>
      {#each list as f, i (i + f.code)}
        <li class={f.severity}>
          <span class="sev">{severityLabel(f.severity)}</span>
          <span class="msg">{findingMessage(f)} <span class="code mono">{findingCode(f)}</span></span>
          <span class="src muted">source: {sourceLabel(f.source)}</span>
        </li>
      {/each}
    </ul>
    {#if isReviewing(state)}
      <p class="running muted" role="status"><span class="dots" aria-hidden="true"></span>Local model is reviewing...</p>
    {/if}
  </section>
{/if}

<style>
  .findings { border: 1px solid var(--border, #d0d7de); border-radius: 6px; padding: .35rem .6rem; margin: 0 0 .5rem; min-width: 0; }
  h2 { margin: 0 0 .2rem; font-size: .85rem; font-weight: 600; }
  ul { list-style: none; margin: 0; padding: 0; display: grid; gap: .2rem; }
  li { display: grid; grid-template-columns: 4.5rem minmax(0, 1fr) auto; gap: .5rem; align-items: baseline; font-size: .85rem; border-left: 3px solid transparent; padding-left: .4rem; }
  .running { margin: .25rem 0 0; font-size: .8rem; display: flex; align-items: center; gap: .4rem; }
  .dots { width: .6rem; height: .6rem; border-radius: 50%; background: currentColor; opacity: .5; animation: pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 0%, 100% { opacity: .2; } 50% { opacity: .7; } }
  @media (prefers-reduced-motion: reduce) { .dots { animation: none; } }
  .sev { font-weight: 600; }
  .msg { overflow-wrap: anywhere; }
  .code { font-size: .75rem; opacity: .75; }
  .src { font-size: .75rem; white-space: nowrap; }
  li.high { border-left-color: var(--danger); }
  li.high .sev { color: var(--danger); }
  li.warn { border-left-color: var(--warn); }
  li.warn .sev { color: var(--warn); }
  li.info .sev { color: var(--muted); }
  @media (max-width: 560px) {
    li { grid-template-columns: 4rem minmax(0, 1fr); }
    .src { grid-column: 2; }
  }
</style>

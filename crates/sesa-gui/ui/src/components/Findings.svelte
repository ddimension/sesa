<script lang="ts">
  // Advisory review of a request (ADR 0037): the model's summary first, then the fit badge, the
  // findings with their quoted evidence, and a narrower hint; the deep review (R3) below. Shown
  // only when there is something; never changes the decision. Severity: high red, warn amber,
  // info muted.
  import type { PendingApproval, ReviewDetail } from '../lib/types';
  import {
    canDeepReview,
    collapsedGroups,
    deepTitle,
    droppedNote,
    evidenceText,
    expandedFindings,
    findingCode,
    findingMessage,
    groupLabel,
    fitLabel,
    hasDetail,
    isReviewing,
    isUnverified,
    MODEL_TEXT,
    narrowerText,
    proseText,
    severityLabel,
    sortedFindings,
    sourceLabel,
  } from '../lib/review';

  let {
    pending,
    ondeep,
    busy = false,
  }: {
    pending: PendingApproval | undefined;
    /** Starts the deep review; the parent wraps it in the key guard. */
    ondeep?: (e: MouseEvent) => void;
    busy?: boolean;
  } = $props();
  const list = $derived(sortedFindings(pending?.findings));
  // Collapsed by default: High findings stay expanded, the others are one line per severity.
  let expanded = $state(false);
  let shownFor: string | undefined;
  $effect(() => {
    const id = pending?.id;
    if (id !== shownFor) {
      shownFor = id;
      expanded = false;
    }
  });
  const total = $derived(list.length + (pending?.deep?.findings?.length ?? 0));
  const collapsible = $derived(
    [...list, ...(pending?.deep?.findings ?? [])].some((f) => f.severity !== 'high'),
  );
  const detail = $derived(pending?.review);
  const deep = $derived(pending?.deep);
  const deepRunning = $derived(isReviewing(pending?.deep_state));
  const showBox = $derived(
    list.length > 0 || isReviewing(pending?.review_state) || hasDetail(detail) || !!deep || deepRunning || canDeepReview(pending),
  );
</script>

{#snippet prose(d: ReviewDetail)}
  {#if d.summary}<p class="summary">{proseText(d.summary)} <span class="muted modeltag">({MODEL_TEXT})</span></p>{/if}
  {#if d.fit}
    <p class="fit {d.fit}"><span class="badge" title="The model's opinion, not a check: text of the request can steer it">{fitLabel(d.fit)}</span> <span class="muted modeltag">({MODEL_TEXT})</span>{#if d.fit_reason} <span class="reason">{proseText(d.fit_reason, 600)}</span>{/if}</p>
  {/if}
{/snippet}

{#snippet items(all: ReturnType<typeof sortedFindings>)}
  {const fs = $derived(expanded ? all : expandedFindings(all))}
  {#if fs.length > 0 || (!expanded && collapsedGroups(all).length > 0)}
    <ul>
      {#each fs as f, i (i + f.code)}
        <li class={f.severity}>
          <span class="sev">{severityLabel(f.severity)}</span>
          <span class="msg">
            {findingMessage(f)} <span class="code mono">{findingCode(f)}</span>
            {#if evidenceText(f)}<code class="evidence mono">{evidenceText(f)}</code>{/if}
            {#if isUnverified(f)}<span class="unverified muted">no quoted evidence</span>{/if}
          </span>
          <span class="src muted">source: {sourceLabel(f.source)}</span>
        </li>
      {/each}
      {#if !expanded}
        {#each collapsedGroups(all) as g (g.severity)}
          <li class="{g.severity} group" title={g.first}>
            <span class="sev">{groupLabel(g.severity, g.count)}</span>
            <span class="msg one">{g.first}</span>
          </li>
        {/each}
      {/if}
    </ul>
  {/if}
{/snippet}

{#snippet foot(d: ReviewDetail)}
  {#if narrowerText(d)}<p class="narrower"><strong>Narrower:</strong> {narrowerText(d)}</p>{/if}
  {#if droppedNote(d)}<p class="dropped muted">{droppedNote(d)}</p>{/if}
{/snippet}

{#if showBox}
  <section class="findings" aria-label="Review (advisory)">
    <h2>Review <span class="muted">(advisory, does not decide{#if detail?.model}; {proseText(detail.model, 80)}{/if})</span></h2>
    {#if detail}{@render prose(detail)}{/if}
    {@render items(list)}
    {#if collapsible}
      <p class="toggle"><button type="button" class="small" aria-expanded={expanded} onclick={() => (expanded = !expanded)}>{expanded ? 'Collapse findings' : `Show all ${total} finding${total === 1 ? '' : 's'}`}</button></p>
    {/if}
    {#if detail}{@render foot(detail)}{/if}
    {#if isReviewing(pending?.review_state)}
      <p class="running muted" role="status"><span class="dots" aria-hidden="true"></span>Local model is reviewing...</p>
    {/if}
    {#if canDeepReview(pending) && ondeep}
      <p class="deepbtn"><button type="button" onclick={ondeep} disabled={busy}>Deep review</button></p>
    {/if}
    {#if deepRunning}
      <p class="running muted" role="status"><span class="dots" aria-hidden="true"></span>Deep review is running (a larger model can take a minute)...</p>
    {/if}
    {#if deep}
      <div class="deep">
        <h3>{deepTitle(deep)}</h3>
        {@render prose(deep)}
        {@render items(sortedFindings(deep.findings))}
        {@render foot(deep)}
      </div>
    {/if}
  </section>
{/if}

<style>
  .findings { border: 1px solid var(--border, #d0d7de); border-radius: 6px; padding: .35rem .6rem; margin: 0; min-width: 0; }
  h2 { margin: 0 0 .2rem; font-size: .85rem; font-weight: 600; }
  ul { list-style: none; margin: 0; padding: 0; display: grid; gap: .2rem; }
  li { display: grid; grid-template-columns: 4.5rem minmax(0, 1fr) auto; gap: .5rem; align-items: baseline; font-size: .85rem; border-left: 3px solid transparent; padding-left: .4rem; }
  h3 { margin: .1rem 0 .2rem; font-size: .85rem; font-weight: 600; }
  .summary { margin: 0 0 .25rem; font-size: .88rem; overflow-wrap: anywhere; }
  .fit { margin: 0 0 .3rem; font-size: .85rem; }
  .fit .badge { font-weight: 600; padding: 0 .4rem; border-radius: 999px; border: 1px solid currentColor; font-size: .78rem; }
  .modeltag { font-size: .72rem; }
  .fit.partial .badge { color: var(--warn); }
  .fit.mismatch .badge { color: var(--danger); }
  .fit .reason { overflow-wrap: anywhere; }
  .evidence { display: block; margin-top: .1rem; padding: .05rem .3rem; font-size: .78rem; background: rgba(127, 127, 127, .12); border-radius: 3px; white-space: pre-wrap; overflow-wrap: anywhere; }
  .unverified { font-size: .72rem; margin-left: .3rem; }
  .narrower, .dropped { margin: .3rem 0 0; font-size: .82rem; overflow-wrap: anywhere; }
  .toggle { margin: .3rem 0 0; }
  li.group { grid-template-columns: 4.5rem minmax(0, 1fr); }
  li.group .one { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  li.group.warn { border-left-color: var(--warn); }
  li.group.warn .sev { color: var(--warn); }
  li.group.info .sev { color: var(--muted); }
  .deepbtn { margin: .35rem 0 0; }
  .deep { margin-top: .5rem; padding-top: .35rem; border-top: 1px dashed var(--border, #d0d7de); }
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

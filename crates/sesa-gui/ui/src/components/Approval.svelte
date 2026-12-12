<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import type { ApprovalContext, PendingApproval } from '../lib/types';
  import { DEFAULT_DURATION, DURATIONS, approveEnabled, formatSecs, needsUnlimitedConfirm, parseRenew } from '../lib/duration';
  import { initRows, isEdited, problems, toEntries, type Row } from '../lib/mapping';
  import { type PatternChoice, patternSuggestions, resolvePattern } from '../lib/pattern';
  import { OUTPUT_MODES, anchorLabel, clean, ts, whyText } from '../lib/format';
  import type { OutputMode } from '../lib/types';
  import { fitWindow } from '../lib/autosize';
  import MappingEditor from './MappingEditor.svelte';

  let { api, store }: { api: Api; store: Store } = $props();

  let selected = $state<string | null>(null);
  const queue = $derived(store.pending);
  const current = $derived<PendingApproval | undefined>(queue.find((p) => p.id === selected) ?? queue[0]);
  const index = $derived(current ? queue.findIndex((p) => p.id === current.id) : -1);

  let ctx = $state<ApprovalContext | null>(null);
  let rows = $state<Row[]>([]);
  let duration = $state(DEFAULT_DURATION);
  let confirmUnlimited = $state(false);
  let renewText = $state('1h');
  let outputMode = $state<OutputMode>('masked');
  let patternChoice = $state<PatternChoice>('any');
  let customPattern = $state('');
  let repromptName = $state('');
  let confirmReveal = $state(false);
  let showEditor = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let shownAt = $state(Date.now());
  let now = $state(Date.now());
  let wrapEl = $state<HTMLElement | null>(null);
  let headEl = $state<HTMLElement | null>(null);
  let contentEl = $state<HTMLElement | null>(null);
  let footEl = $state<HTMLElement | null>(null);

  const timer = setInterval(() => (now = Date.now()), 100);
  onDestroy(() => clearInterval(timer));

  const access = $derived(current?.kind.type === 'access' ? current.kind : null);
  const renewing = $derived(access?.why === 'lease_expired');
  const reveal = $derived(access?.mode === 'reveal');
  const suggestions = $derived(patternSuggestions(access?.command));
  const errs = $derived(problems(rows));
  const renewSecs = $derived(parseRenew(renewText));
  const edited = $derived(ctx ? isEdited(rows, ctx.requested) : false);

  // (Re)initialise the form whenever the displayed request changes.
  let loadedId: string | null = null;
  $effect(() => {
    const id = current?.id ?? null;
    if (id === loadedId) return;
    loadedId = id;
    untrack(() => reset(current));
  });

  async function reset(p: PendingApproval | undefined) {
    ctx = null;
    error = null;
    shownAt = Date.now();
    duration = DEFAULT_DURATION;
    confirmUnlimited = false;
    outputMode = 'masked';
    patternChoice = 'any';
    customPattern = '';
    repromptName = '';
    confirmReveal = false;
    showEditor = false;
    rows = [];
    if (!p) return;
    try {
      const c = await api.approvalContext(p.id);
      if (current?.id !== p.id) return;
      ctx = c;
      renewText = formatSecs(c.renew_secs);
      rows = initRows(c.selectors, c.requested, c.suggested);
    } catch (e) {
      error = String(e);
    }
  }

  // Fit the window height to the content (header + content + footer); debounced.
  $effect(() => {
    if (!wrapEl || !headEl || !contentEl || !footEl) return;
    let t: ReturnType<typeof setTimeout> | undefined;
    const fit = () => {
      clearTimeout(t);
      t = setTimeout(() => {
        const cs = getComputedStyle(wrapEl!);
        const gap = parseFloat(cs.rowGap) || 0;
        const pad = (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
        void fitWindow(pad + gap * 2 + headEl!.offsetHeight + contentEl!.offsetHeight + footEl!.offsetHeight + 2);
      }, 150);
    };
    const ro = new ResizeObserver(fit);
    [headEl, contentEl, footEl].forEach((e) => ro.observe(e!));
    return () => {
      ro.disconnect();
      clearTimeout(t);
    };
  });

  const reasons = $derived.by(() => {
    const out: string[] = [];
    if (!approveEnabled(shownAt, now)) out.push('wait');
    if (busy) out.push('busy');
    if (access && !renewing) {
      if (rows.length > 0 && toEntries(rows).length === 0) out.push('no fields');
      if (errs.size > 0) out.push('mapping');
      if (needsUnlimitedConfirm(duration) && !confirmUnlimited) out.push('unlimited');
      if (ctx?.reprompt && repromptName !== ctx.item?.item.name) out.push('reprompt');
      if (patternChoice === 'custom' && customPattern.trim() === '') out.push('pattern');
    }
    if (reveal && !confirmReveal) out.push('reveal');
    if (renewSecs === null) out.push('renew');
    if (access && !ctx) out.push('loading');
    return out;
  });
  const canApprove = $derived(current !== undefined && reasons.length === 0);

  async function deny() {
    if (!current || busy) return;
    await send({ request_id: current.id, approve: false });
  }

  async function approve() {
    if (!current || !canApprove) return;
    const input = {
      request_id: current.id,
      approve: true,
      renew_secs: renewSecs ?? undefined,
      ...(access && !renewing
        ? {
            duration,
            confirm_unlimited: confirmUnlimited,
            output_mode: outputMode,
            command_pattern: resolvePattern(patternChoice, access.command, customPattern),
            reprompt_name: ctx?.reprompt ? repromptName : undefined,
          }
        : {}),
    };
    busy = true;
    error = null;
    try {
      let mapping: string | undefined;
      if (access && !renewing && edited) mapping = await api.mappingBuild(toEntries(rows));
      await api.decide({ ...input, mapping }, confirmReveal);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  async function send(input: Parameters<Api['decide']>[0]) {
    busy = true;
    error = null;
    try {
      await api.decide(input);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  // Enter and Escape deny (the default action). Enter on a focused button or inside a text
  // field keeps its normal meaning, so the user can still confirm deliberately.
  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      void deny();
    } else if (e.key === 'Enter') {
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === 'BUTTON' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT')) return;
      e.preventDefault();
      if (t?.tagName !== 'INPUT') void deny();
    }
  }

  function step(d: number) {
    const n = queue.length;
    if (n < 2) return;
    selected = queue[(index + d + n) % n].id;
  }

  function denyFocus(node: HTMLElement) {
    node.focus();
  }
</script>

<svelte:window onkeydown={onKey} />

{#if !current}
  <div class="empty">
    <h1>No pending requests</h1>
    <p class="muted">Requests appear here as soon as an agent asks for access.</p>
  </div>
{:else}
  <form class="wrap" bind:this={wrapEl} onsubmit={(e) => e.preventDefault()} aria-labelledby="title">
    <header bind:this={headEl}>
      <h1 id="title">
        {#if access}{renewing ? 'Lease renewal' : 'Approval request'}{:else}Pairing request{/if}
      </h1>
      {#if queue.length > 1}
        <div class="queue" role="status">
          <button type="button" class="small" onclick={() => step(-1)} aria-label="Previous request">&lsaquo;</button>
          Request {index + 1} of {queue.length}
          <button type="button" class="small" onclick={() => step(1)} aria-label="Next request">&rsaquo;</button>
        </div>
      {/if}
      <span class="muted expires">expires {ts(current.expires_at)}</span>
    </header>

    <div class="body">
     <div class="content" bind:this={contentEl}>
      <section class="card">
        <dl>
          <dt>Agent</dt>
          <dd><strong>{clean(current.agent_name)}</strong></dd>
          {#if access}
            <dt>Item</dt>
            <dd>
              <strong>{clean(access.item_display ?? access.item)}</strong>
              {#if ctx?.item}<span class="muted">[account {ctx.item.account}]</span>{/if}
              {#if ctx?.reprompt}<span class="tag">master password re-prompt item</span>{/if}
            </dd>
            <dt>Reason</dt>
            <dd class="box">{clean(access.reason)}</dd>
            <dt>Why asked</dt>
            <dd>{whyText(access.why)}</dd>
            <dt>Command</dt>
            <dd class="mono box">{access.command ? clean(access.command) : '(not given)'}</dd>
            {#if reveal}
              <dt>Mode</dt>
              <dd><strong class="reveal">REVEAL: the agent receives the plain values!</strong></dd>
            {/if}
          {:else if current.kind.type === 'pairing'}
            {#if current.kind.project}
              <dt>Project</dt>
              <dd class="mono box">{clean(current.kind.project)} <span class="muted">({clean(current.kind.agent_type ?? 'agent')})</span></dd>
            {/if}
            <dt>Pairing code</dt>
            <dd class="mono code">{clean(current.kind.code)}</dd>
            <dd class="muted span">The code must match the one printed by the agent.</dd>
          {/if}
        </dl>
      </section>

      <details class="card">
        <summary>
          <span class="sum">Caller: <span class="mono">{anchorLabel(current.caller)}</span></span>
          {#if current.caller.remote}<strong class="remote">REMOTE</strong>{/if}
        </summary>
        <dl>
          <dt>Anchor process</dt>
          <dd class="mono box">{anchorLabel(current.caller)}</dd>
          <dt>Direct caller</dt>
          <dd class="mono box">{clean(current.caller.exe ?? 'unknown')} <span class="muted">(pid {current.caller.pid}, uid {current.caller.uid})</span></dd>
          <dt>Directory</dt>
          <dd class="mono box">{clean(current.caller.cwd ?? 'unknown')}</dd>
          <dt>Host</dt>
          <dd>{clean(current.caller.host ?? 'unknown')}{#if current.caller.remote} <strong class="remote">REMOTE</strong>{/if}</dd>
          {#if access}
            <dt>Agent id</dt>
            <dd class="mono">{access.agent_id}</dd>
            <dt>Item reference</dt>
            <dd class="mono box">{access.item}</dd>
          {/if}
        </dl>
      </details>

      {#if access && !renewing}
        <details class="card" bind:open={showEditor}>
          <summary>
            <span class="sum">Fields: <span class="mono">{ctx ? ctx.requested.map((e) => e.target).join(', ') : access.mapping}</span>{edited ? ' (edited)' : ''}</span>
          </summary>
          <p class="mono box muted">{ctx ? ctx.requested.map((e) => `${e.target} ← ${e.selector}`).join(', ') : access.mapping}</p>
          {#if rows.length === 0}
            <p class="muted">The item's fields are not available; the requested mapping is used as is.</p>
          {:else}
            <MappingEditor bind:rows />
          {/if}
        </details>
      {/if}
     </div>
    </div>

    <footer bind:this={footEl}>
      <div class="opts">
        {#if access && !renewing}
          <div class="opt">
            <label for="dur">Duration</label>
            <select id="dur" bind:value={duration}>
              {#each DURATIONS as d (d.value)}<option value={d.value}>{d.label}</option>{/each}
            </select>
          </div>
          <div class="opt">
            <label for="out">Output the agent may see</label>
            <select id="out" bind:value={outputMode}>
              {#each OUTPUT_MODES as m (m.value)}<option value={m.value}>{m.label}</option>{/each}
            </select>
          </div>
          <div class="opt">
            <label for="pat">Allowed commands</label>
            <select id="pat" bind:value={patternChoice}>
              <option value="any">Any command</option>
              {#if suggestions.exact}<option value="exact" title={suggestions.exact}>Exactly: {suggestions.exact}</option>{/if}
              {#if suggestions.first}<option value="first" title={suggestions.first}>Pattern: {suggestions.first}</option>{/if}
              <option value="custom">Custom pattern...</option>
            </select>
          </div>
        {/if}
        <div class="opt">
          <label for="renew">Renew interval <span class="muted">(1m to 30d)</span></label>
          <input id="renew" type="text" bind:value={renewText} aria-invalid={renewSecs === null} size="8" />
        </div>
      </div>
      {#if access && !renewing && patternChoice === 'custom'}
        <div class="opt">
          <label for="cp">Pattern</label>
          <input id="cp" type="text" bind:value={customPattern} placeholder="psql *  (* any text, ? one character)" />
        </div>
      {/if}
      {#if access && !renewing && needsUnlimitedConfirm(duration)}
        <label class="check warn">
          <input type="checkbox" bind:checked={confirmUnlimited} />
          I confirm: unlimited access until revoked
        </label>
      {/if}
      {#if access && !renewing && ctx?.reprompt}
        <div class="opt">
          <label for="rp">Type the item name "{ctx.item?.item.name}" to approve</label>
          <input id="rp" type="text" bind:value={repromptName} autocomplete="off" />
        </div>
      {/if}
      {#if reveal}
        <label class="check warn">
          <input type="checkbox" bind:checked={confirmReveal} />
          I understand that this reveals the plain values to the agent
        </label>
      {/if}
      {#if error}<p class="banner error" role="alert">{error}</p>{/if}
      <div class="btns">
        <button type="button" class="danger" onclick={deny} disabled={busy} use:denyFocus>Deny (Enter / Esc)</button>
        <button type="button" class="primary" onclick={approve} disabled={!canApprove}>
          {renewing ? 'Approve (renew lease)' : 'Approve'}
          {#if !approveEnabled(shownAt, now)}&hellip;{/if}
        </button>
      </div>
    </footer>
  </form>
{/if}

<style>
  .wrap { height: 100%; display: grid; grid-template-rows: auto minmax(0, 1fr) auto; gap: .5rem; padding: .75rem 1rem; max-width: 760px; margin: 0 auto; min-width: 0; }
  .empty { padding: 2rem; text-align: center; }
  header { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; min-width: 0; }
  h1 { margin: 0; font-size: 1.1rem; }
  .expires { margin-left: auto; font-size: .85rem; }
  .body { overflow: auto; min-height: 0; min-width: 0; }
  .content { display: flex; flex-direction: column; gap: .5rem; min-width: 0; }
  .content > * { flex: none; }
  .card { padding: .5rem .75rem; min-width: 0; }
  dl { display: grid; grid-template-columns: 6.5rem minmax(0, 1fr); gap: .2rem .6rem; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  dd.span { grid-column: 2; }
  details > dl, details > p { margin-top: .4rem; }
  .box { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 18em; overflow: auto; }
  summary { cursor: pointer; display: flex; gap: .5rem; align-items: baseline; min-width: 0; }
  summary .sum { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; flex: 1; }
  footer { display: grid; gap: .4rem; min-width: 0; padding-top: .5rem; border-top: 1px solid var(--border); background: var(--bg); }
  .opts { display: grid; grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); gap: .4rem .6rem; }
  .opt { display: grid; gap: .1rem; min-width: 0; }
  .opt label { font-size: .8rem; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .opt select, .opt input[type='text'] { width: 100%; min-width: 0; padding: .25rem .4rem; }
  .check { display: flex; gap: .5rem; align-items: center; }
  .check.warn { background: var(--warn-bg); color: var(--warn); padding: .35rem .6rem; border-radius: 6px; }
  .tag { background: var(--warn-bg); color: var(--warn); border-radius: 4px; padding: 0 .4rem; font-size: .85rem; }
  .remote, .reveal { color: var(--danger); }
  .code { font-size: 1.4rem; letter-spacing: .2em; }
  .queue { display: flex; align-items: center; gap: .5rem; }
  .btns { display: flex; gap: .75rem; flex-wrap: wrap; }
  .btns button { flex: 1 1 10rem; padding: .55rem 1rem; font-weight: 600; white-space: nowrap; }
  .banner { margin: 0; }
</style>

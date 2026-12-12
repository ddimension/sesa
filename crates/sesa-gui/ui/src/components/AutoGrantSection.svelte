<script lang="ts">
  // "Agent access" of the place dialogs (ADR 0032): what happens to the automatic grant of the
  // creating agent. One entry: shows the grant (expiry, bindings read-only); several entries
  // (bulk): one choice for all of them, with the per-entry preselection as a hint when mixed.
  import { clean } from '../lib/format';
  import {
    bindingsText,
    bulkExpiryOptions,
    currentExpiryText,
    hasAutoGrant,
    isOff,
    mixedHint,
    offText,
    type GrantForm,
  } from '../lib/autoGrant';
  import type { InboxEntry } from '../lib/types';

  let { entries, form = $bindable(), disabled = false, idp = 'ag' }: { entries: InboxEntry[]; form: GrantForm; disabled?: boolean; idp?: string } = $props();

  const withGrant = $derived(entries.filter(hasAutoGrant));
  const single = $derived(entries.length === 1 ? entries[0] : null);
  const allOff = $derived(entries.length > 0 && entries.every(isOff));
  const hint = $derived(mixedHint(entries));
  const expiries = $derived(bulkExpiryOptions(entries));
  const skipped = $derived(entries.length - withGrant.length);
</script>

{#if allOff}
  <section class="card agent" aria-label="Agent access">
    <p class="line"><strong>Agent access</strong></p>
    <p class="muted" data-testid="ag-off">{offText()}</p>
  </section>
{:else if withGrant.length > 0}
  <section class="card agent" aria-label="Agent access" data-testid="agent-access">
    <p class="line"><strong>Agent access</strong> <span class="muted">(automatic grant of {single ? clean(single.agent_name) : 'the creating agents'})</span></p>
    {#if single?.auto_grant}
      <p class="muted small">Now: {currentExpiryText(single.auto_grant)}{single.auto_grant.confirm_each_use ? ', confirm each use' : ''}, output {single.auto_grant.output_mode}. Bound to: <span class="mono">{clean(bindingsText(single.auto_grant))}</span></p>
    {/if}
    <div class="radios" role="radiogroup" aria-label="Agent access after placing">
      <label class="check"><input type="radio" name="{idp}-keep" value="keep" checked={form.keep} {disabled} onchange={() => (form.keep = true)} /> Keep</label>
      <label class="check"><input type="radio" name="{idp}-keep" value="revoke" checked={!form.keep} {disabled} onchange={() => (form.keep = false)} /> Revoke</label>
      {#if form.keep}
        <label class="inline" for="{idp}-exp">Expires after</label>
        <select id="{idp}-exp" bind:value={form.expiry} {disabled}>
          {#each expiries as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
        </select>
        <label class="check"><input type="checkbox" bind:checked={form.confirm} {disabled} /> Confirm each use</label>
      {/if}
    </div>
    {#if hint}<p class="muted small" data-testid="ag-hint">{hint}</p>{/if}
    {#if skipped > 0}<p class="muted small">{skipped} {skipped === 1 ? 'entry has' : 'entries have'} no automatic grant and {skipped === 1 ? 'is' : 'are'} not affected.</p>{/if}
    {#if !form.keep}<p class="muted small">The agent loses access to {single ? 'this secret' : 'these secrets'} when placed and has to request it with the secret id.</p>{/if}
  </section>
{/if}

<style>
  .agent { margin: .6rem 0; }
  .agent .line { margin: 0 0 .25rem; }
  .small { font-size: .85rem; margin: .15rem 0; overflow-wrap: anywhere; }
  .radios { display: flex; flex-wrap: wrap; gap: .4rem 1rem; align-items: center; }
  .check { display: flex; gap: .4rem; align-items: center; }
  .inline { color: var(--muted); }
</style>

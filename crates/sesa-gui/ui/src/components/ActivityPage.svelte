<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  import type { Store } from '../lib/store.svelte';
  import { auditLine, ts } from '../lib/format';
  import { remoteHostOf } from '../lib/grants';
  import { ALL, bySource, multiSource } from '../lib/sources';
  import SourceFilter from './SourceFilter.svelte';
  import SourceErrors from './SourceErrors.svelte';
  import SourcePill from './SourcePill.svelte';
  import { PROBLEM_LABELS, isProblemKey, matchesFilter } from '../lib/status';

  let { store, filter = null, onClear = () => {} }: { store: Store; filter?: string | null; onClear?: () => void } = $props();
  let srcFilter = $state(ALL);
  const showSource = $derived(multiSource(store.sources));
  const events = $derived(bySource(store.audit, srcFilter).filter((e) => matchesFilter(e, filter)));
  const filterLabel = $derived(isProblemKey(filter) ? PROBLEM_LABELS[filter] : filter);
</script>

<h1>Activity</h1>
{#if showSource}<div class="toolbar"><SourceFilter sources={store.sources} bind:value={srcFilter} /></div>{/if}
<SourceErrors errors={store.auditErrors} />
{#if filter}
  <div class="toolbar">
    <span class="pill">Filter: {filterLabel}</span>
    <button class="small" onclick={onClear}>Show all</button>
    <span class="muted">Searches the last {store.audit.length} events.</span>
  </div>
{/if}
{#if events.length === 0}
  <p class="muted">{filter ? 'No matching events among the recent ones.' : 'No events yet.'}</p>
{:else}
  <div class="scroll">
  <table class="data fixed" {@attach resizableColumns('activity')}>
    <colgroup>{#if showSource}<col style="width: 7rem" />{/if}<col style="width: 10.5rem" /><col /><col style="width: 35%" /></colgroup>
    <thead><tr>{#if showSource}<th>Source</th>{/if}<th>Time</th><th>Event</th><th>Caller</th></tr></thead>
    <tbody>
      {#each events as e, i (e.source + e.timestamp + i)}
        <tr>
          {#if showSource}<td><SourcePill source={e.source} /></td>{/if}
          <td class="muted cut">{ts(e.timestamp)}</td>
          <td class="cut" title={auditLine(e)}>{auditLine(e)}</td>
          <td class="muted cut" title={e.caller ?? ''}>{#if remoteHostOf(e.caller ?? '') !== null}<span class="pill rem" title="Remote caller: process details are reported by the relay, not verified">remote</span> {/if}{e.caller ?? ''}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  </div>
{/if}

<style>
  .pill.rem { font-size: .75rem; padding: 0 .4rem; color: var(--danger); }
</style>

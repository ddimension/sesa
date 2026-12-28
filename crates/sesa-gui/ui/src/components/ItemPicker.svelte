<script lang="ts">
  // Item tree with search (instance > account > scope > item > fields). Shared by the Items page
  // and the approval window / grant dialog. Only names and types are shown, never values.
  import { buildTree, fieldNodes, filterTree, isAttachment, DEFAULT_RESULT_LIMIT, MIN_QUERY, type TreeNode } from '../lib/tree';
  import type { AccountStatus, ListedItem } from '../lib/types';
  import KindPill from './KindPill.svelte';

  let {
    items,
    accounts,
    query = $bindable(''),
    selected = null,
    showFields = true,
    expandAll = false,
    onselect,
    onfield,
    onlogin,
    onrefresh,
  }: {
    items: ListedItem[];
    accounts: AccountStatus[];
    query?: string;
    selected?: { account: string; itemId: string } | null;
    /** Show (and make clickable) the fields below each item. */
    showFields?: boolean;
    /** Open every level (short lists, e.g. the matches of a `uri:` request). */
    expandAll?: boolean;
    onselect: (li: ListedItem) => void;
    onfield?: (li: ListedItem, selector: string) => void;
    onlogin?: (account: string) => void;
    onrefresh?: () => void;
  } = $props();

  const DEBOUNCE_MS = 250;
  const CHILD_LIMIT = 500;

  let open = $state(new Set<string>());
  /** Containers / hit items the user collapsed while a search is active (reset per search). */
  let closed = $state(new Set<string>());
  let childLimits = $state(new Map<string, number>());
  let resultLimit = $state(DEFAULT_RESULT_LIMIT);
  // The filter runs DEBOUNCE_MS after the last keystroke (a prefilled query applies at once).
  // svelte-ignore state_referenced_locally
  let applied = $state(query);
  const tree = $derived(buildTree(items, accounts));
  const filtering = $derived(applied.trim().length >= MIN_QUERY);
  const result = $derived(filtering ? filterTree(tree, applied, { limit: resultLimit, fields: showFields }) : null);
  const shownTree = $derived(result ? result.nodes : tree);
  const tooShort = $derived(query.trim().length > 0 && query.trim().length < MIN_QUERY);

  function apply(q: string) {
    if (q === applied) return;
    applied = q;
    closed = new Set();
    resultLimit = DEFAULT_RESULT_LIMIT;
  }
  $effect(() => {
    const q = query;
    if (q.trim().length < MIN_QUERY) {
      apply(q);
      return;
    }
    const t = setTimeout(() => apply(q), DEBOUNCE_MS);
    return () => clearTimeout(t);
  });

  function flip(set: Set<string>, id: string): Set<string> {
    const n = new Set(set);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    return n;
  }
  /** Items opened by hand show all their fields; in a search, items with field hits and containers are open by default. */
  const isOpen = (n: TreeNode) => {
    if (expandAll) return true;
    if (filtering) return n.kind === 'item' && !n.matched ? open.has(n.id) : !closed.has(n.id);
    return open.has(n.id);
  };
  function toggle(n: TreeNode) {
    if (filtering && !(n.kind === 'item' && !n.matched)) closed = flip(closed, n.id);
    else open = flip(open, n.id);
  }
  const hasKids = (n: TreeNode) => (n.kind === 'item' ? showFields && (n.matched ? n.children.length : (n.pf?.length ?? 0)) > 0 : n.children.length > 0);
  const kids = (n: TreeNode): TreeNode[] => (n.kind === 'item' ? (!showFields ? [] : n.matched ? n.children : fieldNodes(n)) : n.children);
  const limitOf = (id: string) => childLimits.get(id) ?? CHILD_LIMIT;
  function showMore(id: string) {
    const m = new Map(childLimits);
    m.set(id, limitOf(id) + CHILD_LIMIT);
    childLimits = m;
  }
</script>

<div class="picker">
  <div class="toolbar">
    <input type="search" placeholder="Search servers, accounts, items, fields…" aria-label="Search tree" bind:value={query} style="flex: 1" />
    {#if onrefresh}<button type="button" class="small" onclick={onrefresh}>Refresh</button>{/if}
  </div>
  {#snippet node(n: TreeNode, depth: number)}
    <li>
      <div class="row" style="padding-left: {depth * 1}rem">
        {#if n.kind === 'field'}
          <span class="spacer"></span>
          <button
            type="button"
            class="fieldbtn"
            onclick={() => n.item && n.field && onfield?.(n.item, n.field.selector)}
            title={n.field && isAttachment(n.field) ? 'Attachment: delivered to the command as a file path, not as a value. Click to add to the mapping' : 'Click to add to the mapping'}
          >{n.label} <span class="muted">{n.note}</span></button>
        {:else}
          <button type="button" class="twisty" aria-expanded={isOpen(n)} aria-label="Toggle {n.label}" onclick={() => toggle(n)} disabled={!hasKids(n)}>
            {!hasKids(n) ? '·' : isOpen(n) ? '▾' : '▸'}
          </button>
          {#if n.kind === 'item' && n.item}
            <button
              type="button"
              class={['itembtn', { active: selected?.itemId === n.item.item.id && selected?.account === n.item.account }]}
              onclick={() => n.item && onselect(n.item)}
            >{n.label}</button>
            <KindPill kind={n.item.item.kind} />
            {#if n.item.item.reprompt}<span class="pill warn" title="Master password re-prompt required">re-prompt</span>{/if}
            {#if n.item.confirm_always}<span class="pill warn" title="Every use of this item needs a fresh confirmation">confirm every use</span>{/if}
            {#if n.item.outside_scope}<span class="pill warn" title="Outside the agent's search scope">outside scope</span>{/if}
          {:else}
            <span class={{ muted: n.kind !== 'account' }}>{n.label}</span>
          {/if}
          {#if n.kind === 'account'}
            <span class="pill {n.status === 'unlocked' ? 'ok' : n.status === 'locked' ? 'warn' : 'bad'}">{n.note}</span>
            {#if onlogin && n.status !== 'unlocked' && n.account}
              <button type="button" class="small primary" onclick={() => onlogin(n.account!)}>Log in</button>
            {/if}
          {/if}
        {/if}
      </div>
      {#if n.kind !== 'field' && isOpen(n) && hasKids(n)}
        {const all = $derived(kids(n))}
        <ul>
          {#each all.slice(0, limitOf(n.id)) as c (c.id)}{@render node(c, depth + 1)}{/each}
          {#if all.length > limitOf(n.id)}
            <li class="more" style="padding-left: {(depth + 1) * 1}rem">
              <span class="muted">Showing {limitOf(n.id)} of {all.length}</span>
              <button type="button" class="small" onclick={() => showMore(n.id)}>Show more</button>
            </li>
          {/if}
        </ul>
      {/if}
    </li>
  {/snippet}
  {#if tooShort}<p class="muted hint">Type at least {MIN_QUERY} characters to search.</p>{/if}
  {#if shownTree.length === 0}
    <p class="muted">{tree.length === 0 ? 'No accounts yet. Add one under Servers & Accounts.' : 'Nothing matches.'}</p>
  {:else}
    <ul class="tree">{#each shownTree as n (n.id)}{@render node(n, 0)}{/each}</ul>
    {#if result && result.total > result.shown}
      <p class="more">
        <span class="muted">Showing {result.shown} of {result.total} matches</span>
        <button type="button" class="small" onclick={() => (resultLimit += DEFAULT_RESULT_LIMIT)}>Show more</button>
      </p>
    {/if}
  {/if}
</div>

<style>
  .picker { min-width: 0; }
  ul { list-style: none; margin: 0; padding: 0; }
  .row { display: flex; align-items: center; gap: .35rem; padding: .05rem 0; flex-wrap: wrap; min-width: 0; }
  .twisty { border: 0; background: transparent; padding: 0 .25rem; width: 1.5rem; }
  .spacer { width: 1.5rem; display: inline-block; }
  .itembtn, .fieldbtn { border: 0; background: transparent; padding: .1rem .3rem; text-align: left; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
  .more { display: flex; align-items: center; gap: .5rem; margin: .3rem 0; }
  .hint { margin: .2rem 0; }
  .itembtn.active { font-weight: 600; text-decoration: underline; }
</style>

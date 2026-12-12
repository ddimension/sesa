<script lang="ts">
  // Item tree with search (instance > account > scope > item > fields). Shared by the Items page
  // and the approval window / grant dialog. Only names and types are shown, never values.
  import { buildTree, filterTree, isAttachment, type TreeNode } from '../lib/tree';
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

  let open = $state(new Set<string>());
  const tree = $derived(buildTree(items, accounts));
  const shownTree = $derived(filterTree(tree, query));
  const searching = $derived(query.trim() !== '');

  function toggle(id: string) {
    const n = new Set(open);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    open = n;
  }
  const isOpen = (id: string) => searching || expandAll || open.has(id);
  const kids = (n: TreeNode) => (showFields ? n.children : n.children.filter((c) => c.kind !== 'field'));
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
          <button type="button" class="twisty" aria-expanded={isOpen(n.id)} aria-label="Toggle {n.label}" onclick={() => toggle(n.id)} disabled={kids(n).length === 0}>
            {kids(n).length === 0 ? '·' : isOpen(n.id) ? '▾' : '▸'}
          </button>
          {#if n.kind === 'item' && n.item}
            <button
              type="button"
              class="itembtn"
              class:active={selected?.itemId === n.item.item.id && selected?.account === n.item.account}
              onclick={() => n.item && onselect(n.item)}
            >{n.label}</button>
            <KindPill kind={n.item.item.kind} />
            {#if n.item.item.reprompt}<span class="pill warn" title="Master password re-prompt required">re-prompt</span>{/if}
            {#if n.item.confirm_always}<span class="pill warn" title="Every use of this item needs a fresh confirmation">confirm every use</span>{/if}
            {#if n.item.outside_scope}<span class="pill warn" title="Outside the agent's search scope">outside scope</span>{/if}
          {:else}
            <span class:muted={n.kind !== 'account'}>{n.label}</span>
          {/if}
          {#if n.kind === 'account'}
            <span class="pill {n.status === 'unlocked' ? 'ok' : n.status === 'locked' ? 'warn' : 'bad'}">{n.note}</span>
            {#if onlogin && n.status !== 'unlocked' && n.account}
              <button type="button" class="small primary" onclick={() => onlogin(n.account!)}>Log in</button>
            {/if}
          {/if}
        {/if}
      </div>
      {#if n.kind !== 'field' && isOpen(n.id) && kids(n).length > 0}
        <ul>{#each kids(n) as c (c.id)}{@render node(c, depth + 1)}{/each}</ul>
      {/if}
    </li>
  {/snippet}
  {#if shownTree.length === 0}
    <p class="muted">{tree.length === 0 ? 'No accounts yet. Add one under Servers & Accounts.' : 'Nothing matches.'}</p>
  {:else}
    <ul class="tree">{#each shownTree as n (n.id)}{@render node(n, 0)}{/each}</ul>
  {/if}
</div>

<style>
  .picker { min-width: 0; }
  ul { list-style: none; margin: 0; padding: 0; }
  .row { display: flex; align-items: center; gap: .35rem; padding: .05rem 0; flex-wrap: wrap; min-width: 0; }
  .twisty { border: 0; background: transparent; padding: 0 .25rem; width: 1.5rem; }
  .spacer { width: 1.5rem; display: inline-block; }
  .itembtn, .fieldbtn { border: 0; background: transparent; padding: .1rem .3rem; text-align: left; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
  .itembtn.active { font-weight: 600; text-decoration: underline; }
</style>

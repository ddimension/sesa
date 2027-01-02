<script lang="ts">
  // Item-less targets of a request: choose an item (shared ItemPicker, the agent's hint is the
  // initial search), then map the open targets to that item's fields. Targets may come from
  // several items (groups). Names only, never values.
  import { untrack } from 'svelte';
  import type { Api } from '../lib/api';
  import { candidatesNote, isRestricted } from '../lib/candidates';
  import { parseCandidate, withoutHostInventory } from '../lib/itemKind';
  import { clean } from '../lib/format';
  import { problems, type Row } from '../lib/mapping';
  import { groupFrom, groupSummary, initPickRows, missingFields, unmappedTargets, type ChosenGroup, type PickTarget } from '../lib/pickGroups';
  import { pickableFields } from '../lib/tree';
  import type { AccountStatus, CandidatesKind, ListedItem } from '../lib/types';
  import ItemPicker from './ItemPicker.svelte';
  import KindPill from './KindPill.svelte';
  import MappingEditor from './MappingEditor.svelte';

  let {
    api,
    targets,
    hint,
    items,
    accounts,
    groups = $bindable(),
    uri = undefined,
    candidates = undefined,
    kind = undefined,
    login = false,
  }: {
    api: Api;
    targets: PickTarget[];
    hint: string | null | undefined;
    items: ListedItem[];
    accounts: AccountStatus[];
    groups: ChosenGroup[];
    /** `uri:` request or login pick: the requested URL. */
    uri?: string;
    /** The items the daemon offered, what they are, and whether this chooses an ssh login
     * (then they are listed first and any item can be picked). */
    candidates?: string[];
    kind?: CandidatesKind | null;
    login?: boolean;
  } = $props();

  const count = $derived(candidates?.length ?? 0);
  const restricted = $derived(isRestricted({ count, login }));
  const note = $derived(candidatesNote({ uri: uri && clean(uri), count, kind, login, targets, hint: hint && clean(hint) }));
  const shown = $derived(withoutHostInventory(items));
  const preferred = $derived.by(() => {
    const keys = (login ? (candidates ?? []) : []).map(parseCandidate);
    return shown.filter((li) => keys.some((k) => k?.account === li.account && k.id === li.item.id.toLowerCase()));
  });
  let showAll = $state(false);
  const showTree = $derived(preferred.length === 0 || showAll);

  // Items inside the agent's search scope come first; the others are behind a toggle (ADR 0011).
  let showOutside = $state(false);
  const outsideCount = $derived(shown.filter((x) => x.outside_scope).length);
  const offered = $derived(showOutside ? [...shown.filter((x) => !x.outside_scope), ...shown.filter((x) => x.outside_scope)] : shown.filter((x) => !x.outside_scope));

  // A list of offered items is short: a prefilled search would only hide some of them.
  let query = $state(untrack(() => (isRestricted({ count: candidates?.length ?? 0, login }) ? '' : clean(hint ?? ''))));
  let cur = $state<ListedItem | null>(null);
  let rows = $state<Row[]>([]);

  // Screenshot harness (mock only): `&choose=<item id>` selects an item right away.
  const mockChoose = new URLSearchParams(location.search).has('mock') ? new URLSearchParams(location.search).get('choose') : null;
  $effect(() => {
    const li = mockChoose && !cur ? items.find((x) => x.item.id === mockChoose) : null;
    if (li) untrack(() => void choose(li));
  });

  const open = $derived(unmappedTargets(targets, groups));
  const errs = $derived(problems(rows));
  const used = $derived(rows.filter((r) => r.included).length);
  const mappedBy = (t: string) => {
    for (const g of groups) {
      const e = g.entries.find((x) => x.target === t);
      if (e) return `${g.itemName}: ${e.selector}`;
    }
    return null;
  };

  async function choose(li: ListedItem) {
    cur = li;
    const selectors = pickableFields(li.item.fields, open.some((t) => t.selector === 'passkey')).map((f) => f.selector);
    const suggested = await api.mappingSuggest(li.item.name, selectors).catch(() => []);
    if (cur !== li) return;
    rows = initPickRows(li, open, suggested);
  }

  function use() {
    if (!cur || used === 0 || errs.size > 0) return;
    groups = [...groups.filter((g) => !(g.account === cur!.account && g.itemId === cur!.item.id)), groupFrom(cur, rows)];
    cur = null;
    rows = [];
  }

  function remove(g: ChosenGroup) {
    groups = groups.filter((x) => x !== g);
  }
</script>

<section class="card pick" aria-label="Choose items for the targets">
  <h2>Choose the item for each target</h2>
  {#if note}
    <p class="note uri" role="note">{note}</p>
  {/if}
  <p class="muted note">The agent did not name an item. Pick one and map the targets to its fields; targets may come from different items.</p>
  <ul class="targets">
    {#each targets as t (t.target)}
      {const m = $derived(mappedBy(t.target))}
      <li>
        <span class="mono">{clean(t.target)}</span>
        {#if t.selector}<span class="muted">(wants {clean(t.selector)})</span>{/if}
        {#if m}<span class="pill ok">{clean(m)}</span>{:else}<span class="pill warn">needs an item</span>{/if}
      </li>
    {/each}
  </ul>

  {#if groups.length > 0}
    <ul class="groups" aria-label="Chosen items">
      {#each groups as g (g.account + g.itemId)}
        <li>
          <strong>{clean(g.itemName)}</strong> <span class="muted">[{g.account}]</span>
          <span class="mono">{clean(groupSummary(g))}</span>
          <button type="button" class="small" onclick={() => remove(g)} aria-label="Remove {g.itemName}">Remove</button>
        </li>
      {/each}
    </ul>
  {/if}

  {#if open.length > 0}
    {#if !cur}
      <p class="lbl">Open: <span class="mono">{open.map((t) => clean(t.target)).join(', ')}</span></p>
      {#if preferred.length > 0}
        <ul class="preferred" aria-label="Suggested items">
          {#each preferred as li (li.account + li.item.id)}
            <li>
              <button type="button" class="small" onclick={() => void choose(li)}>{clean(li.item.name)}</button>
              <KindPill kind={li.item.kind} /> <span class="muted">[{li.account}]</span>
              {#if li.outside_scope}<span class="pill warn">outside scope</span>{/if}
            </li>
          {/each}
        </ul>
        <label class="check"><input type="checkbox" bind:checked={showAll} /> show all items</label>
      {/if}
      {#if showTree}
      <div class="treebox">
        {#if outsideCount > 0}
          <label class="check outside">
            <input type="checkbox" bind:checked={showOutside} /> show items outside the search scope ({outsideCount})
            <span class="pill warn">outside scope</span>
          </label>
        {/if}
        <ItemPicker items={offered} {accounts} bind:query showFields={false} expandAll={restricted} selected={null} onselect={(li) => void choose(li)} />
      </div>
      {/if}
    {:else}
      <p class="lbl">Fields of <strong>{clean(cur.item.name)}</strong> <KindPill kind={cur.item.kind} /> <span class="muted">[{cur.account}]</span></p>
      {#each missingFields(cur, open) as t (t.target)}
        <p class="warnline" role="alert">This item has no {clean(t.selector ?? '')} field; {clean(t.target)} needs the {clean(t.selector ?? '')} - choose another item.</p>
      {/each}
      {#if rows.length === 0}
        <p class="muted">This item has no non-empty fields.</p>
      {:else}
        <MappingEditor bind:rows targets={open.map((t) => t.target)} fields={cur.item.fields} kind={cur.item.kind} />
      {/if}
      <div class="actions">
        <button type="button" class="small" onclick={() => (cur = null)}>Other item</button>
        <button type="button" class="small primary" onclick={use} disabled={used === 0 || errs.size > 0}>Use these fields</button>
      </div>
    {/if}
  {/if}
</section>

<style>
  .pick { display: grid; gap: .35rem; min-width: 0; }
  h2 { margin: 0; font-size: 1rem; }
  .note { margin: 0; font-size: .85rem; }
  .uri { overflow-wrap: anywhere; }
  ul { list-style: none; margin: 0; padding: 0; }
  .targets li, .groups li { display: flex; flex-wrap: wrap; gap: .4rem; align-items: baseline; min-width: 0; overflow-wrap: anywhere; }
  .lbl { margin: .25rem 0 0; }
  .preferred li { display: flex; flex-wrap: wrap; gap: .4rem; align-items: baseline; margin: .15rem 0; min-width: 0; overflow-wrap: anywhere; }
  .warnline { margin: 0; color: var(--danger); font-size: .85rem; overflow-wrap: anywhere; }
  .treebox { max-height: 13rem; overflow: auto; border: 1px solid var(--border); border-radius: 6px; padding: .3rem .5rem; min-width: 0; }
  .actions { display: flex; gap: .5rem; justify-content: flex-end; }
</style>

<script lang="ts">
  import { getApi, type Api } from './lib/api';
  import { Store } from './lib/store.svelte';
  import Approval from './components/Approval.svelte';
  import Dashboard from './components/Dashboard.svelte';

  const mockView = new URLSearchParams(location.search).has('mock') ? new URLSearchParams(location.search).get('view') : null;
  const view = window.__SESA_VIEW__ ?? (mockView === 'approval' ? 'approval' : null) ?? (location.hash.startsWith('#/approval') ? 'approval' : 'dashboard');

  let api = $state<Api | null>(null);
  let store = $state<Store | null>(null);
  let failure = $state<string | null>(null);

  (async () => {
    try {
      const a = await getApi();
      const s = new Store(a);
      await s.start({ light: view === 'approval' });
      api = a;
      store = s;
    } catch (e) {
      failure = String(e);
    }
  })();
</script>

{#if failure}
  <p class="banner error" role="alert">{failure}</p>
{:else if api && store}
  {#if view === 'approval'}
    <Approval {api} {store} />
  {:else}
    <Dashboard {api} {store} />
  {/if}
{:else}
  <p class="muted" style="padding: 1rem">Loading…</p>
{/if}

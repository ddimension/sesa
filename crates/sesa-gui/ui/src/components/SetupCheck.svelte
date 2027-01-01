<script lang="ts">
  // Status page: the one-time "no tray" notice and the "Check setup" button (`sesa doctor`).
  import type { Api } from '../lib/api';
  import type { Store } from '../lib/store.svelte';
  import { clean } from '../lib/format';
  import { TRAY_FIX, TRAY_NOTICE, TRAY_NOTICE_MACOS, TRAY_NOTICE_WINDOWS, checkTone, doctorSummary, showTrayNotice } from '../lib/hints';
  import { isMacos, isWindows } from '../lib/platform';

  const windows = isWindows();
  const macos = isMacos();
  import type { DoctorCheck } from '../lib/types';

  let { api, store }: { api: Api; store: Store } = $props();

  let checks = $state<DoctorCheck[] | null>(null);
  let running = $state(false);
  let error = $state<string | null>(null);
  let copied = $state<string | null>(null);

  async function run() {
    running = true;
    error = null;
    try {
      checks = await api.doctorRun();
    } catch (e) {
      error = String(e);
    } finally {
      running = false;
    }
  }
  async function copy(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = key;
      setTimeout(() => (copied = null), 1500);
    } catch (e) {
      error = `Clipboard not available: ${e}`;
    }
  }
  // layout harness: `?mock&doctor` runs the check on load
  if (new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('doctor')) void run();
</script>

{#if store.self && showTrayNotice(store.self.tray_missing, store.self.tray_dismissed)}
  <div class="banner warn" role="status" aria-label="No tray">
    {#if windows || macos}
      <strong>{macos ? TRAY_NOTICE_MACOS : TRAY_NOTICE_WINDOWS}</strong>
    {:else}
      <strong>{TRAY_NOTICE}</strong>
      Without it sesa shows notifications and windows, but no icon.
      <pre class="fix mono">{TRAY_FIX}</pre>
      <button class="small" onclick={() => copy(TRAY_FIX.split('\n').filter((l) => !l.startsWith('#')).join('\n'), 'tray')}>{copied === 'tray' ? 'Copied' : 'Copy commands'}</button>
    {/if}
    <button class="small" onclick={() => store.dismissTrayNotice()}>Do not show again</button>
  </div>
{/if}

<section class="card" aria-label="Setup check">
  <div class="head">
    <h2>Setup check</h2>
    <button class="small" onclick={run} disabled={running}>{running ? 'Checking…' : checks ? 'Check again' : 'Check setup'}</button>
    {#if checks}<span class="muted">{doctorSummary(checks)}</span>{/if}
  </div>
  {#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
  {#if checks}
    <ul class="checks">
      {#each checks as c (c.id)}
        <li>
          <span class="pill {checkTone(c.status) === 'muted' ? '' : checkTone(c.status)}">{c.status}</span>
          <div>
            <b>{clean(c.title)}</b>
            {#if c.detail}<div class="muted">{clean(c.detail)}</div>{/if}
            {#if c.fix && c.status !== 'ok'}
              <div class="fixrow"><code class="mono">{clean(c.fix)}</code> <button class="small" onclick={() => copy(c.fix ?? '', c.id)}>{copied === c.id ? 'Copied' : 'Copy'}</button></div>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {:else if !running}
    <p class="muted">Checks the daemon, the tray, the ssh-agent{windows || macos ? '' : ', polkit'} and the attached hubs, and tells you what to do about each problem.</p>
  {/if}
</section>

<style>
  .head { display: flex; gap: .6rem; align-items: center; flex-wrap: wrap; }
  .head h2 { margin: 0; font-size: 1rem; }
  .fix { margin: .3rem 0; white-space: pre-wrap; overflow-wrap: anywhere; font-size: .8rem; }
  .checks { list-style: none; margin: .5rem 0 0; padding: 0; display: grid; gap: .4rem; }
  .checks li { display: grid; grid-template-columns: 3.2rem minmax(0, 1fr); gap: .5rem; align-items: start; }
  .fixrow { display: flex; gap: .4rem; align-items: baseline; flex-wrap: wrap; }
  .fixrow code { overflow-wrap: anywhere; min-width: 0; }
</style>

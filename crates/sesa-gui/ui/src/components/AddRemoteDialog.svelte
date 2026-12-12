<script lang="ts">
  import type { Api } from '../lib/api';
  import { clean, cleanMultiline } from '../lib/format';
  import { resultSummary, touchesSshConfig, validHost, validName, warnings } from '../lib/remotes';
  import type { RemoteAddOutcome } from '../lib/types';

  let { api, onclose, ondone }: { api: Api; onclose: () => void; ondone: (summary: string) => void } = $props();

  // Mock harness: `?addremote=plan|running|done|error` jumps to a state (screenshots).
  const q = new URLSearchParams(location.search);
  const jump = q.has('mock') ? q.get('addremote') : null;

  let host = $state(jump ? 'build.example.org' : '');
  let name = $state('');
  let phase = $state<'input' | 'checking' | 'plan' | 'running' | 'done' | 'error'>('input');
  let plan = $state<RemoteAddOutcome | null>(null);
  let result = $state<RemoteAddOutcome | null>(null);
  let message = $state('');
  let agree = $state(false);

  const hostOk = $derived(validHost(host.trim()));
  const nameOk = $derived(validName(name.trim()));

  async function check() {
    if (!hostOk || !nameOk) return;
    phase = 'checking';
    message = '';
    try {
      plan = await api.remoteAddPlan(host.trim(), name.trim() || undefined);
      agree = false;
      phase = 'plan';
    } catch (e) {
      message = String(e);
      phase = 'error';
    }
  }

  async function run() {
    if (!plan || (touchesSshConfig(plan) && !agree)) return;
    phase = 'running';
    try {
      result = await api.remoteAdd(host.trim(), name.trim() || undefined);
      phase = 'done';
      ondone(resultSummary(result));
    } catch (e) {
      message = String(e);
      phase = 'error';
    }
  }

  $effect(() => {
    if (jump && phase === 'input') {
      void (async () => {
        if (jump === 'input') return;
        await check();
        if (jump === 'running') {
          phase = 'running';
        } else if (jump === 'done') {
          result = await api.remoteAdd(host, undefined);
          phase = 'done';
        } else if (jump === 'error') {
          message = 'ssh could not connect: Connection timed out (check that `ssh build.example.org` works without a prompt)';
          phase = 'error';
        }
      })();
    }
  });
</script>

<div class="overlay" role="presentation">
  <div class="modal wide" role="dialog" aria-modal="true" aria-label="Add remote host" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && phase !== 'running' && onclose()}>
    <h2>Add remote host</h2>

    {#if phase === 'input' || phase === 'checking'}
      <p class="muted">Sets up a host you reach with <span class="mono">ssh</span>: probes it, installs the static <span class="mono">sesa</span>/<span class="mono">sesad</span> into <span class="mono">~/.local/bin</span> (no root), configures the relay, adds the ssh forward to <span class="mono">~/.ssh/config.d/sesa</span> and pairs it. The next step only shows the plan; nothing is changed yet.</p>
      <p class="muted">The host must work with <span class="mono">ssh &lt;host&gt;</span> without a prompt (key or agent, host key already accepted).</p>
      <form onsubmit={(e) => { e.preventDefault(); void check(); }}>
        <div class="field">
          <label for="rh-host">ssh host (alias or name)</label>
          <!-- svelte-ignore a11y_autofocus -->
          <input id="rh-host" type="text" autofocus autocomplete="off" spellcheck="false" placeholder="build.example.org" disabled={phase === 'checking'} bind:value={host} />
          {#if host !== '' && !hostOk}<span class="err">Use the host exactly as for ssh (no user@, no options).</span>{/if}
        </div>
        <div class="field">
          <label for="rh-name">Name (optional)</label>
          <input id="rh-name" type="text" autocomplete="off" spellcheck="false" placeholder={host.trim() || 'same as the host'} disabled={phase === 'checking'} bind:value={name} />
          {#if !nameOk}<span class="err">Letters, digits and . _ - only.</span>{/if}
        </div>
        {#if phase === 'checking'}<p class="muted" role="status">Connecting and checking the host…</p>{/if}
        <div class="actions">
          <button type="button" onclick={onclose}>Cancel</button>
          <button class="primary" type="submit" disabled={phase === 'checking' || !hostOk || !nameOk}>Check host</button>
        </div>
      </form>
    {:else if phase === 'plan' && plan}
      <p>Planned changes for <b>{clean(plan.name)}</b> ({clean(plan.host)}):</p>
      <ul class="steps" aria-label="Planned changes">
        {#each plan.steps as s, i (i)}
          <li class={s.state}>
            <span class="pill {s.state === 'warning' ? 'warn' : ''}">{s.state === 'skipped' ? 'nothing to do' : s.state === 'warning' ? 'warning' : 'will do'}</span>
            {clean(s.title)}
            {#if s.detail}<pre class="detail">{cleanMultiline(s.detail)}</pre>{/if}
          </li>
        {/each}
      </ul>
      {#if warnings(plan.steps).length > 0}<p class="banner warn">Review the warnings above before you continue.</p>{/if}
      {#if touchesSshConfig(plan)}
        <label class="agree"><input type="checkbox" bind:checked={agree} /> I agree to the change of my ssh config file shown above (a backup is kept).</label>
      {/if}
      <p class="muted">After you continue, approve the relay pairing in this window (Approvals page): check the key fingerprint, the default trust level is <i>shared</i>.</p>
      <div class="actions">
        <button type="button" onclick={onclose}>Cancel</button>
        <button type="button" onclick={() => (phase = 'input')}>Back</button>
        <button class="primary" onclick={run} disabled={touchesSshConfig(plan) && !agree}>Set up</button>
      </div>
    {:else if phase === 'running'}
      <p role="status">Setting up {clean(host)}… installing, configuring and pairing.</p>
      <p class="banner warn">Approve the relay pairing on the <b>Approvals</b> page (or in the approval window) to finish.</p>
    {:else if phase === 'done' && result}
      <p role="status" class="ok-text">Done: {clean(resultSummary(result))}.</p>
      <ul class="steps" aria-label="Result">
        {#each result.steps as s, i (i)}<li class={s.state}>{clean(s.title)}</li>{/each}
      </ul>
      <p class="muted">Open the forward with <span class="mono">ssh {clean(result.host)}</span>, then run agents on the remote host.</p>
      <div class="actions"><button class="primary" onclick={onclose}>Close</button></div>
    {:else}
      <p class="banner error" role="alert">Failed: {clean(message)}</p>
      <div class="actions">
        <button type="button" onclick={onclose}>Close</button>
        <button type="button" onclick={() => (phase = 'input')}>Back</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .wide { width: min(46rem, 94vw); }
  .steps { list-style: none; margin: 0 0 .6rem; padding: 0; display: grid; gap: .4rem; }
  .steps li { overflow-wrap: anywhere; }
  .detail { margin: .2rem 0 0; padding: .3rem .5rem; max-height: 9rem; overflow: auto; border: 1px solid var(--border); border-radius: 6px; font-size: .8rem; white-space: pre-wrap; overflow-wrap: anywhere; }
  .agree { display: flex; gap: .4rem; align-items: flex-start; margin-bottom: .5rem; }
  .ok-text { color: var(--ok); }
</style>

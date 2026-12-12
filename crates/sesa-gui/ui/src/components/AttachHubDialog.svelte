<script lang="ts">
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import { DEST_RE, NAME_RE } from '../lib/hubs';
  import type { HubAttachPlan } from '../lib/types';

  let { api, onclose, ondone }: { api: Api; onclose: () => void; ondone: (name: string) => void } = $props();

  // Mock harness: `?attachhub=plan|done|error` jumps to a state (screenshots).
  const q = new URLSearchParams(location.search);
  const jump = q.has('mock') ? q.get('attachhub') : null;

  let name = $state(jump ? 'office-hub' : '');
  let ssh = $state(jump ? 'admin@hub.example.org' : '');
  let phase = $state<'input' | 'checking' | 'plan' | 'running' | 'done' | 'error'>('input');
  let plan = $state<HubAttachPlan | null>(null);
  let key = $state<string | null>(null);
  let message = $state('');
  let agree = $state(false);

  const nameOk = $derived(NAME_RE.test(name.trim()));
  const sshOk = $derived(DEST_RE.test(ssh.trim()));
  const enroll = $derived(key ? `sesa hub approver add <desktop name> --pubkey '${key}' --can-unlock` : '');

  async function check() {
    if (!nameOk || !sshOk) return;
    phase = 'checking';
    message = '';
    try {
      plan = await api.hubAttachPlan(name.trim(), ssh.trim());
      key = plan.public_key;
      agree = false;
      phase = 'plan';
    } catch (e) {
      message = String(e);
      phase = 'error';
    }
  }

  async function run() {
    if (!plan || (plan.modifies_config && !agree)) return;
    phase = 'running';
    try {
      const r = await api.hubAttach(name.trim(), ssh.trim());
      key = r.public_key;
      phase = 'done';
      ondone(name.trim());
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
        if (jump === 'done') await run();
        else if (jump === 'error') {
          message = 'cannot create the approver key: permission denied (state directory)';
          phase = 'error';
        }
      })();
    }
  });
</script>

<div class="overlay" role="presentation">
  <div class="modal wide" role="dialog" aria-modal="true" aria-label="Attach hub" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && phase !== 'running' && onclose()}>
    <h2>Attach hub</h2>
    {#if phase === 'input' || phase === 'checking'}
      <p class="muted">Approve and unlock for a hub (<span class="mono">sesad --hub</span>) from this computer. The hub has no inbound port: this desktop reaches its approver socket through <span class="mono">ssh -L</span>. The next step shows the ssh block and the public key; nothing is changed yet.</p>
      <form onsubmit={(e) => { e.preventDefault(); void check(); }}>
        <div class="field">
          <label for="ah-name">Name</label>
          <!-- svelte-ignore a11y_autofocus -->
          <input id="ah-name" type="text" autofocus autocomplete="off" spellcheck="false" placeholder="office-hub" disabled={phase === 'checking'} bind:value={name} />
          {#if name !== '' && !nameOk}<span class="err">Letters, digits, - and _ (up to 32).</span>{/if}
        </div>
        <div class="field">
          <label for="ah-ssh">ssh destination</label>
          <input id="ah-ssh" type="text" autocomplete="off" spellcheck="false" placeholder="admin@hub.example.org" disabled={phase === 'checking'} bind:value={ssh} />
          {#if ssh !== '' && !sshOk}<span class="err">[user@]host, no options.</span>{/if}
        </div>
        <div class="actions">
          <button type="button" onclick={onclose}>Cancel</button>
          <button class="primary" type="submit" disabled={phase === 'checking' || !nameOk || !sshOk}>Show plan</button>
        </div>
      </form>
    {:else if phase === 'plan' && plan}
      <p>Managed ssh block for <b>{clean(name)}</b> (<span class="mono">~/.ssh/config.d/sesa</span>):</p>
      <pre class="detail" aria-label="ssh block preview">{plan.block}</pre>
      {#if plan.modifies_config}
        <label class="agree"><input type="checkbox" bind:checked={agree} /><span>Add <span class="mono">{clean(plan.include)}</span> as the first line of <span class="mono">~/.ssh/config</span> (a backup is kept).</span></label>
      {/if}
      <p class="muted">The public key of this desktop is shown after attaching; enroll it on the hub's terminal.</p>
      <div class="actions">
        <button type="button" onclick={onclose}>Cancel</button>
        <button type="button" onclick={() => (phase = 'input')}>Back</button>
        <button class="primary" onclick={run} disabled={plan.modifies_config && !agree}>Attach</button>
      </div>
    {:else if phase === 'running'}
      <p role="status">Attaching {clean(name)} ...</p>
    {:else if phase === 'done'}
      <p role="status" class="ok-text">Attached. Enroll this desktop on the hub (its terminal), then confirm there with <span class="mono">sesa config accept</span>:</p>
      <pre class="detail" aria-label="Public key">{key ?? ''}</pre>
      <pre class="detail" aria-label="Enrollment command">{enroll}</pre>
      <p class="muted">Run <span class="mono">ssh sesa-hub-{clean(name)}</span> once in a terminal if ssh needs a passphrase or host key confirmation.</p>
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
  .wide { width: min(44rem, 94vw); }
  .detail { margin: .2rem 0 .5rem; padding: .3rem .5rem; max-height: 8.5rem; overflow: auto; border: 1px solid var(--border); border-radius: 6px; font-size: .8rem; white-space: pre-wrap; overflow-wrap: anywhere; }
  .agree { display: flex; gap: .4rem; align-items: flex-start; margin-bottom: .5rem; }
  .ok-text { color: var(--ok); }
</style>

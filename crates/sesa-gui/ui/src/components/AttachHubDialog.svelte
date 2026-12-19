<script lang="ts">
  // Attach wizard: (1) destination, (2) preview, (3) attach, (4) enroll this desktop on the hub and wait for the link.
  // The GUI cannot open an interactive ssh session itself (polkit asks in the terminal), so step 4 shows the one-line command.
  import { onDestroy } from 'svelte';
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import { DEST_RE, NAME_RE, enrollLine, wizardSteps, type WizardPhase } from '../lib/hubs';
  import type { HubAttachPlan, HubTarget } from '../lib/types';

  let { api, onclose, ondone }: { api: Api; onclose: () => void; ondone: (name: string) => void } = $props();

  // Mock harness: `?attachhub=input|plan|enroll|attached|done|error` jumps to a state (screenshots).
  const q = new URLSearchParams(location.search);
  const jump = q.has('mock') ? q.get('attachhub') : null;

  let name = $state(jump ? 'office-hub' : '');
  let ssh = $state(jump ? 'admin@hub.example.org' : '');
  let approver = $state(jump ? 'laptop' : '');
  let canUnlock = $state(true);
  let phase = $state<WizardPhase>('input');
  let plan = $state<HubAttachPlan | null>(null);
  let key = $state<string | null>(null);
  let message = $state('');
  let agree = $state(false);
  let copied = $state(false);
  let termNote = $state('');
  let link = $state<HubTarget | null>(null);
  let poll: ReturnType<typeof setInterval> | undefined;

  const nameOk = $derived(NAME_RE.test(name.trim()));
  const sshOk = $derived(DEST_RE.test(ssh.trim()));
  const approverOk = $derived(approver.trim() === '' || NAME_RE.test(approver.trim()));
  // the name the hub will know this desktop by: the entry above, else what the daemon chose (shown after attaching)
  let claimed = $state('');
  const line = $derived(enrollLine(ssh.trim(), claimed, key, canUnlock));
  const steps = $derived(wizardSteps(phase));

  async function check() {
    if (!nameOk || !sshOk || !approverOk) return;
    phase = 'checking';
    message = '';
    try {
      plan = await api.hubAttachPlan(name.trim(), ssh.trim(), approver.trim() || undefined);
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
      const r = await api.hubAttach(name.trim(), ssh.trim(), approver.trim() || undefined);
      key = r.public_key;
      const t = (await api.hubTargets()).targets.find((h) => h.name === name.trim());
      claimed = t?.approver_name ?? approver.trim();
      phase = 'enroll';
      ondone(name.trim());
      startPoll();
    } catch (e) {
      message = String(e);
      phase = 'error';
    }
  }

  function startPoll() {
    clearInterval(poll);
    const tick = async () => {
      try {
        link = (await api.hubTargets()).targets.find((h) => h.name === name.trim()) ?? null;
        if (link?.state === 'attached') {
          clearInterval(poll);
          phase = 'done';
          ondone(name.trim());
        }
      } catch {
        /* keep waiting */
      }
    };
    void tick();
    poll = setInterval(tick, 2000);
  }
  onDestroy(() => clearInterval(poll));

  async function copyLine() {
    if (!line) return;
    try {
      await navigator.clipboard.writeText(line);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch (e) {
      termNote = `Clipboard not available: ${e}`;
    }
  }
  async function terminal() {
    if (!key) return;
    termNote = '';
    try {
      const t = await api.hubEnrollTerminal(ssh.trim(), claimed, key, canUnlock);
      termNote = `Opened ${t}: follow the prompts there (ssh login, then the confirmation).`;
    } catch (e) {
      termNote = String(e);
    }
  }

  $effect(() => {
    if (jump && phase === 'input') {
      void (async () => {
        if (jump === 'input') return;
        await check();
        if (jump === 'plan') return;
        if (jump === 'error') {
          message = 'cannot create the approver key: permission denied (state directory)';
          phase = 'error';
          return;
        }
        agree = true;
        await run();
        if (jump === 'attached') phase = 'done';
      })();
    }
  });

  const stateText = (t: HubTarget | null) => (!t ? 'waiting for the link ...' : t.state === 'attached' ? 'attached' : t.state === 'not_enrolled' ? 'not enrolled yet' : t.state.replace('_', ' '));
</script>

<div class="overlay" role="presentation">
  <div class="modal wide" role="dialog" aria-modal="true" aria-label="Attach hub" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && phase !== 'running' && onclose()}>
    <h2>Attach hub</h2>
    <ol class="steps" aria-label="Steps">
      {#each steps as s, i (s.label)}
        <li class={s.state} aria-current={s.state === 'current' ? 'step' : undefined}><span class="n">{s.state === 'done' ? '✓' : i + 1}</span> {s.label}</li>
      {/each}
    </ol>
    {#if phase === 'input' || phase === 'checking'}
      <p class="muted">Approve and unlock for a hub (<span class="mono">sesad --hub</span>) from this computer. The hub has no inbound port: this desktop reaches its approver socket through <span class="mono">ssh -L</span>. The next step shows what would change; nothing is changed yet.</p>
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
        <div class="field">
          <label for="ah-appr">Approver name <span class="muted">(optional)</span></label>
          <input id="ah-appr" type="text" autocomplete="off" spellcheck="false" placeholder="this computer's host name" disabled={phase === 'checking'} bind:value={approver} />
          {#if !approverOk}<span class="err">Letters, digits, - and _ (up to 32).</span>{/if}
        </div>
        <div class="actions">
          <button type="button" onclick={onclose}>Cancel</button>
          <button class="primary" type="submit" disabled={phase === 'checking' || !nameOk || !sshOk || !approverOk}>Show preview</button>
        </div>
      </form>
    {:else if phase === 'plan' && plan}
      <dl class="facts">
        <dt>Destination</dt><dd class="mono">{clean(ssh)}{#if plan.resolved_host} <span class="muted">(ssh resolves it to {clean(plan.resolved_host)})</span>{/if}</dd>
        <dt>Approver socket on the hub</dt><dd class="mono">{plan.remote_socket ? clean(plan.remote_socket) : '(probed when attaching)'}</dd>
      </dl>
      <p>Managed ssh block for <b>{clean(name)}</b> (<span class="mono">~/.ssh/config.d/sesa</span>):</p>
      <pre class="detail" aria-label="ssh block preview">{plan.block}</pre>
      {#if plan.modifies_config}
        <label class="agree"><input type="checkbox" bind:checked={agree} /><span>Add <span class="mono">{clean(plan.include)}</span> as the first line of <span class="mono">~/.ssh/config</span> (a backup is kept).</span></label>
      {/if}
      <div class="actions">
        <button type="button" onclick={onclose}>Cancel</button>
        <button type="button" onclick={() => (phase = 'input')}>Back</button>
        <button class="primary" onclick={run} disabled={plan.modifies_config && !agree}>Attach</button>
      </div>
    {:else if phase === 'running'}
      <p role="status">Attaching {clean(name)} ...</p>
    {:else if phase === 'enroll'}
      <p role="status" class="ok-text">Attached. One step is left: tell the hub about this desktop's approver key.</p>
      <p class="muted">Run this on this computer in a terminal. It logs in to the hub, enrolls the key{canUnlock ? ' (with the right to unlock the hub)' : ''} and asks you to confirm the change there.</p>
      <label class="agree"><input type="checkbox" bind:checked={canUnlock} /><span>The hub may let this desktop unlock and lock its vault (<span class="mono">--can-unlock</span>).</span></label>
      {#if line}
        <pre class="detail" aria-label="Enrollment command">{line}</pre>
      {:else}
        <p class="banner error" role="alert">The public key or a name is not safe to put on a command line; use <span class="mono">sesa hub attach --enroll</span> instead.</p>
      {/if}
      <div class="actions left">
        <button class="small primary" onclick={copyLine} disabled={!line}>{copied ? 'Copied' : 'Copy'}</button>
        <button class="small" onclick={terminal} disabled={!line} title="Opens a terminal emulator with this command (best effort)">Run in terminal</button>
      </div>
      {#if termNote}<p class="muted" role="status">{clean(termNote)}</p>{/if}
      <p class="status-line" role="status"><span class="pill {link?.state === 'attached' ? 'ok' : ''}">{stateText(link)}</span> <span class="muted">checked every 2 s; it connects by itself once the hub confirmed the change.</span></p>
      <p class="muted">If ssh asks for a passphrase or a host key, answer it in that terminal. The same steps by hand: <span class="mono">sesa hub approver add</span> and <span class="mono">sesa config accept</span> on the hub.</p>
      <div class="actions"><button onclick={onclose}>Close (finish later)</button></div>
    {:else if phase === 'done'}
      <p role="status" class="ok-text">Hub <b>{clean(name)}</b> is attached. Its approvals, accounts, inbox and grants appear next to this computer's.</p>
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
  .steps { list-style: none; display: flex; gap: .3rem; padding: 0; margin: .2rem 0 .7rem; flex-wrap: wrap; }
  .steps li { display: flex; align-items: center; gap: .3rem; padding: .1rem .55rem .1rem .2rem; border: 1px solid var(--border); border-radius: 999px; color: var(--muted); font-size: .85rem; }
  .steps li.current { color: inherit; border-color: var(--accent); font-weight: 600; }
  .steps li.done { color: var(--ok); }
  .n { display: inline-flex; width: 1.3rem; height: 1.3rem; border-radius: 50%; align-items: center; justify-content: center; background: var(--border); font-size: .75rem; }
  .facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .15rem .8rem; margin: 0 0 .5rem; }
  .facts dd { margin: 0; overflow-wrap: anywhere; }
  .facts dt { color: var(--muted); }
  .actions.left { justify-content: flex-start; }
  .status-line { margin: .4rem 0; }
</style>

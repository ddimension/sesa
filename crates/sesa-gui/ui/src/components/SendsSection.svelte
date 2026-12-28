<script lang="ts">
  import { resizableColumns } from '../lib/columns';
  // "Sends" section of the Grants page (P2.12): Sends created through sesa, with revoke.
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { onDaemonEvents } from '../lib/live';
  import { clean, ts } from '../lib/format';
  import { SEND_STATE_CLASS, accessText, shareFieldLabel } from '../lib/send';
  import type { SendInfo } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api }: { api: Api } = $props();

  let sends = $state<SendInfo[]>([]);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let toRevoke = $state<SendInfo | null>(null);

  async function load() {
    try {
      sends = await api.listSends();
      error = null;
    } catch (e) {
      error = String(e);
    } finally {
      loaded = true;
    }
  }
  onMount(() => {
    void load();
    let off: (() => void) | undefined;
    void onDaemonEvents(api, ['audit'], load, 500).then((u) => (off = u));
    return () => off?.();
  });

  async function revoke() {
    const s = toRevoke;
    toRevoke = null;
    if (!s) return;
    try {
      await api.revokeSend(s.id);
    } catch (e) {
      error = String(e);
    }
    await load();
  }
  const fieldsText = (s: SendInfo) => s.fields.map((f) => clean(shareFieldLabel(f))).join(', ');
</script>

<section class="sends" aria-label="Sends">
  <div class="head">
    <h2>Sends</h2>
    <span class="muted">Links created for third parties (the URL is never stored). Revoking deletes the Send on the server.</span>
    <button class="small" onclick={load}>Refresh</button>
  </div>
  {#if error}<p class="banner error" role="alert">{error}</p>{/if}
  {#if loaded && sends.length === 0 && !error}
    <p class="muted">No Sends created yet. An agent needs your approval for every Send.</p>
  {:else if sends.length > 0}
    <div class="scroll box">
      <table class="data fixed" {@attach resizableColumns('sends')} style="min-width: 80rem">
        <colgroup>
          <col style="width: 11rem" /><col style="width: 4.5rem" /><col style="width: 10rem" /><col style="width: 9rem" /><col style="width: 6.5rem" />
          <col style="width: 4rem" /><col style="width: 5rem" /><col style="width: 8rem" /><col style="width: 9rem" /><col style="width: 9rem" /><col style="width: 6.5rem" />
        </colgroup>
        <thead>
          <tr><th>Item</th><th>Type</th><th>Fields</th><th>Recipient</th><th>State</th><th>Used</th><th>Password</th><th>Agent</th><th>Created</th><th>Expires</th><th class="act"></th></tr>
        </thead>
        <tbody>
          {#each sends as s (s.id)}
            <tr>
              <td class="cut" title="{clean(s.item)}: {clean(s.reason)}">{clean(s.item)}</td>
              <td><span class="pill">{s.kind}</span></td>
              <td class="mono cut" title={fieldsText(s)}>{fieldsText(s)}</td>
              <td class="cut" title={clean(s.recipient_hint)}>{clean(s.recipient_hint)}</td>
              <td><span class="pill {SEND_STATE_CLASS[s.state]}">{s.state}</span></td>
              <td>{accessText(s)}</td>
              <td>{s.password_protected ? 'yes' : 'no'}</td>
              <td class="cut" title={clean(s.agent_name)}>{clean(s.agent_name)}</td>
              <td class="cut">{ts(s.created_at)}</td>
              <td class="cut">{ts(s.expires_at)}</td>
              <td class="act">{#if s.state === 'active'}<button class="small danger" onclick={() => (toRevoke = s)}>Revoke</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>
{#if toRevoke}
  <ConfirmDialog
    title="Revoke Send"
    message={`Delete the Send of “${clean(toRevoke.item)}” for ${clean(toRevoke.recipient_hint)}? The link stops working at once.`}
    confirmLabel="Revoke"
    onconfirm={revoke}
    oncancel={() => (toRevoke = null)}
  />
{/if}

<style>
  .sends { flex: none; margin-top: .75rem; min-width: 0; }
  .head { display: flex; align-items: baseline; gap: .75rem; flex-wrap: wrap; margin-bottom: .3rem; }
  .head h2 { margin: 0; font-size: 1.05rem; }
  .head .muted { flex: 1 1 14rem; min-width: 0; font-size: .85rem; }
  .box { flex: none; max-height: 14rem; }
  td .pill { white-space: nowrap; }
</style>

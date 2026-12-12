<script lang="ts">
  // Send approval (P2.12): what is shared, with whom, and the limits the approver may adjust.
  import { clean } from '../lib/format';
  import { formatSize } from '../lib/format';
  import { EXPIRY_UNITS, deliverOptions, formatExpiry, sendProblems, type SendEdit } from '../lib/send';
  import type { SendKind } from '../lib/types';

  let { kind, agent, edit = $bindable() }: { kind: SendKind; agent: string; edit: SendEdit } = $props();

  const fields = $derived(kind.fields ?? []);
  const delivers = $derived(deliverOptions(kind));
  const problems = $derived(sendProblems(kind, edit));
</script>

<section class="card">
  <dl>
    <dt>Agent</dt>
    <dd><strong>{clean(agent)}</strong></dd>
    <dt>Item</dt>
    <dd><strong>{clean(kind.item_display)}</strong></dd>
    {#if kind.attachment}
      <dt>Attachment</dt>
      <dd class="mono">{clean(kind.attachment.name)}{#if kind.attachment.size != null} <span class="muted">({formatSize(kind.attachment.size)})</span>{/if}</dd>
    {:else}
      <dt>Fields</dt>
      <dd class="mono">{fields.length === 0 ? '(none)' : fields.map(clean).join(', ')}</dd>
    {/if}
    <dt>Recipient</dt>
    <dd class="box">{clean(kind.recipient_hint)}</dd>
    <dt>Reason</dt>
    <dd class="box">{clean(kind.reason)}</dd>
    <dd class="span notice" role="alert">
      <strong>This creates a link that anyone with the URL can open.</strong> The value leaves your vault.
    </dd>
  </dl>
</section>

<fieldset class="card limits">
  <legend>Limits of the link <span class="muted">(you may lower what the agent asked for)</span></legend>
  <div class="grid">
    <div class="opt">
      <label for="send-max">Max. accesses <span class="muted">(1 to {kind.max_access_cap})</span></label>
      <input id="send-max" type="number" min="1" max={kind.max_access_cap} step="1" bind:value={edit.max} aria-invalid={problems.some((p) => p.startsWith('maximum'))} />
    </div>
    <div class="opt">
      <label for="send-exp">Expires after <span class="muted">(at most {formatExpiry(kind.max_expiry_secs)})</span></label>
      <div class="pair">
        <input id="send-exp" type="number" min="1" step="1" bind:value={edit.expValue} aria-invalid={problems.some((p) => p.startsWith('expiry'))} />
        <select aria-label="Expiry unit" bind:value={edit.expUnit}>
          {#each EXPIRY_UNITS as u (u.value)}<option value={u.value}>{u.label}</option>{/each}
        </select>
      </div>
    </div>
    <div class="opt">
      <label for="send-deliver">Who receives the URL</label>
      <select id="send-deliver" bind:value={edit.deliver} disabled={delivers.length < 2} title="Only me: the agent only gets the send id and you forward the link. The agent and me: the agent also receives the URL.">
        {#each delivers as d (d)}<option value={d}>{d === 'agent' ? 'The agent and me' : 'Only me'}</option>{/each}
      </select>
    </div>
  </div>
  <label class="check"><input type="checkbox" bind:checked={edit.password} /> Protect with a password <span class="muted">(generated, shown only to you)</span></label>
  <label class="check"><input type="checkbox" bind:checked={edit.hideEmail} /> Hide my email address from the recipient</label>
  {#if problems.length > 0}<p class="problem" role="alert">{problems.join('; ')}</p>{/if}
</fieldset>

<style>
  .card { padding: .5rem .75rem; min-width: 0; }
  dl { display: grid; grid-template-columns: 6.5rem minmax(0, 1fr); gap: .2rem .6rem; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  dd.span { grid-column: 1 / -1; }
  .box { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 18em; overflow: auto; }
  .notice { background: var(--warn-bg); color: var(--warn); border-radius: 6px; padding: .35rem .6rem; }
  .limits { display: grid; gap: .4rem; }
  .limits legend { padding: 0 .3rem; color: var(--muted); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); gap: .4rem .6rem; }
  .opt { display: grid; gap: .1rem; min-width: 0; align-content: start; }
  .opt label { font-size: .8rem; color: var(--muted); }
  .opt input[type='number'], .opt select { width: 100%; min-width: 0; padding: .25rem .4rem; }
  .pair { display: grid; grid-template-columns: 5rem minmax(0, 1fr); gap: .3rem; }
  .check { display: flex; gap: .5rem; align-items: baseline; }
  .problem { margin: 0; color: var(--danger); font-size: .85rem; }
</style>

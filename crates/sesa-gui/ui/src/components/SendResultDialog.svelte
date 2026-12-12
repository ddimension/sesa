<script lang="ts">
  // Result of an approved send request (P2.12): URL and password are shown only here, only in
  // component state (never stored, logged or listed in the activity).
  import { onMount } from 'svelte';
  import { clean, ts } from '../lib/format';
  import { deliverNote } from '../lib/send';
  import type { SendResult } from '../lib/types';

  let { result, onclose }: { result: SendResult; onclose: () => void } = $props();

  let copied = $state<'url' | 'password' | null>(null);
  let error = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  onMount(() => () => clearTimeout(timer));

  async function copy(what: 'url' | 'password', text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = what;
      error = null;
      clearTimeout(timer);
      timer = setTimeout(() => (copied = null), 1500);
    } catch (e) {
      error = `Clipboard not available: ${e}. Select the text and copy it manually.`;
    }
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal" role="dialog" aria-modal="true" aria-label="Send link created" tabindex="-1">
    <h2>Send link created</h2>
    <p class="note">Shown only now. Copy it and pass it on; sesa does not keep the URL or the password.</p>
    <div class="field">
      <label for="send-url">Send URL</label>
      <div class="row">
        <textarea id="send-url" class="mono" rows="3" readonly value={result.url} onfocus={(e) => e.currentTarget.select()}></textarea>
        <button type="button" class="primary" onclick={() => copy('url', result.url)}>{copied === 'url' ? 'Copied' : 'Copy'}</button>
      </div>
    </div>
    {#if result.password}
      <div class="field">
        <label for="send-pw">Password</label>
        <div class="row">
          <input id="send-pw" type="text" class="mono" readonly value={result.password} onfocus={(e) => e.currentTarget.select()} />
          <button type="button" onclick={() => copy('password', result.password!)}>{copied === 'password' ? 'Copied' : 'Copy'}</button>
        </div>
        <p class="muted small">Give the password to the recipient on a separate channel.</p>
      </div>
    {/if}
    {#if error}<p class="banner error" role="alert">{error}</p>{/if}
    <dl>
      <dt>Recipient</dt><dd>{clean(result.send.recipient_hint)}</dd>
      <dt>Expires</dt><dd>{ts(result.send.expires_at)}</dd>
      <dt>Max. accesses</dt><dd>{result.send.max_access_count}</dd>
      <dt>Password</dt><dd>{result.password ? 'yes' : 'no'}</dd>
      <dt>Delivery</dt><dd>{deliverNote(result.send.deliver)}</dd>
    </dl>
    <div class="actions">
      <!-- svelte-ignore a11y_autofocus -->
      <button type="button" autofocus onclick={onclose}>Close</button>
    </div>
  </div>
</div>

<style>
  .modal { width: min(34rem, 94vw); }
  .note { margin: 0 0 .6rem; }
  .field { margin-bottom: .6rem; }
  .field label { display: block; font-size: .8rem; color: var(--muted); margin-bottom: .15rem; }
  .row { display: flex; gap: .4rem; }
  .row input, .row textarea { flex: 1 1 auto; min-width: 0; padding: .3rem .4rem; }
  .row textarea { resize: none; overflow-wrap: anywhere; word-break: break-all; }
  .row button { align-self: flex-start; }
  .row button { flex: none; }
  .small { font-size: .85rem; margin: .2rem 0 0; }
  dl { display: grid; grid-template-columns: 7rem minmax(0, 1fr); gap: .2rem .6rem; margin: .5rem 0 0; }
  dt { color: var(--muted); }
  dd { margin: 0; overflow-wrap: anywhere; }
</style>

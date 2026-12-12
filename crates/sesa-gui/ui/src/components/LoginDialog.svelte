<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { Api } from '../lib/api';
  import { onLoginEvent, startLogin, submitFailed, submitted, validTotp, waitingSession, type LoginState } from '../lib/login';

  let { api, account, onclose }: { api: Api; account: string; onclose: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let login = $state<LoginState>(startLogin(account));
  // The only place the secret lives; cleared right after submit (and never copied into `state`).
  let secret = $state('');
  let unsub: (() => void) | undefined;
  let closed = false;

  (async () => {
    unsub = await api.onLogin((ev) => (login = onLoginEvent(login, ev)));
    if (closed) return unsub();
    try {
      await api.loginStart(account);
    } catch (e) {
      login = submitFailed(login, String(e));
    }
  })();

  function close() {
    closed = true;
    secret = '';
    const s = waitingSession(login);
    if (s) void api.loginCancel(s).catch(() => {});
    unsub?.();
    onclose();
  }
  onDestroy(() => {
    closed = true;
    unsub?.();
  });

  async function submit(e: Event) {
    e.preventDefault();
    if (login.phase !== 'master_password' && login.phase !== 'totp') return;
    if (login.submitting || (login.phase === 'totp' ? !validTotp(secret) : secret === '')) return;
    const value = login.phase === 'totp' ? secret.trim() : secret;
    const session = login.session;
    secret = '';
    login = submitted(login);
    try {
      await api.loginInput(session, value);
    } catch (err) {
      login = submitFailed(login, String(err));
    }
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal" role="dialog" aria-modal="true" aria-label="Log in to {account}" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && close()}>
    <h2>Log in: {account}</h2>
    {#if login.phase === 'starting'}
      <p class="muted">Contacting sesad…</p>
    {:else if login.phase === 'master_password' || login.phase === 'totp'}
      <form onsubmit={submit} autocomplete="off">
        <div class="field">
          {#if login.phase === 'master_password'}
            <label for="login-secret">Master password</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input id="login-secret" type="password" autofocus autocomplete="off" disabled={login.submitting} bind:value={secret} />
          {:else}
            <label for="login-secret">Two-step login code (6 digits)</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input
              id="login-secret"
              type="text"
              inputmode="numeric"
              maxlength="6"
              autofocus
              autocomplete="one-time-code"
              disabled={login.submitting}
              bind:value={secret}
            />
          {/if}
        </div>
        {#if login.submitting}<p class="muted" role="status">Checking…</p>{/if}
        <div class="actions">
          <button type="button" onclick={close}>Cancel</button>
          <button class="primary" type="submit" disabled={login.submitting || (login.phase === 'totp' ? !validTotp(secret) : secret === '')}>Continue</button>
        </div>
      </form>
    {:else if login.phase === 'open_browser'}
      <p role="status">Waiting for SSO sign-in in your browser…</p>
      <p class="muted">If no browser opened, open this address yourself:</p>
      <p class="mono">{login.url}</p>
      <div class="actions">
        <button type="button" onclick={close}>Cancel</button>
        <button type="button" onclick={() => api.openUrl((login as { url: string }).url)}>Open browser again</button>
      </div>
    {:else if login.phase === 'done'}
      <p role="status">Account “{account}” is unlocked.</p>
      <div class="actions"><button class="primary" onclick={close}>Close</button></div>
    {:else}
      <p class="banner error" role="alert">Login failed: {login.message}</p>
      <div class="actions"><button class="primary" onclick={close}>Close</button></div>
    {/if}
  </div>
</div>

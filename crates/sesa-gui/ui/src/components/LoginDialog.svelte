<script lang="ts">
  import { onDestroy } from 'svelte';
  import { LOCAL, type Api } from '../lib/api';
  import {
    onLoginEvent,
    quickLabel,
    quickOutcome,
    quickSubmitted,
    startLogin,
    startQuick,
    submitFailed,
    submitted,
    validPin,
    validTotp,
    waitingSession,
    type LoginState,
  } from '../lib/login';
  import type { QuickUnlockInfo } from '../lib/types';

  let { api, account, onclose }: { api: Api; account: string; onclose: () => void } = $props();
  // A dialog bound to an attached hub: master password and TOTP go to the hub through the local daemon (package A1b).
  // svelte-ignore state_referenced_locally
  const hub = api.source === LOCAL ? undefined : api.source;

  // svelte-ignore state_referenced_locally
  let login = $state<LoginState>(startLogin(account));
  // The only place the secrets live; cleared right after submit (and never copied into `state`).
  let secret = $state('');
  let pin = $state('');
  // Optional PIN to arm quick unlock after this full login (only offered when enabled with a PIN).
  let newPin = $state('');
  let offerPin = $state(false);
  let notice = $state<string | null>(null);
  let unsub: (() => void) | undefined;
  let closed = false;

  async function beginLogin() {
    try {
      await api.loginStart(account);
    } catch (e) {
      login = submitFailed(login, String(e));
    }
  }

  (async () => {
    unsub = await api.onLogin((ev) => {
      login = onLoginEvent(login, ev);
      if (ev.kind === 'done' && newPin !== '') {
        const p = newPin;
        newPin = '';
        void api.setQuickUnlock(account, true, 'pin', p).catch((e) => (notice = `Quick unlock PIN not set: ${e}`));
      }
    });
    if (closed) return unsub();
    // Quick unlock first when the daemon holds a wrapped key for this account (not for a hub:
    // its master password and TOTP go to the hub through the local daemon).
    let q: QuickUnlockInfo | null | undefined;
    if (hub) {
      await beginLogin();
      return;
    }
    try {
      const st = (await api.status()).find((a) => a.account === account);
      q = st?.status === 'locked' && !st.session_expired ? st.quick_unlock : null;
      offerPin = !!st?.quick_unlock && st.quick_unlock.method === 'pin' && !st.quick_unlock.available;
    } catch {
      q = null;
    }
    if (q?.available) {
      login = startQuick(account, q);
      if (q.method !== 'pin') void tryQuick(null);
      return;
    }
    await beginLogin();
  })();

  async function tryQuick(p: string | null) {
    if (login.phase !== 'quick' || login.submitting) return;
    login = quickSubmitted(login);
    pin = '';
    try {
      const r = quickOutcome(login, await api.quickUnlock(account, p));
      login = r.state;
      notice = r.notice;
      if (r.fullLogin) await beginLogin();
    } catch (e) {
      login = submitFailed(login, String(e));
    }
  }

  async function fullLoginInstead() {
    notice = null;
    login = startLogin(account);
    await beginLogin();
  }

  let urlCopied = $state(false);
  async function copyUrl(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      urlCopied = true;
      setTimeout(() => (urlCopied = false), 1500);
    } catch (e) {
      notice = `Clipboard not available: ${e}`;
    }
  }

  function close() {
    closed = true;
    secret = '';
    pin = '';
    newPin = '';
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
    if (login.phase === 'master_password' && newPin !== '' && !validPin(newPin)) return;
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

  async function choose(method: string) {
    if (login.phase !== 'choose_method') return;
    const session = login.session;
    login = startLogin(account);
    try {
      await api.loginInput(session, method);
    } catch (err) {
      login = submitFailed(login, String(err));
    }
  }
</script>

<div class="overlay" role="presentation">
  <div class="modal" role="dialog" aria-modal="true" aria-label="Log in to {account}" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && close()}>
    <h2>{login.phase === 'quick' ? 'Unlock' : 'Log in'}: {account}{#if hub} <span class="pill">hub: {hub}</span>{/if}</h2>
    {#if notice}<p class="banner warn" role="status">{notice}</p>{/if}
    {#if login.phase === 'starting'}
      <p class="muted">Contacting sesad…</p>
    {:else if login.phase === 'quick'}
      {#if login.method === 'pin'}
        <form
          onsubmit={(e) => {
            e.preventDefault();
            if (validPin(pin)) void tryQuick(pin);
          }}
          autocomplete="off"
        >
          <div class="field">
            <label for="quick-pin">PIN</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input id="quick-pin" type="password" autofocus autocomplete="off" disabled={login.submitting} bind:value={pin} />
          </div>
          {#if login.message}<p class="err" role="alert">{login.message}</p>{/if}
          {#if login.submitting}<p class="muted" role="status">Checking…</p>{/if}
          <div class="actions">
            <button type="button" onclick={close}>Cancel</button>
            <button type="button" onclick={fullLoginInstead}>Use full login</button>
            <button class="primary" type="submit" disabled={login.submitting || !validPin(pin)}>Unlock</button>
          </div>
        </form>
      {:else}
        <p role="status">{login.submitting ? 'Waiting for ' : 'Authenticate with '}{quickLabel(login.method)}…</p>
        {#if login.message}<p class="err" role="alert">{login.message}</p>{/if}
        <div class="actions">
          <button type="button" onclick={close}>Cancel</button>
          <button type="button" onclick={fullLoginInstead}>Use full login</button>
          <button class="primary" type="button" disabled={login.submitting} onclick={() => void tryQuick(null)}>
            {login.method === 'fprint' ? 'Use fingerprint' : login.method === 'hello' ? 'Use Windows Hello' : 'Authenticate'}
          </button>
        </div>
      {/if}
    {:else if login.phase === 'choose_method'}
      <p>How do you want to unlock?</p>
      <div class="actions" style="flex-wrap: wrap">
        <button type="button" onclick={close}>Cancel</button>
        {#each login.methods as m (m)}
          <button class="primary" type="button" onclick={() => void choose(m)}>
            {m === 'device' ? 'Login with device' : 'Master password'}
          </button>
        {/each}
      </div>
    {:else if login.phase === 'device_approval'}
      <p role="status">Confirm on your other device.</p>
      <p>Fingerprint phrase:</p>
      <p class="mono" aria-label="Fingerprint phrase" style="font-size: 1.1em; word-break: break-word">{login.fingerprint}</p>
      <p class="muted">
        Open the Bitwarden app (or the web vault) on a device that is logged in, check that it shows this phrase and approve the request. Waiting up to {Math.ceil(login.timeoutSecs / 60)} min. Without push
        notifications the app shows the request only after you open or refresh it.
      </p>
      <div class="actions"><button type="button" onclick={close}>Cancel</button></div>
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
        {#if login.phase === 'master_password' && offerPin}
          <div class="field">
            <label for="login-newpin">PIN for quick unlock (optional, 4 to 64 characters)</label>
            <input id="login-newpin" type="password" autocomplete="off" disabled={login.submitting} bind:value={newPin} />
            {#if newPin !== '' && !validPin(newPin)}<span class="err">4 to 64 characters.</span>{/if}
          </div>
        {/if}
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
      {#if hub}<p class="muted">The sign-in finishes on this computer and is relayed to the hub “{hub}”; keep this window open.</p>{/if}
      <div class="actions">
        <button type="button" onclick={close}>Cancel</button>
        <button type="button" onclick={() => copyUrl((login as { url: string }).url)}>{urlCopied ? 'Copied' : 'Copy address'}</button>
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

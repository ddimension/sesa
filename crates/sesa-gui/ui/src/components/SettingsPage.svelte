<script lang="ts">
  import type { Api } from '../lib/api';
  import { formatSecs } from '../lib/duration';
  import { quickLabel, validPin } from '../lib/login';
  import { clean } from '../lib/format';
  import { envLine } from '../lib/ssh';
  import type { AccountStatus, QuickMethod, SettingsView, SshAgentStatus } from '../lib/types';

  let { api }: { api: Api } = $props();
  let s = $state<SettingsView | null>(null);
  let error = $state<string | null>(null);

  async function load() {
    try {
      s = await api.settingsInfo();
    } catch (e) {
      error = String(e);
    }
  }
  void load();

  // --- quick unlock (ADR 0010) ---
  let accounts = $state<AccountStatus[]>([]);
  // Per-account form state; the PIN only lives here until it is sent.
  let form = $state<Record<string, { method: QuickMethod; hours: string; pin: string }>>({});
  async function loadAccounts() {
    try {
      accounts = await api.status();
      for (const a of accounts) {
        form[a.account] ??= { method: a.quick_unlock?.method ?? s?.quick_unlock.method ?? 'pin', hours: String(Math.round((a.quick_unlock?.lifetime_secs ?? s?.quick_unlock.lifetime_secs ?? 86400) / 3600)), pin: '' };
      }
    } catch (e) {
      error = String(e);
    }
  }
  void loadAccounts();

  async function quick(a: AccountStatus, enable: boolean) {
    const f = form[a.account];
    const hours = Number(f.hours);
    if (enable && (!Number.isFinite(hours) || hours <= 0)) {
      error = 'The lifetime must be a positive number of hours.';
      return;
    }
    const pin = f.pin;
    f.pin = '';
    try {
      await api.setQuickUnlock(a.account, enable, f.method, pin !== '' ? pin : undefined, enable ? Math.round(hours * 3600) : undefined);
      error = null;
    } catch (err) {
      error = String(err);
    }
    await loadAccounts();
  }
  const quickState = (a: AccountStatus) =>
    !a.quick_unlock ? 'off' : a.quick_unlock.available ? 'armed' : a.quick_unlock.needs_pin ? 'needs a PIN (set it while unlocked)' : 'enabled (armed at the next lock)';

  async function toggleAutostart(e: Event) {
    const on = (e.currentTarget as HTMLInputElement).checked;
    try {
      await api.autostartSet(on);
      error = null;
    } catch (err) {
      error = String(err);
    }
    await load();
  }
  // --- ssh-agent (ADR 0012) ---
  let sshInfo = $state<SshAgentStatus | null>(null);
  let sshNote = $state<string | null>(null);
  let copied = $state(false);
  async function loadSsh() {
    try {
      sshInfo = await api.sshAgentInfo();
    } catch {
      sshInfo = null; // daemon not reachable: only the settings are shown
    }
  }
  void loadSsh();
  // layout harness: `?mock&scroll=ssh` brings the section into view
  $effect(() => {
    if (s && new URLSearchParams(location.search).get('scroll') === 'ssh') document.getElementById('ssh-agent')?.scrollIntoView();
  });
  async function toggleSsh(e: Event) {
    const on = (e.currentTarget as HTMLInputElement).checked;
    try {
      sshNote = await api.sshAgentSetEnabled(on);
      error = null;
    } catch (err) {
      error = String(err);
    }
    await load();
    await loadSsh();
  }
  async function copyEnv() {
    try {
      await navigator.clipboard.writeText(envLine(s!.ssh_agent.socket));
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch (e) {
      error = `Clipboard not available: ${e}`;
    }
  }
  const yn = (b: boolean) => (b ? 'yes' : 'no');
  const secs = (n: number | null) => (n === null ? 'no limit' : n === 0 ? 'off' : formatSecs(n));
</script>

<h1>Settings</h1>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if s}
  {#if s.config_error}<p class="banner error" role="alert">Config file problem: {s.config_error}</p>{/if}
  <p class="muted">Policy, mirror and lock settings are read-only here. To change them, edit <span class="mono">{s.config_file}</span> and reload sesad (<code>pkill -HUP sesad</code>).</p>

  <h2>Policy</h2>
  <table class="data">
    <tbody>
      <tr><td>Maximum grant duration</td><td>{secs(s.policy.max_grant_secs)}</td></tr>
      <tr><td>Unlimited grants allowed</td><td>{yn(s.policy.allow_unlimited)}</td></tr>
      <tr><td>Reason required</td><td>{yn(s.policy.require_reason)}</td></tr>
      <tr><td>Reveal allowed</td><td>{yn(s.policy.allow_reveal)}</td></tr>
      <tr><td>Default / maximum renew interval</td><td>{formatSecs(s.policy.default_renew_secs)} / {formatSecs(s.policy.max_renew_secs)}</td></tr>
      <tr><td>Approval timeout</td><td>{formatSecs(s.policy.approval_timeout_secs)}</td></tr>
    </tbody>
  </table>

  <h2 style="margin-top: .75rem">Locking</h2>
  <table class="data">
    <tbody>
      <tr><td>Lock on screen lock</td><td>{yn(s.lock.on_screen_lock)}</td></tr>
      <tr><td>Lock before suspend</td><td>{yn(s.lock.on_sleep)}</td></tr>
      <tr><td>Idle lock</td><td>{secs(s.lock.idle_lock_secs)}</td></tr>
    </tbody>
  </table>

  <h2 style="margin-top: .75rem">Quick unlock</h2>
  <p class="muted">
    After a lock (screen lock, sleep, idle or manual) the decrypted key stays in memory, wrapped by a PIN (Argon2id) or released by polkit / fingerprint, so you can unlock without the master
    password. Limits: {s.quick_unlock.max_pin_attempts} wrong PINs wipe it, it expires {formatSecs(s.quick_unlock.lifetime_secs)} after the last full unlock (default), a daemon restart needs the full
    login. Without a PIN (polkit / fingerprint) the wrapping key sits in the daemon's memory: this keeps casual access away but not someone who can read that memory (see the threat model).
  </p>
  {#if accounts.length === 0}
    <p class="muted">No accounts configured yet.</p>
  {:else}
    <div class="xscroll"><table class="data" style="min-width: 44rem">
      <thead><tr><th>Account</th><th>State</th><th>Method</th><th>Lifetime (h)</th><th>PIN</th><th class="act"></th></tr></thead>
      <tbody>
        {#each accounts as a (a.account)}
          {@const f = form[a.account]}
          <tr>
            <td class="cut" title={a.account}>{a.account}</td>
            <td>{quickState(a)}</td>
            <td>
              <select aria-label="Quick unlock method for {a.account}" bind:value={f.method}>
                <option value="pin">{quickLabel('pin')}</option>
                <option value="polkit">{quickLabel('polkit')}</option>
                <option value="fprint">{quickLabel('fprint')}</option>
              </select>
            </td>
            <td><input type="text" inputmode="numeric" style="width: 4rem" aria-label="Lifetime in hours for {a.account}" bind:value={f.hours} /></td>
            <td>
              {#if f.method === 'pin'}
                <input type="password" autocomplete="off" style="width: 7rem" placeholder="new PIN" aria-label="New PIN for {a.account}" disabled={a.status !== 'unlocked'} bind:value={f.pin} />
              {:else}-{/if}
            </td>
            <td class="act">
              <button class="small primary" disabled={a.status === 'logged_out' || (f.method === 'pin' && f.pin !== '' && !validPin(f.pin)) || (f.method === 'pin' && f.pin === '' && a.status === 'unlocked' && !a.quick_unlock?.needs_pin && !!a.quick_unlock)} onclick={() => quick(a, true)}>{a.quick_unlock ? 'Apply' : 'Enable'}</button>
              <button class="small" disabled={!a.quick_unlock} onclick={() => quick(a, false)}>Disable</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table></div>
    <p class="muted">A PIN can only be set while the account is unlocked and is never stored. Default for new accounts and the other limits: <span class="mono">[quick_unlock]</span> in the config file.</p>
  {/if}

  <h2 id="ssh-agent" style="margin-top: .75rem">SSH agent</h2>
  <label>
    <input type="checkbox" checked={s.ssh_agent.enabled} onchange={toggleSsh} />
    Serve an ssh-agent on a separate socket
  </label>
  {#if sshNote}<p class="muted">{clean(sshNote)}</p>{/if}
  <table class="data">
    <tbody>
      <tr><td>State</td><td>{s.ssh_agent.enabled ? (sshInfo ? (sshInfo.running ? 'enabled, listening' : 'enabled, not listening (reload or restart sesad)') : 'enabled') : 'disabled'}</td></tr>
      <tr><td>Socket</td><td class="mono wrap">{s.ssh_agent.socket}</td></tr>
      <tr><td>Listed keys (expose)</td><td>{s.ssh_agent.expose} <span class="muted">(<span class="mono">[ssh_agent] expose</span> in the config file)</span></td></tr>
    </tbody>
  </table>
  <div class="copyrow">
    <input type="text" class="mono" readonly aria-label="Shell command to use the ssh-agent" value={envLine(s.ssh_agent.socket)} />
    <button class="small" onclick={copyEnv}>{copied ? 'Copied' : 'Copy'}</button>
  </div>
  <p class="muted">Every signature needs your approval, like a secret access. Be careful with <span class="mono">ssh -A</span> (agent forwarding): a forwarded connection lets the remote host ask for signatures; the approval window shows when a request is forwarded.</p>
  {#if sshInfo}
    {#if sshInfo.identities.length === 0}
      <p class="muted">No SSH-key items in the unlocked accounts.</p>
    {:else}
      <div class="xscroll"><table class="data" style="min-width: 36rem">
        <thead><tr><th>Name</th><th>Type</th><th>Fingerprint</th><th>Listed</th></tr></thead>
        <tbody>
          {#each sshInfo.identities as i (i.item_id)}
            <tr>
              <td class="cut" title={clean(i.item_name)}>{clean(i.item_name)}<div class="muted">{i.account}</div></td>
              <td class="mono">{clean(i.key_type)}</td>
              <td class="mono cut" title={clean(i.fingerprint)}>{clean(i.fingerprint)}</td>
              <td>{yn(i.exposed)}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {/if}
  {/if}

  <h2 style="margin-top: .75rem">Login with device</h2>
  <p class="muted">Accounts can allow unlocking by approval on another logged-in device (<span class="mono">unlock = ["password", "device"]</span> per account). The approval is waited for up to {formatSecs(s.device_login_timeout_secs)}.</p>

  <h2 style="margin-top: .75rem">Grant mirror</h2>
  <table class="data">
    <tbody>
      <tr><td>Write grants into the vault items</td><td>{yn(s.mirror.enabled)}</td></tr>
      <tr><td>On revoke</td><td>{s.mirror.on_revoke === 'status' ? 'keep field, set status revoked' : 'remove field'}</td></tr>
      <tr><td>Write throttle</td><td>{s.mirror.throttle_secs === null ? 'agent renew interval' : formatSecs(s.mirror.throttle_secs)}</td></tr>
    </tbody>
  </table>

  <h2 style="margin-top: .75rem">Start with the desktop session</h2>
  <label>
    <input type="checkbox" checked={s.autostart} onchange={toggleAutostart} />
    Start sesa-gui in the tray when I log in
  </label>
  <p class="muted">Writes or removes <span class="mono">~/.config/autostart/sesa-gui.desktop</span> (only when you toggle this).</p>

  <h2 style="margin-top: .75rem">About</h2>
  <table class="data">
    <tbody>
      <tr><td>sesa-gui</td><td>{s.gui_version}</td></tr>
      <tr><td>sesad</td><td>{s.sesad_version ?? 'not found'}</td></tr>
      <tr><td>Protocol version</td><td>{s.protocol_version}</td></tr>
    </tbody>
  </table>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}

<style>
  .wrap { overflow-wrap: anywhere; }
  .copyrow { display: flex; gap: .4rem; align-items: center; margin: .5rem 0; }
  .copyrow input { flex: 1; min-width: 0; font-size: .85rem; padding: .3rem .4rem; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: inherit; }
  td.cut { max-width: 16rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>

<script lang="ts">
  import type { Api } from '../lib/api';
  import { formatSecs } from '../lib/duration';
  import type { SettingsView } from '../lib/types';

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

  <h2 style="margin-top: 1.25rem">Locking</h2>
  <table class="data">
    <tbody>
      <tr><td>Lock on screen lock</td><td>{yn(s.lock.on_screen_lock)}</td></tr>
      <tr><td>Lock before suspend</td><td>{yn(s.lock.on_sleep)}</td></tr>
      <tr><td>Idle lock</td><td>{secs(s.lock.idle_lock_secs)}</td></tr>
    </tbody>
  </table>

  <h2 style="margin-top: 1.25rem">Grant mirror</h2>
  <table class="data">
    <tbody>
      <tr><td>Write grants into the vault items</td><td>{yn(s.mirror.enabled)}</td></tr>
      <tr><td>On revoke</td><td>{s.mirror.on_revoke === 'status' ? 'keep field, set status revoked' : 'remove field'}</td></tr>
      <tr><td>Write throttle</td><td>{s.mirror.throttle_secs === null ? 'agent renew interval' : formatSecs(s.mirror.throttle_secs)}</td></tr>
    </tbody>
  </table>

  <h2 style="margin-top: 1.25rem">Start with the desktop session</h2>
  <label>
    <input type="checkbox" checked={s.autostart} onchange={toggleAutostart} />
    Start sesa-gui in the tray when I log in
  </label>
  <p class="muted">Writes or removes <span class="mono">~/.config/autostart/sesa-gui.desktop</span> (only when you toggle this).</p>

  <h2 style="margin-top: 1.25rem">About</h2>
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

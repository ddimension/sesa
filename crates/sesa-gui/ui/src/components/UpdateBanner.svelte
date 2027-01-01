<script lang="ts">
  import { onMount } from 'svelte';
  import type { Api } from '../lib/api';
  import { clean, cleanMultiline } from '../lib/format';
  import type { UpdateInfo } from '../lib/types';
  import ConfirmDialog from './ConfirmDialog.svelte';

  let { api }: { api: Api } = $props();

  let info = $state<UpdateInfo | null>(null);
  let confirming = $state(false);
  let installing = $state(false);
  let error = $state<string | null>(null);

  async function load() {
    try {
      info = await api.updateInfo();
    } catch {
      info = null;
    }
  }
  async function install() {
    confirming = false;
    installing = true;
    error = null;
    try {
      await api.updateInstall();
    } catch (e) {
      error = String(e);
    } finally {
      installing = false;
    }
  }
  onMount(() => {
    void load();
    // Local data only; picks up a finished check or a changed setting.
    const timer = setInterval(() => void load(), 10000);
    return () => clearInterval(timer);
  });
</script>

{#if info}
  <section class="card update" role="status">
    <h2>sesa {clean(info.version)} is available</h2>
    <p class="muted">This is sesa {clean(info.current)}. <button class="small" onclick={() => api.openUrl(info?.url ?? '')}>Release on GitHub</button></p>
    {#if info.notes}<pre>{cleanMultiline(info.notes)}</pre>{/if}
    {#if info.install === 'msi'}
      <button class="small primary" onclick={() => (confirming = true)} disabled={installing}>{installing ? 'Downloading…' : 'Install update'}</button>
    {:else if info.install === 'windows'}
      <p>To update, download the new MSI or zip from the release page.</p>
    {:else if info.install === 'macos'}
      <p>To update, download the new DMG from the release page and replace <code>sesa.app</code> in the Applications folder.</p>
      <p class="muted">Then restart the daemon (<code>sesa daemon restart</code>, locks all accounts) and the GUI.</p>
    {:else}
      {#if info.install === 'deb' || info.install === 'other'}
        <p>Debian, Ubuntu: <code>sudo apt update && sudo apt install --only-upgrade sesa sesa-gui</code></p>
      {/if}
      {#if info.install === 'rpm' || info.install === 'other'}
        <p>AlmaLinux, RHEL: download both RPMs from the release page, then <code>sudo dnf install ./sesa-*.rpm</code></p>
      {/if}
      {#if info.install === 'appimage' || info.install === 'other'}
        <p>AppImage: download the new AppImage from the release page and replace the old file.</p>
      {/if}
      <p class="muted">Then restart the daemon (<code>sesa daemon restart</code>, locks all accounts) and the GUI.</p>
    {/if}
    {#if error}<p class="banner error" role="alert">{clean(error)}</p>{/if}
  </section>
{/if}

{#if confirming && info}
  <ConfirmDialog
    title="Install sesa {clean(info.version)}?"
    message="The installer is downloaded, its signature is checked and Windows asks for administrator rights. It stops sesad and all running sesa programs: accounts lock and agents have to reconnect. The GUI starts again afterwards and starts sesad."
    confirmLabel="Install update"
    danger={false}
    onconfirm={install}
    oncancel={() => (confirming = false)}
  />
{/if}

<style>
  h2 { font-size: 1rem; margin: 0 0 .4rem; }
  p { margin: .3rem 0; overflow-wrap: anywhere; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: .3rem 0; font-size: .85rem; }
</style>

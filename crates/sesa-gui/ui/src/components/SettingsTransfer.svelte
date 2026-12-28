<script lang="ts">
  import type { Api } from '../lib/api';
  import { clean } from '../lib/format';
  import {
    DEFAULT_IMPORT_OPTS,
    KIND_LABEL,
    STATUS_LABEL,
    changeText,
    heldLines,
    mentionsUnknownKeys,
    nextSteps,
    sortedItems,
    summaryText,
  } from '../lib/settingsTransfer';
  import type { ExportOutcome, ImportOpts, ImportOutcome, ImportPlan } from '../lib/types';

  let { api, onapplied }: { api: Api; onapplied: (r: ImportOutcome) => void } = $props();

  // --- export: the file name is typed (the webview has no save dialog), written with mode 0600 ---
  let exporting = $state(false);
  let exportPath = $state('~/sesa-settings.toml');
  let exportHost = $state(false);
  let exportBusy = $state(false);
  let exportDone = $state<ExportOutcome | null>(null);
  let exportError = $state<string | null>(null);

  async function doExport() {
    if (exportBusy) return;
    exportBusy = true;
    exportError = null;
    try {
      exportDone = await api.settingsExport(exportPath, exportHost);
    } catch (e) {
      exportError = String(e);
    } finally {
      exportBusy = false;
    }
  }
  function closeExport() {
    exporting = false;
    exportDone = null;
    exportError = null;
  }

  // --- import: choose a file, preview the merge, confirm ---
  let fileInput = $state<HTMLInputElement | null>(null);
  let text = $state<string | null>(null);
  let fileName = $state('');
  let opts = $state<ImportOpts>({ ...DEFAULT_IMPORT_OPTS });
  let plan = $state<ImportPlan | null>(null);
  let planError = $state<string | null>(null);
  let busy = $state(false);
  let result = $state<ImportOutcome | null>(null);
  let importOpen = $state(false);

  async function chosen(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    fileName = f.name;
    text = await f.text();
    opts = { ...DEFAULT_IMPORT_OPTS };
    result = null;
    importOpen = true;
    await preview();
  }
  async function preview() {
    if (text === null) return;
    planError = null;
    try {
      plan = await api.settingsImportPreview(text, $state.snapshot(opts) as ImportOpts);
    } catch (e) {
      plan = null;
      planError = String(e);
    }
  }
  async function apply() {
    if (text === null || busy || !plan?.changed) return;
    busy = true;
    planError = null;
    try {
      const r = await api.settingsImportApply(text, $state.snapshot(opts) as ImportOpts);
      result = r;
      onapplied(r);
    } catch (e) {
      planError = String(e);
    } finally {
      busy = false;
    }
  }
  function closeImport() {
    importOpen = false;
    text = null;
    plan = null;
    planError = null;
    result = null;
  }

  // layout harness: `?mock&import` opens the preview, `?mock&export` the export dialog
  const q = new URLSearchParams(location.search);
  if (q.has('mock') && q.has('import')) {
    text = '# mock';
    fileName = 'sesa-settings.toml';
    importOpen = true;
    void preview();
  }
  if (q.has('mock') && q.has('export')) exporting = true;
</script>

<button class="small" onclick={() => (exporting = true)} title="Write servers, accounts (without login data) and settings to a file for another host">Export…</button>
<button class="small" onclick={() => fileInput?.click()} title="Merge the settings of an export file into this host (with a preview)">Import…</button>
<input bind:this={fileInput} type="file" accept=".toml,text/plain" class="hidden" aria-label="Settings file to import" onchange={chosen} />

{#if exporting}
  <div class="overlay" role="presentation">
    <div class="modal" role="dialog" aria-modal="true" aria-label="Export settings" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && closeExport()}>
      <h2>Export settings</h2>
      <p class="muted">
        Writes servers, accounts without login data and the settings of the configuration file. Agents, grants, pairings, tokens, keys and passwords are never included.
      </p>
      {#if exportDone}
        <p class="banner ok" role="status">Exported {exportDone.servers} server(s), {exportDone.accounts} account(s) and {exportDone.settings} setting(s) to <span class="mono wrap">{clean(exportDone.path)}</span> (mode 0600).</p>
        <div class="actions"><button class="primary" onclick={closeExport}>Close</button></div>
      {:else}
        <div class="field">
          <label for="exp-path">File</label>
          <!-- svelte-ignore a11y_autofocus -->
          <input id="exp-path" type="text" autofocus bind:value={exportPath} onkeydown={(e) => e.key === 'Enter' && doExport()} />
        </div>
        <label class="check"><input type="checkbox" bind:checked={exportHost} /> Include host-specific settings <span class="muted">(paths, sockets, the relay section)</span></label>
        {#if exportError}<p class="banner error" role="alert">{exportError}</p>{/if}
        <div class="actions">
          <button onclick={closeExport}>Cancel</button>
          <button class="primary" disabled={exportBusy || exportPath.trim() === ''} onclick={doExport}>{exportBusy ? 'Exporting…' : 'Export'}</button>
        </div>
      {/if}
    </div>
  </div>
{/if}

{#if importOpen}
  <div class="overlay" role="presentation">
    <div class="modal wide" role="dialog" aria-modal="true" aria-label="Import settings" tabindex="-1" onkeydown={(e) => e.key === 'Escape' && closeImport()}>
      <h2>Import settings</h2>
      <p class="muted">
        <span class="mono wrap">{clean(fileName)}</span>{#if plan?.source_host} from {clean(plan.source_host)}{#if plan.source_version} (sesa {clean(plan.source_version)}){/if}{/if}.
        Nothing is written until you confirm; the old file is saved next to it as <span class="mono">config.toml.bak-…</span>.
      </p>
      {#if result}
        <p class="banner ok" role="status">
          Imported. {result.backup ? `Backup: ${result.backup}. ` : ''}{result.daemon_running ? result.note : 'sesad is not running: start it to apply the settings.'}
        </p>
        {#if result.pending}
          <p class="muted">Weaker settings are held until you confirm them in the next dialog.</p>
        {/if}
        <p class="step-title">Next steps</p>
        <ul class="steps">
          {#each nextSteps(result.plan) as s, i (i)}<li>{s}</li>{/each}
        </ul>
        <div class="actions"><button class="primary" onclick={closeImport}>Close</button></div>
      {:else}
        <div class="opts">
          <label class="check"><input type="checkbox" bind:checked={opts.overwrite} onchange={preview} /> Replace servers and accounts that exist here <span class="muted">(default: keep them)</span></label>
          <label class="check"><input type="checkbox" bind:checked={opts.include_host_specific} onchange={preview} /> Also take host-specific settings <span class="muted">(paths, sockets, relay section)</span></label>
          <label class="check"><input type="checkbox" bind:checked={opts.ignore_unknown} onchange={preview} /> Skip keys this version does not know</label>
        </div>
        {#if planError}
          <p class="banner error preline" role="alert">{planError}</p>
          {#if mentionsUnknownKeys(planError) && !opts.ignore_unknown}<p class="muted">Tick “Skip keys this version does not know” to import the rest.</p>{/if}
        {/if}
        {#if plan}
          <p><strong>{summaryText(plan)}</strong></p>
          <div class="list">
            <table class="data fixed">
              <colgroup><col style="width: 5.5rem" /><col style="width: 11rem" /><col style="width: 5.5rem" /><col /></colgroup>
              <thead><tr><th>Kind</th><th>Name</th><th>Status</th><th>Local → imported</th></tr></thead>
              <tbody>
                {#each sortedItems(plan) as i (i.kind + i.key)}
                  <tr class={{ dim: i.status === 'unchanged' }}>
                    <td>{KIND_LABEL[i.kind]}</td>
                    <td class="mono cut" title={clean(i.key)}>{clean(i.key)}{#if i.guarded}<span class="shield" title="Guarded setting">&#9632;</span>{/if}</td>
                    <td><span class={['pill', { warn: i.status === 'changed', muted: i.status === 'skipped' }]}>{STATUS_LABEL[i.status]}</span></td>
                    <td class="cut" title={clean(changeText(i))}>{clean(changeText(i))}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          {#if heldLines(plan).length > 0}
            <p class="notice" role="note"><strong>Weaker settings need your confirmation.</strong> The daemon keeps the accepted values until you confirm: {heldLines(plan).join('; ')}</p>
          {/if}
          {#if plan.ignored_unknown.length > 0}<p class="muted">Skipped unknown keys: {clean(plan.ignored_unknown.join(', '))}</p>{/if}
          {#if !plan.changed}<p class="muted">Nothing to change.</p>{/if}
        {/if}
        <div class="actions">
          <button onclick={closeImport}>Cancel</button>
          <button class="primary" disabled={busy || !plan?.changed} onclick={apply}>{busy ? 'Importing…' : 'Import'}</button>
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .hidden { display: none; }
  .wrap { overflow-wrap: anywhere; }
  .opts { display: grid; gap: .2rem; margin-bottom: .5rem; }
  .check { display: inline-flex; gap: .4rem; align-items: center; }
  .list { max-height: 38vh; overflow: auto; border: 1px solid var(--border); border-radius: 6px; margin-bottom: .5rem; }
  td.cut { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  tr.dim { opacity: .6; }
  .preline { white-space: pre-line; max-height: 8rem; overflow: auto; }
  .steps { margin: 0 0 .5rem; padding-left: 1.4rem; }
  .step-title { margin: .4rem 0 .2rem; font-weight: 600; }
  .shield { color: var(--accent); margin-left: .3rem; font-size: .6rem; vertical-align: middle; }
  .banner.ok { background: var(--panel); border: 1px solid var(--ok); color: var(--ok); }
</style>

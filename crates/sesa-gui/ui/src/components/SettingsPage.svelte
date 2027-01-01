<script lang="ts">
  import { isMacos, isWindows } from '../lib/platform';
  import { resizableColumns } from '../lib/columns';
  import { LOCAL, type Api } from '../lib/api';
  import SourceFilter from './SourceFilter.svelte';
  import type { Store } from '../lib/store.svelte';
  import { quickLabel, validPin } from '../lib/login';
  import { clean } from '../lib/format';
  import { envLine } from '../lib/ssh';
  import type { AccountStatus, ImportOutcome, PendingConfig, QuickMethod, SettingChange, SettingsSchema, SettingsSnapshot, SettingsView, SshAgentStatus } from '../lib/types';
  import {
    buildChanges,
    conflictText,
    decideHeld,
    errorMap,
    fileErrors,
    parseInput,
    presetEdits,
    revertChanges,
    saveBarText,
    saveChanges,
    sectionViews,
    type Edits,
    type FieldView,
    type Raw,
    weakeningLines,
    weakeningMessage,
  } from '../lib/settingsForm';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import SettingsTransfer from './SettingsTransfer.svelte';

  let { api, store, onNavigate }: { api: Api; store: Store; onNavigate: (page: string) => void } = $props();

  // Settings of one source: this computer (editable) or an attached hub (read-only; edit it on the hub itself).
  // svelte-ignore state_referenced_locally
  let src = $state(location.search.includes('mock') && new URLSearchParams(location.search).get('src') ? new URLSearchParams(location.search).get('src')! : LOCAL);
  const hubMode = $derived(src !== LOCAL);
  let s = $state<SettingsView | null>(null);
  let schema = $state<SettingsSchema | null>(null);
  let snap = $state<SettingsSnapshot | null>(null);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  // --- generic form (G1) ---
  let edits = $state<Edits>({});
  let raw = $state<Raw>({});
  let localErrors = $state<Record<string, string>>({});
  let serverErrors = $state<Record<string, string>>({});
  let fileErr = $state<string[]>([]);
  let query = $state('');
  let open = $state<Record<string, boolean>>({ general: true, policy: true });
  let saving = $state(false);
  // A saved change that the daemon holds as weakening, waiting for the confirm dialog.
  let held = $state<{ pending: PendingConfig; before: SettingsSnapshot } | null>(null);
  // After "cancel": the file still has the weaker values; offer to put the old ones back.
  let revert = $state<{ pending: PendingConfig; before: SettingsSnapshot } | null>(null);

  const q = new URLSearchParams(location.search);
  const mock = q.has('mock');

  const allErrors = $derived({ ...serverErrors, ...localErrors });
  const changes = $derived(schema && snap ? buildChanges(schema, snap, edits) : []);
  const dirty = $derived(changes.length > 0 || Object.keys(localErrors).length > 0);
  const views = $derived(schema && snap ? sectionViews(schema, snap, edits, query, raw, allErrors, isWindows() || isMacos()) : []);
  const searching = $derived(query.trim() !== '');

  $effect(() => {
    store.settingsDirty = dirty;
    return () => {
      store.settingsDirty = false;
    };
  });

  async function load() {
    try {
      s = await api.settingsInfo();
    } catch (e) {
      error = String(e);
    }
  }
  async function loadForm() {
    try {
      [schema, snap] = await Promise.all([schema ? Promise.resolve(schema) : api.settingsSchema(), api.forSource(src).settingsGet()]);
      if (snap && src !== LOCAL) snap = { ...snap, read_only_source: src };
    } catch (e) {
      error = String(e);
    }
  }
  (async () => {
    await Promise.all([load(), loadForm()]);
    // layout harness presets: `?mock&section=ID`, `&edit=key=value,...`, `&autosave`
    if (!mock || !schema) return;
    if (q.get('search')) query = q.get('search')!;
    const sec = q.get('section');
    if (sec) {
      open[sec] = true;
      setTimeout(() => document.getElementById(`sec-${sec}`)?.scrollIntoView(), 50);
    }
    const preset = q.get('edit');
    if (preset) {
      edits = presetEdits(schema, preset);
      for (const k of Object.keys(edits)) {
        const sp = schema.settings.find((x) => x.key === k);
        if (sp) open[sp.section] = true;
      }
      if (q.has('autosave')) setTimeout(() => void save(), 100);
    }
  })();

  // another source: reload the form (unsaved edits belong to this computer and are discarded)
  // svelte-ignore state_referenced_locally
  let lastSrc = src;
  $effect(() => {
    if (src === lastSrc) return;
    lastSrc = src;
    discard();
    snap = null;
    error = null;
    void loadForm();
  });

  const isOpen = (id: string) => searching || open[id] === true;
  const toggle = (id: string) => (open[id] = !open[id]);

  function commit(f: FieldView, value: unknown) {
    edits[f.key] = value;
    delete serverErrors[f.key];
    fileErr = [];
    notice = null;
  }
  function onText(f: FieldView, text: string) {
    raw[f.key] = text;
    const r = parseInput(f.spec, text);
    if (r.ok) {
      delete localErrors[f.key];
      commit(f, r.value);
    } else {
      localErrors[f.key] = r.error;
    }
  }
  function reset(f: FieldView) {
    delete raw[f.key];
    delete localErrors[f.key];
    commit(f, f.spec.default);
  }
  function move(f: FieldView, i: number, d: number) {
    const list = [...(f.value as string[])];
    const j = i + d;
    if (j < 0 || j >= list.length) return;
    [list[i], list[j]] = [list[j], list[i]];
    commit(f, list);
  }
  function removeAt(f: FieldView, i: number) {
    commit(f, (f.value as string[]).filter((_, k) => k !== i));
  }
  function addTo(f: FieldView, v: string) {
    if (v) commit(f, [...(f.value as string[]), v]);
  }
  type Row = Record<string, string | null | undefined>;
  const rowsOf = (f: FieldView) => (Array.isArray(f.value) ? (f.value as Row[]) : []);
  function setCell(f: FieldView, i: number, key: string, v: string) {
    commit(f, rowsOf(f).map((r, k) => (k === i ? { ...r, [key]: v } : r)));
  }
  function addRow(f: FieldView) {
    commit(f, [...rowsOf(f), {}]);
  }
  function removeRow(f: FieldView, i: number) {
    commit(f, rowsOf(f).filter((_, k) => k !== i));
  }

  function discard() {
    edits = {};
    raw = {};
    localErrors = {};
    serverErrors = {};
    fileErr = [];
    notice = null;
  }

  function dropEdits(keys: string[]) {
    for (const k of keys) {
      delete edits[k];
      delete raw[k];
      delete localErrors[k];
    }
  }

  /** Writes changes; shows field errors, the weakening confirm dialog or a notice. */
  async function persist(list: SettingChange[]): Promise<boolean> {
    if (!snap) return false;
    saving = true;
    error = null;
    notice = null;
    serverErrors = {};
    fileErr = [];
    const before = snap;
    try {
      const r = await saveChanges(api, list);
      if (r.kind === 'errors') {
        serverErrors = errorMap(r.errors);
        fileErr = fileErrors(r.errors);
        for (const e of r.errors) {
          const sp = schema?.settings.find((x) => x.key === e.key);
          if (sp) open[sp.section] = true;
        }
        const first = r.errors.find((e) => e.key)?.key;
        if (first) setTimeout(() => document.querySelector(`[data-key="${first}"]`)?.scrollIntoView({ block: 'center' }), 50);
        return false;
      }
      dropEdits(list.map((c) => c.key));
      await Promise.all([loadForm(), load()]);
      if (r.kind === 'held') {
        held = { pending: r.pending, before };
        return true;
      }
      notice = r.note ? `Saved. ${r.note}` : 'Saved.';
      return true;
    } catch (e) {
      error = String(e);
      return false;
    } finally {
      saving = false;
    }
  }
  const save = () => persist(changes);

  async function afterDecide(r: Awaited<ReturnType<typeof decideHeld>>, okText: string) {
    if (r.kind === 'conflict') {
      discard();
      await Promise.all([loadForm(), load()]);
      error = `${conflictText}`;
      return false;
    }
    if (r.kind === 'failed') {
      error = r.message;
      return false;
    }
    await Promise.all([loadForm(), load()]);
    notice = okText;
    return true;
  }
  /** A settings import was written: reload the form and confirm what the daemon holds as weaker. */
  async function afterImport(r: ImportOutcome) {
    const before = snap;
    await Promise.all([loadForm(), load(), loadAccounts()]);
    if (r.pending && before) {
      held = { pending: r.pending, before };
      return;
    }
    notice = r.daemon_running ? 'Settings imported.' : 'Settings imported. sesad is not running: start it to apply them.';
  }
  async function confirmHeld() {
    const h = held;
    held = null;
    if (h) await afterDecide(await decideHeld(api, h.pending, true), 'Weaker settings accepted and applied.');
  }
  async function cancelHeld() {
    const h = held;
    held = null;
    if (!h) return;
    const ok = await afterDecide(await decideHeld(api, h.pending, false), 'Weaker settings rejected: the accepted values stay in effect.');
    if (ok) revert = h;
  }
  async function doRevert() {
    const r = revert;
    revert = null;
    if (r && schema) await persist(revertChanges(r.pending, schema, r.before));
  }

  const windows = isWindows();
  const macos = isMacos();

  // --- quick unlock per account (ADR 0010) ---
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
    if (s && schema && new URLSearchParams(location.search).get('scroll') === 'ssh') {
      open['ssh_agent'] = true;
      setTimeout(() => document.getElementById('ssh-agent')?.scrollIntoView(), 50);
    }
  });
  // The switch writes the file at once (like before) through the same save flow: enabling the
  // agent is a guarded change that can be held for a confirmation.
  async function toggleSsh(e: Event) {
    const on = (e.currentTarget as HTMLInputElement).checked;
    sshNote = null;
    await persist([{ key: 'ssh_agent.enabled', value: on }]);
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
</script>

<h1>Settings</h1>
{#if error}<p class="banner error" role="alert">{error}</p>{/if}
{#if notice}<p class="banner ok" role="status">{notice}</p>{/if}
{#if snap?.config_error}<p class="banner error" role="alert">Config file problem: {snap.config_error}. The values below are defaults until the file is valid.</p>{/if}
{#if fileErr.length > 0}<p class="banner error" role="alert">{fileErr.join(' ')}</p>{/if}
{#if schema && snap}
  <div class="toolbar">
    <input type="search" placeholder="Search settings" aria-label="Search settings" bind:value={query} />
    <SourceFilter sources={store.sources} bind:value={src} all={false} label="Source of the settings" />
    {#if !hubMode}
      <button class="small" onclick={() => onNavigate('servers')}>Servers &amp; Accounts</button>
      <SettingsTransfer {api} onapplied={afterImport} />
    {/if}
  </div>
  <div class="grow body">
    {#if hubMode}
      <p class="banner warn" role="status">These are the effective settings of the hub <strong>{clean(src)}</strong>, read-only. Edit them on {clean(src)} itself (<span class="mono">sesa config</span> there, or its own GUI).</p>
    {/if}
    {#if !hubMode}
    <p class="muted intro">
      Every setting of <span class="mono">{snap.file}</span> can be changed here; comments in the file are kept. A <span class="shield" title="guarded">{@render shield()}</span> marks a guarded setting: a weaker
      value waits for your confirmation. Servers and accounts are on their own page.
    </p>
    {/if}
    {#each views as v (v.id)}
      <section class="group" id={v.id === 'ssh_agent' ? 'ssh-agent' : `sec-${v.id}`}>
        <button class="gh" aria-expanded={isOpen(v.id)} onclick={() => toggle(v.id)}>
          <span class="chev" aria-hidden="true">{isOpen(v.id) ? '▾' : '▸'}</span>
          <strong>{v.title}</strong>
          {#if v.changed > 0}<span class="pill warn">{v.changed} changed</span>{/if}
        </button>
        {#if isOpen(v.id)}
          <div class="gb">
            <p class="muted sechelp">{v.help}</p>

            {#if v.id === 'ssh_agent' && s && !hubMode}
              <label class="check">
                <input type="checkbox" checked={s.ssh_agent.enabled} disabled={saving} onchange={toggleSsh} />
                Serve an ssh-agent on a separate socket
                <span class="shield" title="Guarded setting: enabling it waits for your confirmation when the daemon holds it">{@render shield()}</span>
              </label>
              {#if sshNote}<p class="muted">{clean(sshNote)}</p>{/if}
              <table class="data">
                <tbody>
                  <tr><td>State</td><td>{s.ssh_agent.enabled ? (sshInfo ? (sshInfo.running ? 'enabled, listening' : 'enabled, not listening (reload or restart sesad)') : 'enabled') : 'disabled'}</td></tr>
                  <tr><td>Socket</td><td class="mono wrap">{s.ssh_agent.socket}</td></tr>
                </tbody>
              </table>
              <div class="copyrow">
                <input type="text" class="mono" readonly aria-label="Shell command to use the ssh-agent" value={envLine(s.ssh_agent.socket)} />
                <button class="small" onclick={copyEnv}>{copied ? 'Copied' : 'Copy'}</button>
              </div>
              <p class="muted">Every signature needs your approval, like a secret access. Be careful with <span class="mono">ssh -A</span> (agent forwarding): a forwarded connection lets the remote host ask for signatures; the approval window shows when a request is forwarded.</p>
            {/if}

            <fieldset class="fs" disabled={hubMode}>
            {#each v.fields as f (f.key)}
              {const id = $derived(`f-${f.key}`)}
              <div class={['field2', { wide: f.control === 'tables', modified: f.modified, ro: f.readOnly !== null }]} data-key={f.key}>
                <div class="meta">
                  <label for={id}>{f.label}</label>
                  {#if f.guarded}<span class="shield" title="Guarded setting: a weaker value waits for your confirmation" role="img" aria-label="guarded">{@render shield()}</span>{/if}
                  {#if f.restart}<span class="pill" title="Applies after a daemon restart">restart</span>{/if}
                  <div class="muted help">{f.help}{f.readOnly ? ` ${f.readOnly}` : ''}</div>
                </div>
                <div class="ctl">
                  {#if f.control === 'bool'}
                    <label class="check">
                      <input {id} type="checkbox" checked={f.value === true} disabled={f.readOnly !== null} onchange={(e) => commit(f, (e.currentTarget as HTMLInputElement).checked)} />
                      {f.value === true ? 'On' : 'Off'}
                    </label>
                    <span class="muted dflt">default: {f.placeholder}</span>
                  {:else if f.control === 'select'}
                    <select {id} value={f.value as string} disabled={f.readOnly !== null} onchange={(e) => commit(f, (e.currentTarget as HTMLSelectElement).value)}>
                      {#each f.options as o (o.value)}
                        <option value={o.value} title={o.help}>{o.value}{o.value === f.spec.default ? ' (default)' : ''}</option>
                      {/each}
                    </select>
                  {:else if f.control === 'text'}
                    <input
                      {id}
                      type="text"
                      class={{ invalid: !!f.error }}
                      value={f.text}
                      placeholder={f.placeholder}
                      disabled={f.readOnly !== null}
                      autocomplete="off"
                      spellcheck="false"
                      aria-invalid={f.error ? 'true' : undefined}
                      oninput={(e) => onText(f, (e.currentTarget as HTMLInputElement).value)}
                    />
                    {#if f.unit}<span class="muted unit">{f.unit}</span>{/if}
                  {:else if f.control === 'lines'}
                    <textarea
                      {id}
                      rows="3"
                      class={{ invalid: !!f.error }}
                      value={f.text}
                      placeholder={f.placeholder === 'none' ? 'one entry per line' : `one entry per line (default: ${f.placeholder})`}
                      disabled={f.readOnly !== null}
                      spellcheck="false"
                      oninput={(e) => onText(f, (e.currentTarget as HTMLTextAreaElement).value)}
                    ></textarea>
                  {:else if f.control === 'order'}
                    {const list = $derived(f.value as string[])}
                    <ol class="order" aria-label="{f.label} in the order offered">
                      {#each list as m, i (m)}
                        <li>
                          <span>{m}</span>
                          <button class="small" aria-label="Move {m} up" disabled={i === 0} onclick={() => move(f, i, -1)}>↑</button>
                          <button class="small" aria-label="Move {m} down" disabled={i === list.length - 1} onclick={() => move(f, i, 1)}>↓</button>
                          <button class="small" aria-label="Remove {m}" onclick={() => removeAt(f, i)}>×</button>
                        </li>
                      {/each}
                    </ol>
                    {#if f.options.some((o) => !list.includes(o.value))}
                      <select {id} aria-label="Add to {f.label}" value="" onchange={(e) => { addTo(f, (e.currentTarget as HTMLSelectElement).value); (e.currentTarget as HTMLSelectElement).value = ''; }}>
                        <option value="">Add…</option>
                        {#each f.options.filter((o) => !list.includes(o.value)) as o (o.value)}<option value={o.value} title={o.help}>{o.value}</option>{/each}
                      </select>
                    {/if}
                  {:else if f.control === 'tables' && f.spec.kind.type === 'tables'}
                    {const cols = $derived(f.spec.kind.fields)}
                    <div class="tables">
                      {#each rowsOf(f) as row, i (i)}
                        <div class="trow" role="group" aria-label="{f.label} entry {i + 1}">
                          {#each cols as c (c.key)}
                            <input type="text" value={row[c.key] ?? ''} placeholder={c.label + (c.required ? '' : ' (optional)')} title={c.help} aria-label="{c.label} of entry {i + 1}" autocomplete="off" spellcheck="false" oninput={(e) => setCell(f, i, c.key, (e.currentTarget as HTMLInputElement).value)} />
                          {/each}
                          <button class="small" aria-label="Remove entry {i + 1}" onclick={() => removeRow(f, i)}>×</button>
                        </div>
                      {/each}
                      <button class="small" onclick={() => addRow(f)}>Add entry</button>
                    </div>
                  {/if}
                  {#if f.canReset && f.readOnly === null}
                    <button class="small reset" title="Remove the setting from the file: the default ({f.placeholder}) applies" onclick={() => reset(f)}>Reset</button>
                  {/if}
                </div>
                {#if f.error}<div class="err ferr" role="alert">{f.error}</div>{/if}
              </div>
            {/each}
            </fieldset>

            {#if v.id === 'general' && !hubMode}
              <div class="field2">
                <div class="meta">
                  <label for="autostart">Start with the desktop session</label>
                  <div class="muted help">Writes or removes {#if windows}the <span class="mono">sesa-gui</span> entry of the registry key <span class="mono">HKCU\…\CurrentVersion\Run</span>{:else if macos}<span class="mono">~/Library/LaunchAgents/org.sesa.gui.plist</span>{:else}<span class="mono">~/.config/autostart/sesa-gui.desktop</span>{/if} (only when you toggle this).</div>
                </div>
                <div class="ctl">
                  <label class="check"><input id="autostart" type="checkbox" checked={s?.autostart ?? false} onchange={toggleAutostart} /> Start sesa-gui in the {macos ? 'menu bar' : 'tray'} when I log in</label>
                </div>
              </div>
              <p class="muted">Accounts can allow unlocking by approval on another logged-in device (<span class="mono">unlock = ["password", "device"]</span> per account).</p>
            {/if}

            {#if v.id === 'quick_unlock' && !hubMode}
              <p class="muted">
                After a lock (screen lock, sleep, idle or manual) the decrypted key stays in memory, wrapped by a PIN (Argon2id) or released by {windows ? 'Windows Hello' : macos ? 'Touch ID' : 'polkit / fingerprint'}, so you can unlock without the master
                password. A daemon restart needs the full login. Without a PIN ({windows ? 'Windows Hello' : macos ? 'Touch ID' : 'polkit / fingerprint'}) the wrapping key sits in the daemon's memory: this keeps casual access away but not someone who can read that memory (see the threat model).
              </p>
              {#if accounts.length === 0}
                <p class="muted">No accounts configured yet.</p>
              {:else}
                <div class="xscroll"><table class="data" {@attach resizableColumns('settings-accounts')} style="min-width: 40rem">
                  <thead><tr><th>Account</th><th>State</th><th>Method</th><th>Lifetime (h)</th><th>PIN</th><th class="act"></th></tr></thead>
                  <tbody>
                    {#each accounts as a (a.account)}
                      {const f = $derived(form[a.account])}
                      <tr>
                        <td class="cut" title={a.account}>{a.account}</td>
                        <td>{quickState(a)}</td>
                        <td>
                          <select aria-label="Quick unlock method for {a.account}" bind:value={f.method}>
                            <option value="pin">{quickLabel('pin')}</option>
                            {#if windows}
                              <option value="hello">{quickLabel('hello')}</option>
                            {:else if macos}
                              <option value="touch_id">{quickLabel('touch_id')}</option>
                            {:else}
                              <option value="polkit">{quickLabel('polkit')}</option>
                              <option value="fprint">{quickLabel('fprint')}</option>
                            {/if}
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
                <p class="muted">Per-account switches take effect at once and are stored in the state directory. A PIN can only be set while the account is unlocked and is never stored. The defaults above apply to new accounts.</p>
              {/if}
            {/if}

            {#if v.id === 'ssh_agent' && sshInfo && !hubMode}
              {#if sshInfo.identities.length === 0}
                <p class="muted">No SSH-key items in the unlocked accounts.</p>
              {:else}
                <div class="xscroll"><table class="data" {@attach resizableColumns('settings-ssh')} style="min-width: 32rem">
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
          </div>
        {/if}
      </section>
    {/each}
    {#if views.length === 0}<p class="muted">No setting matches “{query}”.</p>{/if}

    {#if !searching && s && !hubMode}
      <section class="group about">
        <h2>About</h2>
        <table class="data">
          <tbody>
            <tr><td>sesa-gui</td><td>{s.gui_version}</td></tr>
            <tr><td>sesad</td><td>{s.sesad_version ?? 'not found'}</td></tr>
            <tr><td>Protocol version</td><td>{s.protocol_version}</td></tr>
          </tbody>
        </table>
      </section>
    {/if}
  </div>
  {#if dirty}
    <div class="savebar" role="region" aria-label="Unsaved changes">
      <span>{#if changes.length > 0}{saveBarText(changes.length)}{:else}Fix the invalid values{/if}{#if Object.keys(localErrors).length > 0} · {Object.keys(localErrors).length} invalid{/if}</span>
      <span class="sp"></span>
      <button onclick={discard} disabled={saving}>Discard</button>
      <button class="primary" onclick={save} disabled={saving || Object.keys(localErrors).length > 0 || changes.length === 0}>{saving ? 'Saving…' : 'Save'}</button>
    </div>
  {/if}
{:else if !error}
  <p class="muted">Loading…</p>
{/if}

{#if held}
  <ConfirmDialog
    title="Weaken security settings?"
    message={weakeningMessage(held.pending)}
    items={weakeningLines(held.pending)}
    confirmLabel="Accept weaker settings"
    onconfirm={confirmHeld}
    oncancel={cancelHeld}
  />
{/if}
{#if revert}
  <ConfirmDialog
    title="Restore the old values?"
    message="The weaker values were not accepted and are ignored by the daemon, but they are still in the configuration file. Put the previous values back into the file?"
    items={weakeningLines(revert.pending)}
    confirmLabel="Restore old values"
    danger={false}
    onconfirm={doRevert}
    oncancel={() => (revert = null)}
  />
{/if}

{#snippet shield()}
  <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M8 1 2.5 3v4.2c0 3.3 2.3 6 5.5 7.8 3.2-1.8 5.5-4.5 5.5-7.8V3L8 1Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" /></svg>
{/snippet}

<style>
  fieldset.fs { border: 0; margin: 0; padding: 0; min-width: 0; }
  .wrap { overflow-wrap: anywhere; }
  .copyrow { display: flex; gap: .4rem; align-items: center; margin: .5rem 0; }
  .copyrow input { flex: 1; min-width: 0; font-size: .85rem; padding: .3rem .4rem; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: inherit; }
  td.cut { max-width: 16rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .banner.ok { background: var(--panel); border: 1px solid var(--ok); color: var(--ok); }
  .body { overflow: auto; padding-right: .25rem; }
  .intro { margin: 0 0 .5rem; }
  .group { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); margin-bottom: .5rem; }
  .group.about { padding: .5rem .75rem; }
  .gh { width: 100%; text-align: left; border: 0; background: transparent; display: flex; gap: .4rem; align-items: center; padding: .45rem .75rem; border-radius: 8px; }
  .chev { width: 1ch; color: var(--muted); }
  .gb { padding: 0 .75rem .6rem; }
  .sechelp { margin: 0 0 .4rem; }
  .field2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 16rem); gap: .2rem .75rem; padding: .45rem 0; border-top: 1px solid var(--border); }
  .field2.modified { border-left: 3px solid var(--accent); padding-left: .5rem; }
  .field2.ro { opacity: .75; }
  .field2.wide { grid-template-columns: minmax(0, 1fr); }
  .meta label { font-weight: 600; }
  .help { font-size: .85rem; }
  .ctl { display: flex; flex-wrap: wrap; gap: .3rem; align-items: flex-start; min-width: 0; }
  .ctl input[type='text'], .ctl select, .ctl textarea { flex: 1 1 8rem; min-width: 0; }
  .ctl textarea { padding: .35rem .5rem; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); resize: vertical; font-family: ui-monospace, 'SF Mono', Menlo, monospace; font-size: .85rem; }
  .invalid { border-color: var(--danger) !important; }
  .ferr { grid-column: 1 / -1; }
  .check { display: inline-flex; gap: .4rem; align-items: center; }
  .dflt, .unit { font-size: .85rem; align-self: center; }
  .shield { display: inline-flex; vertical-align: -2px; color: var(--accent); margin-left: .2rem; }
  .reset { align-self: center; }
  .order { margin: 0; padding: 0; list-style: none; flex: 1 1 100%; display: grid; gap: .2rem; }
  .order li { display: flex; gap: .3rem; align-items: center; }
  .order li span { flex: 1; font-family: ui-monospace, 'SF Mono', Menlo, monospace; }
  .tables { flex: 1 1 100%; display: grid; gap: .3rem; justify-items: start; }
  .trow { display: flex; gap: .3rem; flex-wrap: wrap; align-items: center; width: 100%; }
  .trow input { flex: 1 1 7rem; min-width: 0; }
  .savebar { display: flex; gap: .5rem; align-items: center; padding: .5rem .75rem; margin-top: .5rem; border: 1px solid var(--accent); border-radius: 8px; background: var(--panel); }
  .savebar .sp { flex: 1; }
  @media (max-width: 800px) {
    .field2 { grid-template-columns: minmax(0, 1fr); }
  }
</style>

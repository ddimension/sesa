import { describe, expect, it } from 'vitest';
import schemaJson from './settings-schema.json';
import { MockApi } from './mockApi';
import {
  buildChanges,
  checkValue,
  controlOf,
  decideHeld,
  defaultText,
  errorMap,
  fieldView,
  formatValue,
  isSet,
  labelOf,
  matchesQuery,
  parseInput,
  presetEdits,
  readOnlyReason,
  revertChanges,
  saveChanges,
  sectionViews,
  weakeningLines,
  weakeningMessage,
  type Edits,
} from './settingsForm';
import type { PendingConfig, SettingSchema, SettingsSchema, SettingsSnapshot } from './types';

const schema = schemaJson as unknown as SettingsSchema;
const spec = (k: string): SettingSchema => schema.settings.find((s) => s.key === k)!;

function snapshot(over: Record<string, unknown> = {}, set: string[] = [], relay = false): SettingsSnapshot {
  const values = Object.fromEntries(schema.settings.map((s) => [s.key, s.default]));
  return { file: '/home/x/.config/sesa/config.toml', config_error: null, values: { ...values, ...over }, set, hash: 'h1', relay_mode: relay };
}

describe('schema', () => {
  it('has a unique key per setting and known sections', () => {
    const keys = schema.settings.map((s) => s.key);
    expect(new Set(keys).size).toBe(keys.length);
    for (const s of schema.settings) expect(schema.sections.some((x) => x.id === s.section)).toBe(true);
  });
  it('marks guarded settings from the guard', () => {
    expect(spec('policy.allow_reveal').guarded).toBe(true);
    expect(spec('policy.max_grant_secs').guard_key).toBe('policy.max_grant');
    expect(spec('autostart_daemon').guarded).toBe(false);
  });
});

describe('rendering from the schema', () => {
  it('derives labels and controls from the kind', () => {
    expect(labelOf(spec('policy.max_grant_secs'))).toBe('Max grant');
    expect(labelOf(spec('policy.allow_reveal'))).toBe('Allow reveal');
    expect(labelOf(spec('review.llm.api_key_file'))).toBe('LLM api key file');
    expect(labelOf(spec('review.llm.enabled'))).toBe('LLM enabled');
    expect(controlOf(spec('policy.allow_reveal'))).toBe('bool');
    expect(controlOf(spec('approver.cli_presence'))).toBe('select');
    expect(controlOf(spec('approver.methods'))).toBe('order');
    expect(controlOf(spec('ssh_agent.keys'))).toBe('lines');
    expect(controlOf(spec('credential_helpers.docker'))).toBe('tables');
    expect(controlOf(spec('approver.cli_session'))).toBe('text');
  });

  it('renders a section with every field of the schema (except the special ones)', () => {
    const views = sectionViews(schema, snapshot(), {}, '', {}, {}, true);
    const total = views.reduce((n, v) => n + v.fields.length, 0);
    expect(total).toBe(schema.settings.length - 1); // ssh_agent.enabled has its own control
    expect(views.map((v) => v.id)).toEqual(schema.sections.map((s) => s.id));
    const policy = views.find((v) => v.id === 'policy')!;
    expect(policy.fields.map((f) => f.key)).toContain('policy.allow_reveal');
    expect(policy.fields.every((f) => f.help !== '')).toBe(true);
  });

  it('shows the default as placeholder and an empty input for unset values', () => {
    const f = fieldView(spec('approver.cli_session'), snapshot(), {});
    expect(f.text).toBe('');
    expect(f.placeholder).toBe('10m');
    expect(f.isSet).toBe(false);
    expect(f.canReset).toBe(false);
    const g = fieldView(spec('policy.max_grant_secs'), snapshot(), {});
    expect(g.placeholder).toBe('no limit');
    const h = fieldView(spec('policy.default_renew_secs'), snapshot({ 'policy.default_renew_secs': 7200 }, ['policy.default_renew_secs']), {});
    expect(h.text).toBe('2h');
    expect(h.isSet && h.canReset).toBe(true);
    expect(defaultText(spec('limits.attachment_max_bytes'))).toBe('10485760 bytes');
  });

  it('marks guarded settings and read-only relay settings', () => {
    expect(fieldView(spec('policy.allow_reveal'), snapshot(), {}).guarded).toBe(true);
    expect(fieldView(spec('autostart_daemon'), snapshot(), {}).guarded).toBe(false);
    expect(readOnlyReason(spec('relay.host'), snapshot())).toContain('sesad --relay');
    expect(readOnlyReason(spec('relay.host'), snapshot({}, [], true))).toBeNull();
    // the laptop side limit stays editable
    expect(readOnlyReason(spec('relay.shared_max_grant'), snapshot())).toBeNull();
    expect(fieldView(spec('relay.ssh_agent'), snapshot(), {}).readOnly).not.toBeNull();
  });

  it('filters by key, label, help and section title', () => {
    const keys = (q: string) => sectionViews(schema, snapshot(), {}, q).flatMap((v) => v.fields.map((f) => f.key));
    expect(keys('allow_reveal')).toEqual(['policy.allow_reveal']);
    expect(keys('idle')).toContain('lock.idle_lock_secs');
    expect(keys('docker')).toContain('credential_helpers.docker');
    expect(keys('Credential helpers').length).toBeGreaterThanOrEqual(5);
    expect(keys('zzzz-no-such')).toEqual([]);
    expect(matchesQuery(spec('policy.allow_reveal'), 'Policy', '  ')).toBe(true);
  });
});

describe('input parsing', () => {
  it('parses durations, seconds and ints with bounds', () => {
    expect(parseInput(spec('policy.max_renew_secs'), '8h')).toEqual({ ok: true, value: 28800 });
    expect(parseInput(spec('policy.max_renew_secs'), '30s')).toMatchObject({ ok: false });
    expect(parseInput(spec('lock.idle_lock_secs'), 'off')).toEqual({ ok: true, value: 0 });
    expect(parseInput(spec('lock.idle_lock_secs'), '15m')).toEqual({ ok: true, value: 900 });
    expect(parseInput(spec('approver.cli_session'), '20m')).toEqual({ ok: true, value: '20m' });
    expect(parseInput(spec('approver.cli_session'), '9h')).toMatchObject({ ok: false });
    expect(parseInput(spec('approver.cli_session'), 'soon')).toMatchObject({ ok: false });
    expect(parseInput(spec('relay.shared_max_grant'), 'once')).toEqual({ ok: true, value: 'once' });
    expect(parseInput(spec('policy.verify_max_per_hour'), '500')).toMatchObject({ ok: false });
    expect(parseInput(spec('policy.verify_max_per_hour'), '25')).toEqual({ ok: true, value: 25 });
    expect(parseInput(spec('policy.verify_max_per_hour'), 'x')).toMatchObject({ ok: false });
  });
  it('maps empty text to the default and checks paths and lists', () => {
    expect(parseInput(spec('approver.cli_session'), '  ')).toEqual({ ok: true, value: '10m' });
    expect(parseInput(spec('ssh_agent.socket'), '')).toEqual({ ok: true, value: null });
    expect(parseInput(spec('ssh_agent.socket'), 'relative')).toMatchObject({ ok: false });
    expect(parseInput(spec('ssh_agent.socket'), '/run/x.sock')).toEqual({ ok: true, value: '/run/x.sock' });
    expect(parseInput(spec('ssh_agent.keys'), 'a\n\n b \n')).toEqual({ ok: true, value: ['a', 'b'] });
    expect(parseInput(spec('ssh_agent.known_hosts'), '/a\nb')).toMatchObject({ ok: false });
  });
  it('formats values for the inputs', () => {
    expect(formatValue(spec('lock.idle_lock_secs'), 0)).toBe('off');
    expect(formatValue(spec('lock.idle_lock_secs'), 3600)).toBe('1h');
    expect(formatValue(spec('ssh_agent.keys'), ['a', 'b'])).toBe('a\nb');
    expect(checkValue(spec('credential_helpers.docker'), [{ server: 'x', item: '' }])).toContain('required');
    expect(checkValue(spec('approver.methods'), ['pin', 'face'])).toContain('face');
  });
});

describe('dirty tracking and changes', () => {
  const snap = snapshot({ 'policy.allow_reveal': true }, ['policy.allow_reveal']);

  it('has no changes without edits and ignores edits that return to the stored value', () => {
    expect(buildChanges(schema, snap, {})).toEqual([]);
    const e: Edits = { 'policy.allow_reveal': false };
    expect(buildChanges(schema, snap, e)).toHaveLength(1);
    e['policy.allow_reveal'] = true; // toggled back
    expect(buildChanges(schema, snap, e)).toEqual([]);
    expect(buildChanges(schema, snap, { 'autostart_daemon': true })).toEqual([]);
  });

  it('removes a key when the value equals the default (reset)', () => {
    const e: Edits = { 'policy.allow_reveal': false }; // the default is false
    expect(buildChanges(schema, snap, e)).toEqual([{ key: 'policy.allow_reveal', value: null }]);
    expect(isSet(spec('policy.allow_reveal'), snap, e)).toBe(false);
    const e2: Edits = { 'policy.max_grant_secs': 3600 };
    expect(buildChanges(schema, snap, e2)).toEqual([{ key: 'policy.max_grant_secs', value: 3600 }]);
    expect(isSet(spec('policy.max_grant_secs'), snap, e2)).toBe(true);
  });

  it('orders changes like the schema and marks modified fields', () => {
    const e: Edits = { 'limits.attachment_max_bytes': 1024, 'policy.require_reason': false };
    expect(buildChanges(schema, snap, e).map((c) => c.key)).toEqual(['policy.require_reason', 'limits.attachment_max_bytes']);
    const views = sectionViews(schema, snap, e);
    expect(views.find((v) => v.id === 'policy')!.changed).toBe(1);
    expect(views.find((v) => v.id === 'limits')!.changed).toBe(1);
    expect(fieldView(spec('policy.require_reason'), snap, e).modified).toBe(true);
    expect(fieldView(spec('policy.allow_reveal'), snap, e).modified).toBe(false);
  });

  it('presets edits for the layout harness', () => {
    const e = presetEdits(schema, 'policy.allow_reveal=false,policy.verify_max_per_hour=500,approver.cli_session=20m,nope=1');
    expect(e).toEqual({ 'policy.allow_reveal': false, 'policy.verify_max_per_hour': 500, 'approver.cli_session': '20m' });
  });

  it('shows backend errors per key', () => {
    const errs = errorMap([{ key: 'policy.verify_max_per_hour', message: 'must be between 1 and 100' }, { key: '', message: 'file problem' }]);
    expect(errs).toEqual({ 'policy.verify_max_per_hour': 'must be between 1 and 100' });
    expect(fieldView(spec('policy.verify_max_per_hour'), snap, {}, {}, errs).error).toContain('between 1 and 100');
  });
});

describe('weakening confirm flow', () => {
  const pending: PendingConfig = {
    hash: 'mock-hash-2',
    requested_at: '2026-12-11T12:00:00Z',
    weakenings: [
      { key: 'policy.allow_reveal', accepted: 'false', requested: 'true' },
      { key: 'policy.max_grant', accepted: '8h', requested: 'unlimited' },
      { key: 'instance.work.url', accepted: 'https://a', requested: 'https://b' },
    ],
  };

  it('words the dialog', () => {
    expect(weakeningLines(pending)[0]).toBe('policy.allow_reveal: false → true');
    expect(weakeningMessage(pending)).toContain('These changes weaken security');
    expect(weakeningMessage(pending)).toContain('3 settings');
  });

  it('reverts the held settings to the values before the save', () => {
    const before = snapshot({ 'policy.max_grant_secs': 28800 }, ['policy.max_grant_secs']);
    const r = revertChanges(pending, schema, before);
    expect(r).toEqual([
      { key: 'policy.allow_reveal', value: null }, // was not set: remove
      { key: 'policy.max_grant_secs', value: 28800 }, // was set: restore
    ]);
  });

  // The mock reads `location.search` when it is constructed; the node test environment has no window.
  const mockApi = (flags: string) => {
    (globalThis as unknown as { location: { search: string } }).location = { search: `?mock&${flags}` };
    return new MockApi();
  };

  it('saves strict changes without a dialog and holds weakening ones', async () => {
    const api = mockApi('');
    const r = await saveChanges(api, [{ key: 'lock.on_screen_lock', value: true }]);
    expect(r.kind).toBe('saved');
    const w = mockApi('weaken');
    const held = await saveChanges(w, [{ key: 'policy.allow_reveal', value: false }, { key: 'autostart_daemon', value: false }]);
    expect(held.kind).toBe('held');
    if (held.kind === 'held') {
      expect(held.pending.weakenings.map((x) => x.key)).toEqual(['policy.allow_reveal']);
      // confirm: accepted
      expect(await decideHeld(w, held.pending, true)).toEqual({ kind: 'accepted' });
      expect(await w.configPending()).toBeNull();
    }
  });

  it('reports field errors and writes nothing', async () => {
    const api = mockApi('');
    const before = await api.settingsGet();
    const r = await saveChanges(api, [{ key: 'policy.verify_max_per_hour', value: 500 }]);
    expect(r.kind).toBe('errors');
    if (r.kind === 'errors') expect(r.errors[0].key).toBe('policy.verify_max_per_hour');
    expect(await api.settingsGet()).toEqual(before);
    // cross field rule of the backend
    const c = await saveChanges(api, [{ key: 'policy.default_renew_secs', value: 172800 }]);
    expect(c.kind).toBe('errors');
  });

  it('cancel rejects, then the revert puts the old value back', async () => {
    const w = mockApi('weaken');
    const before = await w.settingsGet();
    const held = await saveChanges(w, [{ key: 'policy.allow_reveal', value: false }]);
    expect(held.kind).toBe('held');
    if (held.kind !== 'held') return;
    expect(await decideHeld(w, held.pending, false)).toEqual({ kind: 'rejected' });
    const back = revertChanges(held.pending, schema, before);
    const r = await saveChanges(w, back);
    expect(r.kind).toBe('saved'); // back at the accepted value: nothing is held
    expect((await w.settingsGet()).values['policy.allow_reveal']).toBe(before.values['policy.allow_reveal']);
  });

  it('reports a conflict when the file changed meanwhile', async () => {
    const w = mockApi('weaken&decidefail');
    const held = await saveChanges(w, [{ key: 'policy.allow_reveal', value: false }]);
    if (held.kind !== 'held') throw new Error('expected a held change');
    const r = await decideHeld(w, held.pending, true);
    expect(r.kind).toBe('conflict');
  });
});

describe('Windows only settings', () => {
  const keys = (windows: boolean) => sectionViews(schema, snapshot(), {}, '', {}, {}, windows).flatMap((s) => s.fields.map((f) => f.spec.key));
  it('shows the Hello confirmation on Windows only', () => {
    expect(keys(true)).toContain('approver.hello_confirm');
    expect(keys(false)).not.toContain('approver.hello_confirm');
  });
});

// Browser-only mock of the `Api` with deliberately nasty dummy data (very long strings, deep
// process chains, many rows). Used by scripts/gui-screenshots.sh to check the layout without a
// daemon. Selected by `VITE_SESA_MOCK` or `?mock` in the URL; no real secrets or hosts here.
//
// Query parameters: `view=approval|dashboard`, `kind=access|pairing|reveal|mismatch|notcovered|
// renew|reprompt|pick|multi|extend|login` (approval kind), `page=<dashboard page id>`, `theme=dark|light`.
import type { AccountInput, Api, Unsubscribe } from './api';
import type {
  AccountStatus,
  AgentInfo,
  ApprovalContext,
  AuditEvent,
  AuditKind,
  CallerContext,
  ConnState,
  CreateGrantInput,
  Grant,
  GrantChanges,
  GrantHandle,
  ListedItem,
  PendingApproval,
  PendingKind,
  ServersView,
  SettingsView,
} from './types';

export const MOCK_KINDS = ['access', 'pairing', 'reveal', 'mismatch', 'notcovered', 'renew', 'reprompt', 'pick', 'multi', 'extend'] as const;
export type MockKind = (typeof MOCK_KINDS)[number];

const LONG_NAME = 'Production database credentials for the customer-analytics-warehouse cluster (read/write, eu-central, do-not-share)';
const LONG_PATH = '/home/someone-with-a-long-user-name/projects/customer-analytics-platform/services/ingestion-pipeline/vendor/third_party_connectors/bin';
const LONG_CMD =
  'psql "postgresql://analytics_reader@db-primary.warehouse.internal.example.invalid:5432/customer_analytics_production?sslmode=verify-full&sslrootcert=/etc/ssl/certs/internal-ca-bundle.pem&application_name=nightly-export-job" -c "COPY (SELECT id, email, created_at FROM customers WHERE created_at > now() - interval \'30 days\') TO STDOUT WITH CSV HEADER" --no-psqlrc --quiet --set=ON_ERROR_STOP=1';
const CHAIN = Array.from({ length: 8 }, (_, i) => `${LONG_PATH}/stage-${i + 1}/wrapper-script-number-${i + 1}-with-an-extremely-long-name.sh`);
const ANCHOR = `${CHAIN.join(' > ')}`;
const PROJECT = '/home/someone-with-a-long-user-name/projects/customer-analytics-platform/services/ingestion-pipeline';

function caller(remote = false): CallerContext {
  return {
    pid: 482913,
    uid: 1000,
    exe: `${LONG_PATH}/node_modules/.bin/some-agent-runtime-with-a-long-binary-name`,
    cwd: `${LONG_PATH}/stage-8/work/${'nested-directory/'.repeat(5)}`,
    anchor_exe: CHAIN[0],
    anchor_label: ANCHOR,
    host: remote ? 'build-runner-eu-central-0042.ci.example.invalid' : 'workstation.example.invalid',
    remote,
  };
}

const AGENT_ID = '0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10';
const HANDLES: GrantHandle[] = ['psql *', null, 'pg_dump --schema-only *'].map((pat, i) => ({
  grant_id: `grant-${i}0aa7c2e-0000-4000-8000-000000000000`,
  item: 'vw://vault.example.invalid/personal-account-with-long-id/personal/0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10',
  item_name: LONG_NAME,
  targets: ['PGUSER', 'PGPASSWORD', 'PGHOST'],
  mapping: 'PGUSER=username,PGPASSWORD=password,PGHOST=field:db_host_primary_eu_central',
  expires_at: i === 1 ? null : '2026-12-11T08:00:00Z',
  once: false,
  status: 'active',
  output_mode: i === 2 ? 'exit_code_only' : 'masked',
  command_pattern: pat,
}));
HANDLES[1].grant_id = 'grant-1';

function pending(kind: MockKind): PendingApproval {
  const base = {
    id: `req-${kind}`,
    agent_name: 'claude-code-in-customer-analytics-platform-ingestion-pipeline-session-with-long-name',
    caller: caller(kind === 'reveal'),
    created_at: '2026-12-10T09:00:00Z',
    expires_at: '2026-12-10T09:05:00Z',
  };
  if (kind === 'pick') {
    const k: PendingKind = {
      type: 'pick_item',
      agent_id: AGENT_ID,
      targets: [{ target: 'NETBOX_USER' }, { target: 'NETBOX_TOKEN', selector: 'field:token' }],
      hint: 'netbox',
      reason: 'Sync the device inventory from NetBox into the monitoring system',
      mode: 'exec',
      command: 'netboxctl sync --all --config {{file:netboxctl.conf}}',
      needs_item_pick: true,
      renders: ['netboxctl.conf', 'netbox-ca-bundle-with-a-rather-long-template-name.pem'],
    };
    return { ...base, kind: k };
  }
  if (kind === 'multi') {
    const k: PendingKind = {
      type: 'multi',
      agent_id: AGENT_ID,
      parts: [
        { item: 'vw://vault.example.invalid/personal-account-with-long-id/personal/0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10', item_display: LONG_NAME, mapping: 'PGUSER=username,PGPASSWORD=password', grant: 'grant-0', why: null },
        { item: 'Core switch', item_display: 'Core switch', mapping: 'SW_PASS=password', why: 'no_grant' },
      ],
      pick_targets: [{ target: 'NETBOX_USER' }, { target: 'NETBOX_TOKEN', selector: 'field:token' }],
      hint: 'netbox',
      reason: 'Compare the switch configuration with the NetBox source of truth and the inventory database',
      mode: 'exec',
      command: 'netboxctl diff --switch core-01 --db "$PGHOST" --config {{file:netboxctl.conf}}',
      renders: ['netboxctl.conf'],
      needs_item_pick: true,
    };
    return { ...base, kind: k };
  }
  if (kind === 'pairing') {
    const k: PendingKind = { type: 'pairing', code: 'WOLF-LAMP-93', project: PROJECT, agent_type: 'claude-code' };
    return { ...base, kind: k };
  }
  const why = kind === 'extend' ? 'command_not_covered' : kind === 'mismatch' ? 'binding_mismatch' : kind === 'notcovered' ? 'command_not_covered' : kind === 'renew' ? 'lease_expired' : 'no_grant';
  const k: PendingKind = {
    type: 'access',
    agent_id: '0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10',
    item: 'vw://vault.example.invalid/personal-account-with-long-id/personal/0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10',
    item_display: LONG_NAME,
    mapping: 'PGUSER=username,PGPASSWORD=password,PGHOST=field:db_host_primary_eu_central,PGSSLCERT=field:client_certificate_pem_base64',
    reason: 'Nightly export of the customer table to the analytics bucket; the job failed twice yesterday and I need to rerun it with the corrected date range. '.repeat(2),
    mode: kind === 'reveal' ? 'reveal' : 'exec',
    why,
    command: LONG_CMD,
    ...(kind === 'extend' ? { grant: 'grant-1', existing_grants: HANDLES } : {}),
  };
  return { ...base, kind: k };
}

const ITEM: ListedItem = {
  account: 'personal-account-with-long-id',
  item: {
    id: '0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b10',
    name: LONG_NAME,
    scope: 'personal',
    kind: 'login',
    reprompt: false,
    writable: true,
    revision: '1',
    fields: [
      { selector: 'username', label: 'username', secret: false },
      { selector: 'password', label: 'password', secret: true },
      { selector: 'field:db_host_primary_eu_central', label: 'db_host_primary_eu_central', secret: false },
      { selector: 'field:client_certificate_pem_base64', label: 'client_certificate_pem_base64', secret: true },
    ],
  },
};

function context(kind: MockKind): ApprovalContext {
  if (kind === 'pick' || kind === 'multi') return { item: null, selectors: [], requested: [], suggested: [], renew_secs: 3600, reprompt: false };
  const requested = [
    { target: 'PGUSER', selector: 'username' },
    { target: 'PGPASSWORD', selector: 'password' },
    { target: 'PGHOST', selector: 'field:db_host_primary_eu_central' },
    { target: 'PGSSLCERT', selector: 'field:client_certificate_pem_base64' },
  ];
  const item = kind === 'reprompt' ? { ...ITEM, item: { ...ITEM.item, reprompt: true } } : ITEM;
  return {
    item,
    selectors: ITEM.item.fields.map((f) => f.selector),
    requested,
    suggested: requested,
    renew_secs: 3600,
    reprompt: kind === 'reprompt',
  };
}

const AGENTS: AgentInfo[] = Array.from({ length: 5 }, (_, i) => ({
  id: `0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b1${i}`,
  display_name: i === 0 ? 'claude-code-in-customer-analytics-platform-ingestion-pipeline-session-with-long-name' : `agent-${i}`,
  renew_interval_secs: 3600 * (i + 1),
  lease_expires_at: '2026-12-10T12:00:00Z',
  created_at: '2026-12-01T12:00:00Z',
  bindings: { cwd_prefix: PROJECT, anchor_exe: CHAIN[0], host: null },
  auth: i % 2 ? 'bearer' : 'ed25519',
  project: i % 2 ? null : PROJECT,
  agent_type: 'claude-code',
}));

// Grants 0-3 are variants of one agent and item (different command patterns / output modes),
// 4-5 two variants of another pair; the others are single grants.
const itemNo = (i: number) => (i < 4 ? 0 : i < 6 ? 4 : i);
const VARIANT_PATTERNS = [null, 'psql *', 'pg_dump --schema-only *', 'psql -c "SELECT count(*) FROM customers" *'];
const GRANTS: Grant[] = Array.from({ length: 12 }, (_, i) => ({
  id: `grant-${i}`,
  agent_id: AGENTS[i < 4 ? 0 : i < 6 ? 1 : i % AGENTS.length].id,
  item: {
    item_ref: `vw://vault.example.invalid/personal-account-with-long-id/personal/0b6f7a52-3c1e-4d0a-9a77-5f1e2c8d9b1${itemNo(i)}`,
    display_name: itemNo(i) % 2 ? `Item ${itemNo(i)}` : LONG_NAME,
  },
  mapping: 'PGUSER=username,PGPASSWORD=password,PGHOST=field:db_host_primary_eu_central,PGSSLCERT=field:client_certificate_pem_base64',
  reason: 'Nightly export of the customer table to the analytics bucket; rerun with the corrected date range after two failures',
  granted_at: '2026-12-09T08:00:00Z',
  granted_by: 'gui',
  expires_at: i % 3 === 0 ? null : '2026-12-11T08:00:00Z',
  once: false,
  uses: i * 3,
  last_access_at: null,
  bindings: { cwd_prefix: PROJECT, anchor_exe: CHAIN[0], host: null },
  status: i < 8 ? 'active' : i < 10 ? 'revoked' : 'expired',
  output_mode: i % 2 ? 'masked' : 'exit_code_only',
  command_pattern: i < 4 ? VARIANT_PATTERNS[i] : i % 2 ? LONG_CMD.slice(0, 120) + '*' : null,
}));

const KINDS: AuditKind[] = ['access_allowed', 'access_denied', 'approval_requested', 'approval_granted', 'approval_denied', 'grant_revoked', 'lease_renewed'];
const AUDIT: AuditEvent[] = Array.from({ length: 60 }, (_, i) => ({
  timestamp: new Date(Date.UTC(2026, 11, 10, 9, 0, 0) - i * 60000).toISOString(),
  kind: KINDS[i % KINDS.length],
  agent_id: AGENTS[0].id,
  grant_id: `grant-${i % 12}`,
  item: i % 2 ? LONG_NAME : 'short item',
  caller: `${LONG_PATH}/stage-${(i % 8) + 1}/wrapper-script-number-${(i % 8) + 1}-with-an-extremely-long-name.sh`,
  detail: i % 3 === 0 ? LONG_CMD.slice(0, 200) : null,
}));

const SERVERS: ServersView = {
  config_file: '/home/someone-with-a-long-user-name/.config/sesa/config.toml',
  error: null,
  instances: [
    { id: 'home', url: 'https://vault-with-a-really-long-hostname.subdomain.region-1.example.invalid:8443/some/base/path', sso: true },
    { id: 'work', url: 'https://work.example.invalid', sso: false },
  ],
  accounts: [
    { id: 'personal-account-with-long-id', instance: 'home', email: 'a-very-long-email-address-for-testing-layouts@mail.example.invalid', auth: 'sso', default: true },
    { id: 'work', instance: 'work', email: 'someone@work.example.invalid', auth: 'password', default: false },
    { id: 'shared', instance: 'work', email: 'shared@work.example.invalid', auth: null, default: false },
  ],
};

const SETTINGS: SettingsView = {
  config_file: SERVERS.config_file,
  config_error: null,
  policy: { max_grant_secs: 86400, allow_unlimited: false, require_reason: true, default_renew_secs: 3600, max_renew_secs: 86400, approval_timeout_secs: 300, allow_reveal: true },
  mirror: { enabled: true, on_revoke: 'status', throttle_secs: null },
  lock: { on_screen_lock: true, on_sleep: true, idle_lock_secs: 900 },
  autostart: false,
  gui_version: '0.0.0-mock',
  sesad_version: '0.0.0-mock',
  protocol_version: 1,
};

export function mockParams(): { view: 'approval' | 'dashboard'; kind: MockKind; page: string | null; theme: string | null } {
  const q = new URLSearchParams(location.search);
  const k = q.get('kind') as MockKind | null;
  return {
    view: q.get('view') === 'approval' ? 'approval' : 'dashboard',
    kind: k && (MOCK_KINDS as readonly string[]).includes(k) ? k : 'access',
    page: q.get('page'),
    theme: q.get('theme'),
  };
}

export class MockApi implements Api {
  private p = mockParams();
  private noop = async (): Promise<Unsubscribe> => () => {};
  connection = async (): Promise<ConnState> => ({ state: 'connected' });
  status = async (): Promise<AccountStatus[]> =>
    SERVERS.accounts.map((a, i) => ({ account: a.id, instance: a.instance, status: (['unlocked', 'locked', 'logged_out'] as const)[i % 3] }));
  listPending = async (): Promise<PendingApproval[]> =>
    this.p.view === 'approval' ? [pending(this.p.kind)] : MOCK_KINDS.map(pending);
  approvalContext = async (_id: string): Promise<ApprovalContext> => context(this.p.kind);
  decide = async (): Promise<void> => {};
  auditTail = async (_n: number): Promise<AuditEvent[]> => AUDIT.slice().reverse();
  // The first items match the grants' item ids (so the edit dialog can offer their fields).
  listItems = async (): Promise<ListedItem[]> => {
    const ids = [...new Set(GRANTS.map((g) => g.item.item_ref.split('/').pop()!))];
    const out: ListedItem[] = Array.from({ length: 14 }, (_, i) => ({
      account: i < ids.length ? ITEM.account : SERVERS.accounts[i % 2].id,
      item: { ...ITEM.item, id: i < ids.length ? ids[i] : `item-${i}`, name: i % 3 === 0 ? LONG_NAME : `Item number ${i}` },
    }));
    const f = (selector: string, secret = false) => ({ selector, label: selector, secret });
    out.push(
      { account: ITEM.account, item: { ...ITEM.item, id: 'nb-1', name: 'NetBox (production)', fields: [f('username'), f('password', true), f('field:token', true), f('field:base_url')] } },
      { account: 'work', item: { ...ITEM.item, id: 'sw-1', name: 'Core switch', fields: [f('username'), f('password', true)] } },
    );
    return out;
  };
  lock = async (): Promise<void> => {};
  mappingBuild = async (entries: { target: string; selector: string }[]): Promise<string> => entries.map((e) => `${e.target}=${e.selector}`).join(',');
  mappingSuggest = async (_p: string, selectors: string[]) => selectors.map((s) => ({ target: s.replace(/\W+/g, '_').toUpperCase(), selector: s }));
  listGrants = async (): Promise<Grant[]> => GRANTS;
  revoke = async (): Promise<void> => {};
  // Applies the changes to the mock grant. Simulates the server-side mapping validation: the
  // item of `grant-3` has an empty username, so any mapping with `username` is refused.
  updateGrant = async (grantId: string, c: GrantChanges): Promise<Grant> => {
    const g = GRANTS.find((x) => x.id === grantId);
    if (!g) throw new Error('no such grant');
    if (g.status === 'revoked' || g.status === 'consumed') throw new Error(`conflict: grant is ${g.status}`);
    const mapping = c.mapping ?? g.mapping;
    if (g.id === 'grant-3' && /=username(,|$)/.test(mapping)) throw new Error('invalid mapping: field username is empty or does not exist');
    const day = 86400000;
    if (c.expires !== undefined) {
      const m = /^(\d+)([smhd])$/.exec(c.expires);
      g.once = c.expires === 'once';
      g.expires_at = c.expires === 'unlimited' || c.expires === 'once' ? null : new Date(Date.now() + Number(m?.[1] ?? 1) * ({ s: 1000, m: 60000, h: 3600000, d: day }[m?.[2] as 's'] ?? 3600000)).toISOString();
      g.status = 'active';
    }
    if (c.mapping !== undefined) g.mapping = c.mapping;
    if (c.reason !== undefined) g.reason = c.reason;
    if (c.output_mode !== undefined) g.output_mode = c.output_mode;
    if (c.command_pattern !== undefined) g.command_pattern = c.command_pattern;
    if (c.cwd_prefix !== undefined) g.bindings = { ...g.bindings, cwd_prefix: c.cwd_prefix };
    return g;
  };
  // Mock of `create_grant`: appends a grant with the given settings (P2.6b).
  createGrant = async (i: CreateGrantInput): Promise<Grant> => {
    const base = GRANTS[0];
    const g: Grant = {
      ...base,
      id: `grant-new-${GRANTS.length + 1}`,
      agent_id: i.agent_id,
      item: { item_ref: i.item.startsWith('vw://') ? i.item : `vw://vault.example.invalid/personal-account-with-long-id/personal/${i.item}`, display_name: i.item.startsWith('vw://') ? base.item.display_name : i.item },
      mapping: i.mapping,
      reason: i.reason ?? 'created by approver',
      uses: 0,
      last_access_at: null,
      status: 'active',
      output_mode: i.output_mode ?? 'masked',
      command_pattern: i.command_pattern ?? null,
      bindings: { ...base.bindings, cwd_prefix: i.cwd_prefix ?? null },
    };
    GRANTS.push(g);
    return g;
  };
  listAgents = async (): Promise<AgentInfo[]> => AGENTS;
  agentSetRenew = async (): Promise<void> => {};
  agentRemove = async (): Promise<void> => {};
  pickOutput = async (account: string, itemId: string, entries: { target: string; selector: string }[], reason: string) => {
    const map = entries.map((e) => `${e.target}=${e.selector}`).join(',');
    return { item_ref: `vw://x/${account}/personal/${itemId}`, map, run: `sesa run --item ${itemId} --map '${map}' --reason '${reason}' -- ${LONG_CMD}`, mcp: { item: itemId, mapping: map, reason } };
  };
  profileList = async (): Promise<string[]> => ['postgres-prod', 'a-profile-with-an-extremely-long-name-for-testing'];
  profileLoad = async (name: string) => ({ name, item: 'x', map: '', reason: null, account: null, item_id: null, entries: [] });
  profileSave = async (): Promise<void> => {};
  profileDelete = async (): Promise<void> => {};
  serversList = async (): Promise<ServersView> => SERVERS;
  serverProbe = async (url: string) => ({
    probe: { url, reachable: true, alive: true, version: '1.0.0', server_name: null, sso: true, error: null },
    suggested_id: 'mock',
  });
  serverAdd = async (): Promise<string> => 'ok';
  serverEdit = async (): Promise<string> => 'ok';
  serverRemove = async (): Promise<string> => 'ok';
  accountAdd = async (_a: AccountInput): Promise<string> => 'ok';
  accountEdit = async (_a: AccountInput): Promise<string> => 'ok';
  accountRemove = async (): Promise<string> => 'ok';
  loginStart = async (): Promise<void> => {};
  loginInput = async (): Promise<void> => {};
  loginCancel = async (): Promise<void> => {};
  openUrl = async (): Promise<void> => {};
  settingsInfo = async (): Promise<SettingsView> => SETTINGS;
  autostartSet = async (): Promise<void> => {};
  startDaemon = async (): Promise<void> => {};
  openDashboard = async (): Promise<void> => {};
  openApproval = async (): Promise<void> => {};
  onEvent = async (_cb: unknown) => this.noop();
  onPending = async (_cb: unknown) => this.noop();
  onLogin = async (_cb: unknown) => this.noop();
  onConnection = async (_cb: unknown) => this.noop();
}

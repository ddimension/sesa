// Wire types as serialized by the Rust side (mirror of sesa-ipc / sesa-core JSON).
// Secret values never appear in any of these types.

export type Id = string;

export type ApprovalReason =
  | 'no_grant'
  | 'lease_expired'
  | 'grant_expired'
  | 'fields_not_covered'
  | 'binding_mismatch'
  | 'command_not_covered'
  | 'many_compares'
  | 'confirm_use';

export type OutputMode = 'masked' | 'exit_code_only' | 'none';
export type AccessMode = 'exec' | 'reveal' | 'verify';

/** One process of the chain a relay reports (unverified). */
export interface ReportedProcess {
  pid: number;
  exe: string | null;
  cmdline: string[];
}

/** Trust level of a relay pairing, set on the laptop (ADR 0018). */
export type RelayTrustLevel = 'shared' | 'personal';

/** Forward chosen by the relay for a request (reported, unverified). */
export interface ReportedRoute {
  forward?: string | null;
  desktop_id?: string | null;
  mapping?: string | null;
  sshd_pid?: number | null;
  client_addr?: string | null;
  container?: string | null;
  listener?: string | null;
}

/** What a relay (`sesad --relay` on a remote host) tells about the caller; all of it is unverified. */
export interface RemoteCaller {
  relay_id: Id;
  relay_host: string;
  relay_user: string;
  /** Reported chain, innermost first. */
  chain: ReportedProcess[];
  project?: string | null;
  route?: ReportedRoute | null;
  /** Authoritative (set by the daemon from its own record): absent = personal (legacy). */
  trust?: RelayTrustLevel | null;
  /** Longest grant duration through a shared relay, seconds (0 = once only). */
  shared_max_secs?: number | null;
  /** `trust` comes from a per-agent override (ADR 0033), not from the relay pairing. */
  trust_override?: boolean;
}

/** Identity a relay claims at pairing (self-reported). */
export interface RelayInfo {
  host: string;
  user: string;
  machine_id: string;
  /** Laptop-side trust level; absent = legacy pairing (behaves as personal). */
  trust?: RelayTrustLevel | null;
}

/** Host binding value that matches every caller, local or remote. */
export const HOST_ANY = '*';

/** One claim constraint of a workload grant (ADR 0029): the claim text must match the glob (`*`, `?`). */
export interface ClaimConstraint {
  claim: string;
  pattern: string;
}

/** What the daemon knows about a validated OIDC token of a CI job (never the token itself). */
export interface OidcCaller {
  issuer: string;
  subject: string;
  identity: string;
  /** All scalar claims of the token as text. */
  claims: Record<string, string>;
  /** Claim names to show to the approver, in order. */
  display: string[];
  exp: string;
}

/** Issuer and identity of a workload agent / workload pairing request. */
export interface WorkloadInfo {
  issuer: string;
  identity: string;
}

/** Runtime of a local container (from the cgroup of the caller). */
export type ContainerRuntime = 'docker' | 'podman' | 'containerd' | 'crio' | 'unknown';

/** Where a container path is also visible on the host (a bind mount); used for path translation only. */
export interface ContainerMount {
  source: string;
  destination: string;
}

/**
 * The container a caller runs in (ADR 0031). Id and runtime come from the kernel; the rest from the
 * container CLI of the same user (`inspected`), or from a relay (`reported`, only the id). It is
 * metadata chosen by whoever started the container: convenience for scoping, not a security boundary.
 */
export interface ContainerInfo {
  id: string;
  runtime: ContainerRuntime;
  /** The details below come from `docker/podman inspect`; false = "details unavailable". */
  inspected: boolean;
  /** Reported by a relay (unverified); only the id is known. */
  reported?: boolean;
  name?: string | null;
  image?: string | null;
  image_id?: string | null;
  compose_project?: string | null;
  compose_service?: string | null;
  devcontainer_folder?: string | null;
  mounts?: ContainerMount[];
  /** The caller's working directory as seen inside the container; `CallerContext.cwd` is the host path (or null). */
  cwd_inside?: string | null;
  anchor_exe_inside?: string | null;
}

/** Restriction of a grant to callers in a matching container (ADR 0031). */
export interface ContainerBinding {
  /** Glob over the image reference, with or without its tag. */
  image?: string | null;
  image_id?: string | null;
  compose_project?: string | null;
  compose_service?: string | null;
  devcontainer_folder?: string | null;
}

export interface CallerContext {
  pid: number;
  uid: number;
  exe: string | null;
  cwd: string | null;
  anchor_exe: string | null;
  anchor_label: string | null;
  /** Relay host for a remote caller. */
  host: string | null;
  /** Came through a relay: every other detail is reported by the relay, not verified. */
  remote: boolean;
  relay?: RemoteCaller | null;
  /** Validated OIDC token claims of a CI workload (ADR 0029). */
  oidc?: OidcCaller | null;
  /** The local container the caller runs in (ADR 0031). */
  container?: ContainerInfo | null;
}

/**
 * Capture-only run (P2.7c, `kind.type === 'capture_command'`): the command runs outside the
 * agent's sandbox, no secret is injected, its output is captured into the inbox. Approving
 * "once" runs it one time; a duration plus command pattern remembers an `exec` grant.
 */
export interface CaptureCommandKind {
  type: 'capture_command';
  agent_id: Id;
  command: string;
  cwd?: string | null;
  /** Names of the secrets the run stores (no values). */
  captures: string[];
  reason: string;
  /** One line supplied by sesa (ssh_exec: the key), never agent text (ADR 0038). */
  context?: string | null;
  /** ssh_exec / ssh_copy: the vault items of the login (`password: <name>`), from the daemon (older daemons: absent). */
  vault_login?: string | null;
  /** The destination logs in through the user's own ssh-agent (older daemons: absent). */
  local_agent?: boolean;
  /** Set for a passkey registration (ADR 0046): approved once, never remembered. */
  passkey?: PasskeyInfo | null;
}

/** What a passkey approval shows (ADR 0046); never key material. */
export interface PasskeyInfo {
  operation: 'get' | 'create';
  rp_id: string;
  origin: string;
  user_name?: string | null;
  item_name: string;
  /** Registration only: a new login item is created in the inbox. */
  new_item?: boolean;
}

export type SendDeliver = 'agent' | 'approver';

/**
 * Request to share a secret with a third party through a Bitwarden Send (P2.12, ADR 0015,
 * `kind.type === 'send'`). Always needs a fresh decision; the approver edits the limits.
 */
export interface SendKind {
  type: 'send';
  agent_id: Id;
  item: string;
  item_display: string;
  /** Labels of the shared fields (empty for an attachment send). */
  fields?: string[];
  attachment?: { name: string; size?: number | null } | null;
  recipient_hint: string;
  reason: string;
  /** Requested limits, already clamped to the policy. */
  max_access_count: number;
  expires_in_secs: number;
  password_protect: boolean;
  hide_email: boolean;
  /** Effective delivery (`agent` only when the policy allows it). */
  deliver: SendDeliver;
  /** Policy limits the approver may not exceed. */
  max_expiry_secs: number;
  max_access_cap: number;
  /** The policy allows `deliver = agent`: the approver may only downgrade it. */
  url_to_agent: boolean;
}

export type SendFileKind = 'text' | 'file';
export type SendState = 'active' | 'expired' | 'exhausted' | 'revoked' | 'gone';

/** A Send created by sesad (metadata only; never the URL, key, password or content). */
export interface SendInfo {
  id: string;
  agent_id: Id;
  agent_name: string;
  account: string;
  item: string;
  /** Shared field labels or `attachment:<name>`. */
  fields: string[];
  kind: SendFileKind;
  recipient_hint: string;
  reason: string;
  created_at: string;
  expires_at: string;
  max_access_count: number;
  access_count?: number | null;
  password_protected: boolean;
  deliver: SendDeliver;
  state: SendState;
}

/** Limits the approver chose for a send request (validated again in Rust). */
export interface SendDecisionInput {
  max_access_count: number;
  expires_in_secs: number;
  password_protect: boolean;
  hide_email: boolean;
  deliver: SendDeliver;
}

/** Answer to the approver after the Send was created: URL and password exist only here. */
export interface SendResult {
  send: SendInfo;
  url: string;
  password?: string | null;
}

/** What a docker / git credential-helper request is about (ADR 0017; metadata only). */
export interface HelperInfo {
  helper: 'docker' | 'git' | 'vault';
  op: 'get' | 'store' | 'erase' | 'list';
  /** Normalised registry or host (`host[:port]`). */
  target: string;
  protocol?: string | null;
  path?: string | null;
  /** The string a remembered grant is matched against: `docker-credential get <registry>`. */
  command: string;
  /** Executables of the requesting process chain, innermost first. */
  process_chain?: string[];
}

/** What an ssh signature request is about (metadata only). */
export interface SshSignInfo {
  key_name: string;
  fingerprint: string;
  key_type: string;
  host?: string | null;
  host_key?: string | null;
  forwarded?: boolean | null;
  /** Signature on the forward socket of an ssh_exec with `forward_agent` (F1): the destination host the agent was forwarded to. */
  forwarded_via?: string | null;
  /** `forwarded_via` was verified by sesad (the destination's host key through the session-bind of the execution's own login); otherwise the name is reported by the client. */
  forwarded_via_verified?: boolean;
  /** The route to that destination as text (`bastion -> web1`). */
  forwarded_route?: string | null;
  /** Relay host when the request came through a relay (ADR 0022); not the same as `forwarded`. */
  remote?: string | null;
  /** `host` comes from the remote ssh command line reported by the relay (unverified). */
  host_reported?: boolean;
  data_kind: 'ssh_userauth' | 'sshsig' | 'unknown' | string;
  user?: string | null;
  namespace?: string | null;
  /** Executables of the requesting process chain, innermost first. */
  process_chain?: string[];
  /** The string a remembered grant is matched against: `ssh-sign <host|-> <hostkey|->`. */
  command: string;
}

export interface SshIdentityInfo {
  account: string;
  item_id: Id;
  item_name: string;
  key_type: string;
  fingerprint: string;
  public_key: string;
  granted: boolean;
  exposed: boolean;
}

export interface SshAgentStatus {
  enabled: boolean;
  running: boolean;
  socket: string;
  expose: string;
  identities: SshIdentityInfo[];
}

export type PendingKind =
  | {
      type: 'access';
      agent_id: Id;
      item: string;
      item_display: string | null;
      mapping: string;
      reason: string;
      mode: AccessMode;
      why: ApprovalReason;
      command: string | null;
      /** Grant handle the agent used (P2.6b). */
      grant?: Id | null;
      /** The agent's live grants on this item, offered as "extend" (P2.6b). */
      existing_grants?: GrantHandle[];
      /** Template names of the files the command renders (`--render`); names only. */
      renders?: string[];
      /** Set for ssh-agent signature requests (ADR 0012): the fields are fixed (`ssh.sign`). */
      ssh?: SshSignInfo | null;
      /** Set for docker / git credential-helper requests (ADR 0017). */
      helper?: HelperInfo | null;
      /** The item is outside the agent's search scope while the agent warns about that (ADR 0011). */
      outside_scope?: boolean;
      /** Compare-only request (ADR 0019): the value is not revealed, only match / no match is returned. */
      verify?: VerifyInfo | null;
      /** Light confirmation: a live grant covers the request but this use needs a fresh confirmation. */
      confirm_use?: ConfirmUse | null;
      /** One line supplied by sesa (ssh_exec: the key), never agent text (ADR 0038). */
      context?: string | null;
      /** Set for a passkey sign-in (ADR 0046): the field is fixed, nothing is revealed. */
      passkey?: PasskeyInfo | null;
    }
  | PickItemKind
  | MultiKind
  | CaptureCommandKind
  | SendKind
  | {
      type: 'pairing';
      code: string;
      project?: string | null;
      agent_type?: string | null;
      /** Search scope proposed by the agent (`sesa pair --scope`), resolved where possible. */
      proposed_scope?: ScopeEntryInfo[];
      /** Proposed entries that could not be resolved (as typed). */
      proposed_unresolved?: string[];
      /** Set when a relay asks to pair (self-reported identity). */
      relay?: RelayInfo | null;
      /** Key fingerprint (`SHA256:...`) of the relay. */
      fingerprint?: string | null;
      /** Set when a CI workload asks for its identity (OIDC, ADR 0029). */
      workload?: WorkloadInfo | null;
    };

export interface ConfirmUse {
  grant_id: Id;
  reason: 'item_policy' | 'grant_flag';
}

/** What a compare-only approval shows (ADR 0019); never the candidate. */
export interface VerifyInfo {
  field: string;
  /** Where the candidate comes from. */
  source: { type: 'file'; path: string } | { type: 'command'; command: string } | { type: 'stdin' } | { type: 'literal' };
  /** More compares than allowed within the hour. */
  many_compares?: boolean;
}

/** Handle of a grant as shown to an agent / in an approval (no values). */
export interface GrantHandle {
  grant_id: Id;
  /** Stable reference the agent remembers (ADR 0019). */
  secret_id?: string | null;
  item: string;
  item_name?: string;
  targets: string[];
  mapping?: string;
  expires_at: string | null;
  once: boolean;
  status: GrantStatus;
  output_mode: OutputMode;
  command_pattern: string | null;
  /** Exact command line of a Once approval without a pattern (absent = none). */
  command_exact?: string | null;
  lease_expires_at?: string | null;
}

export type CandidatesKind = 'uri_matches' | 'same_name' | 'passkey' | 'ssh_keys';

/**
 * Item-less request (`kind.type === 'pick_item'`, P2.6b): the approver picks the item and maps
 * every target (`DecideInput.item` + `mapping`, or `groups` for several items).
 */
export interface PickItemKind {
  type: 'pick_item';
  agent_id: Id;
  targets: { target: string; selector?: string | null }[];
  hint?: string | null;
  reason: string;
  mode: AccessMode;
  command: string | null;
  needs_item_pick: true;
  /** Set for docker / git credential-helper requests (ADR 0017). */
  helper?: HelperInfo | null;
  /** Template names of the files the command renders (`--render`); names only. */
  renders?: string[];
  /** `uri:` request: the URL as given (control characters removed). */
  uri?: string;
  /** Offered items (`vw://<instance>/<account>/<uuid>`). With `login` they are only listed first. */
  candidates?: string[];
  /** What `candidates` are (absent: none, or an older daemon). */
  candidates_kind?: CandidatesKind | null;
  /** The named item was not found (the term as given): the user picks it (ADR 0019). */
  not_found?: string | null;
  /** What the daemon found out about the choice (ssh_exec key/password logins, ADR 0038). */
  context?: string | null;
  /** The pick chooses the key / password login of an ssh_exec: no grant is made (older daemons: absent). */
  login?: boolean;
  /** The term was a remembered id that is no longer valid. */
  stale_id?: boolean;
  /** The item is outside the agent's search scope while the agent warns about that. */
  outside_scope?: boolean;
}

/** One part of a combined request (`MultiKind.parts`). */
export interface PendingPart {
  item: string;
  item_display?: string | null;
  mapping: string;
  grant?: Id | null;
  /** `null`/absent: already covered by an existing grant (nothing to decide). */
  why?: ApprovalReason | null;
}

/**
 * Combined request with several parts (`kind.type === 'multi'`, P2.6c): `sesa run --grant G1
 * --grant G2` / repeated `--item/--map`. One decision approves or denies the whole request;
 * item-less targets (`pick_targets`) are answered with `DecideInput.groups` (one item per group
 * of targets).
 */
export interface MultiKind {
  type: 'multi';
  agent_id: Id;
  parts: PendingPart[];
  pick_targets?: { target: string; selector?: string | null }[];
  hint?: string | null;
  reason: string;
  mode: AccessMode;
  command: string | null;
  renders?: string[];
  needs_item_pick?: boolean;
  /** One line supplied by sesa (ssh_exec: the key), never agent text (ADR 0038). */
  context?: string | null;
}

/** One item of a decision on an item-less request with several targets (P2.6c). */
export interface PickGroup {
  item: string;
  /** `TARGET=selector,...` entries of this item. */
  mapping: string;
}

/** Advisory observation about a request (ADR 0037); never approves, denies or blocks. */
export type ReviewSeverity = 'info' | 'warn' | 'high';
export type ReviewSource = 'rules' | 'llm';
/** State of the local model review (R2); absent = no model review. */
export type ReviewState = 'none' | 'running' | 'done' | 'failed';
export interface ReviewFinding {
  source: ReviewSource;
  severity: ReviewSeverity;
  /** Stable snake_case identifier (`network_exfil`, ...). */
  code: string;
  message: string;
  /** Verified quote of the request (R3); absent for rules and for model findings that quoted nothing. */
  evidence?: string;
}
/** Whether the command serves the stated reason, according to the model (R3). */
export type ReviewFit = 'match' | 'partial' | 'mismatch';
/** Prose of a model review (R3); a deep review also carries its own findings. */
export interface ReviewDetail {
  model?: string;
  summary?: string;
  fit?: ReviewFit;
  fit_reason?: string;
  narrower?: string;
  findings?: ReviewFinding[];
  /** Findings dropped because their quote is not in the request. */
  dropped?: number;
}

export interface PendingApproval {
  id: Id;
  agent_name: string;
  caller: CallerContext;
  created_at: string;
  expires_at: string;
  kind: PendingKind;
  /** Absent when nothing stood out (or the review is off). */
  findings?: ReviewFinding[];
  /** `running` while the local model is still reviewing (its findings follow live). */
  review_state?: ReviewState;
  /** Summary, fit and narrower hint of the quick model review (R3). */
  review?: ReviewDetail;
  /** A deep review can be requested (`[review.llm] deep_model` is set). */
  deep_available?: boolean;
  deep_state?: ReviewState;
  deep?: ReviewDetail;
  /** Logins of an ssh execution the approver may choose again instead of approving; absent for other requests. */
  repick?: Repick[];
}

/** A login of an ssh execution that can be chosen again (`decide_repick`). */
export interface Repick {
  what: 'key' | 'password' | 'local_agent' | 'su_password' | 'enable_password';
  /** Index of the jump host (0 = outermost); absent: the destination. */
  hop?: number;
}

export interface FieldDescriptor {
  selector: string;
  label: string;
  secret: boolean;
  /** Linked custom field: selector of the property it points at (`password`, `card.number`, ...). */
  linked_to?: string;
  /** Attachments (`attachment:<file name>`): size in bytes. */
  size?: number | null;
}

export interface ItemSummary {
  id: Id;
  name: string;
  scope: VaultScope;
  /** `login`, `secure_note`, `card`, `identity`, `ssh_key` or `other`. */
  kind: string;
  fields: FieldDescriptor[];
  reprompt: boolean;
  writable: boolean;
  revision: string;
}

export interface ListedItem {
  account: string;
  item: ItemSummary;
  /** Outside the agent's search scope (only set when the agent warns about that, ADR 0011). */
  outside_scope?: boolean;
  /** The item asks for a confirmation of every use (`sesa_policy`). */
  confirm_always?: boolean;
}

export interface MapEntry {
  target: string;
  selector: string;
}

export interface ApprovalContext {
  item: ListedItem | null;
  selectors: string[];
  requested: MapEntry[];
  suggested: MapEntry[];
  renew_secs: number;
  /** `renew_secs` is the agent's own interval (else only the policy default). */
  renew_known: boolean;
  reprompt: boolean;
}

export type AuditKind =
  | 'access_allowed'
  | 'access_denied'
  | 'approval_requested'
  | 'approval_granted'
  | 'approval_denied'
  | 'approval_timed_out'
  | 'grant_revoked'
  | 'grant_updated'
  | 'lease_renewed'
  | 'lease_expired'
  | 'agent_paired'
  | 'agent_removed'
  | 'unlocked'
  | 'locked'
  | 'mirror_failed'
  | 'grant_signature_invalid'
  | 'grant_store_migrated'
  | 'grant_key_rotated'
  | 'grant_key_unavailable'
  | 'grant_revoked_overflow'
  | 'grant_revoked_flush_failed'
  | 'send_created'
  | 'send_revoked'
  | 'relay_bypass_rejected'
  | 'relay_trust_changed'
  | 'agent_remote_trust_changed'
  | 'ssh_sign'
  | 'credential_helper'
  | 'secret_verified'
  | 'secret_created'
  | 'secret_captured'
  | 'secret_placed'
  | 'secret_discarded'
  | 'items_listed'
  | 'scope_changed'
  | 'folder_created'
  | 'collection_created'
  | 'use_confirmed'
  | 'use_denied'
  | 'item_policy_changed'
  | 'config_accepted'
  | 'config_change_held'
  | 'config_change_accepted'
  | 'config_change_rejected'
  | 'review_llm'
  | 'review_llm_deep'
  | 'ssh_exec'
  | 'ssh_su_exec'
  | 'ssh_session'
  | 'ssh_copy'
  | 'ssh_host_added'
  | 'ssh_hostkey_changed'
  | 'ssh_host_rekeyed'
  | 'ssh_host_forgotten'
  | 'ssh_facts_collected'
  | 'unknown';

export interface AuditEvent {
  timestamp: string;
  kind: AuditKind;
  agent_id: Id | null;
  grant_id: Id | null;
  item: string | null;
  caller: string | null;
  detail: string | null;
}

export type ApprovalOutcome = 'approved' | 'denied' | 'timed_out';

/** An attached hub as the local daemon sees it (ADR 0028). */
export interface HubTarget {
  name: string;
  /** `connecting`, `attached`, `ssh_down`, `vault_locked`, `not_enrolled` or `refused`. */
  state: string;
  /** Vault of the hub is locked (`null` = unknown). */
  locked: boolean | null;
  can_unlock: boolean;
  pending: number;
  hub_id: string | null;
  ssh: string | null;
  approver_name: string;
  socket: string;
  remote_socket: string;
  last_error: string | null;
  since: string | null;
}

export interface HubTargets {
  public_key: string | null;
  targets: HubTarget[];
}

/** Dry run of `sesa hub attach`: the managed ssh block and what else changes. */
export interface HubAttachPlan {
  dry_run?: boolean;
  alias: string;
  block: string;
  include: string;
  modifies_config: boolean;
  public_key: string | null;
  /** Approver socket on the hub that the attach would forward. */
  remote_socket?: string;
  /** `HostName` that `ssh -G` resolved for the destination (an alias in ~/.ssh/config). */
  resolved_host?: string | null;
}

/** The GUI looking at itself (package U4). */
export interface SelfStatus {
  /** The installed sesa-gui is not the running one. */
  replaced: boolean;
  tray_missing: boolean;
  tray_dismissed: boolean;
}

/** One result of the setup check (`sesa doctor`). */
export interface DoctorCheck {
  id: string;
  /** `ok`, `warn`, `fail` or `skip`. */
  status: string;
  title: string;
  detail: string;
  /** A command or a short instruction that fixes it. */
  fix: string | null;
}

export interface HubAttachResult {
  attached: string;
  public_key: string;
  managed_file: string;
}

export type DaemonEvent =
  | { type: 'hub'; hub: string; event: DaemonEvent }
  | { type: 'hub_state'; target: HubTarget }
  | { type: 'approval_decided_by'; request_id: Id; by: string; outcome: ApprovalOutcome }
  | { type: 'new_approval_request'; pending: PendingApproval }
  | { type: 'approval_resolved'; request_id: Id; outcome: ApprovalOutcome }
  | { type: 'approval_updated'; pending: PendingApproval }
  | { type: 'grant_changed'; grant_id: Id; status: string }
  | { type: 'lock_state_changed'; account: string; status: string }
  | { type: 'audit'; event: AuditEvent }
  | { type: 'inbox_changed' }
  | { type: 'security_notice'; title: string; message: string }
  | { type: 'unlock_needed'; account: string; reason: string }
  | { type: 'config_pending_changed'; pending: PendingConfig | null };

export type ConnState =
  | { state: 'connecting' }
  | { state: 'connected' }
  | { state: 'disconnected'; error: string; retry_in_secs: number };

export interface DecideInput {
  request_id: Id;
  approve: boolean;
  duration?: string;
  confirm_unlimited?: boolean;
  renew_secs?: number;
  mapping?: string;
  output_mode?: OutputMode;
  command_pattern?: string;
  /** Extend this existing grant instead of creating a new one (P2.6b). */
  extend_grant?: Id;
  /** Item chosen for an item-less request, with `mapping` (P2.6b). */
  item?: string;
  /** Item-less request with several targets: one item per group of targets (P2.6c). */
  groups?: PickGroup[];
  /** Pairing requests: search scope of the new agent (the GUI always sends it). */
  scope?: ScopeEntry[];
  /** Remote requests: `*` widens the new grant/agent to any host; absent = bound to the relay host. */
  host?: string;
  /** Relay pairing requests: trust level of the new pairing (default shared). */
  relay_trust?: RelayTrustLevel;
  /** Requests through a relay: trust the requesting agent as a single-user account (ADR 0033). */
  remote_trust?: RelayTrustLevel;
  /** New grants made by this approval ask for a confirmation of every use. */
  confirm_each_use?: boolean;
  /** CI workloads: `claim=pattern` constraints of the new grant; absent = the daemon proposes some. */
  claims?: string[];
  /** Requests from a local container: bind the new grant (and agent) to the container (ADR 0031). */
  container?: ContainerBinding;
}

/** Input of `create_grant`: a grant without a request (P2.6b). */
export interface CreateGrantInput {
  agent_id: Id;
  /** Item name, UUID or `vw://` reference. */
  item: string;
  /** Mapping string (`TARGET=selector,...`). */
  mapping: string;
  reason?: string;
  /** `once`, `unlimited` or `<n>[smhd]` (default `1h`). */
  expires?: string;
  output_mode?: OutputMode;
  command_pattern?: string;
  cwd_prefix?: string;
  /** Host binding of the new grant: `*` = any host, a relay host name; absent = the daemon's default. */
  host?: string;
  note?: string;
  confirm_each_use?: boolean;
  /** CI workloads: `claim=pattern` constraints. */
  claims?: string[];
  /** Container binding (ADR 0031). */
  container?: ContainerBinding;
}

export type QuickMethod = 'pin' | 'polkit' | 'fprint' | 'hello' | 'touch_id';
export type UnlockMethod = 'password' | 'device';

/** Quick unlock state of an account (ADR 0010); never contains key material. */
export interface QuickUnlockInfo {
  method: QuickMethod;
  /** A wrapped key is held in memory: a quick unlock can be tried while locked. */
  available: boolean;
  /** Enabled with a PIN but no wrapped key yet: set the PIN while the account is unlocked. */
  needs_pin: boolean;
  lifetime_secs: number;
  expires_at?: string | null;
  attempts_left: number;
}

export type QuickUnlockOutcome =
  | { type: 'unlocked' }
  | { type: 'wrong_pin'; attempts_left: number }
  | { type: 'denied'; message: string }
  | { type: 'wiped'; reason: string }
  | { type: 'unavailable'; message: string };

export interface AccountStatus {
  account: string;
  instance: string;
  status: 'logged_out' | 'locked' | 'unlocked';
  quick_unlock?: QuickUnlockInfo | null;
  unlock_methods?: UnlockMethod[];
  /** The server refused the refresh token: sign in again. */
  session_expired?: boolean;
}

// --- P2.2 pages -------------------------------------------------------------------------

export type GrantStatus = 'active' | 'revoked' | 'expired' | 'consumed';

export interface Bindings {
  cwd_prefix: string | null;
  anchor_exe: string | null;
  /** `null` = local callers only, `*` = any caller, otherwise callers coming through that relay host. */
  host: string | null;
  /** Claim constraints of a workload grant (ADR 0029); absent = none. */
  claims?: ClaimConstraint[];
  /** The caller must run in a matching container (ADR 0031); absent = no restriction. */
  container?: ContainerBinding | null;
}

export interface Grant {
  id: Id;
  agent_id: Id;
  /** `item_ref` is the `vw://instance/account/scope/id` string. */
  item: { item_ref: string; display_name: string };
  /** Canonical mapping string (`TARGET=selector,...`). */
  mapping: string;
  reason: string;
  granted_at: string;
  granted_by: string;
  expires_at: string | null;
  once: boolean;
  uses: number;
  last_access_at: string | null;
  bindings: Bindings;
  status: GrantStatus;
  output_mode: OutputMode;
  command_pattern: string | null;
  /** Exact command line, compared literally (a Once approval without a pattern; absent = none). */
  command_exact?: string | null;
  /** `exec`: remembered approval of capture-only commands (no item, no secret access). Absent = `secret`. */
  kind?: 'secret' | 'exec';
  /** Every use needs a fresh confirmation (absent = false). */
  confirm_each_use?: boolean;
}

/** Attributes an approver may change on a grant (`update_grant`). Absent = unchanged; `null` clears. */
export interface GrantChanges {
  /** `once`, `unlimited` or `<n>[smhd]`, counted from now. */
  expires?: string;
  /** Mapping string (`TARGET=selector,...`). */
  mapping?: string;
  reason?: string;
  output_mode?: OutputMode;
  command_pattern?: string | null;
  cwd_prefix?: string | null;
  /** `null` = local callers only, `*` = any host, a relay host name. */
  host?: string | null;
  confirm_each_use?: boolean;
  /** Workload grants: the new constraints (an empty list removes them). */
  claims?: ClaimConstraint[];
  /** Replaces the container binding; `null` removes it (ADR 0031). */
  container?: ContainerBinding | null;
}

export interface AgentInfo {
  id: Id;
  display_name: string;
  renew_interval_secs: number;
  lease_expires_at: string;
  created_at: string;
  bindings: Bindings;
  /** Set for a paired relay record (not an agent): its self-reported identity. */
  relay?: RelayInfo | null;
  /** `bearer` or `ed25519` (empty from older daemons). */
  auth: string;
  /** Set for a workload agent (CI job with an OIDC token): issuer and identity. */
  workload?: WorkloadInfo | null;
  /** Project root of a project pairing (`sesa mcp --agent auto`). */
  project?: string | null;
  agent_type?: string | null;
  /** Search scope entries (ids with resolved names), ADR 0011. */
  scope?: ScopeEntryInfo[];
  /** `list_items` may show URI hosts. */
  show_uri_hosts?: boolean;
  /** Access requests outside the scope are denied. */
  restrict_requests?: boolean;
  /** Trust override for requests of this agent through a relay (ADR 0033); absent = the relay's level. */
  remote_trust?: RelayTrustLevel | null;
}

export type VaultScope = 'personal' | { org: { org: string; collection: string | null } };

export interface PickOutput {
  item_ref: string;
  map: string;
  run: string;
  mcp: { item: string; mapping: string; reason: string };
}

export interface ProfileView {
  name: string;
  item: string;
  map: string;
  reason: string | null;
  account: string | null;
  item_id: string | null;
  entries: MapEntry[];
}

export type AuthMethod = 'sso' | 'password' | 'api_key';

export interface InstanceConfig {
  id: string;
  url: string;
  sso: boolean;
}

export interface AccountConfig {
  id: string;
  instance: string;
  email: string;
  auth: AuthMethod | null;
  default: boolean;
}

export interface ServersView {
  config_file: string;
  instances: InstanceConfig[];
  accounts: AccountConfig[];
  error: string | null;
}

export interface Probe {
  url: string;
  reachable: boolean;
  alive: boolean;
  version: string | null;
  server_name: string | null;
  sso: boolean | null;
  error: string | null;
}

export interface ProbeView {
  probe: Probe;
  suggested_id: string;
}

export type LoginKind = 'master_password' | 'totp' | 'open_browser' | 'choose_method' | 'device_approval' | 'done' | 'failed';

export interface LoginEvent {
  account: string;
  kind: LoginKind;
  session: string | null;
  url: string | null;
  message: string | null;
  /** `choose_method`: allowed unlock methods. */
  methods?: string[] | null;
  /** `device_approval`: fingerprint phrase to compare on the other device. */
  fingerprint?: string | null;
  timeout_secs?: number | null;
}

export interface SettingsView {
  config_file: string;
  config_error: string | null;
  policy: {
    max_grant_secs: number | null;
    allow_unlimited: boolean;
    require_reason: boolean;
    default_renew_secs: number;
    max_renew_secs: number;
    approval_timeout_secs: number;
    allow_reveal: boolean;
  };
  lock: { on_screen_lock: boolean; on_sleep: boolean; idle_lock_secs: number };
  quick_unlock: { enabled: boolean; method: QuickMethod; lifetime_secs: number; max_pin_attempts: number };
  ssh_agent: { enabled: boolean; socket: string; expose: string };
  device_login_timeout_secs: number;
  autostart: boolean;
  gui_version: string;
  sesad_version: string | null;
  protocol_version: number;
}

// --- P2.7b: inbox for agent-created secrets (ADR 0009) -----------------------------------------

export type SecretOrigin =
  | 'generated'
  | 'captured'
  | 'agent_supplied'
  | 'imported_file'
  | 'stdin'
  | 'docker_login'
  | 'git_credential'
  | 'docker_config_import';
export type InboxKind = 'new' | 'existing';
export type NewItemKind = 'login' | 'secure_note';
export type UriMatch = 'domain' | 'host' | 'starts_with' | 'exact' | 'regex' | 'never';

export interface UriSpec {
  uri: string;
  match_type?: UriMatch | null;
}

export interface CustomFieldSpec {
  name: string;
  value: string;
  kind: 'text' | 'boolean';
}

export interface PlacementHints {
  account?: string | null;
  org?: string | null;
  collections?: string[];
  folder?: string | null;
}

/** Proposal for a new item (non-secret data only). */
export interface NewItemSpec {
  name: string;
  kind: NewItemKind;
  username?: string | null;
  uris?: UriSpec[];
  notes?: string | null;
  fields?: CustomFieldSpec[];
  hints?: PlacementHints;
}

/** Metadata of an agent-created secret (never a value). */
export interface SecretInfo {
  secret_id: Id;
  /** Field selector inside its item (`password`, `field:token`, `totp`, ...). */
  selector: string;
  account: string;
  item_id: Id;
  item_name: string;
  status: 'inbox' | 'placed';
  origin?: SecretOrigin | null;
  purpose?: string | null;
  /** `<time> by <agent>`. */
  created?: string | null;
  grant_id?: Id | null;
}

export interface InboxEntry {
  secret: SecretInfo;
  kind: InboxKind;
  agent_id?: Id | null;
  agent_name: string;
  hints?: PlacementHints;
  /** Existing target: `<item name> / <field>`. */
  target?: string | null;
  target_item?: string | null;
  target_field?: string | null;
  proposal?: NewItemSpec | null;
  /** Staged attachment: size in bytes (the content is never shown). */
  attachment_size?: number | null;
  /** The automatic grant of the creating agent, if one exists (ADR 0032). */
  auto_grant?: AutoGrantInfo | null;
  /** `[inbox] auto_grant` and `existing_item_grant_expiry` as the daemon runs them. */
  auto_grant_setting?: AutoGrantSetting | null;
}

export type AutoGrantMode = 'unlimited' | 'until_placed' | 'off';

export interface AutoGrantSetting {
  mode: AutoGrantMode;
  existing_expiry_secs: number;
}

/** Summary of the automatic grant of an inbox entry (no values). */
export interface AutoGrantInfo {
  grant_id: Id;
  status: GrantStatus;
  /** `null` = no time limit. */
  expires_at?: string | null;
  confirm_each_use?: boolean;
  output_mode: OutputMode;
  bindings: Bindings;
  /** One-line rendering of the bindings (empty = unrestricted). */
  bindings_summary?: string;
}

/** The approver's decision about the automatic grant while placing (ADR 0032). */
export interface AutoGrantAdjust {
  keep: boolean;
  /** `unlimited` or `<n>[smhd]`, counted from now; absent = unchanged. */
  expires_in?: string;
  confirm_each_use?: boolean;
}

export interface ItemEdits {
  name?: string;
  username?: string;
  notes?: string;
  uris?: UriSpec[];
  set_fields?: CustomFieldSpec[];
}

export interface Placement {
  account?: string;
  /** Organization id; absent = personal vault. */
  org?: string;
  collections?: string[];
  folder?: string;
  create_folder?: boolean;
  /** Names of collections to create in `org` (`Parent/Child` nests). */
  new_collections?: string[];
  /** Stores the item policy with the placed item. */
  confirm?: 'always' | 'off' | null;
  edits?: ItemEdits;
  /** What happens to the creating agent's automatic grant (absent = per `[inbox] auto_grant`). */
  auto_grant?: AutoGrantAdjust;
}

export interface FolderInfo { id: Id; name: string }
export interface OrgInfo { id: Id; name: string; can_create_collections?: boolean; create_collections_reason?: string | null }
export interface CollectionInfo { id: Id; org_id: Id; name: string; writable: boolean; reason?: string | null }

export interface AccountPlacements {
  account: string;
  folders: FolderInfo[];
  orgs: OrgInfo[];
  collections: CollectionInfo[];
}

export interface PlacedItem {
  account: string;
  item_id: Id;
  item_name: string;
  /** Short messages (created folder, selected existing one, ...). */
  notes?: string[];
}

/** Answer of `daemon_version_status` (P2.8): the banner is shown when `mismatch`. */
export interface DaemonVersionStatus {
  daemon_version: string | null;
  gui_version: string;
  mismatch: boolean;
}

// ---- agent search scope (ADR 0011) ----

/** What a scope entry points at (ids only); mirrors `sesa_core::scope::ScopeEntry`. */
export type ScopeTarget =
  | { type: 'instance'; instance: string }
  | { type: 'account'; account: string }
  | { type: 'vault'; account: string }
  | { type: 'org'; account: string; org: Id }
  | { type: 'collection'; account: string; org: Id; collection: Id }
  | { type: 'folder'; account: string; folder: Id }
  | { type: 'item'; account: string; item: Id };

/** One entry; `this_level_only` applies to folders and collections (default: recursive). */
export type ScopeEntry = ScopeTarget & { this_level_only?: boolean };

export interface ScopeEntryInfo {
  entry: ScopeEntry;
  /** Entry syntax with current names (`collection:alice/Org/Infra`). */
  display: string;
  stale?: boolean;
}

export interface CatalogItem {
  id: Id;
  name: string;
  kind: string;
  folder: Id | null;
  org: Id | null;
  collections: Id[];
}

/** Names and placement of one account (scope picker data; metadata only). */
export interface CatalogAccount {
  account: string;
  instance: string;
  unlocked: boolean;
  folders: FolderInfo[];
  orgs: OrgInfo[];
  collections: CollectionInfo[];
  items: CatalogItem[];
}

export interface ScopePreviewItem {
  account: string;
  id: Id;
  name: string;
  /** `instance > account > vault/org > collection(s) or folder`. */
  path: string;
}

export interface ScopePreview {
  total: number;
  items: ScopePreviewItem[];
}

// ---- status page (G2): mirrors `sesa_ipc::proto::StatusReport` ----

export type StatusWindow = '1h' | '24h' | '7d';
export type NotificationsState = 'connected' | 'reconnecting' | 'off';
/** Why the live updates do not run; `no_hub` = the server has no notification hub. */
export type NotificationsReason = 'locked' | 'signed_out' | 'session_expired' | 'no_hub';
export interface ReconnectResult {
  account: string;
  outcome: 'reconnecting' | 'connected' | 'locked' | 'signed_out' | 'session_expired' | 'unsupported';
}
/** How an account's cache is kept fresh: hub connected, revision polled, or not at all. */
export type SyncMode = 'live' | 'polling' | 'off';

export interface StatusDaemon {
  version: string;
  protocol_version: number;
  pid: number;
  started_at: string;
  uptime_secs: number;
  socket: string;
  config_path: string | null;
  desktop_id: string;
  hostname: string | null;
}

export interface StatusAccount {
  account: string;
  instance: string;
  instance_url: string;
  auth: string;
  status: string;
  quick_unlock?: { method: string; available: boolean; needs_pin: boolean; expires_at: string | null } | null;
  last_sync: string | null;
  notifications: NotificationsState;
  /** Absent on older daemons. */
  notifications_reason?: NotificationsReason | null;
  next_retry_at?: string | null;
  last_error: string | null;
  /** Sync details; absent when an older daemon does not report them. */
  last_revision_check?: string | null;
  sync_mode?: SyncMode;
  full_syncs?: number;
  item_refreshes?: number;
  server_errors?: number;
  /** Consecutive failed notification hub handshakes. */
  hub_failures?: number;
  /** Why the hub is not connected (short, no secrets). */
  hub_error?: string | null;
  poll_interval_secs?: number | null;
  /** An error that has been resolved since (history, not a problem); absent on older daemons. */
  recovered_error?: string | null;
  recovered_at?: string | null;
  /** Signed grant store of the account (ADR 0039); absent on older daemons. */
  grant_store?: GrantStoreReport;
  session_expired?: boolean;
}

/** Mirrors `sesa_ipc::proto::GrantStoreReport`. */
export interface GrantStoreReport {
  /** `ready`, `unavailable` (key item cannot be read or created) or `locked`. */
  state: string;
  key_id?: string | null;
  /** Grants whose signature does not verify (not served). */
  invalid: number;
  detail?: string | null;
  /** Rows without a signature: shown for adoption on the status page. */
  unsigned?: number;
  /** Other items with the reserved key item name (ignored). */
  unexpected_key_items?: number;
  /** Rows whose signer account is no longer configured (purgeable). */
  signer_removed?: number;
  /** Revocation entries not yet written to the vault (local only until then). */
  pending_revocations?: number;
}

/** Mirrors `sesa_ipc::proto::UnsignedGrant`. */
export interface UnsignedGrant {
  id: string;
  account: string;
  /** Agent display name from the agents table. */
  agent: string;
  /** `bearer`, `ed25519`, `oidc` or `unknown agent`. */
  agent_auth?: string;
  /** Agent id, project and creation date (the display name is not signed). */
  agent_id?: string;
  agent_project?: string | null;
  agent_created?: string | null;
  /** Item name as the vault reports it (not the name stored in the row). */
  item: string;
  fields: string[];
  command_pattern?: string | null;
  expires_at?: string | null;
  once?: boolean;
  kind?: string;
  output_mode?: string;
  /** Single-line bindings summary; empty = none. */
  bindings?: string;
  confirm_each_use?: boolean;
  /** Content digest; sent back with the adopt request. */
  digest: string;
}

/** Mirrors `sesa_ipc::proto::AdoptSelection`. */
export interface AdoptSelection {
  id: string;
  digest: string;
}

/** Mirrors `sesa_ipc::proto::GrantsAdoptReport`. */
export interface GrantsAdoptReport {
  rows: UnsignedGrant[];
  adopted: number;
  /** Rows refused because they changed after the listing. */
  changed?: string[];
  errors: string[];
}

/** Mirrors `sesa_ipc::proto::PurgedGrant`. */
export interface PurgedGrant {
  id: string;
  account: string;
  reason: string;
}

/** Mirrors `sesa_ipc::proto::GrantsRekeyed`. */
export interface GrantsRekeyed {
  accounts: { account: string; key_id: string; resigned: number; skipped: number; previous_dropped: boolean }[];
  errors: string[];
}

export interface StatusRelay {
  id: Id;
  host: string;
  user: string;
  machine_id: string;
  /** `shared`, `personal` or `legacy`. */
  trust: string;
  connected: boolean;
  open_connections: number;
  last_seen: string | null;
  reported_desktop_id: string | null;
}

export interface StatusAgent {
  id: Id;
  name: string;
  open_connections: number;
  last_access: string | null;
  lease_expires_at: string;
  lease_active: boolean;
  active_grants: number;
  relay_host: string | null;
  /** Container of the agent's last local connection (ADR 0031). */
  container?: string | null;
}

export interface DeliveryCounts {
  access: number;
  run: number;
  ssh_sign: number;
  credential_helper: number;
  /** Reads through the Vault-compatible API (ADR 0026); absent in reports of an older daemon. */
  vault_api?: number;
  verify: number;
  send: number;
  files: number;
}

export interface ProblemCounts {
  denied: number;
  timed_out: number;
  errors: number;
  relay_bypass_rejected: number;
  mirror_failed: number;
  rate_limited: number;
}

/** A guarded setting that the configuration file makes weaker than the accepted value (ADR 0024). */
export interface ConfigWeakening {
  key: string;
  /** Value in effect. */
  accepted: string;
  /** Value held until an approver confirms it. */
  requested: string;
}

/** The configuration change the daemon holds for a confirmation. `hash` = SHA-256 (hex) of the file bytes. */
export interface PendingConfig {
  hash: string;
  weakenings: ConfigWeakening[];
  requested_at: string;
}

export interface StatusReport {
  generated_at: string;
  daemon: StatusDaemon;
  accounts: StatusAccount[];
  relays: StatusRelay[];
  agents: StatusAgent[];
  counters: { window: StatusWindow; since: string; deliveries: DeliveryCounts; problems: ProblemCounts };
  endpoints: {
    ssh_agent: { enabled: boolean; running: boolean; socket: string; identities: number };
    /** Vault-compatible API (ADR 0026); absent in reports of an older daemon. */
    vault_api?: { enabled: boolean; running: boolean; socket: string; tcp?: string | null; active_tokens: number };
    docker_entries: number;
    git_entries: number;
    pending_approvals: number;
    inbox: number;
  };
  /** Hub mode (ADR 0027, 0028): tunnels, enrolled approvers and notification channels. */
  hub?: {
    /** The hub is a desktop with remote approvers (ADR 0036). */
    desktop?: boolean;
    gateways: { name: string; ssh: string; state: string; last_error?: string | null }[];
    approvers: { name: string; fingerprint: string; can_unlock: boolean; connections: number; last_seen: string | null }[];
    approver_socket?: string | null;
    notify: string[];
  } | null;
  /** Held configuration changes (ADR 0024); absent in reports of an older daemon. */
  config?: { pending: number; pending_keys: string[]; accept_flag: boolean };
  /** CLI approver state (ADR 0023); absent in reports of an older daemon. */
  approver?: {
    cli_enabled: boolean;
    presence_off: boolean;
    /** Windows: approvals are not confirmed with Windows Hello, or cannot be given. */
    hello_warning?: string;
    sessions: { method: string; tty: string; pid: number; opened_at: string; expires_at: string; idle_expires_at: string }[];
  };
}

// ---- Remote hosts (R1b): `sesa remote ...` through the GUI backend ----

/** A remote set up with `sesa remote add` (record + what the daemon knows about its relay). */
export interface RemoteView {
  name: string;
  ssh_host: string;
  remote_user: string;
  bin_dir: string;
  forward_dir: string;
  version: string | null;
  relay_id: string | null;
  added_at: string;
  upgrade_available: boolean;
  /** The host looks after its sesa itself (package or systemd): no upgrade from here. */
  managed?: boolean;
  /** A copy of the binaries lies next to the installation the managed host uses. */
  stale_bin_copy?: boolean;
  /** When `version` was read from the host; null/absent: the version of the last install. */
  version_checked_at?: string | null;
  /** The daemon knows this relay (paired and not revoked); null when the daemon could not tell. */
  paired: boolean | null;
  trust: string | null;
  connected: boolean | null;
  open_connections: number | null;
  last_seen: string | null;
  /** `stdio`: the daemon holds the link to the host; absent/null: ssh `RemoteForward`. */
  link?: string | null;
  /** Null when the daemon did not answer or does not know the link. */
  link_state?: LinkState | null;
  link_error?: string | null;
}

/** State of a stdio link of the daemon. */
export type LinkState = 'connecting' | 'up' | 'ssh_down' | 'update_needed';

/** State of the daemon as seen by `sesa remote list`. */
export type DaemonState = 'running' | 'not_running' | 'presence_required';

export interface RemotesList {
  /** False when the daemon is not reachable: pairing state is unknown. */
  daemon: boolean;
  /** `presence_required`: the daemon answered but the CLI has no presence session (never from the GUI). */
  daemon_state?: DaemonState;
  /** Version of the static binaries that `upgrade` would copy (null: none found). */
  installable_version: string | null;
  local_version: string;
  remotes: RemoteView[];
  /** Paired relays no remote host accounts for; absent when the daemon did not answer. */
  orphan_relays?: { relay_id: Id; host: string; user: string }[];
}

export type RemoteStepState = 'planned' | 'done' | 'skipped' | 'warning';

export interface RemoteStep {
  id: string;
  state: RemoteStepState;
  title: string;
  /** Diff or detail lines. */
  detail: string | null;
}

/** Result of `sesa remote add --dry-run` (plan) or of the real run. */
export interface RemoteAddOutcome {
  dry_run?: boolean;
  status?: string;
  name: string;
  host: string;
  remote_user?: string;
  version?: string | null;
  relay_id?: string | null;
  trust?: string | null;
  already_paired?: boolean;
  steps: RemoteStep[];
}

// --- G1: settings editor (ADR 0025); mirrors sesa_core::config_schema and sesa_client::config_edit ---

export interface EnumOption {
  value: string;
  help: string;
}

export interface TableField {
  key: string;
  label: string;
  required: boolean;
  help: string;
}

export type SettingKind =
  | { type: 'bool' }
  | { type: 'int'; min: number; max: number }
  | { type: 'secs'; min: number; max: number; zero?: string }
  | { type: 'duration'; min: number; max: number; allow_once: boolean }
  | { type: 'enum'; options: EnumOption[] }
  | { type: 'enum_list'; options: EnumOption[] }
  | { type: 'path' }
  | { type: 'text' }
  | { type: 'string_list' }
  | { type: 'path_list' }
  | { type: 'tables'; fields: TableField[] };

export interface SettingSchema {
  /** `config.toml` path, e.g. `policy.allow_reveal`. */
  key: string;
  section: string;
  kind: SettingKind;
  /** `null` = unset (see `null_label`). */
  default: unknown;
  nullable: boolean;
  null_label: string | null;
  unit: string | null;
  help: string;
  guarded: boolean;
  guard_key: string | null;
  restart: boolean;
  relay_only: boolean;
  /** Bound to this machine: left out of `sesa export` unless host-specific settings are included. */
  host_specific: boolean;
}

export interface SettingsSection {
  id: string;
  title: string;
  help: string;
}

export interface SettingsSchema {
  sections: SettingsSection[];
  settings: SettingSchema[];
}

export interface SettingsSnapshot {
  file: string;
  config_error: string | null;
  /** Effective values by key (file or default). */
  values: Record<string, unknown>;
  /** Keys that the file sets explicitly. */
  set: string[];
  /** SHA-256 (hex) of the file bytes. */
  hash: string;
  /** This host runs as a relay. */
  relay_mode: boolean;
  /** Set by the GUI for the settings of an attached hub: the page shows them read-only (package A1b). */
  read_only_source?: string;
}

/** `value: null` removes the key (the default applies again). */
export interface SettingChange {
  key: string;
  value: unknown | null;
}

/** `key` is empty for a problem of the file as a whole. */
export interface FieldError {
  key: string;
  message: string;
}

/** One line of the preview of a settings import (ADR 0034). */
export interface ImportPlanItem {
  kind: 'server' | 'account' | 'setting';
  key: string;
  status: 'added' | 'changed' | 'unchanged' | 'skipped';
  old: string | null;
  new: string | null;
  note: string | null;
  guarded: boolean;
  restart: boolean;
}

export interface ImportPlan {
  items: ImportPlanItem[];
  ignored_unknown: string[];
  source_host: string | null;
  source_version: string | null;
  login_accounts: string[];
  held: { key: string; accepted: string; requested: string }[] | null;
  changed: boolean;
}

export interface ImportOpts {
  overwrite: boolean;
  include_host_specific: boolean;
  ignore_unknown: boolean;
}

export interface ImportOutcome {
  plan: ImportPlan;
  backup: string | null;
  note: string;
  daemon_running: boolean;
  pending: PendingConfig | null;
}

export interface ExportOutcome {
  path: string;
  servers: number;
  accounts: number;
  settings: number;
}

export interface ApplyOutcome {
  errors: FieldError[];
  hash: string | null;
  note: string | null;
  /** The change just written, held by the daemon because it weakens guarded settings. */
  pending: PendingConfig | null;
}

// --- ssh host inventory (ADR 0038, X2) --------------------------------------------------------

export interface HostKeyInfo {
  key_type: string;
  fingerprint: string;
}

export interface HostSeen {
  at: string;
  agent: string;
  machine: string;
}

export interface HostFacts {
  /** Login shell the probe saw (ADR 0038, R1). */
  shell?: 'posix' | 'cmd' | 'powershell' | null;
  uname?: string | null;
  os_id?: string | null;
  os_version_id?: string | null;
  os_pretty_name?: string | null;
  hostname?: string | null;
  collected_at?: string | null;
}

/** One host of the inventory (public data: no key references of the agents' view are hidden here, the approver sees all). */
export interface HostInfo {
  name: string;
  hostname: string;
  port: number;
  user?: string | null;
  host_keys: HostKeyInfo[];
  local_agent: boolean;
  key_item?: string | null;
  key_fingerprint?: string | null;
  key_ref?: string | null;
  /** Remembered password login (name of the login item; X3). */
  password_item?: string | null;
  password_ref?: string | null;
  /** Remembered su password items, one per su user. */
  su_items?: { user: string; item: string; item_ref?: string | null }[];
  first_seen?: HostSeen | null;
  last_seen?: HostSeen | null;
  facts?: HostFacts | null;
  facts_error?: string | null;
  account?: string | null;
  item_id?: string | null;
}

/** Stored and currently offered host keys of a host (`rekey` preview). */
export interface RekeyPreview {
  old: HostKeyInfo[];
  new: HostKeyInfo[];
}

export interface UpdateInfo {
  version: string;
  current: string;
  /** First lines of the release notes. */
  notes: string;
  url: string;
  install: 'msi' | 'windows' | 'macos' | 'deb' | 'rpm' | 'appimage' | 'other';
}

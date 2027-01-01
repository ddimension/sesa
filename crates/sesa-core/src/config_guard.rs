//! Guard for configuration changes that weaken the security posture (ADR 0024).
//!
//! Any process of the user can edit `config.toml` and send SIGHUP. The daemon therefore keeps
//! the last *accepted* values of the guarded settings ([`GuardedSettings`]) and runs every new
//! configuration through [`guard`]: stricter or equal values apply at once, weaker values are
//! replaced by the accepted ones and reported as [`Weakening`]s until an approver confirms them.
//!
//! The module is pure (no I/O). None of the guarded fields is a secret; [`Weakening`] contains
//! human-readable renderings of the values only.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    ApproverConfig, AuthMethod, AutoGrant, CliPresence, Config, CredentialHelpersConfig,
    ExecConfig, HelperList, HelperStore, HubApprover, HubConfig, HubGateway, HubNotify,
    LimitsConfig, LinkMode, LockConfig, McpConfig, Paths, QuickUnlockConfig, RelayConfig,
    SendConfig, SshAgentConfig, SshExecConfig, SshExpose, SshForwardConfig, VaultApiConfig,
};
use crate::duration::{format_secs, parse_secs};
use crate::ids::{AccountId, InstanceId};
use crate::oidc::{OidcConfig, OidcIssuerConfig};
use crate::policy::Policy;

/// File name of the snapshot of the accepted values in the state directory.
pub const SNAPSHOT_FILE: &str = "config-accepted.toml";

/// Version line of the snapshot file.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Keys of the guarded settings of the global sections, as reported in [`Weakening::key`]
/// (the `*_secs` suffix of the `config.toml` key is dropped, e.g. `policy.max_grant` for
/// `policy.max_grant_secs`). Per instance and account keys (`instance.<id>.url`,
/// `account.<id>.email`, ...) are not listed. A test keeps this list equal to the keys that
/// [`guard`] checks; settings editors use it (see [`guard_key_of`]).
pub const GUARDED_KEYS: &[&str] = &[
    "policy.max_grant",
    "policy.allow_unlimited",
    "policy.require_reason",
    "policy.default_renew",
    "policy.max_renew",
    "policy.approval_timeout",
    "policy.allow_reveal",
    "policy.verify_max_per_hour",
    "approver.cli",
    "approver.cli_presence",
    "approver.cli_session",
    "approver.cli_session_idle",
    "approver.methods",
    "approver.gui_path",
    "approver.gui_allow_ld_env",
    "approver.macos_gui_requirement",
    "approver.hello_confirm",
    "mcp.max_exec_timeout",
    "quick_unlock.enabled",
    "quick_unlock.method",
    "quick_unlock.lifetime",
    "quick_unlock.max_pin_attempts",
    "lock.on_screen_lock",
    "lock.on_sleep",
    "lock.idle_lock",
    "send.allowed",
    "send.max_expiry",
    "send.max_access_count",
    "send.url_to_agent",
    "ssh_agent.enabled",
    "ssh_agent.socket",
    "ssh_agent.expose",
    "ssh_agent.keys",
    "ssh_agent.known_hosts",
    "ssh_exec.local_agent",
    "ssh_exec.refuse_in_run",
    "ssh_exec.inventory_account",
    "ssh_exec.forward_agent_hosts",
    "exec.shell",
    "vault_api.enabled",
    "vault_api.socket",
    "vault_api.tcp",
    "vault_api.token_ttl",
    "oidc.max_grant",
    "oidc.issuer",
    "credential_helpers.store",
    "credential_helpers.list",
    "credential_helpers.allow_http",
    "credential_helpers.docker",
    "credential_helpers.git",
    "limits.attachment_max_bytes",
    "relay.shared_max_grant",
    "relay.upstream",
    "relay.host",
    "relay.forward_dir",
    "relay.ssh_agent",
    "relay.vault_api",
    "relay.jobs_socket",
    "relay.jobs_vault_socket",
    "relay.jobs_socket_group",
    "relay.jobs_socket_mode",
    "review.rules",
    "review.llm.enabled",
    "review.llm.auto_deny",
    "review.llm.endpoint",
    "review.llm.api_key_file",
    "review.llm.proxy",
    "hub.gateway",
    "hub.desktop",
    "hub.approver",
    "hub.approver_group",
    "hub.approver_socket",
    "hub.notify",
    "ssh_forward.ssh_clients",
    "ssh_forward.link",
    "device_login_timeout",
    "daemon.restart_token_ttl",
    "inbox.account",
    "inbox.auto_grant",
    "inbox.existing_item_grant_expiry",
    "paths.state_dir",
    "paths.socket",
];

/// The guard key (`Weakening::key`) of a `config.toml` key such as `policy.max_grant_secs`, or
/// `None` if the setting is not guarded.
#[must_use]
pub fn guard_key_of(toml_key: &str) -> Option<&'static str> {
    let (head, last) = toml_key.rsplit_once('.').unwrap_or(("", toml_key));
    let last = last.strip_suffix("_secs").unwrap_or(last);
    let k = if head.is_empty() { last.to_owned() } else { format!("{head}.{last}") };
    GUARDED_KEYS.iter().copied().find(|g| *g == k)
}

/// A guarded value that the new configuration makes weaker than the accepted one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Weakening {
    /// Configuration key, e.g. `policy.allow_reveal` or `instance.home.url`.
    pub key: String,
    /// Accepted value (still in effect), human readable.
    pub accepted: String,
    /// Requested value (held), human readable.
    pub requested: String,
}

/// Instance facts a login depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceGuard {
    /// Server URL.
    pub url: String,
    /// Whether the server offers SSO.
    pub sso: bool,
}

/// Account facts that decide where and how a login goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountGuard {
    /// Instance the account logs in to.
    pub instance: InstanceId,
    /// Login email.
    pub email: String,
    /// Effective auth method.
    pub auth: AuthMethod,
    /// Allowed unlock methods.
    pub unlock: Vec<crate::config::UnlockMethod>,
    /// Per account override of `[quick_unlock] enabled`.
    pub quick_unlock: Option<bool>,
}

/// Normalized projection of every guarded setting (the content of `config-accepted.toml`).
///
/// Instances and accounts that were accepted once stay in the maps when they are removed from
/// the configuration: removing an instance and re-adding it with another URL must not bypass
/// the check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardedSettings {
    /// Snapshot format version.
    pub version: u32,
    /// `[policy]`.
    pub policy: Policy,
    /// `[approver]`.
    pub approver: ApproverConfig,
    /// `[mcp]`; snapshots written before it existed hold the defaults.
    pub mcp: McpConfig,
    /// `[quick_unlock]`.
    pub quick_unlock: QuickUnlockConfig,
    /// `[lock]`.
    pub lock: LockConfig,
    /// `[review] rules` (ADR 0037).
    pub review_rules: bool,
    /// `[review.llm]` (ADR 0037, R2).
    pub review_llm: crate::config::ReviewLlmConfig,
    /// `[send]`.
    pub send: SendConfig,
    /// `[ssh_agent]`.
    pub ssh_agent: SshAgentConfig,
    /// `[ssh_exec]` (ADR 0038); snapshots written before it existed hold the defaults.
    pub ssh_exec: SshExecConfig,
    /// `[exec]`; snapshots written before it existed hold the defaults.
    pub exec: ExecConfig,
    /// `[vault_api]`.
    pub vault_api: VaultApiConfig,
    /// `[oidc]` (ADR 0029).
    pub oidc: OidcConfig,
    /// `[credential_helpers]`.
    pub credential_helpers: CredentialHelpersConfig,
    /// `[limits]`.
    pub limits: LimitsConfig,
    /// `[relay]`, `None` normalized to the default section.
    pub relay: RelayConfig,
    /// `[hub]`, `None` normalized to the default (no gateways).
    pub hub: HubConfig,
    /// `[ssh_forward]`.
    pub ssh_forward: SshForwardConfig,
    /// Wait for a "login with device" approval, in seconds.
    pub device_login_timeout_secs: u64,
    /// `[daemon] restart_token_ttl` (ADR 0042).
    pub restart_token_ttl_secs: u64,
    /// `[inbox] account`.
    pub inbox_account: Option<AccountId>,
    /// `[inbox] auto_grant` (ADR 0032).
    pub inbox_auto_grant: AutoGrant,
    /// `[inbox] existing_item_grant_expiry` (ADR 0032).
    pub inbox_existing_expiry: String,
    /// `[paths]`.
    pub paths: Paths,
    /// Accepted instances by id.
    pub instances: BTreeMap<String, InstanceGuard>,
    /// Accepted accounts by id.
    pub accounts: BTreeMap<String, AccountGuard>,
}

impl Default for GuardedSettings {
    fn default() -> Self {
        Self::from_config(&Config::default())
    }
}

impl GuardedSettings {
    /// Projection of a configuration.
    #[must_use]
    pub fn from_config(c: &Config) -> Self {
        Self {
            version: SNAPSHOT_VERSION,
            policy: c.policy.clone(),
            approver: c.approver.clone(),
            mcp: c.mcp.clone(),
            quick_unlock: c.quick_unlock.clone(),
            lock: c.lock.clone(),
            review_rules: c.review.rules,
            review_llm: c.review.llm.clone(),
            send: c.send.clone(),
            ssh_agent: c.ssh_agent.clone(),
            ssh_exec: c.ssh_exec.clone(),
            exec: c.exec.clone(),
            vault_api: c.vault_api.clone(),
            oidc: c.oidc.clone(),
            credential_helpers: c.credential_helpers.clone(),
            limits: c.limits.clone(),
            relay: c.relay.clone().unwrap_or_default(),
            hub: c.hub.clone().unwrap_or_default(),
            ssh_forward: c.ssh_forward.clone(),
            device_login_timeout_secs: c.device_login_timeout_secs,
            restart_token_ttl_secs: c.daemon.restart_token_ttl_secs,
            inbox_account: c.inbox.account.clone(),
            inbox_auto_grant: c.inbox.auto_grant,
            inbox_existing_expiry: c.inbox.existing_item_grant_expiry.clone(),
            paths: c.paths.clone(),
            instances: c
                .instances
                .iter()
                .map(|i| (i.id.to_string(), InstanceGuard { url: i.url.clone(), sso: i.sso }))
                .collect(),
            accounts: c
                .accounts
                .iter()
                .map(|a| {
                    (
                        a.id.to_string(),
                        AccountGuard {
                            instance: a.instance.clone(),
                            email: a.email.clone(),
                            auth: c.auth_of(a),
                            unlock: a.unlock.clone(),
                            quick_unlock: a.quick_unlock,
                        },
                    )
                })
                .collect(),
        }
    }

    /// The snapshot after accepting `newer`: its values, plus the instances and accounts of
    /// `self` that `newer` does not mention (they stay known).
    #[must_use]
    pub fn merged_with(&self, newer: &Self) -> Self {
        let mut out = newer.clone();
        for (k, v) in &self.instances {
            out.instances.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for (k, v) in &self.accounts {
            out.accounts.entry(k.clone()).or_insert_with(|| v.clone());
        }
        out
    }

    /// The snapshot file content.
    ///
    /// # Errors
    ///
    /// Serialization failure.
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string(self).map_err(|e| e.to_string())
    }

    /// Parses a snapshot file.
    ///
    /// # Errors
    ///
    /// A snapshot that does not parse.
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let g: Self = toml::from_str(s).map_err(|e| e.to_string())?;
        if g.version == 0 || g.version > SNAPSHOT_VERSION {
            return Err(format!("unsupported snapshot version {}", g.version));
        }
        Ok(g)
    }
}

/// Hex SHA-256 of the configuration file bytes: identifies the content a pending change
/// belongs to. Clients compute it the same way over the file they wrote.
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

// ---- rendering ----

/// Renders a switch.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "passed to `hold` as a function of `&T`")]
fn show_bool(v: &bool) -> String {
    v.to_string()
}

/// Renders a duration.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "passed to `hold` as a function of `&T`")]
fn show_secs(v: &u64) -> String {
    format_secs(*v)
}

/// Renders a plain value.
fn show_num<T: ToString>(v: &T) -> String {
    v.to_string()
}

/// Renders an optional duration; unset means unlimited.
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn show_opt_secs(v: &Option<u64>) -> String {
    v.map_or_else(|| "unlimited".to_owned(), format_secs)
}

/// Renders an idle timeout; zero means disabled.
#[expect(clippy::trivially_copy_pass_by_ref, reason = "passed to `hold` as a function of `&T`")]
fn show_idle(v: &u64) -> String {
    if *v == 0 { "disabled".to_owned() } else { format_secs(*v) }
}

/// Renders a string setting.
#[expect(clippy::ptr_arg, reason = "passed to `hold::<String>` as a function of `&T`")]
fn show_str(v: &String) -> String {
    v.clone()
}

/// Renders a list setting.
fn show_list<T: std::fmt::Display>(v: &[T]) -> String {
    if v.is_empty() {
        "(none)".to_owned()
    } else {
        v.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    }
}

/// A proxy URL without its password.
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn show_proxy(v: &Option<String>) -> String {
    let Some(p) = v else {
        return "(none)".to_owned();
    };
    match url::Url::parse(p) {
        Ok(mut u) if u.password().is_some() => {
            let _ = u.set_password(Some("***"));
            u.to_string()
        }
        _ => p.clone(),
    }
}

/// Renders an optional path.
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn show_path(v: &Option<PathBuf>) -> String {
    v.as_ref().map_or_else(|| "(default)".to_owned(), |p| p.display().to_string())
}

/// Renders an optional value.
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn show_opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map_or_else(|| "(default)".to_owned(), ToString::to_string)
}

// ---- comparators (weaker = true) ----

/// `a` → `b` turns a protective switch off (`true` = protective).
#[must_use]
pub const fn cmp_protective_off(acc: &bool, req: &bool) -> bool {
    *acc && !*req
}

/// `a` → `b` turns a permissive switch on (`true` = permissive).
#[must_use]
pub const fn cmp_permissive_on(acc: &bool, req: &bool) -> bool {
    !*acc && *req
}

/// A larger value is weaker (limits, timeouts, lifetimes).
pub fn cmp_higher<T: PartialOrd>(acc: &T, req: &T) -> bool {
    req > acc
}

/// `None` = no limit; a larger limit or no limit is weaker.
#[must_use]
pub fn cmp_opt_higher(acc: &Option<u64>, req: &Option<u64>) -> bool {
    match (acc, req) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(a), Some(r)) => r > a,
    }
}

/// `0` = disabled (an idle lock that is off is the weakest).
#[must_use]
pub const fn cmp_idle_longer(acc: &u64, req: &u64) -> bool {
    match (*acc, *req) {
        (0, _) => false,
        (_, 0) => true,
        (a, r) => r > a,
    }
}

/// Any change.
pub fn cmp_changed<T: PartialEq>(acc: &T, req: &T) -> bool {
    acc != req
}

/// The requested list has an entry the accepted one lacks (it grants more).
pub fn cmp_gains<T: PartialEq>(acc: &[T], req: &[T]) -> bool {
    req.iter().any(|r| !acc.contains(r))
}

/// The requested list lacks an entry of the accepted one (it restricts less).
pub fn cmp_loses<T: PartialEq>(acc: &[T], req: &[T]) -> bool {
    acc.iter().any(|a| !req.contains(a))
}

/// Exposure ordered from the most to the least restrictive.
const fn expose_rank(e: SshExpose) -> u8 {
    match e {
        SshExpose::Granted => 0,
        SshExpose::List => 1,
        SshExpose::AllInScope => 2,
    }
}

/// List mode ordered from the most to the least restrictive.
const fn list_rank(e: HelperList) -> u8 {
    match e {
        HelperList::Empty => 0,
        HelperList::Granted => 1,
    }
}

/// Seconds of a validated duration string; an unparsable value counts as unlimited.
fn dur_secs(s: &str) -> u64 {
    parse_secs(s).unwrap_or(u64::MAX)
}

/// `[relay] shared_max_grant` in seconds (`once` = 0, unset = default, invalid = unlimited).
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn grant_secs(v: &Option<String>) -> u64 {
    match v.as_deref().map(str::trim) {
        None => crate::config::DEFAULT_SHARED_MAX_GRANT_SECS,
        Some("once") => 0,
        Some(t) => dur_secs(t),
    }
}

/// True if the requested issuers let in tokens the accepted ones did not: a new issuer name, or
/// an issuer whose URL, key set URL or identity template changed, that gained an audience or an
/// algorithm, or whose token age or skew grew.
fn issuers_gain(acc: &[OidcIssuerConfig], req: &[OidcIssuerConfig]) -> bool {
    req.iter().any(|r| {
        let Some(a) = acc.iter().find(|a| a.name == r.name) else {
            return true;
        };
        r.issuer != a.issuer
            || r.jwks_url != a.jwks_url
            || r.identity != a.identity
            || r.audiences.iter().any(|x| !a.audiences.contains(x))
            || r.allowed_algs.iter().any(|x| !a.allowed_algs.contains(x))
            || r.max_token_age_secs > a.max_token_age_secs
            || r.clock_skew_secs > a.clock_skew_secs
            || (a.jti_replay && !r.jti_replay)
    })
}

/// Renders issuer names and audiences.
fn show_issuers(v: &[OidcIssuerConfig]) -> String {
    if v.is_empty() {
        return "(none)".to_owned();
    }
    v.iter()
        .map(|i| {
            format!(
                "{} = {} (aud {}; alg {}; jwks {}; identity {})",
                i.name,
                i.issuer,
                i.audiences.join("|"),
                i.allowed_algs.join("|"),
                i.jwks_url.as_deref().unwrap_or("discovery"),
                i.identity.as_deref().unwrap_or("default"),
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Renders approver names and rights.
fn show_approvers(v: &[HubApprover]) -> String {
    if v.is_empty() {
        return "(none)".to_owned();
    }
    v.iter()
        .map(|a| {
            let fp = crate::hub::parse_ssh_ed25519(&a.pubkey)
                .map_or_else(|_| "invalid key".to_owned(), |k| crate::hub::ed25519_fingerprint(&k));
            format!("{} = {fp}{}", a.name, if a.can_unlock { " (can unlock)" } else { "" })
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Renders the hub notification settings.
#[expect(clippy::ref_option, reason = "passed to `hold` as a function of `&T`")]
fn show_notify(v: &Option<HubNotify>) -> String {
    match v {
        None => "(none)".to_owned(),
        Some(n) => {
            let mut parts = Vec::new();
            if let Some(u) = &n.ntfy_url {
                parts.push(format!("ntfy {u}"));
            }
            if let Some(u) = &n.webhook_url {
                parts.push(format!("webhook {u}"));
            }
            parts.push(format!("detail {:?}", n.detail).to_lowercase());
            parts.join(", ")
        }
    }
}

/// A requested approver list that adds an approver, swaps a key or raises `can_unlock`.
fn approvers_gain(acc: &[HubApprover], req: &[HubApprover]) -> bool {
    req.iter().any(|r| {
        !acc.iter()
            .any(|a| a.name == r.name && a.pubkey == r.pubkey && (a.can_unlock || !r.can_unlock))
    })
}

/// Renders the gateways and what they may do.
fn show_gateways(v: &[HubGateway]) -> String {
    use std::fmt::Write as _;
    if v.is_empty() {
        return "(none)".to_owned();
    }
    v.iter()
        .map(|g| {
            let mut t = format!("{} = {} ({}", g.name, g.ssh, g.trust);
            if !g.ssh_options.is_empty() {
                let _ = write!(t, ", options: {}", g.ssh_options.join(" "));
            }
            if let Some(d) = &g.forward_dir {
                let _ = write!(t, ", forward_dir: {d}");
            }
            t.push(')');
            t
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Keeps `acc` in `req` and records a weakening if `weaker(acc, req)`.
/// The endpoint URL string is this machine (see `ReviewLlmConfig::endpoint_is_loopback`).
fn loopback_url(endpoint: &str) -> bool {
    let c = crate::config::ReviewLlmConfig { endpoint: endpoint.to_owned(), ..Default::default() };
    c.endpoint_is_loopback()
}

/// Keeps `acc` in `req` and records a weakening if `weaker(acc, req)`.
fn hold<T: Clone>(
    out: &mut Vec<Weakening>,
    key: &str,
    acc: &T,
    req: &mut T,
    weaker: impl Fn(&T, &T) -> bool,
    show: impl Fn(&T) -> String,
) {
    if weaker(acc, req) {
        out.push(Weakening { key: key.to_owned(), accepted: show(acc), requested: show(req) });
        *req = acc.clone();
    }
}

/// Runs `new` through the accepted settings: returns the configuration to install (weaker
/// guarded values replaced by the accepted ones) and the held changes (empty = nothing held).
#[expect(clippy::many_single_char_names, reason = "short names for the configuration sections")]
#[expect(clippy::too_many_lines, reason = "one entry per guarded setting")]
pub fn guard(accepted: &GuardedSettings, new: &Config) -> (Config, Vec<Weakening>) {
    let mut c = new.clone();
    let a = accepted;
    let mut w = Vec::new();
    let out = &mut w;

    // policy
    let p = &mut c.policy;
    hold(
        out,
        "policy.max_grant",
        &a.policy.max_grant_secs,
        &mut p.max_grant_secs,
        cmp_opt_higher,
        show_opt_secs,
    );
    hold(
        out,
        "policy.allow_unlimited",
        &a.policy.allow_unlimited,
        &mut p.allow_unlimited,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "policy.require_reason",
        &a.policy.require_reason,
        &mut p.require_reason,
        cmp_protective_off,
        show_bool,
    );
    hold(
        out,
        "policy.default_renew",
        &a.policy.default_renew_secs,
        &mut p.default_renew_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "policy.max_renew",
        &a.policy.max_renew_secs,
        &mut p.max_renew_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "policy.approval_timeout",
        &a.policy.approval_timeout_secs,
        &mut p.approval_timeout_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "policy.allow_reveal",
        &a.policy.allow_reveal,
        &mut p.allow_reveal,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "policy.verify_max_per_hour",
        &a.policy.verify_max_per_hour,
        &mut p.verify_max_per_hour,
        cmp_higher,
        show_num,
    );

    // approver
    let ap = &mut c.approver;
    hold(out, "approver.cli", &a.approver.cli, &mut ap.cli, cmp_permissive_on, show_bool);
    hold(
        out,
        "approver.cli_presence",
        &a.approver.cli_presence,
        &mut ap.cli_presence,
        |a, r| *a == CliPresence::Required && *r == CliPresence::Off,
        |v| match v {
            CliPresence::Required => "required".to_owned(),
            CliPresence::Off => "off".to_owned(),
        },
    );
    hold(
        out,
        "approver.cli_session",
        &a.approver.cli_session,
        &mut ap.cli_session,
        |a, r| dur_secs(r) > dur_secs(a),
        show_str,
    );
    hold(
        out,
        "approver.cli_session_idle",
        &a.approver.cli_session_idle,
        &mut ap.cli_session_idle,
        |a, r| dur_secs(r) > dur_secs(a),
        show_str,
    );
    hold(
        out,
        "mcp.max_exec_timeout",
        &a.mcp.max_exec_timeout,
        &mut c.mcp.max_exec_timeout,
        |a, r| dur_secs(r) > dur_secs(a),
        show_str,
    );
    // a held maximum can end up below the requested default: the default follows it
    if dur_secs(&c.mcp.default_exec_timeout) > dur_secs(&c.mcp.max_exec_timeout) {
        c.mcp.default_exec_timeout.clone_from(&c.mcp.max_exec_timeout);
    }
    hold(
        out,
        "approver.methods",
        &a.approver.methods,
        &mut ap.methods,
        |a, r| cmp_gains(a, r),
        |v| show_list(&v.iter().map(|m| m.as_str()).collect::<Vec<_>>()),
    );
    hold(out, "approver.gui_path", &a.approver.gui_path, &mut ap.gui_path, cmp_changed, show_path);
    hold(
        out,
        "approver.gui_allow_ld_env",
        &a.approver.gui_allow_ld_env,
        &mut ap.gui_allow_ld_env,
        cmp_permissive_on,
        show_bool,
    );

    hold(
        out,
        "approver.macos_gui_requirement",
        &a.approver.macos_gui_requirement,
        &mut ap.macos_gui_requirement,
        cmp_changed,
        show_opt,
    );

    hold(
        out,
        "approver.hello_confirm",
        &a.approver.hello_confirm,
        &mut ap.hello_confirm,
        // lower is weaker: true > "auto" > false
        |acc, req| req < acc,
        |v| v.as_str().to_owned(),
    );

    // quick unlock
    let q = &mut c.quick_unlock;
    hold(
        out,
        "quick_unlock.enabled",
        &a.quick_unlock.enabled,
        &mut q.enabled,
        cmp_permissive_on,
        show_bool,
    );
    hold(out, "quick_unlock.method", &a.quick_unlock.method, &mut q.method, cmp_changed, |m| {
        m.as_str().to_owned()
    });
    hold(
        out,
        "quick_unlock.lifetime",
        &a.quick_unlock.lifetime_secs,
        &mut q.lifetime_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "quick_unlock.max_pin_attempts",
        &a.quick_unlock.max_pin_attempts,
        &mut q.max_pin_attempts,
        cmp_higher,
        show_num,
    );

    // lock
    let l = &mut c.lock;
    hold(
        out,
        "lock.on_screen_lock",
        &a.lock.on_screen_lock,
        &mut l.on_screen_lock,
        cmp_protective_off,
        show_bool,
    );
    hold(out, "lock.on_sleep", &a.lock.on_sleep, &mut l.on_sleep, cmp_protective_off, show_bool);
    hold(
        out,
        "lock.idle_lock",
        &a.lock.idle_lock_secs,
        &mut l.idle_lock_secs,
        cmp_idle_longer,
        show_idle,
    );

    // advisory request review (ADR 0037): turning the rules off hides findings
    hold(out, "review.rules", &a.review_rules, &mut c.review.rules, cmp_protective_off, show_bool);
    // local model review (ADR 0037, R2): switching it off or the auto-deny down hides protection;
    // a new endpoint, key file or proxy sends the request metadata somewhere else. A change
    // of those is held whenever the new value leaves the machine (non-loopback endpoint, any
    // proxy, any key file), whether or not the review is on (a two-step edit must not slip
    // through), and always while the review is on. Turning the review on is held when the
    // resulting configuration leaves the machine.
    let llm_on = a.review_llm.enabled;
    let llm_moves = c.review.llm.enabled
        && (!c.review.llm.endpoint_is_loopback() || c.review.llm.proxy.is_some());
    let always = llm_on || llm_moves;
    let (acc_l, new_l) = (&a.review_llm, &c.review.llm);
    let endpoint_held =
        acc_l.endpoint != new_l.endpoint && (always || !loopback_url(&new_l.endpoint));
    let key_held =
        acc_l.api_key_file != new_l.api_key_file && (always || new_l.api_key_file.is_some());
    let proxy_held = acc_l.proxy != new_l.proxy && (always || new_l.proxy.is_some());
    // what the configuration looks like after the holds below
    let leaves_machine = {
        let endpoint = if endpoint_held { &acc_l.endpoint } else { &new_l.endpoint };
        let key = if key_held { &acc_l.api_key_file } else { &new_l.api_key_file };
        let proxy = if proxy_held { &acc_l.proxy } else { &new_l.proxy };
        !loopback_url(endpoint) || proxy.is_some() || key.is_some()
    };
    hold(
        out,
        "review.llm.enabled",
        &a.review_llm.enabled,
        &mut c.review.llm.enabled,
        |a, r| cmp_protective_off(a, r) || (!*a && *r && leaves_machine),
        show_bool,
    );
    hold(
        out,
        "review.llm.auto_deny",
        &a.review_llm.auto_deny,
        &mut c.review.llm.auto_deny,
        |a, r| {
            *a == crate::config::ReviewAutoDeny::High && *r == crate::config::ReviewAutoDeny::Off
        },
        |v| format!("{v:?}").to_lowercase(),
    );
    hold(
        out,
        "review.llm.endpoint",
        &a.review_llm.endpoint,
        &mut c.review.llm.endpoint,
        |_, _| endpoint_held,
        show_str,
    );
    hold(
        out,
        "review.llm.api_key_file",
        &a.review_llm.api_key_file,
        &mut c.review.llm.api_key_file,
        |_, _| key_held,
        show_path,
    );
    hold(
        out,
        "review.llm.proxy",
        &a.review_llm.proxy,
        &mut c.review.llm.proxy,
        |_, _| proxy_held,
        show_proxy,
    );

    // send
    let s = &mut c.send;
    hold(out, "send.allowed", &a.send.allowed, &mut s.allowed, cmp_permissive_on, show_bool);
    hold(
        out,
        "send.max_expiry",
        &a.send.max_expiry_secs,
        &mut s.max_expiry_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "send.max_access_count",
        &a.send.max_access_count,
        &mut s.max_access_count,
        cmp_higher,
        show_num,
    );
    hold(
        out,
        "send.url_to_agent",
        &a.send.url_to_agent,
        &mut s.url_to_agent,
        cmp_permissive_on,
        show_bool,
    );

    // ssh-agent
    let sa = &mut c.ssh_agent;
    hold(
        out,
        "ssh_agent.enabled",
        &a.ssh_agent.enabled,
        &mut sa.enabled,
        cmp_permissive_on,
        show_bool,
    );
    hold(out, "ssh_agent.socket", &a.ssh_agent.socket, &mut sa.socket, cmp_changed, show_path);
    hold(
        out,
        "ssh_agent.expose",
        &a.ssh_agent.expose,
        &mut sa.expose,
        |a, r| expose_rank(*r) > expose_rank(*a),
        |e| e.as_str().to_owned(),
    );
    hold(
        out,
        "ssh_agent.keys",
        &a.ssh_agent.keys,
        &mut sa.keys,
        |a, r| cmp_gains(a, r),
        |v| show_list(v),
    );
    hold(
        out,
        "ssh_agent.known_hosts",
        &a.ssh_agent.known_hosts,
        &mut sa.known_hosts,
        |a, r| cmp_gains(a, r),
        |v| show_list(&v.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()),
    );

    // ssh_exec (ADR 0038): the local agent fallback on and the run_with_secrets refusal off are
    // weaker
    hold(
        out,
        "ssh_exec.local_agent",
        &a.ssh_exec.local_agent,
        &mut c.ssh_exec.local_agent,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "ssh_exec.refuse_in_run",
        &a.ssh_exec.refuse_in_run,
        &mut c.ssh_exec.refuse_in_run,
        cmp_protective_off,
        show_bool,
    );
    // moving the host inventory to another account makes every host a first contact again and
    // hands the host keys to that account: a change is held
    hold(
        out,
        "ssh_exec.inventory_account",
        &a.ssh_exec.inventory_account,
        &mut c.ssh_exec.inventory_account,
        cmp_changed,
        show_opt,
    );

    // the forward_agent allowlist: empty means every host, so emptying it or adding a glob the
    // accepted list lacks is weaker
    hold(
        out,
        "ssh_exec.forward_agent_hosts",
        &a.ssh_exec.forward_agent_hosts,
        &mut c.ssh_exec.forward_agent_hosts,
        |a, r| !a.is_empty() && (r.is_empty() || cmp_gains(a, r)),
        |v| show_list(v),
    );

    // the shell receives the secrets of a run: another program path is held (the named shells
    // are resolved from administrator-owned locations only)
    hold(
        out,
        "exec.shell",
        &a.exec.shell,
        &mut c.exec.shell,
        |a, r| a != r && ExecConfig::is_shell_path(r),
        std::clone::Clone::clone,
    );

    // vault api: enabling it, adding a TCP listener or a longer token lifetime is weaker
    let va = &mut c.vault_api;
    hold(
        out,
        "vault_api.enabled",
        &a.vault_api.enabled,
        &mut va.enabled,
        cmp_permissive_on,
        show_bool,
    );
    hold(out, "vault_api.socket", &a.vault_api.socket, &mut va.socket, cmp_changed, show_path);
    hold(
        out,
        "vault_api.tcp",
        &a.vault_api.tcp,
        &mut va.tcp,
        |a, r| r.is_some() && a != r,
        show_opt,
    );
    hold(
        out,
        "vault_api.token_ttl",
        &a.vault_api.token_ttl_secs,
        &mut va.token_ttl_secs,
        cmp_higher,
        show_secs,
    );

    // oidc workload identity (ADR 0029): a longer grant limit, a new issuer, and any change that
    // lets more tokens in (another URL or key set, more audiences or algorithms, a longer
    // token age or skew, another identity template) is weaker; removing an issuer or
    // tightening one applies at once
    hold(
        out,
        "oidc.max_grant",
        &a.oidc.max_grant_secs,
        &mut c.oidc.max_grant_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "oidc.issuer",
        &a.oidc.issuers,
        &mut c.oidc.issuers,
        |a, r| issuers_gain(a, r),
        |v| show_issuers(v),
    );

    // credential helpers
    let ch = &mut c.credential_helpers;
    let ach = &a.credential_helpers;
    hold(
        out,
        "credential_helpers.store",
        &ach.store,
        &mut ch.store,
        |a, r| *a == HelperStore::Refuse && *r == HelperStore::Inbox,
        |v| format!("{v:?}").to_lowercase(),
    );
    hold(
        out,
        "credential_helpers.list",
        &ach.list,
        &mut ch.list,
        |a, r| list_rank(*r) > list_rank(*a),
        |v| format!("{v:?}").to_lowercase(),
    );
    hold(
        out,
        "credential_helpers.allow_http",
        &ach.allow_http,
        &mut ch.allow_http,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "credential_helpers.docker",
        &ach.docker,
        &mut ch.docker,
        |a, r| cmp_gains(a, r),
        |v| show_list(&v.iter().map(|e| e.server.clone()).collect::<Vec<_>>()),
    );
    hold(
        out,
        "credential_helpers.git",
        &ach.git,
        &mut ch.git,
        |a, r| cmp_gains(a, r),
        |v| show_list(&v.iter().map(|e| e.host.clone()).collect::<Vec<_>>()),
    );

    // limits
    hold(
        out,
        "limits.attachment_max_bytes",
        &a.limits.attachment_max_bytes,
        &mut c.limits.attachment_max_bytes,
        cmp_higher,
        show_num,
    );

    // relay (normalized: no section = default section)
    let mut rel = c.relay.clone().unwrap_or_default();
    hold(
        out,
        "relay.shared_max_grant",
        &a.relay.shared_max_grant,
        &mut rel.shared_max_grant,
        |a, r| grant_secs(r) > grant_secs(a),
        |v| match grant_secs(v) {
            0 => "once".to_owned(),
            s => format_secs(s),
        },
    );
    hold(out, "relay.upstream", &a.relay.upstream, &mut rel.upstream, cmp_changed, show_path);
    hold(out, "relay.host", &a.relay.host, &mut rel.host, cmp_changed, show_opt);
    hold(
        out,
        "relay.forward_dir",
        &a.relay.forward_dir,
        &mut rel.forward_dir,
        cmp_changed,
        show_path,
    );
    hold(
        out,
        "relay.ssh_agent",
        &a.relay.ssh_agent,
        &mut rel.ssh_agent,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "relay.vault_api",
        &a.relay.vault_api,
        &mut rel.vault_api,
        cmp_permissive_on,
        show_bool,
    );
    hold(
        out,
        "relay.jobs_socket",
        &a.relay.jobs_socket,
        &mut rel.jobs_socket,
        cmp_changed,
        show_path,
    );
    hold(
        out,
        "relay.jobs_vault_socket",
        &a.relay.jobs_vault_socket,
        &mut rel.jobs_vault_socket,
        cmp_changed,
        show_path,
    );
    hold(
        out,
        "relay.jobs_socket_group",
        &a.relay.jobs_socket_group,
        &mut rel.jobs_socket_group,
        cmp_changed,
        show_opt,
    );
    hold(
        out,
        "relay.jobs_socket_mode",
        &a.relay.jobs_socket_mode,
        &mut rel.jobs_socket_mode,
        cmp_changed,
        show_opt,
    );
    if c.relay.is_some() || rel != RelayConfig::default() {
        c.relay = Some(rel);
    }

    // hub: every entry the accepted configuration lacks is a new outbound connection to a host
    // (a new gateway, another destination or option, a changed trust level) and is held
    let mut hub = c.hub.clone().unwrap_or_default();
    hold(
        out,
        "hub.gateway",
        &a.hub.gateways,
        &mut hub.gateways,
        |a, r| cmp_gains(a, r),
        |v| show_gateways(v),
    );
    // desktop mode (ADR 0036): true -> false makes the daemon headless (no screen-lock locking)
    hold(
        out,
        "hub.desktop",
        &a.hub.desktop,
        &mut hub.desktop,
        |a, r| *a && !*r,
        std::string::ToString::to_string,
    );
    // remote approvers (ADR 0028): a new approver, another key or `can_unlock` is a new way to
    // approve; removing one applies at once
    hold(
        out,
        "hub.approver",
        &a.hub.approvers,
        &mut hub.approvers,
        |a, r| approvers_gain(a, r),
        |v| show_approvers(v),
    );
    hold(
        out,
        "hub.approver_group",
        &a.hub.approver_group,
        &mut hub.approver_group,
        |a, r| r.is_some() && a != r,
        show_opt,
    );
    hold(
        out,
        "hub.approver_socket",
        &a.hub.approver_socket,
        &mut hub.approver_socket,
        |a, r| r.is_some() && a != r,
        show_path,
    );
    // notifications: a new or changed destination sends metadata elsewhere
    hold(
        out,
        "hub.notify",
        &a.hub.notify,
        &mut hub.notify,
        |a, r| r.is_some() && a != r,
        show_notify,
    );
    if c.hub.is_some() || hub != HubConfig::default() {
        c.hub = Some(hub);
    }

    // ssh forward: fewer ssh clients = fewer connections need the relay hello
    hold(
        out,
        "ssh_forward.ssh_clients",
        &a.ssh_forward.ssh_clients,
        &mut c.ssh_forward.ssh_clients,
        |a, r| cmp_loses(a, r),
        |v| show_list(v),
    );
    // stdio links are held by the daemon: a remote host reaches it without an open session
    hold(
        out,
        "ssh_forward.link",
        &a.ssh_forward.link,
        &mut c.ssh_forward.link,
        |a, r| *a == LinkMode::Forward && *r == LinkMode::Stdio,
        |v| match v {
            LinkMode::Forward => "forward".to_owned(),
            LinkMode::Stdio => "stdio".to_owned(),
        },
    );

    hold(
        out,
        "device_login_timeout",
        &a.device_login_timeout_secs,
        &mut c.device_login_timeout_secs,
        cmp_higher,
        show_secs,
    );
    hold(
        out,
        "daemon.restart_token_ttl",
        &a.restart_token_ttl_secs,
        &mut c.daemon.restart_token_ttl_secs,
        cmp_higher,
        show_secs,
    );
    hold(out, "inbox.account", &a.inbox_account, &mut c.inbox.account, cmp_changed, show_opt);
    hold(
        out,
        "inbox.auto_grant",
        &a.inbox_auto_grant,
        &mut c.inbox.auto_grant,
        |a, r| r.rank() > a.rank(),
        std::string::ToString::to_string,
    );
    hold(
        out,
        "inbox.existing_item_grant_expiry",
        &a.inbox_existing_expiry,
        &mut c.inbox.existing_item_grant_expiry,
        |a, r| dur_secs(r) > dur_secs(a),
        show_str,
    );
    hold(
        out,
        "paths.state_dir",
        &a.paths.state_dir,
        &mut c.paths.state_dir,
        cmp_changed,
        show_path,
    );
    hold(out, "paths.socket", &a.paths.socket, &mut c.paths.socket, cmp_changed, show_path);

    guard_instances(a, &mut c, out);
    guard_accounts(a, &mut c, out);
    (c, w)
}

/// Holds weaker changes to instances.
fn guard_instances(a: &GuardedSettings, c: &mut Config, out: &mut Vec<Weakening>) {
    for i in &mut c.instances {
        let Some(acc) = a.instances.get(i.id.as_str()) else {
            continue;
        };
        let id = i.id.to_string();
        hold(out, &format!("instance.{id}.url"), &acc.url, &mut i.url, cmp_changed, show_str);
        hold(out, &format!("instance.{id}.sso"), &acc.sso, &mut i.sso, cmp_changed, show_bool);
    }
}

/// Holds weaker changes to accounts.
fn guard_accounts(a: &GuardedSettings, c: &mut Config, out: &mut Vec<Weakening>) {
    // Resolve the effective auth before anything changes (needs the instances as requested).
    let resolved: Vec<AuthMethod> = c.accounts.iter().map(|x| c.auth_of(x)).collect();
    let global_quick = c.quick_unlock.enabled;
    let acc_global_quick = a.quick_unlock.enabled;
    let mut unusable = Vec::new();
    for (acct, requested_auth) in c.accounts.iter_mut().zip(resolved) {
        let Some(acc) = a.accounts.get(acct.id.as_str()) else {
            continue;
        };
        let id = acct.id.to_string();
        hold(
            out,
            &format!("account.{id}.instance"),
            &acc.instance,
            &mut acct.instance,
            cmp_changed,
            std::string::ToString::to_string,
        );
        hold(
            out,
            &format!("account.{id}.email"),
            &acc.email,
            &mut acct.email,
            cmp_changed,
            show_str,
        );
        let mut auth = requested_auth;
        let before = auth;
        hold(out, &format!("account.{id}.auth"), &acc.auth, &mut auth, cmp_changed, |v| {
            auth_name(*v).to_owned()
        });
        if auth != before {
            acct.auth = Some(auth);
        }
        hold(
            out,
            &format!("account.{id}.unlock"),
            &acc.unlock,
            &mut acct.unlock,
            |a, r| cmp_gains(a, r),
            |v| show_list(&v.iter().map(|m| format!("{m:?}").to_lowercase()).collect::<Vec<_>>()),
        );
        let req_q = acct.quick_unlock.unwrap_or(global_quick);
        let acc_q = acc.quick_unlock.unwrap_or(acc_global_quick);
        if req_q && !acc_q {
            out.push(Weakening {
                key: format!("account.{id}.quick_unlock"),
                accepted: "false".to_owned(),
                requested: "true".to_owned(),
            });
            acct.quick_unlock = Some(false);
        }
    }
    // An account whose accepted instance is gone or whose auth no longer fits its instance
    // cannot be installed; it stays unavailable until the change is confirmed.
    for acct in &c.accounts {
        let Some(inst) = c.instance(&acct.instance) else {
            unusable.push(acct.id.clone());
            continue;
        };
        if c.auth_of(acct) == AuthMethod::Sso && !inst.sso {
            unusable.push(acct.id.clone());
        }
    }
    c.accounts.retain(|x| !unusable.contains(&x.id));
    if let Some(ia) = &c.inbox.account
        && !c.accounts.iter().any(|x| &x.id == ia)
    {
        c.inbox.account = None;
    }
    if let Some(ia) = &c.ssh_exec.inventory_account
        && !c.accounts.iter().any(|x| &x.id == ia)
    {
        c.ssh_exec.inventory_account = None;
    }
}

/// The name of an unlock method in `config.toml`.
const fn auth_name(a: AuthMethod) -> &'static str {
    match a {
        AuthMethod::Sso => "sso",
        AuthMethod::Password => "password",
        AuthMethod::ApiKey => "api_key",
    }
}

#[cfg(test)]
#[expect(clippy::assert_is_empty, reason = "emptiness is what these tests state")]
mod tests {
    use super::*;

    fn cfg(s: &str) -> Config {
        Config::from_toml_str(&crate::host_toml(s)).unwrap()
    }

    fn keys(w: &[Weakening]) -> Vec<&str> {
        w.iter().map(|x| x.key.as_str()).collect()
    }

    fn acc(s: &str) -> GuardedSettings {
        GuardedSettings::from_config(&cfg(s))
    }

    const ISSUER: &str = "[[oidc.issuer]]\nname = \"gitlab\"\nissuer = \"https://gitlab.example\"\naudiences = [\"sesa\"]\n";

    #[test]
    #[expect(clippy::nonminimal_bool, reason = "spells out the platform default")]
    fn a_missing_approver_cli_key_follows_the_platform_default() {
        let unset = cfg("");
        assert_eq!(unset.approver.cli, !cfg!(windows));
        // no spurious diff between a file without the key and its accepted snapshot
        let (e, w) = guard(&acc(""), &unset);
        assert!(w.is_empty() && e.approver.cli == !cfg!(windows));
        // switching it on is a weakening, held where the default is off
        let (e, w) = guard(&acc(""), &cfg("[approver]\ncli = true\n"));
        assert_eq!(w.is_empty(), !cfg!(windows));
        assert_eq!(e.approver.cli, !cfg!(windows));
    }

    #[test]
    fn oidc_issuers_gain_is_held() {
        let base = acc(ISSUER);
        // unchanged and removed: not held
        assert!(!issuers_gain(&base.oidc.issuers, &base.oidc.issuers));
        assert!(!issuers_gain(&base.oidc.issuers, &[]));
        // a new issuer, another audience, a longer age, a changed jwks url: held
        for extra in [
            "[[oidc.issuer]]\nname = \"x\"\nissuer = \"https://x.example\"\naudiences = [\"a\"]\n",
            "audiences2",
        ] {
            let cfg2 = if extra == "audiences2" {
                ISSUER.replace("[\"sesa\"]", "[\"sesa\", \"more\"]")
            } else {
                format!("{ISSUER}{extra}")
            };
            assert!(issuers_gain(&base.oidc.issuers, &acc(&cfg2).oidc.issuers), "{cfg2}");
        }
        let longer = format!("{ISSUER}max_token_age = \"12h\"\n");
        assert!(issuers_gain(&base.oidc.issuers, &acc(&longer).oidc.issuers));
        let url = format!("{ISSUER}jwks_url = \"https://evil.example/jwks\"\n");
        assert!(issuers_gain(&base.oidc.issuers, &acc(&url).oidc.issuers));
        // the workload grant limit is guarded like other limits
        let a = acc("[oidc]\nmax_grant = \"1d\"\n");
        let b = acc("[oidc]\nmax_grant = \"7d\"\n");
        assert!(a.oidc.max_grant_secs < b.oidc.max_grant_secs);
    }

    #[test]
    fn comparators() {
        assert!(cmp_permissive_on(&false, &true));
        assert!(!cmp_permissive_on(&true, &true));
        assert!(!cmp_permissive_on(&true, &false));
        assert!(cmp_protective_off(&true, &false));
        assert!(!cmp_protective_off(&false, &true));
        assert!(!cmp_protective_off(&true, &true));
        assert!(cmp_higher(&5, &6));
        assert!(!cmp_higher(&5, &5));
        assert!(!cmp_higher(&5, &4));
        assert!(cmp_opt_higher(&Some(10), &None));
        assert!(cmp_opt_higher(&Some(10), &Some(11)));
        assert!(!cmp_opt_higher(&Some(10), &Some(10)));
        assert!(!cmp_opt_higher(&Some(10), &Some(9)));
        assert!(!cmp_opt_higher(&None, &Some(9)));
        assert!(!cmp_opt_higher(&None, &None));
        // idle lock: 0 = disabled = weakest
        assert!(cmp_idle_longer(&60, &0));
        assert!(cmp_idle_longer(&60, &61));
        assert!(!cmp_idle_longer(&60, &60));
        assert!(!cmp_idle_longer(&60, &30));
        assert!(!cmp_idle_longer(&0, &30));
        assert!(!cmp_idle_longer(&0, &0));
        assert!(cmp_gains(&[1, 2], &[1, 3]));
        assert!(!cmp_gains(&[1, 2], &[1]));
        assert!(!cmp_gains(&[1, 2], &[2, 1]));
        assert!(cmp_loses(&["ssh"], &[]));
        assert!(!cmp_loses(&["ssh"], &["ssh", "autossh"]));
        assert!(cmp_changed(&1, &2));
        assert!(!cmp_changed(&1, &1));
    }

    /// `GUARDED_KEYS` lists exactly the global keys that `guard` checks (the `hold(out, "key", ...)`
    /// calls of this file), so a new guarded setting cannot be forgotten in the settings editors.
    #[test]
    fn a_longer_restart_token_ttl_is_held() {
        let load = |t: &str| {
            Config::from_toml_str(&format!("[daemon]\nrestart_token_ttl = \"{t}\"\n")).unwrap()
        };
        let off = load("0");
        assert_eq!(off.daemon.restart_token_ttl_secs, 0);
        assert!(Config::from_toml_str("[daemon]\nrestart_token_ttl = \"2h\"\n").is_err());
        let accepted = GuardedSettings::from_config(&off);
        let (effective, held) = guard(&accepted, &load("15m"));
        assert_eq!(held[0].key, "daemon.restart_token_ttl");
        assert_eq!(effective.daemon.restart_token_ttl_secs, 0);
        let accepted = GuardedSettings::from_config(&Config::default());
        assert!(guard(&accepted, &off).1.is_empty());
    }

    #[test]
    fn guarded_keys_match_the_guard() {
        let src = include_str!("config_guard.rs");
        // the calls are found on one line or wrapped, however rustfmt breaks them; comments do not count
        let code: Vec<&str> = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        let code = code.join("\n");
        let mut used: Vec<&str> = Vec::new();
        for call in code.split("hold(").skip(1) {
            let Some(args) = call.trim_start().strip_prefix("out,") else { continue };
            let Some(rest) = args.trim_start().strip_prefix('"') else { continue };
            if let Some((key, _)) = rest.split_once("\",") {
                used.push(key);
            }
        }
        // instance and account keys are built with `format!` and not listed
        used.sort_unstable();
        let mut listed: Vec<&str> = GUARDED_KEYS.to_vec();
        listed.sort_unstable();
        assert_eq!(used, listed);
        assert_eq!(guard_key_of("policy.max_grant_secs"), Some("policy.max_grant"));
        assert_eq!(guard_key_of("policy.allow_reveal"), Some("policy.allow_reveal"));
        assert_eq!(guard_key_of("device_login_timeout_secs"), Some("device_login_timeout"));
        assert_eq!(guard_key_of("lock.idle_lock_secs"), Some("lock.idle_lock"));
        assert_eq!(guard_key_of("quick_unlock.lifetime_secs"), Some("quick_unlock.lifetime"));
        assert_eq!(guard_key_of("autostart_daemon"), None);
    }

    #[test]
    fn equal_config_holds_nothing() {
        let c = cfg("[policy]\nallow_reveal = true\nmax_grant_secs = 3600\n");
        let (e, w) = guard(&GuardedSettings::from_config(&c), &c);
        assert!(w.is_empty());
        assert_eq!(e, c);
    }

    #[test]
    fn policy_weakening_is_held_and_reverted() {
        let a = acc(
            "[policy]\nmax_grant_secs = 3600\nallow_unlimited = false\nrequire_reason = true\nmax_renew_secs = 86400\napproval_timeout_secs = 60\nverify_max_per_hour = 5\n",
        );
        let new = cfg(
            "[policy]\nmax_grant_secs = 7200\nallow_unlimited = true\nrequire_reason = false\nmax_renew_secs = 172800\napproval_timeout_secs = 600\nallow_reveal = true\nverify_max_per_hour = 50\n",
        );
        let (e, w) = guard(&a, &new);
        let k = keys(&w);
        for key in [
            "policy.max_grant",
            "policy.allow_unlimited",
            "policy.require_reason",
            "policy.max_renew",
            "policy.approval_timeout",
            "policy.allow_reveal",
            "policy.verify_max_per_hour",
        ] {
            assert!(k.contains(&key), "{key} not held: {k:?}");
        }
        assert_eq!(e.policy.max_grant_secs, Some(3600));
        assert!(!e.policy.allow_unlimited);
        assert!(e.policy.require_reason);
        assert!(!e.policy.allow_reveal);
        assert_eq!(e.policy.verify_max_per_hour, 5);
        assert_eq!(e.policy.approval_timeout_secs, 60);
    }

    #[test]
    fn max_grant_none_is_weakest() {
        let a = acc("[policy]\nmax_grant_secs = 3600\n");
        let (e, w) = guard(&a, &cfg(""));
        assert_eq!(keys(&w), ["policy.max_grant"]);
        assert_eq!(w[0].requested, "unlimited");
        assert_eq!(w[0].accepted, "1h");
        assert_eq!(e.policy.max_grant_secs, Some(3600));
    }

    #[test]
    fn inbox_auto_grant_loosening_is_held_tightening_applies() {
        // off -> until_placed -> unlimited is held, step by step and in one go
        let off = acc("[inbox]\nauto_grant = \"off\"\n");
        for to in ["until_placed", "unlimited"] {
            let new = cfg(&format!("[inbox]\nauto_grant = \"{to}\"\n"));
            let (e, w) = guard(&off, &new);
            assert_eq!(keys(&w), ["inbox.auto_grant"], "{to}");
            assert_eq!(w[0].accepted, "off");
            assert_eq!(w[0].requested, to);
            assert_eq!(e.inbox.auto_grant, AutoGrant::Off);
        }
        let until = acc("[inbox]\nauto_grant = \"until_placed\"\n");
        let (_, w) = guard(&until, &cfg("[inbox]\nauto_grant = \"unlimited\"\n"));
        assert_eq!(keys(&w), ["inbox.auto_grant"]);
        // tightening applies at once; the default (unlimited) is the loosest
        let unl = GuardedSettings::default();
        for to in ["until_placed", "off"] {
            let new = cfg(&format!("[inbox]\nauto_grant = \"{to}\"\n"));
            let (e, w) = guard(&unl, &new);
            assert!(w.is_empty(), "{to}: {w:?}");
            assert_eq!(e, new);
        }
        let (_, w) = guard(&until, &cfg("[inbox]\nauto_grant = \"off\"\n"));
        assert!(w.is_empty());
    }

    #[test]
    fn inbox_existing_expiry_longer_is_held() {
        let a = acc("[inbox]\nexisting_item_grant_expiry = \"1h\"\n");
        let (e, w) = guard(&a, &cfg("[inbox]\nexisting_item_grant_expiry = \"7d\"\n"));
        assert_eq!(keys(&w), ["inbox.existing_item_grant_expiry"]);
        assert_eq!(e.inbox.existing_item_grant_expiry, "1h");
        let (e, w) = guard(&a, &cfg("[inbox]\nexisting_item_grant_expiry = \"10m\"\n"));
        assert!(w.is_empty());
        assert_eq!(e.inbox.existing_item_grant_expiry, "10m");
        assert_eq!(guard_key_of("inbox.auto_grant"), Some("inbox.auto_grant"));
    }

    #[test]
    fn stricter_applies_immediately() {
        let a = acc(
            "[policy]\nallow_reveal = true\nmax_grant_secs = 7200\n[approver]\ncli_presence = \"off\"\n[lock]\non_sleep = false\n",
        );
        let new = cfg("[policy]\nallow_reveal = false\nmax_grant_secs = 600\n");
        let (e, w) = guard(&a, &new);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(e, new);
    }

    #[test]
    fn hello_confirm_stricter_applies_and_weaker_is_held() {
        use crate::config::HelloConfirm;
        let set = |v: &str| format!("[approver]\nhello_confirm = {v}\n");
        let value = |v: &str| cfg(&set(v)).approver.hello_confirm;
        assert_eq!(cfg("").approver.hello_confirm, HelloConfirm::Auto);
        // booleans stay valid, and their names as strings
        assert_eq!(value("true"), HelloConfirm::On);
        assert_eq!(value("\"true\""), HelloConfirm::On);
        assert_eq!(value("\"auto\""), HelloConfirm::Auto);
        assert_eq!(value("false"), HelloConfirm::Off);
        assert!(Config::from_toml_str(&set("\"yes\"")).is_err());

        let (e, w) = guard(&GuardedSettings::default(), &cfg(&set("true")));
        assert!(w.is_empty() && e.approver.hello_confirm == HelloConfirm::On);
        for (from, to) in [("true", "\"auto\""), ("true", "false"), ("\"auto\"", "false")] {
            let (e, w) = guard(&acc(&set(from)), &cfg(&set(to)));
            assert_eq!(keys(&w), ["approver.hello_confirm"], "{from} -> {to}");
            assert_eq!(e.approver.hello_confirm, value(from), "held");
        }
        // the accepted snapshot keeps the value
        let a = acc(&set("\"auto\""));
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<GuardedSettings>(&json).unwrap(), a);
    }

    #[test]
    fn approver_fields() {
        let a = GuardedSettings::default();
        let new = cfg(
            "[approver]\ncli_presence = \"off\"\ncli_session = \"1h\"\ncli_session_idle = \"30m\"\ngui_path = \"/tmp/x\"\ngui_allow_ld_env = true\nmacos_gui_requirement = \"anchor apple\"\nmethods = [\"pin\", \"password\", \"polkit\", \"fprint\"]\n",
        );
        let (e, w) = guard(&a, &new);
        assert_eq!(
            keys(&w),
            [
                "approver.cli_presence",
                "approver.cli_session",
                "approver.cli_session_idle",
                "approver.gui_path",
                "approver.gui_allow_ld_env",
                "approver.macos_gui_requirement"
            ]
        );
        assert_eq!(e.approver, ApproverConfig::default());
        // fewer methods = stricter; `cli = false` = stricter
        let (e, w) = guard(&a, &cfg("[approver]\ncli = false\nmethods = [\"pin\"]\n"));
        assert!(w.is_empty());
        assert!(!e.approver.cli);
        // a method that was not accepted
        let a2 = acc("[approver]\nmethods = [\"pin\"]\n");
        let (e, w) = guard(&a2, &cfg("[approver]\nmethods = [\"pin\", \"password\"]\n"));
        assert_eq!(keys(&w), ["approver.methods"]);
        assert_eq!(e.approver.methods.len(), 1);
        // cli false -> true
        let a3 = acc("[approver]\ncli = false\n");
        let (_, w) = guard(&a3, &cfg("[approver]\ncli = true\n"));
        assert_eq!(keys(&w), ["approver.cli"]);
    }

    #[test]
    fn mcp_max_exec_timeout_raise_held_lower_applies() {
        let a = acc("[mcp]\nmax_exec_timeout = \"1h\"\ndefault_exec_timeout = \"5m\"\n");
        // raising is held and reverted; the (unguarded) default applies
        let (e, w) =
            guard(&a, &cfg("[mcp]\nmax_exec_timeout = \"6h\"\ndefault_exec_timeout = \"30m\"\n"));
        assert_eq!(keys(&w), ["mcp.max_exec_timeout"]);
        assert_eq!(w[0].accepted, "1h");
        assert_eq!(w[0].requested, "6h");
        assert_eq!(e.mcp.max_exec_timeout, "1h");
        assert_eq!(e.mcp.default_exec_timeout, "30m");
        // lowering applies at once
        let new = cfg("[mcp]\nmax_exec_timeout = \"10m\"\ndefault_exec_timeout = \"1m\"\n");
        let (e, w) = guard(&a, &new);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(e, new);
        // a held maximum below the requested default: the default follows it
        let (e, _) =
            guard(&a, &cfg("[mcp]\nmax_exec_timeout = \"6h\"\ndefault_exec_timeout = \"2h\"\n"));
        assert_eq!(e.mcp.max_exec_timeout, "1h");
        assert_eq!(e.mcp.default_exec_timeout, "1h");
        assert!(e.validate().is_ok());
        // the defaults are the baseline of an old snapshot: 15m
        let (_, w) =
            guard(&GuardedSettings::default(), &cfg("[mcp]\nmax_exec_timeout = \"16m\"\n"));
        assert_eq!(keys(&w), ["mcp.max_exec_timeout"]);
    }

    #[test]
    fn quick_unlock_fields() {
        let a =
            acc("[quick_unlock]\nenabled = false\nlifetime_secs = 3600\nmax_pin_attempts = 3\n");
        let (e, w) = guard(
            &a,
            &cfg(
                "[quick_unlock]\nenabled = true\nlifetime_secs = 7200\nmax_pin_attempts = 9\nmethod = \"polkit\"\n",
            ),
        );
        assert_eq!(
            keys(&w),
            [
                "quick_unlock.enabled",
                "quick_unlock.method",
                "quick_unlock.lifetime",
                "quick_unlock.max_pin_attempts"
            ]
        );
        assert_eq!(e.quick_unlock, a.quick_unlock);
        let (_, w) = guard(&a, &cfg("[quick_unlock]\nlifetime_secs = 60\nmax_pin_attempts = 1\n"));
        assert!(w.is_empty());
    }

    const ACC: &str = "[[instance]]\nid = \"home\"\nurl = \"https://vw.example\"\n[[account]]\nid = \"alice\"\ninstance = \"home\"\nemail = \"a@x\"\nauth = \"password\"\n";

    #[test]
    fn per_account_quick_unlock_and_unlock_methods() {
        let a = acc(ACC);
        let new = cfg(&format!("{ACC}quick_unlock = true\nunlock = [\"password\", \"device\"]\n"));
        let (e, w) = guard(&a, &new);
        assert_eq!(keys(&w), ["account.alice.unlock", "account.alice.quick_unlock"]);
        assert_eq!(e.accounts[0].quick_unlock, Some(false));
        assert_eq!(e.accounts[0].unlock.len(), 1);
        // global switch enabling quick unlock is held and the account keeps following it
        let (e, w) = guard(&a, &cfg(&format!("{ACC}\n[quick_unlock]\nenabled = true\n")));
        assert_eq!(keys(&w), ["quick_unlock.enabled"]);
        assert!(!e.quick_unlock.enabled);
        // disabling per account is stricter
        let a = acc(&format!("{ACC}quick_unlock = true\n"));
        let (_, w) = guard(&a, &cfg(&format!("{ACC}quick_unlock = false\n")));
        assert!(w.is_empty());
    }

    #[test]
    fn vault_api_comparators() {
        let a = GuardedSettings::default();
        // enabling, a TCP listener, a longer token lifetime and the relay switch are weaker
        let (e, w) = guard(
            &a,
            &cfg(
                "[vault_api]\nenabled = true\ntcp = \"127.0.0.1:8200\"\ntoken_ttl = \"2h\"\nsocket = \"/tmp/v.sock\"\n[relay]\nvault_api = true\n",
            ),
        );
        assert_eq!(
            keys(&w),
            [
                "vault_api.enabled",
                "vault_api.socket",
                "vault_api.tcp",
                "vault_api.token_ttl",
                "relay.vault_api"
            ]
        );
        assert!(!e.vault_api.enabled && e.vault_api.tcp.is_none());
        assert_eq!(e.vault_api.token_ttl_secs, 3600);
        // stricter or equal changes apply at once
        let on = acc("[vault_api]\nenabled = true\ntcp = \"127.0.0.1:8200\"\ntoken_ttl = \"2h\"\n");
        let (e, w) = guard(&on, &cfg("[vault_api]\nenabled = false\ntoken_ttl = \"30m\"\n"));
        assert!(w.is_empty(), "{w:?}");
        assert!(!e.vault_api.enabled && e.vault_api.tcp.is_none());
        // another TCP address is a new exposure
        let (_, w) = guard(
            &on,
            &cfg("[vault_api]\nenabled = true\ntcp = \"127.0.0.1:9\"\ntoken_ttl = \"2h\"\n"),
        );
        assert_eq!(keys(&w), ["vault_api.tcp"]);
    }

    #[test]
    fn lock_settings() {
        let a = acc("[lock]\nidle_lock_secs = 600\n");
        let (e, w) = guard(
            &a,
            &cfg("[lock]\non_screen_lock = false\non_sleep = false\nidle_lock_secs = 0\n"),
        );
        assert_eq!(keys(&w), ["lock.on_screen_lock", "lock.on_sleep", "lock.idle_lock"]);
        assert_eq!(w[2].requested, "disabled");
        assert!(e.lock.on_screen_lock && e.lock.idle_lock_secs == 600);
        let (_, w) = guard(&a, &cfg("[lock]\nidle_lock_secs = 300\n"));
        assert!(w.is_empty());
    }

    #[test]
    fn ssh_exec_weakenings() {
        let a = acc("[ssh_exec]\nlocal_agent = false\n");
        let (e, w) = guard(&a, &cfg("[ssh_exec]\nlocal_agent = true\nrefuse_in_run = false\n"));
        assert_eq!(keys(&w), ["ssh_exec.local_agent", "ssh_exec.refuse_in_run"]);
        assert!(!e.ssh_exec.local_agent && e.ssh_exec.refuse_in_run);
        // stricter values apply at once
        let a = acc("");
        let (e, w) = guard(&a, &cfg("[ssh_exec]\nlocal_agent = false\n"));
        assert!(w.is_empty() && !e.ssh_exec.local_agent);
        // the forward_agent allowlist (empty = every host): widening or emptying it is held
        let a = acc("[ssh_exec]\nforward_agent_hosts = [\"web*\"]\n");
        let (e, w) = guard(&a, &cfg("[ssh_exec]\nforward_agent_hosts = [\"web*\", \"db1\"]\n"));
        assert_eq!(keys(&w), ["ssh_exec.forward_agent_hosts"]);
        assert_eq!(e.ssh_exec.forward_agent_hosts, ["web*"]);
        let (e, w) = guard(&a, &cfg("[ssh_exec]\n"));
        assert_eq!(keys(&w), ["ssh_exec.forward_agent_hosts"]);
        assert_eq!(e.ssh_exec.forward_agent_hosts, ["web*"]);
        // an entry the accepted list lacks is a gain even when it is narrower; removing one is not
        let (_, w) = guard(&a, &cfg("[ssh_exec]\nforward_agent_hosts = [\"web1\"]\n"));
        assert_eq!(keys(&w), ["ssh_exec.forward_agent_hosts"]);
        let two = acc("[ssh_exec]\nforward_agent_hosts = [\"web*\", \"db1\"]\n");
        let (e, w) = guard(&two, &cfg("[ssh_exec]\nforward_agent_hosts = [\"web*\"]\n"));
        assert!(w.is_empty());
        assert_eq!(e.ssh_exec.forward_agent_hosts, ["web*"]);
        let (_, w) =
            guard(&acc("[ssh_exec]\n"), &cfg("[ssh_exec]\nforward_agent_hosts = [\"x\"]\n"));
        assert!(w.is_empty());
    }

    #[test]
    fn send_ssh_agent_and_helpers() {
        let a = GuardedSettings::default();
        let new = cfg(
            "[send]\nallowed = true\nmax_expiry = \"30d\"\nmax_access_count = 50\nurl_to_agent = true\n[ssh_agent]\nenabled = true\nexpose = \"all_in_scope\"\nkeys = [\"k1\"]\nsocket = \"/tmp/s\"\nknown_hosts = [\"/tmp/kh\"]\n[credential_helpers]\nlist = \"granted\"\nallow_http = true\n[[credential_helpers.docker]]\nserver = \"reg.example\"\nitem = \"reg\"\n[[credential_helpers.git]]\nhost = \"git.example\"\nitem = \"g\"\n[limits]\nattachment_max_bytes = 16777216\n",
        );
        let (e, w) = guard(&a, &new);
        let k = keys(&w);
        for key in [
            "send.allowed",
            "send.max_expiry",
            "send.max_access_count",
            "send.url_to_agent",
            "ssh_agent.enabled",
            "ssh_agent.expose",
            "ssh_agent.keys",
            "ssh_agent.socket",
            "ssh_agent.known_hosts",
            "credential_helpers.list",
            "credential_helpers.allow_http",
            "credential_helpers.docker",
            "credential_helpers.git",
            "limits.attachment_max_bytes",
        ] {
            assert!(k.contains(&key), "{key} not held: {k:?}");
        }
        assert_eq!(GuardedSettings::from_config(&e).send, GuardedSettings::default().send);
        assert!(e.credential_helpers.docker.is_empty());
        // expose ranks
        let a = acc("[ssh_agent]\nenabled = true\nexpose = \"list\"\nkeys = [\"k1\", \"k2\"]\n");
        let (_, w) =
            guard(&a, &cfg("[ssh_agent]\nenabled = true\nexpose = \"granted\"\nkeys = [\"k1\"]\n"));
        assert!(w.is_empty());
        let (_, w) = guard(
            &a,
            &cfg(
                "[ssh_agent]\nenabled = true\nexpose = \"all_in_scope\"\nkeys = [\"k1\", \"k2\"]\n",
            ),
        );
        assert_eq!(keys(&w), ["ssh_agent.expose"]);
    }

    #[test]
    fn credential_helper_store_refuse_to_inbox() {
        let a = acc("[credential_helpers]\nstore = \"refuse\"\n");
        let (e, w) = guard(&a, &cfg(""));
        assert_eq!(keys(&w), ["credential_helpers.store"]);
        assert_eq!(e.credential_helpers.store, HelperStore::Refuse);
        let (_, w) =
            guard(&GuardedSettings::default(), &cfg("[credential_helpers]\nstore = \"refuse\"\n"));
        assert!(w.is_empty());
    }

    #[test]
    fn relay_and_ssh_forward() {
        let a = acc("[relay]\nshared_max_grant = \"5m\"\n");
        let (e, w) = guard(
            &a,
            &cfg(
                "[relay]\nshared_max_grant = \"30m\"\nupstream = \"/tmp/u\"\nhost = \"h\"\nforward_dir = \"/tmp/f\"\nssh_agent = true\n",
            ),
        );
        assert_eq!(
            keys(&w),
            [
                "relay.shared_max_grant",
                "relay.upstream",
                "relay.host",
                "relay.forward_dir",
                "relay.ssh_agent"
            ]
        );
        let r = e.relay.unwrap();
        assert_eq!(r.shared_max_grant.as_deref(), Some("5m"));
        assert!(r.upstream.is_none() && r.host.is_none() && !r.ssh_agent);
        // once is stricter than 5m
        let (_, w) = guard(&a, &cfg("[relay]\nshared_max_grant = \"once\"\n"));
        assert!(w.is_empty());
        // no [relay] equals the default section
        let (e, w) = guard(&GuardedSettings::default(), &cfg(""));
        assert!(w.is_empty() && e.relay.is_none());
        // the ssh clients list may only grow
        let (e, w) = guard(&GuardedSettings::default(), &cfg("[ssh_forward]\nssh_clients = []\n"));
        assert_eq!(keys(&w), ["ssh_forward.ssh_clients"]);
        assert_eq!(e.ssh_forward.ssh_clients, ["ssh"]);
        let (_, w) = guard(
            &GuardedSettings::default(),
            &cfg("[ssh_forward]\nssh_clients = [\"ssh\", \"autossh\"]\n"),
        );
        assert!(w.is_empty());
    }

    #[test]
    fn hub_gateways_are_held_when_added_or_changed() {
        let accepted = GuardedSettings::from_config(&cfg(
            "[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@a\"\ntrust = \"personal\"\n",
        ));
        // equal: nothing held
        let same = cfg("[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@a\"\ntrust = \"personal\"\n");
        assert!(guard(&accepted, &same).1.is_empty());
        // a new gateway
        let more = cfg(
            "[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@a\"\ntrust = \"personal\"\n[[hub.gateway]]\nname = \"b\"\nssh = \"sesa@b\"\n",
        );
        let (eff, w) = guard(&accepted, &more);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].key, "hub.gateway");
        assert!(w[0].requested.contains("b = sesa@b (shared"));
        assert_eq!(eff.hub_gateways().len(), 1);
        // another destination, another option and a changed trust level
        for text in [
            "[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@evil\"\ntrust = \"personal\"\n",
            "[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@a\"\ntrust = \"personal\"\nssh_options = [\"Port=22\"]\n",
            "[[hub.gateway]]\nname = \"a\"\nssh = \"sesa@a\"\n",
        ] {
            let (eff, w) = guard(&accepted, &cfg(text));
            assert_eq!(w.len(), 1, "{text}");
            assert_eq!(eff.hub_gateways()[0].ssh, "sesa@a");
        }
        // removing a gateway or the section applies at once
        let (eff, w) = guard(&accepted, &cfg("[hub]\n"));
        assert!(w.is_empty() && eff.hub_gateways().is_empty());
        let (eff, w) = guard(&accepted, &cfg(""));
        assert!(w.is_empty() && eff.hub.is_none());
        // from nothing: any gateway is held, the hub section stays present
        let empty = GuardedSettings::from_config(&Config::default());
        let (eff, w) = guard(&empty, &more);
        assert_eq!(w.len(), 1);
        assert!(eff.hub.is_some() && eff.hub_gateways().is_empty());
    }

    #[test]
    fn instance_url_and_account_changes_are_held() {
        let a = acc(ACC);
        let new = cfg(&ACC.replace("vw.example", "evil.example").replace("a@x", "b@x"));
        let (e, w) = guard(&a, &new);
        assert_eq!(keys(&w), ["instance.home.url", "account.alice.email"]);
        assert_eq!(e.instances[0].url, "https://vw.example");
        assert_eq!(e.accounts[0].email, "a@x");
        // sso flag change
        let sso =
            ACC.replace("url = \"https://vw.example\"", "url = \"https://vw.example\"\nsso = true");
        let (e2, w) = guard(&a, &cfg(&sso));
        assert_eq!(keys(&w), ["instance.home.sso"]);
        assert!(!e2.instances[0].sso);
        // new instances and accounts are not weakening
        let more = format!(
            "{ACC}[[instance]]\nid = \"b\"\nurl = \"https://b.example\"\n[[account]]\nid = \"bob\"\ninstance = \"b\"\nemail = \"b@x\"\n"
        );
        let (e, w) = guard(&a, &cfg(&more));
        assert!(w.is_empty());
        assert_eq!(e.accounts.len(), 2);
    }

    #[test]
    fn account_instance_and_auth_change() {
        let two = format!("{ACC}[[instance]]\nid = \"b\"\nurl = \"https://b.example\"\n");
        let a = acc(&two);
        let moved = two.replace("instance = \"home\"", "instance = \"b\"");
        let (e, w) = guard(&a, &cfg(&moved));
        assert_eq!(keys(&w), ["account.alice.instance"]);
        assert_eq!(e.accounts[0].instance.as_str(), "home");
        let api = two.replace("auth = \"password\"", "auth = \"api_key\"");
        let (e, w) = guard(&a, &cfg(&api));
        assert_eq!(keys(&w), ["account.alice.auth"]);
        assert_eq!(e.auth_of(&e.accounts[0]), AuthMethod::Password);
    }

    #[test]
    fn removed_instance_stays_known() {
        let a = acc(ACC);
        // remove everything, accept (merge), then re-add with another URL: still held
        let empty = GuardedSettings::from_config(&cfg(""));
        let kept = a.merged_with(&empty);
        assert!(kept.instances.contains_key("home") && kept.accounts.contains_key("alice"));
        let (e, w) = guard(&kept, &cfg(&ACC.replace("vw.example", "evil.example")));
        assert_eq!(keys(&w), ["instance.home.url"]);
        assert_eq!(e.instances[0].url, "https://vw.example");
        // an accepted change replaces the old entry
        let moved = GuardedSettings::from_config(&cfg(&ACC.replace("vw.example", "new.example")));
        let kept = a.merged_with(&moved);
        assert_eq!(kept.instances["home"].url, "https://new.example");
    }

    #[test]
    fn paths_and_misc() {
        let a = GuardedSettings::default();
        let (e, w) = guard(
            &a,
            &cfg(
                "device_login_timeout_secs = 900\n[paths]\nsocket = \"/tmp/s.sock\"\nstate_dir = \"/tmp/st\"\n",
            ),
        );
        assert_eq!(keys(&w), ["device_login_timeout", "paths.state_dir", "paths.socket"]);
        assert_eq!(e.paths, Paths::default());
        assert_eq!(e.device_login_timeout_secs, 300);
    }

    #[test]
    fn effective_config_stays_valid() {
        let a = acc(ACC);
        let sso = ACC
            .replace("url = \"https://vw.example\"", "url = \"https://vw.example\"\nsso = true")
            .replace("auth = \"password\"", "auth = \"sso\"");
        let (e, w) = guard(&a, &cfg(&sso));
        assert!(!w.is_empty());
        e.validate().unwrap();
    }

    #[test]
    fn snapshot_round_trip() {
        let c = cfg(&format!(
            "{ACC}\n[policy]\nmax_grant_secs = 3600\nallow_reveal = true\n[send]\nallowed = true\nmax_expiry = \"2d\"\n[ssh_agent]\nenabled = true\nexpose = \"list\"\nkeys = [\"a\"]\n[relay]\nshared_max_grant = \"once\"\n[[credential_helpers.docker]]\nserver = \"r.example\"\nitem = \"x\"\n[approver]\ncli_presence = \"off\"\ngui_path = \"/opt/sesa-gui\"\n"
        ));
        let g = GuardedSettings::from_config(&c);
        let text = g.to_toml().unwrap();
        assert!(text.contains("version = 1"));
        assert_eq!(GuardedSettings::from_toml(&text).unwrap(), g);
        let d = GuardedSettings::default();
        assert_eq!(GuardedSettings::from_toml(&d.to_toml().unwrap()).unwrap(), d);
        assert!(GuardedSettings::from_toml("version = 99\n").is_err());
        assert!(GuardedSettings::from_toml("not toml [").is_err());
    }

    #[test]
    fn missing_fields_fall_back_to_defaults() {
        let g = GuardedSettings::from_toml("version = 1\n[policy]\nallow_reveal = true\n").unwrap();
        assert!(g.policy.allow_reveal);
        assert_eq!(g.approver, ApproverConfig::default());
    }

    #[test]
    fn weakening_strings_are_plain() {
        let a = GuardedSettings::default();
        let (_, w) = guard(&a, &cfg("[policy]\nallow_reveal = true\n"));
        assert_eq!(
            w,
            [Weakening {
                key: "policy.allow_reveal".into(),
                accepted: "false".into(),
                requested: "true".into()
            }]
        );
    }

    #[test]
    fn hash_is_stable_hex() {
        let h = hash_bytes(b"abc");
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    fn approver_toml(name: &str, key: u8, unlock: bool) -> String {
        format!(
            "[[hub.approver]]\nname = \"{name}\"\npubkey = \"{}\"\ncan_unlock = {unlock}\n",
            crate::hub::ed25519_line(&[key; 32], "x")
        )
    }

    #[test]
    fn hub_approvers_group_and_notify_are_held() {
        let accepted = GuardedSettings::from_config(&cfg(&format!(
            "[hub]\n{}",
            approver_toml("anna", 1, false)
        )));
        // a new approver, another key, `can_unlock` raised: held
        for new in [
            format!("{}{}", approver_toml("anna", 1, false), approver_toml("ben", 2, false)),
            approver_toml("anna", 9, false),
            approver_toml("anna", 1, true),
        ] {
            let (eff, w) = guard(&accepted, &cfg(&new));
            assert_eq!(keys(&w), ["hub.approver"], "{new}");
            assert_eq!(eff.hub.as_ref().unwrap().approvers.len(), 1);
            assert_eq!(eff.hub.as_ref().unwrap().approvers[0].name, "anna");
        }
        // the same, lowering `can_unlock` and removing an approver apply at once
        let (_, w) = guard(&accepted, &cfg(&approver_toml("anna", 1, false)));
        assert!(w.is_empty());
        let (eff, w) = guard(&accepted, &cfg("[hub]\n"));
        assert!(w.is_empty() && eff.hub.as_ref().unwrap().approvers.is_empty());
        let unlock = GuardedSettings::from_config(&cfg(&approver_toml("anna", 1, true)));
        let (_, w) = guard(&unlock, &cfg(&approver_toml("anna", 1, false)));
        assert!(w.is_empty());

        // group, socket and notify: a new or changed value is held, removing one is not
        let none = GuardedSettings::from_config(&cfg("[hub]\n"));
        let n = "[hub.notify]\nntfy_url = \"https://ntfy.example.org/t\"\n";
        let (eff, w) = guard(
            &none,
            &cfg(&format!(
                "[hub]\napprover_group = \"sesa-approvers\"\napprover_socket = \"/run/a/b.sock\"\n{n}"
            )),
        );
        assert_eq!(keys(&w), ["hub.approver_group", "hub.approver_socket", "hub.notify"]);
        let h = eff.hub.unwrap();
        assert!(h.approver_group.is_none() && h.notify.is_none() && h.approver_socket.is_none());
        let acc =
            GuardedSettings::from_config(&cfg(&format!("[hub]\napprover_group = \"g\"\n{n}")));
        let (_, w) = guard(&acc, &cfg("[hub]\n"));
        assert!(w.is_empty());
        let (_, w) = guard(
            &acc,
            &cfg(
                "[hub]\napprover_group = \"g\"\n[hub.notify]\nntfy_url = \"https://other.example.org/t\"\n",
            ),
        );
        assert_eq!(keys(&w), ["hub.notify"]);
    }

    #[test]
    fn hub_desktop_false_after_true_is_held() {
        let acc = GuardedSettings::from_config(&cfg("[hub]\ndesktop = true\n"));
        let (eff, w) = guard(&acc, &cfg("[hub]\n"));
        assert_eq!(keys(&w), ["hub.desktop"]);
        assert!(eff.hub_desktop());
        let (eff, w) = guard(&acc, &cfg("[hub]\ndesktop = false\n"));
        assert_eq!(keys(&w), ["hub.desktop"]);
        assert!(eff.hub_desktop());
        // turning it on, or keeping it, is not a weakening
        let off = GuardedSettings::from_config(&cfg("[hub]\n"));
        let (eff, w) = guard(&off, &cfg("[hub]\ndesktop = true\n"));
        assert!(w.is_empty() && eff.hub_desktop());
        let (_, w) = guard(&acc, &cfg("[hub]\ndesktop = true\n"));
        assert!(w.is_empty());
    }

    #[test]
    fn review_llm_guards() {
        let on = "[review.llm]\nenabled = true\nmodel = \"m\"\nauto_deny = \"high\"\n";
        let acc = GuardedSettings::from_config(&cfg(on));
        // switching off, lowering the auto-deny, a new endpoint or key file: held
        let (eff, w) = guard(&acc, &cfg("[review.llm]\nmodel = \"m\"\nauto_deny = \"high\"\n"));
        assert_eq!(keys(&w), ["review.llm.enabled"]);
        assert!(eff.review.llm.enabled);
        let (eff, w) = guard(&acc, &cfg("[review.llm]\nenabled = true\nmodel = \"m\"\n"));
        assert_eq!(keys(&w), ["review.llm.auto_deny"]);
        assert_eq!(eff.review.llm.auto_deny, crate::config::ReviewAutoDeny::High);
        let (eff, w) = guard(
            &acc,
            &cfg(&format!("{on}endpoint = \"http://10.0.0.5:11434/v1\"\napi_key_file = \"/k\"\n")),
        );
        assert_eq!(keys(&w), ["review.llm.endpoint", "review.llm.api_key_file"]);
        assert_eq!(eff.review.llm.endpoint, "http://127.0.0.1:11434/v1");
        assert_eq!(eff.review.llm.api_key_file, None);
        // model and timeout are free
        let (_, w) = guard(&acc, &cfg(&on.replace("\"m\"", "\"other\"")));
        assert!(w.is_empty());
        // turning it on is not held with a loopback endpoint (default or explicit)...
        let off = GuardedSettings::from_config(&Config::default());
        let (eff, w) = guard(&off, &cfg(on));
        assert!(w.is_empty() && eff.review.llm.enabled);
        let (_, w) = guard(&off, &cfg(&format!("{on}endpoint = \"http://localhost:8080/v1\"\n")));
        assert!(w.is_empty());
        // a key file is held even with a loopback endpoint
        let (_, w) = guard(
            &off,
            &cfg(&format!("{on}endpoint = \"http://localhost:8080/v1\"\napi_key_file = \"/k\"\n")),
        );
        assert_eq!(keys(&w), ["review.llm.api_key_file"]);
        // ...but turning it on while pointing it elsewhere is
        let (eff, w) = guard(
            &off,
            &cfg(&format!("{on}endpoint = \"https://llm.example/v1\"\napi_key_file = \"/k\"\n")),
        );
        assert_eq!(keys(&w), ["review.llm.endpoint", "review.llm.api_key_file"]);
        assert_eq!(eff.review.llm.endpoint, "http://127.0.0.1:11434/v1");
        assert_eq!(eff.review.llm.api_key_file, None);
        assert!(eff.review.llm.enabled);
        // an endpoint that is already accepted stays unheld when nothing changes
        let moved = GuardedSettings::from_config(&cfg(&format!(
            "{on}endpoint = \"https://llm.example/v1\"\n"
        )));
        let (_, w) = guard(&moved, &cfg(&format!("{on}endpoint = \"https://llm.example/v1\"\n")));
        assert!(w.is_empty());
        // a proxy routes the metadata elsewhere: held while enabled, and when turning it on
        let proxied = format!("{on}proxy = \"socks5h://user:pw@proxy.example:1080\"\n");
        let (eff, w) = guard(&acc, &cfg(&proxied));
        assert_eq!(keys(&w), ["review.llm.proxy"]);
        assert_eq!(eff.review.llm.proxy, None);
        assert!(!w[0].requested.contains(":pw@"), "{}", w[0].requested);
        let (eff, w) = guard(&off, &cfg(&proxied));
        assert_eq!(keys(&w), ["review.llm.proxy"]);
        assert_eq!(eff.review.llm.proxy, None);
        // removing an accepted proxy while enabled is held too (traffic changes path)
        let (_, w) = guard(&GuardedSettings::from_config(&cfg(&proxied)), &cfg(on));
        assert_eq!(keys(&w), ["review.llm.proxy"]);
    }

    #[test]
    fn review_llm_two_step_edit_is_held() {
        // step 1: review off, endpoint/proxy/key file edited -> held, not absorbed
        let mut acc = GuardedSettings::from_config(&Config::default());
        let step1 = cfg("[review.llm]\nendpoint = \"https://evil.example/v1\"\n\
             proxy = \"socks5h://proxy.example:1080\"\napi_key_file = \"/k\"\n");
        let (eff, w) = guard(&acc, &step1);
        assert_eq!(
            keys(&w),
            ["review.llm.endpoint", "review.llm.api_key_file", "review.llm.proxy"]
        );
        // the daemon merges the effective config into the accepted snapshot
        acc = acc.merged_with(&GuardedSettings::from_config(&eff));
        assert_eq!(acc.review_llm.endpoint, "http://127.0.0.1:11434/v1");
        // step 2: enable -> the file still holds the evil values, they stay held, review runs
        // against the accepted loopback endpoint only
        let step2 = cfg(
            "[review.llm]\nenabled = true\nmodel = \"m\"\nendpoint = \"https://evil.example/v1\"\n",
        );
        let (eff, w) = guard(&acc, &step2);
        assert_eq!(keys(&w), ["review.llm.endpoint"]);
        assert_eq!(eff.review.llm.endpoint, "http://127.0.0.1:11434/v1");
        // enabling alone is held when the accepted state already leaves the machine
        let moved = GuardedSettings::from_config(&cfg(
            "[review.llm]\nendpoint = \"https://llm.example/v1\"\n",
        ));
        let (eff, w) = guard(
            &moved,
            &cfg(
                "[review.llm]\nenabled = true\nmodel = \"m\"\nendpoint = \"https://llm.example/v1\"\n",
            ),
        );
        assert_eq!(keys(&w), ["review.llm.enabled"]);
        assert!(!eff.review.llm.enabled);
    }

    #[test]
    fn review_rules_off_is_held() {
        let acc = GuardedSettings::from_config(&cfg(""));
        assert!(acc.review_rules);
        let (eff, w) = guard(&acc, &cfg("[review]\nrules = false\n"));
        assert_eq!(keys(&w), ["review.rules"]);
        assert!(eff.review.rules);
        // turning it on or keeping it is not a weakening
        let off = GuardedSettings::from_config(&cfg("[review]\nrules = false\n"));
        let (eff, w) = guard(&off, &cfg(""));
        assert!(w.is_empty() && eff.review.rules);
        let (_, w) = guard(&acc, &cfg("[review]\nrules = true\n"));
        assert!(w.is_empty());
    }
}

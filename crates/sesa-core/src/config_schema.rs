//! Schema of the settings of `config.toml`: the single description that the settings editors
//! (GUI forms, `sesa config get|set|unset`) render and validate from (ADR 0025).
//!
//! Every setting of [`Config`] (except the `[[instance]]` / `[[account]]` lists, which have their
//! own pages and commands) has exactly one entry in [`DEFS`]; a test walks the serialized
//! default configuration and fails when a field has no entry or an entry has no field. The
//! defaults come from `Config::default()`, the `guarded` flag from the guard of ADR 0024
//! ([`crate::config_guard::GUARDED_KEYS`]), so neither is written down twice.
//!
//! Values travel as JSON: `bool`, integers (seconds for [`SettingKind::Secs`]), strings
//! (durations like `10m` for [`SettingKind::Duration`]), arrays of strings and arrays of objects
//! (credential helper entries). `null` means "not set in the file" (the default applies).

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::Config;
use crate::config_guard::guard_key_of;
use crate::duration::{format_secs, parse_secs, parse_secs_or_zero};

/// One option of an enumeration.
#[derive(Debug, Clone, Serialize)]
pub struct EnumOption {
    /// Value as written in the file.
    pub value: &'static str,
    /// Text shown in editors.
    pub help: &'static str,
}

/// A column of a table list.
#[derive(Debug, Clone, Serialize)]
pub struct TableField {
    /// Field name in the table entry.
    pub key: &'static str,
    /// Column heading.
    pub label: &'static str,
    /// Whether an entry must set it.
    pub required: bool,
    /// Text shown in editors.
    pub help: &'static str,
}

/// Type of a setting (and with it the input control and the validation).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SettingKind {
    /// Boolean switch.
    Bool,
    /// Plain integer.
    Int {
        /// Smallest accepted value.
        min: u64,
        /// Largest accepted value.
        max: u64,
    },
    /// Integer number of seconds in the file, entered as `<n>[smhd]` or a plain number.
    /// `zero` names the value 0 when it has a special meaning (e.g. `off`).
    Secs {
        /// Smallest accepted value in seconds.
        min: u64,
        /// Largest accepted value in seconds.
        max: u64,
        /// Name of the value 0, if it has a special meaning.
        #[serde(skip_serializing_if = "Option::is_none")]
        zero: Option<&'static str>,
    },
    /// String `<n>[smhd]` in the file, bounded in seconds; `once` allowed for `allow_once`.
    Duration {
        /// Smallest accepted value in seconds.
        min: u64,
        /// Largest accepted value in seconds.
        max: u64,
        /// Whether `once` is accepted as well.
        allow_once: bool,
    },
    /// One of a fixed set of names.
    Enum {
        /// Accepted values.
        options: Vec<EnumOption>,
    },
    /// Ordered list of enumeration values without duplicates.
    EnumList {
        /// Accepted values.
        options: Vec<EnumOption>,
    },
    /// Absolute file system path.
    Path,
    /// Free text (identifier, host name).
    Text,
    /// List of text values.
    StringList,
    /// List of absolute paths.
    PathList,
    /// List of tables (`[[credential_helpers.docker]]`).
    Tables {
        /// Columns of each entry.
        fields: Vec<TableField>,
    },
}

/// A section of the file with its title and an introduction for the UI.
#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    /// Id used by [`SettingSchema`].
    pub id: &'static str,
    /// Heading in the UI.
    pub title: &'static str,
    /// Introduction in the UI.
    pub help: &'static str,
}

/// Description of one setting.
#[derive(Debug, Clone, Serialize)]
#[expect(clippy::struct_excessive_bools, reason = "independent flags of a setting")]
pub struct SettingSchema {
    /// Path in `config.toml`, e.g. `policy.allow_reveal`; top-level keys have no dot.
    pub key: String,
    /// Section id (see [`SECTIONS`]); `general` for the top-level keys.
    pub section: &'static str,
    /// Type and bounds.
    pub kind: SettingKind,
    /// Built-in default (`null` = unset, see `null_label`).
    pub default: Value,
    /// The value can be removed (`null`) with a meaning of its own, named by `null_label`.
    pub nullable: bool,
    /// Name of the unset state.
    pub null_label: Option<&'static str>,
    /// Unit shown next to the input.
    pub unit: Option<&'static str>,
    /// Text shown in editors.
    pub help: &'static str,
    /// Weakening this setting waits for a confirmation (ADR 0024).
    pub guarded: bool,
    /// Key under which the guard reports the setting (`policy.max_grant` for
    /// `policy.max_grant_secs`).
    pub guard_key: Option<&'static str>,
    /// The daemon applies a change only after a restart.
    pub restart: bool,
    /// Belongs to `sesad --relay` hosts: shown read-only unless this host runs as a relay.
    pub relay_only: bool,
    /// Bound to this machine (socket and directory paths, the relay section, the container
    /// CLI, ...): `sesa export` leaves it out unless `--include-host-specific` is given, and
    /// `sesa import` skips it likewise.
    pub host_specific: bool,
}

/// The schema of the whole file, served to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct Schema {
    /// Sections in display order.
    pub sections: Vec<SectionInfo>,
    /// All settings in display order.
    pub settings: Vec<SettingSchema>,
}

/// Sections in display order.
pub const SECTIONS: &[SectionInfo] = &[
    SectionInfo { id: "general", title: "General", help: "Daemon start and login with device." },
    SectionInfo { id: "update", title: "Updates", help: "Notification about new releases." },
    SectionInfo { id: "policy", title: "Policy", help: "Limits for grants and approvals." },
    SectionInfo {
        id: "approver",
        title: "Approver outside the GUI",
        help: "How approvals from a terminal prove that a user is present. The sesa GUI itself needs no check.",
    },
    SectionInfo {
        id: "quick_unlock",
        title: "Quick unlock",
        help: "Unlock a locked account with a PIN, polkit, fingerprint or Windows Hello. Per-account switches are below.",
    },
    SectionInfo { id: "lock", title: "Locking", help: "When all accounts lock automatically." },
    SectionInfo {
        id: "review",
        title: "Request review",
        help: "Advisory findings on approval requests (never a decision).",
    },
    SectionInfo {
        id: "inbox",
        title: "Inbox",
        help: "Agent-created secrets wait in a vault folder until you place them.",
    },
    SectionInfo { id: "gui", title: "GUI", help: "Integration of the sesa GUI with the daemon." },
    SectionInfo {
        id: "send",
        title: "Sharing (Bitwarden Send)",
        help: "Share a secret with a third party through a Send. Every share needs an approval.",
    },
    SectionInfo { id: "daemon", title: "Daemon", help: "Behavior of sesad itself." },
    SectionInfo {
        id: "sync",
        title: "Vault sync",
        help: "How the cache follows the server when live notifications are unavailable (for example a reverse proxy that does not pass websockets).",
    },
    SectionInfo { id: "limits", title: "Limits", help: "Size limits." },
    SectionInfo {
        id: "mcp",
        title: "MCP server",
        help: "Timeouts of commands that agents run with run_with_secrets. There is no unlimited timeout.",
    },
    SectionInfo {
        id: "ssh_agent",
        title: "SSH agent",
        help: "The ssh-agent served by the daemon. Every signature needs an approval.",
    },
    SectionInfo {
        id: "ssh_exec",
        title: "SSH for agents",
        help: "ssh_exec / sesa ssh: remote commands that agents run through sesa (the command is approved as `ssh <host> <command>`).",
    },
    SectionInfo {
        id: "exec",
        title: "Command execution",
        help: "How command strings of sesa run and run_with_secrets are executed (Windows; Linux always uses sh).",
    },
    SectionInfo {
        id: "vault_api",
        title: "Vault API",
        help: "Read-only, Vault-compatible API for tools such as Terraform. Every read needs an approval or a grant.",
    },
    SectionInfo {
        id: "oidc",
        title: "OIDC workload identity",
        help: "CI jobs prove who they are with an OIDC token (GitLab id_tokens). The trusted issuers are `[[oidc.issuer]]` entries of the file (see `sesa oidc issuers`).",
    },
    SectionInfo {
        id: "ssh_forward",
        title: "SSH forwarding",
        help: "Hardening of connections forwarded to a remote host.",
    },
    SectionInfo {
        id: "credential_helpers",
        title: "Credential helpers",
        help: "docker-credential-sesa and git-credential-sesa.",
    },
    SectionInfo {
        id: "containers",
        title: "Containers",
        help: "Agents and tools in local containers (devcontainers, docker compose, podman) can use the daemon socket. The daemon shows which container asks.",
    },
    SectionInfo {
        id: "paths",
        title: "Paths",
        help: "Overrides of the default locations. A change needs a daemon restart.",
    },
    SectionInfo {
        id: "relay",
        title: "Relay",
        help: "Relay mode belongs to remote hosts that run `sesad --relay`. Only the grant limit for shared relays is a setting of this desktop.",
    },
];

/// Static part of a setting.
struct Def {
    /// `config.toml` path.
    key: &'static str,
    /// Built on demand: option lists allocate, so they cannot be constants.
    kind: fn() -> SettingKind,
    /// See [`SettingSchema::unit`].
    unit: Option<&'static str>,
    /// See [`SettingSchema::null_label`].
    null_label: Option<&'static str>,
    /// See [`SettingSchema::help`].
    help: &'static str,
    /// See [`SettingSchema::restart`].
    restart: bool,
    /// See [`SettingSchema::relay_only`].
    relay_only: bool,
    /// See [`SettingSchema::host_specific`].
    host_specific: bool,
}

/// Definition without unit, null label or flags.
const fn def(key: &'static str, kind: fn() -> SettingKind, help: &'static str) -> Def {
    Def {
        key,
        kind,
        unit: None,
        null_label: None,
        help,
        restart: false,
        relay_only: false,
        host_specific: false,
    }
}

impl Def {
    /// Sets the unit.
    const fn unit(mut self, u: &'static str) -> Self {
        self.unit = Some(u);
        self
    }
    /// Makes the setting removable, with a name for the unset state.
    const fn null(mut self, l: &'static str) -> Self {
        self.null_label = Some(l);
        self
    }
    /// Marks a setting that needs a daemon restart.
    const fn restart(mut self) -> Self {
        self.restart = true;
        self
    }
    /// Marks a relay-only setting.
    const fn relay(mut self) -> Self {
        self.relay_only = true;
        self.host_specific = true;
        self
    }
    /// Bound to this machine (paths, sockets, binaries), see [`SettingSchema::host_specific`].
    const fn host(mut self) -> Self {
        self.host_specific = true;
        self
    }
}

/// Upper bound that keeps grant lifetimes finite, in seconds.
const TEN_YEARS: u64 = 10 * 365 * 86_400;

/// Options from `(value, help)` pairs.
fn opts(list: &[(&'static str, &'static str)]) -> Vec<EnumOption> {
    list.iter().map(|(value, help)| EnumOption { value, help }).collect()
}

/// A switch.
const fn k_bool() -> SettingKind {
    SettingKind::Bool
}
/// Lifetime of an agent renewal.
const fn k_renew() -> SettingKind {
    SettingKind::Secs { min: crate::MIN_RENEW_SECS, max: crate::MAX_RENEW_SECS, zero: None }
}
/// A duration of up to ten years.
const fn k_secs() -> SettingKind {
    SettingKind::Secs { min: 1, max: TEN_YEARS, zero: None }
}
/// A duration of up to one day.
const fn k_secs_day() -> SettingKind {
    SettingKind::Secs { min: 1, max: 86_400, zero: None }
}
/// A duration of up to ten years; zero means off.
const fn k_secs_off() -> SettingKind {
    SettingKind::Secs { min: 0, max: TEN_YEARS, zero: Some("off") }
}
/// PIN attempts.
const fn k_pin_attempts() -> SettingKind {
    SettingKind::Int { min: 1, max: 100 }
}
/// Verifications per hour and agent.
fn k_verify() -> SettingKind {
    SettingKind::Int { min: 1, max: u64::from(crate::policy::MAX_VERIFY_MAX_PER_HOUR) }
}
/// Open inbox entries.
const fn k_inbox_open() -> SettingKind {
    SettingKind::Int { min: 1, max: 10_000 }
}
/// Windows Hello confirmation.
fn k_hello() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("auto", "when Windows Hello / Touch ID is set up on this machine"),
            (
                "true",
                "always; nothing can be allowed while Windows Hello / Touch ID cannot be used",
            ),
            ("false", "never; approvals are not protected against programs of your user"),
        ]),
    }
}
/// Gateway link type.
fn k_link() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("forward", "OpenSSH socket forwards"),
            ("stdio", "the daemon holds an ssh connection running `sesa link-stdio`"),
        ]),
    }
}
/// Automatic grant for inbox items.
fn k_auto_grant() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("unlimited", "the creating agent keeps an unlimited grant (adjustable when placing)"),
            ("until_placed", "the grant ends at placement unless the approver keeps it"),
            ("off", "no automatic grant: every use needs an approval"),
        ]),
    }
}
/// Expiry of grants on existing items.
const fn k_existing_expiry() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::EXISTING_GRANT_EXPIRY_BOUNDS.start(),
        max: *crate::config::EXISTING_GRANT_EXPIRY_BOUNDS.end(),
        allow_once: false,
    }
}
/// Attachment size in bytes.
const fn k_attachment() -> SettingKind {
    SettingKind::Int { min: 1, max: crate::config::MAX_ATTACHMENT_BYTES_CAP }
}
/// Send access count.
const fn k_access_count() -> SettingKind {
    SettingKind::Int { min: 1, max: 100 }
}
/// CLI presence session lifetime.
const fn k_cli_session() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::CLI_SESSION_BOUNDS.start(),
        max: *crate::config::CLI_SESSION_BOUNDS.end(),
        allow_once: false,
    }
}
/// CLI presence idle timeout.
const fn k_cli_idle() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::CLI_SESSION_IDLE_BOUNDS.start(),
        max: *crate::config::CLI_SESSION_IDLE_BOUNDS.end(),
        allow_once: false,
    }
}
/// MCP command timeout.
const fn k_mcp_exec() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::MCP_EXEC_TIMEOUT_BOUNDS.start(),
        max: *crate::config::MCP_EXEC_TIMEOUT_BOUNDS.end(),
        allow_once: false,
    }
}
/// Send lifetime.
const fn k_send_expiry() -> SettingKind {
    SettingKind::Duration { min: 60, max: crate::config::MAX_SEND_EXPIRY_SECS, allow_once: false }
}
/// Restart token lifetime; zero means off.
const fn k_restart_token_ttl() -> SettingKind {
    SettingKind::Duration {
        min: 0,
        max: crate::config::MAX_RESTART_TOKEN_TTL_SECS,
        allow_once: false,
    }
}
/// Vault poll interval.
const fn k_poll_interval() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::SYNC_POLL_INTERVAL_BOUNDS.start(),
        max: *crate::config::SYNC_POLL_INTERVAL_BOUNDS.end(),
        allow_once: false,
    }
}
/// Longest grant of a shared relay.
const fn k_shared_grant() -> SettingKind {
    SettingKind::Duration {
        min: 1,
        max: crate::config::MAX_SHARED_MAX_GRANT_SECS,
        allow_once: true,
    }
}
/// Review LLM timeout.
const fn k_llm_timeout() -> SettingKind {
    SettingKind::Duration {
        min: *crate::config::REVIEW_LLM_TIMEOUT_BOUNDS.start(),
        max: *crate::config::REVIEW_LLM_TIMEOUT_BOUNDS.end(),
        allow_once: false,
    }
}
/// Kind of the automatic denial mode.
fn k_auto_deny() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("off", "findings are advisory only"),
            ("high", "deny the request automatically when any finding has severity high"),
        ]),
    }
}
/// Kind of the quick unlock method.
fn k_quick_method() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("pin", "a short PIN"),
            ("polkit", "polkit authentication"),
            ("fprint", "fingerprint reader"),
            ("hello", "Windows Hello (Windows only)"),
            ("touch_id", "Touch ID (macOS only)"),
        ]),
    }
}
/// Kind of the CLI presence mode.
fn k_cli_presence() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("required", "every CLI approver needs a presence session"),
            ("off", "no check (test mode, reported loudly)"),
        ]),
    }
}
/// Kind of the presence method list.
fn k_presence_methods() -> SettingKind {
    SettingKind::EnumList {
        options: opts(&[
            ("pin", "quick-unlock PIN"),
            ("password", "master password of an unlocked account"),
            ("polkit", "polkit authentication"),
            ("fprint", "fingerprint"),
        ]),
    }
}
/// Kind of the jobs socket mode.
fn k_jobs_mode() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("0660", "owner and group"),
            ("0600", "the relay user only"),
            ("0666", "every local user"),
        ]),
    }
}
/// Kind of the ssh-agent key exposure.
fn k_expose() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("granted", "keys with an ssh signing grant"),
            ("all_in_scope", "every SSH key of the unlocked accounts (inside the agent scope)"),
            ("list", "exactly the items named in keys"),
        ]),
    }
}
/// Kind of the credential helper store mode.
fn k_helper_store() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[("inbox", "create an inbox entry"), ("refuse", "refuse (store fails)")]),
    }
}
/// Kind of the credential helper list mode.
fn k_helper_list() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[("empty", "list nothing"), ("granted", "registries with a live grant")]),
    }
}
/// Kind of the container inspection mode.
fn k_inspect() -> SettingKind {
    SettingKind::Enum {
        options: opts(&[
            ("auto", "ask the container CLI (docker/podman inspect) for name, image and labels"),
            ("off", "never run a container CLI: show id and runtime only"),
        ]),
    }
}
/// Lifetime of a Vault API token.
const fn k_vault_ttl() -> SettingKind {
    SettingKind::Duration {
        min: crate::config::MIN_VAULT_TOKEN_TTL_SECS,
        max: crate::config::MAX_VAULT_TOKEN_TTL_SECS,
        allow_once: false,
    }
}
/// Longest OIDC grant.
const fn k_oidc_grant() -> SettingKind {
    SettingKind::Duration { min: 60, max: crate::oidc::MAX_GRANT_CAP_SECS, allow_once: false }
}
/// A file path.
const fn k_path() -> SettingKind {
    SettingKind::Path
}
/// Free text.
const fn k_text() -> SettingKind {
    SettingKind::Text
}
/// A list of strings.
const fn k_strings() -> SettingKind {
    SettingKind::StringList
}
/// A list of paths.
const fn k_paths() -> SettingKind {
    SettingKind::PathList
}
/// Kind of the Docker helper table.
fn k_docker() -> SettingKind {
    SettingKind::Tables {
        fields: vec![
            TableField {
                key: "server",
                label: "Registry",
                required: true,
                help: "host[:port]; *.example.org matches subdomains",
            },
            TableField {
                key: "item",
                label: "Item",
                required: true,
                help: "item name, UUID or vw://... reference",
            },
            TableField {
                key: "username",
                label: "Username field",
                required: false,
                help: "field selector, literal:<value> or <token>; default username",
            },
            TableField {
                key: "secret",
                label: "Secret field",
                required: false,
                help: "field selector; default password",
            },
        ],
    }
}
/// Kind of the git helper table.
fn k_git() -> SettingKind {
    SettingKind::Tables {
        fields: vec![
            TableField {
                key: "host",
                label: "Host",
                required: true,
                help: "host[:port]; *.example.org matches subdomains",
            },
            TableField {
                key: "path_prefix",
                label: "Path prefix",
                required: false,
                help: "only repositories below this path",
            },
            TableField {
                key: "item",
                label: "Item",
                required: true,
                help: "item name, UUID or vw://... reference",
            },
            TableField {
                key: "username",
                label: "Username field",
                required: false,
                help: "field selector or literal:<value>; default username",
            },
            TableField {
                key: "secret",
                label: "Secret field",
                required: false,
                help: "field selector; default password",
            },
        ],
    }
}

/// All settings in display order (grouped by section; see [`SECTIONS`] for the order of the
/// groups). Keys are the `config.toml` paths.
const DEFS: &[Def] = &[
    // general
    def(
        "autostart_daemon",
        k_bool,
        "Start sesad automatically when sesa, sesa mcp, sesa run or the GUI need it (SESA_NO_AUTOSTART=1 also disables it).",
    ),
    def(
        "device_login_timeout_secs",
        k_secs_day,
        "How long \"login with device\" waits for the approval on the other device.",
    ),
    // update
    def(
        "update.check",
        k_bool,
        "The GUI asks github.com for the latest release at start and once a day and notifies about a newer version. false: no request at all.",
    ),
    // policy
    def(
        "policy.max_grant_secs",
        k_secs,
        "Longest finite grant an approver may choose.",
    )
    .null("no limit"),
    def(
        "policy.allow_unlimited",
        k_bool,
        "Allow grants without an expiry.",
    ),
    def(
        "policy.require_reason",
        k_bool,
        "Agents must give a reason with every request.",
    ),
    def(
        "policy.default_renew_secs",
        k_renew,
        "Renew interval (token lease) preselected for new grants.",
    ),
    def(
        "policy.max_renew_secs",
        k_renew,
        "Longest renew interval an approver may choose.",
    ),
    def(
        "policy.approval_timeout_secs",
        k_secs_day,
        "Pending approvals are denied after this time.",
    ),
    def(
        "policy.allow_reveal",
        k_bool,
        "Allow agents to read secret values themselves (reveal) instead of only using them in commands.",
    ),
    def(
        "policy.verify_max_per_hour",
        k_verify,
        "Compares per agent, item and field and hour before a fresh approval with a warning is needed.",
    )
    .unit("per hour"),
    // approver
    def(
        "approver.cli",
        k_bool,
        "Allow approving from a terminal (sesa decide, approve, ...). Off: only the GUI approves. Default: on, on Windows off.",
    ),
    def(
        "approver.cli_presence",
        k_cli_presence,
        "Presence check of CLI approvers. Off is a test and automation mode.",
    ),
    def(
        "approver.cli_session",
        k_cli_session,
        "Lifetime of a CLI approver session (1m to 8h).",
    ),
    def(
        "approver.cli_session_idle",
        k_cli_idle,
        "A session ends after this long without a request (30s to 8h).",
    ),
    def(
        "approver.methods",
        k_presence_methods,
        "Presence methods in the order offered (restricted to what is available).",
    ),
    def(
        "approver.gui_path",
        k_path,
        "Installed sesa-gui binary the daemon recognizes as approver.",
    )
    .null("sesa-gui next to sesad")
    .host(),
    def(
        "approver.gui_allow_ld_env",
        k_bool,
        "Accept the GUI although LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH was set in its environment.",
    ),
    def(
        "approver.macos_gui_requirement",
        k_text,
        "macOS only: code signing requirement for the GUI instead of the sesa certificate (development builds). A weak requirement lets other programs approve.",
    )
    .null("the sesa signing certificate")
    .host(),
    def(
        "approver.hello_confirm",
        k_hello,
        "Windows and macOS: confirm every decision that grants access with Windows Hello / Touch ID.",
    ),
    // quick unlock
    def(
        "quick_unlock.enabled",
        k_bool,
        "Default for all accounts (an account can override it).",
    ),
    def(
        "quick_unlock.method",
        k_quick_method,
        "What releases a quick unlock.",
    ),
    def(
        "quick_unlock.lifetime_secs",
        k_secs,
        "Maximum age of a quick unlock since the last full unlock.",
    ),
    def(
        "quick_unlock.max_pin_attempts",
        k_pin_attempts,
        "Wrong PINs before the wrapped key is wiped (a full unlock is needed then).",
    ),
    // lock
    def(
        "lock.on_screen_lock",
        k_bool,
        "Lock all accounts when the session or screen locks (Linux).",
    ),
    def(
        "lock.on_sleep",
        k_bool,
        "Lock all accounts before the system suspends (Linux).",
    ),
    def(
        "lock.idle_lock_secs",
        k_secs_off,
        "Lock after this long without any access; 0 disables the idle lock.",
    ),
    // review
    def(
        "review.rules",
        k_bool,
        "Check approval requests with deterministic rules and show advisory findings (never decides).",
    ),
    def(
        "review.llm.enabled",
        k_bool,
        "Also ask a local language model to review approval requests (metadata only, advisory).",
    ),
    def(
        "review.llm.endpoint",
        k_text,
        "Base URL of an OpenAI-compatible API (Ollama, vLLM, llama.cpp server); sesad posts to <endpoint>/chat/completions.",
    ),
    def(
        "review.llm.model",
        k_text,
        "Model name sent to the endpoint (required when enabled).",
    )
    .null("none"),
    def(
        "review.llm.timeout",
        k_llm_timeout,
        "How long to wait for the model (1s to 2m); the request is shown without waiting.",
    ),
    def(
        "review.llm.deep_timeout",
        k_llm_timeout,
        "How long to wait for the deep review (1s to 2m).",
    ),
    def(
        "review.llm.deep_model",
        k_text,
        "Model for the on-demand deep review button (same endpoint, e.g. a larger model); unset = no deep review.",
    )
    .null("no deep review"),
    def(
        "review.llm.language",
        k_text,
        "Language of the review text (one or two ASCII words, at most 20 characters), e.g. English or Deutsch.",
    ),
    def(
        "review.llm.api_key_file",
        k_path,
        "File with a bearer token for the endpoint (mode 0600 or 0400, owned by you).",
    )
    .null("no token"),
    def(
        "review.llm.proxy",
        k_text,
        "Optional SOCKS5 proxy for the endpoint: socks5://host:port, or socks5h://host:port to resolve the endpoint name at the proxy.",
    )
    .null("direct"),
    def(
        "review.llm.auto_deny",
        k_auto_deny,
        "off: findings are advisory only; high: deny a request automatically when any finding is high.",
    ),
    // inbox
    def(
        "inbox.account",
        k_text,
        "Account whose personal vault holds the folder \"sesa inbox\".",
    )
    .null("default account"),
    def(
        "inbox.max_open_per_agent",
        k_inbox_open,
        "Open (not yet placed) inbox entries per agent.",
    ),
    def(
        "inbox.auto_grant",
        k_auto_grant,
        "Access of the creating agent to its own secret: unlimited, until_placed or off (ADR 0032).",
    ),
    def(
        "inbox.existing_item_grant_expiry",
        k_existing_expiry,
        "Expiry preselected in the place dialog for proposals against an existing item (1m to 30d).",
    ),
    // gui
    def(
        "gui.autostart_on_approval",
        k_bool,
        "The daemon starts sesa-gui when an approval is pending and no approver is connected.",
    ),
    // send
    def(
        "send.allowed",
        k_bool,
        "Allow sharing secrets through Bitwarden Sends (sesa share, share_via_send).",
    ),
    def(
        "send.max_expiry",
        k_send_expiry,
        "Longest validity of a Send (1m to 30d); longer requests are clamped.",
    ),
    def(
        "send.max_access_count",
        k_access_count,
        "Largest access count an agent or approver may set (1 to 100).",
    ),
    def(
        "send.url_to_agent",
        k_bool,
        "The agent receives the Send URL (default: only the approver sees it).",
    ),
    // daemon
    def(
        "daemon.restart_token_ttl",
        k_restart_token_ttl,
        "How long sesad keeps the server session in the OS keyring when it is stopped, so that a restart needs no new sign-in with two-factor code (0 = never, at most 1h).",
    ),
    // sync
    def(
        "sync.poll_interval",
        k_poll_interval,
        "While live notifications are not connected, check the server revision this often (30s to 1h) and sync only when it changed.",
    )
    .restart(),
    // limits
    def(
        "limits.attachment_max_bytes",
        k_attachment,
        "Largest attachment delivered to a command or uploaded for an agent-created secret (up to 16 MiB).",
    )
    .unit("bytes"),
    // mcp
    def(
        "mcp.max_exec_timeout",
        k_mcp_exec,
        "Longest timeout an agent may request for a command (1s to 24h). Larger requests are clamped; there is no unlimited value.",
    ),
    def(
        "mcp.default_exec_timeout",
        k_mcp_exec,
        "Timeout of a command when the agent passes none (at most the maximum).",
    ),
    // ssh agent
    def(
        "ssh_agent.enabled",
        k_bool,
        "Serve an ssh-agent on a separate socket.",
    ),
    def(
        "ssh_agent.socket",
        k_path,
        "Socket path of the ssh-agent.",
    )
    .null("ssh-agent.sock next to the daemon socket")
    .restart()
    .host(),
    def(
        "ssh_agent.expose",
        k_expose,
        "Which SSH keys the agent lists.",
    ),
    def(
        "ssh_agent.keys",
        k_strings,
        "Item references (name, UUID, sesa://...) listed with expose = list.",
    ),
    def(
        "ssh_agent.known_hosts",
        k_paths,
        "known_hosts files used to name the destination host of a signature request (read only).",
    )
    .host(),
    // ssh_exec
    def(
        "ssh_exec.local_agent",
        k_bool,
        "Without a vault key, let ssh use the caller's own ssh-agent (SSH_AUTH_SOCK). The key use is then not approved by sesa.",
    ),
    def(
        "ssh_exec.refuse_in_run",
        k_bool,
        "Refuse ssh, scp, sftp and sshpass in run_with_secrets / sesa run and point to ssh_exec (false keeps sshpass -e working there).",
    ),
    def(
        "ssh_exec.inventory_account",
        k_text,
        "Account whose personal vault holds the host inventory (folder \"sesa hosts\", one secure note per host).",
    )
    .null("default account"),
    def(
        "ssh_exec.forward_agent_hosts",
        k_strings,
        "Host globs (resolved destination name) that may receive forward_agent. Empty: every host may; each signature on the forwarded agent is approved separately anyway.",
    ),
    def(
        "exec.shell",
        k_text,
        "Windows: shell of command strings: auto (Git Bash, else PowerShell 7, else cmd), bash, pwsh, powershell, cmd or an absolute path. Ignored on Linux (sh).",
    )
    .host(),
    // vault api
    def(
        "vault_api.enabled",
        k_bool,
        "Serve the Vault-compatible read-only API (Unix socket vault.sock).",
    ),
    def(
        "vault_api.socket",
        k_path,
        "Socket path of the Vault API.",
    )
    .null("vault.sock next to the daemon socket")
    .restart()
    .host(),
    def(
        "vault_api.tcp",
        k_text,
        "Opt-in loopback listener `127.0.0.1:<port>` for tools that cannot use a Unix socket (any local process can reach it; prefer the socket).",
    )
    .null("off (Unix socket only)")
    .restart()
    .host(),
    def(
        "vault_api.token_ttl",
        k_vault_ttl,
        "Lifetime of a Vault token (1m to 24h); also the upper bound of a requested lifetime and of a renewal.",
    ),
    // oidc workload identity
    def(
        "oidc.max_grant",
        k_oidc_grant,
        "Longest validity of a grant of a workload agent (CI job). Replaces the shared relay limit for them: the JWT of every request proves the identity.",
    ),
    // ssh forward
    def(
        "ssh_forward.ssh_clients",
        k_strings,
        "Base names of executables treated as ssh clients: their connections must open with a signed relay hello.",
    ),
    def(
        "ssh_forward.link",
        k_link,
        "How attached hubs and `sesa remote` hosts are connected. Windows always uses stdio.",
    ),
    // credential helpers
    def(
        "credential_helpers.store",
        k_helper_store,
        "What a store request of a credential helper does with a new credential.",
    ),
    def(
        "credential_helpers.list",
        k_helper_list,
        "What docker-credential-sesa list returns.",
    ),
    def(
        "credential_helpers.allow_http",
        k_bool,
        "Serve git credentials for protocol=http as well (default: https only).",
    ),
    def(
        "credential_helpers.docker",
        k_docker,
        "Explicit items for Docker registries.",
    ),
    def(
        "credential_helpers.git",
        k_git,
        "Explicit items for git hosts.",
    ),
    // containers
    def(
        "containers.inspect",
        k_inspect,
        "How the daemon learns details of the container a caller runs in. It runs the user's own container CLI with a short timeout and never talks to the runtime socket.",
    ),
    def(
        "containers.runtime_cli",
        k_path,
        "Absolute path of the container CLI (docker or podman). The names and labels it reports are convenience for scoping, not a boundary against the same user.",
    )
    .null("docker or podman from PATH")
    .host(),
    // paths
    def(
        "paths.state_dir",
        k_path,
        "State directory (database, audit log, snapshots).",
    )
    .null("XDG state directory")
    .restart()
    .host(),
    def(
        "paths.socket",
        k_path,
        "Daemon socket path.",
    )
    .null("XDG runtime directory")
    .restart()
    .host(),
    // relay
    def(
        "relay.shared_max_grant",
        k_shared_grant,
        "This desktop: longest validity of a grant that a shared relay may use (once or up to 1h).",
    ),
    def(
        "relay.upstream",
        k_path,
        "Explicit forward used for every connection (legacy single forward).",
    )
    .null("forwards in forward_dir")
    .relay(),
    def(
        "relay.host",
        k_text,
        "Host name shown to the approver.",
    )
    .null("system host name")
    .relay(),
    def(
        "relay.forward_dir",
        k_path,
        "Directory with the forwards of the desktops (upstream-*.sock).",
    )
    .null("/tmp/sesa-<user>")
    .relay(),
    def(
        "relay.ssh_agent",
        k_bool,
        "Also serve an ssh-agent socket whose requests go to the desktop's ssh-agent.",
    )
    .relay(),
    def(
        "relay.vault_api",
        k_bool,
        "Also serve the Vault-compatible API on this host and forward it to the desktop daemon.",
    )
    .relay(),
    def(
        "relay.jobs_socket",
        k_path,
        "CI runner hosts: extra agent socket for job containers (only OIDC job tokens are accepted). Needs its own directory.",
    )
    .null("off")
    .relay(),
    def(
        "relay.jobs_vault_socket",
        k_path,
        "CI runner hosts: extra Vault API socket for jobs and the GitLab runner (only tokens of an OIDC login work).",
    )
    .null("off")
    .relay(),
    def(
        "relay.jobs_socket_group",
        k_text,
        "Group (name or numeric id) of the jobs sockets.",
    )
    .null("none (owner only)")
    .relay(),
    def(
        "relay.jobs_socket_mode",
        k_jobs_mode,
        "Mode of the jobs sockets: with a group 0660 lets the group in, 0666 every local user (only OIDC job tokens work on them anyway).",
    )
    .null("0660")
    .relay(),
];

/// Top-level keys of `Config` that are not settings of this schema.
///
/// `hub` holds the gateway list `[[hub.gateway]]`: an entry has a list-valued field
/// (`ssh_options`), which the table editor of the settings pages cannot hold without loss, and
/// every change needs a host key check; it is managed with `sesa hub gateway ...` like servers
/// and accounts have their own commands. The guard still covers it (`hub.gateway`).
///
/// The list `[[oidc.issuer]]` is excluded the same way (it is listed in [`NOT_SETTINGS_KEYS`]): an
/// issuer has list-valued fields (`audiences`, `allowed_algs`, `claims_display`), so it is
/// edited in the file and inspected with `sesa oidc issuers`; the guard covers it
/// (`oidc.issuer`).
pub const NOT_SETTINGS: &[&str] = &["instance", "account", "hub"];

/// Nested keys that are not settings of this schema (see [`NOT_SETTINGS`]).
pub const NOT_SETTINGS_KEYS: &[&str] = &["oidc.issuer"];

/// The defaults as a JSON tree: `Config::default()` with the `[relay]` section expanded.
fn default_tree() -> Value {
    let mut v = serde_json::to_value(Config::default()).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.insert(
            "relay".to_owned(),
            serde_json::to_value(crate::config::RelayConfig::default()).unwrap_or(Value::Null),
        );
    }
    v
}

/// Value at a `config.toml` path of a JSON tree (`null` if absent).
#[must_use]
pub fn lookup(tree: &Value, key: &str) -> Value {
    let mut cur = tree;
    for part in key.split('.') {
        match cur.get(part) {
            Some(v) => cur = v,
            None => return Value::Null,
        }
    }
    cur.clone()
}

/// The effective values of a configuration, keyed by `config.toml` path (relay values from the
/// defaults when the section is absent).
#[must_use]
pub fn effective_values(cfg: &Config) -> Map<String, Value> {
    let mut tree = serde_json::to_value(cfg).unwrap_or(Value::Null);
    if cfg.relay.is_none()
        && let Some(o) = tree.as_object_mut()
    {
        o.insert(
            "relay".to_owned(),
            serde_json::to_value(crate::config::RelayConfig::default()).unwrap_or(Value::Null),
        );
    }
    let mut values: Map<String, Value> =
        DEFS.iter().map(|d| (d.key.to_owned(), lookup(&tree, d.key))).collect();
    // written as `true` / `false` / `"auto"`, offered as one list of choices
    values.insert(
        "approver.hello_confirm".to_owned(),
        Value::from(cfg.approver.hello_confirm.as_str()),
    );
    values
}

/// Last key segments that denote secret material; such settings never leave the daemon through
/// [`public_values`] (the schema has none today, the filter keeps it so when one is added).
const SECRET_LIKE: &[&str] =
    &["password", "passphrase", "secret", "private_key", "api_key", "client_secret", "pin"];

/// True if a setting key or a string value looks like secret material.
fn secret_like(key: &str, value: &Value) -> bool {
    let leaf = key.rsplit('.').next().unwrap_or(key);
    SECRET_LIKE.contains(&leaf)
        || value.as_str().is_some_and(|s| s.contains("-----BEGIN") && s.contains("PRIVATE KEY"))
}

/// Settings whose value is a URL that may carry credentials (`user:password@host`).
const URL_KEYS: &[&str] = &["review.llm.proxy", "review.llm.endpoint"];

/// `url` with user name and password replaced by `***`; a value that does not parse but
/// contains `@` is hidden completely. Anything without credentials is returned unchanged.
#[must_use]
pub fn mask_url_userinfo(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) => {
            if u.password().is_some() || !u.username().is_empty() {
                let _ = u.set_username("***");
                let _ = u.set_password(Some("***"));
                u.to_string()
            } else {
                url.to_owned()
            }
        }
        Err(_) if url.contains('@') => "(hidden)".to_owned(),
        Err(_) => url.to_owned(),
    }
}

/// [`effective_values`] without anything secret-like and with the credentials of proxy and
/// endpoint URLs masked: what the GUI and a remote approver may read. Read-only; the editor
/// works on the file and never writes these values back.
#[must_use]
pub fn public_values(cfg: &Config) -> Map<String, Value> {
    effective_values(cfg)
        .into_iter()
        .filter(|(k, v)| !secret_like(k, v))
        .map(|(k, v)| {
            let v = match (&v, URL_KEYS.contains(&k.as_str())) {
                (Value::String(s), true) => Value::String(mask_url_userinfo(s)),
                _ => v,
            };
            (k, v)
        })
        .collect()
}

/// The full schema.
#[must_use]
pub fn schema() -> Schema {
    let defaults = default_tree();
    let settings = DEFS
        .iter()
        .map(|d| {
            let kind = (d.kind)();
            let guard_key = guard_key_of(d.key);
            let default = lookup(&defaults, d.key);
            SettingSchema {
                key: d.key.to_owned(),
                section: d.key.split_once('.').map_or("general", |(s, _)| s),
                nullable: default.is_null(),
                kind,
                default,
                null_label: d.null_label,
                unit: d.unit,
                help: d.help,
                guarded: guard_key.is_some(),
                guard_key,
                restart: d.restart,
                relay_only: d.relay_only,
                host_specific: d.host_specific,
            }
        })
        .collect();
    Schema { sections: SECTIONS.to_vec(), settings }
}

/// The entry of a key.
#[must_use]
pub fn setting(key: &str) -> Option<SettingSchema> {
    schema().settings.into_iter().find(|s| s.key == key)
}

/// The entry that the guard key (`policy.max_grant`) of a held change belongs to.
#[must_use]
pub fn setting_for_guard_key(guard_key: &str) -> Option<SettingSchema> {
    schema().settings.into_iter().find(|s| s.guard_key == Some(guard_key))
}

/// A value as shown to humans (`3600 (1h)` for seconds, `(not set: <label>)` for `null`, lists
/// joined with commas, other values as JSON).
pub fn display_value(spec: &SettingSchema, v: &Value) -> String {
    match (&spec.kind, v) {
        (_, Value::Null) => {
            spec.null_label.map_or_else(|| "(not set)".to_owned(), |l| format!("(not set: {l})"))
        }
        (SettingKind::Secs { zero, .. }, Value::Number(n)) => match n.as_u64() {
            Some(0) if zero.is_some() => zero.unwrap_or("0").to_owned(),
            Some(s) => format!("{s} ({})", format_secs(s)),
            None => n.to_string(),
        },
        (_, Value::String(t)) => t.clone(),
        (_, Value::Array(a)) if a.iter().all(Value::is_string) => {
            if a.is_empty() {
                "[]".to_owned()
            } else {
                a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
            }
        }
        (_, v) => v.to_string(),
    }
}

/// Array of strings only.
fn is_strings(v: &Value) -> bool {
    v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
}

/// String entries of an array, empty otherwise.
fn str_list(v: &Value) -> Vec<&str> {
    v.as_array().map_or_default(|a| a.iter().filter_map(Value::as_str).collect())
}

/// Bounds as text for error messages.
fn dur_text(min: u64, max: u64, once: bool) -> String {
    format!("{}{} to {}", if once { "once or " } else { "" }, format_secs(min), format_secs(max))
}

/// Checks a JSON value against the type and bounds of a setting (`null` is always accepted by
/// this function: it removes the key). Cross-field rules are left to `Config` validation.
///
/// # Errors
/// With a message for the user if the value has the wrong type or is out of bounds.
#[expect(clippy::match_same_arms, reason = "the absent and the text case stay separate arms")]
#[expect(clippy::too_many_lines, reason = "one arm per setting kind")]
pub fn validate_value(s: &SettingSchema, v: &Value) -> Result<(), String> {
    if v.is_null() {
        return Ok(());
    }
    let bad_type = |what: &str| Err(format!("expected {what}"));
    match &s.kind {
        SettingKind::Bool => {
            if !v.is_boolean() {
                return bad_type("true or false");
            }
        }
        SettingKind::Int { min, max } | SettingKind::Secs { min, max, .. } => {
            let Some(n) = v.as_u64() else {
                return bad_type("a whole number");
            };
            if n < *min || n > *max {
                return Err(match &s.kind {
                    SettingKind::Secs { .. } => {
                        format!("must be between {} and {}", format_secs(*min), format_secs(*max))
                    }
                    _ => format!("must be between {min} and {max}"),
                });
            }
        }
        SettingKind::Duration { min, max, allow_once } => {
            let Some(t) = v.as_str() else {
                return bad_type("a duration like 10m");
            };
            if *allow_once && t.trim() == "once" {
                return Ok(());
            }
            let parsed = if *min == 0 { parse_secs_or_zero(t) } else { parse_secs(t) };
            match parsed {
                Ok(n) if (*min..=*max).contains(&n) => {}
                Ok(_) => return Err(format!("must be {}", dur_text(*min, *max, *allow_once))),
                Err(_) => {
                    return Err(format!(
                        "not a duration (use <n>[smhd], {})",
                        dur_text(*min, *max, *allow_once)
                    ));
                }
            }
        }
        SettingKind::Enum { options } => {
            let Some(t) = v.as_str() else {
                return bad_type("text");
            };
            if !options.iter().any(|o| o.value == t) {
                return Err(format!(
                    "must be one of: {}",
                    options.iter().map(|o| o.value).collect::<Vec<_>>().join(", ")
                ));
            }
        }
        SettingKind::EnumList { options } => {
            if !is_strings(v) {
                return bad_type("a list of names");
            }
            let list = str_list(v);
            for t in &list {
                if !options.iter().any(|o| o.value == *t) {
                    return Err(format!(
                        "`{t}` is not one of: {}",
                        options.iter().map(|o| o.value).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
        }
        SettingKind::Path | SettingKind::Text => {
            let Some(t) = v.as_str() else {
                return bad_type("text");
            };
            if t.trim().is_empty() {
                return Err("must not be empty (remove the setting instead)".into());
            }
            // rooted: `/...` (Unix), `C:\...` or `\\...` (Windows)
            if matches!(s.kind, SettingKind::Path) && !std::path::Path::new(t).has_root() {
                return Err("must be an absolute path".into());
            }
        }
        SettingKind::StringList => {
            if !is_strings(v) {
                return bad_type("a list of text values");
            }
            if str_list(v).iter().any(|t| t.trim().is_empty()) {
                return Err("entries must not be empty".into());
            }
        }
        SettingKind::PathList => {
            if !is_strings(v) {
                return bad_type("a list of paths");
            }
            if str_list(v).iter().any(|t| !t.starts_with('/')) {
                return Err("every path must be absolute".into());
            }
        }
        SettingKind::Tables { fields } => {
            let Some(rows) = v.as_array() else {
                return bad_type("a list of entries");
            };
            for (i, row) in rows.iter().enumerate() {
                let Some(o) = row.as_object() else {
                    return Err(format!("entry {} is not a table", i + 1));
                };
                if let Some(extra) = o.keys().find(|k| !fields.iter().any(|f| f.key == k.as_str()))
                {
                    return Err(format!("entry {}: unknown field `{extra}`", i + 1));
                }
                for f in fields {
                    match o.get(f.key) {
                        None | Some(Value::Null) if f.required => {
                            return Err(format!("entry {}: `{}` is required", i + 1, f.key));
                        }
                        None | Some(Value::Null) => {}
                        Some(Value::String(t)) if f.required && t.trim().is_empty() => {
                            return Err(format!("entry {}: `{}` is required", i + 1, f.key));
                        }
                        Some(Value::String(_)) => {}
                        Some(_) => {
                            return Err(format!("entry {}: `{}` must be text", i + 1, f.key));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Parses command line text into the JSON value of a setting (`sesa config set KEY VALUE`).
/// Lists are comma separated (or a JSON array), table lists must be JSON.
///
/// # Errors
///
/// Text that does not parse or violates the setting's type or bounds.
pub fn parse_cli_value(s: &SettingSchema, text: &str) -> Result<Value, String> {
    let t = text.trim();
    let list = |t: &str| -> Result<Value, String> {
        if t.starts_with('[') {
            return serde_json::from_str::<Value>(t).map_err(|e| format!("invalid JSON list: {e}"));
        }
        Ok(Value::Array(
            t.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(|x| Value::String(x.to_owned()))
                .collect(),
        ))
    };
    match &s.kind {
        SettingKind::Bool => match t.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Ok(json!(true)),
            "false" | "no" | "off" | "0" => Ok(json!(false)),
            _ => Err("expected true or false".into()),
        },
        SettingKind::Int { .. } => t
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| "expected a whole number".to_owned()),
        SettingKind::Secs { zero, .. } => {
            if t.parse::<u64>().is_ok() {
                return Ok(Value::from(t.parse::<u64>().unwrap_or(0)));
            }
            if zero.is_some_and(|z| z == t) {
                return Ok(json!(0));
            }
            parse_secs(t)
                .map(Value::from)
                .map_err(|_| "expected seconds or a duration like 10m".to_owned())
        }
        SettingKind::Duration { .. }
        | SettingKind::Enum { .. }
        | SettingKind::Path
        | SettingKind::Text => Ok(Value::String(t.to_owned())),
        SettingKind::EnumList { .. } | SettingKind::StringList | SettingKind::PathList => list(t),
        SettingKind::Tables { .. } => {
            serde_json::from_str::<Value>(t).map_err(|e| {
                format!("this setting takes a JSON list of entries, e.g. [{{\"server\":\"...\",\"item\":\"...\"}}]: {e}")
            })
        }
    }
}

/// A valid example value that differs from the default (tests and help texts).
#[must_use]
pub fn example_value(s: &SettingSchema) -> Value {
    if s.key == "mcp.max_exec_timeout" {
        // must stay above the default of `mcp.default_exec_timeout` (cross field rule)
        return Value::String("1h".to_owned());
    }
    if s.key == "review.llm.proxy" {
        // only SOCKS5 URLs are valid
        return Value::String("socks5h://127.0.0.1:1080".to_owned());
    }
    match &s.kind {
        SettingKind::Bool => Value::Bool(!s.default.as_bool().unwrap_or(false)),
        SettingKind::Int { min, max } => {
            let d = s.default.as_u64();
            let pick = [*min, *min + 1, *max].into_iter().find(|n| Some(*n) != d && n <= max);
            Value::from(pick.unwrap_or(*min))
        }
        SettingKind::Secs { min, max, .. } => {
            // half the default (a multiple of a minute), else an hour
            let lo = (*min).max(60).min(*max);
            let n = match s.default.as_u64() {
                Some(d) if d / 2 / 60 * 60 >= lo => d / 2 / 60 * 60,
                Some(d) if d > 0 && d * 2 <= *max => d * 2,
                _ => 3600.clamp(lo, *max),
            };
            Value::from(n)
        }
        SettingKind::Duration { min, max, .. } => {
            let d = s.default.as_str().and_then(|t| parse_secs(t).ok());
            let mut n = (*min).max(60).min(*max);
            if d == Some(n) {
                n = (n * 2).min(*max);
            }
            Value::String(format_secs(n))
        }
        SettingKind::Enum { options } => {
            let d = s.default.as_str();
            Value::String(
                options.iter().find(|o| Some(o.value) != d).map_or("", |o| o.value).to_owned(),
            )
        }
        SettingKind::EnumList { options } => {
            Value::Array(options.iter().rev().map(|o| Value::String(o.value.to_owned())).collect())
        }
        SettingKind::Path => {
            Value::String(format!("/tmp/sesa-example/{}", s.key.replace('.', "-")))
        }
        SettingKind::Text if s.key == "vault_api.tcp" => Value::String("127.0.0.1:8200".to_owned()),
        SettingKind::Text if s.key == "exec.shell" => Value::String("cmd".to_owned()),
        SettingKind::Text => Value::String("example".to_owned()),
        SettingKind::StringList => json!(["alpha", "beta"]),
        SettingKind::PathList => json!(["/tmp/sesa-example/one", "/tmp/sesa-example/two"]),
        SettingKind::Tables { fields } => {
            let mut row = Map::new();
            for f in fields.iter().filter(|f| f.required) {
                row.insert(
                    f.key.to_owned(),
                    Value::String(match f.key {
                        "server" | "host" => "registry.example.org".to_owned(),
                        _ => "example item".to_owned(),
                    }),
                );
            }
            Value::Array(vec![Value::Object(row)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_values_mask_url_credentials() {
        let cfg = Config::from_toml_str(
            "[review.llm]\nproxy = \"socks5h://bob:hunter2@proxy.example:1080\"\n\
             endpoint = \"https://tok:pw@llm.example/v1\"\n",
        )
        .unwrap();
        let p = public_values(&cfg);
        let proxy = p["review.llm.proxy"].as_str().unwrap();
        let ep = p["review.llm.endpoint"].as_str().unwrap();
        for v in [proxy, ep] {
            assert!(!v.contains("hunter2") && !v.contains("bob") && !v.contains("tok:"));
            assert!(!v.contains(":pw@"), "{v}");
            assert!(v.contains("***"));
        }
        assert!(proxy.contains("proxy.example:1080"));
        // the stored config and the local editor values keep the real value
        assert!(effective_values(&cfg)["review.llm.proxy"].as_str().unwrap().contains("hunter2"));
        assert_eq!(mask_url_userinfo("http://127.0.0.1:11434/v1"), "http://127.0.0.1:11434/v1");
    }

    #[test]
    fn public_values_hide_secret_like_settings() {
        let cfg = Config::default();
        // nothing in the schema is secret-like today: every setting stays visible
        assert_eq!(public_values(&cfg).len(), effective_values(&cfg).len());
        // the filter itself
        assert!(secret_like("x.password", &Value::Null));
        assert!(secret_like("x.y", &json!("-----BEGIN OPENSSH PRIVATE KEY-----")));
        assert!(!secret_like("vault_api.token_ttl", &json!(60)));
        // no setting key of the schema ends in a secret-like word
        assert!(schema().settings.iter().all(|s| !secret_like(&s.key, &Value::Null)));
    }

    /// Leaf paths of the serialized default configuration.
    fn leaves(prefix: &str, v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                for (k, x) in o {
                    if prefix.is_empty() && NOT_SETTINGS.contains(&k.as_str()) {
                        continue;
                    }
                    if NOT_SETTINGS_KEYS.contains(&format!("{prefix}.{k}").as_str()) {
                        continue;
                    }
                    let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                    leaves(&p, x, out);
                }
            }
            _ => out.push(prefix.to_owned()),
        }
    }

    #[test]
    fn every_config_field_has_a_schema_entry() {
        let mut fields = Vec::new();
        leaves("", &default_tree(), &mut fields);
        fields.sort();
        let mut keys: Vec<String> = schema().settings.into_iter().map(|s| s.key).collect();
        keys.sort();
        let missing: Vec<_> = fields.iter().filter(|f| !keys.contains(f)).collect();
        let stale: Vec<_> = keys.iter().filter(|k| !fields.contains(k)).collect();
        assert!(
            missing.is_empty(),
            "Config fields without an entry in config_schema::DEFS: {missing:?}"
        );
        assert!(stale.is_empty(), "schema entries without a Config field: {stale:?}");
        // keys are unique
        let mut u = keys.clone();
        u.dedup();
        assert_eq!(u.len(), keys.len());
    }

    #[test]
    fn sections_are_known_and_complete() {
        let sch = schema();
        for s in &sch.settings {
            assert!(SECTIONS.iter().any(|x| x.id == s.section), "unknown section of {}", s.key);
        }
        for sec in SECTIONS {
            assert!(sch.settings.iter().any(|s| s.section == sec.id), "empty section {}", sec.id);
        }
    }

    #[test]
    fn guarded_flags_come_from_the_guard() {
        let sch = schema();
        let guarded: Vec<_> = sch.settings.iter().filter(|s| s.guarded).collect();
        // every guarded key of the guard belongs to exactly one setting, except the keys of
        // the lists with their own commands
        for g in crate::config_guard::GUARDED_KEYS
            .iter()
            .filter(|g| !g.starts_with("hub.") && !NOT_SETTINGS_KEYS.contains(g))
        {
            let n = guarded.iter().filter(|s| s.guard_key == Some(*g)).count();
            assert_eq!(n, 1, "guard key {g}");
        }
        let get = |k: &str| sch.settings.iter().find(|s| s.key == k).unwrap();
        assert!(get("policy.max_grant_secs").guarded);
        assert_eq!(get("policy.max_grant_secs").guard_key, Some("policy.max_grant"));
        assert!(!get("autostart_daemon").guarded);
        assert!(!get("gui.autostart_on_approval").guarded);
        assert!(setting_for_guard_key("policy.allow_reveal").is_some());
    }

    #[test]
    fn defaults_validate_and_examples_differ() {
        for s in schema().settings {
            assert!(validate_value(&s, &s.default).is_ok(), "default of {}", s.key);
            let ex = example_value(&s);
            assert!(validate_value(&s, &ex).is_ok(), "example of {}: {ex}", s.key);
            assert_ne!(ex, s.default, "example of {} equals the default", s.key);
        }
    }

    #[test]
    fn validation_bounds_and_types() {
        let s = |k: &str| setting(k).unwrap();
        assert!(validate_value(&s("policy.allow_reveal"), &json!("yes")).is_err());
        assert!(validate_value(&s("policy.verify_max_per_hour"), &json!(0)).is_err());
        assert!(validate_value(&s("policy.verify_max_per_hour"), &json!(100)).is_ok());
        assert!(validate_value(&s("policy.verify_max_per_hour"), &json!(101)).is_err());
        assert!(validate_value(&s("policy.default_renew_secs"), &json!(59)).is_err());
        assert!(validate_value(&s("policy.default_renew_secs"), &json!(60)).is_ok());
        assert!(validate_value(&s("approver.cli_session"), &json!("9h")).is_err());
        assert!(validate_value(&s("approver.cli_session"), &json!("8h")).is_ok());
        assert!(validate_value(&s("approver.cli_session"), &json!("soon")).is_err());
        assert!(validate_value(&s("approver.cli_presence"), &json!("maybe")).is_err());
        assert!(validate_value(&s("approver.methods"), &json!(["pin", "face"])).is_err());
        assert!(validate_value(&s("relay.shared_max_grant"), &json!("once")).is_ok());
        assert!(validate_value(&s("approver.cli_session"), &json!("once")).is_err());
        assert!(validate_value(&s("mcp.max_exec_timeout"), &json!("24h")).is_ok());
        assert!(validate_value(&s("mcp.max_exec_timeout"), &json!("25h")).is_err());
        assert!(validate_value(&s("mcp.max_exec_timeout"), &json!("never")).is_err());
        assert!(validate_value(&s("mcp.default_exec_timeout"), &json!("0")).is_err());
        assert_eq!(guard_key_of("mcp.max_exec_timeout"), Some("mcp.max_exec_timeout"));
        assert_eq!(guard_key_of("mcp.default_exec_timeout"), None);
        assert!(validate_value(&s("ssh_agent.socket"), &json!("relative/x")).is_err());
        assert!(validate_value(&s("ssh_agent.keys"), &json!([""])).is_err());
        assert!(
            validate_value(&s("credential_helpers.docker"), &json!([{"server": "x"}])).is_err()
        );
        assert!(
            validate_value(
                &s("credential_helpers.docker"),
                &json!([{"server": "x", "item": "y", "bogus": "z"}])
            )
            .is_err()
        );
        assert!(
            validate_value(
                &s("credential_helpers.git"),
                &json!([{"host": "x", "item": "y", "path_prefix": ""}])
            )
            .is_ok()
        );
        // null removes
        assert!(validate_value(&s("policy.allow_reveal"), &Value::Null).is_ok());
    }

    #[test]
    fn cli_values_parse() {
        let s = |k: &str| setting(k).unwrap();
        assert_eq!(parse_cli_value(&s("policy.allow_reveal"), "Yes"), Ok(json!(true)));
        assert!(parse_cli_value(&s("policy.allow_reveal"), "maybe").is_err());
        assert_eq!(parse_cli_value(&s("policy.max_grant_secs"), "8h"), Ok(json!(28_800)));
        assert_eq!(parse_cli_value(&s("policy.max_grant_secs"), "90"), Ok(json!(90)));
        assert_eq!(parse_cli_value(&s("lock.idle_lock_secs"), "off"), Ok(json!(0)));
        assert_eq!(parse_cli_value(&s("approver.cli_session"), "20m"), Ok(json!("20m")));
        assert_eq!(
            parse_cli_value(&s("approver.methods"), "pin, password"),
            Ok(json!(["pin", "password"]))
        );
        assert_eq!(
            parse_cli_value(&s("ssh_forward.ssh_clients"), "[\"ssh\",\"mosh\"]"),
            Ok(json!(["ssh", "mosh"]))
        );
        assert_eq!(parse_cli_value(&s("ssh_agent.keys"), ""), Ok(json!([])));
        assert!(parse_cli_value(&s("credential_helpers.git"), "gitlab").is_err());
        assert!(parse_cli_value(&s("limits.attachment_max_bytes"), "10M").is_err());
    }

    /// The GUI tests and the mock API render from a copy of the schema checked in at
    /// `crates/sesa-gui/ui/src/lib/settings-schema.json`; this test keeps it equal to the Rust
    /// schema. Regenerate with `SESA_UPDATE_FIXTURES=1 cargo test -p sesa-core config_schema`.
    #[test]
    fn ui_fixture_matches_the_schema() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sesa-gui/ui/src/lib/settings-schema.json");
        let mut schema = schema();
        // the checked-in copy holds the Linux defaults; this one differs per platform
        if let Some(s) = schema.settings.iter_mut().find(|s| s.key == "approver.cli") {
            assert_eq!(s.default, serde_json::json!(!cfg!(windows)));
            s.default = serde_json::json!(true);
        }
        let want = serde_json::to_string_pretty(&schema).unwrap() + "\n";
        if std::env::var_os("SESA_UPDATE_FIXTURES").is_some() {
            std::fs::write(&path, &want).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            have == want,
            "{} is out of date: run `SESA_UPDATE_FIXTURES=1 cargo test -p sesa-core config_schema`",
            path.display()
        );
    }

    #[test]
    fn effective_values_follow_the_config() {
        let cfg =
            Config::from_toml_str("[policy]\nallow_reveal = true\n[send]\nmax_expiry = \"2d\"\n")
                .unwrap();
        let v = effective_values(&cfg);
        assert_eq!(v["policy.allow_reveal"], json!(true));
        assert_eq!(v["send.max_expiry"], json!("2d"));
        assert_eq!(v["policy.max_grant_secs"], Value::Null);
        assert_eq!(v["relay.ssh_agent"], json!(false));
        assert_eq!(v.len(), schema().settings.len());
    }
}

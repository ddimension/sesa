//! Command line definition (clap derive).

use std::path::PathBuf;

use clap::{
    ArgGroup, ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};

/// Exit code table appended to the top-level help.
const EXIT_CODES: &str = "\
Exit codes:
  0  success
  1  error
  2  usage error
  3  access denied / request denied or timed out
  4  daemon not reachable
  5  account locked or not authorized
  6  request pending (--no-wait)
`sesa run` returns the exit code of the child once it has started.";

#[derive(Parser, Debug)]
#[command(name = "sesa", version, about = "Approval-based secret access for agents", after_help = EXIT_CODES)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct Cli {
    /// Daemon socket (default: $SESA_SOCKET, [paths].socket, $XDG_RUNTIME_DIR/sesa/sesad.sock)
    #[cfg_attr(
        windows,
        arg(
            help = r"Daemon socket (default: %SESA_SOCKET%, [paths].socket, %LOCALAPPDATA%\sesa\run\sesad.sock)"
        )
    )]
    #[arg(long, global = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,
    /// Configuration file (default: $SESA_CONFIG or $XDG_CONFIG_HOME/sesa/config.toml)
    #[cfg_attr(
        windows,
        arg(help = r"Configuration file (default: %SESA_CONFIG% or %APPDATA%\sesa\config.toml)")
    )]
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Machine-readable JSON output and no interactive prompts
    #[arg(long, global = true)]
    pub json: bool,
    /// Act on the attached hub `NAME` (`sesa hub attach`) instead of this computer: approver
    /// commands only (status, pending, approve, decide, unlock, lock, log, config ...). The local
    /// daemon signs for the hub after its own presence check.
    #[arg(long, global = true, value_name = "NAME", visible_alias = "target")]
    pub hub: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Parses the process arguments; for `sesa run` additionally records the command line
    /// order of `--item` / `--map` / `--grant` (each `--map` binds to the preceding `--item`).
    pub fn parse_ordered() -> Self {
        let matches = Self::command().get_matches();
        let mut cli = Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
        if let Command::Run(r) = &mut cli.command
            && let Some(sub) = matches.subcommand_matches("run")
        {
            r.access.order = ordered_tokens(sub);
            r.access.file = r.file.clone();
        }
        if let Command::Ssh(r) = &mut cli.command
            && let Some(sub) = matches.subcommand_matches("ssh")
        {
            r.access.order = ordered_tokens(sub);
        }
        cli
    }
}

/// The `run`/`ssh` item options in command line order, which clap does not keep across options.
fn ordered_tokens(m: &ArgMatches) -> Vec<Tok> {
    let mut v: Vec<(usize, Tok)> = Vec::new();
    for (id, mk) in [
        ("item", Tok::Item as fn(String) -> Tok),
        ("map", Tok::Map),
        ("grant", Tok::Grant),
        ("secret", Tok::Secret),
        ("file", Tok::File),
    ] {
        // `sesa ssh` has no `--file`: asking clap for an unknown id panics in debug builds
        if m.try_contains_id(id).is_err() {
            continue;
        }
        if let (Some(idx), Some(vals)) = (m.indices_of(id), m.get_many::<String>(id)) {
            v.extend(idx.zip(vals).map(|(i, val)| (i, mk(val.clone()))));
        }
    }
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, t)| t).collect()
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum Command {
    // ---- approver ----
    /// Show accounts with their state and the number of pending requests (`--verbose`: daemon,
    /// relays, agents, counters, endpoints; `--json`: the full report for monitoring)
    Status {
        /// Human-readable report: daemon, accounts, relays, agents, counters and endpoints
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Window of the counters: 1h, 24h or 7d (with --verbose or --json; default 24h)
        #[arg(long, value_name = "WINDOW", value_parser = ["1h", "24h", "7d"])]
        window: Option<String>,
    },
    /// CLI approver session: presence check on this terminal (PIN, master password, polkit,
    /// fingerprint), `lock` ends it (the daemon enforces this, see docs/security/threat-model.md)
    Approver {
        #[command(subcommand)]
        cmd: ApproverCmd,
    },
    /// Log in to / unlock an account (prompts for master password, TOTP, browser)
    Login(LoginArgs),
    /// Unlock a locked account: quick unlock (PIN, polkit, fingerprint) if available, else the
    /// full login
    Unlock(UnlockArgs),
    /// Enable, disable or show quick unlock (PIN / polkit / fingerprint after a lock)
    #[command(name = "quick-unlock")]
    QuickUnlock {
        #[command(subcommand)]
        cmd: QuickUnlockCmd,
    },
    /// Lock one account or all accounts
    Lock { account: Option<String> },
    /// Connect the live updates of one account or all accounts now, instead of at the next
    /// scheduled attempt
    Reconnect { account: Option<String> },
    /// Interactive approver: decide pending and incoming requests on the terminal; with a
    /// request id: approve that one request headlessly
    Approve(ApproveArgs),
    /// List pending requests
    Pending,
    /// Decide a pending request (headless)
    Decide(DecideArgs),
    /// List grants, or edit one (`sesa grants edit <grant-id> ...`)
    #[command(args_conflicts_with_subcommands = true)]
    Grants {
        /// Only grants of this agent (id or name)
        #[arg(long)]
        agent: Option<String>,
        #[command(subcommand)]
        cmd: Option<GrantsCmd>,
    },
    /// Revoke a grant
    Revoke { grant_id: String },
    /// List, remove agents or change their renewal interval
    #[command(args_conflicts_with_subcommands = true)]
    Agents {
        #[command(subcommand)]
        cmd: Option<AgentsCmd>,
    },
    /// Show the audit log
    Log {
        /// Number of entries
        #[arg(short, default_value_t = 20)]
        n: usize,
        /// Keep printing new entries
        #[arg(long)]
        follow: bool,
        /// Only entries whose caller or detail contains this text (case-insensitive), e.g. a
        /// container id, image or compose service
        #[arg(long, value_name = "TEXT")]
        container: Option<String>,
    },
    /// List the items inside the search scope of an agent identity (names and fields only,
    /// never values; humans browse items in the sesa GUI), or set an item policy
    #[command(args_conflicts_with_subcommands = true)]
    Items {
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[command(flatten)]
        token: TokenArg,
        #[command(subcommand)]
        cmd: Option<ItemsCmd>,
    },
    /// Field picker: choose an item and fields, print mapping / command / profile
    Pick(PickArgs),
    /// Manage profiles (saved item + mapping)
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Manage Vaultwarden servers in config.toml
    #[command(subcommand)]
    Server(ServerCmd),
    /// Manage accounts in config.toml
    #[command(subcommand)]
    Account(AccountCmd),

    /// Control the daemon: status, start, stop, restart, reload
    #[command(subcommand)]
    Daemon(DaemonCmd),

    /// Read and change settings of config.toml (get, set, unset) and decide on held changes that
    /// weaken a guarded setting (pending, accept, reject)
    #[command(subcommand)]
    Config(ConfigCmd),

    /// Export the settings (servers, accounts without login data, config.toml settings) as a
    /// TOML file for another host. Never contains agents, grants, tokens, keys or passwords
    Export(ExportArgs),

    /// Import settings exported on another host: shows what would change, then asks
    Import(ImportArgs),

    /// Relay mode on a remote host: pair with the laptop daemon, show the relay state
    #[command(subcommand)]
    Relay(RelayCmd),

    /// Carry a socket over stdin and stdout (run by a desktop's sesad over ssh, not by hand):
    /// the Linux end of a link from a Windows desktop or with `[ssh_forward] link = "stdio"`
    #[command(name = "link-stdio")]
    LinkStdio(LinkStdioArgs),

    /// Set up and manage remote hosts (ssh relay): add, list, status, upgrade, remove
    #[command(subcommand)]
    Remote(RemoteCmd),

    /// Hub mode (`sesad --hub`): gateways that the hub reaches through outbound ssh tunnels
    #[command(subcommand)]
    Hub(HubCmd),

    /// Check the installation (binaries in PATH, daemon, systemd unit, polkit, GUI and tray) and
    /// the attached hubs; prints ok/warn/fail per check with the command that fixes it. Changes
    /// nothing; exit code 1 if a check failed. `--hub NAME` checks that attached hub.
    #[cfg_attr(windows, command(about = "Check the installation (binaries in PATH, daemon, logon task, GUI) and the attached hubs; prints ok/warn/fail per check with the command that fixes it. Changes nothing; exit code 1 if a check failed. `--hub NAME` checks that attached hub.", long_about = None))]
    Doctor {
        /// Check all attached hubs (link, ssh block, version)
        #[arg(long)]
        all_hubs: bool,
    },

    // ---- agent ----
    /// Pair this agent with the daemon (waits for approval)
    Pair(PairArgs),
    /// Run a command with secrets injected as environment variables (output is masked)
    Run(RunArgs),
    /// Run a command on a remote host through ssh (approved as `ssh <host> <command>`; vault
    /// key or local ssh-agent; secrets for the remote command go over ssh's stdin)
    Ssh(SshArgs),
    /// Copy a file or directory to or from a remote host (sftp; approved as
    /// `scp-up|scp-down <host>:<remote> <local>`; local paths stay inside the project)
    Scp(ScpArgs),
    /// Connect to HOST:PORT through a SOCKS or HTTP proxy and copy stdin/stdout (for
    /// `ProxyCommand sesa proxy-connect socks5h://127.0.0.1:1080 %h %p` in the ssh config)
    ProxyConnect(ProxyConnectArgs),
    /// Print secret values (reveal; denied unless policy allow_reveal = true)
    Get(GetArgs),
    /// Extend the agent lease
    Renew(TokenArg),
    /// List the grants of this agent
    MyGrants(TokenArg),
    /// Run the stdio MCP server for AI agents (values never reach the model)
    Mcp(McpArgs),
    /// Create secrets that sesa generates (agent) and list them
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Share a secret with a third party through a Bitwarden Send link (agent; a human approves
    /// every time and the value never passes through the agent)
    Share(Box<ShareArgs>),
    /// Compare a candidate with a stored field WITHOUT revealing it: prints `match` or
    /// `no_match` (exit 0 or 7). The candidate comes from a file, a command or stdin
    Verify(VerifyArgs),
    /// Sign in (or register) with a passkey of a vault item: prints the WebAuthn response as
    /// JSON after your approval; the private key stays in the daemon
    Passkey {
        #[command(subcommand)]
        cmd: PasskeyCmd,
    },

    // ---- approver ----
    /// Sends created through sesa: list (default) or revoke
    Sends {
        #[command(subcommand)]
        cmd: Option<SendsCmd>,
    },
    /// Host inventory of ssh_exec: list, show, forget, rekey, probe (approver)
    #[command(subcommand)]
    Hosts(HostsCmd),
    /// Inbox of agent-created secrets: list, show, place, discard
    #[command(subcommand)]
    Inbox(InboxCmd),
    /// ssh-agent served by sesad (SSH-key items, per-use approval): status, env, keys
    #[command(name = "ssh-agent", subcommand)]
    SshAgent(SshAgentCmd),
    /// Docker / podman credential helper (`docker-credential-sesa`): setup, status, import of
    /// plaintext `auths`. The helper is found by docker on PATH (`scripts/install.sh` links it
    /// into ~/bin)
    #[command(subcommand)]
    Docker(DockerCmd),
    /// git credential helper (`git-credential-sesa`): setup and status. git resolves
    /// `credential.helper sesa` to the executable `git-credential-sesa` on PATH
    #[command(subcommand)]
    Git(GitCmd),
    /// Vault-compatible read-only API (Terraform `vault` provider and other Vault clients):
    /// token, status. Use `sesa run --vault -- CMD` to run a tool with a short-lived token
    #[command(subcommand)]
    Vault(VaultCmd),
    /// OIDC workload identity (CI jobs): list the trusted issuers, check a token
    #[command(subcommand)]
    Oidc(OidcCmd),
    /// Set up a tool to use sesa: `terraform` (Vault API snippet), `docker`, `git`; `--list`
    Integrate {
        /// List the available integrations
        #[arg(long)]
        list: bool,
        #[command(subcommand)]
        cmd: Option<IntegrateCmd>,
    },
    /// Hooks of agent programs (run by the agent program, not by hand): `claude-code-pretooluse`, `opencode`
    #[command(subcommand, hide = true)]
    Hook(HookCmd),
    /// Run a docker / git credential helper action (what `docker-credential-sesa` and
    /// `git-credential-sesa` do; reads stdin, writes the protocol answer to stdout)
    #[command(name = "credential-helper", hide = true)]
    CredentialHelper {
        #[arg(value_enum)]
        helper: HelperArg,
        /// get, store, erase or list
        action: String,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HelperArg {
    Docker,
    Git,
}

impl HelperArg {
    /// Protocol value sent to the daemon.
    pub const fn into_proto(self) -> sesa_client::proto::HelperKind {
        match self {
            Self::Docker => sesa_client::proto::HelperKind::Docker,
            Self::Git => sesa_client::proto::HelperKind::Git,
        }
    }
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum SendsCmd {
    /// List the Sends created through sesa (id, item, recipient, expiry, accesses, state)
    List,
    /// Delete a Send on the server: the link stops working at once
    Revoke { id: String },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum DeliverArg {
    Agent,
    Approver,
}

impl DeliverArg {
    /// Protocol value sent to the daemon.
    pub const fn into_proto(self) -> sesa_client::proto::SendDeliver {
        match self {
            Self::Agent => sesa_client::proto::SendDeliver::Agent,
            Self::Approver => sesa_client::proto::SendDeliver::Approver,
        }
    }
}

/// Subcommands of `sesa passkey` (ADR 0046).
#[derive(Debug, Subcommand)]
pub enum PasskeyCmd {
    /// WebAuthn assertion: sign a challenge with a stored passkey (exit 3 if denied)
    Get(Box<PasskeyGetArgs>),
    /// Register a new passkey and store it in a login item (always approved by a human)
    Create(Box<PasskeyCreateArgs>),
}

/// Arguments of `sesa passkey get`.
#[derive(Debug, Args)]
pub struct PasskeyGetArgs {
    /// Relying party id (a host name)
    #[arg(long, value_name = "ID")]
    pub rp_id: String,
    /// Origin of the page, e.g. `https://sso.example.org`
    #[arg(long, value_name = "URL")]
    pub origin: String,
    /// Challenge of the relying party (base64url)
    #[arg(long, value_name = "B64URL", allow_hyphen_values = true)]
    pub challenge: String,
    /// Allowed credential id (base64url; repeatable)
    #[arg(long, value_name = "ID", allow_hyphen_values = true)]
    pub allow: Vec<String>,
    /// Item that holds the passkey (default: the one in your search scope; else you pick)
    #[arg(long, value_name = "REF")]
    pub item: Option<String>,
    /// Why the sign-in is needed (shown to the approver, audited)
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Agent token options
    #[command(flatten)]
    pub token: TokenArg,
}

/// Arguments of `sesa passkey create`.
#[derive(Debug, Args)]
pub struct PasskeyCreateArgs {
    /// Relying party id (a host name)
    #[arg(long, value_name = "ID")]
    pub rp_id: String,
    /// Relying party name
    #[arg(long, value_name = "NAME")]
    pub rp_name: Option<String>,
    /// Origin of the page, e.g. `https://sso.example.org`
    #[arg(long, value_name = "URL")]
    pub origin: String,
    /// Challenge of the relying party (base64url)
    #[arg(long, value_name = "B64URL", allow_hyphen_values = true)]
    pub challenge: String,
    /// User handle of the relying party (base64url)
    #[arg(long, value_name = "B64URL", allow_hyphen_values = true)]
    pub user_id: String,
    /// User name of the account
    #[arg(long, value_name = "NAME")]
    pub user_name: String,
    /// Display name of the account
    #[arg(long, value_name = "NAME")]
    pub user_display_name: Option<String>,
    /// Credential id that must not exist yet (base64url; repeatable)
    #[arg(long, value_name = "ID", allow_hyphen_values = true)]
    pub exclude: Vec<String>,
    /// Existing login item that receives the passkey (default: a new item in the inbox)
    #[arg(long, value_name = "REF", conflicts_with_all = ["name", "org", "collection", "folder"])]
    pub item: Option<String>,
    /// Name of the new item
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Suggested organization of the new item
    #[arg(long, value_name = "ORG")]
    pub org: Option<String>,
    /// Suggested collection of the new item (repeatable)
    #[arg(long, value_name = "COLLECTION")]
    pub collection: Vec<String>,
    /// Suggested folder of the new item
    #[arg(long, value_name = "FOLDER")]
    pub folder: Option<String>,
    /// Why the passkey is needed (shown to the approver, audited)
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Agent token options
    #[command(flatten)]
    pub token: TokenArg,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("source").required(true).args(["candidate_file", "candidate_command", "candidate_stdin"])))]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct VerifyArgs {
    /// Item to compare with (name, UUID, vw:// reference, uri:URL or a remembered secret_id)
    #[arg(long, value_name = "REF", required_unless_present = "grant")]
    pub item: Option<String>,
    /// Use the item of this grant instead of --item
    #[arg(long, value_name = "GRANT_ID")]
    pub grant: Option<String>,
    /// Field to compare: password, username, totp, notes, field:NAME, attachment:NAME, ...
    #[arg(long, value_name = "SELECTOR")]
    pub field: String,
    /// Take the candidate from this file (attachments: the file bytes are compared)
    #[arg(long, value_name = "PATH")]
    pub candidate_file: Option<PathBuf>,
    /// Take the candidate from the standard output of the command after `--` (the approver
    /// approves the command itself)
    #[arg(long)]
    pub candidate_command: bool,
    /// Take the candidate from standard input
    #[arg(long)]
    pub candidate_stdin: bool,
    /// What of the file / output is the candidate: whole (default; one trailing newline is
    /// trimmed), env:KEY, json:/pointer, yaml:a.b.c, regex:PATTERN (one capture group)
    #[arg(long, value_name = "SPEC", default_value = "whole")]
    pub extract: String,
    /// Why the compare is needed (shown to the approver, audited)
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Do not wait for the approval; exit 6 with the request id if approval is needed
    #[arg(long)]
    pub no_wait: bool,
    #[command(flatten)]
    pub token: TokenArg,
    /// Command and arguments of --candidate-command (after `--`)
    #[arg(last = true, value_name = "CMD")]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("what").required(true).args(["field", "attachment"])))]
#[expect(clippy::struct_excessive_bools, reason = "each bool is its own command line flag")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ShareArgs {
    /// Item to share from (name, UUID, vw:// reference or uri:URL)
    #[arg(long, value_name = "REF")]
    pub item: String,
    /// Field selector to share (password, username, totp, notes, field:NAME, ...);
    /// repeatable or comma separated; several fields become `key: value` lines
    #[arg(long, value_name = "SELECTOR", value_delimiter = ',')]
    pub field: Vec<String>,
    /// Share an attachment (file Send) instead of fields
    #[arg(long, value_name = "NAME")]
    pub attachment: Option<String>,
    /// Who receives the link (shown to the approver)
    #[arg(long, value_name = "TEXT")]
    pub recipient: Option<String>,
    /// Why the secret is shared (shown to the approver)
    #[arg(long)]
    pub reason: String,
    /// How often the link may be opened (default 1; the policy caps it)
    #[arg(long, value_name = "N")]
    pub max_access: Option<u32>,
    /// Lifetime of the link, e.g. 2h, 24h, 2d (default 24h; the policy caps it)
    #[arg(long, value_name = "DURATION")]
    pub expires: Option<String>,
    /// Protect the link with a password that only the approver gets
    #[arg(long)]
    pub password: bool,
    /// Hide the sender's email on the Send page (default)
    #[arg(long, conflicts_with = "show_email")]
    pub hide_email: bool,
    /// Show the sender's email on the Send page
    #[arg(long)]
    pub show_email: bool,
    /// Who should receive the URL; the daemon policy decides (default: only the approver)
    #[arg(long, value_enum)]
    pub deliver: Option<DeliverArg>,
    /// Do not wait for the approval; exit 6 with the request id
    #[arg(long)]
    pub no_wait: bool,
    #[command(flatten)]
    pub token: TokenArg,
}

/// Limits of a send request that the approver may change (headless path).
#[derive(Args, Debug, Default, Clone)]
pub struct SendLimitArgs {
    /// Send requests only: maximum number of accesses
    #[arg(long, value_name = "N", requires = "request_id")]
    pub max_access: Option<u32>,
    /// Send requests only: lifetime of the link, e.g. 24h (at most the policy maximum)
    #[arg(long, value_name = "DURATION", requires = "request_id")]
    pub expires: Option<String>,
    /// Send requests only: protect the link with a generated password (shown to you only)
    #[arg(long, requires = "request_id", conflicts_with = "no_password")]
    pub password: bool,
    /// Send requests only: no password protection
    #[arg(long, requires = "request_id")]
    pub no_password: bool,
    /// Send requests only: `approver` keeps the URL for you (a downgrade is the only change)
    #[arg(long, value_enum, requires = "request_id")]
    pub deliver: Option<DeliverArg>,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum SshAgentCmd {
    /// Show whether the ssh-agent socket is enabled/listening, the socket path and expose mode
    Status,
    /// Print `SSH_AUTH_SOCK=...; export SSH_AUTH_SOCK;` (for `eval "$(sesa ssh-agent env)"`)
    Env,
    /// List the SSH-key items: name, fingerprint, public key, and whether they are exposed
    Keys,
    /// Enable the ssh-agent in the configuration and reload sesad
    Enable,
    /// Disable the ssh-agent in the configuration and reload sesad
    Disable,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum SecretCmd {
    /// Create a new secret: sesa generates the value (it is never printed)
    New(Box<SecretNewArgs>),
    /// List the secrets of this agent (ids and status, no values)
    List(TokenOnly),
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct TokenOnly {
    #[command(flatten)]
    pub token: TokenArg,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum GenKind {
    Password,
    Passphrase,
    Hex,
    Base64,
    Uuid,
}

/// `--gen` value: kind with an optional password preset (`password:strong`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenKindArg {
    /// Kind of value.
    pub kind: GenKind,
    /// Password preset, only valid for `password`.
    pub preset: Option<String>,
}

/// Parses `KIND` or `password:PRESET`.
fn parse_gen_kind(s: &str) -> Result<GenKindArg, String> {
    let (k, p) = match s.split_once(':') {
        Some((k, p)) => (k, Some(p.to_owned())),
        None => (s, None),
    };
    let kind = <GenKind as ValueEnum>::from_str(k, true)?;
    if p.is_some() && kind != GenKind::Password {
        return Err("a preset only exists for password".into());
    }
    Ok(GenKindArg { kind, preset: p })
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ItemTypeArg {
    Login,
    Note,
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("dest").required(true).args(["name", "existing"])))]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct SecretNewArgs {
    /// Name of the NEW item
    #[arg(long)]
    pub name: Option<String>,
    /// Add/overwrite a field of this EXISTING item instead (name, UUID, vw:// reference or
    /// secret:ID); the item is not changed until an approver places the entry
    #[arg(long, value_name = "ITEM", conflicts_with_all = ["name", "type_", "username", "uri", "notes", "field", "bool_field"])]
    pub existing: Option<String>,
    /// Type of the new item
    #[arg(long = "type", value_enum, default_value = "login")]
    pub type_: ItemTypeArg,
    #[arg(long)]
    pub username: Option<String>,
    /// URI of the new item, optionally `URL=match` (domain, host, starts_with, exact, regex,
    /// never); repeatable
    #[arg(long, value_name = "URL[=MATCH]")]
    pub uri: Vec<String>,
    #[arg(long)]
    pub notes: Option<String>,
    /// Non-secret text custom field NAME=VALUE; repeatable
    #[arg(long = "field", value_name = "NAME=VALUE")]
    pub field: Vec<String>,
    /// Non-secret boolean custom field NAME=true|false; repeatable
    #[arg(long = "bool", value_name = "NAME=true|false")]
    pub bool_field: Vec<String>,
    /// Field that receives the value: password, username, totp, notes or field:NAME
    #[arg(long, value_name = "SELECTOR", default_value = "password")]
    pub target_field: String,
    /// Store a FILE as an attachment of the item: NAME=PATH (binary safe; at most
    /// `[limits] attachment_max_bytes`, default 10 MiB). The content goes straight from the
    /// file to the daemon; use it with `sesa run --file CERT=attachment:NAME`
    #[arg(long, value_name = "NAME=PATH", conflicts_with_all = ["value_stdin", "value_file"])]
    pub attach: Option<String>,
    /// What the secret is for (shown to the approver, recorded in the item)
    #[arg(long, default_value = "")]
    pub purpose: String,
    /// Placement hint: account for the approver
    #[arg(long)]
    pub account: Option<String>,
    /// Placement hint: organization
    #[arg(long)]
    pub org: Option<String>,
    /// Placement hint: collection (repeatable)
    #[arg(long)]
    pub collection: Vec<String>,
    /// Placement hint: folder
    #[arg(long)]
    pub folder: Option<String>,
    /// Generator: password[:PRESET], passphrase, hex, base64, uuid
    #[arg(long = "gen", alias = "generate", value_name = "KIND", default_value = "password", value_parser = parse_gen_kind)]
    pub gen_kind: GenKindArg,
    /// Password preset: strong_shell_safe (default), strong, config_safe, alnum. Also
    /// `--gen password:PRESET`; explicit flags override the preset
    #[arg(long, value_name = "PRESET")]
    pub preset: Option<String>,
    /// Password length (8-128, default 32)
    #[arg(long)]
    pub length: Option<u8>,
    #[arg(long)]
    pub no_lower: bool,
    #[arg(long)]
    pub no_upper: bool,
    #[arg(long)]
    pub no_digits: bool,
    /// Password symbol set: none, bitwarden (! @ # $ % ^ & *), shell_safe (@ % + = _ - . , :),
    /// config_safe (_ - .) or custom:CHARS
    #[arg(long, value_name = "SET")]
    pub symbols: Option<String>,
    /// Password: minimum number of lowercase letters
    #[arg(long, value_name = "N")]
    pub min_lower: Option<u8>,
    /// Password: minimum number of uppercase letters
    #[arg(long, value_name = "N")]
    pub min_upper: Option<u8>,
    /// Password: minimum number of digits
    #[arg(long, value_name = "N")]
    pub min_digits: Option<u8>,
    /// Password: minimum number of symbols
    #[arg(long, value_name = "N")]
    pub min_symbols: Option<u8>,
    /// Password: do not require every enabled class to appear
    #[arg(long)]
    pub no_require_each_class: bool,
    /// Avoid ambiguous characters (I l 1 O 0 o |)
    #[arg(long)]
    pub avoid_ambiguous: bool,
    /// Passphrase: number of words (3-20, default 5)
    #[arg(long)]
    pub words: Option<u8>,
    #[arg(long)]
    pub separator: Option<String>,
    #[arg(long)]
    pub capitalize: bool,
    /// Passphrase: include a number
    #[arg(long = "number")]
    pub include_number: bool,
    /// hex/base64: number of random bytes (8-1024, default 32)
    #[arg(long)]
    pub bytes: Option<u16>,
    /// Use a value read from stdin instead of generating one (origin "piped via stdin; not
    /// verified whether it was in a model context")
    #[arg(long, conflicts_with = "value_file")]
    pub value_stdin: bool,
    /// Import the value from this file (any path you can read; origin "imported-file", the
    /// path is recorded, never the content)
    #[arg(long, value_name = "FILE")]
    pub value_file: Option<PathBuf>,
    /// With --value-file / --value-stdin: strip one trailing newline (default) or keep the
    /// content as it is
    #[arg(long, value_name = "newline|none", default_value = "newline")]
    pub trim: String,
    /// With --value-file: delete the file after the secret was stored in the inbox
    #[arg(long, requires = "value_file")]
    pub remove_source: bool,
    #[command(flatten)]
    pub token: TokenArg,
}

/// `sesa hosts` (ADR 0038, X2).
#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HostsCmd {
    /// List the hosts ssh_exec knows (name, destination, host keys, remembered key, system)
    List {
        /// Only hosts whose name, destination, user, key, fingerprint or system facts contain this text
        query: Option<String>,
    },
    /// Show one host: destination, host key fingerprints, key, first and last use, system facts
    Show {
        /// Name, host name or `host:port`
        host: String,
    },
    /// Remove a host from the inventory (the next ssh_exec to it is a first contact again)
    Forget {
        host: String,
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
    },
    /// Accept the host's new keys after a deliberate change (re-scans, shows old and new
    /// fingerprints, asks for confirmation)
    Rekey {
        host: String,
        /// Do not ask for confirmation (the new keys are still shown)
        #[arg(long)]
        yes: bool,
    },
    /// Collect the system facts again (read-only ssh run with the remembered key or your own
    /// ssh-agent)
    Probe { host: String },
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum InboxCmd {
    /// List the inbox entries (no values)
    List,
    /// Show one entry: proposal, hints, provenance
    Show { secret_id: String },
    /// Place an entry into the vault (new item: choose vault/org/collections/folder;
    /// existing target: write the field)
    Place(Box<InboxPlaceArgs>),
    /// Permanently delete an entry (or, with --all/--filter, several) and revoke its grants
    Discard {
        #[arg(required_unless_present_any = ["all", "filter"], conflicts_with_all = ["all", "filter"])]
        secret_id: Option<String>,
        /// Bulk: every inbox entry
        #[arg(long, conflicts_with = "filter")]
        all: bool,
        /// Bulk: entries matching `agent=..,project=..,origin=..,kind=new|existing` (all keys
        /// optional, all must match)
        #[arg(long, value_name = "KEY=VALUE,...")]
        filter: Option<String>,
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args, Debug, Default)]
#[expect(clippy::struct_excessive_bools, reason = "each bool is its own command line flag")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct InboxPlaceArgs {
    #[arg(required_unless_present_any = ["all", "filter"], conflicts_with_all = ["all", "filter"])]
    pub secret_id: Option<String>,
    /// Bulk: place every inbox entry (sequentially, with one confirmation)
    #[arg(long, conflicts_with = "filter")]
    pub all: bool,
    /// Bulk: entries matching `agent=..,project=..,origin=..,kind=new|existing` (all keys
    /// optional, all must match)
    #[arg(long, value_name = "KEY=VALUE,...")]
    pub filter: Option<String>,
    /// Bulk: use each agent's placement hints where present; the placement flags only fill gaps
    #[arg(long)]
    pub use_hints: bool,
    /// Bulk: print the review table (no values) and change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Bulk: do not ask for confirmation (required without a terminal)
    #[arg(long)]
    pub yes: bool,
    /// Target account (default: the inbox account)
    #[arg(long)]
    pub account: Option<String>,
    /// Organization (name or id)
    #[arg(long)]
    pub org: Option<String>,
    /// Collection of that organization (name or id); repeatable
    #[arg(long)]
    pub collection: Vec<String>,
    /// Folder (name or id)
    #[arg(long)]
    pub folder: Option<String>,
    /// Create the folder if it does not exist
    #[arg(long)]
    pub create_folder: bool,
    /// Place into a NEW personal folder (`Parent/Child` nests by name); an existing folder of
    /// that name is used instead of creating a second one
    #[arg(long, value_name = "NAME", conflicts_with_all = ["folder", "create_folder", "org"])]
    pub new_folder: Option<String>,
    /// Place into a NEW collection of --org (`Parent/Child` nests by name; repeatable); an
    /// existing collection of that name is used instead. Needs a role that may create
    /// collections (owner, admin, manager)
    #[arg(long, value_name = "NAME", requires = "org")]
    pub new_collection: Vec<String>,
    /// Item policy of the placed item: `always` = every use needs a fresh confirmation
    /// (`sesa_policy` in the item), `off` = none (default)
    #[arg(long, value_name = "always|off")]
    pub confirm: Option<sesa_core::item_policy::ConfirmMode>,
    /// Personal vault, no folder (explicit default placement)
    #[arg(long, conflicts_with_all = ["org", "collection"])]
    pub personal: bool,
    /// Final item name
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub notes: Option<String>,
    /// Replace the URIs (`URL[=MATCH]`, repeatable)
    #[arg(long, value_name = "URL[=MATCH]")]
    pub uri: Vec<String>,
    /// Set a non-secret text field NAME=VALUE (repeatable)
    #[arg(long = "field", value_name = "NAME=VALUE")]
    pub field: Vec<String>,
    /// What happens to the creating agent's automatic grant: `keep` it or `revoke` it. Without
    /// the flag: the setting `[inbox] auto_grant` decides; for a proposal against an EXISTING
    /// item the grant is kept with the expiry `[inbox] existing_item_grant_expiry`
    #[arg(long, value_enum, value_name = "keep|revoke")]
    pub grant: Option<GrantChoice>,
    /// New expiry of the kept grant, counted from now: `1h`, `1d`, ... or `never`
    #[arg(long, value_name = "DURATION|never")]
    pub grant_expires: Option<String>,
    /// Every use of the kept grant needs a fresh confirmation
    #[arg(long)]
    pub grant_confirm: bool,
}

/// `sesa inbox place --grant`.
#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum GrantChoice {
    Keep,
    Revoke,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct LoginArgs {
    pub account: String,
    /// Read the master password from the first line of stdin instead of prompting (a TOTP code,
    /// if the account needs one, is read from the second line; for automation)
    #[arg(long)]
    pub password_stdin: bool,
    /// Use "login with device": approve the login on another logged-in device (phone, desktop
    /// app) after comparing the fingerprint phrase; no master password is typed
    #[arg(long, conflicts_with = "password_stdin")]
    pub device: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct UnlockArgs {
    /// Account (default: the only locked account)
    pub account: Option<String>,
    /// Read the PIN from stdin instead of prompting (automation)
    #[arg(long)]
    pub pin: bool,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum QuickUnlockCmd {
    /// Enable quick unlock for an unlocked account (PIN is prompted, or read with --pin-stdin)
    Enable {
        account: Option<String>,
        /// pin, polkit, fprint, hello (Windows) or `touch_id` (macOS) (default: the configured method)
        #[arg(long)]
        method: Option<String>,
        /// Maximum age since the last full unlock, e.g. 24h (default: the configured lifetime)
        #[arg(long)]
        lifetime: Option<String>,
        /// Read the PIN from the first line of stdin (automation)
        #[arg(long)]
        pin_stdin: bool,
    },
    /// Disable quick unlock and wipe the wrapped key
    Disable { account: Option<String> },
    /// Show the quick unlock state of the accounts
    Status,
}

/// Container binding of a grant (ADR 0031): the caller must run in a matching container.
#[derive(Args, Debug, Default, Clone)]
pub struct ContainerBindArgs {
    /// Caller must run in a container whose image matches this glob (`ghcr.io/x/y` matches
    /// every tag, `ghcr.io/x/y:1.2` pins it)
    #[arg(long, value_name = "GLOB")]
    pub container_image: Option<String>,
    /// Caller's container image must have this digest (`sha256:...`)
    #[arg(long, value_name = "DIGEST")]
    pub container_image_id: Option<String>,
    /// Caller's container must belong to this docker compose project
    #[arg(long, value_name = "NAME")]
    pub compose_project: Option<String>,
    /// Caller's container must be this docker compose service
    #[arg(long, value_name = "NAME")]
    pub compose_service: Option<String>,
    /// Caller's container must be the devcontainer of this host folder
    #[arg(long, value_name = "DIR")]
    pub devcontainer_folder: Option<String>,
}

impl ContainerBindArgs {
    /// True if any container flag was given.
    pub fn any(&self) -> bool {
        self.binding().is_some()
    }

    /// The binding the flags describe (empty = none).
    pub fn binding(&self) -> Option<sesa_core::container::ContainerBinding> {
        sesa_core::container::ContainerBinding {
            image: self.container_image.clone(),
            image_id: self.container_image_id.clone(),
            compose_project: self.compose_project.clone(),
            compose_service: self.compose_service.clone(),
            devcontainer_folder: self.devcontainer_folder.clone(),
        }
        .normalized()
    }
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("decision").required(true).args(["approve", "deny"])))]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct DecideArgs {
    pub request_id: String,
    #[arg(long)]
    pub approve: bool,
    #[arg(long)]
    pub deny: bool,
    /// once, 15m, 1h, 8h, 1d, 7d, 30d, unlimited (default 1h)
    #[arg(long)]
    pub duration: Option<String>,
    /// Agent renewal interval (pairing / lease renewal), e.g. 1h
    #[arg(long)]
    pub renew: Option<String>,
    /// Narrowed mapping replacing the requested one; for an item-less request the chosen
    /// TARGET=selector entries
    #[arg(long = "mapping", visible_alias = "map")]
    pub mapping: Option<String>,
    /// Item chosen for an item-less request (name, UUID or vw:// reference; see `sesa pending`)
    #[arg(long, value_name = "REF")]
    pub item: Option<String>,
    /// Item-less request with several targets: one item per group of targets, e.g.
    /// `--group netbox NB_TOKEN=password --group switch SW_PASS=password` (repeatable)
    #[arg(long, num_args = 2, value_names = ["REF", "MAPPING"])]
    pub group: Vec<String>,
    /// Extend this existing grant of the agent instead of creating a new grant
    #[arg(long, value_name = "GRANT")]
    pub extend: Option<String>,
    /// Note for the decision (master password re-prompt items need none: it is added)
    #[arg(long)]
    pub note: Option<String>,
    /// New grants: every use of the grant needs a fresh confirmation
    #[arg(long)]
    pub confirm_each_use: bool,
    /// What the agent may see of command output: masked (default), exit-code-only, none
    #[arg(long, value_name = "MODE")]
    pub output_mode: Option<String>,
    /// Bind the grant to commands matching this glob (`*`, `?`) over the whole command line
    #[arg(long, value_name = "GLOB")]
    pub command_pattern: Option<String>,
    /// Pairing only: search scope entry for the new agent (repeatable, entry syntax of
    /// `sesa agents scope add`); replaces the agent's proposal
    #[arg(long, value_name = "ENTRY")]
    pub scope: Vec<String>,
    /// Pairing only: give the new agent no search scope (ignores the agent's proposal)
    #[arg(long, conflicts_with = "scope")]
    pub no_scope: bool,
    /// Relay pairing only: trust level of the relay (default shared)
    #[arg(long, value_name = "shared|personal", value_parser = parse_trust)]
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// Requests through a relay: trust this remote agent as a single-user account (`personal`)
    /// or limit it as `shared`, whatever the relay's level (every user of the remote account
    /// who can read the agent's token can use its grants)
    #[arg(long, value_name = "personal|shared", value_parser = parse_trust)]
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
    /// CI workloads: claim constraint of the new grant, `claim=pattern` (repeatable; `*` and `?`
    /// match). Default: project_path, ref_protected and environment of the presented token
    #[arg(long = "claim", value_name = "CLAIM=PATTERN")]
    pub claims: Vec<String>,
    /// New grants (and the new agent): bind to the caller's container
    #[command(flatten)]
    pub container: ContainerBindArgs,
    #[command(flatten)]
    pub send: SendLimitArgs,
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ApproveArgs {
    /// Approve this request without prompts (needed when there is no terminal); without it
    /// `sesa approve` runs the interactive approver
    pub request_id: Option<String>,
    /// Instead of approving: choose another login for an ssh request (key = pick an SSH key,
    /// password = pick a login item, agent = the caller's own ssh-agent, su-password or
    /// enable-password = pick the item of that password). The request is withdrawn and asked
    /// again with the new login; `sesa pending --json` shows what a request offers (`repick`)
    #[arg(
        long,
        value_name = "key|password|agent|su-password|enable-password",
        requires = "request_id",
        conflicts_with_all = ["item", "group", "map", "duration", "command_pattern", "extend"]
    )]
    pub repick: Option<String>,
    /// With --repick key|password|agent: the jump host whose login is meant (1 = the first hop)
    /// instead of the destination
    #[arg(long, value_name = "N", requires = "repick")]
    pub hop: Option<u8>,
    /// Item for an item-less request (name, UUID or vw:// reference)
    #[arg(long, value_name = "REF", requires = "request_id")]
    pub item: Option<String>,
    /// One item per group of targets (item-less request with several targets), repeatable
    #[arg(long, num_args = 2, value_names = ["REF", "MAPPING"], requires = "request_id")]
    pub group: Vec<String>,
    /// Mapping: the chosen TARGET=selector entries (item-less) or a narrowed mapping
    #[arg(long = "map", visible_alias = "mapping", requires = "request_id")]
    pub map: Option<String>,
    /// once, 15m, 1h, 8h, 1d, 7d, 30d, unlimited (default 1h)
    #[arg(long, requires = "request_id")]
    pub duration: Option<String>,
    /// Agent renewal interval, e.g. 1h
    #[arg(long, requires = "request_id")]
    pub renew: Option<String>,
    /// Extend this existing grant instead of creating a new grant
    #[arg(long, value_name = "GRANT", requires = "request_id")]
    pub extend: Option<String>,
    /// masked (default), exit-code-only, none
    #[arg(long, value_name = "MODE", requires = "request_id")]
    pub output_mode: Option<String>,
    /// Bind the grant to commands matching this glob
    #[arg(long, value_name = "GLOB", requires = "request_id")]
    pub command_pattern: Option<String>,
    /// Pairing only: search scope entry for the new agent (repeatable); replaces the proposal
    #[arg(long, value_name = "ENTRY", requires = "request_id")]
    pub scope: Vec<String>,
    /// Pairing only: give the new agent no search scope
    #[arg(long, requires = "request_id", conflicts_with = "scope")]
    pub no_scope: bool,
    /// Note for the decision (re-prompt items need none: it is added)
    #[arg(long, requires = "request_id")]
    pub note: Option<String>,
    /// New grants: every use of the grant needs a fresh confirmation
    #[arg(long, requires = "request_id")]
    pub confirm_each_use: bool,
    /// Relay pairing only: trust level of the relay (default shared)
    #[arg(long, value_name = "shared|personal", value_parser = parse_trust, requires = "request_id")]
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// Requests through a relay: trust this remote agent as a single-user account (`personal`)
    /// or limit it as `shared`, whatever the relay's level
    #[arg(long, value_name = "personal|shared", value_parser = parse_trust, requires = "request_id")]
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
    /// CI workloads: claim constraint of the new grant, `claim=pattern` (repeatable). Default:
    /// project_path, ref_protected and environment of the presented token
    #[arg(long = "claim", value_name = "CLAIM=PATTERN", requires = "request_id")]
    pub claims: Vec<String>,
    /// New grants (and the new agent): bind to the caller's container
    #[command(flatten)]
    pub container: ContainerBindArgs,
    #[command(flatten)]
    pub send: SendLimitArgs,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ApproverCmd {
    /// Open the CLI approver session of this terminal after a presence check
    Unlock {
        /// pin, password, polkit or fprint (default: the first available)
        #[arg(long, value_name = "METHOD")]
        method: Option<String>,
        /// Account whose PIN / master password is meant
        #[arg(long)]
        account: Option<String>,
    },
    /// End the CLI approver session of this terminal
    Lock,
    /// Show the approver class, the available presence methods and the session
    Status,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ItemsCmd {
    /// Set the policy of an item (`sesa_policy` custom field in the vault item)
    Policy(ItemPolicyArgs),
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ItemPolicyArgs {
    /// Item (name, UUID or vw:// reference)
    pub item: String,
    /// `always`: every use of the item (run, get, verify, ssh-sign, credential helper) needs a
    /// fresh confirmation although a grant covers it; `off`: remove the policy
    #[arg(long, value_name = "always|off")]
    pub confirm: sesa_core::item_policy::ConfirmMode,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum GrantsCmd {
    /// Edit an active grant; without flags on a terminal every attribute is prompted
    Edit(GrantEditArgs),
    /// Create a grant for an agent without a request
    Add(GrantAddArgs),
    /// Create a copy of a grant, optionally with changes
    Duplicate(GrantDuplicateArgs),
    /// Rotate the key that signs the stored grants (new key, all grants signed again)
    Rekey(GrantsRekeyArgs),
    /// Review and adopt unsigned grants (second machine after an upgrade): lists agent, item,
    /// fields, command pattern and expiry and signs them after you confirm
    Adopt(GrantsAdoptArgs),
    /// Delete the stored grants whose signature does not verify (tampered, unsigned, replayed,
    /// signer account removed); they are never served anyway
    PurgeInvalid(GrantsPurgeArgs),
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantsAdoptArgs {
    /// Account to look at (default: all unlocked accounts)
    #[arg(long)]
    pub account: Option<String>,
    /// Do not ask for confirmation (required without a terminal; the rows are still printed)
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantsPurgeArgs {
    /// Account to clean (default: all unlocked accounts)
    #[arg(long)]
    pub account: Option<String>,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantsRekeyArgs {
    /// Account whose key is rotated (default: all unlocked accounts)
    #[arg(long)]
    pub account: Option<String>,
    /// Remove the previous key from the key item instead of rotating (after your other
    /// machines have followed the last rotation)
    #[arg(long)]
    pub drop_previous: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantAddArgs {
    /// Agent (id or name)
    #[arg(long)]
    pub agent: String,
    /// Item (name, UUID or vw:// reference)
    #[arg(long)]
    pub item: String,
    /// Mapping (TARGET=selector,...), validated against the item's fields
    #[arg(long = "map", visible_alias = "mapping", value_name = "MAPPING")]
    pub map: String,
    #[arg(long)]
    pub reason: Option<String>,
    /// Validity: once, unlimited or <n>[smhd] (default 1h)
    #[arg(long, value_name = "DUR")]
    pub expires: Option<String>,
    /// masked (default), exit-code-only or none
    #[arg(long, value_name = "MODE")]
    pub output: Option<String>,
    /// Bind the grant to commands matching this glob (`*`, `?`)
    #[arg(long, value_name = "GLOB")]
    pub command_pattern: Option<String>,
    /// Caller's cwd must be below this directory
    #[arg(long, value_name = "DIR")]
    pub cwd_prefix: Option<String>,
    /// Bind to a relay host (`*` = any caller, local or remote); default: the agent's host
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,
    /// Note (master password re-prompt items need none: it is added)
    #[arg(long)]
    pub note: Option<String>,
    /// Every use of the grant needs a fresh confirmation (`--confirm-each-use=false` = off)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub confirm_each_use: Option<bool>,
    /// CI workloads: claim constraint, `claim=pattern` (repeatable)
    #[arg(long = "claim", value_name = "CLAIM=PATTERN")]
    pub claims: Vec<String>,
    /// Bind the grant to callers in a matching container (ADR 0031)
    #[command(flatten)]
    pub container: ContainerBindArgs,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantDuplicateArgs {
    /// Grant to copy
    pub grant_id: String,
    /// Validity of the copy: once, unlimited or <n>[smhd] (default: the remaining time of the
    /// original)
    #[arg(long, value_name = "DUR")]
    pub expires: Option<String>,
    /// Mapping of the copy
    #[arg(long = "map", visible_alias = "mapping", value_name = "MAPPING")]
    pub map: Option<String>,
    #[arg(long)]
    pub reason: Option<String>,
    /// masked, exit-code-only or none
    #[arg(long, value_name = "MODE")]
    pub output: Option<String>,
    /// Bind the copy to commands matching this glob (`*`, `?`)
    #[arg(long, value_name = "GLOB", conflicts_with = "clear_command_pattern")]
    pub command_pattern: Option<String>,
    /// The copy has no command restriction
    #[arg(long)]
    pub clear_command_pattern: bool,
    /// Caller's cwd must be below this directory
    #[arg(long, value_name = "DIR", conflicts_with = "clear_cwd_prefix")]
    pub cwd_prefix: Option<String>,
    /// The copy has no cwd restriction
    #[arg(long)]
    pub clear_cwd_prefix: bool,
    /// Bind the copy to this relay host (`*` = any); default: the original's
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,
    /// Note (master password re-prompt items need none: it is added)
    #[arg(long)]
    pub note: Option<String>,
    /// Container binding of the copy (replaces the original's)
    #[command(flatten)]
    pub container: ContainerBindArgs,
    /// The copy has no container restriction
    #[arg(long)]
    pub clear_container: bool,
}

#[derive(Args, Debug, Default)]
#[expect(clippy::struct_excessive_bools, reason = "each bool is its own command line flag")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GrantEditArgs {
    pub grant_id: String,
    /// New validity counted from now: once, unlimited or <n>[smhd]
    #[arg(long, value_name = "DUR")]
    pub expires: Option<String>,
    /// New mapping (TARGET=selector,...), validated against the item's fields
    #[arg(long = "map", visible_alias = "mapping", value_name = "MAPPING")]
    pub map: Option<String>,
    #[arg(long)]
    pub reason: Option<String>,
    /// masked, exit-code-only or none
    #[arg(long, value_name = "MODE")]
    pub output: Option<String>,
    /// Bind the grant to commands matching this glob (`*`, `?`)
    #[arg(long, value_name = "GLOB", conflicts_with = "clear_command_pattern")]
    pub command_pattern: Option<String>,
    /// Remove the command restriction
    #[arg(long)]
    pub clear_command_pattern: bool,
    /// Caller's cwd must be below this directory
    #[arg(long, value_name = "DIR", conflicts_with = "clear_cwd_prefix")]
    pub cwd_prefix: Option<String>,
    /// Remove the cwd restriction
    #[arg(long)]
    pub clear_cwd_prefix: bool,
    /// Bind the grant to a relay host; `*` widens it to every caller (local and remote)
    #[arg(long, value_name = "HOST", conflicts_with = "local_only")]
    pub host: Option<String>,
    /// Limit the grant to local callers (remove the host binding)
    #[arg(long)]
    pub local_only: bool,
    /// Every use of the grant needs a fresh confirmation (`--confirm-each-use=false` = off)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub confirm_each_use: Option<bool>,
    /// CI workloads: replace the claim constraints, `claim=pattern` (repeatable)
    #[arg(long = "claim", value_name = "CLAIM=PATTERN", conflicts_with = "clear_claims")]
    pub claims: Vec<String>,
    /// CI workloads: remove all claim constraints (any token of the identity matches)
    #[arg(long)]
    pub clear_claims: bool,
    /// Replace the container binding (ADR 0031); the flags given make up the whole binding
    #[command(flatten)]
    pub container: ContainerBindArgs,
    /// Remove the container binding
    #[arg(long, conflicts_with_all = ["container_image", "container_image_id", "compose_project", "compose_service", "devcontainer_folder"])]
    pub clear_container: bool,
}

impl GrantEditArgs {
    /// True if no attribute flag was given.
    pub fn no_changes(&self) -> bool {
        self.expires.is_none()
            && self.map.is_none()
            && self.reason.is_none()
            && self.output.is_none()
            && self.command_pattern.is_none()
            && !self.clear_command_pattern
            && self.cwd_prefix.is_none()
            && !self.clear_cwd_prefix
            && self.host.is_none()
            && !self.local_only
            && self.confirm_each_use.is_none()
            && self.claims.is_empty()
            && !self.clear_claims
            && !self.container.any()
            && !self.clear_container
    }
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum AgentsCmd {
    /// List agents (default)
    List,
    /// Remove an agent and revoke its grants
    Remove { id: String },
    /// Change the renewal interval of an agent
    RenewInterval { id: String, duration: String },
    /// Show or edit the search scope of an agent (what `list_items` may show it)
    Scope {
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// Change the search scope options of an agent, or the trust level of a paired relay
    #[command(alias = "edit")]
    Set(AgentSetArgs),
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ScopeCmd {
    /// List the scope entries of an agent
    List { agent: String },
    /// Add an entry. ENTRY is one of: instance:<id>, account:<id>, vault:<account>/personal,
    /// org:<account>/<org name|uuid>, collection:<account>/<org>/<collection path>,
    /// folder:<account>/<folder path>, item:<item ref>. Folders and collections include their
    /// sub-levels (names below `<name>/`) unless --this-level-only is given
    Add {
        agent: String,
        entry: String,
        /// Folders/collections only: do not include sub-folders / sub-collections
        #[arg(long)]
        this_level_only: bool,
    },
    /// Remove an entry (same syntax as `add`)
    Remove { agent: String, entry: String },
    /// Remove all entries (the agent can no longer search)
    Clear { agent: String },
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct AgentSetArgs {
    /// Agent id or name
    pub agent: String,
    /// `list_items` shows the host of item URIs (never full URIs)
    #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
    pub show_uri_hosts: Option<bool>,
    /// Deny access requests for items outside the search scope
    #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
    pub restrict_requests: Option<bool>,
    /// Paired relay only: `shared` (other users of the remote account can use the connection:
    /// only once/short grants bound to that host) or `personal` (one person uses the account)
    #[arg(long, value_name = "shared|personal", value_parser = parse_trust)]
    pub relay_trust: Option<sesa_core::model::RelayTrust>,
    /// Trust override of this (remote) agent for requests through a relay: `personal`
    /// (single-user account: treated as personal although the relay is shared), `shared`
    /// (limited although the relay is personal) or `inherit` (the relay's level applies)
    #[arg(long, value_name = "inherit|personal|shared", value_parser = parse_remote_trust)]
    pub remote_trust: Option<RemoteTrustChoice>,
}

/// Value of `--remote-trust`: an override or `inherit` (no override).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteTrustChoice(pub Option<sesa_core::model::RelayTrust>);

/// Parses `inherit` / `personal` / `shared`.
pub fn parse_remote_trust(s: &str) -> Result<RemoteTrustChoice, String> {
    if s.trim() == "inherit" {
        return Ok(RemoteTrustChoice(None));
    }
    sesa_core::model::RelayTrust::parse(s)
        .map(|t| RemoteTrustChoice(Some(t)))
        .ok_or_else(|| "expected inherit, personal or shared".to_owned())
}

/// Parses `shared` / `personal`.
pub fn parse_trust(s: &str) -> Result<sesa_core::model::RelayTrust, String> {
    sesa_core::model::RelayTrust::parse(s).ok_or_else(|| "expected shared or personal".to_owned())
}

/// Parses `on` / `off` (also `true`/`false`, `yes`/`no`).
fn parse_on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err("expected on or off".into()),
    }
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum PickFormat {
    Mapping,
    Run,
    Profile,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct PickArgs {
    #[command(flatten)]
    pub token: TokenArg,
    /// Item reference (name, UUID or vw:// URI); interactive fuzzy search if omitted
    #[arg(long)]
    pub item: Option<String>,
    #[arg(long)]
    pub account: Option<String>,
    /// Assign target names by convention without prompting (headless)
    #[arg(long)]
    pub auto: bool,
    /// Target name prefix (default: the item name)
    #[arg(long)]
    pub prefix: Option<String>,
    #[arg(long, value_enum, default_value = "mapping")]
    pub format: PickFormat,
    /// Also save the result as profile NAME
    #[arg(long, value_name = "NAME")]
    pub save: Option<String>,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ProfileCmd {
    /// Save a profile
    Save {
        name: String,
        #[arg(long)]
        item: String,
        #[arg(long = "map")]
        map: String,
        #[arg(long)]
        reason: Option<String>,
    },
    List,
    Show {
        name: String,
    },
    Remove {
        name: String,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum SsoMode {
    Auto,
    True,
    False,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum DaemonCmd {
    /// Show whether sesad runs, its pid and version (and whether it differs from this `sesa`)
    Status,
    /// Start sesad detached (log: <state dir>/sesad.log)
    Start,
    /// Stop sesad gracefully (locks all accounts; approver)
    Stop,
    /// Stop sesad (if running) and start the installed version (approver)
    Restart,
    /// Make sesad re-read config.toml (SIGHUP). Changes that weaken guarded settings are held
    /// until confirmed (`sesa config pending`)
    Reload,
    /// Windows: start sesad at every logon (a scheduled task of this user). On Linux use the
    /// systemd user unit
    #[cfg_attr(
        target_os = "macos",
        command(about = "Start sesad at every login (a launchd agent of this user)")
    )]
    Install,
    /// Windows: remove the task of `sesa daemon install`
    #[cfg_attr(target_os = "macos", command(about = "Remove the agent of `sesa daemon install`"))]
    Uninstall,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ExportArgs {
    /// Write to this file (mode 0600) instead of standard output
    #[cfg_attr(
        windows,
        arg(help = r"Write to this file (readable by you only) instead of standard output")
    )]
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<std::path::PathBuf>,
    /// Also export settings that are bound to this machine (paths, sockets, the relay section)
    #[arg(long)]
    pub include_host_specific: bool,
}

#[derive(Args, Debug)]
#[expect(clippy::struct_excessive_bools, reason = "each bool is its own command line flag")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ImportArgs {
    /// Export file (`-` reads standard input)
    pub file: std::path::PathBuf,
    /// Only show what would change; write nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask (required without a terminal)
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Replace servers and accounts that exist here with a different definition (default: skip
    /// them)
    #[arg(long)]
    pub overwrite: bool,
    /// Also take settings that are bound to the source machine (paths, sockets, relay section)
    #[arg(long)]
    pub include_host_specific: bool,
    /// Skip keys this version does not know instead of refusing the file
    #[arg(long)]
    pub ignore_unknown: bool,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ConfigCmd {
    /// Show a setting (value only; --json adds default, source and help) or, without a key, all
    /// settings with their value and source
    Get {
        /// Setting such as `policy.allow_reveal` (omit to list all)
        key: Option<String>,
    },
    /// Set a setting in config.toml (validated, comments kept) and reload the daemon; a change
    /// that weakens a guarded setting is held until confirmed (`sesa config pending`)
    Set {
        /// Setting such as `policy.require_reason`
        key: String,
        /// New value: true/false, a number, a duration like 10m, a name, a path, a comma
        /// separated list, or JSON for lists of tables (credential helpers)
        value: String,
    },
    /// Remove a setting from config.toml: the default applies again
    Unset {
        /// Setting such as `policy.max_grant_secs`
        key: String,
    },
    /// Show the held configuration change: key, accepted value, requested value
    Pending,
    /// Apply the held change (prints it first; asks unless --yes)
    Accept {
        /// Do not ask for confirmation (required without a terminal)
        #[arg(long)]
        yes: bool,
    },
    /// Discard the held change (the file stays as it is; it is not announced again until it
    /// changes)
    Reject,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct LinkStdioArgs {
    /// The Unix socket: created here (`listen`) or connected to (`connect`)
    pub path: std::path::PathBuf,
    /// `listen`: in place of `RemoteForward`; `connect`: in place of `LocalForward`
    #[arg(long, value_enum, default_value_t = LinkMode::Listen)]
    pub mode: LinkMode,
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum LinkMode {
    Listen,
    Connect,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum RemoteCmd {
    /// Set up a remote host: probe it, install the static sesa/sesad, configure the relay, add the
    /// ssh forward to the managed ssh config and pair the relay (approve it on this desktop)
    Add(RemoteAddArgs),
    /// List the remotes set up with `sesa remote add` with their pairing, trust and last seen
    List,
    /// Check remotes over ssh: reachable, version, forward live, relay status
    Status {
        /// Remote name (default: all)
        name: Option<String>,
    },
    /// Remove a remote: managed ssh config block, relay pairing on this desktop, optionally the
    /// remote installation
    Remove(RemoteRemoveArgs),
    /// Copy newer static binaries to a remote (or all) and restart its relay
    Upgrade(RemoteUpgradeArgs),
}

/// Options shared by the remote commands that change something.
#[derive(Args, Debug, Clone)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
pub struct RemoteCommon {
    /// ssh client configuration to use and to extend (default: ~/.ssh/config)
    #[arg(long, value_name = "PATH")]
    pub ssh_config: Option<PathBuf>,
    /// Directory with the static `sesa`, `sesad` and SHA256SUMS to install (default: $SESA_REMOTE_BIN_DIR,
    /// <release root>/latest/linux-x86_64-musl, ~/.local/share/sesa/remote/linux-x86_64-musl,
    /// /usr/lib/sesa/remote/linux-x86_64-musl from the Debian package)
    #[arg(long, value_name = "DIR")]
    pub source: Option<PathBuf>,
    /// Answer every question with yes (also the change of the ssh config file)
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Print every planned change (local files with diff, remote commands) and change nothing
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct RemoteAddArgs {
    /// ssh host: alias from the ssh config or host name (the same as for `ssh <host>`)
    pub host: String,
    /// Name of the remote (default: the host)
    #[arg(long)]
    pub name: Option<String>,
    /// Install or update sesa/sesad without asking
    #[arg(long, conflicts_with = "no_install")]
    pub install: bool,
    /// Never install or update the binaries
    #[arg(long)]
    pub no_install: bool,
    /// Remote directory for the binaries (remote shell variables are expanded there; quote it)
    #[arg(long, value_name = "DIR", default_value = "$HOME/.local/bin")]
    pub bin_dir: String,
    /// Remote forward directory (%r = remote user), created with mode 0700
    #[arg(long, value_name = "DIR", default_value = "/tmp/sesa-%r")]
    pub forward_dir: String,
    /// Let the remote relay serve an ssh-agent socket (`[relay] ssh_agent = true`): ssh and git
    /// there sign with the vault keys of this desktop, approved per use (ADR 0022)
    #[arg(long)]
    pub ssh_agent: bool,
    #[command(flatten)]
    pub common: RemoteCommon,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct RemoteRemoveArgs {
    /// Name of the remote
    pub name: String,
    /// Also delete the binaries, the key and the [relay] section on the remote host (asks)
    #[arg(long)]
    pub uninstall: bool,
    /// Keep the relay paired on this desktop (default: revoke it)
    #[arg(long)]
    pub keep_pairing: bool,
    #[command(flatten)]
    pub common: RemoteCommon,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct RemoteUpgradeArgs {
    /// Name of the remote
    pub name: Option<String>,
    /// All remotes
    #[arg(long, conflicts_with = "name")]
    pub all: bool,
    #[command(flatten)]
    pub common: RemoteCommon,
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HubCmd {
    /// Show the tunnels of all gateways: state, last connect, back-off, error, pairing, trust
    Status,
    /// Create the hub's ssh key (<state dir>/hub/id_ed25519) and print the public key and the
    /// restricted `authorized_keys` line for the gateways
    Key {
        /// Replace an existing key
        #[arg(long)]
        force: bool,
    },
    /// Manage the gateways (`[[hub.gateway]]` in the configuration)
    #[command(subcommand)]
    Gateway(HubGatewayCmd),
    /// Control the ssh tunnels
    #[command(subcommand)]
    Tunnel(HubTunnelCmd),
    /// Desktop: attach a hub so that this computer approves and unlocks for it (managed ssh
    /// block with a local forward of the hub's approver socket; prints the public key to enroll)
    Attach(HubAttachArgs),
    /// Desktop: remove an attached hub (attach record and managed ssh block; the key stays)
    Detach {
        name: String,
        /// ssh client configuration that holds the managed block (default ~/.ssh/config)
        #[arg(long, value_name = "PATH")]
        ssh_config: Option<PathBuf>,
        /// Only remove the ssh configuration: the caller (the GUI) told the daemon.
        #[arg(long, hide = true)]
        ssh_config_only: bool,
    },
    /// Desktop: list the attached hubs with their state
    Targets,
    /// Hub: manage the enrolled remote approvers (`[[hub.approver]]`)
    #[command(subcommand)]
    Approver(HubApproverCmd),
    /// Make this computer a desktop hub that other computers approve for: `[hub] desktop = true`,
    /// the systemd user unit enabled and restarted, lingering checked; prints the attach command
    /// for the other computer
    Setup(HubSetupArgs),
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct HubSetupArgs {
    /// Set up this computer as a desktop hub (a normal desktop with remote approvers)
    #[arg(long, required = true)]
    pub desktop: bool,
    /// Show what would be done; change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask before the daemon is restarted ("restarting locks all accounts")
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct HubAttachArgs {
    /// Short name of the hub (letters, digits, `-`, `_`)
    pub name: String,
    /// ssh destination `[user@]host` of the hub
    #[arg(long, value_name = "DEST")]
    pub ssh: String,
    /// Extra ssh option `Key=Value` (repeatable; allow-list, e.g. Port, IdentityFile, ProxyJump)
    #[arg(long = "ssh-option", value_name = "KEY=VALUE")]
    pub ssh_options: Vec<String>,
    /// Approver socket on the hub (default: probed over ssh: /run/sesa-approvers/approver.sock of a
    /// headless hub, else $XDG_RUNTIME_DIR/sesa/approver.sock of a desktop hub)
    #[arg(long, value_name = "PATH")]
    pub socket_path: Option<String>,
    /// Name this desktop claims on the hub (default: the host name)
    #[arg(long, value_name = "NAME")]
    pub approver_name: Option<String>,
    /// ssh client configuration to manage (default ~/.ssh/config)
    #[arg(long, value_name = "PATH")]
    pub ssh_config: Option<PathBuf>,
    /// Show the planned ssh configuration and the public key; change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask before the `Include` line is added to the ssh configuration
    #[arg(long)]
    pub yes: bool,
    /// Enroll this desktop on the hub right away: runs `ssh -t DEST sesa hub approver add ... &&
    /// sesa config accept` in this terminal (polkit asks there), then waits for the link
    #[arg(long)]
    pub enroll: bool,
    /// With --enroll: the approver may also unlock and lock the hub's vault (default)
    #[arg(long, requires = "enroll", conflicts_with = "no_unlock")]
    pub can_unlock: bool,
    /// With --enroll: enroll without the unlock permission
    #[arg(long, requires = "enroll")]
    pub no_unlock: bool,
    /// Only write the ssh configuration: the caller (the GUI, as approver) tells the daemon.
    #[arg(long, hide = true, conflicts_with = "enroll")]
    pub ssh_config_only: bool,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HubApproverCmd {
    /// Enroll a remote approver: writes the entry (a guarded change: confirm it with
    /// `sesa config accept` on this terminal)
    Add {
        /// Approver name (letters, digits, `-`, `_`)
        name: String,
        /// The desktop's public key (`ssh-ed25519 AAAA...`, printed by `sesa hub attach`)
        #[arg(long, value_name = "KEY")]
        pubkey: String,
        /// The approver may also unlock and lock the hub's vault
        #[arg(long)]
        can_unlock: bool,
    },
    /// List the enrolled approvers (with the live connections when the daemon answers)
    List,
    /// Remove an approver: its connections end at the next reload
    Remove { name: String },
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HubGatewayCmd {
    /// Add a gateway: shows its host key fingerprint for confirmation, stores the host key,
    /// writes the configuration entry (a guarded change: confirm it with `sesa config accept`)
    Add(HubGatewayAdd),
    /// List the configured gateways (with the live tunnel state when the daemon answers)
    List,
    /// Remove a gateway: its tunnel stops at the next reload
    Remove {
        name: String,
        /// Also delete its host key from the hub's known_hosts
        #[arg(long)]
        forget_host_key: bool,
    },
    /// Test the ssh login to a gateway with the hub's strict settings (no remote command, no
    /// forward) and show the live tunnel state
    Test { name: String },
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct HubGatewayAdd {
    /// Short name (letters, digits, `-`, `_`)
    pub name: String,
    /// ssh destination `[user@]host`, e.g. `sesa@runner-1`
    #[arg(long, value_name = "DEST")]
    pub ssh: String,
    /// Extra ssh option `Key=Value` (repeatable; allow-list, e.g. Port, IdentityFile, ProxyJump)
    #[arg(long = "ssh-option", value_name = "KEY=VALUE")]
    pub ssh_options: Vec<String>,
    /// Trust level of relay pairings through this tunnel
    #[arg(long, value_parser = ["shared", "personal"], default_value = "shared")]
    pub trust: String,
    /// Forward directory on the gateway (`[relay] forward_dir` there; default /tmp/sesa-<user>)
    #[arg(long, value_name = "DIR")]
    pub forward_dir: Option<String>,
    /// Accept the host key with this fingerprint (`SHA256:...`) without asking; for scripts
    #[arg(long, value_name = "SHA256:...")]
    pub known_host_fingerprint: Option<String>,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HubTunnelCmd {
    /// End the ssh process of a gateway so that the tunnel reconnects at once
    Restart { name: String },
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum RelayCmd {
    /// Pair this host's relay with the daemon behind the SSH-forwarded socket (waits for the
    /// approval on the laptop; writes <config dir>/relay.key)
    Pair {
        /// Pair again although this desktop is already paired (replaces only its key)
        #[arg(long)]
        force: bool,
        /// Forward socket of the desktop to pair with (default: the forward of this ssh
        /// session, or `SESA_UPSTREAM`)
        #[arg(long, value_name = "PATH")]
        forward: Option<std::path::PathBuf>,
    },
    /// List all desktops: name, id, key fingerprint, pairing, forward state and trust level
    Status,
    /// Remove stale forward sockets (`upstream-*.sock` without a listener, left by closed ssh
    /// sessions) from the forward directory; the relay daemon does this every 10 s
    Prune,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum ServerCmd {
    /// Add a server (interactive wizard if arguments are missing)
    Add {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        sso: SsoMode,
        /// Do not contact the server (requires --sso true|false)
        #[arg(long)]
        skip_test: bool,
    },
    List,
    Remove {
        id: String,
    },
    /// Test connectivity and detect SSO
    Test {
        id: String,
    },
    Edit {
        id: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, value_enum)]
        sso: Option<SsoMode>,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum AuthArg {
    Sso,
    Password,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum AccountCmd {
    /// Add an account (interactive wizard if arguments are missing)
    Add {
        /// Account id (default: derived from the email)
        #[arg(long)]
        id: Option<String>,
        /// Server (instance) id
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long, value_enum)]
        auth: Option<AuthArg>,
        /// Make this the default account
        #[arg(long)]
        default: bool,
    },
    List,
    Remove {
        id: String,
    },
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct McpArgs {
    #[command(flatten)]
    pub token: TokenArg,
    /// Project directory for `--agent auto` (default: $SESA_PROJECT, MCP roots, the agent's cwd)
    #[arg(long, value_name = "DIR")]
    pub project: Option<PathBuf>,
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct TokenArg {
    /// Agent name: use the key <config dir>/sesa/agents/NAME.key (default: $SESA_AGENT); `sesa mcp` also accepts `auto` (pair per project)
    #[arg(long, value_name = "NAME")]
    pub agent: Option<String>,
    /// Ed25519 key file of the agent (from `sesa pair`)
    #[arg(long, value_name = "FILE")]
    pub key_file: Option<PathBuf>,
    /// Bearer token file (default: $SESA_TOKEN_FILE, $SESA_TOKEN, then <config dir>/sesa/token)
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// CI job: authenticate with the OIDC token (GitLab `id_token`) in this environment
    /// variable; the variable is removed from the command's environment. The token is never
    /// taken from the command line
    #[arg(long, value_name = "VAR", conflicts_with_all = ["agent", "key_file", "token_file", "oidc_token_file"])]
    pub oidc_token_env: Option<String>,
    /// CI job: authenticate with the OIDC token in this file (GitLab file variable)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["agent", "key_file", "token_file"])]
    pub oidc_token_file: Option<PathBuf>,
}

impl TokenArg {
    /// The credential sources named on the command line.
    pub fn sources(&self) -> sesa_client::CredSources {
        sesa_client::CredSources {
            agent: self.agent.clone(),
            key_file: self.key_file.clone(),
            token_file: self.token_file.clone(),
            oidc_env: self.oidc_token_env.clone(),
            oidc_file: self.oidc_token_file.clone(),
        }
    }
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("out").args(["token_file", "print_token"])))]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct PairArgs {
    /// Display name of this agent (also the key file name: agents/NAME.key)
    #[arg(long)]
    pub name: String,
    /// Propose a search scope entry (repeatable, entry syntax of `sesa agents scope add`); the
    /// approver can accept or edit it
    #[arg(long, value_name = "ENTRY")]
    pub scope: Vec<String>,
    /// Pair with a bearer token instead of an Ed25519 key (old behavior)
    #[arg(long)]
    pub bearer: bool,
    /// Where to store the Ed25519 key (mode 0600; default <config dir>/sesa/agents/NAME.key)
    #[cfg_attr(
        windows,
        arg(
            help = r"Where to store the Ed25519 key (readable by you only; default %APPDATA%\sesa\agents\NAME.key)"
        )
    )]
    #[arg(long, value_name = "FILE", conflicts_with = "bearer")]
    pub key_file: Option<PathBuf>,
    /// Replace an existing key file
    #[arg(long, conflicts_with = "bearer")]
    pub force: bool,
    /// With --bearer: where to store the token (mode 0600; default <config dir>/sesa/token)
    #[cfg_attr(
        windows,
        arg(
            help = r"With --bearer: where to store the token (readable by you only; default %APPDATA%\sesa\token)"
        )
    )]
    #[arg(long, requires = "bearer")]
    pub token_file: Option<PathBuf>,
    /// With --bearer: print the token to stdout instead of writing a file
    #[arg(long, requires = "bearer")]
    pub print_token: bool,
}

/// One `--item` / `--map` / `--grant` occurrence in command line order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    /// `--item REF`.
    Item(String),
    /// `--map MAPPING`.
    Map(String),
    /// `--grant ID`.
    Grant(String),
    /// `--secret ID`: like `--item secret:ID`.
    Secret(String),
    /// `--file NAME=selector`: like `--map`, but the target is delivered as a file.
    File(String),
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct AccessArgs {
    /// Item reference (name, UUID or vw:// URI); omit it (with --map DB_USER,DB_PASS) to let
    /// the approver pick the item. `sesa run` accepts several --item, each followed by its
    /// --map
    #[arg(long)]
    pub item: Vec<String>,
    /// A secret created by an agent (secret id, same as `--item secret:ID`); the following
    /// --map is just the environment variable name (default SECRET). `sesa run` accepts several
    #[arg(long, value_name = "SECRET_ID")]
    pub secret: Vec<String>,
    /// Mapping, e.g. DB_USER=username,DB_PASS=password; without --item only the target names
    /// (DB_USER,DB_PASS or DB_PASS=password as a field hint). Binds to the preceding --item
    #[arg(long = "map")]
    pub map: Vec<String>,
    /// Use exactly this grant (id from an earlier run); --item and --map are then not needed.
    /// `sesa run` accepts several --grant
    #[arg(long, value_name = "GRANT_ID")]
    pub grant: Vec<String>,
    /// Item-less request: what the item is about (shown to the approver)
    #[arg(long)]
    pub hint: Option<String>,
    /// Profile (saved item + mapping); --item/--map override it
    #[arg(long)]
    pub profile: Option<String>,
    /// Why the secret is needed (shown to the approver, audited)
    #[arg(long, default_value = "")]
    pub reason: String,
    #[command(flatten)]
    pub token: TokenArg,
    /// Command line order of --item/--map/--grant/--secret/--file (filled by
    /// [`Cli::parse_ordered`]).
    #[arg(skip)]
    pub order: Vec<Tok>,
    /// The `--file` entries of `sesa run` (filled by [`Cli::parse_ordered`]).
    #[arg(skip)]
    pub file: Vec<String>,
}

#[derive(Args, Debug)]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct RunArgs {
    #[command(flatten)]
    pub access: AccessArgs,
    /// Do not mask secret values in the output of the command
    #[arg(long)]
    pub no_mask: bool,
    /// Do not wait for the approval; exit 6 with the request id if approval is needed
    #[arg(long)]
    pub no_wait: bool,
    /// Do not print `sesa: grant <id>` to stderr
    #[arg(long)]
    pub quiet: bool,
    /// Run the command on a pseudo terminal (needs a terminal on stdin and stdout; output is
    /// masked, stdout and stderr are merged, typed input is passed on unmasked)
    #[arg(long)]
    pub pty: bool,
    /// Render a config file from a template (`{{ NAME }}`, filters `| json|yaml|shell|url`);
    /// TEMPLATE[:TARGET]. The path of the rendered file replaces `{{file:NAME}}` in the
    /// command. Repeatable
    #[arg(long, value_name = "TEMPLATE[:TARGET]")]
    pub render: Vec<String>,
    /// Deliver a field or an attachment as a FILE: NAME=selector (e.g.
    /// CERT=attachment:client.pem or KEY=ssh.private_key). The command gets the path in the
    /// environment variable NAME and in `{{file:NAME}}` (arguments and --render templates);
    /// binds to the preceding --item like --map. Repeatable. Attachments need --file
    #[arg(long, value_name = "NAME=SELECTOR")]
    pub file: Vec<String>,
    /// How --file content is handed over: memfd (Linux default: sealed in-memory file, path
    /// /proc/self/fd/N, valid only in the child process tree), fifo (named pipe, single read,
    /// no seek) or tmpfs (0600 file in a private directory below $XDG_RUNTIME_DIR, removed
    /// after the run)
    #[cfg_attr(
        windows,
        arg(
            help = r"How --file content is handed over: a private file (readable by you only) below %LOCALAPPDATA%\sesa\tmp, removed after the run. This is tmpfs, the default; memfd falls back to it, fifo is not available"
        )
    )]
    #[cfg_attr(
        target_os = "macos",
        arg(
            help = "How --file content is handed over: fifo (default: named pipe in a private directory, single read per reader, no seek; memfd falls back to it) or tmpfs (0600 file in a private directory below ~/.local/state/sesa/run, on disk, removed after the run)"
        )
    )]
    #[arg(long, value_name = "MODE", value_parser = ["memfd", "fifo", "tmpfs"])]
    pub file_mode: Option<String>,
    /// Fifo mode: how many readers are served before the fifo disappears
    #[arg(long, value_name = "N", default_value_t = 1)]
    pub file_max_reads: u32,
    /// Run CMD with a short-lived Vault API token (VAULT_ADDR=unix://..., VAULT_TOKEN only in
    /// the command's environment, revoked afterwards); no --item/--map. The output is NOT masked
    #[arg(long, conflicts_with_all = ["no_mask", "pty", "render", "file", "capture"])]
    pub vault: bool,
    /// Implies --vault. For tools that cannot use a Unix socket (the Terraform/OpenTofu `vault`
    /// provider): `sesa run` opens an ephemeral 127.0.0.1 listener on a random port that lives
    /// only while the command runs and forwards to the Vault API socket; VAULT_ADDR is
    /// http://127.0.0.1:PORT. The token is still required on every request
    #[arg(long, conflicts_with_all = ["no_mask", "pty", "render", "file", "capture"])]
    pub vault_tcp: bool,
    /// Allow `sshpass -p` (the password would be visible in the process list)
    #[arg(long)]
    pub allow_argv_secret: bool,
    /// Store the command's output as a NEW secret (login item NAME, field password):
    /// NAME[=stdout|first-line|regex:RE]; repeatable. Without --item/--map/--grant/--profile
    /// this is a capture-only run: no secret is injected and an approver must approve the
    /// COMMAND. The output is buffered and printed masked
    #[arg(long, value_name = "NAME[=EXTRACT]")]
    pub capture: Vec<String>,
    /// Command and arguments (after `--`)
    #[arg(last = true, required = true, value_name = "CMD")]
    pub command: Vec<String>,
}

/// `sesa ssh [options] <host> -- <command>` (ADR 0038).
#[derive(Args, Debug)]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
pub struct SshArgs {
    /// Secrets for the REMOTE command: --item/--map/--grant/--secret/--profile as for `sesa run`
    /// (optional: without them only the command is approved)
    #[command(flatten)]
    pub access: AccessArgs,
    /// Remote user (default: from the ssh config)
    #[arg(long, short = 'l', value_name = "USER")]
    pub user: Option<String>,
    /// Remote port (default: from the ssh config)
    #[arg(long, short = 'p', value_name = "PORT")]
    pub port: Option<u16>,
    /// SSH-key item of the vault to authenticate with (name, UUID or vw:// reference); offered
    /// to ssh through a one-shot agent that the approval covers. Default: sesa chooses (the key
    /// remembered for the host, an SSH-key item whose `ssh_hosts` field matches, a login item
    /// with an `ssh://host` URI for a password login; several matches: the approver picks),
    /// else your own ssh-agent (`[ssh_exec] local_agent`)
    #[arg(long, value_name = "ITEM")]
    pub key: Option<String>,
    /// Jump host to reach the destination through (like `ssh -J`): `[user@]host[:port]` or an
    /// alias of your ssh config; repeatable (at most 3, outermost first, ADR 0038 J1). sesa
    /// builds and hardens the route itself; every hop logs in with its own vault key, password
    /// or your agent and is pinned in the host inventory. Default: a `ProxyJump` of your ssh
    /// config, or the route the inventory remembers for the host
    #[arg(long, short = 'J', value_name = "HOST")]
    pub jump: Vec<String>,
    /// Reach the host through an existing SOCKS or HTTP proxy (ADR 0047): socks4://,
    /// socks4a://, socks5://, socks5h:// (the proxy resolves the name) or http:// (CONNECT),
    /// each with [user[:password]@]host:port. Credentials are better set in SESA_PROXY_AUTH
    /// (user:password) than in the URL, which is visible in the process list. With --jump the
    /// proxy carries the first hop. A `ProxyCommand sesa proxy-connect ...` of your ssh config
    /// works without this option
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,
    /// Forward sesa's agent identity to the destination (ADR 0038, F1; like `ssh -A`, but only
    /// to the destination, never to jump hosts, and never your own SSH_AUTH_SOCK): the remote
    /// command can use the vault SSH keys in this agent's search scope, and EVERY signature it
    /// asks for is approved separately (shown as forwarded via the host). Use it only when the
    /// remote command itself has to ssh or git onward. Needs OpenSSH 8.2+ locally;
    /// `[ssh_exec] forward_agent_hosts` may restrict the hosts
    #[arg(long)]
    pub forward_agent: bool,
    /// The remote login shell for secrets and files: `posix`, `cmd` or `powershell` (the
    /// latter two for Windows hosts; ADR 0038, R1). Default: what sesa detected for the host,
    /// else `posix`. Without secrets the login shell runs the command as it is
    #[arg(long, value_name = "SHELL")]
    pub shell: Option<sesa_client::proto::RemoteShell>,
    /// Run the command as this user on the remote host through `su - USER -c ...` (ADR 0038,
    /// S1): the approval names the su user, its password comes from a vault login item for the
    /// host (URI `ssh://host`, user name USER) and is typed into su's prompt; no sudo. Secrets
    /// (--item/--map/--grant/...) and --render work as without --su: sesa writes them into a
    /// private remote directory readable only by the ssh user and USER (POSIX ACL, needs
    /// `setfacl` on the host unless USER is root) and removes it afterwards
    /// --su may be repeated for a chain: `--su root --su postgres` goes to root first and from
    /// there to postgres (at most 4 steps); sesa nests and quotes the su calls and types each
    /// password into the prompt of its own step
    #[arg(long, value_name = "USER")]
    pub su: Vec<String>,
    /// Run the commands in the interactive CLI of a network device (router, switch, firewall)
    /// with the built-in profile PROFILE: cisco-ios (also IOS-XE), cisco-asa, cisco-nxos,
    /// aruba-os, hp-procurve, huawei-vrp, juniper-junos, mikrotik-routeros, fortios. Every
    /// argument after `--` is ONE command; sesa types them one by one, each after the prompt
    /// came back, and runs the enable step of the profile itself with the enable password from
    /// the vault (custom field `enable_password` of the device's login item, or a login item
    /// with the user name `enable`). The approval is for
    /// `ssh-session HOST --profile PROFILE -- CMD1 ; CMD2`. Exit status: 0 when every command
    /// returned to the prompt, 2 when the enable step failed, 124 on timeout. No secrets,
    /// --render, --su, --shell or --forward-agent
    #[arg(long, value_name = "PROFILE", conflicts_with = "su")]
    pub session: Option<String>,
    /// Like --session, with your own profile from the JSON file FILE instead of a built-in one
    /// ({"prompt": "...", "enable": {"command", "password_prompt", "prompt", "failures"},
    /// "setup": [...], "pager": "...", "exit": [...]}; patterns are matched against the last
    /// output line). sesa checks it and the approver sees it in full
    #[arg(long, value_name = "FILE", conflicts_with_all = ["su", "session"])]
    pub session_template: Option<std::path::PathBuf>,
    /// Render a config file from a template (`{{ NAME }}`, filters `| json|yaml|shell|url`) and
    /// upload it to a private remote directory over the same connection (no second approval);
    /// `{{file:NAME}}` in the command becomes its remote path. Repeatable; needs secrets
    /// (--item/--map/--grant) for the template values
    #[arg(long, value_name = "TEMPLATE")]
    pub render: Vec<String>,
    /// Do not mask secret values in the output
    #[arg(long)]
    pub no_mask: bool,
    /// Do not wait for the approval; exit 6 with the request id if approval is needed
    #[arg(long)]
    pub no_wait: bool,
    /// Do not print `sesa: grant <id>` to stderr
    #[arg(long)]
    pub quiet: bool,
    /// Destination: host name or alias of your ssh config (optionally user@host)
    #[arg(value_name = "HOST")]
    pub host: String,
    /// Remote command (after `--`); several words are joined with spaces like ssh does
    #[arg(last = true, required = true, value_name = "CMD")]
    pub command: Vec<String>,
}

/// `sesa proxy-connect PROXY HOST PORT` (ADR 0047).
#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ProxyConnectArgs {
    /// socks4://, socks4a://, socks5://, socks5h:// or http:// with [user[:password]@]host:port
    /// (credentials also from `SESA_PROXY_AUTH`)
    #[arg(value_name = "PROXY")]
    pub proxy: String,
    /// Destination host
    #[arg(value_name = "HOST")]
    pub host: String,
    /// Destination port
    #[arg(value_name = "PORT")]
    pub port: u16,
}

/// `sesa scp [options] SRC DST` (ADR 0038, X4): exactly one side is `host:path`.
#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ScpArgs {
    /// Remote user (default: from the ssh config)
    #[arg(long, short = 'l', value_name = "USER")]
    pub user: Option<String>,
    /// Remote port (default: from the ssh config)
    #[arg(long, short = 'P', value_name = "PORT")]
    pub port: Option<u16>,
    /// SSH-key item of the vault to authenticate with (as for `sesa ssh`)
    #[arg(long, value_name = "ITEM")]
    pub key: Option<String>,
    /// Jump host to reach the destination through (like `ssh -J`): `[user@]host[:port]` or an
    /// alias of your ssh config; repeatable (at most 3, outermost first, ADR 0038 J1). sesa
    /// builds and hardens the route itself; every hop logs in with its own vault key, password
    /// or your agent and is pinned in the host inventory. Default: a `ProxyJump` of your ssh
    /// config, or the route the inventory remembers for the host
    #[arg(long, short = 'J', value_name = "HOST")]
    pub jump: Vec<String>,
    /// Reach the host through an existing SOCKS or HTTP proxy (ADR 0047): socks4://,
    /// socks4a://, socks5://, socks5h:// (the proxy resolves the name) or http:// (CONNECT),
    /// each with [user[:password]@]host:port. Credentials are better set in `SESA_PROXY_AUTH`
    /// (user:password) than in the URL, which is visible in the process list. With --jump the
    /// proxy carries the first hop. A `ProxyCommand sesa proxy-connect ...` of your ssh config
    /// works without this option
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,
    /// Copy a directory recursively (no symlinks inside; local side inside the project)
    #[arg(long, short = 'r')]
    pub recursive: bool,
    /// Use the legacy SCP protocol (`scp -O`) for hosts without an SFTP server, e.g.
    /// dropbear/OpenWrt
    #[arg(long, short = 'O')]
    pub legacy_scp: bool,
    /// Why the transfer is needed (shown to the approver, audited)
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Do not wait for the approval; exit 6 with the request id if approval is needed
    #[arg(long)]
    pub no_wait: bool,
    #[command(flatten)]
    pub token: TokenArg,
    /// Source: a local path or `[user@]host:path`
    #[arg(value_name = "SRC")]
    pub src: String,
    /// Destination: a local path or `[user@]host:path`
    #[arg(value_name = "DST")]
    pub dst: String,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum GetFormat {
    Env,
    Dotenv,
    Json,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GetArgs {
    #[command(flatten)]
    pub access: AccessArgs,
    #[arg(long, value_enum, default_value = "env")]
    pub format: GetFormat,
    /// Do not wait for the approval
    #[arg(long)]
    pub no_wait: bool,
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum DockerCmd {
    /// Register sesa as credential helper in docker's config.json (per registry or for all)
    Setup(DockerSetupArgs),
    /// Show helper configuration, PATH check and the number of plaintext auths (no values)
    Status {
        /// Docker config directory (default: $DOCKER_CONFIG, else ~/.docker)
        #[arg(long, value_name = "DIR")]
        config_dir: Option<PathBuf>,
    },
    /// Move plaintext `auths` entries of config.json into the sesa inbox
    Import(DockerImportArgs),
}

#[derive(Args, Debug)]
#[command(group(ArgGroup::new("target").required(true).multiple(false).args(["registry", "all"])))]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct DockerSetupArgs {
    /// Registry host to use sesa for (`credHelpers`); repeatable (Docker Hub: docker.io)
    #[arg(long, value_name = "HOST")]
    pub registry: Vec<String>,
    /// Use sesa for every registry (`credsStore`)
    #[arg(long)]
    pub all: bool,
    /// Docker config directory (default: $DOCKER_CONFIG, else ~/.docker)
    #[arg(long, value_name = "DIR", conflicts_with = "podman")]
    pub config_dir: Option<PathBuf>,
    /// Configure podman (`${XDG_CONFIG_HOME:-~/.config}/containers/auth.json`) instead
    #[cfg_attr(
        windows,
        arg(
            help = r"Configure podman (%XDG_CONFIG_HOME%, else %USERPROFILE%\.config, then containers\auth.json) instead"
        )
    )]
    #[arg(long)]
    pub podman: bool,
    /// Replace a different existing helper
    #[arg(long)]
    pub force: bool,
    /// Show what would change, write nothing
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct DockerImportArgs {
    /// List what would be imported, do not contact the daemon or change the file
    #[arg(long)]
    pub dry_run: bool,
    /// Docker config directory (default: $DOCKER_CONFIG, else ~/.docker)
    #[arg(long, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum VaultCmd {
    /// Print a short-lived token of the Vault API (for piping; it is not shown on a terminal
    /// without a warning). Prefer `sesa run --vault -- CMD`
    Token {
        /// Lifetime (e.g. 30m; capped by [vault_api] token_ttl, default 1h)
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        #[command(flatten)]
        token: TokenArg,
    },
    /// Show whether the Vault API is enabled and where its socket is
    Status,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum OidcCmd {
    /// List the configured issuers (`[[oidc.issuer]]`), their audiences and workload agents
    Issuers,
    /// Validate a token (signature, issuer, audience, time, claims) and print what it means; creates
    /// nothing and prints no secret
    Test {
        /// Issuer name (default: the one the token's `iss` names)
        #[arg(long, value_name = "NAME")]
        issuer: Option<String>,
        /// File that holds the token (`-` = standard input)
        #[arg(long, value_name = "FILE", conflicts_with = "token_env")]
        token_file: Option<PathBuf>,
        /// Environment variable that holds the token
        #[arg(long, value_name = "VAR")]
        token_env: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum HookCmd {
    /// Claude Code PreToolUse hook: reads the hook JSON on stdin and denies `ssh`, `scp`, `sftp`,
    /// `sshpass` and rsync over ssh in the Bash tool (no daemon, no network). Install it with
    /// `sesa integrate claude-code --hook`
    #[command(name = "claude-code-pretooluse")]
    ClaudeCodePretooluse,
    /// opencode v2 permission hook, run by the sesa plugin: reads `{"command":..,"resources":[..]}`
    /// on stdin and prints `{"decision":"allow"}` or `{"decision":"deny","reason":..}`. Fails
    /// closed. Install it with `sesa integrate opencode`
    #[command(name = "opencode")]
    Opencode,
}

#[derive(Subcommand, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum IntegrateCmd {
    /// Claude Code: the PreToolUse hook that denies ssh/scp/sftp/rsync in the Bash tool
    /// (`.claude/settings.json`) and the managed sesa snippet in CLAUDE.md. Without `--hook` and
    /// `--instructions` both are done
    #[command(name = "claude-code")]
    ClaudeCode(ClaudeCodeArgs),
    /// opencode v2: the sesa MCP server, the shell guard plugin, an `ask` default for shell
    /// commands and the sesa snippet in AGENTS.md (user level, or `--project DIR`)
    Opencode(OpencodeArgs),
    /// The managed sesa snippet (use ssh_exec / ssh_copy / list_hosts) in AGENTS.md
    #[command(name = "agents-md")]
    AgentsMd(AgentsMdArgs),
    /// Write the Terraform `vault` provider snippet (`sesa_vault.tf`) into a directory
    Terraform(TerraformArgs),
    /// Same as `sesa docker setup`
    Docker(DockerSetupArgs),
    /// Same as `sesa git setup`
    Git(GitSetupArgs),
    /// Prepare a GitLab runner host (docker executor): mount the jobs socket and the static
    /// sesa binary into the job containers, print the `.gitlab-ci.yml` snippets
    #[command(name = "gitlab-runner")]
    GitlabRunner(GitlabRunnerArgs),
    /// Print the `devcontainer.json` snippet that gives a devcontainer access to this desktop's
    /// sesad (socket, static sesa binary, `SESA_SOCKET`, `updateRemoteUserUID`); never writes
    /// (the file is JSONC with comments)
    Devcontainer(DevcontainerArgs),
    /// Print a docker compose override for a service: socket, static sesa binary, `SESA_SOCKET`,
    /// `user: "${UID}:${GID}"`; never writes
    Compose(ComposeArgs),
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct DevcontainerArgs {
    /// Project directory (used to point at an existing devcontainer.json)
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub dir: PathBuf,
    /// Only print (the default and the only mode: the command never writes files)
    #[arg(long)]
    pub print: bool,
    /// Static sesa binary on this host (default: the installed linux-x86_64-musl build)
    #[arg(long, value_name = "FILE")]
    pub sesa_bin: Option<PathBuf>,
    /// Mount the whole sesa runtime directory instead of the single socket (survives a restart
    /// of sesad, but also exposes the ssh-agent and Vault API sockets when enabled)
    #[arg(long)]
    pub mount_dir: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ComposeArgs {
    /// Service name in the snippet (default `app`)
    #[arg(long, value_name = "NAME")]
    pub service: Option<String>,
    /// Only print (the default and the only mode: the command never writes files)
    #[arg(long)]
    pub print: bool,
    /// Static sesa binary on this host (default: the installed linux-x86_64-musl build)
    #[arg(long, value_name = "FILE")]
    pub sesa_bin: Option<PathBuf>,
    /// Mount the whole sesa runtime directory instead of the single socket
    #[arg(long)]
    pub mount_dir: bool,
}

#[derive(Args, Debug)]
#[expect(clippy::doc_markdown, reason = "doc comments on clap items are the --help text")]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GitlabRunnerArgs {
    /// Runner configuration
    #[arg(long, value_name = "FILE", default_value = "/etc/gitlab-runner/config.toml")]
    pub config: PathBuf,
    /// Only this runner (`name` in `[[runners]]`); default: every docker-executor runner
    #[arg(long, value_name = "NAME")]
    pub runner: Option<String>,
    /// Only print the job snippets, change nothing
    #[arg(long)]
    pub print: bool,
    /// Apply without asking
    #[arg(long)]
    pub yes: bool,
    /// Directory with the jobs sockets (default: the directory of `[relay] jobs_socket`)
    #[arg(long, value_name = "DIR")]
    pub jobs_dir: Option<PathBuf>,
    /// File name of the jobs agent socket in that directory (default: from the relay configuration, else agent.sock)
    #[arg(long, value_name = "NAME")]
    pub jobs_socket_name: Option<String>,
    /// File name of the jobs Vault API socket (default: from the relay configuration; none = pattern B is not offered)
    #[arg(long, value_name = "NAME")]
    pub jobs_vault_socket_name: Option<String>,
    /// Group of the jobs sockets, name or numeric id (default: `[relay] jobs_socket_group`); the job containers get it with `group_add`
    #[arg(long, value_name = "GROUP")]
    pub jobs_group: Option<String>,
    /// Static sesa binary on this host, mounted read-only into the job containers
    #[arg(long, value_name = "FILE")]
    pub sesa_bin: Option<PathBuf>,
    /// `aud:` of the id_token in the job snippets (must be one of the issuer's audiences)
    #[arg(long, value_name = "AUD", default_value = "sesa")]
    pub audience: String,
    /// Name of the `[[oidc.issuer]]` on the hub (the Vault role of pattern B)
    #[arg(long, value_name = "NAME", default_value = "gitlab")]
    pub issuer: String,
}

#[derive(Args, Debug)]
#[expect(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    reason = "doc comments on clap items are the --help text; each bool is its own command line flag"
)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct ClaudeCodeArgs {
    /// Project directory (default: the current directory): `<DIR>/.claude/settings.json` and
    /// `<DIR>/CLAUDE.md`
    #[arg(long, value_name = "DIR", conflicts_with = "user")]
    pub project: Option<PathBuf>,
    /// User level instead: `~/.claude/settings.json` and `~/.claude/CLAUDE.md`
    #[arg(long)]
    pub user: bool,
    /// Only the PreToolUse hook
    #[arg(long)]
    pub hook: bool,
    /// Only the instruction snippet in CLAUDE.md
    #[arg(long)]
    pub instructions: bool,
    /// Show the change, write nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Remove exactly what this command added
    #[arg(long)]
    pub remove: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct OpencodeArgs {
    /// Project level: `<DIR>/.opencode/` and `<DIR>/AGENTS.md` instead of the user's
    /// `~/.config/opencode/` (no shell permission rule then)
    #[arg(long, value_name = "DIR")]
    pub project: Option<PathBuf>,
    /// Show the change, write nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Remove what this command added
    #[arg(long)]
    pub remove: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct AgentsMdArgs {
    /// Project directory (default: the current directory)
    #[arg(long, value_name = "DIR")]
    pub project: Option<PathBuf>,
    /// Show the change, write nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Remove the snippet
    #[arg(long)]
    pub remove: bool,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct TerraformArgs {
    /// Terraform directory
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub dir: PathBuf,
    /// Only print the snippet, change nothing
    #[arg(long)]
    pub print: bool,
    /// Apply without asking
    #[arg(long)]
    pub yes: bool,
}

#[derive(Subcommand, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub enum GitCmd {
    /// Set `credential.helper sesa` (or `credential.https://HOST.helper`) through `git config`
    Setup(GitSetupArgs),
    /// Show the configured git credential helpers and the PATH check
    Status,
}

#[derive(Args, Debug)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "a new doc comment on a clap item would change --help"
)]
pub struct GitSetupArgs {
    /// Only for this host (`credential.https://HOST.helper`); repeatable
    #[arg(long, value_name = "HOST")]
    pub host: Vec<String>,
    /// Write to the global configuration (default)
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Write to the configuration of the current repository
    #[arg(long)]
    pub local: bool,
    /// Replace other configured helpers (e.g. `store`)
    #[arg(long)]
    pub force: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn always_confirm_and_new_container_flags_parse() {
        let ok = |a: &[&str]| Cli::try_parse_from(std::iter::once("sesa").chain(a.iter().copied()));
        assert!(
            ok(&["inbox", "place", "x", "--new-folder", "Infra/Switches", "--confirm", "always"])
                .is_ok()
        );
        assert!(
            ok(&[
                "inbox",
                "place",
                "x",
                "--org",
                "o",
                "--new-collection",
                "A/B",
                "--new-collection",
                "C"
            ])
            .is_ok()
        );
        // a new collection needs an organization; a new folder excludes organization and folder
        assert!(ok(&["inbox", "place", "x", "--new-collection", "A"]).is_err());
        assert!(ok(&["inbox", "place", "x", "--org", "o", "--new-folder", "A"]).is_err());
        assert!(ok(&["inbox", "place", "x", "--folder", "F", "--new-folder", "A"]).is_err());
        assert!(ok(&["items", "policy", "item", "--confirm", "off"]).is_ok());
        assert!(ok(&["items", "policy", "item"]).is_err());
        assert!(ok(&["grants", "edit", "g", "--confirm-each-use"]).is_ok());
        assert!(ok(&["grants", "edit", "g", "--confirm-each-use=false"]).is_ok());
        assert!(ok(&["decide", "r", "--approve", "--confirm-each-use"]).is_ok());
    }

    #[test]
    fn run_requires_command() {
        assert!(
            Cli::try_parse_from(["sesa", "run", "--item", "x", "--map", "A=password"]).is_err()
        );
        let c = Cli::try_parse_from([
            "sesa",
            "run",
            "--item",
            "x",
            "--map",
            "A=password",
            "--",
            "echo",
            "-n",
        ])
        .unwrap();
        let Command::Run(r) = c.command else { panic!() };
        assert_eq!(r.command, ["echo", "-n"]);
    }

    #[test]
    fn ssh_parses_target_secrets_and_command() {
        let c = Cli::try_parse_from([
            "sesa",
            "ssh",
            "--user",
            "root",
            "-p",
            "2222",
            "--key",
            "deploy key",
            "--item",
            "db",
            "--map",
            "DB_PASS=password",
            "--reason",
            "r",
            "web1",
            "--",
            "systemctl",
            "status",
            "nginx",
        ])
        .unwrap();
        let Command::Ssh(r) = c.command else { panic!() };
        assert_eq!(r.host, "web1");
        assert_eq!(r.user.as_deref(), Some("root"));
        assert_eq!(r.port, Some(2222));
        assert_eq!(r.key.as_deref(), Some("deploy key"));
        assert_eq!(r.access.item, ["db"]);
        assert_eq!(r.command, ["systemctl", "status", "nginx"]);
        assert_eq!(r.su, Vec::<String>::new());
        // the command is required
        assert!(Cli::try_parse_from(["sesa", "ssh", "web1"]).is_err());
        let c = Cli::try_parse_from([
            "sesa", "ssh", "--su", "root", "-l", "deploy", "web1", "--", "id",
        ])
        .unwrap();
        let Command::Ssh(r) = c.command else { panic!() };
        assert_eq!(r.su, ["root"]);
        assert_eq!(r.user.as_deref(), Some("deploy"));
        // a chain: --su repeated, in order; an `--su` after `--` belongs to the command
        let c = Cli::try_parse_from([
            "sesa", "ssh", "--su", "root", "--su", "postgres", "db1", "--", "psql", "--su", "x",
        ])
        .unwrap();
        let Command::Ssh(r) = c.command else { panic!() };
        assert_eq!(r.su, ["root", "postgres"]);
        assert_eq!(r.command, ["psql", "--su", "x"]);
        // a device session takes no su
        assert!(
            Cli::try_parse_from([
                "sesa",
                "ssh",
                "--session",
                "cisco-ios",
                "--su",
                "root",
                "sw1",
                "--",
                "show version",
            ])
            .is_err()
        );
    }

    #[test]
    fn scp_parses_endpoints_and_options() {
        let c = Cli::try_parse_from([
            "sesa",
            "scp",
            "-r",
            "-P",
            "2222",
            "--key",
            "k",
            "--reason",
            "r",
            "db1:/var/b",
            "./b",
        ])
        .unwrap();
        let Command::Scp(r) = c.command else { panic!() };
        assert_eq!((r.src.as_str(), r.dst.as_str()), ("db1:/var/b", "./b"));
        assert_eq!(r.port, Some(2222));
        assert!(r.recursive);
        assert!(Cli::try_parse_from(["sesa", "scp", "a"]).is_err());
    }

    #[test]
    fn grants_edit_parses() {
        let c = Cli::try_parse_from([
            "sesa",
            "grants",
            "edit",
            "g1",
            "--expires",
            "unlimited",
            "--map",
            "A=password",
            "--output",
            "none",
            "--clear-command-pattern",
            "--cwd-prefix",
            "/x",
        ])
        .unwrap();
        let Command::Grants { cmd: Some(GrantsCmd::Edit(e)), .. } = c.command else { panic!() };
        assert_eq!(e.grant_id, "g1");
        assert_eq!(e.expires.as_deref(), Some("unlimited"));
        assert_eq!(e.map.as_deref(), Some("A=password"));
        assert!(e.clear_command_pattern && !e.no_changes());
        assert!(
            Cli::try_parse_from([
                "sesa",
                "grants",
                "edit",
                "g",
                "--command-pattern",
                "x",
                "--clear-command-pattern"
            ])
            .is_err()
        );
        // plain listing still works
        let c = Cli::try_parse_from(["sesa", "grants", "--agent", "a"]).unwrap();
        assert!(matches!(c.command, Command::Grants { cmd: None, .. }));
    }

    #[test]
    fn decide_needs_decision() {
        assert!(Cli::try_parse_from(["sesa", "decide", "abc"]).is_err());
        assert!(Cli::try_parse_from(["sesa", "decide", "abc", "--approve", "--deny"]).is_err());
        assert!(Cli::try_parse_from(["sesa", "decide", "abc", "--deny"]).is_ok());
    }

    #[test]
    fn share_and_sends_parse() {
        let c = Cli::try_parse_from([
            "sesa",
            "share",
            "--item",
            "Demo",
            "--field",
            "password,username",
            "--field",
            "field:token",
            "--recipient",
            "Alice",
            "--reason",
            "handover",
            "--max-access",
            "2",
            "--expires",
            "48h",
            "--password",
            "--show-email",
            "--deliver",
            "approver",
            "--no-wait",
        ])
        .unwrap();
        let Command::Share(a) = c.command else { panic!() };
        assert_eq!(a.field, ["password", "username", "field:token"]);
        assert_eq!(a.max_access, Some(2));
        assert_eq!(a.expires.as_deref(), Some("48h"));
        assert!(a.password && a.show_email && a.no_wait && !a.hide_email);
        assert_eq!(a.deliver, Some(DeliverArg::Approver));
        let base = ["sesa", "share", "--item", "i", "--reason", "r"];
        let with = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra));
        assert!(with(&["--attachment", "a.pem"]).is_ok());
        assert!(with(&[]).is_err(), "fields or attachment are required");
        assert!(with(&["--field", "password", "--attachment", "a"]).is_err());
        assert!(with(&["--field", "p", "--hide-email", "--show-email"]).is_err());
        assert!(with(&["--field", "p", "--deliver", "everyone"]).is_err());
        assert!(Cli::try_parse_from(["sesa", "share", "--item", "i", "--field", "p"]).is_err());

        let c = Cli::try_parse_from(["sesa", "sends"]).unwrap();
        assert!(matches!(c.command, Command::Sends { cmd: None }));
        let c = Cli::try_parse_from(["sesa", "--json", "sends", "list"]).unwrap();
        assert!(matches!(c.command, Command::Sends { cmd: Some(SendsCmd::List) }));
        let c = Cli::try_parse_from(["sesa", "sends", "revoke", "abc"]).unwrap();
        let Command::Sends { cmd: Some(SendsCmd::Revoke { id }) } = c.command else { panic!() };
        assert_eq!(id, "abc");
        assert!(Cli::try_parse_from(["sesa", "sends", "revoke"]).is_err());
    }

    #[test]
    fn approve_and_decide_take_send_limits() {
        let c = Cli::try_parse_from([
            "sesa",
            "approve",
            "req1",
            "--max-access",
            "3",
            "--expires",
            "12h",
            "--no-password",
            "--deliver",
            "approver",
        ])
        .unwrap();
        let Command::Approve(a) = c.command else { panic!() };
        assert_eq!(a.send.max_access, Some(3));
        assert_eq!(a.send.expires.as_deref(), Some("12h"));
        assert!(a.send.no_password && !a.send.password);
        assert_eq!(a.send.deliver, Some(DeliverArg::Approver));
        let c = Cli::try_parse_from(["sesa", "decide", "r", "--approve", "--password"]).unwrap();
        let Command::Decide(d) = c.command else { panic!() };
        assert!(d.send.password);
        // the interactive approver has no send flags
        assert!(Cli::try_parse_from(["sesa", "approve", "--max-access", "2"]).is_err());
        assert!(
            Cli::try_parse_from(["sesa", "approve", "r", "--password", "--no-password"]).is_err()
        );
    }
}

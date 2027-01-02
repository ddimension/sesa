//! `ssh_exec` / `sesa ssh` (ADR 0038, package X1): remote commands through the system `ssh`.
//!
//! The command is approved as the string `ssh <host> <command>` (with `-p PORT` / `user@` in
//! front of the host only when given), reusing the access machinery of [`crate::exec`]: grants,
//! output modes, masking and durations behave as for `run_with_secrets`. This module builds the
//! `ssh` argv (the agent can pass no ssh option), resolves the destination with `ssh -G`,
//! announces the key to the daemon (a vault key is offered through a one-shot ssh-agent socket
//! served by `sesad`, the private key never leaves it) and delivers granted secret values to the
//! remote command over ssh's stdin (never in argv or environment on either side).
//!
//! Host inventory (X2): the daemon learns the host keys (`ssh-keyscan`), decides first contact
//! and generates a sesa-managed `known_hosts` file that `ssh` uses instead of the user's own
//! (`UserKnownHostsFile`, `StrictHostKeyChecking=yes`); after the first successful connection
//! this module runs the fixed read-only facts probe with the same identity.
//!
//! Logins (X3): the daemon chooses the key (inventory, `ssh_hosts`, picker) and the password
//! login; this module hands the password to OpenSSH with sesa's askpass helper (`SSH_ASKPASS` +
//! `SSH_ASKPASS_REQUIRE=force`, OpenSSH 8.4+; see [`crate::askpass`]) or, for older clients,
//! with `sshpass -e` (`SSHPASS` only in the ssh child's environment).
//!
//! Remote requirements for secrets: a POSIX `sh` and `base64 -d` (coreutils or busybox); on a
//! Windows host (login shell `cmd` or PowerShell) only Windows PowerShell, see
//! [`crate::ssh_windows`] (ADR 0038, R1). The shell is the one the caller names, else the one
//! the host inventory detected, else POSIX.
//!
//! Windows (ADR 0038, "Windows"): only the OpenSSH of Windows (`System32\OpenSSH`, 8.6 or newer;
//! `ssh_copy` 8.7) runs, the daemon's sockets are named pipes written as `//./pipe/...` (OpenSSH's
//! configuration parser eats backslashes), paths in `-o` values use forward slashes and are
//! quoted, password logins always use the askpass helper `sesa-askpass.exe`, and a
//! `ProxyCommand` is a Windows command line (OpenSSH starts it with `CreateProcess`, not a
//! shell).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use sesa_core::proxy::{ENV_PROXY_AUTH, ProxyUrl};
use zeroize::Zeroizing;

pub use sesa_ipc::proto::RemoteShell;

use crate::exec::{ExecCommand, ExecError, ExecResult, ExecSpec, run_with_secrets, shell_quote};
use crate::{CaptureApproval, Client};

/// Longest accepted remote command (the daemon accepts the whole approved string up to 8 KiB).
pub const MAX_COMMAND: usize = 7000;

/// Where to connect and with which key.
#[derive(Debug, Clone, Default)]
pub struct SshTarget {
    /// Host name or ssh config alias.
    pub host: String,
    /// Remote user.
    pub user: Option<String>,
    /// Port, if not the default.
    pub port: Option<u16>,
    /// SSH-key item of the vault; `None`: the caller's own ssh-agent (`[ssh_exec] local_agent`).
    pub key: Option<String>,
    /// Jump hosts, outermost first (`[user@]host[:port]` each, ADR 0038, J1). Empty: the
    /// destination is reached directly, or through the `ProxyJump` of the ssh configuration.
    pub jump: Vec<String>,
    /// SOCKS or HTTP proxy the connection goes through (ADR 0047), for a route through jump
    /// hosts the first hop's.
    pub proxy: Option<ProxyUrl>,
    /// Forward the agent's own ssh-agent identity to the destination (ADR 0038, F1): the daemon
    /// opens a dedicated forward socket and every signature on it is approved separately.
    /// `ssh_exec` / `ssh_su_exec` only.
    pub forward_agent: bool,
    /// The remote login shell (R1); `None`: what the host inventory detected, else POSIX.
    /// `ssh_exec` only.
    pub shell: Option<RemoteShell>,
}

/// Destination as `ssh -G` resolves it (display and audit only).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Destination {
    /// `HostName`.
    pub hostname: Option<String>,
    /// `Port`.
    pub port: Option<u16>,
    /// `User`.
    pub user: Option<String>,
    /// `ssh -G` reports a `ProxyCommand` or `ProxyJump`.
    pub proxy: bool,
    /// `ssh -G` reports a `ProxyJump` (the value as configured, J1): sesa builds that route
    /// itself.
    pub proxy_jump: Option<String>,
    /// `ssh -G` reports a `ProxyCommand` (which sesa cannot harden, unless it is the
    /// `sesa proxy-connect` helper).
    pub proxy_command: bool,
    /// The `ProxyCommand` as `ssh -G` prints it (tokens unexpanded).
    pub proxy_command_line: Option<String>,
    /// `ssh -G` reports a `KnownHostsCommand` other than `none`.
    pub known_hosts_command: bool,
    /// `IdentityAgent` of the ssh configuration (`ssh -G` prints it only when set).
    pub identity_agent: Option<String>,
    /// The `IdentityFile`s ssh would try.
    pub identity_files: Vec<String>,
}

/// How `ssh` authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A vault key through the one-shot agent socket; `public_key_file` holds its public key so
    /// that ssh offers exactly that key from the agent.
    Vault {
        /// Socket of the one-shot agent.
        socket: PathBuf,
        /// File with the public key of that key.
        public_key_file: PathBuf,
    },
    /// The caller's own ssh-agent (`SSH_AUTH_SOCK`).
    LocalAgent,
    /// No key at all (a password login): no agent, no key files.
    NoKey,
}

/// How a vault password reaches `ssh` (ADR 0038, X3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PasswordAuth {
    /// No password login.
    #[default]
    None,
    /// sesa's askpass helper (`SSH_ASKPASS`, OpenSSH 8.4+).
    Askpass,
    /// `sshpass -e` (older OpenSSH).
    Sshpass,
}

/// A password in memory (zeroized, redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct Pw(Zeroizing<String>);

impl Pw {
    /// Wraps a password so it is zeroized.
    #[must_use]
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
    /// The plain password; do not log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Pw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pw(<redacted>)")
    }
}

/// What runs locally: the ssh argv up to and including the destination, plus the agent's
/// remote command and the environment of the ssh child.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshPlan {
    /// ssh argv up to and including the destination.
    pub prefix: Vec<String>,
    /// Remote command of the agent.
    pub command: String,
    /// Environment of the ssh child (askpass: `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`,
    /// `SESA_ASKPASS_SOCKET`; never a password).
    pub env: Vec<(String, String)>,
    /// Credentials of the proxy for the `proxy-connect` helper (`SESA_PROXY_AUTH` of the ssh
    /// child, ADR 0047): kept out of the argv.
    pub proxy_auth: Option<Pw>,
    /// `sshpass -e`: the execution whose password is fetched after the approval
    /// (`ssh_exec_password`) and handed to the child as `SSHPASS`.
    pub sshpass_id: Option<String>,
    /// Filled after the approval.
    pub sshpass: Option<Pw>,
    /// `ssh_copy`: the two scp path arguments (after `--`); `prefix` is then an scp argv.
    pub copy: Option<Vec<String>>,
    /// `ssh_su_exec` (S1): the command runs through `su - USER -c ...` on a remote pseudo
    /// terminal; `prefix` then carries `-tt`.
    pub su: Option<SuPlan>,
    /// `ssh_session` (ADR 0045): no remote command; the commands are typed into the CLI of the
    /// device on a remote pseudo terminal (`prefix` then carries `-tt`).
    pub session: Option<SessionPlan>,
    /// The wrapper for secrets and files (R1); the daemon's answer decides.
    pub shell: RemoteShell,
}

/// The device session of an `ssh_session` run (ADR 0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPlan {
    /// The CLI dialect.
    pub profile: sesa_core::device::Profile,
    /// The commands to type, in order.
    pub commands: Vec<String>,
    /// The announced execution whose enable password is fetched after the approval
    /// (`ssh_exec_su_password`); `None`: no enable password item.
    pub password_id: Option<String>,
    /// Filled after the approval.
    pub password: Option<Pw>,
    /// `sshpass` for the login password, from a root-owned directory (as for an su run).
    pub sshpass_program: Option<String>,
}

/// One su step after the first of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuStepPlan {
    /// User this step switches to.
    pub user: String,
    /// The announced execution whose password of this step is fetched after the approval;
    /// `None`: sesa has no vault login for this step.
    pub password_id: Option<String>,
    /// Filled after the approval.
    pub password: Option<Pw>,
}

impl SuPlan {
    /// Every user of the chain in order; the command runs as the last one.
    #[must_use]
    pub fn users(&self) -> Vec<&str> {
        std::iter::once(self.user.as_str())
            .chain(self.tail.iter().map(|t| t.user.as_str()))
            .collect()
    }

    /// The user the command runs as.
    #[must_use]
    pub fn runs_as(&self) -> &str {
        self.tail.last().map_or(self.user.as_str(), |t| t.user.as_str())
    }

    /// The password of every step in chain order (`None`: that step must not ask).
    #[must_use]
    pub fn passwords(&self) -> Vec<Option<Pw>> {
        std::iter::once(self.password.clone())
            .chain(self.tail.iter().map(|t| t.password.clone()))
            .collect()
    }
}

/// The su part of an `ssh_su_exec` run (ADR 0038, S1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuPlan {
    /// User `su` switches to.
    pub user: String,
    /// Line the command prints first (`crate::su::MARKER_PREFIX` + nonce): ends the password
    /// phase.
    pub marker: String,
    /// The announced execution whose su password is fetched after the approval
    /// (`ssh_exec_su_password`); `None`: no su password item.
    pub password_id: Option<String>,
    /// Filled after the approval.
    pub password: Option<Pw>,
    /// A chain of su steps (`--su root --su postgres`): the steps after the first.
    pub tail: Vec<SuStepPlan>,
    /// Absolute path of `ssh` for this run (see [`trusted_program`]): the su password is only
    /// ever typed into a process the client started from a root-owned directory, never into a
    /// `PATH` lookup an agent could redirect.
    pub ssh_program: String,
    /// Same for `sshpass` when the login password goes through it.
    pub sshpass_program: Option<String>,
    /// Filled by the run: what happened at each su step (reported with `ssh_exec_done`).
    pub report: SuReport,
}

/// The per-step outcome of an su run, shared between the plan and its clones.
#[derive(Debug, Clone, Default)]
pub struct SuReport(std::sync::Arc<std::sync::Mutex<Vec<sesa_ipc::proto::SuStepResult>>>);

impl SuReport {
    /// Stores the results.
    pub fn set(&self, results: Vec<sesa_ipc::proto::SuStepResult>) {
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = results;
    }

    /// The stored results (empty before the run).
    #[must_use]
    pub fn get(&self) -> Vec<sesa_ipc::proto::SuStepResult> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl PartialEq for SuReport {
    /// A report is an output of the run, not part of what the plan runs.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SuReport {}

/// Oldest OpenSSH of Windows that `ssh_exec` supports (`SSH_ASKPASS_REQUIRE`, `ForwardAgent`
/// with a path).
pub const MIN_WINDOWS_SSH: (u32, u32) = (8, 6);

/// Oldest OpenSSH of Windows for `ssh_copy` (`scp -s`, the sftp protocol).
pub const MIN_WINDOWS_SCP: (u32, u32) = (8, 7);

/// Longest pipe path OpenSSH keeps (`sockaddr_un.sun_path`, longer ones are cut silently).
const MAX_AGENT_PIPE: usize = 107;

/// Directories the su run takes `ssh` and `sshpass` from, in this order (Unix).
pub const TRUSTED_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];

/// Resolves `name` for an `ssh_su_exec` run from [`TRUSTED_DIRS`] only: the file and its
/// directory must be owned by root and not writable by group or others, the file must be
/// executable. Windows: only the OpenSSH of Windows (`System32\OpenSSH`, `ssh`, `scp`,
/// `sftp`), owned by SYSTEM or `TrustedInstaller` and not writable by users. Debug builds (never release builds) honour `SESA_TEST_TRUSTED_DIRS`
/// (colon separated, ownership not checked) for the stub programs of the tests.
///
/// # Errors
///
/// Returns a message if no such executable is found.
pub fn trusted_program(name: &str) -> Result<String, String> {
    #[cfg(debug_assertions)]
    if let Some(dirs) = std::env::var_os("SESA_TEST_TRUSTED_DIRS") {
        for d in std::env::split_paths(&dirs) {
            let f = d.join(name);
            if f.is_file() {
                return Ok(f.display().to_string());
            }
        }
        return Err(format!("`{name}` not found in SESA_TEST_TRUSTED_DIRS"));
    }
    trusted_system_program(name)
}

/// The system's program, only if it cannot have been planted.
#[cfg(unix)]
fn trusted_system_program(name: &str) -> Result<String, String> {
    trusted_program_in(name, TRUSTED_DIRS)
}

/// The system's program, only if it cannot have been planted.
#[cfg(windows)]
fn trusted_system_program(name: &str) -> Result<String, String> {
    if !matches!(name, "ssh" | "scp" | "sftp") {
        return Err(format!("`{name}` does not exist on Windows"));
    }
    let dir = sesa_platform::windows::system_directory()
        .map_err(|e| format!("cannot find the system directory: {e}"))?
        .join("OpenSSH");
    let file = dir.join(format!("{name}.exe"));
    if !file.is_file() {
        return Err(format!(
            "`{}` was not found: install the Windows feature \"OpenSSH Client\"",
            file.display()
        ));
    }
    for p in [&dir, &file] {
        sesa_platform::windows::check_system_owned(p).map_err(|e| {
            format!("`{}` {e}: sesa runs only the unmodified OpenSSH of Windows", p.display())
        })?;
    }
    Ok(file.display().to_string())
}

/// The program that runs for `name` (`ssh`, `scp`): on Windows always the absolute path of the
/// OpenSSH of Windows ([`trusted_program`]), elsewhere the name (looked up in `PATH`).
pub(crate) fn local_program(name: &str) -> Result<String, String> {
    if cfg!(windows) { trusted_program(name) } else { Ok(name.to_owned()) }
}

/// Windows: the short `ssh` calls (`-V`, `-G`, the facts probe) open no console window (the GUI
/// has none to share). No effect elsewhere.
#[cfg_attr(not(windows), expect(clippy::missing_const_for_fn, reason = "not const on Windows"))]
fn no_window(c: &mut tokio::process::Command) {
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    #[cfg(not(windows))]
    let _ = c;
}

/// A file or pipe path as the value of an ssh `-o` option. Unix: unchanged, whitespace is
/// refused. Windows: OpenSSH's parser treats `\\` as an escape, so forward slashes are used
/// (Windows accepts them, also in `//./pipe/...`); a value with a space, `'` or `#` is quoted;
/// `"`, `%` and `$` (OpenSSH would expand them) are refused.
fn ssh_path_value(path: &Path, windows: bool) -> Result<String, String> {
    let s = path.display().to_string();
    if !windows {
        return if s.contains(char::is_whitespace) {
            Err(format!("`{s}` contains whitespace and cannot be passed to ssh"))
        } else {
            Ok(s)
        };
    }
    if s.contains(|c: char| c.is_control() || matches!(c, '"' | '%' | '$')) {
        return Err(format!(
            "`{s}` contains a character that OpenSSH would expand (`\"`, `%`, `$`)"
        ));
    }
    let s = s.replace('\\', "/");
    Ok(if s.contains([' ', '\'', '#']) { format!("\"{s}\"") } else { s })
}

/// The agent pipe as OpenSSH takes it (`//./pipe/<name>`, at most [`MAX_AGENT_PIPE`] bytes).
fn pipe_value(path: &Path) -> Result<String, String> {
    let s = path.display().to_string().replace('\\', "/");
    if !s.starts_with("//./pipe/")
        || s.len() > MAX_AGENT_PIPE
        || s.contains(|c: char| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | '%' | '$' | ',' | '\'')
        })
    {
        return Err(format!("the pipe `{s}` is not usable for ssh"));
    }
    Ok(s)
}

/// `SHELL` for an ssh process whose argv carries a `ProxyCommand` built by sesa: OpenSSH runs a
/// `ProxyCommand` with the caller's `$SHELL -c "exec <command>"`, and the quoting of the route
/// is written for a POSIX shell. `None` when the prefix has no proxy.
#[must_use]
pub fn route_shell_env(prefix: &[String]) -> Option<(&'static str, &'static str)> {
    if cfg!(windows) {
        return None;
    }
    prefix
        .iter()
        .any(|w| w.starts_with("ProxyCommand=") && w != "ProxyCommand=none")
        .then_some(("SHELL", "/bin/sh"))
}

/// [`trusted_program`] with explicit directories.
#[cfg(unix)]
fn trusted_program_in(name: &str, dirs: &[&str]) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let safe = |m: &std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
    let mut refused = None;
    for d in dirs {
        let f = std::path::Path::new(d).join(name);
        let Ok(fm) = std::fs::metadata(&f) else {
            continue;
        };
        if !fm.is_file() || fm.mode() & 0o111 == 0 {
            continue;
        }
        let dir_ok = std::fs::metadata(d).is_ok_and(|m| safe(&m));
        if safe(&fm) && dir_ok {
            return Ok(f.display().to_string());
        }
        refused.get_or_insert_with(|| f.display().to_string());
    }
    Err(match refused {
        Some(p) => format!(
            "`{p}` (or its directory) is not owned by root or is writable by others: ssh_su_exec refuses to type the su password into it"
        ),
        None => format!(
            "`{name}` was not found in {}: ssh_su_exec runs it only from these root-owned directories (install OpenSSH{})",
            dirs.join(", "),
            if name == "sshpass" { " and sshpass" } else { "" }
        ),
    })
}

/// A PTY run (`-t`/`-tt`) disables the ssh escape character: a password or output starting
/// with `~.` must neither disconnect nor be mangled.
pub fn disable_escape_char(prefix: &mut Vec<String>) {
    prefix.splice(2..2, ["-o".to_owned(), "EscapeChar=none".to_owned()]);
}

/// A word that ssh could take as an option or that would split.
fn bad_word(s: &str) -> bool {
    s.is_empty() || s.starts_with('-') || s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The first character of `s` that a host or user must not contain.
fn refused_char(s: &str) -> Option<char> {
    s.chars().find(|c| sesa_core::model::SSH_TARGET_REFUSED.contains(c))
}

/// Splits `user@host` and validates host and user: no leading `-`, no whitespace or control
/// characters, no further `@`, none of the characters `$`, `` ` ``, `;`, `%`, `'`, `"`, `|`,
/// `&`, `<`, `>`. Names, IPv4 and IPv6 addresses (also in brackets) and ssh aliases pass.
///
/// # Errors
///
/// Returns a message for an unsafe host, user, port or jump list.
pub fn normalize_target(t: &SshTarget) -> Result<SshTarget, String> {
    let mut out = t.clone();
    t.host.trim().clone_into(&mut out.host);
    if let Some((u, h)) = out.host.clone().rsplit_once('@') {
        if out.user.is_some() {
            return Err("give the user either as `user@host` or as `user`, not both".into());
        }
        out.user = Some(u.to_owned());
        h.clone_into(&mut out.host);
    }
    if bad_word(&out.host) || out.host.contains('@') {
        return Err(
            "invalid host: it must not be empty, start with `-` or contain whitespace or control characters"
                .into(),
        );
    }
    if let Some(c) = refused_char(&out.host) {
        return Err(format!(
            "invalid host: it must not contain the character {c}. Pass a host name, an IP address or an ssh alias (letters, digits, `.`, `-`, `_`; `:` and `[]` for IPv6), optionally as `user@host`"
        ));
    }
    if let Some(c) = out.user.as_deref().and_then(refused_char) {
        return Err(format!("invalid user: it must not contain the character {c}"));
    }
    if let Some(u) = &out.user
        && (bad_word(u) || u.contains('@'))
    {
        return Err(
            "invalid user: it must not be empty, start with `-` or contain whitespace or control characters"
                .into(),
        );
    }
    if out.port == Some(0) {
        return Err("invalid port".into());
    }
    out.key = out.key.as_deref().map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned);
    out.jump = crate::route::normalize_jump(&t.jump)?;
    Ok(out)
}

/// The command string that is approved and bound by grants:
/// `ssh [-J HOPS] [-p PORT] [user@]host command`.
#[must_use]
pub fn approved_command(t: &SshTarget, command: &str) -> String {
    let mut s = String::from("ssh ");
    s.push_str(&crate::route::jump_marker(&t.jump));
    if let Some(p) = t.port {
        let _ = write!(s, "-p {p} ");
    }
    s.push_str(&sesa_core::proxy::marker(t.proxy.as_ref()));
    if let Some(u) = &t.user {
        s.push_str(u);
        s.push('@');
    }
    s.push_str(&t.host);
    s.push(' ');
    s.push_str(command);
    s
}

/// What drives an `ssh_session` (ADR 0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSource {
    /// A built-in profile by name (`cisco-ios`, ...).
    Profile(String),
    /// A template the agent wrote: JSON with the fields of a profile.
    Template(String),
}

/// The command string of an `ssh_session` run:
/// `ssh-session [-p PORT] [user@]host --profile NAME|--template SHA256 -- CMD1 ; CMD2`.
#[must_use]
pub fn approved_session_command(t: &SshTarget, marker: &str, commands: &[String]) -> String {
    let mut s = String::from("ssh-session ");
    s.push_str(&crate::route::jump_marker(&t.jump));
    if let Some(p) = t.port {
        let _ = write!(s, "-p {p} ");
    }
    s.push_str(&sesa_core::proxy::marker(t.proxy.as_ref()));
    if let Some(u) = &t.user {
        s.push_str(u);
        s.push('@');
    }
    s.push_str(&t.host);
    s.push(' ');
    s.push_str(marker);
    s.push_str(" -- ");
    s.push_str(&sesa_core::device::join_commands(commands));
    s
}

/// The command string of an `ssh_su_exec` run:
/// `ssh-su [-p PORT] [user@]host --su SU_USER [--su SU_USER ...] command` (one `--su` per step
/// of a chain).
#[must_use]
pub fn approved_su_command(t: &SshTarget, su_users: &[String], command: &str) -> String {
    let mut s = String::from("ssh-su ");
    s.push_str(&crate::route::jump_marker(&t.jump));
    if let Some(p) = t.port {
        let _ = write!(s, "-p {p} ");
    }
    s.push_str(&sesa_core::proxy::marker(t.proxy.as_ref()));
    if let Some(u) = &t.user {
        s.push_str(u);
        s.push('@');
    }
    s.push_str(&t.host);
    for u in su_users {
        s.push_str(" --su ");
        s.push_str(u);
    }
    s.push(' ');
    s.push_str(command);
    s
}

/// Checks the remote command.
///
/// # Errors
///
/// Returns a message for an empty, too long or NUL-containing command.
pub fn validate_command(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err("the command must not be empty".into());
    }
    if command.contains('\0') {
        return Err("the command must not contain NUL".into());
    }
    if command.len() > MAX_COMMAND {
        return Err(format!("the command is longer than {MAX_COMMAND} bytes"));
    }
    Ok(())
}

/// The ssh argv up to the destination. Pure: no option comes from the agent. With
/// `known_hosts` (the daemon's managed file) ssh trusts only the inventory's host keys.
///
/// # Errors
///
/// Returns a message for an invalid target or `known_hosts` path.
pub fn build_prefix(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
) -> Result<Vec<String>, String> {
    build_args(t, identity, known_hosts, auth, false, &Via::default())
}

/// How the connection of an ssh argv reaches its destination (ADR 0038, J1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Via {
    /// `-o ProxyCommand=<value>`: the sesa-built route (the previous hop's command, see
    /// [`crate::route`]), or `none` for a direct connection that must ignore a `ProxyJump` or
    /// `ProxyCommand` of the ssh configuration. `None`: the ssh configuration decides.
    pub proxy: Option<String>,
    /// `-W host:port`: this ssh is a hop that forwards its stdio to the next host.
    pub forward: Option<String>,
}

/// [`build_prefix`] for a destination behind a route (or for a hop with `via.forward`).
///
/// # Errors
///
/// Returns a message for an invalid target or `known_hosts` path.
pub fn build_prefix_via(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
    via: &Via,
) -> Result<Vec<String>, String> {
    build_args(t, identity, known_hosts, auth, false, via)
}

/// `scp -S <ssh>`: the ssh program an scp argv starts (inserted after the program word).
fn with_ssh_program(scp_prefix: &mut Vec<String>, ssh: String) {
    scp_prefix.splice(1..1, ["-S".to_owned(), ssh]);
}

/// Switches an scp argv from the sftp protocol (`-s`) to the legacy SCP protocol (`-O`).
fn use_legacy_scp(scp_prefix: &mut [String]) {
    if let Some(w) = scp_prefix.iter_mut().find(|w| *w == "-s") {
        "-O".clone_into(w);
    }
}

/// The scp argv up to (not including) the `--` before the two paths (`ssh_copy`, X4): `scp -s`
/// (sftp protocol, only ssh's errors), the same fixed options as [`build_prefix`], `-P PORT`.
/// The user belongs to the remote spec `user@host:path`, not to an option.
///
/// # Errors
///
/// Returns a message for an invalid target or `known_hosts` path.
pub fn build_scp_prefix(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
) -> Result<Vec<String>, String> {
    build_args(t, identity, known_hosts, auth, true, &Via::default())
}

/// [`build_scp_prefix`] for a destination behind a route.
///
/// # Errors
///
/// Returns a message for an invalid target or `known_hosts` path.
pub fn build_scp_prefix_via(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
    via: &Via,
) -> Result<Vec<String>, String> {
    build_args(t, identity, known_hosts, auth, true, via)
}

/// The `known_hosts` name of a destination: `host`, or `[host]:port` for another port than 22.
#[must_use]
pub fn host_key_alias(hostname: &str, port: u16) -> String {
    if port == 22 { hostname.to_owned() } else { format!("[{hostname}]:{port}") }
}

/// Options that keep the user's ssh configuration from redirecting or weakening the host key
/// check against the managed `known_hosts` file (inserted right after the program words):
/// `HostKeyAlias` (the resolved destination the inventory stores the keys under; a user's own
/// alias would look up other entries) and, since OpenSSH 8.5, `KnownHostsCommand=none` (a
/// configured command could vouch for a key of its own). When the OpenSSH version cannot be
/// detected, the option is not passed blindly; a configured `KnownHostsCommand`
/// (`known_hosts_command`, from `ssh -G`) then fails closed with an error.
///
/// # Errors
///
/// Fails if `KnownHostsCommand` cannot be switched off.
pub fn harden_prefix(
    prefix: &mut Vec<String>,
    alias: Option<&str>,
    version: Option<(u32, u32)>,
    known_hosts_command: bool,
) -> Result<(), String> {
    if version.is_none() && known_hosts_command {
        return Err("your ssh configuration sets a KnownHostsCommand, and the OpenSSH version could not be detected, so sesa cannot switch it off for the managed host key check. Remove the KnownHostsCommand for this host or make `ssh -V` work.".to_owned());
    }
    let mut opts: Vec<String> = Vec::new();
    if let Some(a) = alias
        && !a.is_empty()
        && !a.starts_with('-')
        && !a.contains(|c: char| c.is_whitespace() || c.is_control() || c == ',')
    {
        opts.push(format!("HostKeyAlias={a}"));
    }
    if version.is_some_and(|v| v >= (8, 5)) {
        opts.push("KnownHostsCommand=none".to_owned());
    }
    // after `ssh -T` / `scp -s`: before the first `-o`
    let at = prefix.iter().position(|w| w == "-o").unwrap_or(prefix.len());
    let mut ins = Vec::new();
    for o in opts {
        ins.push("-o".to_owned());
        ins.push(o);
    }
    prefix.splice(at..at, ins);
    Ok(())
}

/// For a destination pinned with an `ssh-rsa` key in the managed `known_hosts` file: allows the
/// `ssh-rsa` signature too, which a server without `rsa-sha2` needs. The list is explicit and
/// starts with the pinned types: an OpenSSH before 8.5 stops ordering by `known_hosts` once
/// `HostKeyAlgorithms` is set at all, even with `+`. The key is the pinned one either way.
/// Nothing changes for other hosts.
pub(crate) fn allow_pinned_rsa(
    prefix: &mut Vec<String>,
    known_hosts: Option<&Path>,
    alias: Option<&str>,
) {
    let (Some(path), Some(alias)) = (known_hosts, alias) else { return };
    let text = std::fs::read_to_string(path).unwrap_or_default();
    if let Some(list) = pinned_rsa_algorithms(&text, alias) {
        let at = prefix.iter().position(|w| w == "-o").unwrap_or(prefix.len());
        prefix.splice(at..at, ["-o".to_owned(), format!("HostKeyAlgorithms={list}")]);
    }
}

/// The `HostKeyAlgorithms` for `alias` when it is pinned with an `ssh-rsa` key: the pinned types
/// in file order, the RSA key as `rsa-sha2-512,rsa-sha2-256,ssh-rsa`; `None` otherwise.
fn pinned_rsa_algorithms(known_hosts: &str, alias: &str) -> Option<String> {
    let mut list: Vec<&str> = Vec::new();
    let mut rsa = false;
    for l in known_hosts.lines() {
        let mut w = l.split_whitespace();
        if !w.next().is_some_and(|h| h.eq_ignore_ascii_case(alias)) {
            continue;
        }
        let Some(t) = w.next() else { continue };
        let algs: &[&str] = if t == "ssh-rsa" {
            rsa = true;
            &["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
        } else if sesa_platform::ssh_alg::valid_algorithm_name(t) {
            std::slice::from_ref(&t)
        } else {
            &[]
        };
        for a in algs {
            if !list.contains(a) {
                list.push(a);
            }
        }
    }
    rsa.then(|| list.join(","))
}

#[cfg(test)]
mod pinned_rsa_tests {
    use super::pinned_rsa_algorithms;

    #[test]
    fn rsa_pinned_hosts_get_an_explicit_list() {
        let kh = "web1 ssh-ed25519 AAAA\nweb1 ssh-rsa BBBB\nother ssh-rsa CCCC\n";
        assert_eq!(
            pinned_rsa_algorithms(kh, "web1").as_deref(),
            Some("ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa")
        );
        assert_eq!(pinned_rsa_algorithms("web1 ssh-ed25519 AAAA\n", "web1"), None);
        assert_eq!(pinned_rsa_algorithms(kh, "nope"), None);
    }
}

/// Fixed, non-negotiable options of ssh and scp.
fn build_args(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
    scp: bool,
    via: &Via,
) -> Result<Vec<String>, String> {
    build_args_for(t, identity, known_hosts, auth, scp, via, cfg!(windows))
}

/// [`build_args`] for one platform (`windows` selects the path and pipe forms).
fn build_args_for(
    t: &SshTarget,
    identity: &Identity,
    known_hosts: Option<&Path>,
    auth: &PasswordAuth,
    scp: bool,
    via: &Via,
    windows: bool,
) -> Result<Vec<String>, String> {
    let t = normalize_target(t)?;
    let mut a: Vec<String> =
        if scp { vec!["scp".into(), "-s".into()] } else { vec!["ssh".into(), "-T".into()] };
    for o in [
        if *auth == PasswordAuth::None { "BatchMode=yes" } else { "BatchMode=no" },
        "ControlMaster=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "StrictHostKeyChecking=yes",
    ] {
        a.push("-o".into());
        a.push(o.into());
    }
    if scp {
        // not `scp -q`: that also silences ssh's errors (a missing sftp subsystem, a refused
        // login). The progress meter is off anyway, the output is a pipe.
        a.push("-o".into());
        a.push("LogLevel=ERROR".into());
    }
    if let Some(kh) = known_hosts {
        let kh = if windows {
            ssh_path_value(kh, true)?
        } else {
            let kh = kh.display().to_string();
            if kh.contains(char::is_whitespace) || kh.contains(',') {
                return Err("the managed known_hosts path contains whitespace".into());
            }
            kh
        };
        let devnull = if windows { "NUL" } else { "/dev/null" };
        for o in [
            format!("UserKnownHostsFile={kh}"),
            format!("GlobalKnownHostsFile={devnull}"),
            "UpdateHostKeys=no".to_owned(),
            "CheckHostIP=no".to_owned(),
            "HashKnownHosts=no".to_owned(),
            "VerifyHostKeyDNS=no".to_owned(),
        ] {
            a.push("-o".into());
            a.push(o);
        }
    }
    if let Some(p) = t.port {
        a.push(if scp { "-P" } else { "-p" }.into());
        a.push(p.to_string());
    }
    if let Some(u) = &t.user
        && !scp
    {
        a.push("-l".into());
        a.push(u.clone());
    }
    if *auth != PasswordAuth::None {
        // password logins: one prompt per method; a key (when there is one) is tried first;
        // keyboard-interactive is on by default and also carries one-time codes
        for o in [
            "NumberOfPasswordPrompts=1",
            if *identity == Identity::NoKey {
                "PreferredAuthentications=keyboard-interactive,password"
            } else {
                "PreferredAuthentications=publickey,keyboard-interactive,password"
            },
        ] {
            a.push("-o".into());
            a.push(o.into());
        }
    }
    if *identity == Identity::NoKey {
        for o in ["PubkeyAuthentication=no", "IdentitiesOnly=yes"] {
            a.push("-o".into());
            a.push(o.into());
        }
    }
    if let Identity::Vault { socket, public_key_file } = identity {
        let (agent, file) = if windows {
            (pipe_value(socket)?, ssh_path_value(public_key_file, true)?)
        } else {
            (ssh_path_value(socket, false)?, ssh_path_value(public_key_file, false)?)
        };
        for o in [
            "IdentitiesOnly=yes".to_owned(),
            format!("IdentityAgent={agent}"),
            format!("IdentityFile={file}"),
        ] {
            a.push("-o".into());
            a.push(o);
        }
    }
    if let Some(p) = &via.proxy {
        a.push("-o".into());
        a.push(format!("ProxyCommand={p}"));
    }
    if let Some(f) = &via.forward {
        a.push("-W".into());
        a.push(f.clone());
    }
    if !scp {
        a.push("--".into());
        a.push(t.host);
    }
    Ok(a)
}

/// True for a valid environment variable name (`[A-Z_][A-Z0-9_]*`).
#[must_use]
pub fn valid_env_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next().is_some_and(|f| f.is_ascii_uppercase() || f == '_')
        && c.all(|x| x.is_ascii_uppercase() || x.is_ascii_digit() || x == '_')
}

/// Remote bootstrap: reads `NAME=<base64>` lines from stdin until a line `.`, exports them and
/// runs `$1` with `sh -c` and stdin from /dev/null. POSIX sh; needs `base64 -d`. Values are
/// decoded with a sentinel so that trailing newlines survive.
const BOOTSTRAP: &str = r#"while IFS= read -r l; do
[ "$l" = . ] && break
n=${l%%=*}
b=${l#*=}
case $n in ""|[0-9]*|*[!A-Za-z0-9_]*) echo "sesa: invalid variable name" >&2; exit 125;; esac
v=$(printf %s "$b" | base64 -d && printf x) || exit 125
v=${v%x}
eval "$n=\$v; export $n"
done
exec sh -c "$1" sesa-ssh </dev/null"#;

/// Remote bootstrap with files (`ssh_exec` `files`, X4): like [`BOOTSTRAP`], plus lines
/// `@NAME=<base64>`, which are written (umask 077) into a private directory made with
/// `mktemp -d` (0700) that is exported as `SESA_FILES` and removed again when the shell exits
/// (`trap` on EXIT, HUP, INT and TERM). The command then runs as a child (no `exec`, so the
/// trap fires). Needs `mktemp -d` in addition to `base64 -d`.
const BOOTSTRAP_FILES: &str = r#"umask 077
d=$(mktemp -d) || exit 125
trap 'rm -rf "$d"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
while IFS= read -r l; do
[ "$l" = . ] && break
case $l in
@*)
l=${l#@}
n=${l%%=*}
b=${l#*=}
case $n in ""|-*|.|..|*[!A-Za-z0-9._-]*) echo "sesa: invalid file name" >&2; exit 125;; esac
printf %s "$b" | base64 -d >"$d/$n" || exit 125
;;
*)
n=${l%%=*}
b=${l#*=}
case $n in ""|[0-9]*|*[!A-Za-z0-9_]*) echo "sesa: invalid variable name" >&2; exit 125;; esac
v=$(printf %s "$b" | base64 -d && printf x) || exit 125
v=${v%x}
eval "$n=\$v; export $n"
;;
esac
done
SESA_FILES=$d
export SESA_FILES
sh -c "$1" sesa-ssh </dev/null"#;

/// Stdin payload of the remote bootstrap (zeroized on drop).
pub type Payload = Zeroizing<Vec<u8>>;

/// A rendered config file for the remote command (`ssh_exec` `files`).
#[derive(Debug, Clone)]
pub struct RemoteFile {
    /// Name of the placeholder `{{file:NAME}}`; also the file name in the remote directory.
    pub name: String,
    /// Secret content; zeroized.
    pub content: Zeroizing<Vec<u8>>,
}

/// Largest rendered file / all rendered files of one `ssh_exec` (they travel base64-encoded on
/// the ssh channel's stdin).
pub const MAX_REMOTE_FILE: usize = 1 << 20;
/// Limit for all rendered files together.
pub const MAX_REMOTE_FILES_TOTAL: usize = 4 << 20;

/// True for a name usable as the remote file name (`[A-Za-z0-9._-]+`, no leading `-`, not
/// `.`/`..`).
#[must_use]
pub fn valid_remote_file_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('-')
        && n != "."
        && n != ".."
        && n.len() <= 128
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Replaces `{{file:NAME}}` by `"$SESA_FILES/NAME"` (the private remote directory of the
/// bootstrap), in the spelling of `shell`.
#[must_use]
pub fn substitute_remote_files(command: &str, files: &[RemoteFile], shell: RemoteShell) -> String {
    let dir = match shell {
        RemoteShell::Posix => "$SESA_FILES/",
        RemoteShell::Cmd => "%SESA_FILES%\\",
        RemoteShell::Powershell => "$env:SESA_FILES\\",
    };
    let mut out = command.to_owned();
    for f in files {
        out = out.replace(&format!("{{{{file:{}}}}}", f.name), &format!("\"{dir}{}\"", f.name));
    }
    out
}

/// The remote command line and the stdin payload for `env` values. Without values the agent's
/// command is passed as it is (the remote login shell runs it).
///
/// # Errors
///
/// Returns a message for an invalid variable name.
pub fn remote_command(
    command: &str,
    env: &[(String, String)],
) -> Result<(String, Option<Payload>), String> {
    remote_command_with_files(command, env, &[])
}

/// [`remote_command`] with rendered files: they are delivered on stdin as `@NAME=<base64>`
/// lines to the files bootstrap, and `{{file:NAME}}` in `command` becomes the remote path.
///
/// # Errors
///
/// Returns a message for an invalid name or a file over the size limits.
pub fn remote_command_with_files(
    command: &str,
    env: &[(String, String)],
    files: &[RemoteFile],
) -> Result<(String, Option<Payload>), String> {
    if env.is_empty() && files.is_empty() {
        return Ok((command.to_owned(), None));
    }
    let payload = stdin_payload(env, files)?;
    let (script, command) = if files.is_empty() {
        (BOOTSTRAP, command.to_owned())
    } else {
        (BOOTSTRAP_FILES, substitute_remote_files(command, files, RemoteShell::Posix))
    };
    Ok((format!("sh -c {} sesa-ssh {}", shell_quote(script), shell_quote(&command)), Some(payload)))
}

/// [`remote_command_with_files`] for the wrapper of `shell` (the same stdin payload).
///
/// # Errors
///
/// Returns a message for an invalid name, oversized input or a command the shell cannot take.
pub fn remote_command_for(
    shell: RemoteShell,
    command: &str,
    env: &[(String, String)],
    files: &[RemoteFile],
) -> Result<(String, Option<Payload>), String> {
    if !shell.is_windows() || (env.is_empty() && files.is_empty()) {
        return remote_command_with_files(command, env, files);
    }
    let payload = stdin_payload(env, files)?;
    let command = substitute_remote_files(command, files, shell);
    let script = crate::ssh_windows::script_line(shell, &command, !files.is_empty())?;
    // the script is the first stdin line, before the protocol; one allocation, so that no
    // unzeroized copy of the values stays behind
    let mut all = Zeroizing::new(Vec::with_capacity(script.len() + 1 + payload.len()));
    all.extend_from_slice(script.as_bytes());
    all.push(b'\n');
    all.extend_from_slice(&payload);
    Ok((crate::ssh_windows::bootstrap_line(), Some(all)))
}

/// The lines both wrappers read: files, values, `.`.
fn stdin_payload(env: &[(String, String)], files: &[RemoteFile]) -> Result<Payload, String> {
    let mut payload = Zeroizing::new(Vec::new());
    let mut total = 0usize;
    for f in files {
        if !valid_remote_file_name(&f.name) {
            return Err(format!(
                "`{}` cannot be a file name on the remote host (use letters, digits, `.`, `_` and `-`)",
                f.name
            ));
        }
        if f.content.len() > MAX_REMOTE_FILE {
            return Err(format!(
                "the rendered file `{}` is larger than {} KiB",
                f.name,
                MAX_REMOTE_FILE / 1024
            ));
        }
        total += f.content.len();
        if total > MAX_REMOTE_FILES_TOTAL {
            return Err(format!(
                "the rendered files are larger than {} KiB together",
                MAX_REMOTE_FILES_TOTAL / 1024
            ));
        }
        payload.push(b'@');
        payload.extend_from_slice(f.name.as_bytes());
        payload.push(b'=');
        payload.extend_from_slice(
            base64::engine::general_purpose::STANDARD.encode(f.content.as_slice()).as_bytes(),
        );
        payload.push(b'\n');
    }
    for (n, v) in env {
        if !valid_env_name(n) {
            return Err(format!("`{n}` is not a valid environment variable name"));
        }
        payload.extend_from_slice(n.as_bytes());
        payload.push(b'=');
        payload.extend_from_slice(
            base64::engine::general_purpose::STANDARD.encode(v.as_bytes()).as_bytes(),
        );
        payload.push(b'\n');
    }
    payload.extend_from_slice(b".\n");
    Ok(payload)
}

impl SshPlan {
    /// The remote command line of an `ssh_su_exec` run for `command` (which may carry the
    /// sourcing of the staged env file, see [`crate::su_secrets`]).
    ///
    /// # Panics
    ///
    /// Panics if the plan has no su part.
    #[expect(clippy::expect_used, reason = "documented precondition: only for su plans")]
    #[must_use]
    pub fn su_remote_command(&self, command: &str) -> String {
        let su = self.su.as_ref().expect("su plan");
        crate::su::remote_command_chain(&su.users(), command, &su.marker)
    }

    /// The local argv of an `ssh_su_exec` run (login prefix, remote command).
    #[must_use]
    pub fn su_argv(&self, command: &str) -> Vec<String> {
        let mut argv = Vec::new();
        if self.sshpass_id.is_some() {
            argv.extend([self.sshpass_name(), "-e".to_owned()]);
        }
        argv.extend(self.prefix.iter().cloned());
        argv.push(self.su_remote_command(command));
        argv
    }

    /// `sshpass` as resolved for an su run, otherwise the plain name.
    #[must_use]
    pub fn sshpass_name(&self) -> String {
        self.su
            .as_ref()
            .and_then(|s| s.sshpass_program.clone())
            .or_else(|| self.session.as_ref().and_then(|s| s.sshpass_program.clone()))
            .unwrap_or_else(|| "sshpass".to_owned())
    }

    /// Full argv and stdin payload for the granted values.
    ///
    /// # Errors
    ///
    /// Returns a message if values do not fit the plan.
    pub fn build(
        &self,
        env: &[(String, String)],
    ) -> Result<(Vec<String>, Option<Payload>), String> {
        self.build_with_files(env, &[])
    }

    /// [`SshPlan::build`] with rendered files for the remote command. A copy plan
    /// (`ssh_copy`) runs `scp` with its fixed arguments and takes neither values nor files.
    ///
    /// # Errors
    ///
    /// Returns a message if values or files do not fit the plan.
    pub fn build_with_files(
        &self,
        env: &[(String, String)],
        files: &[RemoteFile],
    ) -> Result<(Vec<String>, Option<Payload>), String> {
        let mut argv = Vec::new();
        if self.sshpass_id.is_some() {
            argv.extend([self.sshpass_name(), "-e".to_owned()]);
        }
        argv.extend(self.prefix.iter().cloned());
        if self.session.is_some() {
            if !env.is_empty() || !files.is_empty() {
                return Err("internal: ssh_session takes no secrets or files".into());
            }
            // no remote command: the login opens the CLI of the device
            return Ok((argv, None));
        }
        if self.su.is_some() {
            if !env.is_empty() || !files.is_empty() {
                return Err(
                    "internal: secrets of ssh_su_exec are staged in a remote directory first"
                        .into(),
                );
            }
            argv.push(self.su_remote_command(&self.command));
            return Ok((argv, None));
        }
        if let Some(copy) = &self.copy {
            if !env.is_empty() || !files.is_empty() {
                return Err("ssh_copy takes no secret values or files".into());
            }
            argv.push("--".into());
            argv.extend(copy.iter().cloned());
            return Ok((argv, None));
        }
        let (remote, payload) = remote_command_for(self.shell, &self.command, env, files)?;
        argv.push(remote);
        Ok((argv, payload))
    }
}

/// Parses the output of `ssh -G`.
#[must_use]
pub fn parse_ssh_g(out: &str) -> Destination {
    let mut d = Destination::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once(' ') else {
            continue;
        };
        let v = v.trim();
        match k {
            "hostname" if d.hostname.is_none() => d.hostname = Some(v.to_owned()),
            "port" if d.port.is_none() => d.port = v.parse().ok(),
            "proxycommand" if !v.eq_ignore_ascii_case("none") => {
                d.proxy = true;
                d.proxy_command = true;
                d.proxy_command_line = Some(v.to_owned());
            }
            "proxyjump" if !v.eq_ignore_ascii_case("none") => {
                d.proxy = true;
                d.proxy_jump = Some(v.to_owned());
            }
            "user" if d.user.is_none() => d.user = Some(v.to_owned()),
            "knownhostscommand" if !v.eq_ignore_ascii_case("none") => d.known_hosts_command = true,
            "identityagent" if v != "SSH_AUTH_SOCK" => d.identity_agent = Some(v.to_owned()),
            "identityfile" => d.identity_files.push(v.to_owned()),
            _ => {}
        }
    }
    d
}

/// Resolves the destination with `ssh -G` (nothing is connected).
///
/// # Errors
///
/// Returns a message if `ssh -G` cannot be run or fails.
pub async fn resolve_destination(t: &SshTarget) -> Result<Destination, String> {
    let mut c = tokio::process::Command::new(local_program("ssh")?);
    no_window(&mut c);
    c.arg("-G");
    if let Some(p) = t.port {
        c.arg("-p").arg(p.to_string());
    }
    if let Some(u) = &t.user {
        c.arg("-l").arg(u);
    }
    c.arg("--").arg(&t.host);
    c.stdin(std::process::Stdio::null());
    let out = c
        .output()
        .await
        .map_err(|e| format!("cannot run `ssh -G` (is OpenSSH installed?): {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh cannot resolve `{}`: {}",
            t.host,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(parse_ssh_g(&String::from_utf8_lossy(&out.stdout)))
}

// ---------------------------------------------------------------- enforcement

/// Programs `run_with_secrets` refuses while `[ssh_exec] refuse_in_run` is on. `sshpass` is
/// refused too since X3: `ssh_exec` logs in with vault passwords itself (`sshpass -p` is also
/// refused separately, even with `refuse_in_run = false`).
const REFUSED: &[&str] = &["ssh", "scp", "sftp", "sshpass"];

/// True for an `rsync` call that goes over ssh: an argument that is a remote spec
/// (`[user@]host:path` with a `:` before any `/`, or an `rsync://` URL) or `-e` / `--rsh`.
/// A local rsync (`rsync -a src/ dst/`) is not refused. Heuristic: it catches the usual forms,
/// not every spelling (`-e` hidden in a combined short option such as `-ae ssh` is covered, a
/// remote spec behind a variable expansion is not); the approval of ADR 0012 still guards vault
/// keys.
fn rsync_over_ssh(words: &[String]) -> bool {
    words.iter().skip(1).any(|w| {
        w == "-e"
            || w.starts_with("--rsh")
            // a bundle of short options ending in `e` takes the next word as the remote shell
            || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('e'))
            || w.starts_with("rsync://")
            || (!w.starts_with('-')
                && w.find(':').is_some_and(|i| i > 0 && !w[..i].contains('/')))
    })
}

/// The refused program (`ssh`, `scp`, `sftp`, `sshpass`) a command runs, looking at the first
/// word of every command segment (after environment assignments and the prefixes `exec`,
/// `command`, `nohup`, `timeout N`, `env`, `sudo`, `unbuffer`, `find -exec`, ...) and into
/// `sh -c '...'`, `script -qec '...'` and `expect -c 'spawn ...'` strings.
///
/// Windows: also `ssh.exe`, `SCP.EXE`, `C:\Windows\System32\OpenSSH\ssh.exe` (either separator,
/// quoted or not) and the command after `cmd /c` or `powershell -Command`.
#[must_use]
pub fn refused_program(command: &ExecCommand) -> Option<&'static str> {
    refused_program_for(command, cfg!(windows))
}

/// [`refused_program`] for one platform.
fn refused_program_for(command: &ExecCommand, windows: bool) -> Option<&'static str> {
    // the command as written first (POSIX forms), then with the Windows spellings reduced
    refused_posix(command).or_else(|| {
        if !windows {
            return None;
        }
        let mut encoded = false;
        let mut reduce = |line: &str| reduce_windows_line(line, &mut encoded);
        let found = match command {
            ExecCommand::Argv(a) => {
                let reduced = ExecCommand::Argv(
                    a.iter()
                        .enumerate()
                        .map(|(i, w)| {
                            // one argument with blanks is a command line, not a path
                            if i > 0 && w.contains(char::is_whitespace) {
                                reduce(w)
                            } else {
                                windows_program(w).map_or_else(|| reduce(w), str::to_owned)
                            }
                        })
                        .collect(),
                );
                // a Windows shell reads all its arguments as one command line
                let shell = a.first().and_then(|w| windows_program(w));
                refused_posix(&reduced).or_else(|| {
                    matches!(shell, Some("cmd" | "powershell" | "pwsh" | "wsl"))
                        .then(|| refused_posix(&ExecCommand::Shell(reduce(&a.join(" ")))))
                        .flatten()
                })
            }
            ExecCommand::Shell(s) => refused_posix(&ExecCommand::Shell(reduce(s))),
        };
        found.or(encoded.then_some(ENCODED_COMMAND))
    })
}

/// What [`refused_program`] reports for `powershell -EncodedCommand`: the command cannot be
/// looked at.
pub const ENCODED_COMMAND: &str = "powershell -EncodedCommand";

/// The canonical name of a program the refusal looks at, for a Windows spelling of it (a path
/// with `\` or `/`, `.exe`, any case). `None` for everything else.
fn windows_program(word: &str) -> Option<&'static str> {
    const NAMES: &[&str] =
        &["ssh", "scp", "sftp", "sshpass", "rsync", "cmd", "powershell", "pwsh", "wsl"];
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    NAMES.iter().copied().find(|n| *n == base)
}

/// A Windows command line in the form the POSIX scan understands: quoted program paths and
/// program words become the plain names, `\` becomes `/`, and what follows `cmd /c` (also
/// glued as `/d/c` or `/cssh`), `powershell -Command`, `call`, `wsl`, `iex` /
/// `Invoke-Expression` starts a new command, as does a refused program among the arguments of
/// `start` / `Start-Process` / `saps`. `encoded` is set for `powershell -EncodedCommand` in any
/// of its short forms. (`rsync` itself reads `C:\x` as a host `C`, so drive paths need no
/// special case.)
fn reduce_windows_line(line: &str, encoded: &mut bool) -> String {
    // quoted paths (which may hold blanks) first
    let mut s = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(['"', '\'']) {
        let q = &rest[at..=at];
        let Some(len) = rest[at + 1..].find(q) else {
            break;
        };
        let inner = &rest[at + 1..at + 1 + len];
        let path =
            inner.contains(['/', '\\']) && inner.get(1..2) == Some(":") && !inner.contains('\n');
        s.push_str(&rest[..at]);
        match windows_program(inner).filter(|_| path) {
            Some(name) => s.push_str(name),
            None => s.push_str(&rest[at..at + len + 2]),
        }
        rest = &rest[at + len + 2..];
    }
    s.push_str(rest);
    let s = s.replace('\\', "/");
    let separator = |c: char| c.is_whitespace() || ";|&()<>`\"'{}=".contains(c);
    let mut r = Reducer { out: String::new(), state: WinState::Command, encoded: false };
    let mut word = String::new();
    for c in s.chars().chain([' ']) {
        if !separator(c) {
            word.push(c);
            continue;
        }
        r.word(&std::mem::take(&mut word));
        if ";|&\n(){}".contains(c) {
            r.state = WinState::Command;
        }
        r.out.push(c);
    }
    r.out.pop();
    *encoded |= r.encoded;
    r.out
}

/// Where [`reduce_windows_line`] is within a command.
#[derive(Clone, Copy)]
enum WinState {
    /// The next word is a command.
    Command,
    /// Arguments of an ordinary program.
    Args,
    /// Options of `cmd`.
    Cmd,
    /// Options of `powershell` / `pwsh`.
    PowerShell,
    /// Arguments of `start` / `Start-Process`: the program may follow titles and options.
    Start,
    /// Options of `wsl`; `true`: the next word is the value of an option.
    Wsl(bool),
}

/// State of the reduction of a Windows command line.
struct Reducer {
    /// Reduced line so far.
    out: String,
    /// What the next word means.
    state: WinState,
    /// An encoded PowerShell command was seen.
    encoded: bool,
}

impl Reducer {
    /// Feeds one word into the state machine.
    fn word(&mut self, w: &str) {
        if w.is_empty() {
            return;
        }
        let lower = w.to_ascii_lowercase();
        match self.state {
            WinState::Command => self.command(w),
            WinState::Args => self.plain(w),
            WinState::Cmd => self.cmd_option(w),
            WinState::PowerShell => {
                // PowerShell takes `/` and the typographic dashes like `-`
                match w.strip_prefix(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']) {
                    Some(name) => {
                        let name = name.to_ascii_lowercase();
                        if name == "ec"
                            || (name.starts_with('e') && "encodedcommand".starts_with(&name))
                        {
                            self.encoded = true;
                        }
                        self.out.push_str(w);
                        if !name.is_empty() && "command".starts_with(&name) {
                            self.new_command();
                        }
                    }
                    None => self.plain(w),
                }
            }
            WinState::Start => {
                if let Some(
                    name @ ("ssh" | "scp" | "sftp" | "sshpass" | "cmd" | "powershell" | "pwsh"
                    | "wsl"),
                ) = windows_program(w)
                {
                    self.out.push('\n');
                    self.command(name);
                } else {
                    self.out.push_str(w);
                }
            }
            WinState::Wsl(value) => {
                if value {
                    self.out.push_str(w);
                    self.state = WinState::Wsl(false);
                } else if w.starts_with('-') {
                    self.out.push_str(w);
                    self.state = WinState::Wsl(matches!(
                        lower.as_str(),
                        "-d" | "--distribution" | "--distribution-id" | "-u" | "--user" | "--cd"
                    ));
                } else {
                    self.out.push('\n');
                    self.command(w);
                }
            }
        }
    }

    /// The next word is a command again.
    fn new_command(&mut self) {
        self.out.push('\n');
        self.state = WinState::Command;
    }

    /// A word that changes nothing about the state (but is reduced to a program name).
    fn plain(&mut self, w: &str) {
        self.out.push_str(windows_program(w).unwrap_or(w));
    }

    /// A word in command position.
    fn command(&mut self, w: &str) {
        // `@ssh host` in cmd
        let w = w.strip_prefix('@').unwrap_or(w);
        let lower = w.to_ascii_lowercase();
        // `cmd/c ssh host`
        for p in ["cmd/", "cmd.exe/"] {
            if lower.starts_with(p) {
                self.out.push_str("cmd ");
                self.state = WinState::Cmd;
                self.cmd_option(&w[p.len() - 1..]);
                return;
            }
        }
        self.state = WinState::Args;
        match lower.strip_suffix(".exe").unwrap_or(&lower) {
            "call" | "iex" | "invoke-expression" => {
                self.out.push_str(w);
                self.new_command();
            }
            "start" | "start-process" | "saps" => {
                self.out.push_str(w);
                self.state = WinState::Start;
            }
            _ => match windows_program(w) {
                Some(name) => {
                    self.out.push_str(name);
                    self.state = match name {
                        "cmd" => WinState::Cmd,
                        "powershell" | "pwsh" => WinState::PowerShell,
                        "wsl" => WinState::Wsl(false),
                        _ => WinState::Args,
                    };
                }
                None => self.out.push_str(w),
            },
        }
    }

    /// One word of `cmd`'s options; switches may be glued (`/d/c`, `/cssh`).
    fn cmd_option(&mut self, w: &str) {
        let Some(mut rest) = w.strip_prefix('/') else {
            self.plain(w);
            return;
        };
        loop {
            let first = rest.chars().next().map(|c| c.to_ascii_lowercase());
            if matches!(first, Some('c' | 'k' | 'r')) {
                self.out.push_str("/c");
                self.new_command();
                if rest.len() > 1 {
                    self.command(&rest[1..]);
                }
                return;
            }
            let (switch, more) = match rest.split_once('/') {
                Some((a, b)) => (a, Some(b)),
                None => (rest, None),
            };
            self.out.push('/');
            self.out.push_str(switch);
            match more {
                Some(m) => {
                    self.out.push(' ');
                    rest = m;
                }
                None => return,
            }
        }
    }
}

/// Why the command is refused on a POSIX host, `None` if it is allowed.
fn refused_posix(command: &ExecCommand) -> Option<&'static str> {
    match command {
        ExecCommand::Argv(a) => scan_words(a, 0).or_else(|| {
            a.iter().filter(|w| w.contains(char::is_whitespace)).find_map(|w| scan_string(w, 0))
        }),
        ExecCommand::Shell(s) => scan_string(s, 0),
    }
}

/// Scans a shell string; the depth limit stops recursion.
fn scan_string(s: &str, depth: u8) -> Option<&'static str> {
    if depth > 3 {
        return None;
    }
    // `2>&1` / `<&3` are redirections, not command separators
    let s = s.replace(">&", ">").replace("<&", "<");
    for seg in s.split(|c: char| ";|&()\n`".contains(c)) {
        let tokens = raw_tokens(seg);
        let raw: Vec<String> = tokens.iter().map(|(_, t)| (*t).to_owned()).collect();
        let (index, words) = normalize_indexed(&raw);
        if let Some(p) = scan_words(&words, depth) {
            return Some(p);
        }
        // `sh -c '...'`, `su -c '...'`, `script -qec '...'` and friends: look into words that
        // hold a whole command line.
        // Only when the segment's command word is a shell or takes `-c` the same way (`grep -c
        // ssh file` counts matches), and only behind that word (`ionice -c 3 sh -c '...'`).
        if let Some(k) = command_index(&words)
            && takes_command_string(base_name(&words[k]))
            && let Some(rest) = command_string(seg, &tokens[index[k] + 1..])
            && let Some(p) = scan_string(rest, depth + 1)
        {
            return Some(p);
        }
    }
    None
}

/// The whitespace-separated tokens of `seg` with their byte offsets.
fn raw_tokens(seg: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in seg.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                out.push((s, &seg[s..i]));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push((s, &seg[s..]));
    }
    out
}

/// What follows the command option among `tokens` of `seg`: `-c CMD`, a cluster of short
/// options with `c` (`-lc`, `-ec`, `-qec`), glued (`-qcCMD`), `--command CMD` or
/// `--command=CMD`. The surrounding quotes of the command are removed.
fn command_string<'a>(seg: &'a str, tokens: &[(usize, &'a str)]) -> Option<&'a str> {
    let unquote = |r: &'a str| r.trim().trim_matches(['\'', '"']);
    for (at, token) in tokens {
        let clean: String = token.chars().filter(|c| !matches!(c, '\\' | '\'' | '"')).collect();
        if clean == "--command" {
            return Some(unquote(&seg[at + token.len()..]));
        }
        if clean.starts_with("--command=") {
            let eq = token.find('=')?;
            return Some(unquote(&seg[at + eq + 1..]));
        }
        if clean.starts_with('-')
            && !clean.starts_with("--")
            && let Some(c) = token.find('c')
        {
            return Some(unquote(&seg[at + c + 1..]));
        }
    }
    None
}

/// The last path component of a command word.
fn base_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// Prepares the words of one command segment for the comparison: backslashes and quotes inside
/// a word are removed (`\ssh`, `s''sh`, `s"s"h`), redirections are dropped (`>/tmp/o`, `2>&1`,
/// `< x`, and the target word of a lone `>`), a word is cut at `<` / `>` (`ssh</dev/null`),
/// empty words vanish.
fn normalize_words(words: &[String]) -> Vec<String> {
    normalize_indexed(words).1
}

/// [`normalize_words`] with the index of the word each result came from.
fn normalize_indexed(words: &[String]) -> (Vec<usize>, Vec<String>) {
    let mut index = Vec::new();
    let mut out = Vec::new();
    let mut skip_target = false;
    for (n, w) in words.iter().enumerate() {
        if skip_target {
            skip_target = false;
            continue;
        }
        let (head, redirect) = match w.find(['<', '>']) {
            Some(i) => (&w[..i], Some(&w[i..])),
            None => (w.as_str(), None),
        };
        // `$'ssh'` and `$"ssh"` are the word `ssh`
        let head = head.replace("$'", "'").replace("$\"", "\"");
        let clean: String = head.chars().filter(|c| !matches!(c, '\\' | '\'' | '"')).collect();
        let clean = clean.trim_matches(['{', '}']).to_owned();
        if let Some(r) = redirect {
            // a lone operator (`>`, `2>`, `<`, `>>`) takes the next word as its target
            skip_target = r.trim_start_matches(['<', '>', '&']).is_empty();
            // `2>file`: the file descriptor is not a command word
            if clean.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
        }
        if !clean.is_empty() {
            index.push(n);
            out.push(clean);
        }
    }
    (index, out)
}

/// Options of a wrapper that take the next word as their argument.
fn wrapper_option_takes_arg(wrapper: &str, option: &str) -> bool {
    match wrapper {
        "sudo" | "doas" => {
            matches!(option, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T" | "-D" | "-U")
        }
        "env" => matches!(option, "-u" | "-C" | "-S"),
        "nice" | "watch" => option == "-n",
        "sshpass" => matches!(option, "-p" | "-f" | "-d" | "-P"),
        "spawn" => matches!(option, "-ignore" | "-open" | "-leaveopen"),
        "ionice" => matches!(option, "-c" | "-n" | "-p"),
        "stdbuf" => matches!(option, "-i" | "-o" | "-e"),
        "time" => matches!(option, "-f" | "-o"),
        "exec" => option == "-a",
        "xargs" => matches!(option, "-n" | "-I" | "-L" | "-P" | "-s" | "-d" | "-E" | "-a"),
        "strace" => matches!(
            option,
            "-e" | "-o" | "-p" | "-s" | "-u" | "-E" | "-P" | "-a" | "-b" | "-O" | "-S"
        ),
        "flock" => matches!(option, "-w" | "-E" | "--timeout" | "--conflict-exit-code"),
        "torsocks" => matches!(option, "-a" | "-p" | "-u" | "-P" | "-d"),
        "proxychains" | "proxychains4" => option == "-f",
        _ => false,
    }
}

/// Programs whose `-c` / `--command` option runs a command line.
fn takes_command_string(base: &str) -> bool {
    matches!(
        base,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "mksh"
            | "ash"
            | "fish"
            | "csh"
            | "tcsh"
            | "busybox"
            | "su"
            | "runuser"
            | "flock"
            | "script"
            | "expect"
    )
}

/// Index of the segment's command word: after environment assignments, shell keywords and
/// wrappers (with their options); `flock` and `chroot` stop the search (their `-c` is the
/// command string).
fn command_index(words: &[String]) -> Option<usize> {
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let base = base_name(w);
        let is_assign = w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        match base {
            _ if is_assign => i += 1,
            "then" | "do" | "else" | "elif" | "while" | "until" | "if" | "!" => i += 1,
            "exec" | "command" | "builtin" | "nohup" | "env" | "sudo" | "doas" | "nice"
            | "time" | "stdbuf" | "xargs" | "watch" | "setsid" | "ionice" | "strace"
            | "torsocks" | "proxychains" | "proxychains4" | "unbuffer" | "spawn" => {
                i += 1;
                while let Some(o) = words.get(i).filter(|x| x.starts_with('-') && x.len() > 1) {
                    i += if wrapper_option_takes_arg(base, o) { 2 } else { 1 };
                }
            }
            "timeout" => {
                i += 1;
                while let Some(o) = words.get(i).filter(|x| x.starts_with('-')) {
                    i += if matches!(o.as_str(), "-s" | "-k" | "--signal" | "--kill-after") {
                        2
                    } else {
                        1
                    };
                }
                i += 1;
            }
            _ => return Some(i),
        }
    }
    None
}

/// Looks for a refused program in the words of one command.
fn scan_words(words: &[String], depth: u8) -> Option<&'static str> {
    let words = normalize_words(words);
    let words = words.as_slice();
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let base = w.rsplit('/').next().unwrap_or(w);
        let is_assign = w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if is_assign {
            i += 1;
            continue;
        }
        match base {
            // shell keywords that are followed by a command
            "then" | "do" | "else" | "elif" | "while" | "until" | "if" | "!" => {
                i += 1;
                continue;
            }
            "exec" | "command" | "builtin" | "nohup" | "env" | "sudo" | "doas" | "nice"
            | "time" | "stdbuf" | "eval" | "xargs" | "watch" | "setsid" | "ionice" | "strace"
            | "flock" | "chroot" | "torsocks" | "proxychains" | "proxychains4" | "unbuffer"
            | "spawn" => {
                if base == "eval" {
                    // `eval` parses its arguments as a command line.
                    return scan_string(&words[i + 1..].join(" "), depth + 1);
                }
                i += 1;
                // Options of the wrapper (with their arguments); then the wrapped command is
                // the next word and is looked at on its own (nested wrappers recurse through
                // this loop). Later arguments are the wrapped command's business: `sudo
                // systemctl restart ssh` is not an ssh call.
                while let Some(o) = words.get(i).filter(|x| x.starts_with('-') && x.len() > 1) {
                    // `command -v` / `-V` only look a name up
                    if base == "command" && (o.contains('v') || o.contains('V')) {
                        return None;
                    }
                    // the words are already split: the rest of the segment is the string
                    if base == "env"
                        && o == "-S"
                        && let Some(p) =
                            scan_string(&words[(i + 1).min(words.len())..].join(" "), depth + 1)
                    {
                        return Some(p);
                    }
                    i += if wrapper_option_takes_arg(base, o) { 2 } else { 1 };
                }
                match base {
                    // `flock FILE cmd` and `flock FILE -c 'cmd'`; `chroot ROOT cmd`
                    "flock" | "chroot" => {
                        i += 1;
                        if words.get(i).is_some_and(|x| x == "-c" || x == "--command") {
                            return scan_string(&words[i + 1..].join(" "), depth + 1);
                        }
                    }
                    _ => {}
                }
                continue;
            }
            "timeout" => {
                i += 1;
                while let Some(o) = words.get(i).filter(|x| x.starts_with('-')) {
                    i += if matches!(o.as_str(), "-s" | "-k" | "--signal" | "--kill-after") {
                        2
                    } else {
                        1
                    };
                }
                // the duration
                i += 1;
                continue;
            }
            _ => {}
        }
        if base == "rsync" && rsync_over_ssh(&words[i..]) {
            return Some("rsync");
        }
        // `find ... -exec cmd {} ;`
        if base == "find"
            && let Some(e) = find_exec(&words[i..])
        {
            return scan_words(&words[i + e..], depth + 1);
        }
        let hit = REFUSED.iter().copied().find(|p| *p == base);
        // `ssh host su ...` / `ssh host sudo ...`: a hand-built privilege switch over ssh
        if hit == Some("ssh") && ssh_remote_switches_user(&words[i + 1..]) {
            return Some("ssh-su");
        }
        return hit;
    }
    None
}

/// Index of the command behind `-exec`, `-execdir`, `-ok` or `-okdir` in the words of a `find`
/// call.
fn find_exec(words: &[String]) -> Option<usize> {
    words
        .iter()
        .position(|w| matches!(w.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
        .map(|p| p + 1)
}

/// Short options of `ssh` that take the next word as their argument.
const SSH_OPTIONS_WITH_ARG: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// True when the words after `ssh` are `[options] destination su|sudo|doas ...`: the remote
/// command starts with a privilege switch. Only the first remote command word counts (after
/// environment assignments), so `ssh web1 'grep su /etc/passwd'` is just an ssh call.
fn ssh_remote_switches_user(args: &[String]) -> bool {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        if w == "--" {
            i += 1;
            break;
        }
        if !w.starts_with('-') || w.len() < 2 {
            break;
        }
        // `-p 22` takes the next word; `-p22` and `-tt` do not
        let takes = w.len() == 2 && SSH_OPTIONS_WITH_ARG.contains(&w[1..]);
        i += if takes { 2 } else { 1 };
    }
    // the destination
    i += 1;
    privilege_word(&args[i.min(args.len())..])
}

/// True when the first command word of `words` (after assignments) is su, sudo or doas.
fn privilege_word(words: &[String]) -> bool {
    words
        .iter()
        .find(|w| {
            !w.split_once('=').is_some_and(|(n, _)| {
                !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        })
        .is_some_and(|w| matches!(w.rsplit('/').next().unwrap_or(w), "su" | "sudo" | "doas"))
}

/// The privilege switch (`su`, `sudo`, `doas`) a remote command starts with: the first word of
/// any command segment (after the wrappers `env`, `timeout`, `nice`, `nohup`, `command`,
/// `exec`, `xargs`, `unbuffer`, `sshpass`, `flock`, `chroot`, `find -exec`, ...), also inside
/// `sh -c '...'`, `script -c '...'`, `flock F -c '...'`, `eval` and `watch` strings, behind
/// expect's `spawn`, in command substitutions, and as a quoted command argument of any other
/// program except data programs like `echo` and `grep`. `ssh_exec` refuses those commands and
/// points at `ssh_su_exec`. This is a usability rail, not a security boundary: `$S x`,
/// `| sh`, a switch started from another language (`python -c`), here-document bodies (their
/// words are scanned like commands, so a here-document that merely mentions `sudo` at the
/// start of a line is refused too) and the like are out of scope.
#[must_use]
pub fn remote_privilege_switch(command: &str) -> Option<&'static str> {
    switch_in(command, 0)
}

/// [`remote_privilege_switch`] for a command line at nesting level `depth`; the depth limit
/// stops recursion.
fn switch_in(s: &str, depth: u8) -> Option<&'static str> {
    if depth > 3 {
        return None;
    }
    shell_segments(s).iter().find_map(|words| {
        let mut i = 0;
        while i < words.len() {
            match switch_step(words, i, depth) {
                Step::Next(n) => i = n,
                Step::Found(p) => return Some(p),
                Step::Stop => return None,
            }
        }
        None
    })
}

/// What one word of a command segment means for the privilege switch scan.
enum Step {
    /// The command continues at this index.
    Next(usize),
    /// A privilege switch.
    Found(&'static str),
    /// The segment runs something else.
    Stop,
}

impl Step {
    /// The result of scanning a nested command line.
    fn of(found: Option<&'static str>) -> Self {
        found.map_or(Self::Stop, Self::Found)
    }
}

/// Looks at `words[i]` as a command word.
fn switch_step(words: &[String], i: usize, depth: u8) -> Step {
    let w = &words[i];
    let base = base_name(w);
    let assign = w.split_once('=').is_some_and(|(n, _)| {
        !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    match base {
        _ if assign => Step::Next(i + 1),
        "then" | "do" | "else" | "elif" | "while" | "until" | "if" | "!" | "{" | "builtin" => {
            Step::Next(i + 1)
        }
        "su" => Step::Found("su"),
        "sudo" => Step::Found("sudo"),
        "doas" => Step::Found("doas"),
        // wrappers: their options are skipped; `unbuffer`, `sshpass` and expect's `spawn`
        // give the switch a terminal, the usual way to feed su a password by hand
        "exec" | "command" | "nohup" | "setsid" | "time" | "env" | "nice" | "ionice" | "stdbuf"
        | "xargs" | "strace" | "busybox" | "unbuffer" | "sshpass" | "spawn" | "watch" => {
            wrapper_step(words, i, depth)
        }
        // `eval` parses its arguments as a command line
        "eval" => Step::of(switch_in(&words[i + 1..].join(" "), depth + 1)),
        "timeout" => {
            let mut n = i + 1;
            while let Some(o) = words.get(n).filter(|x| x.starts_with('-')) {
                n += if matches!(o.as_str(), "-s" | "-k" | "--signal" | "--kill-after") {
                    2
                } else {
                    1
                };
            }
            // the duration
            Step::Next(n + 1)
        }
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" => {
            // the script is the word after the option cluster that contains `c` (`-c`, `-lc`,
            // `-ec`)
            let script = words
                .iter()
                .skip(i + 1)
                .position(|x| {
                    x.starts_with('-') && !x.starts_with("--") && x.len() > 1 && x.contains('c')
                })
                .and_then(|c| words.get(i + 1 + c + 1));
            Step::of(script.and_then(|s| switch_in(s, depth + 1)))
        }
        // `script -qec 'su -c ...'`, `script --command=...`: a pty wrapper is the usual way to
        // feed su a password by hand
        "script" => {
            Step::of(dash_c_argument(&words[i + 1..]).and_then(|c| switch_in(&c, depth + 1)))
        }
        // `flock [options] FILE cmd ...` and `flock [options] FILE -c 'cmd'`
        "flock" => {
            let mut n = i + 1;
            while let Some(o) = words.get(n).filter(|x| x.starts_with('-') && x.len() > 1) {
                n += if wrapper_option_takes_arg(base, o) { 2 } else { 1 };
            }
            // the lock file
            n += 1;
            if words.get(n).is_some_and(|x| x == "-c" || x == "--command") {
                Step::of(words.get(n + 1).and_then(|c| switch_in(c, depth + 1)))
            } else {
                Step::Next(n)
            }
        }
        "chroot" => {
            // `chroot [options] NEWROOT cmd ...`
            let mut n = i + 1;
            while words.get(n).is_some_and(|x| x.starts_with('-')) {
                n += 1;
            }
            Step::Next(n + 1)
        }
        // `find ... -exec cmd {} ;`
        "find" => find_exec(&words[i..]).map_or(Step::Stop, |e| Step::Next(i + e)),
        // data, not commands: `echo 'sudo is not supported'`
        "echo" | "printf" | "grep" | "egrep" | "fgrep" | "logger" | "git" => Step::Stop,
        // any other program: a quoted argument that is itself a command starting with a
        // privilege switch (`expect -c 'spawn su'`, `runner --exec "sudo id"`)
        _ => Step::of(words[i + 1..].iter().find_map(|a| quoted_switch(a))),
    }
}

/// A wrapper at `words[i]`: skips its options and continues with the wrapped command.
fn wrapper_step(words: &[String], i: usize, depth: u8) -> Step {
    let base = base_name(&words[i]);
    let mut n = i + 1;
    while let Some(o) = words.get(n).filter(|x| x.starts_with('-') && x.len() > 1) {
        // `command -v` / `-V` only look a name up
        if base == "command" && (o.contains('v') || o.contains('V')) {
            return Step::Stop;
        }
        // `env -S 'cmd'` splits its argument into a command line
        if base == "env"
            && o == "-S"
            && let Some(p) = words.get(n + 1).and_then(|c| switch_in(c, depth + 1))
        {
            return Step::Found(p);
        }
        n += if wrapper_option_takes_arg(base, o) { 2 } else { 1 };
    }
    // `watch 'cmd'` runs its arguments through `sh -c`
    if base == "watch" {
        return Step::of(switch_in(&words[n.min(words.len())..].join(" "), depth + 1));
    }
    Step::Next(n)
}

/// Fallback of [`remote_privilege_switch`] for arguments of unknown programs: a multi-word
/// argument whose first word (after `spawn`, the expect verb) is a privilege switch, or a
/// shell or wrapper whose command line (scanned recursively; each level is shorter) starts one.
fn quoted_switch(arg: &str) -> Option<&'static str> {
    if !arg.trim().contains(char::is_whitespace) {
        return None;
    }
    let segments = shell_segments(arg);
    // an expect script: `set timeout 5; spawn su -c ...`
    if segments.iter().skip(1).any(|s| s.first().is_some_and(|w| w == "spawn"))
        && let Some(p) = remote_privilege_switch(arg)
    {
        return Some(p);
    }
    let first = segments.into_iter().next()?;
    let w = match first.first().map(String::as_str) {
        Some("spawn") => return remote_privilege_switch(arg),
        _ => first.first()?,
    };
    match w.rsplit('/').next().unwrap_or(w) {
        "su" => Some("su"),
        "sudo" => Some("sudo"),
        "doas" => Some("doas"),
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "env" | "timeout" | "nice" | "script"
        | "exec" | "command" | "nohup" | "setsid" | "flock" | "chroot" | "unbuffer" | "sshpass"
        | "eval" | "busybox" | "stdbuf" | "ionice" | "time" | "xargs" | "watch" | "strace" => {
            remote_privilege_switch(arg)
        }
        _ => None,
    }
}

/// Index of the `)` that closes a `$(` whose body starts at `start` (nested parentheses are
/// counted, quoted ones are not); the length of `chars` when it is never closed.
const fn closing_paren(chars: &[char], start: usize) -> usize {
    let mut depth = 0_usize;
    // the quote character an open quote ends with
    let mut quote: Option<char> = None;
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                i += 1;
            }
        } else if c == '\\' {
            i += 1;
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            if depth == 0 {
                return i;
            }
            depth -= 1;
        }
        i += 1;
    }
    chars.len()
}

/// The command argument of `script` options: `-c CMD`, a short option cluster ending
/// in `c` followed by CMD (`-qec CMD`), `-cCMD` / `-qcCMD`, `--command CMD`, `--command=CMD`.
fn dash_c_argument(args: &[String]) -> Option<String> {
    let mut it = args.iter();
    while let Some(w) = it.next() {
        if w == "--command" {
            return it.next().cloned();
        }
        if let Some(v) = w.strip_prefix("--command=") {
            return Some(v.to_owned());
        }
        if w.starts_with('-')
            && !w.starts_with("--")
            && let Some(p) = w.find('c')
        {
            let rest = &w[p + 1..];
            return if rest.is_empty() { it.next().cloned() } else { Some(rest.to_owned()) };
        }
    }
    None
}

/// Splits a shell command line into command segments of unquoted words. Separators
/// (`; | & ( ) newline` and backticks) split only outside quotes; quotes and backslashes are
/// removed from the words (`s"u"do` is `sudo`); `>&` / `<&` are not separators. A command
/// substitution (`$(...)`, backticks) inside double quotes is scanned as a segment of its own.
fn shell_segments(s: &str) -> Vec<Vec<String>> {
    let chars: Vec<char> = s.chars().collect();
    let mut segs: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut i = 0;
    let push_word = |words: &mut Vec<String>, cur: &mut String, in_word: &mut bool| {
        if *in_word {
            words.push(std::mem::take(cur));
            *in_word = false;
        }
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' => {
                // `$'su'` is the word `su`
                if cur.ends_with('$') {
                    cur.pop();
                }
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    cur.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                if cur.ends_with('$') {
                    cur.pop();
                }
                in_word = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    // `$(...)` and backticks are live inside double quotes (and may hold
                    // double quotes of their own)
                    let end = if chars[i] == '$' && chars.get(i + 1) == Some(&'(') {
                        i += 2;
                        Some(closing_paren(&chars, i))
                    } else if chars[i] == '`' {
                        i += 1;
                        Some(
                            chars[i..]
                                .iter()
                                .position(|c| *c == '`')
                                .map_or(chars.len(), |p| i + p),
                        )
                    } else {
                        None
                    };
                    if let Some(end) = end {
                        let inner: String = chars[i.min(end)..end].iter().collect();
                        segs.extend(shell_segments(&inner));
                        i = end + 1;
                        continue;
                    }
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
            }
            '\\' => {
                in_word = true;
                i += 1;
                if i < chars.len() {
                    cur.push(chars[i]);
                }
            }
            c if c.is_whitespace() && c != '\n' => push_word(&mut words, &mut cur, &mut in_word),
            '&' if i > 0 && matches!(chars[i - 1], '>' | '<') => {}
            ';' | '|' | '&' | '(' | ')' | '\n' | '`' => {
                push_word(&mut words, &mut cur, &mut in_word);
                if !words.is_empty() {
                    segs.push(std::mem::take(&mut words));
                }
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
        i += 1;
    }
    push_word(&mut words, &mut cur, &mut in_word);
    if !words.is_empty() {
        segs.push(words);
    }
    segs
}

/// The enable command of a network device (`enable`, `enable 15`, `en`, `super`) as the first
/// line or `;` part of an `ssh_exec` command: `ssh_exec` has no terminal to answer the enable
/// password prompt, and such a device usually takes no command on the exec channel at all
/// (ADR 0045). A rail with a pointer to `ssh_session`, like [`remote_privilege_switch`]; the
/// shell builtin `enable` with arguments (`enable -n kill`) is not meant.
#[must_use]
pub fn device_enable(command: &str) -> Option<&'static str> {
    let first = command.split(['\n', ';']).next()?.trim();
    let mut words = first.split_whitespace();
    let word = match words.next()? {
        "enable" | "en" => "enable",
        "super" => "super",
        _ => return None,
    };
    match words.next() {
        None => Some(word),
        Some(level) if level.bytes().all(|b| b.is_ascii_digit()) && words.next().is_none() => {
            Some(word)
        }
        Some(_) => None,
    }
}

/// Why `ssh_exec` does not start the enable step of a device.
#[must_use]
pub fn enable_message(word: &str) -> String {
    format!(
        "`{word}` starts the privileged mode of a network device, which asks for a password on a terminal: ssh_exec has none and cannot answer it. Use the ssh_session tool (CLI: `sesa ssh --session <profile> <host> -- <command>...`): it opens the CLI of the device with a profile (cisco-ios, cisco-asa, aruba-os, hp-procurve, huawei-vrp, ...), runs the enable step itself with the enable password from the vault (you never see it) and types your commands one by one. Do not build the session yourself (no `expect`, `script`, `sshpass` or piped passwords)."
    )
}

/// Why `ssh_exec` does not run `su`/`sudo` commands.
#[must_use]
pub fn privilege_message(word: &str) -> String {
    format!(
        "do not build `{word}` yourself: a command that must run as another user goes through the ssh_su_exec tool (CLI: `sesa ssh --su <user> <host> -- <command>`), which asks the user for the su user, logs in with the right password from the vault and never exposes a password to you. sudo is not supported; use ssh_su_exec with `su_user` (for example root) and the plain command without `su`/`sudo`."
    )
}

/// Message of the refusal in `run_with_secrets` / `sesa run`.
#[must_use]
pub fn refusal_message(program: &str) -> String {
    if program == ENCODED_COMMAND {
        return "`powershell -EncodedCommand` (also `-e`, `-ec`, `-enc`) is not run through run_with_secrets: the command cannot be looked at, and ssh, scp and sftp are refused there. Pass the command as plain text. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)"
            .to_owned();
    }
    if program == "ssh-su" {
        return "an `ssh` command that starts `su`/`sudo` on the remote host must not be built by hand: use the ssh_su_exec tool (CLI: `sesa ssh --su <user> <host> -- <command>`); \
the user approves the su user and the command as `ssh-su <host> --su <user> <command>`, the su password comes from the vault and never reaches you. sudo is not supported. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)"
            .to_owned();
    }
    if program == "sshpass" {
        return "`sshpass` is not run through run_with_secrets: ssh_exec (CLI: `sesa ssh [options] <host> -- <command>`) logs in with a password from the vault itself \
(a login item with an `ssh://host` URI; the password never reaches you) and approves the remote command as `ssh <host> <command>`. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)"
            .to_owned();
    }
    if matches!(program, "scp" | "sftp" | "rsync") {
        return format!(
            "`{program}` {} is not run through run_with_secrets: use the ssh_copy tool for file transfers (CLI: `sesa scp [options] SRC DST`; local paths inside the project, remote paths literal) or ssh_exec for remote commands; \
they approve the transfer as `scp-up|scp-down <host>:<remote> <local>`, pick the key or password login from the vault and keep ssh options out of the agent's hands. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)",
            if program == "rsync" { "to or from a remote host" } else { "" }
        );
    }
    format!(
        "`{program}` is not run through run_with_secrets: use the ssh_exec tool (CLI: `sesa ssh [options] <host> -- <command>`); \
it approves the remote command as `ssh <host> <command>`, picks the key (vault or local ssh-agent), keeps ssh options out of the agent's hands and passes secrets for the remote command safely. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)"
    )
}

// ---------------------------------------------------------------- run

/// Temporary directory (0700) removed on drop.
struct PrivDir(PathBuf);

impl PrivDir {
    /// Fresh directory below `$XDG_RUNTIME_DIR` or the temp directory (macOS: below
    /// `~/.local/state/sesa/run`, as its `/var/folders` temp paths leave no room for sockets).
    fn create() -> std::io::Result<Self> {
        #[cfg(all(unix, not(target_os = "macos")))]
        let base = sesa_platform::dirs::runtime_base()
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        #[cfg(target_os = "macos")]
        let base = {
            let base = sesa_platform::dirs::standard_dirs()
                .ok_or_else(|| std::io::Error::other("HOME is not set"))?
                .runtime_dir;
            sesa_platform::fs::create_private_dir_all(&base)?;
            base
        };
        #[cfg(windows)]
        let base = {
            let base = sesa_platform::dirs::standard_dirs()
                .ok_or_else(|| std::io::Error::other("%LOCALAPPDATA% is not set"))?
                .temp_dir;
            sesa_platform::fs::create_private_dir_all(&base)?;
            base
        };
        let name = format!("sesa-ssh-{}", uuid::Uuid::new_v4().simple());
        let p = base.join(name);
        sesa_platform::fs::create_private_dir(&p)?;
        Ok(Self(p))
    }
}

impl Drop for PrivDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether the run injects anything.
fn has_secret_inputs(spec: &ExecSpec) -> bool {
    !spec.render.is_empty()
        || spec.item.is_some()
        || spec.grant.is_some()
        || !spec.parts.is_empty()
        || !spec.mapping.trim().is_empty()
        || spec.hint.is_some()
}

/// Optional overrides of [`ssh_exec`] (tests; the defaults are what production uses).
#[derive(Debug, Clone, Default)]
pub struct SshOptions {
    /// Program that `SSH_ASKPASS` points at (default: a symlink named `sesa-askpass` to the
    /// running executable, which is `sesa`).
    pub askpass_program: Option<PathBuf>,
    /// Program of the proxy `ProxyCommand` instead of this executable (tests).
    pub proxy_helper: Option<PathBuf>,
    /// Password delivery instead of the detection from `ssh -V` / `sshpass`.
    pub delivery: Option<Option<sesa_ipc::proto::PasswordDelivery>>,
}

/// OpenSSH version of `ssh -V` (`OpenSSH_9.6p1 Ubuntu-3, OpenSSL ...`): `(major, minor)`.
pub fn parse_ssh_version(out: &str) -> Option<(u32, u32)> {
    let rest = out.split("OpenSSH_").nth(1)?;
    // the Windows build: `OpenSSH_for_Windows_9.5p2, LibreSSL ...`
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let mut parts = rest.splitn(2, '.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: String = parts.next()?.chars().take_while(char::is_ascii_digit).collect();
    Some((major, minor.parse().ok()?))
}

/// `ForwardAgent` with an explicit socket path exists since OpenSSH 8.2.
#[must_use]
pub fn forward_agent_path_supported(v: (u32, u32)) -> bool {
    v >= (8, 2)
}

/// Puts the daemon's forward socket into the `ForwardAgent` option of the DESTINATION's ssh
/// argv (replacing `ForwardAgent=no`; ADR 0038, F1). Jump hops are separate ssh processes whose
/// option stays `no`. `ClearAllForwardings=yes` stays: it clears port forwards only.
///
/// Windows: the daemon's pipe as `//./pipe/...`. OpenSSH `stat()`s the path first and may print
/// "Cannot forward agent socket path" for a pipe; it is not fatal (no
/// `ExitOnForwardFailure`), the pipe is opened when the remote asks for the agent.
///
/// # Errors
///
/// Returns a message if the socket path is unsafe for an ssh option.
pub fn with_forward_agent(prefix: &mut [String], socket: &Path) -> Result<(), String> {
    let path = if cfg!(windows) {
        pipe_value(socket)?
    } else {
        let path = socket.display().to_string();
        if !path.starts_with('/')
            || path.contains(|c: char| c.is_whitespace() || c.is_control() || c == ',' || c == '"')
        {
            return Err("the forward socket path is not usable for ssh".into());
        }
        path
    };
    let at = prefix
        .iter()
        .position(|w| w == "ForwardAgent=no")
        .ok_or("internal: no ForwardAgent option in the ssh prefix")?;
    prefix[at] = format!("ForwardAgent={path}");
    Ok(())
}

/// `SSH_ASKPASS_REQUIRE` exists since OpenSSH 8.4.
#[must_use]
pub fn askpass_supported(v: (u32, u32)) -> bool {
    v >= (8, 4)
}

/// Cached per process.
pub(crate) async fn local_ssh_version() -> Option<(u32, u32)> {
    static V: tokio::sync::OnceCell<Option<(u32, u32)>> = tokio::sync::OnceCell::const_new();
    *V.get_or_init(|| async {
        let mut c = tokio::process::Command::new(local_program("ssh").ok()?);
        no_window(&mut c);
        let out = c.arg("-V").stdin(std::process::Stdio::null()).output().await.ok()?;
        // `ssh -V` prints to stderr
        parse_ssh_version(&String::from_utf8_lossy(&out.stderr))
            .or_else(|| parse_ssh_version(&String::from_utf8_lossy(&out.stdout)))
    })
    .await
}

/// Looks `name` up in `PATH`.
fn program_in_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let f = d.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            #[cfg(unix)]
            {
                f.is_file()
                    && std::fs::metadata(&f).is_ok_and(|m| {
                        std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
                    })
            }
            #[cfg(windows)]
            f.is_file()
        })
    })
}

/// How this client can hand a vault password to ssh: the askpass helper (OpenSSH 8.4+),
/// `sshpass -e` (older OpenSSH with sshpass installed) or not at all.
async fn password_delivery() -> Option<sesa_ipc::proto::PasswordDelivery> {
    use sesa_ipc::proto::PasswordDelivery as D;
    match local_ssh_version().await {
        Some(v) if askpass_supported(v) => Some(D::Askpass),
        // there is no sshpass on Windows
        _ if !cfg!(windows) && program_in_path("sshpass") => Some(D::Sshpass),
        _ => None,
    }
}

/// Runs `command` on `target` through `ssh`. `spec` carries the secret inputs (`item` +
/// `mapping`, `grant`, `parts`, item-less targets), the reason, the timeout, the output
/// handling (`capture`, `mask`, `max_output`) and `wait`; its `command` is replaced.
///
/// # Errors
///
/// Fails for an invalid target or command, a daemon error or a failed spawn.
pub async fn ssh_exec(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    command: String,
) -> Result<ExecResult, ExecError> {
    Box::pin(ssh_exec_with(client, spec, target, command, SshOptions::default())).await
}

/// [`ssh_exec`] with overrides.
///
/// # Errors
///
/// Fails for an invalid target or command, a daemon error or a failed spawn.
pub async fn ssh_exec_with(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    command: String,
    opts: SshOptions,
) -> Result<ExecResult, ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    let mut target = normalize_target(&target).map_err(usage)?;
    apply_config_route(&mut target, &opts).await.map_err(usage)?;
    validate_command(&command).map_err(usage)?;
    if let Some(w) = device_enable(&command) {
        return Err(usage(enable_message(w)));
    }
    if let Some(w) = remote_privilege_switch(&command) {
        return Err(usage(privilege_message(w)));
    }
    if !spec.file_targets.is_empty() {
        return Err(usage(
            "ssh_exec does not support file_mapping; use `files` (templates) for config files"
                .into(),
        ));
    }
    if spec.render.iter().any(|r| r.target.is_some()) {
        return Err(usage(
            "ssh_exec does not support `target` of a file: the file lives in a private remote directory"
                .into(),
        ));
    }
    if !spec.capture_secrets.is_empty() || spec.pty {
        return Err(usage("ssh_exec does not support capture or --pty".into()));
    }
    let approved = approved_command(&target, &command);
    run_remote(client, spec, target, approved, Job::Exec { command }, opts).await.map(|(r, _)| r)
}

/// Runs `command` as `su_user` on `target`: ssh login (key, password or local agent as for
/// [`ssh_exec`]), then `su - <su_user> -c ...` on a remote pseudo terminal with the su user's
/// password from the vault typed into su's prompt (ADR 0038, S1). The command is approved as
/// `ssh-su [-p PORT] [user@]host --su <su_user> <command>`. `spec` carries reason, timeout and
/// output handling and the secret inputs (S1b: `secrets`/`files` reach the command through a
/// private remote directory, never through the su pty, see [`crate::su_secrets`]).
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_su_exec(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    su_user: String,
    command: String,
) -> Result<ExecResult, ExecError> {
    Box::pin(ssh_su_exec_with(client, spec, target, su_user, command, SshOptions::default())).await
}

/// [`ssh_su_exec`] through a chain of su steps (`su_users` in order, at most
/// [`sesa_core::model::SU_CHAIN_MAX`]): `["root", "postgres"]` runs
/// `su - root -c "su - postgres -c '<command>'"` with the quoting done by sesa. Every step may
/// have its own password (a vault login for the host with that step's user name); each is
/// typed only into the prompt of its own step, at most once. Approved as
/// `ssh-su [user@]host --su root --su postgres <command>`.
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_su_chain_exec(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    su_users: Vec<String>,
    command: String,
) -> Result<ExecResult, ExecError> {
    Box::pin(ssh_su_chain_exec_with(client, spec, target, su_users, command, SshOptions::default()))
        .await
}

/// Why `ssh_su_exec` does not run a command that switches the user itself.
#[must_use]
pub fn su_inside_message(word: &str) -> String {
    format!(
        "do not put `{word}` into the command of ssh_su_exec: sesa does the user switch. To go through several users, pass them as a list in `su_user` (for example [\"root\", \"postgres\"]; CLI: `sesa ssh --su root --su postgres <host> -- <command>`) and give the plain command that the last user runs; sesa nests the su calls, quotes them and types each password into its own prompt. sudo and doas are not supported."
    )
}

/// Checks the users of an su chain; returns them trimmed.
///
/// # Errors
///
/// Returns a message for an empty or too long chain or an invalid user name.
pub fn validate_su_chain(su_users: &[String]) -> Result<Vec<String>, String> {
    let users: Vec<String> = su_users.iter().map(|u| u.trim().to_owned()).collect();
    if users.is_empty() {
        return Err("su_user is missing: name the user the command runs as".into());
    }
    if users.len() > sesa_core::model::SU_CHAIN_MAX {
        return Err(format!(
            "too many su steps: at most {} users in a chain",
            sesa_core::model::SU_CHAIN_MAX
        ));
    }
    for u in &users {
        crate::su::validate_su_user(u)?;
    }
    if users.windows(2).any(|w| w[0] == w[1]) {
        return Err("the same user twice in a row in the su chain".into());
    }
    Ok(users)
}

/// [`ssh_su_exec`] with overrides.
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_su_exec_with(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    su_user: String,
    command: String,
    opts: SshOptions,
) -> Result<ExecResult, ExecError> {
    Box::pin(ssh_su_chain_exec_with(client, spec, target, vec![su_user], command, opts)).await
}

/// [`ssh_su_chain_exec`] with test hooks.
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_su_chain_exec_with(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    su_users: Vec<String>,
    command: String,
    opts: SshOptions,
) -> Result<ExecResult, ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    let mut target = normalize_target(&target).map_err(usage)?;
    apply_config_route(&mut target, &opts).await.map_err(usage)?;
    let su_users = validate_su_chain(&su_users).map_err(usage)?;
    validate_command(&command).map_err(usage)?;
    // sesa does the switch: a hand-built su/sudo/doas in the command would ask for a password
    // sesa does not answer, and hides the real user from the approval
    if let Some(w) = remote_privilege_switch(&command) {
        return Err(usage(su_inside_message(w)));
    }
    // the nested su calls are one argument of the remote shell
    let users: Vec<&str> = su_users.iter().map(String::as_str).collect();
    if crate::su::remote_command_chain(&users, &command, &crate::su::new_marker()).len()
        > crate::su::MAX_REMOTE_COMMAND
    {
        return Err(usage(format!(
            "the command is too long for {} su step(s): put it into a script on the host and run that",
            su_users.len()
        )));
    }
    // a command that starts with a marker word would make the approval string ambiguous
    if matches!(command.split_whitespace().next(), Some("--su" | "--su-password")) {
        return Err(usage(
            "the command of ssh_su_exec must not start with `--su` or `--su-password`".into(),
        ));
    }
    if let Some(s) = target.shell.filter(|s| s.is_windows()) {
        return Err(usage(format!(
            "ssh_su_exec does not support shell \"{}\": there is no su on Windows",
            s.as_str()
        )));
    }
    if !spec.file_targets.is_empty() {
        return Err(usage(
            "ssh_su_exec does not support file_mapping; use `files` (templates) for config files"
                .into(),
        ));
    }
    if spec.render.iter().any(|r| r.target.is_some()) {
        return Err(usage(
            "ssh_su_exec does not support `target` of a file: the file lives in a private remote directory"
                .into(),
        ));
    }
    if !spec.capture_secrets.is_empty() || spec.pty {
        return Err(usage(
            "ssh_su_exec does not support capture or --pty: the pseudo terminal that su needs is also the only input channel of the command".into(),
        ));
    }
    let approved = approved_su_command(&target, &su_users, &command);
    run_remote(client, spec, target, approved, Job::SuExec { command, su_users }, opts)
        .await
        .map(|(r, _)| r)
}

/// What runs on the remote host.
#[derive(Debug, Clone)]
pub(crate) enum Job {
    /// `ssh <host> <command>`.
    Exec {
        /// Command as given.
        command: String,
    },
    /// `ssh-su <host> --su <user> <command>`: the command through `su` on a remote pty.
    SuExec {
        /// Command as given.
        command: String,
        /// Accounts `su` switches to, in chain order (the command runs as the last).
        su_users: Vec<String>,
    },
    /// `ssh-session <host> --profile|--template ... -- <commands>`: an interactive session
    /// on the CLI of a device (ADR 0045).
    Session {
        /// The CLI dialect.
        profile: sesa_core::device::Profile,
        /// Canonical JSON of a template the agent wrote; `None` for a built-in profile.
        template: Option<String>,
        /// The commands to type.
        commands: Vec<String>,
    },
    /// `scp -s` (or `-O`) of one remote path to or from one local path (absolute, already
    /// confined).
    Copy {
        /// Direction of the copy.
        upload: bool,
        /// Path on the remote host as scp gets it (legacy protocol: escaped).
        remote_path: String,
        /// The legacy SCP protocol (`scp -O`).
        legacy: bool,
        /// Local path.
        local: PathBuf,
        /// Where the data ends up (upload: the source tree; download: the tree scp writes) to
        /// count the transferred bytes.
        measure: PathBuf,
        /// Copy a directory.
        recursive: bool,
    },
}

/// Inserts the `-J` marker of `jump` after the verb of an approved string.
fn with_jump(approved: &str, jump: &[String]) -> String {
    match approved.split_once(' ') {
        Some((verb, rest)) => format!("{verb} {}{rest}", crate::route::jump_marker(jump)),
        None => approved.to_owned(),
    }
}

/// The route the user's ssh configuration gives the destination. A `ProxyJump` becomes an
/// explicit `jump` (ADR 0038, J1) and a `ProxyCommand` that is exactly the proxy helper an
/// explicit `proxy` (ADR 0047): sesa builds, approves and hardens both like ones the agent
/// named. A target's own `jump` keeps (the configuration's jump is overridden), as does its
/// own `proxy`. Credentials of `SESA_PROXY_AUTH` are taken over here, so that the approval
/// shows that the proxy gets them.
pub(crate) async fn apply_config_route(
    target: &mut SshTarget,
    opts: &SshOptions,
) -> Result<(), String> {
    if target.jump.is_empty() {
        let dest = resolve_destination(target).await?;
        if dest.proxy_jump.is_some() {
            let helper = proxy_helper(opts)?;
            let (jump, proxy) =
                crate::route::config_route(&dest, target.proxy.is_some(), &helper).await?;
            target.jump = jump;
            target.proxy = target.proxy.take().or(proxy);
        } else if target.proxy.is_none()
            && let Some(line) = &dest.proxy_command_line
        {
            target.proxy = crate::proxy_connect::helper_proxy(line, &proxy_helper(opts)?);
        }
    }
    if let Some(p) = &mut target.proxy
        && let Ok(auth) = std::env::var(ENV_PROXY_AUTH)
    {
        p.apply_env_auth(&zeroize::Zeroizing::new(auth))?;
    }
    Ok(())
}

/// The program of the proxy `ProxyCommand`: this `sesa`.
fn proxy_helper(opts: &SshOptions) -> Result<PathBuf, String> {
    match &opts.proxy_helper {
        Some(p) => Ok(p.clone()),
        None => sesa_platform::process::self_exe().map_err(|e| e.to_string()),
    }
}

/// The `ProxyCommand` of the first connection (to `host:port`) when the target has a proxy.
fn first_proxy_command(
    target: &SshTarget,
    opts: &SshOptions,
    host: &str,
    port: u16,
) -> Result<Option<String>, ExecError> {
    target
        .proxy
        .as_ref()
        .map(|p| crate::proxy_connect::proxy_command(&proxy_helper(opts)?, p, host, port))
        .transpose()
        .map_err(ExecError::Usage)
}

/// The proxy credentials as the ssh child gets them.
fn proxy_auth(target: &SshTarget) -> Option<Pw> {
    target.proxy.as_ref().and_then(ProxyUrl::auth_value).map(|v| Pw::new(v.to_string()))
}

/// Rounds of announcing (route hints, host key discoveries) before a call gives up.
const MAX_OPEN_ROUNDS: usize = crate::route::MAX_HOPS + 3;

/// Windows: fails before the user is asked when the OpenSSH of Windows is missing, was modified
/// or is too old.
async fn require_windows_ssh(copy: bool) -> Result<(), String> {
    trusted_program("ssh")?;
    if copy {
        trusted_program("scp")?;
    }
    let min = if copy { MIN_WINDOWS_SCP } else { MIN_WINDOWS_SSH };
    match local_ssh_version().await {
        Some(v) if v >= min => Ok(()),
        v => Err(format!(
            "{} needs the OpenSSH of Windows {}.{} or newer (found {}); install the Windows updates",
            if copy { "ssh_copy" } else { "ssh_exec" },
            min.0,
            min.1,
            v.map_or_else(|| "an unknown version".to_owned(), |v| format!("{}.{}", v.0, v.1))
        )),
    }
}

/// How often one call follows the approver's "choose another login" answer (destination key,
/// password, su or enable password, and one per jump host) before it reports the denial.
const MAX_REPICK_ROUNDS: usize = 8;

/// The shared flow of `ssh_exec` and `ssh_copy` ([`run_remote_once`]), repeated while the
/// approver answers the approval with "choose another login" (`decide_repick`): the execution
/// is announced again, the daemon asks for the pick and for a new approval of the command with
/// the new login.
pub(crate) async fn run_remote(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    approved: String,
    job: Job,
    opts: SshOptions,
) -> Result<(ExecResult, Option<u64>), ExecError> {
    let mut rounds = 0;
    loop {
        rounds += 1;
        let (result, bytes, again) = Box::pin(run_remote_once(
            client,
            spec.clone(),
            target.clone(),
            approved.clone(),
            job.clone(),
            opts.clone(),
        ))
        .await?;
        if !again || rounds >= MAX_REPICK_ROUNDS {
            return Ok((result, bytes));
        }
    }
}

/// One round of [`run_remote`]: announce the login to the daemon, get the approved
/// (marker-carrying) string approved, run the plan, report the end for the audit. The flag is
/// true when the approver denied the approval in order to choose another login.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
async fn run_remote_once(
    client: &Client,
    mut spec: ExecSpec,
    mut target: SshTarget,
    mut approved: String,
    job: Job,
    opts: SshOptions,
) -> Result<(ExecResult, Option<u64>, bool), ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    if cfg!(windows) {
        require_windows_ssh(matches!(job, Job::Copy { .. })).await.map_err(usage)?;
    }
    if target.forward_agent {
        if matches!(job, Job::Copy { .. }) {
            return Err(usage("ssh_copy does not support forward_agent".into()));
        }
        match local_ssh_version().await {
            Some(v) if forward_agent_path_supported(v) => {}
            Some(v) => {
                return Err(usage(format!(
                    "forward_agent needs OpenSSH 8.2 or newer on this machine (found {}.{})",
                    v.0, v.1
                )));
            }
            None => {
                return Err(usage(
                    "forward_agent needs OpenSSH 8.2 or newer on this machine, and the version of `ssh -V` could not be detected".into(),
                ));
            }
        }
    }
    let dest = resolve_destination(&target).await.map_err(usage)?;
    let started = Instant::now();
    let delivery = match opts.delivery {
        // Windows has no sshpass: a requested sshpass login goes through the askpass helper
        Some(Some(sesa_ipc::proto::PasswordDelivery::Sshpass)) if cfg!(windows) => {
            Some(sesa_ipc::proto::PasswordDelivery::Askpass)
        }
        Some(d) => d,
        None => password_delivery().await,
    };
    if matches!(job, Job::SuExec { .. } | Job::Session { .. }) {
        // fail before the user is asked: the su run (and a device session, which types the
        // enable password) takes its programs from root-owned directories only
        trusted_program("ssh").map_err(usage)?;
        if delivery == Some(sesa_ipc::proto::PasswordDelivery::Sshpass) {
            trusted_program("sshpass").map_err(usage)?;
        }
    }
    // Announce the login BEFORE the approval so that the approver sees it; the daemon chooses
    // key and password and returns the command string to approve. A route (J1) is announced
    // with it: the daemon decides the login of every hop too, and may answer that a host key
    // has to be discovered through the route first, or that the inventory knows a route.
    let mut rounds = 0;
    let wraps_secrets = matches!(job, Job::Exec { .. }) && has_secret_inputs(&spec);
    let (agent, hops_resolved) = loop {
        rounds += 1;
        if rounds > MAX_OPEN_ROUNDS {
            return Err(usage(
                "learning the host keys of the route did not settle; try again".into(),
            ));
        }
        let hops_resolved = crate::route::resolve_hops(&target.jump).await.map_err(usage)?;
        let route: Vec<sesa_ipc::proto::RouteHop> = hops_resolved
            .iter()
            .map(|(h, d)| sesa_ipc::proto::RouteHop {
                name: h.token(),
                hostname: d.hostname.clone().unwrap_or_else(|| h.host.clone()),
                port: d.port.unwrap_or(22),
                user: h.user.clone().or_else(|| d.user.clone()),
            })
            .collect();
        let via_proxy_command =
            target.jump.is_empty() && target.proxy.is_none() && dest.proxy_command;
        let opened = client
            .ssh_exec_open(crate::SshExecOpenParams {
                wraps_secrets,
                session_template: match &job {
                    Job::Session { template, .. } => template.clone(),
                    _ => None,
                },
                ..sesa_client_open_params(
                    &target,
                    &approved,
                    &dest,
                    spec.wait,
                    delivery,
                    route,
                    via_proxy_command,
                )
            })
            .await
            .map_err(|e| match e {
                crate::Error::Server {
                    code:
                        sesa_ipc::proto::ErrorCode::Unsupported
                        | sesa_ipc::proto::ErrorCode::NotFound
                        | sesa_ipc::proto::ErrorCode::Ambiguous
                        | sesa_ipc::proto::ErrorCode::Conflict
                        | sesa_ipc::proto::ErrorCode::Unavailable
                        | sesa_ipc::proto::ErrorCode::Locked,
                    message,
                } => ExecError::Usage(
                    if delivery.is_none() && message.starts_with("no login for") {
                        format!(
                            "{message}. Password logins need OpenSSH 8.4 or newer, or `sshpass` for older versions (neither was found)"
                        )
                    } else {
                        message
                    },
                ),
                e => ExecError::Client(e),
            })?;
        let agent = match opened {
            crate::SshExecOpen::Open(a) => a,
            crate::SshExecOpen::Pending { request_id } => {
                return Ok((ExecResult::Pending { request_id }, None, false));
            }
            crate::SshExecOpen::Denied { reason } => {
                return Ok((ExecResult::Denied { reason }, None, false));
            }
        };
        if !agent.route_hint.is_empty() {
            if !target.jump.is_empty() {
                return Err(usage(
                    "the daemon answered with a route although one was given".into(),
                ));
            }
            let hint = crate::route::normalize_jump(&agent.route_hint).map_err(usage)?;
            approved = with_jump(&approved, &hint);
            target.jump = hint;
            continue;
        }
        if agent.discover.is_some() {
            let res =
                run_discovery(client, &spec, &target, &agent, &opts, &dest, &hops_resolved).await;
            let _ = client.ssh_exec_close(agent.id.clone()).await;
            match res? {
                ExecResult::Ran(_) => continue,
                other => return Ok((other, None, false)),
            }
        }
        break (agent, hops_resolved);
    };
    // the daemon binds key and password login (and the forwarding marker) into the approved string
    let approved = agent.command.clone().unwrap_or(approved);
    // agent forwarding stands or falls with the daemon's marker and forward socket: an older
    // daemon that ignores the request must not leave a run without the marker or a socket
    let marked = sesa_core::model::ssh_command_forwards_agent(&approved);
    if target.forward_agent != (marked && agent.forward_socket.is_some()) {
        let _ = client.ssh_exec_close(agent.id.clone()).await;
        return Err(usage(if target.forward_agent {
            "the daemon did not set up agent forwarding (no forwarding marker or forward socket in its answer): update sesa on the daemon side".into()
        } else {
            "the daemon answered with agent forwarding that was not asked for".into()
        }));
    }
    // a Windows wrapper stands or falls with the daemon's `--shell` marker: an older daemon
    // that ignores the request must not leave a run without it
    if wraps_secrets
        && target.shell.is_some_and(sesa_ipc::proto::RemoteShell::is_windows)
        && agent.shell != target.shell
    {
        let _ = client.ssh_exec_close(agent.id.clone()).await;
        return Err(usage(
            "the daemon did not take the requested shell into the approval string: update sesa on the daemon side".into(),
        ));
    }
    let result = run_announced(
        client,
        &mut spec,
        &target,
        &job,
        &approved,
        &agent,
        delivery,
        &opts,
        &dest,
        &hops_resolved,
    )
    .await;
    let key_label = match (&agent.fingerprint, agent.local_agent, &agent.password_item) {
        (Some(fp), _, _) => fp.clone(),
        (None, true, _) => "local-agent".to_owned(),
        (None, false, Some(_)) => "password".to_owned(),
        (None, false, None) => "-".to_owned(),
    };
    let mut bytes = None;
    let su_steps = spec.ssh.as_ref().and_then(|p| p.su.as_ref()).map_or_default(|s| s.report.get());
    // a run sesa stopped because su rejected a password is reported too (the daemon forgets a
    // remembered item), with the status of the killed ssh
    if result.is_err() && su_steps.contains(&sesa_ipc::proto::SuStepResult::Rejected) {
        let _ = client
            .ssh_exec_done(
                Some(agent.id.clone()),
                approved.clone(),
                dest.hostname.clone(),
                dest.port,
                agent.user.clone().or_else(|| dest.user.clone()),
                key_label.clone(),
                128 + 9,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                None,
                None,
                su_steps.clone(),
            )
            .await;
    }
    if let Ok(ExecResult::Ran(o)) = &result {
        let mut note = o.su_staged.then(|| {
            let failed =
                o.warnings.iter().any(|w| w.starts_with(crate::su_secrets::CLEANUP_FAILED));
            format!("su_secrets=staged cleanup={}", if failed { "failed" } else { "ok" })
        });
        if matches!(job, Job::Copy { legacy: true, .. }) {
            note = Some("scp_protocol=legacy".to_owned());
        }
        if let Job::Copy { measure, .. } = &job
            && o.exit_code == 0
        {
            bytes = Some(crate::ssh_copy::tree_size(measure));
        }
        let _ = client
            .ssh_exec_done(
                Some(agent.id.clone()),
                approved,
                dest.hostname,
                dest.port,
                agent.user.clone().or(dest.user),
                key_label,
                // the daemon learns the login from it: never the 0/1 of `OutputMode::None`
                o.unmasked_exit_code,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                bytes,
                note,
                su_steps,
            )
            .await;
    }
    // a denial may be the approver's "choose another login": then the call starts over
    let again = matches!(&result, Ok(ExecResult::Denied { .. }))
        && client.ssh_exec_repick(agent.id.clone()).await.unwrap_or(false);
    let _ = client.ssh_exec_close(agent.id.clone()).await;
    result.map(|r| (r, bytes, again))
}

/// Builds the parameters that announce the execution.
fn sesa_client_open_params(
    target: &SshTarget,
    approved: &str,
    dest: &Destination,
    wait: bool,
    delivery: Option<sesa_ipc::proto::PasswordDelivery>,
    route: Vec<sesa_ipc::proto::RouteHop>,
    via_proxy_command: bool,
) -> crate::SshExecOpenParams {
    crate::SshExecOpenParams {
        key: target.key.clone(),
        command: approved.to_owned(),
        hostname: dest.hostname.clone(),
        port: dest.port,
        user: dest.user.clone(),
        name: Some(target.host.clone()),
        wait,
        // the caller's own ssh setup (agent, default key files) is always there to fall back
        // on; `[ssh_exec] local_agent` decides whether it may be used
        local_agent: true,
        delivery,
        route,
        via_proxy_command,
        forward_agent: target.forward_agent,
        shell: target.shell,
        wraps_secrets: false,
        session_template: None,
    }
}

/// The hardened `-o ProxyCommand=` for the route of `agent` (J1): one inner `ssh -W` per hop
/// with the hop's own login, `known_hosts` and askpass socket. `None` without a route.
fn route_proxy(
    outer: Option<String>,
    dir: &PrivDir,
    agent: &crate::SshExecAgent,
    hops: &[(crate::route::Hop, Destination)],
    final_forward: &str,
    ssh_version: Option<(u32, u32)>,
    opts: &SshOptions,
) -> Result<Option<String>, ExecError> {
    use crate::route::{HopLaunch, forward_spec};
    if hops.is_empty() {
        return Ok(outer);
    }
    if agent.hops.len() != hops.len() {
        return Err(ExecError::Usage(
            "the daemon answered with another route than announced".into(),
        ));
    }
    let mut launches = Vec::new();
    for (i, ((hop, hdest), a)) in hops.iter().zip(&agent.hops).enumerate() {
        let identity = identity_from(
            dir,
            &format!("hop{i}"),
            a.socket.as_ref(),
            a.public_key.as_deref(),
            a.local_agent,
        )?;
        let (auth, env) = match (&a.password_item, &a.askpass_socket) {
            (Some(_), Some(sock)) => {
                let helper = askpass_program(dir, opts)?;
                (PasswordAuth::Askpass, askpass_env(&helper, sock))
            }
            (Some(_), None) => {
                return Err(ExecError::Usage(format!(
                    "jump host `{}`: the login is a password but this client cannot hand it to ssh (it needs OpenSSH 8.4 or newer; sshpass cannot serve a jump host)",
                    a.name
                )));
            }
            _ => (PasswordAuth::None, Vec::new()),
        };
        let forward = match agent.hops.get(i + 1) {
            Some(n) => forward_spec(&n.hostname, n.port),
            None => final_forward.to_owned(),
        };
        launches.push(HopLaunch {
            target: SshTarget {
                host: hop.host.clone(),
                user: a.user.clone().or_else(|| hop.user.clone()),
                port: hop.port,
                ..Default::default()
            },
            identity,
            alias: a.known_hosts.as_ref().map(|_| host_key_alias(&a.hostname, a.port)),
            known_hosts: a.known_hosts.clone(),
            auth,
            known_hosts_command: hdest.known_hosts_command,
            env,
            forward,
        });
    }
    // the hops run only programs from root-owned directories: no PATH lookup
    let ssh_program = trusted_program("ssh")
        .map_err(|e| ExecError::Usage(format!("cannot build the route: {e}")))?;
    // the program that puts a hop's askpass environment in front of its ssh: `env`, on Windows
    // the askpass helper (`--sesa-env`); Windows needs none for hops without a password
    let env_program = if !cfg!(windows) {
        trusted_program("env")
            .map_err(|e| ExecError::Usage(format!("cannot build the route: {e}")))?
    } else if launches.iter().any(|l| !l.env.is_empty()) {
        askpass_program(dir, opts)?.display().to_string()
    } else {
        String::new()
    };
    crate::route::build_proxy_command(outer, &launches, &ssh_program, &env_program, ssh_version)
        .map(Some)
        .map_err(ExecError::Usage)
}

/// Host key discovery (ADR 0038, J1): the daemon cannot scan a host behind a hop, so after the
/// user approved the discovery string the client connects through the (known) hops to the
/// host, as far as the key exchange, with `StrictHostKeyChecking=accept-new` into a temporary
/// `known_hosts` file and authentication switched off (`PreferredAuthentications=none`): nothing
/// is authenticated and nothing runs on the host. The keys ssh stored are reported to the
/// daemon, which shows them as the first contact's fingerprints at the next announcement.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
async fn run_discovery(
    client: &Client,
    spec: &ExecSpec,
    target: &SshTarget,
    agent: &crate::SshExecAgent,
    opts: &SshOptions,
    dest: &Destination,
    hops: &[(crate::route::Hop, Destination)],
) -> Result<ExecResult, ExecError> {
    let Some(d) = &agent.discover else {
        return Err(ExecError::Usage("internal: no discovery".into()));
    };
    let usage = |m: String| ExecError::Usage(m);
    let approved = agent
        .command
        .clone()
        .ok_or_else(|| usage("the daemon did not return the discovery command".into()))?;
    let dir = PrivDir::create()?;
    // the host to learn: a hop of the route (then only the hops before it carry the route), or
    // the destination
    let (learn_target, learn_dest, before): (
        SshTarget,
        &Destination,
        &[(crate::route::Hop, Destination)],
    ) = match hops.iter().position(|(h, _)| h.token() == d.name) {
        Some(i) => (
            SshTarget {
                host: hops[i].0.host.clone(),
                user: hops[i].0.user.clone(),
                port: hops[i].0.port,
                ..Default::default()
            },
            &hops[i].1,
            &hops[..i],
        ),
        None => (
            SshTarget {
                host: target.host.clone(),
                user: target.user.clone(),
                port: target.port,
                ..Default::default()
            },
            dest,
            hops,
        ),
    };
    let ssh_version = local_ssh_version().await;
    let forward = crate::route::forward_spec(&d.hostname, d.port);
    let (first_host, first_port) = agent
        .hops
        .first()
        .filter(|_| !before.is_empty())
        .map_or_else(|| (d.hostname.clone(), d.port), |h| (h.hostname.clone(), h.port));
    let outer = first_proxy_command(target, opts, &first_host, first_port)?;
    let proxy = route_proxy(outer, &dir, agent, before, &forward, ssh_version, opts)?;
    let learned = dir.0.join("learned_hosts");
    let mut prefix = build_prefix_via(
        &learn_target,
        &Identity::NoKey,
        Some(&learned),
        &PasswordAuth::None,
        &Via { proxy: Some(proxy.unwrap_or_else(|| "none".to_owned())), forward: None },
    )
    .map_err(usage)?;
    // ssh stores the key it sees; nothing authenticates
    for w in &mut prefix {
        if w == "StrictHostKeyChecking=yes" {
            "StrictHostKeyChecking=accept-new".clone_into(w);
        }
    }
    let at = prefix.iter().position(|w| w == "--").unwrap_or(prefix.len());
    prefix.splice(at..at, ["-o".to_owned(), "PreferredAuthentications=none".to_owned()]);
    harden_prefix(
        &mut prefix,
        Some(&host_key_alias(&d.hostname, d.port)),
        ssh_version,
        learn_dest.known_hosts_command,
    )
    .map_err(usage)?;
    prefix[0] = local_program("ssh").map_err(usage)?;
    // one connection learns the key ssh negotiates: offer every type it knows (a host that
    // only has `ssh-rsa` included)
    let algorithms = sesa_platform::ssh_alg::host_key_algorithms(Path::new(&prefix[0]), &[]);
    let at = prefix.iter().position(|w| w == "--").unwrap_or(prefix.len());
    prefix.splice(at..at, ["-o".to_owned(), format!("HostKeyAlgorithms={algorithms}")]);
    // no secret input, no remote command: the discovery only asks for its approval
    let mut dspec = spec.clone();
    dspec.item = None;
    dspec.mapping = String::new();
    dspec.grant = None;
    dspec.hint = None;
    dspec.parts = Vec::new();
    dspec.render = Vec::new();
    dspec.capture = true;
    dspec.command = ExecCommand::Shell(approved.clone());
    // the destination does not authenticate here, the hops before it do
    let env: Vec<(String, String)> =
        local_agent_env(None, agent, before).map_err(usage)?.into_iter().collect();
    dspec.ssh = Some(SshPlan {
        prefix,
        command: DISCOVER_COMMAND.to_owned(),
        env,
        proxy_auth: proxy_auth(target),
        sshpass_id: None,
        sshpass: None,
        copy: None,
        su: None,
        session: None,
        shell: RemoteShell::Posix,
    });
    let result = run_approved_ssh(client, &mut dspec, &approved).await?;
    if let ExecResult::Ran(o) = &result {
        let text = std::fs::read_to_string(&learned).unwrap_or_default();
        let keys: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect();
        if keys.is_empty() {
            let msg = format!(
                "could not learn the host key of {}:{} through the route (the connection did not reach its key exchange)",
                d.hostname, d.port
            );
            return Err(usage(sesa_platform::ssh_alg::with_negotiation_hint(msg, &o.stderr)));
        }
        client.ssh_exec_learn(agent.id.clone(), keys).await.map_err(ExecError::Client)?;
    }
    Ok(result)
}

use sesa_ipc::proto::hosts::DISCOVER_COMMAND;

/// Added to a failed POSIX-wrapper run whose errors look like Windows (R1).
pub const WINDOWS_SHELL_HINT: &str = "the host's login shell looks like Windows cmd/PowerShell: pass shell \"cmd\" or \"powershell\" (sesa also records the shell for later runs: `sesa hosts probe <host>`)";

/// Runs an announced execution from approval to report.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
#[expect(clippy::too_many_arguments, reason = "everything one announced run needs; one caller")]
async fn run_announced(
    client: &Client,
    spec: &mut ExecSpec,
    target: &SshTarget,
    job: &Job,
    approved: &str,
    agent: &crate::SshExecAgent,
    delivery: Option<sesa_ipc::proto::PasswordDelivery>,
    opts: &SshOptions,
    dest: &Destination,
    hops: &[(crate::route::Hop, Destination)],
) -> Result<ExecResult, ExecError> {
    use sesa_ipc::proto::PasswordDelivery as D;
    let dir = PrivDir::create()?;
    let identity = identity_for(&dir, agent)?;
    // the daemon may have taken the remote user from the password item
    let mut target = target.clone();
    if target.user.is_none() {
        target.user.clone_from(&agent.user);
    }
    let (auth, env, sshpass_id) = match (&agent.password_item, delivery) {
        (Some(_), Some(D::Askpass)) => {
            let Some(sock) = &agent.askpass_socket else {
                return Err(ExecError::Usage("the daemon did not open the askpass socket".into()));
            };
            let helper = askpass_program(&dir, opts)?;
            (PasswordAuth::Askpass, askpass_env(&helper, sock), None)
        }
        (Some(_), Some(D::Sshpass)) => (PasswordAuth::Sshpass, Vec::new(), Some(agent.id.clone())),
        (Some(_), None) => {
            return Err(ExecError::Usage("this client cannot hand a password to ssh".into()));
        }
        (None, _) => (PasswordAuth::None, Vec::new(), None),
    };
    if auth != PasswordAuth::None && hops.is_empty() && target.proxy.is_none() && dest.proxy_command
    {
        return Err(ExecError::Usage(
            "this destination goes through a ProxyCommand of your ssh configuration (see `ssh -G`): sesa does not hand a vault password to ssh then, because a password prompt of the proxy could not be told apart from the destination's. Use a key login for this host, or name the route with `jump` (sesa then builds and hardens it itself).".into(),
        ));
    }
    let mut env = env;
    env.extend(
        local_agent_env((identity == Identity::LocalAgent).then_some(dest), agent, hops)
            .map_err(ExecError::Usage)?,
    );
    let ssh_version = local_ssh_version().await;
    // the name the managed known_hosts stores the keys under (`host`, or `[host]:port`):
    // with `HostKeyAlias` ssh looks the alias up as it is, without adding the port
    let alias = agent
        .known_hosts
        .as_ref()
        .and(dest.hostname.as_deref())
        .map(|h| host_key_alias(h, dest.port.unwrap_or(22)));
    // the route (J1): the destination's ssh gets the nested ProxyCommand of its hops
    let final_forward = crate::route::forward_spec(
        dest.hostname.as_deref().unwrap_or(&target.host),
        dest.port.unwrap_or(22),
    );
    let (first_host, first_port) = agent.hops.first().filter(|_| !hops.is_empty()).map_or_else(
        || (dest.hostname.clone().unwrap_or_else(|| target.host.clone()), dest.port.unwrap_or(22)),
        |h| (h.hostname.clone(), h.port),
    );
    let outer = first_proxy_command(&target, opts, &first_host, first_port)?;
    let via = Via {
        proxy: route_proxy(outer, &dir, agent, hops, &final_forward, ssh_version, opts)?,
        forward: None,
    };
    let (prefix, command, copy) = match job {
        Job::Session { .. } => (
            {
                let mut p =
                    build_prefix_via(&target, &identity, agent.known_hosts.as_deref(), &auth, &via)
                        .map_err(ExecError::Usage)?;
                harden_prefix(&mut p, alias.as_deref(), ssh_version, dest.known_hosts_command)
                    .map_err(ExecError::Usage)?;
                allow_pinned_rsa(&mut p, agent.known_hosts.as_deref(), alias.as_deref());
                p
            },
            String::new(),
            None,
        ),
        Job::Exec { command } | Job::SuExec { command, .. } => (
            {
                let mut p =
                    build_prefix_via(&target, &identity, agent.known_hosts.as_deref(), &auth, &via)
                        .map_err(ExecError::Usage)?;
                harden_prefix(&mut p, alias.as_deref(), ssh_version, dest.known_hosts_command)
                    .map_err(ExecError::Usage)?;
                allow_pinned_rsa(&mut p, agent.known_hosts.as_deref(), alias.as_deref());
                p
            },
            command.clone(),
            None,
        ),
        Job::Copy { upload, remote_path, legacy, local, recursive, .. } => {
            let mut prefix =
                build_scp_prefix_via(&target, &identity, agent.known_hosts.as_deref(), &auth, &via)
                    .map_err(ExecError::Usage)?;
            if *legacy {
                use_legacy_scp(&mut prefix);
            }
            harden_prefix(&mut prefix, alias.as_deref(), ssh_version, dest.known_hosts_command)
                .map_err(ExecError::Usage)?;
            allow_pinned_rsa(&mut prefix, agent.known_hosts.as_deref(), alias.as_deref());
            if *recursive {
                prefix.push("-r".into());
            }
            let remote = crate::ssh_copy::remote_spec(&target, remote_path);
            let mut local = local.display().to_string();
            if cfg!(windows) {
                local = local.replace('\\', "/");
            }
            let args = if *upload { vec![local, remote] } else { vec![remote, local] };
            (prefix, String::new(), Some(args))
        }
    };
    let mut prefix = prefix;
    let program = if copy.is_some() { "scp" } else { "ssh" };
    prefix[0] = local_program(program).map_err(ExecError::Usage)?;
    // Windows' scp looks its `ssh` up itself (by name, not necessarily next to it): name it
    if cfg!(windows) && copy.is_some() {
        let ssh = trusted_program("ssh").map_err(ExecError::Usage)?;
        with_ssh_program(&mut prefix, ssh);
    }
    let shell = agent.shell.unwrap_or_default();
    let wraps_secrets = matches!(job, Job::Exec { .. }) && has_secret_inputs(spec);
    if shell.is_windows() && wraps_secrets {
        // fail before the approval where possible (too long or several lines for `cmd`)
        crate::ssh_windows::script_line(shell, &command, !spec.render.is_empty())
            .map_err(ExecError::Usage)?;
    }
    spec.command = ExecCommand::Shell(approved.to_owned());
    // su reads its password from a terminal: ssh gets a remote pty (`-tt`, also with a pipe as
    // its own stdin); the facts probe below keeps the plain `-T` prefix
    let mut run_prefix = prefix.clone();
    if let (Some(sock), Job::Exec { .. } | Job::SuExec { .. }) = (&agent.forward_socket, job) {
        // the destination's ssh only (never a hop: those keep ForwardAgent=no); the facts
        // probe below keeps `prefix`, without forwarding
        with_forward_agent(&mut run_prefix, sock).map_err(ExecError::Usage)?;
    }
    let su = match job {
        Job::SuExec { su_users, .. } => {
            match run_prefix.get_mut(1).filter(|w| w.as_str() == "-T") {
                Some(w) => "-tt".clone_into(w),
                None => return Err(ExecError::Usage("internal: unexpected ssh prefix".into())),
            }
            disable_escape_char(&mut run_prefix);
            // ssh and sshpass only from root-owned directories: the su password is typed
            // into this process (an agent controls PATH)
            let ssh_program = trusted_program("ssh").map_err(ExecError::Usage)?;
            let sshpass_program = if sshpass_id.is_some() {
                Some(trusted_program("sshpass").map_err(ExecError::Usage)?)
            } else {
                None
            };
            run_prefix[0].clone_from(&ssh_program);
            Some(SuPlan {
                ssh_program,
                sshpass_program,
                report: SuReport::default(),
                user: su_users.first().cloned().unwrap_or_default(),
                marker: crate::su::new_marker(),
                password_id: agent.su_password_item.as_ref().map(|_| agent.id.clone()),
                password: None,
                tail: su_users
                    .iter()
                    .skip(1)
                    .enumerate()
                    .map(|(i, user)| SuStepPlan {
                        user: user.clone(),
                        password_id: agent
                            .su_tail
                            .get(i)
                            .copied()
                            .unwrap_or(false)
                            .then(|| agent.id.clone()),
                        password: None,
                    })
                    .collect(),
            })
        }
        _ => None,
    };
    let session = match job {
        Job::Session { profile, commands, .. } => {
            // a remote pty without a remote command: the CLI of the device
            match run_prefix.get_mut(1).filter(|w| w.as_str() == "-T") {
                Some(w) => "-tt".clone_into(w),
                None => return Err(ExecError::Usage("internal: unexpected ssh prefix".into())),
            }
            disable_escape_char(&mut run_prefix);
            // as for an su run: the enable password is typed into this process
            run_prefix[0] = trusted_program("ssh").map_err(ExecError::Usage)?;
            let sshpass_program = if sshpass_id.is_some() {
                Some(trusted_program("sshpass").map_err(ExecError::Usage)?)
            } else {
                None
            };
            Some(SessionPlan {
                profile: profile.clone(),
                commands: commands.clone(),
                password_id: agent.su_password_item.as_ref().map(|_| agent.id.clone()),
                password: None,
                sshpass_program,
            })
        }
        _ => None,
    };
    spec.ssh = Some(SshPlan {
        session,
        prefix: run_prefix,
        command,
        env: env.clone(),
        proxy_auth: proxy_auth(&target),
        sshpass_id: sshpass_id.clone(),
        sshpass: None,
        copy: copy.clone(),
        su,
        shell,
    });
    let mut result = run_approved_ssh(client, spec, approved).await;
    if identity == Identity::LocalAgent
        && let Ok(ExecResult::Ran(o)) = &mut result
        && o.unmasked_exit_code == 255
        && o.stderr.contains("Permission denied (")
    {
        o.warnings.push(crate::local_agent::REFUSED_NOTE.to_owned());
    }
    if wraps_secrets
        && !shell.is_windows()
        && let Ok(ExecResult::Ran(o)) = &mut result
        && o.unmasked_exit_code != 0
        && sesa_ipc::proto::hosts::looks_like_windows_shell_error(&o.stderr)
    {
        o.warnings.push(WINDOWS_SHELL_HINT.to_owned());
    }
    // ssh could not agree on an algorithm with the destination or a hop: say what to do (a
    // pty run has ssh's message in its merged output)
    if let Ok(ExecResult::Ran(o)) = &mut result
        && (o.unmasked_exit_code == 255 || (copy.is_some() && o.unmasked_exit_code != 0))
        && let Some(hint) = sesa_platform::ssh_alg::negotiation_hint(&o.stderr)
            .or_else(|| sesa_platform::ssh_alg::negotiation_hint(&o.stdout))
        && !o.warnings.contains(&hint)
    {
        o.warnings.push(hint);
    }
    // System facts (X2): collected by sesa itself after the first successful connection, with
    // the same identity and known_hosts; failures are recorded, never fatal. A password handed
    // to `sshpass` is single-use, so no facts for those hosts.
    // (never on a device session: a network device has no POSIX shell for the probe)
    if agent.facts_wanted
        && copy.is_none()
        && !matches!(job, Job::Session { .. })
        && sshpass_id.is_none()
        && let Ok(ExecResult::Ran(o)) = &result
        && o.unmasked_exit_code != 255
    {
        let mut env = env;
        if let Some(a) = proxy_auth(&target) {
            env.push((ENV_PROXY_AUTH.to_owned(), a.expose().to_owned()));
        }
        let (output, error) = probe_output(&prefix, &env).await;
        let _ = client.host_facts(agent.id.clone(), output, error).await;
    }
    result
}

/// Environment of an askpass login (the ssh child only).
#[must_use]
pub fn askpass_env(helper: &Path, socket: &Path) -> Vec<(String, String)> {
    vec![
        ("SSH_ASKPASS".to_owned(), helper.display().to_string()),
        ("SSH_ASKPASS_REQUIRE".to_owned(), "force".to_owned()),
        (crate::askpass::ENV_SOCKET.to_owned(), socket.display().to_string()),
    ]
}

/// The program `SSH_ASKPASS` runs: a symlink named `sesa-askpass` to this executable (so the
/// path needs no quoting and works on a `noexec` runtime directory), or the test override.
fn askpass_program(dir: &PrivDir, opts: &SshOptions) -> Result<PathBuf, ExecError> {
    if let Some(p) = &opts.askpass_program {
        return Ok(p.clone());
    }
    // one helper link serves the destination and every hop (each with its own socket)
    #[cfg(unix)]
    {
        let link = dir.0.join(crate::askpass::HELPER_NAME);
        if std::fs::symlink_metadata(&link).is_ok() {
            return Ok(link);
        }
        let exe =
            sesa_platform::process::self_exe().map_err(|e| ExecError::Usage(e.to_string()))?;
        std::os::unix::fs::symlink(exe, &link)?;
        Ok(link)
    }
    #[cfg(windows)]
    {
        // installed next to sesa.exe (a copy of it); without it a private copy is made
        let exe = std::env::current_exe()?;
        let name = format!("{}.exe", crate::askpass::HELPER_NAME);
        if let Some(beside) = exe.parent().map(|d| d.join(&name))
            && beside.is_file()
        {
            return Ok(beside);
        }
        if !exe.file_stem().is_some_and(|s| s.eq_ignore_ascii_case("sesa")) {
            return Err(ExecError::Usage(format!(
                "password logins need `{name}` next to {}",
                exe.display()
            )));
        }
        let copy = dir.0.join(name);
        if !copy.is_file() {
            std::fs::copy(exe, &copy)?;
        }
        Ok(copy)
    }
}

/// `SSH_AUTH_SOCK` for the ssh child when the destination or a hop logs in with the user's agent
/// and this process has none (the inner ssh of a route inherits it).
fn local_agent_env(
    dest: Option<&Destination>,
    agent: &crate::SshExecAgent,
    hops: &[(crate::route::Hop, Destination)],
) -> Result<Option<(String, String)>, String> {
    let via = hops
        .iter()
        .zip(&agent.hops)
        .filter(|(_, a)| a.socket.is_none() && a.local_agent)
        .map(|((_, d), _)| d);
    let mut env = None;
    for d in dest.into_iter().chain(via) {
        env = env.or(crate::local_agent::env_for(d)?);
    }
    Ok(env)
}

/// The identity ssh authenticates with: the one-shot agent socket of a vault key (its public
/// key file lives in `dir`), the caller's own ssh-agent, or no key (password login).
fn identity_for(dir: &PrivDir, agent: &crate::SshExecAgent) -> std::io::Result<Identity> {
    identity_from(dir, "key", agent.socket.as_ref(), agent.public_key.as_deref(), agent.local_agent)
}

/// [`identity_for`] from the pieces (a hop's fields too); the public key file is `<name>.pub`.
fn identity_from(
    dir: &PrivDir,
    name: &str,
    socket: Option<&PathBuf>,
    public_key: Option<&str>,
    local_agent: bool,
) -> std::io::Result<Identity> {
    Ok(match (socket, public_key) {
        (Some(sock), Some(pk)) => {
            let file = dir.0.join(format!("{name}.pub"));
            std::fs::write(&file, format!("{}\n", pk.trim()))?;
            Identity::Vault { socket: sock.clone(), public_key_file: file }
        }
        _ if local_agent => Identity::LocalAgent,
        _ => Identity::NoKey,
    })
}

/// Fetches the su user's password after the approval (the daemon releases it once, to the
/// announcing client only).
pub(crate) async fn fetch_su_password(
    client: &Client,
    plan: &mut SshPlan,
) -> Result<(), ExecError> {
    if let Some(su) = plan.su.as_mut()
        && su.password.is_none()
        && let Some(id) = su.password_id.clone()
    {
        let pw = client.ssh_exec_su_password(id).await?;
        su.password = Some(Pw::new(pw.expose().to_owned()));
    }
    // the passwords of the later steps of a chain: each released once, by its step number
    if let Some(su) = plan.su.as_mut() {
        for (i, t) in su.tail.iter_mut().enumerate() {
            if t.password.is_none()
                && let Some(id) = t.password_id.clone()
            {
                let step = u8::try_from(i + 1).unwrap_or(u8::MAX);
                let pw = client.ssh_exec_su_password_step(id, step).await?;
                t.password = Some(Pw::new(pw.expose().to_owned()));
            }
        }
    }
    // the enable password of a device session: the same one-time release
    if let Some(s) = plan.session.as_mut()
        && s.password.is_none()
        && let Some(id) = s.password_id.clone()
    {
        let pw = client.ssh_exec_su_password(id).await?;
        s.password = Some(Pw::new(pw.expose().to_owned()));
    }
    Ok(())
}

/// Fetches the password for `sshpass -e` after the approval (the daemon releases it once, to
/// the announcing client only).
pub(crate) async fn fetch_password(client: &Client, plan: &mut SshPlan) -> Result<(), ExecError> {
    if let Some(id) = plan.sshpass_id.clone()
        && plan.sshpass.is_none()
    {
        let pw = client.ssh_exec_password(id).await?;
        plan.sshpass = Some(Pw::new(pw.expose().to_owned()));
    }
    Ok(())
}

/// Runs the facts probe ([`sesa_ipc::proto::hosts::FACTS_COMMAND`]) with the argv `prefix` (ssh
/// up to and including the destination): `(stdout, None)` or `(None, why it failed)`.
pub async fn probe_output(
    prefix: &[String],
    env: &[(String, String)],
) -> (Option<String>, Option<String>) {
    let Some((prog, args)) = prefix.split_first() else {
        return (None, Some("no ssh command".into()));
    };
    let mut c = tokio::process::Command::new(prog);
    no_window(&mut c);
    c.envs(env.iter().map(|(k, v)| (k, v)));
    if let Some((k, v)) = route_shell_env(prefix) {
        c.env(k, v);
    }
    c.args(args)
        .arg(sesa_ipc::proto::hosts::FACTS_COMMAND)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let run = sesa_platform::stdio::output(&mut c);
    match tokio::time::timeout(std::time::Duration::from_secs(25), run).await {
        Err(_) => (None, Some("the facts probe timed out".into())),
        Ok(Err(e)) => (None, Some(format!("cannot run ssh: {e}"))),
        Ok(Ok(o)) if o.status.success() => {
            let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
            out.truncate(sesa_ipc::proto::hosts::MAX_FACTS_OUTPUT);
            (Some(out), None)
        }
        Ok(Ok(o)) => {
            let err = String::from_utf8_lossy(&o.stderr);
            let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
            let msg = format!(
                "ssh exited with {}: {}",
                o.status.code().map_or_else(|| "a signal".to_owned(), |c| c.to_string()),
                last.chars().take(200).collect::<String>()
            );
            (None, Some(sesa_platform::ssh_alg::with_negotiation_hint(msg, &err)))
        }
    }
}

/// `sesa hosts probe`: runs the facts probe against an inventory host with the remembered key
/// (or the caller's own ssh-agent) and stores the result through the daemon. `client` is an
/// approver connection with presence. Errors of the probe itself are recorded as the host's
/// `facts_error`, not returned.
///
/// # Errors
///
/// Fails if the daemon refuses or the report cannot be sent.
pub async fn probe_host(client: &Client, host: &str) -> Result<(), ExecError> {
    let agent = client.host_probe_open(host.to_owned()).await.map_err(|e| match e {
        crate::Error::Server {
            code:
                sesa_ipc::proto::ErrorCode::NotFound
                | sesa_ipc::proto::ErrorCode::Ambiguous
                | sesa_ipc::proto::ErrorCode::Conflict
                | sesa_ipc::proto::ErrorCode::Unavailable
                | sesa_ipc::proto::ErrorCode::Locked,
            message,
        } => ExecError::Usage(message),
        e => ExecError::Client(e),
    })?;
    let r = probe_with(client, &agent).await;
    let _ = client.host_probe_close(agent.id.clone()).await;
    r
}

/// Probes through the pre-approved agent.
async fn probe_with(client: &Client, agent: &crate::SshExecAgent) -> Result<(), ExecError> {
    let Some(t) = agent.probe.clone() else {
        return Err(ExecError::Usage("the daemon did not return the probe destination".into()));
    };
    let dir = PrivDir::create()?;
    let identity = identity_for(&dir, agent)?;
    let target = SshTarget {
        host: t.name,
        user: t.user,
        port: Some(t.port),
        key: None,
        jump: Vec::new(),
        proxy: None,
        forward_agent: false,
        shell: None,
    };
    let mut prefix =
        build_prefix(&target, &identity, agent.known_hosts.as_deref(), &PasswordAuth::None)
            .map_err(ExecError::Usage)?;
    let probe_dest = resolve_destination(&target).await.map_err(ExecError::Usage)?;
    let alias = agent.known_hosts.as_ref().map(|_| host_key_alias(&t.hostname, t.port));
    harden_prefix(
        &mut prefix,
        alias.as_deref(),
        local_ssh_version().await,
        probe_dest.known_hosts_command,
    )
    .map_err(ExecError::Usage)?;
    allow_pinned_rsa(&mut prefix, agent.known_hosts.as_deref(), alias.as_deref());
    prefix[0] = local_program("ssh").map_err(ExecError::Usage)?;
    let env: Vec<_> =
        local_agent_env((identity == Identity::LocalAgent).then_some(&probe_dest), agent, &[])
            .map_err(ExecError::Usage)?
            .into_iter()
            .collect();
    let (output, error) = probe_output(&prefix, &env).await;
    client.host_probe_facts(agent.id.clone(), output, error).await?;
    Ok(())
}

/// `ssh_session` (ADR 0045): opens an interactive session on the CLI of a network device
/// (`ssh -tt`, no remote command) and types `commands` one by one with the profile `source`.
/// The command string is `ssh-session [-p PORT] [user@]host --profile NAME|--template SHA256
/// -- CMD1 ; CMD2`. `spec` carries reason, timeout and wait; it takes no secrets or files.
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_session(
    client: &Client,
    spec: ExecSpec,
    target: SshTarget,
    source: SessionSource,
    commands: Vec<String>,
) -> Result<ExecResult, ExecError> {
    Box::pin(ssh_session_with(client, spec, target, source, commands, SshOptions::default())).await
}

/// Longest transcript of a device session.
pub const SESSION_MAX_OUTPUT: usize = 32 * 1024;

/// Checks the profile or template and the commands of a session; returns the profile, the
/// canonical template (for an agent's template) and the marker of the command string.
///
/// # Errors
///
/// Returns a message for an unknown profile, an invalid template or invalid commands.
pub fn session_profile(
    source: &SessionSource,
    commands: &[String],
) -> Result<(sesa_core::device::Profile, Option<String>, String), String> {
    use sesa_core::device::{BUILTIN, Profile, builtin, validate_commands};
    validate_commands(commands)?;
    match source {
        SessionSource::Profile(name) => {
            let name = name.trim();
            let p = builtin(name).ok_or_else(|| {
                format!(
                    "unknown profile `{}`; built-in profiles: {}. For a device without a built-in profile pass a `template` (prompt, enable, setup, pager, exit)",
                    name.chars().filter(|c| !c.is_control()).take(60).collect::<String>(),
                    BUILTIN.join(", ")
                )
            })?;
            Ok((p, None, format!("--profile {name}")))
        }
        SessionSource::Template(json) => {
            let p = Profile::from_template(json)?;
            let marker = format!("--template {}", p.hash());
            let canonical = p.canonical();
            Ok((p, Some(canonical), marker))
        }
    }
}

/// [`ssh_session`] with overrides.
///
/// # Errors
///
/// Fails for invalid input, a daemon error or a failed spawn.
pub async fn ssh_session_with(
    client: &Client,
    mut spec: ExecSpec,
    target: SshTarget,
    source: SessionSource,
    commands: Vec<String>,
    opts: SshOptions,
) -> Result<ExecResult, ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    let mut target = normalize_target(&target).map_err(usage)?;
    apply_config_route(&mut target, &opts).await.map_err(usage)?;
    let (profile, template, marker) = session_profile(&source, &commands).map_err(usage)?;
    if target.forward_agent || target.shell.is_some() {
        return Err(usage("ssh_session does not support forward_agent or shell".into()));
    }
    if has_secret_inputs(&spec)
        || !spec.file_targets.is_empty()
        || !spec.render.is_empty()
        || !spec.capture_secrets.is_empty()
        || spec.pty
    {
        return Err(usage(
            "ssh_session takes no secrets, files, capture or --pty: the commands are typed into the CLI of the device as they are; the enable password comes from the vault through the profile".into(),
        ));
    }
    spec.max_output = spec.max_output.min(SESSION_MAX_OUTPUT);
    let approved = approved_session_command(&target, &marker, &commands);
    run_remote(client, spec, target, approved, Job::Session { profile, template, commands }, opts)
        .await
        .map(|(r, _)| r)
}

/// Runs an already approved ssh command.
async fn run_approved_ssh(
    client: &Client,
    spec: &mut ExecSpec,
    approved: &str,
) -> Result<ExecResult, ExecError> {
    if has_secret_inputs(spec) {
        return run_with_secrets(client, spec.clone()).await;
    }
    // No secret: the user still approves the command itself.
    let cwd = match &spec.cwd {
        Some(c) => Some(c.clone()),
        None => std::env::current_dir().ok(),
    };
    let approval = if spec.wait {
        client
            .capture_command_blocking(approved.to_owned(), cwd, Vec::new(), spec.reason.clone())
            .await?
    } else {
        client
            .capture_command(approved.to_owned(), cwd, Vec::new(), spec.reason.clone(), false)
            .await?
    };
    match approval {
        CaptureApproval::Pending { request_id } => Ok(ExecResult::Pending { request_id }),
        CaptureApproval::Denied { reason } => Ok(ExecResult::Denied { reason }),
        CaptureApproval::Approved => crate::exec::run_approved(client, spec.clone()).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_rsa_is_allowed_only_for_a_host_pinned_with_an_rsa_key() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("kh");
        std::fs::write(
            &kh,
            "web1.example.org ssh-ed25519 AAAA\n[old.example.org]:2222 ssh-rsa AAAA\n",
        )
        .unwrap();
        let base: Vec<String> = ["ssh", "-T", "-o", "BatchMode=yes"].map(str::to_owned).into();
        for (alias, want) in [
            (Some("[old.example.org]:2222"), true),
            (Some("old.example.org"), false),
            (Some("web1.example.org"), false),
            (None, false),
        ] {
            let mut a = base.clone();
            allow_pinned_rsa(&mut a, Some(&kh), alias);
            let got = a.windows(2).any(|w| {
                w[0] == "-o" && w[1].starts_with("HostKeyAlgorithms=") && w[1].ends_with(",ssh-rsa")
            });
            assert_eq!(got, want, "{alias:?}: {a:?}");
        }
    }

    #[test]
    fn the_enable_step_of_a_device_points_at_ssh_session() {
        for (c, w) in [
            ("enable", "enable"),
            (" enable ", "enable"),
            ("en", "enable"),
            ("enable 15", "enable"),
            ("enable\nshow running-config", "enable"),
            ("enable ; show running-config", "enable"),
            ("enable;show version", "enable"),
            ("super", "super"),
            ("super 3\ndisplay current-configuration", "super"),
        ] {
            assert_eq!(device_enable(c), Some(w), "{c:?}");
            assert!(enable_message(w).contains("ssh_session"));
        }
        for c in [
            "",
            "show version",
            "enable -n kill",
            "enable -a",
            "enable 15 x",
            "systemctl enable nginx",
            "echo enable",
            "show run\nenable",
            "enabled",
            "supervisorctl status",
            "super-linter .",
            "./enable",
        ] {
            assert_eq!(device_enable(c), None, "{c:?}");
        }
    }

    #[test]
    fn session_strings_and_profiles() {
        let t = SshTarget {
            host: "sw1".into(),
            user: Some("ops".into()),
            port: Some(2222),
            ..Default::default()
        };
        let cmds = vec!["show version".to_owned(), "show clock".to_owned()];
        let (p, template, marker) =
            session_profile(&SessionSource::Profile("cisco-ios".into()), &cmds).unwrap();
        assert!(p.enable.is_some() && template.is_none());
        assert_eq!(
            approved_session_command(&t, &marker, &cmds),
            "ssh-session -p 2222 ops@sw1 --profile cisco-ios -- show version ; show clock"
        );
        let json = r#"{"prompt":"^sw1>\\s*$","exit":["exit"]}"#;
        let (p, template, marker) =
            session_profile(&SessionSource::Template(json.into()), &cmds).unwrap();
        assert_eq!(template.as_deref(), Some(p.canonical().as_str()));
        assert_eq!(marker, format!("--template {}", p.hash()));
        // refused before anything is announced
        for (src, cmds, why) in [
            (SessionSource::Profile("cisco".into()), cmds.clone(), "built-in profiles"),
            (SessionSource::Profile("--template x".into()), cmds.clone(), "unknown profile"),
            (SessionSource::Template(r#"{"prompt":".*$"}"#.into()), cmds.clone(), "too broad"),
            (SessionSource::Template("{}".into()), cmds.clone(), "not a profile"),
            (SessionSource::Profile("cisco-ios".into()), vec![], "must not be empty"),
            (SessionSource::Profile("cisco-ios".into()), vec!["a\nb".into()], "control characters"),
            (SessionSource::Profile("cisco-ios".into()), vec!["a ; b".into()], "separate entries"),
        ] {
            let got = session_profile(&src, &cmds);
            assert!(got.as_ref().is_err_and(|m| m.contains(why)), "{src:?}: {got:?}");
        }
        let plan = SshPlan {
            prefix: vec!["ssh".into(), "-tt".into(), "--".into(), "sw1".into()],
            session: Some(SessionPlan {
                profile: p,
                commands: cmds,
                password_id: None,
                password: Some(Pw::new("dummy-enable".into())),
                sshpass_program: None,
            }),
            ..Default::default()
        };
        // no remote command, and the password is neither in the argv nor in Debug
        let (argv, payload) = plan.build(&[]).unwrap();
        assert_eq!(argv, ["ssh", "-tt", "--", "sw1"]);
        assert!(payload.is_none());
        assert!(!format!("{plan:?}").contains("dummy-enable"));
        assert!(plan.build(&[("A".into(), "b".into())]).is_err());
    }

    #[test]
    fn windows_spellings_of_the_refused_programs() {
        let hit = |s: &str| refused_program_for(&ExecCommand::Shell(s.to_owned()), true);
        for (line, program) in [
            ("ssh.exe web1 uptime", "ssh"),
            ("SSH.EXE web1", "ssh"),
            (r"C:\Windows\System32\OpenSSH\ssh.exe web1", "ssh"),
            ("C:/Windows/System32/OpenSSH/ssh.exe web1", "ssh"),
            (r#""C:\Windows\System32\OpenSSH\scp.exe" a web1:b"#, "scp"),
            (r#"& "C:\Program Files\OpenSSH\ssh.exe" web1"#, "ssh"),
            (r"'c:\windows\system32\openssh\SFTP.EXE' web1", "sftp"),
            ("echo x; Sshpass.exe -e ssh h", "sshpass"),
            ("cmd /c ssh web1", "ssh"),
            (r#"cmd.exe /C "scp.exe a web1:b""#, "scp"),
            (r#"powershell -NoProfile -Command "ssh web1""#, "ssh"),
            (r"cd C:\tmp && ssh.exe web1", "ssh"),
            ("rsync.exe -a x web1:y", "rsync"),
        ] {
            assert_eq!(hit(line), Some(program), "{line}");
        }
        for line in [
            "ssh-keygen.exe -l -f x",
            r"type C:\Windows\System32\OpenSSH\notes.txt",
            "grep ssh file",
            "cmd /c echo ssh",
        ] {
            assert_eq!(hit(line), None, "{line}");
        }
        let argv =
            ExecCommand::Argv(vec![r"C:\Windows\System32\OpenSSH\ssh.exe".into(), "web1".into()]);
        assert_eq!(refused_program_for(&argv, true), Some("ssh"));
        // elsewhere these spellings are other programs
        assert_eq!(refused_program_for(&argv, false), None);
        assert_eq!(refused_program_for(&ExecCommand::Shell("SSH.EXE h".into()), false), None);
    }

    #[test]
    fn windows_ssh_argv_uses_pipes_and_quoted_forward_slash_paths() {
        let t = SshTarget { host: "web1".into(), ..Default::default() };
        let identity = Identity::Vault {
            socket: PathBuf::from(r"\\.\pipe\sesa-0123-x-ab.sock-cd"),
            public_key_file: PathBuf::from(r"C:\Users\A B\AppData\Local\Temp\k.pub"),
        };
        let a = build_args_for(
            &t,
            &identity,
            Some(Path::new(r"C:\Users\o'brien\sesa\kh-1")),
            &PasswordAuth::None,
            false,
            &Via::default(),
            true,
        )
        .unwrap();
        for want in [
            "IdentityAgent=//./pipe/sesa-0123-x-ab.sock-cd",
            "IdentityFile=\"C:/Users/A B/AppData/Local/Temp/k.pub\"",
            "UserKnownHostsFile=\"C:/Users/o'brien/sesa/kh-1\"",
            "GlobalKnownHostsFile=NUL",
        ] {
            assert!(a.iter().any(|w| w == want), "{want} missing in {a:?}");
        }
        for bad in [r"C:\a%h", r#"C:\a"b"#, r"C:\${X}"] {
            assert!(ssh_path_value(Path::new(bad), true).is_err(), "{bad}");
        }
        assert!(pipe_value(Path::new(r"C:\not\a\pipe")).is_err());
        let long = format!(r"\\.\pipe\{}", "a".repeat(110));
        assert!(pipe_value(Path::new(&long)).is_err());
    }

    #[test]
    fn the_legacy_protocol_replaces_the_sftp_option() {
        let t = SshTarget { host: "web1".into(), ..Default::default() };
        for windows in [false, true] {
            let mut a = build_args_for(
                &t,
                &Identity::NoKey,
                None,
                &PasswordAuth::None,
                true,
                &Via::default(),
                windows,
            )
            .unwrap();
            assert_eq!(a[..2], ["scp", "-s"]);
            assert!(a.iter().any(|w| w == "LogLevel=ERROR") && !a.iter().any(|w| w == "-q"));
            assert!(!a.iter().any(|w| w == "-O"));
            use_legacy_scp(&mut a);
            assert_eq!(a[..2], ["scp", "-O"]);
            assert!(!a.iter().any(|w| w == "-s"));
        }
    }

    #[test]
    fn windows_ssh_version_is_parsed() {
        assert_eq!(parse_ssh_version("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"), Some((9, 5)));
        assert_eq!(parse_ssh_version("OpenSSH_for_Windows_8.6p1, LibreSSL 3.4.3"), Some((8, 6)));
    }

    fn t(host: &str) -> SshTarget {
        SshTarget { host: host.into(), ..Default::default() }
    }

    #[test]
    fn validation_rejects_option_like_and_odd_values() {
        for bad in ["", "-oProxyCommand=x", "a b", "a\tb", "a\nb", "x\u{7}y", "a@b@c"] {
            assert!(normalize_target(&t(bad)).is_err(), "{bad:?}");
        }
        let mut u = t("web1");
        u.user = Some("-l".into());
        assert!(normalize_target(&u).is_err());
        u.user = Some("a b".into());
        assert!(normalize_target(&u).is_err());
        let mut both = t("root@web1");
        both.user = Some("x".into());
        assert!(normalize_target(&both).is_err());
        let mut p = t("web1");
        p.port = Some(0);
        assert!(normalize_target(&p).is_err());
        let n = normalize_target(&t("root@web1.example.org")).unwrap();
        assert_eq!((n.host.as_str(), n.user.as_deref()), ("web1.example.org", Some("root")));
        assert!(normalize_target(&t("[::1]")).is_ok());
    }

    /// The host charset: shell, ssh-token and quoting characters are refused in the host, the
    /// `user@` prefix, the user and every jump host, and the error names the character; names,
    /// addresses and aliases pass.
    #[test]
    fn host_charset_matrix() {
        let frames: [fn(char) -> String; 6] = [
            |c| format!("web1{c}"),
            |c| format!("{c}web1"),
            |c| format!("web{c}1.example.org"),
            |c| format!("web1{c}(id)"),
            |c| format!("192.0.2.1{c}x"),
            |c| format!("[::1]{c}"),
        ];
        let mut cases = 0;
        for c in sesa_core::model::SSH_TARGET_REFUSED {
            for f in frames {
                let v = f(c);
                let e = normalize_target(&t(&v)).unwrap_err();
                assert!(
                    e.contains("invalid host") && e.contains(&format!("the character {c}")),
                    "{v}: {e}"
                );
                let e = normalize_target(&t(&format!("root@{v}"))).unwrap_err();
                assert!(e.contains(&format!("the character {c}")), "{v}: {e}");
                let e = normalize_target(&t(&format!("{v}@web1"))).unwrap_err();
                assert!(
                    e.contains("invalid user") && e.contains(&format!("the character {c}")),
                    "{v}: {e}"
                );
                let user =
                    SshTarget { host: "web1".into(), user: Some(v.clone()), ..Default::default() };
                assert!(
                    normalize_target(&user).unwrap_err().contains(&format!("the character {c}")),
                    "{v}"
                );
                for jump in [vec![v.clone()], vec!["bastion".to_owned(), format!("ops@{v}:22")]] {
                    let j = SshTarget { host: "web1".into(), jump, ..Default::default() };
                    assert!(normalize_target(&j).unwrap_err().contains("invalid jump host"), "{v}");
                }
                cases += 6;
            }
        }
        assert_eq!(cases, 360);
        // typical attempts
        for v in [
            "$(id)",
            "`id`",
            "web1;id",
            "web1|sh",
            "web1&&id",
            "web1>x",
            "%h",
            "web1%eth0",
            "'web1'",
            "\"web1\"",
            "$HOME",
            "web1 $(reboot)",
        ] {
            assert!(normalize_target(&t(v)).is_err(), "{v}");
        }
        // names, addresses and aliases stay allowed
        for (v, host, user) in [
            ("web1", "web1", None),
            ("web1.example.org", "web1.example.org", None),
            ("WEB-1_a.example.org", "WEB-1_a.example.org", None),
            ("192.0.2.10", "192.0.2.10", None),
            ("2001:db8::1", "2001:db8::1", None),
            ("[2001:db8::1]", "[2001:db8::1]", None),
            ("[::1]", "[::1]", None),
            ("fe80::1", "fe80::1", None),
            ("root@web1", "web1", Some("root")),
            ("deploy-user@web1.example.org", "web1.example.org", Some("deploy-user")),
            ("svc_backup@192.0.2.10", "192.0.2.10", Some("svc_backup")),
            ("ops@[2001:db8::1]", "[2001:db8::1]", Some("ops")),
            ("prod.db-1", "prod.db-1", None),
            ("xn--bcher-kva.example", "xn--bcher-kva.example", None),
            (" web1 ", "web1", None),
        ] {
            let n = normalize_target(&t(v)).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!((n.host.as_str(), n.user.as_deref()), (host, user), "{v}");
        }
        let j = SshTarget {
            host: "web1".into(),
            jump: vec!["bastion".into(), "ops@[2001:db8::2]:2200".into(), "10.0.0.1:22".into()],
            ..Default::default()
        };
        assert!(normalize_target(&j).is_ok());
    }

    /// Values ssh could read as an option or that would split the approved string, in every
    /// place of a target an agent controls: host, `user@` prefix, user and jump hosts.
    #[test]
    fn target_validation_matrix() {
        let hostile = [
            "",
            " ",
            "-",
            "-oProxyCommand=x",
            "-J",
            "-l",
            "--",
            "a b",
            "a\tb",
            "a\nb",
            "a\rb",
            "a\0b",
            "x\u{7}y",
            "a\u{a0}b",
            "a\u{2028}b",
            "a\u{1b}[0m",
        ];
        let mut accepted = Vec::new();
        for v in hostile {
            let user =
                SshTarget { host: "web1".into(), user: Some(v.into()), ..Default::default() };
            let jump =
                SshTarget { host: "web1".into(), jump: vec![v.into()], ..Default::default() };
            let last = SshTarget {
                host: "web1".into(),
                jump: vec!["bastion".into(), v.into()],
                ..Default::default()
            };
            for (what, t) in [
                ("host", t(v)),
                ("user@host", t(&format!("{v}@web1"))),
                ("user", user),
                ("jump", jump),
                ("second jump", last),
            ] {
                if normalize_target(&t).is_ok() {
                    accepted.push(format!("{what} {v:?}"));
                }
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        for (bad_host, bad_user) in [("a@b@c", "x@y"), ("@web1", "@"), ("root@", "a@b")] {
            assert!(normalize_target(&t(bad_host)).is_err(), "{bad_host}");
            let u = SshTarget {
                host: "web1".into(),
                user: Some(bad_user.into()),
                ..Default::default()
            };
            assert!(normalize_target(&u).is_err(), "{bad_user}");
        }
        let x = SshTarget { host: "web1".into(), port: Some(0), ..Default::default() };
        assert!(normalize_target(&x).is_err());
        let four: Vec<String> = ["a", "b", "c", "d"].map(String::from).to_vec();
        assert!(
            normalize_target(&SshTarget { host: "web1".into(), jump: four, ..Default::default() })
                .is_err()
        );
        for ok in [
            "web1",
            "web1.example.org",
            "10.0.0.1",
            "[::1]",
            "::1",
            "root@web1",
            "deploy_user@web-1",
        ] {
            assert!(normalize_target(&t(ok)).is_ok(), "{ok}");
        }
        let ok = SshTarget {
            host: " web1 ".into(),
            user: Some("deploy".into()),
            port: Some(2222),
            jump: vec!["u@bastion:22".into(), "[::1]:2200".into()],
            ..Default::default()
        };
        assert_eq!(normalize_target(&ok).unwrap().host, "web1");
    }

    #[test]
    fn command_validation() {
        assert!(validate_command("uptime").is_ok());
        assert!(validate_command("  ").is_err());
        assert!(validate_command("a\0b").is_err());
        assert!(validate_command(&"x".repeat(MAX_COMMAND + 1)).is_err());
    }

    #[test]
    fn approved_command_binding() {
        let mut x = t("web1");
        assert_eq!(
            approved_command(&x, "systemctl status nginx"),
            "ssh web1 systemctl status nginx"
        );
        x.user = Some("root".into());
        x.port = Some(2222);
        assert_eq!(approved_command(&x, "uptime"), "ssh -p 2222 root@web1 uptime");
    }

    #[test]
    fn prefix_for_the_local_agent() {
        let mut x = t("web1");
        x.user = Some("deploy".into());
        x.port = Some(2200);
        let a = build_prefix(&x, &Identity::LocalAgent, None, &PasswordAuth::None).unwrap();
        assert_eq!(a[0], "ssh");
        assert!(a.contains(&"-T".to_owned()));
        for o in [
            "BatchMode=yes",
            "ControlMaster=no",
            "ControlPath=none",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "StrictHostKeyChecking=yes",
        ] {
            let i = a.iter().position(|w| w == o).unwrap_or_else(|| panic!("{o}"));
            assert_eq!(a[i - 1], "-o");
        }
        assert!(!a.iter().any(|w| w.starts_with("IdentityAgent")));
        let i = a.iter().position(|w| w == "-p").unwrap();
        assert_eq!(a[i + 1], "2200");
        let i = a.iter().position(|w| w == "-l").unwrap();
        assert_eq!(a[i + 1], "deploy");
        // `--` directly before the destination, which is last
        assert_eq!(&a[a.len() - 2..], ["--", "web1"]);
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn agent_forwarding_changes_only_the_destinations_forward_agent_option() {
        let sock = Path::new("/run/user/1000/sesa/f-0123456789ab.sock");
        // without forwarding everything stays `no`
        let plain =
            build_prefix(&t("web1"), &Identity::LocalAgent, None, &PasswordAuth::None).unwrap();
        assert!(plain.contains(&"ForwardAgent=no".to_owned()));
        assert!(!plain.iter().any(|w| w.starts_with("ForwardAgent=/")));
        // with a route, the hop's inner command keeps `ForwardAgent=no`; only the destination's
        // own option takes the socket
        let via = Via {
            proxy: Some(
                "'ssh' '-T' '-o' 'ForwardAgent=no' '-o' 'ClearAllForwardings=yes' '-W' 'web1:22' 'bastion'"
                    .into(),
            ),
            forward: None,
        };
        let mut a =
            build_prefix_via(&t("web1"), &Identity::LocalAgent, None, &PasswordAuth::None, &via)
                .unwrap();
        with_forward_agent(&mut a, sock).unwrap();
        let fwd: Vec<&String> = a.iter().filter(|w| w.starts_with("ForwardAgent=")).collect();
        assert_eq!(fwd, [&format!("ForwardAgent={}", sock.display())]);
        assert!(!a.contains(&"ForwardAgent=no".to_owned()));
        // the hop's command is one `ProxyCommand=` word that still says `ForwardAgent=no`
        let pc = a.iter().find(|w| w.starts_with("ProxyCommand=")).unwrap();
        assert!(pc.contains("'ForwardAgent=no'") && !pc.contains(".sock"));
        // port forwards stay cleared (ClearAllForwardings does not touch agent forwarding)
        assert!(a.contains(&"ClearAllForwardings=yes".to_owned()));
        // unusable socket paths are refused
        for bad in ["rel/f.sock", "/run/with space/f.sock", "/run/a,b/f.sock", "/run/a\"b"] {
            let mut x = plain.clone();
            assert!(with_forward_agent(&mut x, Path::new(bad)).is_err(), "{bad}");
        }
        // OpenSSH 8.2 is the first that takes a path
        assert!(!forward_agent_path_supported((8, 1)));
        assert!(forward_agent_path_supported((8, 2)));
        assert!(forward_agent_path_supported((9, 6)));
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn prefix_for_a_vault_key() {
        let a = build_prefix(
            &t("web1"),
            &Identity::Vault {
                socket: "/run/user/1/sesa/x-1.sock".into(),
                public_key_file: "/run/user/1/sesa-ssh-1/key.pub".into(),
            },
            None,
            &PasswordAuth::None,
        )
        .unwrap();
        for o in [
            "IdentitiesOnly=yes",
            "IdentityAgent=/run/user/1/sesa/x-1.sock",
            "IdentityFile=/run/user/1/sesa-ssh-1/key.pub",
        ] {
            assert!(a.iter().any(|w| w == o), "{o}");
        }
        assert_eq!(&a[a.len() - 2..], ["--", "web1"]);
        // the destination can never be taken for an option
        assert!(
            build_prefix(&t("-oProxyCommand=x"), &Identity::LocalAgent, None, &PasswordAuth::None)
                .is_err()
        );
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn prefix_with_the_managed_known_hosts() {
        let kh = std::path::Path::new("/run/user/1/sesa/kh-1");
        let a =
            build_prefix(&t("web1"), &Identity::LocalAgent, Some(kh), &PasswordAuth::None).unwrap();
        for o in [
            "UserKnownHostsFile=/run/user/1/sesa/kh-1",
            "GlobalKnownHostsFile=/dev/null",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
        ] {
            assert!(a.iter().any(|w| w == o), "{o}");
        }
        // without it the user's known_hosts stays in charge (older daemons)
        let b = build_prefix(&t("web1"), &Identity::LocalAgent, None, &PasswordAuth::None).unwrap();
        assert!(!b.iter().any(|w| w.starts_with("UserKnownHostsFile")));
        assert!(
            build_prefix(
                &t("web1"),
                &Identity::LocalAgent,
                Some(std::path::Path::new("/tmp/a b")),
                &PasswordAuth::None
            )
            .is_err()
        );
    }

    #[test]
    fn env_names() {
        for ok in ["A", "_X", "DB_PASS1"] {
            assert!(valid_env_name(ok), "{ok}");
        }
        for bad in ["", "1A", "a", "A-B", "A B", "A=B", "A\n"] {
            assert!(!valid_env_name(bad), "{bad:?}");
        }
        assert!(remote_command("x", &[("bad name".into(), "v".into())]).is_err());
    }

    #[test]
    fn no_values_pass_the_command_through() {
        let (c, p) = remote_command("systemctl status nginx", &[]).unwrap();
        assert_eq!(c, "systemctl status nginx");
        assert!(p.is_none());
    }

    #[test]
    fn values_only_in_the_payload() {
        let (c, p) = remote_command("echo hi", &[("TOKEN".into(), "s3cr3t-value".into())]).unwrap();
        assert!(!c.contains("s3cr3t-value"));
        assert!(c.starts_with("sh -c "));
        let p = p.unwrap();
        let text = String::from_utf8(p.to_vec()).unwrap();
        assert!(text.starts_with("TOKEN="));
        assert!(!text.contains("s3cr3t-value"));
        assert!(text.ends_with("\n.\n"));
    }

    /// Runs the remote command locally with `sh` (stands in for ssh + the remote shell).
    // Unix only: needs `sh`.
    #[cfg(unix)]
    fn simulate(command: &str, env: &[(&str, &str)]) -> (String, i32) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let env: Vec<(String, String)> =
            env.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        let (remote, payload) = remote_command(command, &env).unwrap();
        let mut ch = Command::new("sh")
            .arg("-c")
            .arg(&remote)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut si = ch.stdin.take().unwrap();
            if let Some(p) = payload {
                let _ = si.write_all(&p);
            }
        }
        let o = ch.wait_with_output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))
    }

    // Unix only: runs the remote bootstrap with a local `sh`.
    #[cfg(unix)]
    #[test]
    fn bootstrap_delivers_awkward_values() {
        let values = [
            ("PLAIN", "abc123"),
            ("QUOTES", "it's \"quoted\" `x` $(id)"),
            ("DOLLAR", "$HOME ${PATH} $$"),
            ("BACKSL", "a\\nb\\\\c\\"),
            ("NEWLINES", "line1\nline2\n\n"),
            ("TRAIL", "ends with newline\n"),
            ("EMPTY", ""),
            ("GLOB", "* ?[a]"),
            ("UNICODE", "pässwörd-日本"),
            ("_US", "x=y=z"),
        ];
        for (n, v) in values {
            let (out, code) = simulate(&format!("printf %s \"${n}\""), &[(n, v)]);
            assert_eq!(code, 0, "{n}");
            assert_eq!(out, v, "{n}");
        }
        // several values at once, and the command gets /dev/null as stdin
        let (out, code) = simulate(
            "printf '%s|%s|' \"$A\" \"$B\"; cat | wc -c",
            &[("A", "one"), ("B", "two words")],
        );
        assert_eq!(code, 0);
        assert!(out.starts_with("one|two words|"), "{out}");
        assert_eq!(out.rsplit('|').next().unwrap().trim(), "0");
        // the exit code of the command is the exit code of the bootstrap
        assert_eq!(simulate("exit 7", &[("A", "x")]).1, 7);
    }

    /// Runs the files bootstrap locally; returns (stdout, exit code, the remote directory).
    // Unix only: needs `sh`.
    #[cfg(unix)]
    fn simulate_files(
        command: &str,
        env: &[(&str, &str)],
        files: &[(&str, &[u8])],
    ) -> (String, i32) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let env: Vec<(String, String)> =
            env.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        let files: Vec<RemoteFile> = files
            .iter()
            .map(|(n, c)| RemoteFile { name: (*n).into(), content: Zeroizing::new(c.to_vec()) })
            .collect();
        let (remote, payload) = remote_command_with_files(command, &env, &files).unwrap();
        let mut ch = Command::new("sh")
            .arg("-c")
            .arg(&remote)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut si = ch.stdin.take().unwrap();
            if let Some(p) = payload {
                let _ = si.write_all(&p);
            }
        }
        let o = ch.wait_with_output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))
    }

    // Unix only: runs the remote bootstrap with a local `sh`.
    #[cfg(unix)]
    #[test]
    fn files_bootstrap_writes_private_files_and_cleans_up() {
        let content = b"user=\"a'b\"\npass=$(id) `x`\n\x00binary\xff\n";
        // the placeholder becomes the remote path; mode 0600 in a 0700 directory
        // BSD `stat` (macOS) has another format option
        let stat = if cfg!(target_os = "macos") { "stat -f '%Lp'" } else { "stat -c '%a'" };
        let (out, code) = simulate_files(
            &format!(
                "cat {{{{file:app.conf}}}} | od -An -c | head -c 0; {stat} {{{{file:app.conf}}}} \"$SESA_FILES\"; echo \"$SESA_FILES\"; echo \"$K\""
            ),
            &[("K", "v")],
            &[("app.conf", content)],
        );
        assert_eq!(code, 0, "{out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "600");
        assert_eq!(lines[1], "700");
        assert_eq!(lines[3], "v");
        // removed afterwards
        assert!(!std::path::Path::new(lines[2]).exists(), "{}", lines[2]);
        // exact bytes
        let (out, _) = simulate_files("base64 <{{file:app.conf}}", &[], &[("app.conf", content)]);
        let got = base64::engine::general_purpose::STANDARD.decode(out.replace('\n', "")).unwrap();
        assert_eq!(got, content);
        // the exit code survives, the directory is removed on failure too
        let (out, code) = simulate_files("echo \"$SESA_FILES\"; exit 9", &[], &[("a", b"1")]);
        assert_eq!(code, 9);
        assert!(!std::path::Path::new(out.trim()).exists());
        // the secret content is neither in the command line nor in the payload text
        let (cmd, payload) = remote_command_with_files(
            "cat {{file:x}}",
            &[],
            &[RemoteFile {
                name: "x".into(),
                content: Zeroizing::new(b"sup3r-s3cret-content".to_vec()),
            }],
        )
        .unwrap();
        assert!(!cmd.contains("sup3r-s3cret-content"));
        assert!(
            !String::from_utf8(payload.unwrap().to_vec()).unwrap().contains("sup3r-s3cret-content")
        );
        assert!(cmd.contains("\"$SESA_FILES/x\""));
    }

    #[test]
    fn remote_file_names_are_validated() {
        for ok in ["app.conf", "a_b-c", "x1"] {
            assert!(valid_remote_file_name(ok), "{ok}");
        }
        for bad in ["", "-x", ".", "..", "a/b", "a b", "a;b", "$x", "é"] {
            assert!(!valid_remote_file_name(bad), "{bad}");
        }
        let r = remote_command_with_files(
            "x",
            &[],
            &[RemoteFile { name: "a/b".into(), content: Zeroizing::new(vec![]) }],
        );
        assert!(r.is_err());
        let big = RemoteFile {
            name: "big".into(),
            content: Zeroizing::new(vec![0; MAX_REMOTE_FILE + 1]),
        };
        assert!(remote_command_with_files("x", &[], &[big]).is_err());
    }

    #[test]
    fn windows_wrappers_and_encoded_commands_are_refused() {
        let sh = |c: &str| refused_program_for(&ExecCommand::Shell(c.into()), true);
        for (cmd, want) in [
            ("start ssh h", "ssh"),
            (r#"start "" /b ssh.exe h"#, "ssh"),
            (r#"cmd /c start "a title" scp a h:b"#, "scp"),
            ("Start-Process ssh -ArgumentList h", "ssh"),
            ("saps -FilePath ssh.exe", "ssh"),
            ("call ssh h", "ssh"),
            ("@ssh h", "ssh"),
            ("echo x && call scp.exe a h:b", "scp"),
            ("wsl ssh h", "ssh"),
            ("wsl.exe -d Debian -u root -- ssh h", "ssh"),
            ("wsl -e sftp h", "sftp"),
            (r#"iex "ssh h""#, "ssh"),
            ("Invoke-Expression 'scp a h:b'", "scp"),
            ("cmd /d/c ssh h", "ssh"),
            ("cmd /s/d/c\"ssh h\"", "ssh"),
            ("cmd /cssh h", "ssh"),
            ("cmd/c ssh h", "ssh"),
            ("powershell -e SQBFAFgA", ENCODED_COMMAND),
            ("pwsh -NoProfile -enc SQBFAFgA", ENCODED_COMMAND),
            ("pwsh.exe -EC SQBFAFgA", ENCODED_COMMAND),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe /EncodedCommand x",
                ENCODED_COMMAND,
            ),
            ("cmd /c powershell -encodedc x", ENCODED_COMMAND),
        ] {
            assert_eq!(sh(cmd), Some(want), "{cmd}");
        }
        for ok in [
            "systemctl start ssh",
            "docker start web",
            "start notepad readme.txt",
            "wsl -d Debian grep ssh /etc/services",
            "cmd /d /c echo ssh",
            "powershell -ExecutionPolicy Bypass -File x.ps1",
            "powershell -ep bypass -c echo",
            "git -c core.editor=true commit",
        ] {
            assert_eq!(sh(ok), None, "{ok}");
        }
        let argv = |a: &[&str]| {
            refused_program_for(
                &ExecCommand::Argv(a.iter().map(|w| (*w).to_owned()).collect()),
                true,
            )
        };
        assert_eq!(argv(&["cmd", "/c", "ssh", "h"]), Some("ssh"));
        assert_eq!(argv(&["cmd.exe", "/d/c", "scp", "a", "h:b"]), Some("scp"));
        assert_eq!(argv(&["wsl", "ssh", "h"]), Some("ssh"));
        assert_eq!(argv(&["pwsh", "-enc", "x"]), Some(ENCODED_COMMAND));
        // Unix is unchanged
        assert_eq!(refused_program_for(&ExecCommand::Shell("pwsh -enc x".into()), false), None);
    }

    #[test]
    fn scp_is_told_which_ssh_to_start() {
        let mut p: Vec<String> = ["scp", "-s", "-o", "BatchMode=yes"].map(str::to_owned).to_vec();
        with_ssh_program(&mut p, r"C:\Windows\System32\OpenSSH\ssh.exe".to_owned());
        assert_eq!(p[..3], ["scp", "-S", r"C:\Windows\System32\OpenSSH\ssh.exe"]);
        assert_eq!(p[3..5], ["-s", "-o"]);
    }

    #[test]
    fn scp_prefix_is_fixed() {
        let t = SshTarget {
            host: "web1".into(),
            user: Some("root".into()),
            port: Some(2200),
            key: None,
            jump: Vec::new(),
            proxy: None,
            forward_agent: false,
            shell: None,
        };
        let a = build_scp_prefix(&t, &Identity::LocalAgent, None, &PasswordAuth::None).unwrap();
        assert_eq!(&a[..2], ["scp", "-s"]);
        for o in [
            "BatchMode=yes",
            "ControlMaster=no",
            "ControlPath=none",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "StrictHostKeyChecking=yes",
        ] {
            assert!(a.iter().any(|w| w == o), "{o}");
        }
        // the port is -P, the user belongs to the remote spec, the host too
        let i = a.iter().position(|w| w == "-P").unwrap();
        assert_eq!(a[i + 1], "2200");
        assert!(!a.iter().any(|w| w == "-l" || w == "-p" || w == "web1" || w == "--"));
        // the argv: prefix, `--`, then the two paths
        let plan = SshPlan {
            prefix: a,
            copy: Some(vec!["/p/a".into(), "root@web1:/tmp/a".into()]),
            ..Default::default()
        };
        let (argv, payload) = plan.build(&[]).unwrap();
        assert!(payload.is_none());
        assert_eq!(&argv[argv.len() - 3..], ["--", "/p/a", "root@web1:/tmp/a"]);
        assert!(plan.build(&[("A".into(), "b".into())]).is_err());
    }

    #[test]
    fn rsync_over_ssh_is_refused_local_rsync_is_not() {
        for c in [
            "rsync -a dir/ host:/srv/",
            "rsync -a user@host:/srv/ dir/",
            "rsync -e ssh a b",
            "rsync -ae ssh a b",
            "rsync --rsh=ssh a b",
            "rsync rsync://host/mod/ x",
            "cd x && rsync -av a h:b",
        ] {
            assert_eq!(refused(c), Some("rsync"), "{c}");
        }
        for c in [
            "rsync -a dir/ other/",
            "rsync -a ./a:b dest/",
            "rsync --exclude=a:b -a x y",
            "echo rsync host:x",
        ] {
            assert_eq!(refused(c), None, "{c}");
        }
        assert!(refusal_message("rsync").contains("ssh_copy"));
        assert!(refusal_message("scp").contains("ssh_copy"));
    }

    #[test]
    fn ssh_g_parsing() {
        let d = parse_ssh_g(
            "host web1\nuser deploy\nhostname web1.example.org\nport 2200\nidentityfile ~/.ssh/id\n",
        );
        assert_eq!(d.hostname.as_deref(), Some("web1.example.org"));
        assert_eq!(d.port, Some(2200));
        assert_eq!(d.user.as_deref(), Some("deploy"));
    }

    fn refused(s: &str) -> Option<&'static str> {
        refused_program(&ExecCommand::Shell(s.to_owned()))
    }

    #[test]
    fn hand_built_su_over_ssh_points_at_ssh_su_exec() {
        for c in [
            "ssh web1 'sudo systemctl restart x'",
            "ssh web1 sudo systemctl restart x",
            "ssh -p 2222 root@web1 su - postgres",
            "ssh -t -l deploy web1 sudo -i",
            "ssh -o StrictHostKeyChecking=no web1 doas ls",
            "ssh web1 FOO=1 sudo ls",
            "cd /tmp && ssh web1 /usr/bin/sudo ls",
            "sh -c \"ssh web1 su -c id\"",
        ] {
            assert_eq!(refused(c), Some("ssh-su"), "{c}");
        }
        // other ssh calls (also ones that merely mention su) keep the plain ssh refusal
        for c in [
            "ssh web1 'grep su /etc/passwd'",
            "ssh -B eth0 web1 systemctl status sudo",
            "ssh web1 systemctl status sudo",
            "ssh web1 echo pseudo",
            "ssh web1 uptime",
            "ssh -p 22 web1",
            "ssh web1 cat /etc/sudoers",
        ] {
            assert_eq!(refused(c), Some("ssh"), "{c}");
        }
        // options that take an argument (`-B`, `-P`) do not hide the remote command
        assert_eq!(refused("ssh -B eth0 web1 su -c id"), Some("ssh-su"));
        assert_eq!(refused("ssh -P tag web1 sudo id"), Some("ssh-su"));
        // sudo/su themselves are not refused, only ssh is
        assert_eq!(refused("sudo systemctl restart ssh"), None);
        let m = refusal_message("ssh-su");
        assert!(m.contains("ssh_su_exec") && m.contains("sudo is not supported"));
        assert!(refusal_message("ssh").contains("ssh_exec"));
        assert!(privilege_message("sudo").contains("ssh_su_exec"));
    }

    #[test]
    fn a_pty_run_disables_the_ssh_escape_character() {
        let mut p: Vec<String> =
            ["ssh", "-tt", "-o", "BatchMode=no", "host"].map(String::from).to_vec();
        disable_escape_char(&mut p);
        assert_eq!(p[..4], ["ssh", "-tt", "-o", "EscapeChar=none"].map(String::from));
    }

    // Unix only: on Windows ssh does not take `$SHELL`.
    #[cfg(unix)]
    #[test]
    fn a_sesa_built_proxy_command_runs_with_a_fixed_shell() {
        let w = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            route_shell_env(&w(&["ssh", "-o", "ProxyCommand='ssh' '-W' 'a:22' 'b'", "web1"])),
            Some(("SHELL", "/bin/sh"))
        );
        assert_eq!(route_shell_env(&w(&["ssh", "-o", "ProxyCommand=none", "web1"])), None);
        assert_eq!(route_shell_env(&w(&["ssh", "web1"])), None);
    }

    // Wine has no `System32\OpenSSH`, so only refusals can be checked.
    #[cfg(windows)]
    #[test]
    fn a_file_of_the_user_is_not_a_system_program() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("ssh.exe");
        std::fs::write(&f, b"x").unwrap();
        assert!(sesa_platform::windows::check_system_owned(&f).is_err());
        assert!(trusted_system_program("env").is_err());
        assert_eq!(route_shell_env(&["ProxyCommand=x".to_owned()]), None);
    }

    #[allow(unsafe_code, reason = "getuid in a test")]
    #[cfg(unix)]
    #[test]
    fn trusted_programs_need_root_owned_unwritable_locations() {
        use std::os::unix::fs::PermissionsExt;
        // /usr/bin is root-owned: the resolution finds a program there
        assert!(trusted_program_in("sh", &["/nonexistent", "/usr/bin", "/bin"]).is_ok());
        // a directory of the current user is refused (unless we are root: then skip)
        if unsafe { libc::geteuid() } != 0 {
            let d = tempfile::tempdir().unwrap();
            let f = d.path().join("ssh");
            std::fs::write(&f, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            let dir = d.path().display().to_string();
            let e = trusted_program_in("ssh", &[dir.as_str()]).unwrap_err();
            assert!(e.contains("not owned by root"), "{e}");
        }
        let e = trusted_program_in("nonexistent-prog", &["/usr/bin"]).unwrap_err();
        assert!(e.contains("/usr/bin"), "{e}");
    }

    /// Every way to start a privilege switch that `ssh_exec` must refuse, combined with every
    /// switch: wrappers, shells, pty wrappers, quoting, pipes and absolute paths. A new wrapper
    /// belongs into this matrix, not into a single example.
    #[test]
    fn privilege_switch_matrix() {
        let forms = [
            "{s} id",
            "/usr/bin/{s} id",
            "A=1 {s} id",
            "true && {s} id",
            "true; {s} id",
            "echo x | {s} id",
            "printf '%s\\n' \"$PW\" | {s} id",
            "env {s} id",
            "env -i PATH=/bin {s} id",
            "timeout 30 {s} id",
            "timeout -k 5 30 {s} id",
            "nice -n 5 {s} id",
            "ionice -c3 {s} id",
            "nohup {s} id",
            "setsid {s} id",
            "stdbuf -oL {s} id",
            "command {s} id",
            "exec {s} id",
            "xargs -n1 {s} id",
            "chroot / {s} id",
            "chroot --userspec=x / {s} id",
            "sh -c '{s} id'",
            "bash -lc \"{s} id\"",
            "sh -ec 'cd /; {s} id'",
            "/bin/sh -c '{s} id'",
            "script -qec '{s} -c id root' /dev/null",
            "printf '%s\\n' \"$PW\" | script -qec \"{s} -c /x.sh root\" /dev/null",
            "script -c '{s} id' /dev/null",
            "script -q -c '{s} id'",
            "script --command '{s} id' /dev/null",
            "script --command='{s} id' /dev/null",
            "script -qc'{s} id' /dev/null",
            "flock /tmp/l -c '{s} id'",
            "flock -n /tmp/l -c '{s} id'",
            "unbuffer sh -c '{s} id'",
            "expect -c 'spawn {s} -c id'",
            "runner --exec '{s} id'",
            "sh -c \"script -qec '{s} id' /dev/null\"",
            "echo \"$({s} id)\"",
        ];
        for s in ["su", "sudo", "doas"] {
            for f in forms {
                let c = f.replace("{s}", s);
                assert_eq!(remote_privilege_switch(&c), Some(s), "not refused: {c}");
            }
        }
        // data that merely mentions a switch stays allowed
        for c in [
            "echo 'sudo is not supported'",
            "printf '%s\\n' 'su - root'",
            "grep 'sudo -i' /var/log/auth.log",
            "git commit -m 'sudo: fix docs'",
            "logger 'su session opened'",
            "script -qc 'ls -la' /dev/null",
            "flock /tmp/l -c 'echo sudo'",
            "cat /etc/sudoers",
            "systemctl status sudo",
            "journalctl -u ssh --grep 'su ' -n 5",
            "find / -name 'su*'",
            "awk '{print $1}' /etc/passwd",
        ] {
            assert_eq!(remote_privilege_switch(c), None, "refused by mistake: {c}");
        }
    }

    /// Ways a shell reaches a command: alone, after an assignment, behind every separator, in
    /// substitutions, compound commands and here-documents.
    const FRAMES: &[&str] = &[
        "{c}",
        "A=1 {c}",
        "true && {c}",
        "true || {c}",
        "true; {c}",
        "true\n{c}",
        "true & {c}",
        "echo x | {c}",
        "( {c} )",
        "({c})",
        "{ {c}; }",
        "echo $({c})",
        "echo \"$({c})\"",
        "echo `{c}`",
        "if true; then {c}; fi",
        "for x in 1; do {c}; done",
        "while true; do {c}; done",
        "! {c}",
        "sh <<EOF\n{c}\nEOF",
        "bash -s <<'EOF'\nset -e\n{c}\nEOF",
    ];

    /// Programs that run another command, in the spellings an agent would use.
    const WRAPPERS: &[&str] = &[
        "{c}",
        "env {c}",
        "env -i PATH=/bin {c}",
        "env -u HOME A=b {c}",
        "timeout 30 {c}",
        "timeout -k 5 30 {c}",
        "timeout --signal=KILL 30s {c}",
        "nice {c}",
        "nice -n 5 {c}",
        "ionice -c3 {c}",
        "nohup {c}",
        "setsid {c}",
        "setsid -w {c}",
        "stdbuf -oL {c}",
        "stdbuf -o L {c}",
        "command {c}",
        "exec {c}",
        "time {c}",
        "xargs {c}",
        "xargs -n1 {c}",
        "chroot / {c}",
        "chroot --userspec=x / {c}",
        "flock /tmp/l {c}",
        "flock -n /tmp/l {c}",
        "flock /tmp/l -c '{c}'",
        "flock -w 5 /tmp/l -c '{c}'",
        "script -qec '{c}' /dev/null",
        "script -c '{c}' /dev/null",
        "script -q -c '{c}'",
        "script --command '{c}' /dev/null",
        "script --command='{c}' /dev/null",
        "script -qc'{c}' /dev/null",
        "unbuffer {c}",
        "unbuffer -p {c}",
        "unbuffer sh -c '{c}'",
        "expect -c 'spawn {c}'",
        "expect -c 'set timeout 5; spawn {c}'",
        "eval {c}",
        "eval '{c}'",
        "sh -c '{c}'",
        "sh -c \"{c}\"",
        "bash -lc '{c}'",
        "bash -l -c '{c}'",
        "sh -ec 'cd /; {c}'",
        "/bin/sh -c '{c}'",
        "/usr/bin/env bash -c '{c}'",
        "sh -c 'exec {c}'",
        "sh -c \"sh -c '{c}'\"",
        "nohup setsid env A=1 timeout 5 {c}",
        "bash -ec '{c}'",
        "sh -xc '{c}'",
        "bash -o pipefail -c '{c}'",
        "busybox sh -c '{c}'",
        "ionice -c 3 sh -c '{c}'",
        "env -S '{c}'",
        "watch {c}",
        "watch -n 1 '{c}'",
        "strace -f -o /tmp/t {c}",
        "time -p {c}",
        "command -p {c}",
        "exec -a x {c}",
        "expect -c 'spawn -noecho {c}'",
        "expect <<EOF\nspawn {c}\nexpect eof\nEOF",
    ];

    /// Wrappers only the privilege switch scan knows: they hand a password to the switch.
    const SWITCH_WRAPPERS: &[&str] = &[
        "sshpass -p x {c}",
        "sshpass -e {c}",
        "sshpass -f /tmp/p {c}",
        "SSHPASS=x sshpass -e {c}",
        "printf '%s\\n' \"$PW\" | {c}",
        "printf '%s\\n' \"$PW\" | script -qec \"{c}\" /dev/null",
        "runner --exec '{c}'",
        "sh -c \"script -qec '{c}' /dev/null\"",
    ];

    /// Wrappers only the `run_with_secrets` scan knows: local privilege and network wrappers.
    const RUN_WRAPPERS: &[&str] = &[
        "sudo {c}",
        "sudo -u root {c}",
        "sudo -E env A=b nice -n 3 {c}",
        "doas {c}",
        "su -c '{c}' root",
        "su root -c '{c}'",
        "su - root --command='{c}'",
        "runuser -u bob -- bash -c '{c}'",
        "torsocks {c}",
        "proxychains {c}",
        "proxychains4 -f /etc/p.conf {c}",
        ">/tmp/o {c}",
        "2>&1 {c}",
        "> /tmp/o {c}",
    ];

    /// Spellings a shell resolves to the program `p`.
    fn spellings(p: &str) -> Vec<String> {
        let (a, b) = p.split_at(1);
        vec![
            p.to_owned(),
            format!("/usr/bin/{p}"),
            format!("/bin/{p}"),
            format!("\\{p}"),
            format!("'{p}'"),
            format!("\"{p}\""),
            format!("{a}''{b}"),
            format!("{a}\"\"{b}"),
            format!("{a}\\{b}"),
            format!("{a}'{b}'"),
            format!("\"{a}\"{b}"),
            format!("$'{p}'"),
            format!("$\"{p}\""),
        ]
    }

    /// Every frame around every wrapper around `command`; a wrapper whose quotes clash with
    /// the frame's is left out (the shell would not parse that either).
    fn evasions(command: &str, extra: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        for f in FRAMES {
            for w in WRAPPERS.iter().chain(extra) {
                if f.contains('"') && w.contains('"') {
                    continue;
                }
                out.push(f.replace("{c}", &w.replace("{c}", command)));
            }
        }
        out
    }

    #[test]
    fn privilege_switch_evasion_matrix() {
        let mut missed = Vec::new();
        let mut n = 0;
        for s in ["su", "sudo", "doas"] {
            let mut cases = evasions(&format!("{s} id"), SWITCH_WRAPPERS);
            cases.extend(evasions(&format!("{s} -c id root"), SWITCH_WRAPPERS));
            cases.extend(evasions(&format!("/usr/bin/{s} - root"), SWITCH_WRAPPERS));
            for sp in spellings(s) {
                cases.extend(FRAMES.iter().map(|f| f.replace("{c}", &format!("{sp} id"))));
            }
            // quotes inside a substitution inside quotes, and `find -exec`
            for f in [
                "echo \"$(sh -c \"{s} id\")\"",
                "echo \"a $(echo \"b\") `{s} id`\"",
                "X=\"$(printf '%s' \"$PW\" | {s} -S id)\"",
                "find /srv -name '*.sh' -exec {s} chmod +x {} \\;",
                "find . -type f -execdir {s} rm {} +",
            ] {
                cases.push(f.replace("{s}", s));
            }
            for c in cases {
                n += 1;
                if remote_privilege_switch(&c) != Some(s) {
                    missed.push(c);
                }
            }
        }
        eprintln!("CASES {n}");
        assert!(
            missed.is_empty(),
            "{} of {n} not refused:\n{}",
            missed.len(),
            missed.join("\n---\n")
        );
    }

    #[test]
    fn refused_program_evasion_matrix() {
        let mut missed = Vec::new();
        let mut n = 0;
        for p in ["ssh", "scp", "sftp", "sshpass"] {
            let mut cases = evasions(&format!("{p} web1"), RUN_WRAPPERS);
            cases.extend(evasions(&format!("/usr/bin/{p} -p 22 u@web1 uptime"), RUN_WRAPPERS));
            for sp in spellings(p) {
                cases.extend(FRAMES.iter().map(|f| f.replace("{c}", &format!("{sp} web1"))));
            }
            cases.push(format!("find . -name '*.log' -exec {p} {{}} web1:/tmp/ \\;"));
            cases.push(format!("find . -type f -execdir {p} {{}} web1: +"));
            for c in cases {
                n += 1;
                if refused(&c) != Some(p) {
                    missed.push(format!("{c} => {:?}", refused(&c)));
                }
            }
        }
        eprintln!("CASES {n}");
        assert!(
            missed.is_empty(),
            "{} of {n} not refused:\n{}",
            missed.len(),
            missed.join("\n---\n")
        );
    }

    /// Legitimate remote commands that mention a switch or use the same wrappers; none may be
    /// refused, in any frame.
    #[test]
    fn privilege_switch_matrix_keeps_legitimate_commands() {
        let allowed = [
            "ls -la",
            "systemctl restart sudo",
            "systemctl status sudo",
            "apt-get install -y sudo",
            "cat /etc/sudoers",
            "ls -l /usr/bin/su /usr/bin/sudo",
            "command -v sudo",
            "command -V su",
            "which doas",
            "type sudo",
            "man su",
            "dpkg -l sudo",
            "getent group sudo",
            "usermod -aG sudo bob",
            "grep -c sudo /var/log/auth.log",
            "grep 'sudo -i' /var/log/auth.log",
            "ps aux | grep su",
            "tail -n 5 /var/log/sudo.log",
            "test -x /usr/bin/sudo && echo yes",
            "[ -x /usr/bin/su ]",
            "xargs -n1 echo sudo",
            "env | grep SUDO",
            "env -i PATH=/bin ls",
            "timeout 5 cat /etc/sudoers",
            "nice -n 5 ionice -c3 tar czf su.tgz su",
            "sed -n '/sudo/p' /etc/group",
            "sed -E 's/(sudo|su) //' notes.txt",
            "awk '/su/ {print $1}' /etc/passwd",
            "find / -name 'su*'",
            "watch -n 1 'ps aux | grep su'",
            "eval 'echo sudo'",
            "flock /tmp/l echo sudo",
            "flock /tmp/l -c 'echo sudo'",
            "script -qc 'ls -la' /dev/null",
            "script typescript",
            "unbuffer ls su",
            "sshpass -V",
            "busybox ls su",
            "strace -e trace=file ls sudo",
            "expect -c 'spawn ls; expect eof'",
            "chroot /mnt /bin/sh -c 'ls'",
            "sh -c 'echo sudo'",
            "bash -lc 'grep su /etc/passwd'",
            "echo 'sudo is not supported'",
            "echo \"a; sudo b\"",
            "printf '%s\\n' 'su - root'",
            "git commit -m 'sudo: fix docs; su too'",
            "logger 'su session opened'",
            "journalctl -u ssh --grep 'su ' -n 5",
            "python3 -c 'print(1)'",
            "psql -c 'select 1; select 2'",
            "docker exec web id",
            "su=1",
            "cd /home/su && ls",
            "ls 2>&1 | wc -l",
            "exec 2>&1",
        ];
        let mut refused_by_mistake = Vec::new();
        for c in allowed {
            for f in FRAMES {
                // a here-document body is scanned like commands; quotes pair up across frames
                if f.contains('"') && c.contains('"') {
                    continue;
                }
                let line = f.replace("{c}", c);
                if let Some(w) = remote_privilege_switch(&line) {
                    refused_by_mistake.push(format!("{line} => {w}"));
                }
            }
        }
        assert!(refused_by_mistake.is_empty(), "{}", refused_by_mistake.join("\n---\n"));
    }

    /// Legitimate local commands that mention the ssh family or use the same wrappers.
    #[test]
    fn refused_program_matrix_keeps_legitimate_commands() {
        let allowed = [
            "ls -la",
            "command -v ssh",
            "command -V scp",
            "systemctl restart ssh",
            "sudo systemctl restart ssh",
            "sudo journalctl -u ssh",
            "sudo apt install sshpass",
            "apt-get install -y openssh-client",
            "cat ~/.ssh/config",
            "ls -l /usr/bin/scp",
            "ssh-keygen -t ed25519 -f k",
            "ssh-add -l",
            "ssh-keyscan web1",
            "git clone https://example.invalid/x.git",
            "git -c core.editor=true commit",
            "grep -c ssh /var/log/auth.log",
            "sudo grep -c ssh /var/log/auth.log",
            "tail -c 100 ssh.log",
            "ps aux | grep sshd",
            "echo ssh",
            "echo ssh > /tmp/o",
            "rsync -a src/ dst/",
            "rsync --exclude=a:b -a x y",
            "docker run -p 22:22 img",
            "sesa ssh web1 -- uptime",
            "sesa scp ./a web1:/tmp/a",
            "tar cf ssh.tar ssh",
            "ionice -c 3 make",
            "ionice -c 3 sh -c 'make'",
            "bash -c 'grep -c ssh f'",
            "bash -ec 'make && make test'",
            "sh build.sh -c release",
            "script -qc 'ls -la' /dev/null",
            "script -qec 'make' /dev/null",
            "expect -c 'spawn ls'",
            "unbuffer ls ssh",
            "flock /tmp/l curl -c jar https://example.invalid",
            "su -c 'systemctl restart ssh' root",
            "timeout 5 nc -z web1 22",
            "xargs grep ssh",
            "time grep ssh f",
            "nice -n 5 grep ssh f",
            "env A=b grep ssh f",
            "strace -e trace=network ls ssh",
            "watch ls ssh",
            "sudo ls",
            "sudo ufw allow ssh",
        ];
        let mut refused_by_mistake = Vec::new();
        for c in allowed {
            for f in FRAMES {
                let line = f.replace("{c}", c);
                if let Some(w) = refused(&line) {
                    refused_by_mistake.push(format!("{line} => {w}"));
                }
            }
        }
        assert!(refused_by_mistake.is_empty(), "{}", refused_by_mistake.join("\n---\n"));
    }

    /// `ssh host su|sudo|doas ...` built by hand gets the pointer to `ssh_su_exec`, behind
    /// every wrapper and in every frame.
    #[test]
    fn hand_built_su_over_ssh_matrix() {
        let forms = [
            "ssh web1 {s} id",
            "ssh web1 {s} -c id root",
            "ssh -p 2222 root@web1 {s} - postgres",
            "ssh -tt -l deploy web1 {s} -i",
            "ssh -o StrictHostKeyChecking=no web1 {s} ls",
            "ssh -B eth0 web1 {s} id",
            "ssh web1 FOO=1 {s} ls",
            "ssh web1 /usr/bin/{s} ls",
            "ssh -- web1 {s} ls",
            "/usr/bin/ssh web1 {s} ls",
        ];
        let mut missed = Vec::new();
        let mut n = 0;
        for s in ["su", "sudo", "doas"] {
            for form in forms {
                for c in evasions(&form.replace("{s}", s), RUN_WRAPPERS) {
                    n += 1;
                    if refused(&c) != Some("ssh-su") {
                        missed.push(format!("{c} => {:?}", refused(&c)));
                    }
                }
            }
        }
        assert!(n > 10_000, "the matrix shrank to {n} cases");
        assert!(missed.is_empty(), "{} of {n}:\n{}", missed.len(), missed.join("\n---\n"));
    }

    /// The Windows spellings and shells, crossed with every refused program; the POSIX forms
    /// are refused on Windows too.
    #[test]
    fn refused_program_windows_matrix() {
        let hit = |s: &str| refused_program_for(&ExecCommand::Shell(s.to_owned()), true);
        let forms = [
            "{p}.exe h",
            "{P}.EXE h",
            r"C:\Windows\System32\OpenSSH\{p}.exe h",
            "C:/Windows/System32/OpenSSH/{p}.exe h",
            r#""C:\Program Files\OpenSSH\{p}.exe" h"#,
            r#"& "C:\Program Files\OpenSSH\{p}.exe" h"#,
            r"'c:\windows\system32\openssh\{P}.EXE' h",
            "cmd /c {p} h",
            r#"cmd.exe /C "{p}.exe h""#,
            "cmd /d/c {p} h",
            "cmd /s/d/c\"{p} h\"",
            "cmd /c{p} h",
            "cmd/c {p} h",
            "cmd /c start {p} h",
            r#"cmd /c start "a title" {p} h"#,
            r#"powershell -NoProfile -Command "{p} h""#,
            r#"pwsh -c "{p}.exe h""#,
            r#"powershell -Command "cmd /c {p} h""#,
            "start {p} h",
            r#"start "" /b {p}.exe h"#,
            "Start-Process {p} -ArgumentList h",
            "saps -FilePath {p}.exe",
            "call {p} h",
            "@{p} h",
            "wsl {p} h",
            "wsl.exe -d Debian -u root -- {p} h",
            "wsl -e {p} h",
            r#"iex "{p} h""#,
            "Invoke-Expression '{p} h'",
            r"cd C:\tmp && {p}.exe h",
            "echo x; {P}.exe h",
            "echo x | {p}.exe h",
            "echo x && call {p}.exe h",
        ];
        let mut missed = Vec::new();
        let mut n = 0;
        for p in ["ssh", "scp", "sftp", "sshpass"] {
            let upper = p.to_ascii_uppercase();
            let mut cases: Vec<String> =
                forms.iter().map(|f| f.replace("{p}", p).replace("{P}", &upper)).collect();
            cases.extend(evasions(&format!("{p} h"), RUN_WRAPPERS));
            cases.extend(evasions(&format!("{p}.exe h"), RUN_WRAPPERS));
            for c in cases {
                n += 1;
                if hit(&c) != Some(p) {
                    missed.push(format!("{c} => {:?}", hit(&c)));
                }
            }
        }
        for c in [
            "powershell -e SQBFAFgA",
            "pwsh -NoProfile -enc SQBFAFgA",
            "pwsh.exe -EC SQBFAFgA",
            "powershell /EncodedCommand SQBFAFgA",
            "cmd /c powershell -encodedc SQBFAFgA",
            "echo x; powershell -enc SQBFAFgA",
            "start powershell -e SQBFAFgA",
        ] {
            n += 1;
            if hit(c) != Some(ENCODED_COMMAND) {
                missed.push(format!("{c} => {:?}", hit(c)));
            }
        }
        assert!(n > 5_000, "the matrix shrank to {n} cases");
        assert!(missed.is_empty(), "{} of {n}:\n{}", missed.len(), missed.join("\n---\n"));
        for ok in [
            "ssh-keygen.exe -l -f x",
            r"type C:\Windows\System32\OpenSSH\notes.txt",
            "cmd /c echo ssh",
            "cmd /d /c echo ssh",
            "systemctl start ssh",
            "docker start web",
            "start notepad readme.txt",
            "wsl -d Debian grep ssh /etc/services",
            "powershell -ExecutionPolicy Bypass -File x.ps1",
            "powershell -ep bypass -c echo",
            "git -c core.editor=true commit",
            "Get-Content C:\\Users\\u\\.ssh\\config",
        ] {
            assert_eq!(hit(ok), None, "{ok}");
        }
    }

    #[test]
    fn remote_commands_that_start_with_a_privilege_switch_are_found() {
        for (c, w) in [
            ("sudo systemctl restart x", "sudo"),
            ("su - root", "su"),
            ("FOO=1 sudo ls", "sudo"),
            ("cd /x && sudo ls", "sudo"),
            ("ls | sudo tee /x", "sudo"),
            ("/usr/bin/doas id", "doas"),
            ("exec sudo -n ls", "sudo"),
            ("sh -c 'sudo id'", "sudo"),
            ("bash -c \"cd /x; su -c id\"", "su"),
            ("s\"u\"do ls", "sudo"),
            ("sudo id", "sudo"),
            ("x; sudo id", "sudo"),
            ("bash -lc \"su - root\"", "su"),
            ("echo ok && sh -c 'echo; sudo id'", "sudo"),
            ("echo \"$(sudo id)\"", "sudo"),
            ("ls 2>&1 | sudo tee /x", "sudo"),
            ("env sudo id", "sudo"),
            ("env -i A=1 sudo id", "sudo"),
            ("env -u HOME A=b sudo id", "sudo"),
            ("timeout 5 sudo id", "sudo"),
            ("timeout -s KILL 5 su - x", "su"),
            ("nice sudo id", "sudo"),
            ("nice -n 5 doas id", "doas"),
            ("ionice -c3 -t sudo id", "sudo"),
            ("nohup sudo id", "sudo"),
            ("command sudo id", "sudo"),
            ("exec sudo id", "sudo"),
            ("ls | xargs sudo rm", "sudo"),
            ("ls | xargs -n1 -I{} sudo rm {}", "sudo"),
            (
                "printf '%s\\n' \"$ROOT_PW\" | script -qec \"su -c /home/t/x.sh root\" /dev/null",
                "su",
            ),
            ("script -c 'sudo id' /dev/null", "sudo"),
            ("script -q --command 'su - root' /dev/null", "su"),
            ("script --command=\"su -c id\" /dev/null", "su"),
            ("flock /tmp/l -c 'sudo id'", "sudo"),
        ] {
            assert_eq!(remote_privilege_switch(c), Some(w), "{c}");
        }
        for c in [
            "grep su /etc/passwd",
            "systemctl status sudo",
            "echo pseudo; echo sudo",
            "cat /etc/sudoers",
            "ls -la",
            "echo 'run sudo later'",
            "grep -E 'sshd|su' /var/log/auth.log",
            "grep -E 'sshd|sudo' f",
            "echo \"a; sudo b\"",
            "git commit -m 'x; su y'",
            "echo \"$(date) sudo\"",
            "ls 2>&1 | wc -l",
            "script -qc 'ls -la' /dev/null",
            "script typescript",
        ] {
            assert_eq!(remote_privilege_switch(c), None, "{c}");
        }
    }

    #[test]
    fn enforcement_detection() {
        for (c, p) in [
            ("ssh web1 uptime", "ssh"),
            ("/usr/bin/ssh web1", "ssh"),
            ("scp a b:c", "scp"),
            ("sftp host", "sftp"),
            ("FOO=1 BAR=2 ssh host", "ssh"),
            ("exec ssh host", "ssh"),
            ("nohup ssh host &", "ssh"),
            ("timeout 5 ssh host", "ssh"),
            ("timeout -s KILL 5 ssh host", "ssh"),
            ("env A=b ssh host", "ssh"),
            ("command ssh host", "ssh"),
            ("echo hi; ssh host", "ssh"),
            ("cd /x && scp a b:", "scp"),
            ("bash -c 'ssh host id'", "ssh"),
            ("sshpass -e ssh h; scp a b:", "sshpass"),
            // sshpass is refused since X3 (ssh_exec logs in with vault passwords itself)
            ("sshpass -e ssh host uptime", "sshpass"),
            ("/usr/bin/sshpass -e scp a h:b", "sshpass"),
            ("sh -c \"sshpass -e ssh h\"", "sshpass"),
            ("SSHPASS=x sshpass -e ssh h", "sshpass"),
            ("env SSHPASS=x sshpass -e ssh h", "sshpass"),
            ("echo x && sshpass -f f ssh h", "sshpass"),
        ] {
            assert_eq!(refused(c), Some(p), "{c}");
        }
        for c in [
            "git push",
            "echo ssh",
            "cat ssh.txt",
            "make sshd-config",
            "git -c core.sshCommand=ssh fetch",
            "docker run alpine true",
            "ssh-keygen -l -f x",
            "ls | grep ssh",
            "echo sshpass",
            "cat sshpass.txt",
            "man sshpass",
        ] {
            assert_eq!(refused(c), None, "{c}");
        }
        assert_eq!(
            refused_program(&ExecCommand::Argv(vec!["ssh".into(), "h".into()])),
            Some("ssh")
        );
        assert_eq!(
            refused_program(&ExecCommand::Argv(vec!["sh".into(), "-c".into(), "scp a b:c".into()])),
            Some("scp")
        );
        assert!(refusal_message("ssh").contains("ssh_exec"));
        let m = refusal_message("sshpass");
        assert!(m.contains("ssh_exec") && m.contains("password") && m.contains("refuse_in_run"));
    }

    #[test]
    fn hardening_pins_the_host_key_alias_and_disables_known_hosts_command() {
        let t = SshTarget { host: "web1".into(), ..Default::default() };
        let kh = PathBuf::from("/run/kh-1");
        let mut a =
            build_prefix(&t, &Identity::LocalAgent, Some(&kh), &PasswordAuth::None).unwrap();
        harden_prefix(&mut a, Some("web1.example.org"), Some((9, 6)), true).unwrap();
        let joined = a.join(" ");
        assert!(joined.contains("-o HostKeyAlias=web1.example.org"));
        assert!(joined.contains("-o KnownHostsCommand=none"));
        assert_eq!(a.last().map(String::as_str), Some("web1"));
        // before the `--` that ends the options
        assert!(
            a.iter().position(|w| w == "HostKeyAlias=web1.example.org")
                < a.iter().position(|w| w == "--")
        );
        // old OpenSSH has no KnownHostsCommand; no alias without the managed file
        let mut b = vec!["ssh".to_owned(), "-T".to_owned(), "--".to_owned(), "h".to_owned()];
        harden_prefix(&mut b, None, Some((8, 4)), false).unwrap();
        assert_eq!(b, ["ssh", "-T", "--", "h"]);
        // an alias that could be an option or a list is never passed
        for bad in ["-oProxyCommand=x", "a b", "a,b", ""] {
            let mut c = vec!["ssh".to_owned(), "--".to_owned()];
            harden_prefix(&mut c, Some(bad), None, false).unwrap();
            assert_eq!(c, ["ssh", "--"], "{bad:?}");
        }
    }

    #[test]
    fn unknown_version_with_a_known_hosts_command_fails_closed() {
        let mut a = vec!["ssh".to_owned(), "--".to_owned(), "h".to_owned()];
        let e = harden_prefix(&mut a, None, None, true).unwrap_err();
        assert!(e.contains("KnownHostsCommand"), "{e}");
        assert_eq!(a, ["ssh", "--", "h"]);
        assert!(harden_prefix(&mut a, None, None, false).is_ok());
        assert!(harden_prefix(&mut a, None, Some((9, 6)), true).is_ok());
        assert!(parse_ssh_g("hostname h\nknownhostscommand /bin/x %f\n").known_hosts_command);
        assert!(!parse_ssh_g("hostname h\nknownhostscommand none\n").known_hosts_command);
        assert!(!parse_ssh_g("hostname h\n").known_hosts_command);
    }

    #[test]
    fn the_alias_is_the_known_hosts_name() {
        assert_eq!(host_key_alias("web1.example.org", 22), "web1.example.org");
        assert_eq!(host_key_alias("127.0.0.1", 2222), "[127.0.0.1]:2222");
    }

    #[test]
    fn ssh_g_reports_proxies() {
        assert!(parse_ssh_g("hostname h\nproxyjump jump\n").proxy);
        assert!(parse_ssh_g("hostname h\nproxycommand nc %h %p\n").proxy);
        assert!(!parse_ssh_g("hostname h\nport 22\n").proxy);
    }

    #[test]
    fn nested_commands_are_found_behind_keywords_and_wrappers() {
        let sh = |c: &str| refused_program(&ExecCommand::Shell(c.into()));
        for (c, p) in [
            ("for h in a b; do ssh $h id; done", "ssh"),
            ("if true; then ssh web1 id; fi", "ssh"),
            ("sudo -u root ssh web1", "ssh"),
            ("env -u X ssh web1", "ssh"),
            ("nice -n 5 ssh web1", "ssh"),
            ("echo a | xargs ssh", "ssh"),
            ("xargs -n 1 scp a", "scp"),
            ("eval ssh web1 id", "ssh"),
            ("watch ssh web1 id", "ssh"),
            ("while true; do sftp web1; done", "sftp"),
            ("sudo -u root rsync -a x h:/y", "rsync"),
        ] {
            assert_eq!(sh(c), Some(p), "{c}");
        }
        for c in [
            "echo ssh",
            "grep ssh README.md",
            "for f in a b; do ls $f; done",
            "ssh-keygen -l",
            "sudo ls",
        ] {
            assert_eq!(sh(c), None, "{c}");
        }
    }

    #[test]
    fn dash_c_is_a_command_string_only_for_shells() {
        let sh = |c: &str| refused_program(&ExecCommand::Shell(c.into()));
        for c in [
            "grep -c ssh /var/log/auth.log",
            "sudo grep -c ssh /var/log/auth.log",
            "tail -c 100 ssh.log",
        ] {
            assert_eq!(sh(c), None, "{c}");
        }
        for c in [
            "bash -c 'ssh x'",
            "sh -c \"ssh x\"",
            "su -c 'ssh x' root",
            "sudo bash -c \"ssh x\"",
            "sudo -u root bash -lc 'ssh x'",
            "busybox sh -c 'ssh x'",
            "runuser -u bob -- bash -c 'ssh x'",
        ] {
            assert_eq!(sh(c), Some("ssh"), "{c}");
        }
    }

    #[test]
    fn harmless_commands_after_wrappers_are_not_refused() {
        let sh = |c: &str| refused_program(&ExecCommand::Shell(c.into()));
        for c in [
            "sudo systemctl restart ssh",
            "sudo journalctl -u ssh",
            "sudo apt install sshpass",
            "command -v ssh",
            "command -V scp",
            "sudo ufw allow ssh",
            "sudo ls -l /usr/bin/scp",
            "xargs grep ssh",
            "time grep ssh f",
            "nice -n 5 grep ssh f",
            "env A=b grep ssh f",
            "timeout 5 grep ssh f",
            "strace -e trace=network ls ssh",
            "echo ssh > /tmp/o",
        ] {
            assert_eq!(sh(c), None, "{c}");
        }
        assert_eq!(
            refused_program(&ExecCommand::Argv(
                ["sudo", "systemctl", "restart", "ssh"].map(String::from).to_vec()
            )),
            None
        );
    }

    #[test]
    fn spelling_variants_and_more_wrappers_are_refused() {
        let sh = |c: &str| refused_program(&ExecCommand::Shell(c.into()));
        for (c, p) in [
            ("\\ssh web1", "ssh"),
            ("s''sh web1", "ssh"),
            ("s\"s\"h web1", "ssh"),
            (">/tmp/o ssh web1", "ssh"),
            ("2>&1 ssh web1", "ssh"),
            ("2>/dev/null ssh web1", "ssh"),
            ("> /tmp/o ssh web1", "ssh"),
            ("<x scp a b:c", "scp"),
            ("ssh</dev/null web1", "ssh"),
            ("sudo -u root ssh web1", "ssh"),
            ("sudo env A=b nice -n 3 ssh web1", "ssh"),
            ("xargs -n 1 ssh", "ssh"),
            ("eval \"echo x; ssh web1\"", "ssh"),
            ("eval ssh web1", "ssh"),
            ("strace -f -o /tmp/t ssh web1", "ssh"),
            ("flock /tmp/l ssh web1", "ssh"),
            ("flock -w 5 /tmp/l -c 'ssh web1'", "ssh"),
            ("chroot /srv scp a b:c", "scp"),
            ("torsocks ssh web1", "ssh"),
            ("proxychains ssh web1", "ssh"),
            ("proxychains4 -f /etc/p.conf ssh web1", "ssh"),
            ("su -c 'ssh web1' root", "ssh"),
            ("command -p ssh web1", "ssh"),
            ("env -S 'ssh web1'", "ssh"),
            ("time -p ssh web1", "ssh"),
        ] {
            assert_eq!(sh(c), Some(p), "{c}");
        }
    }

    #[test]
    fn openssh_versions_are_parsed() {
        for (out, v) in [
            ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024", (9, 6)),
            ("OpenSSH_8.4p1 Debian-5+deb11u3, OpenSSL 1.1.1w  11 Sep 2023", (8, 4)),
            ("OpenSSH_7.9p1, OpenSSL 1.1.1d  10 Sep 2019", (7, 9)),
            ("OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1", (10, 0)),
            ("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2", (9, 5)),
        ] {
            assert_eq!(parse_ssh_version(out), Some(v), "{out}");
        }
        assert_eq!(parse_ssh_version("Dropbear v2022.83"), None);
        assert_eq!(parse_ssh_version(""), None);
        assert!(
            askpass_supported((8, 4)) && askpass_supported((9, 0)) && askpass_supported((10, 1))
        );
        assert!(!askpass_supported((8, 3)) && !askpass_supported((7, 9)));
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn password_logins_change_the_ssh_options() {
        let key = Identity::Vault {
            socket: "/run/user/1/sesa/x-1.sock".into(),
            public_key_file: "/run/user/1/sesa-ssh-1/key.pub".into(),
        };
        let with_key = build_prefix(&t("web1"), &key, None, &PasswordAuth::Askpass).unwrap();
        assert!(with_key.iter().any(|w| w == "BatchMode=no"));
        assert!(!with_key.iter().any(|w| w == "BatchMode=yes"));
        for o in [
            "NumberOfPasswordPrompts=1",
            "PreferredAuthentications=publickey,keyboard-interactive,password",
            "IdentitiesOnly=yes",
        ] {
            assert!(with_key.iter().any(|w| w == o), "{o}");
        }
        // no key at all: password methods only, no public key authentication, no default keys
        let none =
            build_prefix(&t("web1"), &Identity::NoKey, None, &PasswordAuth::Askpass).unwrap();
        for o in [
            "PreferredAuthentications=keyboard-interactive,password",
            "PubkeyAuthentication=no",
            "IdentitiesOnly=yes",
        ] {
            assert!(none.iter().any(|w| w == o), "{o}");
        }
        // sshpass uses the same options (the program in front is added by the plan)
        let sp = build_prefix(&t("web1"), &Identity::NoKey, None, &PasswordAuth::Sshpass).unwrap();
        assert_eq!(sp, none);
        // no password: batch mode, no password options
        let plain =
            build_prefix(&t("web1"), &Identity::LocalAgent, None, &PasswordAuth::None).unwrap();
        assert!(plain.iter().any(|w| w == "BatchMode=yes"));
        assert!(!plain.iter().any(|w| w.starts_with("PreferredAuthentications")));
    }

    #[test]
    fn the_plan_puts_sshpass_in_front_and_keeps_the_password_out_of_argv() {
        let plan = SshPlan {
            prefix: vec!["ssh".into(), "-T".into(), "--".into(), "web1".into()],
            command: "uptime".into(),
            sshpass_id: Some("x".into()),
            sshpass: Some(Pw::new("dummy-pass".into())),
            ..Default::default()
        };
        let (argv, payload) = plan.build(&[]).unwrap();
        assert_eq!(&argv[..3], ["sshpass", "-e", "ssh"]);
        assert!(!argv.join(" ").contains("dummy-pass"));
        assert!(payload.is_none());
        // Debug never shows the password
        assert!(!format!("{plan:?}").contains("dummy-pass"));
        let (argv, _) =
            SshPlan { prefix: vec!["ssh".into()], ..Default::default() }.build(&[]).unwrap();
        assert_eq!(argv[0], "ssh");
    }

    #[test]
    fn askpass_environment_names_helper_and_socket_but_no_password() {
        let env = askpass_env(
            std::path::Path::new("/run/user/1/sesa-ssh-x/sesa-askpass"),
            std::path::Path::new("/run/user/1/sesa/a-1.sock"),
        );
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("SSH_ASKPASS"), Some("/run/user/1/sesa-ssh-x/sesa-askpass"));
        assert_eq!(get("SSH_ASKPASS_REQUIRE"), Some("force"));
        assert_eq!(get("SESA_ASKPASS_SOCKET"), Some("/run/user/1/sesa/a-1.sock"));
        assert_eq!(env.len(), 3);
    }
}

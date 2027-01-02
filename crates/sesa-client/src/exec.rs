//! Runs a command with secrets injected into its environment, masks and limits its output and
//! enforces the grant's [`OutputMode`]. Shared by `sesa run` (streaming) and the MCP server
//! (captured). Secret values live only in the child's environment and the masker.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use sesa_core::ids::{GrantId, RequestId, SecretId};
use sesa_core::model::{AccessMode, OutputMode};
use sesa_core::secret::SecretTarget;
use sesa_ipc::proto::SecretStatus;
use sesa_ipc::proto::{AccessPart, GrantedPart};
use sesa_platform::stdio::{self, Streams};
use sesa_render::files::{FileDelivery, FileItem, FileMode, FileOptions};
use sesa_render::{RenderSpec, Rendered};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::masker::Masker;
use crate::shell::{self, Shell, ShellKind};
use crate::{AccessOutcome, AccessParams, Client, ENV_AGENT, ENV_TOKEN, ENV_TOKEN_FILE};

/// Environment variable set to `1` in the environment of every command started by `sesa run`
/// and the MCP server; a nested `sesa run` refuses to start when it is set.
pub const ENV_RUN_DEPTH: &str = "SESA_RUN_DEPTH";

/// Message of the refusal of a nested `sesa run`.
pub const NESTED_MSG: &str =
    "nested sesa run is not supported: pass several --grant/--item to one sesa run";

/// Default cap per captured stream.
pub const DEFAULT_MAX_OUTPUT: usize = 32 * 1024;

/// Command of a run.
#[derive(Debug, Clone)]
pub enum ExecCommand {
    /// Program and arguments, executed directly.
    Argv(Vec<String>),
    /// Executed as `sh -c <string>`.
    Shell(String),
}

impl ExecCommand {
    /// The command line as sent to the daemon (argv is shell-quoted and joined).
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Argv(a) => shell_join(a),
            Self::Shell(s) => s.clone(),
        }
    }
}

/// Quotes one word for a POSIX shell.
#[must_use]
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c)) {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Shell-quotes and joins the words.
#[must_use]
pub fn shell_join(argv: &[String]) -> String {
    argv.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ")
}

/// How the value is taken from the command's standard output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extract {
    /// The whole stdout (trailing newlines removed).
    Stdout,
    /// The first line of stdout.
    FirstLine,
    /// First capture group of the regex (the whole match without a group).
    Regex(String),
}

/// A secret whose value is the command's output (`capture`). The command's stdout is never
/// streamed; the value is stored through the daemon and masked from all output.
#[derive(Debug, Clone)]
pub struct CaptureSpec {
    /// Where the value is stored.
    pub target: SecretTarget,
    /// Which part of stdout is the value.
    pub extract: Extract,
    /// Shown to the user.
    pub purpose: String,
}

/// A stored captured secret (ids only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedSecret {
    /// Id of the new secret.
    pub secret_id: SecretId,
    /// `None` when `[inbox] auto_grant = "off"` (ADR 0032).
    pub grant_id: Option<GrantId>,
    /// Inbox state.
    pub status: SecretStatus,
    /// Selector to request it with.
    pub selector: String,
    /// Name of the vault item.
    pub item_name: String,
}

/// Maximum size of raw stdout that is searched for a captured value.
pub const MAX_CAPTURE_STDOUT: usize = 64 * 1024;

/// Extracts the value; `None` = failure (no match, empty, not UTF-8, too short to mask).
/// Never includes the value in an error.
#[must_use]
pub fn extract_value(how: &Extract, stdout: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?;
    let v = match how {
        Extract::Stdout => text.trim_end_matches(['\n', '\r']).to_owned(),
        Extract::FirstLine => text.lines().next()?.trim_end_matches('\r').to_owned(),
        Extract::Regex(re) => {
            let re = regex::Regex::new(re).ok()?;
            let c = re.captures(text)?;
            c.get(1).or_else(|| c.get(0))?.as_str().to_owned()
        }
    };
    (v.len() >= crate::masker::MIN_LEN).then_some(v)
}

/// A run with injected secrets.
#[expect(clippy::struct_excessive_bools, reason = "independent request options")]
#[derive(Debug, Clone)]
pub struct ExecSpec {
    /// `None` with a `grant` handle or for an item-less request.
    pub item: Option<String>,
    /// Mapping; for an item-less request the wanted targets (`NAME` or `NAME=selector`).
    pub mapping: String,
    /// Use exactly this grant (its item, mapping, command pattern and output mode).
    pub grant: Option<GrantId>,
    /// Item-less requests: what the item is about (shown to the approver).
    pub hint: Option<String>,
    /// Why the access is needed; shown to the approver.
    pub reason: String,
    /// What to run.
    pub command: ExecCommand,
    /// Working directory of the child.
    pub cwd: Option<PathBuf>,
    /// Remove `SESA_TOKEN` / `SESA_TOKEN_FILE` / `SESA_AGENT` from the child environment.
    pub env_clear_tokens: bool,
    /// More variables to remove from the child environment (the variable that holds the OIDC
    /// token of a CI job, `--oidc-token-env`).
    pub env_remove_extra: Vec<String>,
    /// The shell of [`ExecCommand::Shell`] (see [`crate::shell::from_daemon`]); `None`: the
    /// platform default.
    pub shell: Option<Result<Shell, String>>,
    /// Kill the command (process group) after this long.
    pub timeout: Option<Duration>,
    /// `true`: collect masked output into the result (MCP). `false`: stream it to this
    /// process's stdout/stderr, forward signals, inherit stdin (CLI).
    pub capture: bool,
    /// Mask secret values in the output (only `false` for `sesa run --no-mask`).
    pub mask: bool,
    /// Wait for the approval decision; otherwise return [`ExecResult::Pending`].
    pub wait: bool,
    /// Per-stream cap in capture mode.
    pub max_output: usize,
    /// Multi-part request (several grants / item groups / item-less groups). When not empty,
    /// `item`, `mapping`, `grant` and `hint` are ignored.
    pub parts: Vec<AccessPart>,
    /// Files to render from templates (`--render`); `{{file:NAME}}` in the command is replaced
    /// by the rendered path.
    pub render: Vec<RenderSpec>,
    /// Run the command on a pseudo terminal (`sesa run --pty`; output mode masked only).
    pub pty: bool,
    /// Allow `sshpass -p` (password in the process list) in the command line.
    pub allow_argv_secret: bool,
    /// Store the command's output as new secrets (needs `capture = true`).
    pub capture_secrets: Vec<CaptureSpec>,
    /// Targets (names of `mapping`) that are delivered as FILES: the child gets the path in
    /// the environment variable of that name and in `{{file:NAME}}` (`sesa run --file`).
    /// Attachment targets must be listed here.
    pub file_targets: Vec<String>,
    /// How the files are delivered (`None`: memfd on Linux, tmpfs elsewhere).
    pub file_mode: Option<FileMode>,
    /// Fifo mode: number of readers served (default 1).
    pub file_max_reads: u32,
    /// `ssh_exec` (ADR 0038): `command` is the approved string `ssh <host> <command>`; what
    /// runs is the ssh argv of the plan, and granted values travel over its stdin instead of
    /// the environment.
    pub ssh: Option<crate::ssh_exec::SshPlan>,
}

impl ExecSpec {
    /// Masked, waiting run of one item with default limits.
    #[must_use]
    pub const fn new(item: String, mapping: String, reason: String, command: ExecCommand) -> Self {
        Self {
            item: Some(item),
            mapping,
            grant: None,
            hint: None,
            reason,
            command,
            cwd: None,
            env_clear_tokens: true,
            env_remove_extra: Vec::new(),
            shell: None,
            timeout: None,
            capture: false,
            mask: true,
            wait: true,
            max_output: DEFAULT_MAX_OUTPUT,
            parts: Vec::new(),
            render: Vec::new(),
            pty: false,
            allow_argv_secret: false,
            capture_secrets: Vec::new(),
            file_targets: Vec::new(),
            file_mode: None,
            file_max_reads: 1,
            ssh: None,
        }
    }

    /// Several parts in one request (each: item + mapping, grant, or item-less targets).
    #[must_use]
    pub fn multi(parts: Vec<AccessPart>, reason: String, command: ExecCommand) -> Self {
        let mut s = Self::new(String::new(), String::new(), reason, command);
        s.item = None;
        s.parts = parts;
        s
    }
}

impl ExecSpec {
    /// The shell that runs a command string.
    fn shell(&self) -> Result<Shell, ExecError> {
        self.shell.clone().unwrap_or_else(shell::default_shell).map_err(ExecError::Usage)
    }

    /// Capture-only run: no secret is injected; the command's output is stored as new secrets
    /// (add them to `capture_secrets`). Needs a human approval of the command.
    #[must_use]
    pub fn capture_only(reason: String, command: ExecCommand) -> Self {
        let mut s = Self::new(String::new(), String::new(), reason, command);
        s.item = None;
        s
    }

    /// True for a [`ExecSpec::capture_only`] request: captures but no item, grant, parts,
    /// targets or rendered files.
    #[must_use]
    pub fn is_capture_only(&self) -> bool {
        self.item.is_none()
            && self.grant.is_none()
            && self.parts.is_empty()
            && self.mapping.trim().is_empty()
            && self.hint.is_none()
            && self.render.is_empty()
            && !self.capture_secrets.is_empty()
    }

    /// Uses an existing grant handle.
    #[must_use]
    pub fn for_grant(grant: GrantId, reason: String, command: ExecCommand) -> Self {
        let mut s = Self::new(String::new(), String::new(), reason, command);
        s.item = None;
        s.grant = Some(grant);
        s
    }

    /// Item-less request: `targets` like `DB_USER,DB_PASS=password`; the approver picks the
    /// item.
    #[must_use]
    pub fn itemless(
        targets: String,
        hint: Option<String>,
        reason: String,
        command: ExecCommand,
    ) -> Self {
        let mut s = Self::new(String::new(), targets, reason, command);
        s.item = None;
        s.hint = hint;
        s
    }
}

/// Result of an executed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    /// The (first) grant that served the request.
    pub grant_id: GrantId,
    /// Per part: grant id, item name and the targets it contributed (one entry for a
    /// single-part request).
    pub grants: Vec<GrantedPart>,
    /// Display name of the item behind the grant (several names joined by `, `).
    pub item_name: Option<String>,
    /// Non-fatal notes (e.g. rendered files not on a tmpfs).
    pub warnings: Vec<String>,
    /// Exit code (`128+n` after a signal). With [`OutputMode::None`] only 0 or 1.
    pub exit_code: i32,
    /// The exit code as the process reported it, also with [`OutputMode::None`]: for sesa's own
    /// decisions (`ssh_exec`), never shown to the agent.
    pub unmasked_exit_code: i32,
    /// Masked output (capture mode and [`OutputMode::Masked`] only; otherwise empty).
    pub stdout: String,
    /// Masked, like `stdout`.
    pub stderr: String,
    /// Output was cut at `max_output`.
    pub truncated: bool,
    /// Killed because the timeout expired.
    pub timed_out: bool,
    /// Output handling of the grant.
    pub output_mode: OutputMode,
    /// Values shorter than the masker minimum, which are not masked.
    pub unmasked_short: usize,
    /// Secrets stored from the command's output (capture).
    pub captured: Vec<CapturedSecret>,
    /// Why nothing was captured (no values), if a capture was requested and failed.
    pub capture_error: Option<String>,
    /// `ssh_su_exec`: secrets or files were staged in a private remote directory (S1b).
    pub su_staged: bool,
}

/// Outcome of [`run_with_secrets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecResult {
    /// The command ran.
    Ran(Box<ExecOutcome>),
    /// Not decided yet (`wait` off).
    Pending {
        /// Request to wait on.
        request_id: RequestId,
    },
    /// Refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
    /// The grant handle cannot be used (`unknown_grant`, `revoked`, `expired`, `consumed`):
    /// request access again.
    GrantRejected {
        /// Why the handle is unusable.
        code: sesa_core::policy::GrantRejection,
        /// Human-readable reason.
        reason: String,
    },
}

/// Failure of a run.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// Daemon connection or request failed.
    #[error(transparent)]
    Client(#[from] crate::Error),
    /// The command could not be started.
    #[error("cannot run `{program}`: {source}")]
    Spawn {
        /// Program that failed to start.
        program: String,
        /// Why the spawn failed.
        source: std::io::Error,
    },
    /// Local I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid combination or refused command line (exit code 2 in the CLI); never contains
    /// secret values.
    #[error("{0}")]
    Usage(String),
}

impl ExecError {
    /// Shell-style exit code for spawn failures (127 not found, 126 otherwise).
    /// True for errors caused by the request itself (shown as usage errors, exit code 2).
    #[must_use]
    pub const fn is_usage(&self) -> bool {
        matches!(self, Self::Usage(_))
    }

    /// `None` for other errors.
    #[must_use]
    pub fn spawn_exit_code(&self) -> Option<u8> {
        match self {
            Self::Spawn { source, .. } => {
                Some(if source.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 })
            }
            _ => None,
        }
    }
}

/// True when `argv`/`shell` runs `sshpass` with `-p` (the password would show up in the process
/// list). Looks at every word, including words of `sh -c '...'` strings.
#[must_use]
pub fn sshpass_password_argument(command: &ExecCommand) -> bool {
    fn words_of(s: &str) -> Vec<String> {
        s.split(|c: char| c.is_whitespace() || ";|&()`".contains(c))
            .map(clean)
            .filter(|w| !w.is_empty())
            .collect()
    }
    /// Quotes and backslashes do not change which program a word names (`\sshpass`,
    /// `s''shpass`, `$'sshpass'`).
    fn clean(w: &str) -> String {
        w.replace("$'", "'")
            .replace("$\"", "\"")
            .chars()
            .filter(|c| !matches!(c, '\\' | '\'' | '"'))
            .collect()
    }
    fn scan(words: &[String]) -> bool {
        for (i, w) in words.iter().enumerate() {
            let w = clean(w);
            let base = w.rsplit('/').next().unwrap_or(&w);
            if base != "sshpass" {
                continue;
            }
            let mut j = i + 1;
            while let Some(o) = words.get(j).map(|o| clean(o)) {
                let Some(cluster) = o.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
                    break;
                };
                // a cluster of short options: `-p` anywhere before an option with an argument
                // (`-vp x`); `-f`, `-d` and `-P` take the rest of the word or the next word
                let arg = cluster.find(['p', 'f', 'd', 'P']);
                if arg.is_some_and(|a| cluster[a..].starts_with('p')) {
                    return true;
                }
                j += if arg.is_some_and(|a| a + 1 == cluster.len()) { 2 } else { 1 };
            }
        }
        false
    }
    match command {
        ExecCommand::Argv(a) => {
            scan(a) || a.iter().any(|w| w.contains(char::is_whitespace) && scan(&words_of(w)))
        }
        ExecCommand::Shell(s) => scan(&words_of(s)),
    }
}

/// Refusal text for `sshpass -p`.
pub const SSHPASS_MSG: &str =
    "use sshpass -e (SSHPASS from the environment); -p exposes the password in the process list";

/// Checks that need no daemon: argv secrets, pty prerequisites, readable templates.
fn preflight(spec: &ExecSpec) -> Result<(), ExecError> {
    if !spec.allow_argv_secret && sshpass_password_argument(&spec.command) {
        return Err(ExecError::Usage(SSHPASS_MSG.to_owned()));
    }
    if spec.ssh.is_none() && matches!(spec.command, ExecCommand::Shell(_)) {
        spec.shell()?;
    }
    if spec.pty {
        if spec.capture {
            return Err(ExecError::Usage(
                "--pty needs a terminal and cannot be combined with captured output".into(),
            ));
        }
        if !spec.mask {
            return Err(ExecError::Usage(
                "--pty always masks the output; do not combine it with --no-mask".into(),
            ));
        }
        if !sesa_pty::stdio_are_ttys() {
            return Err(ExecError::Usage(
                "--pty needs sesa's own stdin and stdout to be terminals".into(),
            ));
        }
    }
    if !spec.capture_secrets.is_empty() {
        if !spec.capture {
            return Err(ExecError::Usage(
                "capturing secrets needs buffered output (capture mode)".into(),
            ));
        }
        if spec.pty {
            return Err(ExecError::Usage("capturing secrets cannot be combined with --pty".into()));
        }
        if !spec.mask {
            return Err(ExecError::Usage("capturing secrets always masks the output".into()));
        }
        for c in &spec.capture_secrets {
            if let Extract::Regex(re) = &c.extract
                && regex::Regex::new(re).is_err()
            {
                return Err(ExecError::Usage("invalid capture regex".into()));
            }
        }
    }
    for r in &spec.render {
        if let Err(e) = std::fs::metadata(&r.template) {
            return Err(ExecError::Usage(format!(
                "cannot read template {}: {}",
                r.template.display(),
                e.kind()
            )));
        }
    }
    Ok(())
}

/// Requests access (waiting for approval if `spec.wait`), runs the command with the values in
/// its environment and returns the outcome limited to what the grant's output mode allows.
///
/// # Errors
///
/// Fails if the request is invalid, refused or expired, the daemon call fails or the command cannot be started.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
pub async fn run_with_secrets(
    client: &Client,
    mut spec: ExecSpec,
) -> Result<ExecResult, ExecError> {
    // the shell of a command string is the daemon's accepted `[exec] shell`
    if spec.shell.is_none() && matches!(spec.command, ExecCommand::Shell(_)) {
        spec.shell = Some(shell::from_daemon(client).await);
    }
    preflight(&spec)?;
    if spec.is_capture_only() {
        return run_capture_only(client, spec).await;
    }
    let params = AccessParams {
        item: spec.item.clone(),
        mapping: spec.mapping.clone(),
        grant: spec.grant,
        hint: spec.hint.clone(),
        reason: spec.reason.clone(),
        mode: AccessMode::Exec,
        wait: spec.wait,
        command: Some(spec.command.display()),
        dry_run: false,
        parts: spec.parts.clone(),
        renders: sesa_render::template_names(&spec.render),
    };
    let out = if spec.wait {
        client.access_blocking(params).await?
    } else {
        client.access(params).await?
    };
    match out {
        AccessOutcome::Pending { request_id } => Ok(ExecResult::Pending { request_id }),
        AccessOutcome::Denied { reason } => Ok(ExecResult::Denied { reason }),
        AccessOutcome::GrantRejected { code, reason } => {
            Ok(ExecResult::GrantRejected { code, reason })
        }
        AccessOutcome::Granted {
            grant_id,
            values,
            output_mode,
            item_name,
            parts,
            binary,
            secret_id,
            ..
        } => {
            if spec.pty && output_mode != OutputMode::Masked {
                return Err(ExecError::Usage(format!(
                    "--pty needs output mode masked, but the grant's output mode is {output_mode}; \
                     a terminal session would show the output"
                )));
            }
            let grants = if parts.is_empty() {
                vec![GrantedPart {
                    grant_id,
                    item_name: item_name.clone(),
                    targets: values.iter().map(|(t, _)| t.clone()).collect(),
                    secret_id: secret_id.clone(),
                }]
            } else {
                parts
            };
            // Files first (memfd / fifo / tmpfs), then rendered templates (which may refer to
            // them with `{{file:NAME}}`); everything lives until the command ended.
            let mut spec = spec;
            let mut warnings = Vec::new();
            // Installed before any file or link exists, so a signal in any later phase (setup,
            // spawn, run) is handled and the cleanup below always runs; with the default action
            // sesa would die and leave the files and links behind.
            let mut sigs = Signals::install(spec.capture || !spec.capture_secrets.is_empty())?;
            if let Some(plan) = spec.ssh.as_mut() {
                // `sshpass -e` (older OpenSSH): the password is released after the approval.
                crate::ssh_exec::fetch_password(client, plan).await?;
                crate::ssh_exec::fetch_su_password(client, plan).await?;
            }
            let mut inj = Injection::prepare(&spec, values, &binary)?;
            warnings.extend(inj.files.warnings().iter().cloned());
            if spec.ssh.is_some() && !inj.files.placeholders().is_empty() {
                inj.files.cleanup();
                return Err(ExecError::Usage(
                    "ssh_exec does not support file_mapping; use `files` (templates) for config files"
                        .into(),
                ));
            }
            let mut rendered: Option<Rendered> = None;
            if !spec.render.is_empty() {
                if let Some(dir) = render_runtime_dir() {
                    sesa_render::sweep_stale(&dir, Duration::from_secs(3600));
                }
                let plain: Vec<(String, String)> = inj
                    .env_values
                    .iter()
                    .map(|(k, v)| (k.clone(), v.expose().to_owned()))
                    .collect();
                let cwd = match &spec.cwd {
                    Some(c) => c.clone(),
                    None => std::env::current_dir()?,
                };
                let r = Rendered::create_with_files(
                    &spec.render,
                    &plain,
                    &inj.files.placeholders(),
                    &cwd,
                    None,
                )
                .map_err(|e| ExecError::Usage(e.to_string()))?;
                warnings.extend(r.warnings().iter().cloned());
                rendered = Some(r);
            }
            // `ssh_su_exec` (S1b): values and files are staged in a private remote directory
            // right before the su run (never through the su pty)
            let mut su_job: Option<SuStaging> = None;
            if let Some(plan) = &spec.ssh {
                // `ssh_exec` `files`: the rendered files travel on the ssh channel's stdin to a
                // private remote directory (same connection, same approval); the local copies
                // are removed with `rendered` below.
                let mut remote_files = Vec::new();
                if let Some(r) = &rendered {
                    for (name, path) in r.placeholders() {
                        let content = std::fs::read(&path).map_err(|e| {
                            ExecError::Usage(format!(
                                "cannot read the rendered file {name}: {}",
                                e.kind()
                            ))
                        })?;
                        remote_files.push(crate::ssh_exec::RemoteFile {
                            name,
                            content: zeroize::Zeroizing::new(content),
                        });
                    }
                }
                let pairs: Vec<(String, String)> = inj
                    .env_values
                    .iter()
                    .map(|(k, v)| (k.clone(), v.expose().to_owned()))
                    .collect();
                if plan.su.is_some() {
                    // staged only when there is something to stage (see execute_su_staged)
                    su_job = Some((pairs, remote_files));
                } else {
                    let (argv, payload) =
                        plan.build_with_files(&pairs, &remote_files).map_err(ExecError::Usage)?;
                    spec.command = ExecCommand::Argv(argv);
                    inj.stdin = payload;
                }
            }
            let mut placeholders = inj.files.placeholders();
            if let Some(r) = &rendered {
                for (n, p) in r.placeholders() {
                    if placeholders.iter().any(|(x, _)| *x == n) {
                        return Err(ExecError::Usage(format!(
                            "the name `{n}` is used by a --file target and a --render file"
                        )));
                    }
                    placeholders.push((n, p));
                }
            }
            if spec.ssh.is_none() {
                spec.command =
                    substitute_command(&spec.command, &placeholders, spec.shell().ok().as_ref());
            }
            let mut su_cleanup_failed = None;
            let res = if let Some((env, files)) = su_job {
                let (r, failed) = execute_su_staged(
                    &mut spec,
                    env,
                    files,
                    grant_id,
                    &inj,
                    output_mode,
                    &mut sigs,
                )
                .await;
                su_cleanup_failed = failed;
                r
            } else if spec.capture_secrets.is_empty() {
                execute(&spec, grant_id, &inj, output_mode, &mut sigs).await
            } else {
                execute_capturing(client, &spec, grant_id, &inj, output_mode, &mut sigs).await
            };
            // Remove files and links on every path (the guards also cover panics).
            drop(rendered);
            inj.files.cleanup();
            // an interrupted capture run ends the process now that everything is removed
            sigs.finish();
            if let Some(why) = &su_cleanup_failed {
                warnings.push(format!("{}: {why}", crate::su_secrets::CLEANUP_FAILED));
            }
            let mut o = match res {
                Ok(o) => o,
                Err(ExecError::Usage(m)) if su_cleanup_failed.is_some() => {
                    return Err(ExecError::Usage(format!(
                        "{m} (additionally {}: {})",
                        crate::su_secrets::CLEANUP_FAILED,
                        su_cleanup_failed.unwrap_or_default()
                    )));
                }
                Err(e) => return Err(e),
            };
            o.item_name = item_name;
            o.grants = grants;
            o.warnings = warnings;
            Ok(ExecResult::Ran(Box::new(o)))
        }
    }
}

/// Where rendered files of earlier (crashed) runs may still lie.
fn render_runtime_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(sesa_platform::dirs::system_runtime_dir)
            .or_else(|| {
                cfg!(target_os = "macos")
                    .then(sesa_platform::dirs::standard_dirs)
                    .flatten()
                    .map(|d| d.runtime_dir)
            })
    }
    #[cfg(windows)]
    {
        sesa_platform::dirs::standard_dirs().map(|d| d.temp_dir)
    }
}

/// Values and files of an `ssh_su_exec` run, staged before the su run.
type SuStaging = (Vec<(String, String)>, Vec<crate::ssh_exec::RemoteFile>);

/// `ssh_su_exec` with secrets or files (ADR 0038, S1b): stages them in a private remote
/// directory, runs the su command with the env file sourced and ALWAYS removes the directory
/// again (also after an error, a timeout or a signal). The stage connection stays open for the
/// whole run: the remote script removes the directory when the client says `done` or the
/// connection ends (a crashed client, a lost network), so the removal needs no new login.
/// Returns the outcome and, when the removal failed or was not confirmed, why. A grant
/// without values and files stages nothing (plain su run).
async fn execute_su_staged(
    spec: &mut ExecSpec,
    env: Vec<(String, String)>,
    files: Vec<crate::ssh_exec::RemoteFile>,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    sigs: &mut Signals,
) -> (Result<ExecOutcome, ExecError>, Option<String>) {
    let Some(plan) = spec.ssh.clone() else {
        return (Err(ExecError::Usage("internal: no ssh plan".into())), None);
    };
    // secrets are staged for the user the command runs as (the last of a chain)
    let Some(su_user) = plan.su.as_ref().map(|s| s.runs_as().to_owned()) else {
        return (Err(ExecError::Usage("internal: no su plan".into())), None);
    };
    if let Some(n) = sigs.pending() {
        return (Ok(interrupted_outcome(grant_id, mode, n)), None);
    }
    if env.is_empty() && files.is_empty() {
        spec.command = ExecCommand::Argv(plan.su_argv(&plan.command));
        return (execute_su(spec, grant_id, inj, mode, sigs).await, None);
    }
    let session = match crate::su_secrets::stage(spec, &plan, &su_user, &env, &files, sigs).await {
        Ok(crate::su_secrets::Staged::Ready(s)) => s,
        Ok(crate::su_secrets::Staged::Interrupted(n)) => {
            return (Ok(interrupted_outcome(grant_id, mode, n)), None);
        }
        Err(e) => return (Err(e), None),
    };
    let inner = crate::su_secrets::inner_command(session.dir(), &plan.command, &files);
    spec.command = ExecCommand::Argv(plan.su_argv(&inner));
    let res = execute_su(spec, grant_id, inj, mode, sigs).await;
    let failed = session.finish(sigs).await.err();
    (
        res.map(|mut o| {
            o.su_staged = true;
            o
        }),
        failed,
    )
}

/// Everything that goes into the child besides the command line: plain environment values,
/// the delivered files and the extra mask patterns of their content.
struct Injection {
    /// Values injected as environment variables (and masked).
    env_values: Vec<(String, crate::SecretValue)>,
    /// Delivered files; their paths are injected as environment variables of the same name.
    files: FileDelivery,
    /// Patterns masked in addition to `env_values`: text values delivered as files, and the
    /// line patterns of text attachments (see [`crate::masker::attachment_patterns`]).
    extra_mask: Vec<String>,
    /// `ssh_exec`: bytes written to the child's stdin (the value bootstrap). When set, the
    /// values are not put into the child's environment.
    stdin: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl Injection {
    /// Splits `values` into environment values and files and creates the files.
    fn prepare(
        spec: &ExecSpec,
        values: Vec<(String, crate::SecretValue)>,
        binary: &[String],
    ) -> Result<Self, ExecError> {
        use sesa_ipc::secmem::LockedBytes;
        let is_file = |t: &str| spec.file_targets.iter().any(|f| f == t);
        for (t, _) in &values {
            if binary.contains(t) && !is_file(t) {
                return Err(ExecError::Usage(format!(
                    "target {t} is an attachment: deliver it as a file with --file {t}=<selector> \
                     (attachments are never put into environment variables)"
                )));
            }
        }
        for f in &spec.file_targets {
            if !values.iter().any(|(t, _)| t == f) {
                return Err(ExecError::Usage(format!(
                    "--file target {f} is not part of the granted mapping"
                )));
            }
        }
        let hints = file_name_hints(spec);
        let mut env_values = Vec::new();
        let mut contents: Vec<(String, LockedBytes)> = Vec::new();
        let mut extra_mask = Vec::new();
        if let Some(pw) = spec.ssh.as_ref().and_then(|p| p.sshpass.as_ref()) {
            extra_mask.push(pw.expose().to_owned());
        }
        // every su password of the run (a chain has one per step that asks)
        for pw in spec.ssh.as_ref().and_then(|p| p.su.as_ref()).iter().flat_map(|s| s.passwords()) {
            extra_mask.extend(pw.map(|p| p.expose().to_owned()));
        }
        if let Some(pw) =
            spec.ssh.as_ref().and_then(|p| p.session.as_ref()).and_then(|s| s.password.as_ref())
        {
            extra_mask.push(pw.expose().to_owned());
        }
        for (t, v) in values {
            if !is_file(&t) {
                env_values.push((t, v));
            } else if binary.contains(&t) {
                let b = LockedBytes::from_base64(v.expose())
                    .map_err(|_| ExecError::Usage(format!("attachment {t} arrived undecodable")))?;
                extra_mask.extend(crate::masker::attachment_patterns(b.as_slice()));
                contents.push((t, b));
            } else {
                // A text field delivered as a file: the value itself is masked as usual.
                extra_mask.push(v.expose().to_owned());
                contents.push((t, LockedBytes::from_vec(v.expose().as_bytes().to_vec())));
            }
        }
        let items: Vec<FileItem<'_>> = contents
            .iter()
            .map(|(t, b)| FileItem {
                name: t,
                content: b.as_slice(),
                file_name: hints.get(t.as_str()).map(String::as_str),
            })
            .collect();
        let files = FileDelivery::create(
            &items,
            &FileOptions {
                mode: spec.file_mode.unwrap_or_else(FileMode::platform_default),
                max_reads: spec.file_max_reads.max(1),
                runtime_dir: None,
            },
        )
        .map_err(|e| ExecError::Usage(e.to_string()))?;
        Ok(Self { env_values, files, extra_mask, stdin: None })
    }

    /// Windows: Git Bash (MSYS) rewrites values that start with `/` when it starts a native
    /// program, which would corrupt a secret and defeat the masking. Exclude the injected names.
    fn msys_env(&self) -> Option<(&'static str, String)> {
        if !cfg!(windows) || self.stdin.is_some() {
            return None;
        }
        shell::msys_env_exclusion(
            std::env::var("MSYS2_ENV_CONV_EXCL").ok(),
            self.env_values.iter().map(|(k, _)| k.as_str()),
        )
    }

    /// Values to mask: environment values plus the extra patterns.
    fn mask_values(&self) -> impl Iterator<Item = &str> {
        self.env_values
            .iter()
            .map(|(_, v)| v.expose())
            .chain(self.extra_mask.iter().map(String::as_str))
    }

    /// Sets the environment variables and makes the child inherit the memfd descriptors.
    fn apply(&self, cmd: &mut tokio::process::Command) {
        if self.stdin.is_none() {
            for (k, v) in &self.env_values {
                cmd.env(k, v.expose());
            }
        }
        for (n, p) in self.files.placeholders() {
            cmd.env(n, p);
        }
        if let Some((k, v)) = self.msys_env() {
            cmd.env(k, v);
        }
        #[cfg(unix)]
        let fds = self.files.inherit_fds();
        #[cfg(unix)]
        if !fds.is_empty() {
            // SAFETY: the closure only calls fcntl, which is async-signal-safe.
            #[expect(unsafe_code, reason = "std needs unsafe for `pre_exec`")]
            unsafe {
                cmd.pre_exec(move || sesa_render::files::clear_cloexec(&fds));
            }
        }
    }
}

/// File names of attachment selectors per target (`CERT=attachment:ca.pem` -> `ca.pem`), used
/// as the file name of fifo / tmpfs files. Best effort.
fn file_name_hints(spec: &ExecSpec) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut texts = vec![spec.mapping.clone()];
    texts.extend(spec.parts.iter().map(|p| p.mapping.clone()));
    for t in texts {
        if let Ok(m) = sesa_core::mapping::Mapping::parse_with_prefix(&t, Some("X")) {
            for e in m.entries() {
                if let sesa_core::selector::FieldSelector::Attachment(n) = &e.selector {
                    out.insert(e.target.as_str().to_owned(), n.clone());
                }
            }
        }
    }
    out
}

/// Capture-only run: the daemon asks a human to approve the COMMAND (it runs outside the
/// agent's sandbox), then the command runs without any injected secret and its output is
/// stored as new secrets.
async fn run_capture_only(client: &Client, spec: ExecSpec) -> Result<ExecResult, ExecError> {
    let names: Vec<String> = spec
        .capture_secrets
        .iter()
        .map(|c| match &c.target {
            SecretTarget::New { item, field } => format!("{} / {field}", item.name),
            SecretTarget::Existing { item, field } => format!("{item} / {field}"),
        })
        .collect();
    let cwd = match &spec.cwd {
        Some(c) => Some(c.clone()),
        None => std::env::current_dir().ok(),
    };
    let command = spec.command.display();
    let approval = if spec.wait {
        client.capture_command_blocking(command, cwd, names, spec.reason.clone()).await?
    } else {
        client.capture_command(command, cwd, names, spec.reason.clone(), false).await?
    };
    match approval {
        crate::CaptureApproval::Pending { request_id } => Ok(ExecResult::Pending { request_id }),
        crate::CaptureApproval::Denied { reason } => Ok(ExecResult::Denied { reason }),
        crate::CaptureApproval::Approved => {
            let nil = GrantId::from_uuid(uuid::Uuid::nil());
            let inj = Injection::prepare(&spec, Vec::new(), &[])?;
            let mut sigs = Signals::install(true)?;
            let res =
                execute_capturing(client, &spec, nil, &inj, OutputMode::Masked, &mut sigs).await;
            sigs.finish();
            let mut o = res?;
            o.item_name = None;
            o.grants = Vec::new();
            Ok(ExecResult::Ran(Box::new(o)))
        }
    }
}

/// Runs an already approved command without any secret (`ssh_exec` without secret inputs: the
/// approval of the command was obtained by the caller).
pub(crate) async fn run_approved(client: &Client, spec: ExecSpec) -> Result<ExecResult, ExecError> {
    let mut spec = spec;
    if let Some(plan) = spec.ssh.as_mut() {
        crate::ssh_exec::fetch_password(client, plan).await?;
        crate::ssh_exec::fetch_su_password(client, plan).await?;
    }
    if let Some(plan) = &spec.ssh {
        let (argv, _) = plan.build(&[]).map_err(ExecError::Usage)?;
        spec.command = ExecCommand::Argv(argv);
    }
    let nil = GrantId::from_uuid(uuid::Uuid::nil());
    let inj = Injection::prepare(&spec, Vec::new(), &[])?;
    let mut sigs = Signals::install(spec.capture)?;
    let res = if spec.ssh.as_ref().is_some_and(|p| p.session.is_some()) {
        execute_session(&spec, nil, &inj, OutputMode::Masked, &mut sigs).await
    } else if spec.ssh.as_ref().is_some_and(|p| p.su.is_some()) {
        execute_su(&spec, nil, &inj, OutputMode::Masked, &mut sigs).await
    } else {
        execute(&spec, nil, &inj, OutputMode::Masked, &mut sigs).await
    };
    sigs.finish();
    let mut o = res?;
    o.item_name = None;
    o.grants = Vec::new();
    Ok(ExecResult::Ran(Box::new(o)))
}

/// Replaces `{{file:NAME}}` by the path of the delivered or rendered file (shell-quoted in a
/// shell command string, verbatim in argv: no shell expansion).
fn substitute_command(
    c: &ExecCommand,
    files: &[(String, PathBuf)],
    shell: Option<&Shell>,
) -> ExecCommand {
    match c {
        ExecCommand::Argv(a) => ExecCommand::Argv(
            a.iter()
                .map(|arg| {
                    let mut arg = arg.clone();
                    for (n, p) in files {
                        arg = arg.replace(&format!("{{{{file:{n}}}}}"), &p.to_string_lossy());
                    }
                    arg
                })
                .collect(),
        ),
        ExecCommand::Shell(s) => {
            let Some(shell) = shell else {
                return c.clone(); // `make_command` reports the unusable shell
            };
            let mut out = s.clone();
            for (name, path) in files {
                let path = path.to_string_lossy();
                let quoted = shell.quote_path(&path);
                out = out.replace(&format!("{{{{file:{name}}}}}"), &quoted);
            }
            ExecCommand::Shell(out)
        }
    }
}

/// The process to spawn and the program name for error messages.
fn make_command(spec: &ExecSpec) -> Result<(tokio::process::Command, String), ExecError> {
    let (mut cmd, name) = match &spec.command {
        ExecCommand::Argv(a) => {
            let mut c = tokio::process::Command::new(&a[0]);
            c.args(&a[1..]);
            (c, a[0].clone())
        }
        ExecCommand::Shell(s) => {
            let shell = spec.shell()?;
            (shell.command(s), shell.name())
        }
    };
    if let Some(d) = &spec.cwd {
        cmd.current_dir(d);
    }
    apply_spawn_env(&mut cmd, spec);
    Ok((cmd, name))
}

/// The environment every child of a run gets: the nesting guard, the askpass variables and the
/// sshpass password of an ssh plan (only for the child, never argv or files), and without the
/// agent token variables. Also used for the extra ssh calls of `ssh_su_exec`.
pub(crate) fn apply_spawn_env(cmd: &mut tokio::process::Command, spec: &ExecSpec) {
    cmd.env(ENV_RUN_DEPTH, "1");
    if let Some(plan) = &spec.ssh {
        for (k, v) in &plan.env {
            cmd.env(k, v);
        }
        if let Some(pw) = &plan.sshpass {
            cmd.env("SSHPASS", pw.expose());
        }
        if let Some(a) = &plan.proxy_auth {
            cmd.env(sesa_core::proxy::ENV_PROXY_AUTH, a.expose());
        }
        // a ProxyCommand of sesa's route runs with this shell, not the caller's `$SHELL`
        if let Some((k, v)) = crate::ssh_exec::route_shell_env(&plan.prefix) {
            cmd.env(k, v);
        }
    }
    if spec.env_clear_tokens {
        cmd.env_remove(ENV_TOKEN).env_remove(ENV_TOKEN_FILE).env_remove(ENV_AGENT);
        for v in &spec.env_remove_extra {
            cmd.env_remove(v);
        }
    }
}

/// Runs the command with `inj` and collects or streams its output.
async fn execute(
    spec: &ExecSpec,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    sigs: &mut Signals,
) -> Result<ExecOutcome, ExecError> {
    let make_masker = || {
        if spec.mask { Masker::new(inj.mask_values()) } else { Masker::new(std::iter::empty()) }
    };
    let unmasked_short = if spec.mask { make_masker().skipped_short() } else { 0 };
    // A signal during the approval, fetch_password or rendering is queued: stop before the
    // command exists (the caller removes files and links, the exit code is 128 + n).
    if let Some(n) = sigs.pending() {
        return Ok(interrupted_outcome(grant_id, mode, n));
    }
    if spec.pty {
        return execute_pty(spec, grant_id, inj, mode, unmasked_short, sigs).await;
    }
    let (mut cmd, name) = make_command(spec)?;
    inj.apply(&mut cmd);
    cmd.kill_on_drop(spec.capture || spec.timeout.is_some());
    // Output only reaches the caller in masked mode; otherwise it is drained and dropped.
    let show = mode == OutputMode::Masked;
    // the OpenSSH of Windows needs overlapped pipes, also where its output could be inherited
    // (our own handles may be synchronous pipes)
    let openssh = spec.ssh.is_some() || stdio::is_openssh(&name);
    let inherit_out = !(spec.capture || !show || spec.mask || (cfg!(windows) && openssh));
    if inj.stdin.is_some() {
        // piped below
    } else if spec.capture || spec.ssh.is_some() {
        cmd.stdin(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit());
    }
    if inherit_out {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    }
    let streams =
        Streams { stdin: inj.stdin.is_some(), stdout: !inherit_out, stderr: !inherit_out };
    let spawn_error = |source| ExecError::Spawn { program: name.clone(), source };
    let prepared = stdio::prepare(&mut cmd, streams, openssh).await.map_err(spawn_error)?;
    let new_group = spec.capture || spec.timeout.is_some();
    let (mut child, _group) = crate::sys::spawn(&mut cmd, new_group).map_err(spawn_error)?;
    let pipes = prepared.attach(&mut cmd, &mut child);
    if let (Some(payload), Some(mut si)) = (inj.stdin.as_ref(), pipes.stdin) {
        // The bootstrap is small; a broken pipe (ssh failed early) is reported by its exit code.
        let data = payload.to_vec();
        tokio::spawn(async move {
            let data = zeroize::Zeroizing::new(data);
            let _ = si.write_all(&data).await;
            let _ = si.shutdown().await;
            drop(data);
        });
    }
    let cap = if spec.capture && show { spec.max_output } else { 0 };
    // a streamed scp keeps its errors too: `ssh_copy` reads them for its sftp hint
    let copy = spec.ssh.as_ref().is_some_and(|p| p.copy.is_some());
    let err_cap = if copy && show { spec.max_output } else { cap };
    let mut pumps = Vec::new();
    if !inherit_out {
        if let Some(o) = pipes.stdout {
            pumps.push(tokio::spawn(pump(o, sink(spec, show, false), make_masker(), cap)));
        }
        if let Some(e) = pipes.stderr {
            pumps.push(tokio::spawn(pump(e, sink(spec, show, true), make_masker(), err_cap)));
        }
    }
    let pid = child.id();
    let (status, timed_out) = wait_child(&mut child, pid, spec, sigs).await?;
    let mut bufs = Vec::new();
    let mut truncated = false;
    for p in pumps {
        if let Ok(Ok(Ok((b, t)))) = tokio::time::timeout(Duration::from_secs(2), p).await {
            truncated |= t;
            bufs.push(b);
        } else {
            bufs.push(Vec::new());
        }
    }
    let text = |i: usize| bufs.get(i).map_or_default(|b| String::from_utf8_lossy(b).into_owned());
    let raw = exit_code(status);
    let exit_code = if mode == OutputMode::None { i32::from(raw != 0) } else { raw };
    Ok(ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings: Vec::new(),
        exit_code,
        unmasked_exit_code: raw,
        stdout: text(0),
        stderr: text(1),
        truncated,
        timed_out,
        output_mode: mode,
        unmasked_short,
        captured: Vec::new(),
        capture_error: None,
        su_staged: false,
    })
}

/// `ssh_su_exec` (ADR 0038, S1): ssh with a remote pty; the su password prompt is answered from
/// the vault once ([`crate::su`]), everything else is output like in [`execute`] (stdout and
/// stderr of the remote command arrive merged on stdout; ssh's own messages on stderr).
#[expect(clippy::similar_names, reason = "names follow the domain terms")]
async fn execute_su(
    spec: &ExecSpec,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    sigs: &mut Signals,
) -> Result<ExecOutcome, ExecError> {
    let Some(su) = spec.ssh.as_ref().and_then(|p| p.su.as_ref()) else {
        return Err(ExecError::Usage("internal: no su plan".into()));
    };
    let make_masker = || {
        if spec.mask { Masker::new(inj.mask_values()) } else { Masker::new(std::iter::empty()) }
    };
    let unmasked_short = if spec.mask { make_masker().skipped_short() } else { 0 };
    if let Some(n) = sigs.pending() {
        return Ok(interrupted_outcome(grant_id, mode, n));
    }
    let (mut cmd, name) = make_command(spec)?;
    cmd.kill_on_drop(true);
    let spawn_error = |source| ExecError::Spawn { program: name.clone(), source };
    let all = Streams { stdin: true, stdout: true, stderr: true };
    let prepared = stdio::prepare(&mut cmd, all, true).await.map_err(spawn_error)?;
    let (mut child, _group) = crate::sys::spawn(&mut cmd, true).map_err(spawn_error)?;
    let pid = child.id();
    let show = mode == OutputMode::Masked;
    let cap = if spec.capture && show { spec.max_output } else { 0 };
    let pipes = prepared.attach(&mut cmd, &mut child);
    let (Some(stdin), Some(out), Some(err)) = (pipes.stdin, pipes.stdout, pipes.stderr) else {
        return Err(ExecError::Usage("internal: ssh pipes missing".into()));
    };
    let (filtered_w, filtered_r) = tokio::io::duplex(PUMP_BUF);
    let marker = su.marker.clone();
    let passwords = su.passwords();
    let driver = tokio::spawn(async move {
        let passwords: Vec<Option<&str>> =
            passwords.iter().map(|p| p.as_ref().map(crate::ssh_exec::Pw::expose)).collect();
        crate::su::drive_chain(out, stdin, filtered_w, &marker, &passwords, || {
            if let Some(p) = pid {
                let _ = crate::sys::signal_group(p, 9);
            }
        })
        .await
    });
    let pumps = [
        tokio::spawn(pump(filtered_r, sink(spec, show, false), make_masker(), cap)),
        tokio::spawn(pump(err, sink(spec, show, true), make_masker(), cap)),
    ];
    let (status, timed_out) = wait_child(&mut child, pid, spec, sigs).await?;
    let driven = match tokio::time::timeout(Duration::from_secs(2), driver).await {
        Ok(Ok(Ok(d))) => d,
        _ => crate::su::Driven::default(),
    };
    // 255 is ssh's own failure, 128 and above a signal: neither is su's verdict
    let su_exit = !timed_out && (1..128).contains(&exit_code(status));
    su.report.set(driven.step_results(su.tail.len() + 1, su_exit));
    let mut bufs = Vec::new();
    let mut truncated = false;
    for p in pumps {
        if let Ok(Ok(Ok((b, t)))) = tokio::time::timeout(Duration::from_secs(2), p).await {
            truncated |= t;
            bufs.push(b);
        } else {
            bufs.push(Vec::new());
        }
    }
    if let Some(f) = driven.failure {
        let users = su.users();
        return Err(ExecError::Usage(f.message(users.get(driven.step).copied().unwrap_or("?"))));
    }
    let text = |i: usize| bufs.get(i).map_or_default(|b| String::from_utf8_lossy(b).into_owned());
    let raw = exit_code(status);
    Ok(ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings: Vec::new(),
        exit_code: if mode == OutputMode::None { i32::from(raw != 0) } else { raw },
        unmasked_exit_code: raw,
        stdout: text(0),
        stderr: text(1),
        truncated,
        timed_out,
        output_mode: mode,
        unmasked_short,
        captured: Vec::new(),
        capture_error: None,
        su_staged: false,
    })
}

/// Exit status and warnings of a device session: how the engine ended, whether the run timed
/// out, and the status of ssh.
fn session_exit(
    end: Option<crate::session::End>,
    timed_out: bool,
    ssh_code: i32,
) -> (i32, Vec<String>) {
    use crate::session::{EXIT_FAILED, EXIT_OK, EXIT_TIMEOUT, End};
    let failed = if ssh_code == 0 { 1 } else { ssh_code };
    match end {
        Some(End::Done) if !timed_out => (EXIT_OK, Vec::new()),
        Some(End::Failed(why)) => (EXIT_FAILED, vec![format!("ssh_session: {why}")]),
        Some(End::Open(waiting)) if timed_out => (
            EXIT_TIMEOUT,
            vec![format!(
                "ssh_session: timed out while waiting for {waiting}. If the device shows another prompt than the profile expects, use the matching profile or pass a template"
            )],
        ),
        Some(End::Open(waiting)) => (
            failed,
            vec![format!("ssh_session: the connection ended while sesa waited for {waiting}")],
        ),
        _ if timed_out => (EXIT_TIMEOUT, Vec::new()),
        _ => (failed, Vec::new()),
    }
}

/// `ssh_session` (ADR 0045): ssh with a remote pty and no remote command; the
/// [`crate::session::Engine`] types the commands of the profile and of the caller into the CLI
/// of the device and the enable password into the enable prompt, once. stdout is the transcript
/// after the setup commands; ssh's own messages arrive on stderr. Exit status: 0 when every
/// command returned to the prompt, 2 when the enable step failed, 124 on timeout, otherwise
/// the status of ssh (or 1).
async fn execute_session(
    spec: &ExecSpec,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    sigs: &mut Signals,
) -> Result<ExecOutcome, ExecError> {
    use crate::session::Engine;
    let Some(session) = spec.ssh.as_ref().and_then(|p| p.session.as_ref()) else {
        return Err(ExecError::Usage("internal: no session plan".into()));
    };
    let make_masker = || {
        if spec.mask { Masker::new(inj.mask_values()) } else { Masker::new(std::iter::empty()) }
    };
    let unmasked_short = if spec.mask { make_masker().skipped_short() } else { 0 };
    if let Some(n) = sigs.pending() {
        return Ok(interrupted_outcome(grant_id, mode, n));
    }
    let engine = Engine::new(
        &session.profile,
        session.commands.clone(),
        session.password.as_ref().map(|p| zeroize::Zeroizing::new(p.expose().to_owned())),
    )
    .map_err(ExecError::Usage)?;
    let (mut cmd, name) = make_command(spec)?;
    cmd.kill_on_drop(true);
    let spawn_error = |source| ExecError::Spawn { program: name.clone(), source };
    let all = Streams { stdin: true, stdout: true, stderr: true };
    let prepared = stdio::prepare(&mut cmd, all, true).await.map_err(spawn_error)?;
    let (mut child, _group) = crate::sys::spawn(&mut cmd, true).map_err(spawn_error)?;
    let pid = child.id();
    let show = mode == OutputMode::Masked;
    let cap = if spec.capture && show { spec.max_output } else { 0 };
    let pipes = prepared.attach(&mut cmd, &mut child);
    let (Some(stdin), Some(out), Some(err)) = (pipes.stdin, pipes.stdout, pipes.stderr) else {
        return Err(ExecError::Usage("internal: ssh pipes missing".into()));
    };
    let (transcript_w, transcript_r) = tokio::io::duplex(PUMP_BUF);
    let task = tokio::spawn(async move {
        crate::session::drive(out, stdin, transcript_w, engine, || {
            if let Some(p) = pid {
                let _ = crate::sys::signal_group(p, 9);
            }
        })
        .await
    });
    let pumps = [
        tokio::spawn(pump(transcript_r, sink(spec, show, false), make_masker(), cap)),
        tokio::spawn(pump(err, sink(spec, show, true), make_masker(), cap)),
    ];
    let (status, timed_out) = wait_child(&mut child, pid, spec, sigs).await?;
    let ended = match tokio::time::timeout(Duration::from_secs(2), task).await {
        Ok(Ok(Ok(d))) => Some(d.end),
        _ => None,
    };
    let mut bufs = Vec::new();
    let mut truncated = false;
    for p in pumps {
        if let Ok(Ok(Ok((b, t)))) = tokio::time::timeout(Duration::from_secs(2), p).await {
            truncated |= t;
            bufs.push(b);
        } else {
            bufs.push(Vec::new());
        }
    }
    let text = |i: usize| bufs.get(i).map_or_default(|b| String::from_utf8_lossy(b).into_owned());
    let (raw, warnings) = session_exit(ended, timed_out, exit_code(status));
    Ok(ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings,
        exit_code: if mode == OutputMode::None { i32::from(raw != 0) } else { raw },
        unmasked_exit_code: raw,
        stdout: text(0),
        stderr: text(1),
        truncated,
        timed_out,
        output_mode: mode,
        unmasked_short,
        captured: Vec::new(),
        capture_error: None,
        su_staged: false,
    })
}

/// Runs the command with raw (unmasked, in-memory) output, stores the captured secrets and only
/// then masks the output with the granted AND the captured values. Nothing is stored when the
/// command fails or an extraction fails.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of one operation; splitting would scatter its state"
)]
async fn execute_capturing(
    client: &Client,
    spec: &ExecSpec,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    sigs: &mut Signals,
) -> Result<ExecOutcome, ExecError> {
    use zeroize::Zeroize;
    if let Some(n) = sigs.pending() {
        return Ok(interrupted_outcome(grant_id, mode, n));
    }
    let (mut cmd, name) = make_command(spec)?;
    inj.apply(&mut cmd);
    cmd.kill_on_drop(true).stdin(Stdio::null());
    let spawn_error = |source| ExecError::Spawn { program: name.clone(), source };
    let openssh = spec.ssh.is_some() || stdio::is_openssh(&name);
    let streams = Streams { stdin: false, stdout: true, stderr: true };
    let prepared = stdio::prepare(&mut cmd, streams, openssh).await.map_err(spawn_error)?;
    let (mut child, _group) = crate::sys::spawn(&mut cmd, true).map_err(spawn_error)?;
    let pipes = prepared.attach(&mut cmd, &mut child);
    let read_all = |r: Option<Box<dyn AsyncRead + Unpin + Send>>, cap: usize| {
        tokio::spawn(async move {
            let mut kept = Vec::new();
            let mut over = false;
            if let Some(mut r) = r {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = r.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if kept.len() + n > cap {
                        over = true;
                    } else {
                        kept.extend_from_slice(&buf[..n]);
                    }
                }
                buf.zeroize();
            }
            (kept, over)
        })
    };
    let so = pipes.stdout.map(|o| Box::new(o) as Box<dyn AsyncRead + Unpin + Send>);
    let se = pipes.stderr.map(|o| Box::new(o) as Box<dyn AsyncRead + Unpin + Send>);
    let (h_out, h_err) = (read_all(so, MAX_CAPTURE_STDOUT), read_all(se, MAX_CAPTURE_STDOUT));
    let pid = child.id();
    let (status, timed_out) = wait_child(&mut child, pid, spec, sigs).await?;
    let join = |h: tokio::task::JoinHandle<(Vec<u8>, bool)>| async move {
        tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
    };
    let (mut out_raw, out_over) = join(h_out).await;
    let (mut err_raw, _) = join(h_err).await;
    let raw_code = exit_code(status);
    let mut captured_values: Vec<String> = Vec::new();
    let mut captured = Vec::new();
    let mut capture_error = None;
    if timed_out || raw_code != 0 {
        capture_error =
            Some(format!("the command failed (exit code {raw_code}); nothing was stored"));
    } else if out_over {
        capture_error = Some("the command output is too large; nothing was stored".into());
    } else {
        for (i, c) in spec.capture_secrets.iter().enumerate() {
            if let Some(v) = extract_value(&c.extract, &out_raw) {
                captured_values.push(v);
            } else {
                capture_error = Some(format!(
                    "could not extract the value for capture #{} (no match, empty, or shorter than {} bytes); nothing was stored",
                    i + 1,
                    crate::masker::MIN_LEN
                ));
                break;
            }
        }
    }
    // Mask first: even if storing fails halfway, the output never shows a value.
    if capture_error.is_none() {
        for (c, v) in spec.capture_secrets.iter().zip(&captured_values) {
            match client
                .create_secret(crate::CreateSecretParams {
                    target: c.target.clone(),
                    generate: None,
                    value: Some(crate::SecretValue::new(v.as_str())),
                    captured: true,
                    source: None,
                    purpose: c.purpose.clone(),
                    binary: false,
                })
                .await
            {
                Ok(r) => captured.push(CapturedSecret {
                    secret_id: r.secret_id,
                    grant_id: r.grant_id,
                    status: r.status,
                    selector: r.selector,
                    item_name: r.item_name,
                }),
                Err(e) => {
                    capture_error =
                        Some(format!("storing capture #{} failed: {e}", captured.len() + 1));
                    break;
                }
            }
        }
    }
    let mask_all = |raw: &[u8]| -> (String, bool) {
        let mut m =
            Masker::new(inj.mask_values().chain(captured_values.iter().map(String::as_str)));
        let mut masked = m.feed(raw);
        masked.extend(m.finish());
        let cut = masked.len() > spec.max_output;
        masked.truncate(spec.max_output);
        (String::from_utf8_lossy(&masked).into_owned(), cut)
    };
    let show = mode == OutputMode::Masked;
    let (stdout, t1) = if show { mask_all(&out_raw) } else { (String::new(), false) };
    let (stderr, t2) = if show { mask_all(&err_raw) } else { (String::new(), false) };
    out_raw.zeroize();
    err_raw.zeroize();
    for v in &mut captured_values {
        v.zeroize();
    }
    let exit_code = if mode == OutputMode::None { i32::from(raw_code != 0) } else { raw_code };
    Ok(ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings: Vec::new(),
        exit_code,
        unmasked_exit_code: raw_code,
        stdout,
        stderr,
        truncated: t1 || t2,
        timed_out,
        output_mode: mode,
        unmasked_short: 0,
        captured,
        capture_error,
        su_staged: false,
    })
}

/// `--pty`: runs the command on a pseudo terminal; stdout and stderr are merged, the output is
/// masked, our stdin goes to the command unmasked.
async fn execute_pty(
    spec: &ExecSpec,
    grant_id: GrantId,
    inj: &Injection,
    mode: OutputMode,
    unmasked_short: usize,
    sigs: &mut Signals,
) -> Result<ExecOutcome, ExecError> {
    use std::sync::{Arc, Mutex};
    let mut quote_args = false;
    let argv = match &spec.command {
        ExecCommand::Argv(a) => a.clone(),
        ExecCommand::Shell(s) => {
            let shell = spec.shell()?;
            quote_args = shell.kind == ShellKind::Bash;
            shell.argv(s).map_err(ExecError::Usage)?
        }
    };
    let mut env: Vec<(String, String)> =
        inj.env_values.iter().map(|(k, v)| (k.clone(), v.expose().to_owned())).collect();
    env.extend(
        inj.files.placeholders().into_iter().map(|(n, p)| (n, p.to_string_lossy().into_owned())),
    );
    env.push((ENV_RUN_DEPTH.to_owned(), "1".to_owned()));
    if let Some((k, v)) = inj.msys_env() {
        env.push((k.to_owned(), v));
    }
    if let Some((k, v)) =
        spec.ssh.as_ref().and_then(|p| crate::ssh_exec::route_shell_env(&p.prefix))
    {
        env.push((k.to_owned(), v.to_owned()));
    }
    if let Some(a) = spec.ssh.as_ref().and_then(|p| p.proxy_auth.as_ref()) {
        env.push((sesa_core::proxy::ENV_PROXY_AUTH.to_owned(), a.expose().to_owned()));
    }
    let env_remove = if spec.env_clear_tokens {
        let mut v = vec![ENV_TOKEN.to_owned(), ENV_TOKEN_FILE.to_owned(), ENV_AGENT.to_owned()];
        v.extend(spec.env_remove_extra.iter().cloned());
        v
    } else {
        Vec::new()
    };
    let mut masker = Masker::new(inj.mask_values());
    if cfg!(windows) {
        // ConPTY renders its screen and may split a value with escape sequences and wraps
        masker = masker.screen_output();
    }
    let masker = Arc::new(Mutex::new(masker));
    let (m1, m2) = (masker.clone(), masker);
    let out = sesa_pty::run_pty_with(
        sesa_pty::PtyCommand {
            argv,
            quote_args,
            env,
            env_remove,
            cwd: spec.cwd.clone(),
            timeout: spec.timeout,
            inherit_fds: inherit_fds(inj),
        },
        &mut sigs.s,
        move |chunk, out| {
            m1.lock().unwrap_or_else(std::sync::PoisonError::into_inner).feed_into(chunk, out);
        },
        move |out| {
            m2.lock().unwrap_or_else(std::sync::PoisonError::into_inner).finish_into(out);
        },
    )
    .await
    .map_err(|e| match e {
        sesa_pty::PtyError::Spawn { program, source } => ExecError::Spawn { program, source },
        sesa_pty::PtyError::NotATty { which } => {
            ExecError::Usage(format!("--pty needs sesa's own {which} to be a terminal"))
        }
        sesa_pty::PtyError::Io(e) => ExecError::Io(e),
    })?;
    Ok(ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings: Vec::new(),
        exit_code: out.exit_code,
        unmasked_exit_code: out.exit_code,
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        timed_out: out.timed_out,
        output_mode: mode,
        unmasked_short,
        captured: Vec::new(),
        capture_error: None,
        su_staged: false,
    })
}

/// Descriptors the command must inherit (Unix memfds; Windows delivers real files).
#[cfg_attr(windows, expect(clippy::missing_const_for_fn, reason = "not const on Unix"))]
fn inherit_fds(inj: &Injection) -> Vec<sesa_pty::RawFd> {
    #[cfg(unix)]
    {
        inj.files.inherit_fds()
    }
    #[cfg(windows)]
    {
        let _ = inj;
        Vec::new()
    }
}

/// Destination of one output stream.
enum Sink {
    /// Keep for the result.
    Capture,
    /// Forward to stdout.
    Stdout,
    /// Forward to stderr.
    Stderr,
    /// Drain without showing.
    Discard,
}

/// `show` is false when the output mode hides output.
const fn sink(spec: &ExecSpec, show: bool, stderr: bool) -> Sink {
    match (spec.capture, show, stderr) {
        (_, false, _) => Sink::Discard,
        (true, true, _) => Sink::Capture,
        (false, true, false) => Sink::Stdout,
        (false, true, true) => Sink::Stderr,
    }
}

/// Windows: the low byte of the exit code, never turning a failure into success; a Ctrl+C exit
/// is 130 as on Unix.
#[expect(clippy::cast_possible_wrap, reason = "the NTSTATUS bit pattern, as std reports it")]
#[expect(clippy::verbose_bit_mask, reason = "the mask names the low byte that is kept")]
#[cfg(windows)]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    const STATUS_CONTROL_C_EXIT: i32 = 0xC000_013Au32 as i32;
    match status.code() {
        Some(STATUS_CONTROL_C_EXIT) => 130,
        Some(0) => 0,
        Some(c) if c & 0xff == 0 => 1,
        Some(c) => c & 0xff,
        None => 1,
    }
}

/// Exit code like a shell: `128+n` after a signal.
#[cfg(unix)]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.code().map(|c| c & 0xff).or_else(|| status.signal().map(|s| 128 + s)).unwrap_or(1)
}

/// Handlers for SIGINT, SIGTERM and SIGHUP while a command runs: they are forwarded to the
/// command, so sesa survives to remove its files and links. Must exist before the first file
/// is created; a signal that arrives earlier stays queued ([`Signals::pending`] reports it
/// before the command is spawned, [`wait_child`] / the pty loop handle later ones).
///
/// `group` runs (output captured, command in its own process group, e.g. every MCP run): a
/// signal stops the command's whole process group, sesa removes its files and then ends itself
/// with the signal ([`Signals::finish`]) instead of dying in the middle of the run.
pub(crate) struct Signals {
    /// Installed signal handlers.
    s: sesa_pty::PtySignals,
    /// Signals go to the command's process group.
    group: bool,
    /// First signal that was handled for this run.
    fired: Option<i32>,
}

/// Runs that currently own signal handlers (see [`watch_after_run`]).
static ACTIVE_RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// First signal that interrupted a `group` run (0 = none), still to be delivered to this process.
static PENDING_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Ends the process with the signal that interrupted a captured / MCP run, once no run is active
/// any more. Call it at the top level (CLI `main`, the task of an MCP request) after all guards
/// of the run are dropped; with several concurrent runs only the last one to finish raises, so
/// the first interrupted run cannot kill the process before the others cleaned up. Does nothing
/// when no run was interrupted or the signal is ignored.
pub fn raise_pending_signal() {
    use std::sync::atomic::Ordering;
    if ACTIVE_RUNS.load(Ordering::SeqCst) != 0 {
        return;
    }
    let n = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
    if n != 0 {
        crate::sys::raise_default(n);
    }
}

impl Signals {
    /// Installs the handlers; `group` also watches for a signal after the run.
    pub(crate) fn install(group: bool) -> std::io::Result<Self> {
        let s = sesa_pty::PtySignals::install()?;
        ACTIVE_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if group {
            watch_after_run();
        }
        Ok(Self { s, group, fired: None })
    }

    /// A signal that arrived since [`Signals::install`] and was not handled yet (consumed).
    pub(crate) fn pending(&mut self) -> Option<i32> {
        use std::task::{Context, Poll, Waker};
        let mut cx = Context::from_waker(Waker::noop());
        let sig = if matches!(self.s.int.poll_recv(&mut cx), Poll::Ready(Some(()))) {
            2
        } else if matches!(self.s.term.poll_recv(&mut cx), Poll::Ready(Some(()))) {
            15
        } else if matches!(self.s.hup.poll_recv(&mut cx), Poll::Ready(Some(()))) {
            1
        } else {
            return None;
        };
        self.fired.get_or_insert(sig);
        Some(sig)
    }

    /// Call after all files and links are removed. Polls for a signal that arrived since the
    /// last look (between the exit of the command and now), and records the signal of an
    /// interrupted `group` run globally. The process does not end here: outer guards (private
    /// directories of `ssh_exec`, ...) may still be alive, and other runs may still be active.
    /// The top level calls [`raise_pending_signal`] after everything is dropped.
    fn finish(&mut self) {
        self.pending();
        if self.group
            && let Some(n) = self.fired
        {
            use std::sync::atomic::Ordering;
            let _ = PENDING_SIGNAL.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst);
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // every exit path (also an early `?` between install and the explicit finish) records
        // a signal that is still queued
        self.finish();
        ACTIVE_RUNS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// tokio keeps a signal handler installed after its last listener is gone, which would make a
/// long-lived process (`sesa mcp`) ignore SIGINT/SIGTERM once a run has happened. One watcher
/// per signal stays and gives the signal its default action again whenever no run is active.
#[cfg(unix)]
fn watch_after_run() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::signal::unix::{SignalKind, signal};
    static SPAWNED: [AtomicBool; 3] =
        [AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false)];
    for (i, (kind, n)) in
        [(SignalKind::interrupt(), 2), (SignalKind::terminate(), 15), (SignalKind::hangup(), 1)]
            .into_iter()
            .enumerate()
    {
        if SPAWNED[i].swap(true, Ordering::SeqCst) {
            continue;
        }
        // An inherited SIG_IGN stays: no watcher, and the registration must not override it.
        let ignored = sesa_pty::signal_ignored(n);
        let Ok(mut sig) = signal(kind) else {
            SPAWNED[i].store(false, Ordering::SeqCst);
            continue;
        };
        if ignored {
            sesa_pty::keep_ignored(n);
            continue;
        }
        tokio::spawn(async move {
            while sig.recv().await.is_some() {
                if ACTIVE_RUNS.load(Ordering::SeqCst) == 0 {
                    crate::sys::raise_default(n);
                }
            }
        });
    }
}

/// Windows: the same for Ctrl+C (2), Ctrl+Break (15) and the closing of the console (1).
#[cfg(windows)]
fn watch_after_run() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    static SPAWNED: AtomicBool = AtomicBool::new(false);
    if SPAWNED.swap(true, Ordering::SeqCst) {
        return;
    }
    let (Ok(mut int), Ok(mut term), Ok(mut hup)) = (ctrl_c(), ctrl_break(), ctrl_close()) else {
        SPAWNED.store(false, Ordering::SeqCst);
        return;
    };
    tokio::spawn(async move {
        loop {
            let n = tokio::select! {
                Some(()) = int.recv() => 2,
                Some(()) = term.recv() => 15,
                Some(()) = hup.recv() => 1,
                else => return,
            };
            if ACTIVE_RUNS.load(Ordering::SeqCst) == 0 {
                crate::sys::raise_default(n);
            }
        }
    });
}

/// Outcome of a run that was interrupted by a signal before the command was spawned.
const fn interrupted_outcome(grant_id: GrantId, mode: OutputMode, sig: i32) -> ExecOutcome {
    ExecOutcome {
        grant_id,
        grants: Vec::new(),
        item_name: None,
        warnings: Vec::new(),
        exit_code: 128 + sig,
        unmasked_exit_code: 128 + sig,
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        timed_out: false,
        output_mode: mode,
        unmasked_short: 0,
        captured: Vec::new(),
        capture_error: None,
        su_staged: false,
    }
}

/// Waits for the child, forwarding signals and enforcing the timeout.
async fn wait_child(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    spec: &ExecSpec,
    sigs: &mut Signals,
) -> Result<(std::process::ExitStatus, bool), ExecError> {
    use std::io::IsTerminal;
    const HUP: i32 = 1;
    const INT: i32 = 2;
    const TERM: i32 = 15;
    const KILL: i32 = 9;
    let deadline = spec.timeout.map(|t| tokio::time::Instant::now() + t);
    let timeout = async {
        match deadline {
            Some(d) => tokio::time::sleep_until(d).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(timeout);
    // Unix only, and only asked there: on Windows `is_terminal` queries the handle, and a query on
    // a pipe waits for a read that is pending on it (`sesa mcp` reads its requests from stdin), so
    // the run would hang until the next request arrives. wine does not show this.
    let tty_stdin = cfg!(unix) && std::io::stdin().is_terminal();
    // `ssh_su_exec` runs ssh in its own process group: a terminal's Ctrl-C never reaches it,
    // so INT/TERM/HUP are always forwarded to that group (the cleanup still runs afterwards).
    let own_group = spec.ssh.as_ref().is_some_and(|p| p.su.is_some() || p.session.is_some());
    let mut grace: Option<tokio::time::Instant> = None;
    loop {
        let kill_due = async {
            match grace {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            st = child.wait() => return Ok((st?, false)),
            () = kill_due => {
                if let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, KILL);
                }
                grace = None;
            }
            () = &mut timeout => {
                if let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, KILL);
                }
                let _ = child.start_kill();
                return Ok((child.wait().await?, true));
            }
            _ = sigs.s.int.recv() => {
                if sigs.group {
                    stop_group(sigs, pid, INT, &mut grace);
                } else if own_group && let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, INT);
                } else if cfg!(unix) && !tty_stdin && let Some(p) = pid {
                    // A terminal delivers Ctrl-C to the whole foreground group itself (Windows:
                    // the console delivers Ctrl+C to every process attached to it, always).
                    let _ = crate::sys::signal_process(p, INT);
                }
            }
            _ = sigs.s.term.recv() => {
                if sigs.group {
                    stop_group(sigs, pid, TERM, &mut grace);
                } else if own_group && let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, TERM);
                } else if let Some(p) = pid { let _ = crate::sys::signal_process(p, TERM); }
            }
            _ = sigs.s.hup.recv() => {
                if sigs.group {
                    stop_group(sigs, pid, HUP, &mut grace);
                } else if own_group && let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, HUP);
                } else if let Some(p) = pid { let _ = crate::sys::signal_process(p, HUP); }
            }
        }
    }
}

/// `group` runs: asks the command's process group to stop with TERM and kills it after a
/// short grace period; remembers the signal for [`Signals::finish`].
fn stop_group(
    sigs: &mut Signals,
    pid: Option<u32>,
    sig: i32,
    grace: &mut Option<tokio::time::Instant>,
) {
    sigs.fired.get_or_insert(sig);
    if grace.is_none() {
        if let Some(p) = pid {
            let _ = crate::sys::signal_group(p, 15);
        }
        *grace = Some(tokio::time::Instant::now() + Duration::from_secs(2));
    }
}

/// Read buffer size of the output pumps.
const PUMP_BUF: usize = 64 * 1024;

/// Copies `r` through the masker into the sink; captured bytes are capped at `cap` (the rest
/// is read and dropped so the child never blocks). Returns `(captured, truncated)`.
async fn pump<R: AsyncRead + Unpin>(
    r: R,
    sink: Sink,
    mut m: Masker,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    pump_with(r, sink, &mut m, cap).await
}

/// Open writer of a [`Sink`].
enum Dest {
    /// Collect in memory.
    Capture,
    /// sesa's stdout.
    Stdout(tokio::io::Stdout),
    /// sesa's stderr.
    Stderr(tokio::io::Stderr),
}

/// Masks and forwards one stream; returns captured bytes and whether they were cut.
async fn pump_with<R: AsyncRead + Unpin>(
    mut r: R,
    sink: Sink,
    m: &mut Masker,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = vec![0u8; PUMP_BUF];
    let mut dest = match sink {
        Sink::Discard => {
            // Nothing is shown: no masking, just drain so the child never blocks.
            while r.read(&mut buf).await? != 0 {}
            return Ok((Vec::new(), false));
        }
        Sink::Capture => Dest::Capture,
        Sink::Stdout => Dest::Stdout(tokio::io::stdout()),
        Sink::Stderr => Dest::Stderr(tokio::io::stderr()),
    };
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut out = Vec::with_capacity(PUMP_BUF);
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if truncated {
            // Capture cap reached: keep draining, skip the masking work.
            continue;
        }
        if m.is_empty() {
            emit(&mut dest, &buf[..n], &mut kept, cap, &mut truncated).await?;
        } else {
            out.clear();
            m.feed_into(&buf[..n], &mut out);
            emit(&mut dest, &out, &mut kept, cap, &mut truncated).await?;
        }
    }
    if !truncated {
        out.clear();
        m.finish_into(&mut out);
        emit(&mut dest, &out, &mut kept, cap, &mut truncated).await?;
    }
    Ok((kept, truncated))
}

/// Writes or keeps masked bytes, up to `cap`.
async fn emit(
    dest: &mut Dest,
    out: &[u8],
    kept: &mut Vec<u8>,
    cap: usize,
    truncated: &mut bool,
) -> std::io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    match dest {
        Dest::Capture => {
            let room = cap.saturating_sub(kept.len());
            if out.len() > room {
                *truncated = true;
            }
            kept.extend_from_slice(&out[..out.len().min(room)]);
        }
        Dest::Stdout(w) => {
            w.write_all(out).await?;
            w.flush().await?;
        }
        Dest::Stderr(w) => {
            w.write_all(out).await?;
            w.flush().await?;
            // also kept up to `cap` (0 except for scp); never `truncated`: keep forwarding
            kept.extend_from_slice(&out[..out.len().min(cap.saturating_sub(kept.len()))]);
        }
    }
    Ok(())
}

#[cfg(test)]
mod pump_tests {
    use super::*;

    const SECRET: &str = "s3cr3t-value-xyz";

    async fn capture(chunks: Vec<Vec<u8>>, cap: usize) -> (Vec<u8>, bool, u64) {
        let (mut tx, rx) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            for c in chunks {
                tx.write_all(&c).await.unwrap();
                tx.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut m = Masker::new([SECRET]);
        let (b, t) = pump_with(rx, Sink::Capture, &mut m, cap).await.unwrap();
        (b, t, m.fed_bytes())
    }

    #[tokio::test]
    async fn discard_does_not_mask() {
        let (mut tx, rx) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            tx.write_all(b"hello s3cr3t-value-xyz").await.unwrap();
        });
        let mut m = Masker::new([SECRET]);
        let (b, t) = pump_with(rx, Sink::Discard, &mut m, 0).await.unwrap();
        assert!(b.is_empty() && !t);
        assert_eq!(m.fed_bytes(), 0);
    }

    #[tokio::test]
    async fn capture_masks_and_caps() {
        let (b, t, fed) = capture(vec![b"a s3cr3t-value-xyz b".to_vec()], 1000).await;
        assert_eq!(String::from_utf8(b).unwrap(), "a <concealed by sesa> b");
        assert!(!t && fed > 0);
        let (b, t, _) = capture(vec![vec![b'x'; 100], vec![b'y'; 100]], 50).await;
        assert_eq!(b.len(), 50);
        assert!(t);
    }

    #[tokio::test]
    async fn cap_reached_skips_masking() {
        let chunks = vec![vec![b'x'; 100], vec![b'y'; 100], vec![b'z'; 100]];
        let (b, t, fed) = capture(chunks, 100).await;
        assert!(b.len() <= 100 && t);
        assert!(fed <= 300);
    }

    /// `cargo test -p sesa-client --release --lib pump_throughput -- --ignored --nocapture`
    #[expect(clippy::cast_precision_loss, reason = "throughput figure for humans")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "benchmark"]
    async fn pump_throughput() {
        const TOTAL: usize = 256 << 20;
        let (mut tx, rx) = tokio::io::duplex(1 << 20);
        let writer = tokio::spawn(async move {
            let line: Vec<u8> = (0..80u8).map(|i| b' ' + (i * 7) % 90).collect();
            let block: Vec<u8> = line.iter().cycle().take(64 << 10).copied().collect();
            for _ in 0..TOTAL / block.len() {
                tx.write_all(&block).await.unwrap();
            }
        });
        let mut m = Masker::new([SECRET, "another/dummy+value==", "p4ssw0rd-for-tests-only"]);
        let t = std::time::Instant::now();
        let (b, _) = pump_with(rx, Sink::Capture, &mut m, usize::MAX).await.unwrap();
        writer.await.unwrap();
        let rate = TOTAL as f64 / f64::from(1 << 20) / t.elapsed().as_secs_f64();
        println!("pump (capture, masked): {rate:.0} MiB/s, {} bytes", b.len());
    }
}

/// Refuses to run inside another `sesa run` / `sesa mcp`: `SESA_RUN_DEPTH` is set, or an
/// ancestor process is a `sesa run` / `sesa mcp`. Several secrets belong into ONE `sesa run`
/// (`--grant` / `--item` repeated).
///
/// # Errors
///
/// Fails with [`NESTED_MSG`] when already inside a run.
pub fn check_not_nested() -> Result<(), String> {
    if std::env::var_os(ENV_RUN_DEPTH).is_some_and(|v| !v.is_empty()) {
        return Err(NESTED_MSG.to_owned());
    }
    if ancestor_is_sesa_run_or_mcp() {
        return Err(NESTED_MSG.to_owned());
    }
    Ok(())
}

/// Walks up the parent processes looking for a `sesa run` or `sesa mcp`.
#[cfg(all(unix, not(target_os = "macos")))]
fn ancestor_is_sesa_run_or_mcp() -> bool {
    let mut pid = std::os::unix::process::parent_id();
    for _ in 0..64 {
        if pid <= 1 {
            break;
        }
        if is_sesa_run_or_mcp(pid) {
            return true;
        }
        let Some(pp) = parent_pid(pid) else { break };
        pid = pp;
    }
    false
}

/// Windows and macOS (no `/proc`): the chain of parents from the platform (Toolhelp, which
/// stops at reused pids; `proc_pidinfo`).
#[cfg(any(windows, target_os = "macos"))]
fn ancestor_is_sesa_run_or_mcp() -> bool {
    sesa_ipc::peer::process_chain(std::process::id())
        .iter()
        .skip(1)
        .any(|p| is_sesa_process(p) && runs_commands(&p.cmdline))
}

/// Whether the process is `sesa`: by its executable or, as on Linux, by the name it was
/// started under (a link or wrapper called `sesa`).
#[cfg(target_os = "macos")]
fn is_sesa_process(p: &sesa_ipc::peer::ProcessInfo) -> bool {
    p.exe.as_deref().is_some_and(is_sesa_binary)
        || p.cmdline.first().is_some_and(|a| is_sesa_binary(std::path::Path::new(a)))
}

/// Whether the process runs `sesa.exe`.
#[cfg(windows)]
fn is_sesa_process(p: &sesa_ipc::peer::ProcessInfo) -> bool {
    p.exe.as_deref().is_some_and(is_sesa_binary)
}

/// Whether the file is called `sesa`.
#[cfg(target_os = "macos")]
fn is_sesa_binary(exe: &std::path::Path) -> bool {
    exe.file_name().is_some_and(|n| n == "sesa")
}

/// Whether the executable is `sesa.exe`.
#[cfg(windows)]
fn is_sesa_binary(exe: &std::path::Path) -> bool {
    exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("sesa.exe"))
}

/// The first argument that is not an option names the subcommand.
#[cfg(any(windows, target_os = "macos"))]
fn runs_commands(cmdline: &[String]) -> bool {
    cmdline.iter().skip(1).find(|a| !a.starts_with('-')).is_some_and(|a| a == "run" || a == "mcp")
}

/// Parent pid from `/proc/<pid>/stat`.
#[cfg(all(unix, not(target_os = "macos")))]
fn parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (comm) state ppid ...`; comm may contain spaces and parentheses.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Whether the process is a `sesa run` or `sesa mcp`.
#[cfg(all(unix, not(target_os = "macos")))]
fn is_sesa_run_or_mcp(pid: u32) -> bool {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let mut args = raw.split(|b| *b == 0).filter(|a| !a.is_empty());
    let Some(argv0) = args.next() else {
        return false;
    };
    let base = argv0.rsplit(|b| *b == b'/').next().unwrap_or(argv0);
    if base != b"sesa" {
        return false;
    }
    // The first argument that is not an option names the subcommand.
    args.find(|a| !a.starts_with(b"-")).is_some_and(|a| a == b"run" || a == b"mcp")
}

#[cfg(test)]
mod argv_tests {
    use super::*;

    fn argv(a: &[&str]) -> ExecCommand {
        ExecCommand::Argv(a.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn sshpass_p_is_detected() {
        assert!(sshpass_password_argument(&argv(&["sshpass", "-p", "x", "ssh", "h"])));
        assert!(sshpass_password_argument(&argv(&["/usr/bin/sshpass", "-pSECRET", "ssh"])));
        assert!(sshpass_password_argument(&ExecCommand::Shell(
            "cd /tmp && sshpass -p 'x' ssh host".into()
        )));
        assert!(sshpass_password_argument(&argv(&["sh", "-c", "sshpass -p x ssh h"])));
        assert!(!sshpass_password_argument(&argv(&["sshpass", "-e", "ssh", "-p", "22", "h"])));
        assert!(!sshpass_password_argument(&argv(&["sshpass", "-f", "-p", "ssh"])));
        assert!(!sshpass_password_argument(&argv(&["ssh", "-p", "22", "h"])));
        assert!(!sshpass_password_argument(&ExecCommand::Shell("sshpass -e ssh -p 22 h".into())));
    }

    /// `sshpass -p` in every spelling, behind every separator and wrapper; the forms that keep
    /// the password out of the argument list stay allowed.
    #[test]
    fn sshpass_p_matrix() {
        let calls = [
            "{p} -p x ssh h",
            "{p} -px ssh h",
            "{p} -v -p x ssh h",
            "{p} -vp x ssh h",
            "{p} -P assphrase -p x ssh h",
            "{p} -p \"$PW\" ssh -p 22 h",
        ];
        let spellings = [
            "sshpass",
            "/usr/bin/sshpass",
            "\\sshpass",
            "'sshpass'",
            "\"sshpass\"",
            "s''shpass",
            "s\\shpass",
            "$'sshpass'",
        ];
        let frames = [
            "{c}",
            "A=1 {c}",
            "true && {c}",
            "true; {c}",
            "true\n{c}",
            "echo x | {c}",
            "echo $({c})",
            "echo `{c}`",
            "( {c} )",
            "env {c}",
            "timeout 30 {c}",
            "nohup setsid {c}",
            "sh -c '{c}'",
            "if true; then {c}; fi",
            "sh <<EOF\n{c}\nEOF",
        ];
        let mut missed = Vec::new();
        let mut n = 0;
        for call in calls {
            for sp in spellings {
                for f in frames {
                    let c = f.replace("{c}", &call.replace("{p}", sp));
                    n += 1;
                    if !sshpass_password_argument(&ExecCommand::Shell(c.clone())) {
                        missed.push(c.clone());
                    }
                    // the same line as the argument of a shell given as argv
                    if !sshpass_password_argument(&argv(&["sh", "-c", &c])) {
                        missed.push(format!("argv sh -c {c}"));
                    }
                }
            }
        }
        assert!(n > 500, "the matrix shrank to {n} cases");
        assert!(missed.is_empty(), "{} of {n}:\n{}", missed.len(), missed.join("\n---\n"));
        for ok in [
            "sshpass -e ssh -p 22 h",
            "sshpass -f /run/pw ssh -p 22 h",
            "sshpass -f/run/pw ssh -p 22 h",
            "sshpass -d 3 ssh -p 2222 h",
            "sshpass -v -e ssh -p 22 h",
            "sshpass -P assphrase -e ssh -p 22 h",
            "ssh -p 22 h",
            "scp -P 22 -p a h:b",
            "cp -p a b",
            "apt-get install -y sshpass",
        ] {
            for f in frames {
                let c = f.replace("{c}", ok);
                assert!(!sshpass_password_argument(&ExecCommand::Shell(c.clone())), "{c}");
            }
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn only_sesa_run_and_mcp_count_as_nesting() {
        let v = |a: &[&str]| a.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(runs_commands(&v(&["sesa.exe", "-v", "run", "--", "x"])));
        assert!(runs_commands(&v(&["sesa", "mcp"])));
        assert!(!runs_commands(&v(&["sesa", "doctor", "run"])));
        #[cfg(windows)]
        {
            assert!(is_sesa_binary(std::path::Path::new(r"C:\x\SESA.exe")));
            assert!(!is_sesa_binary(std::path::Path::new(r"C:\x\sesad.exe")));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(is_sesa_binary(std::path::Path::new("/usr/local/bin/sesa")));
            assert!(!is_sesa_binary(std::path::Path::new("/usr/local/bin/sesad")));
        }
        assert!(!ancestor_is_sesa_run_or_mcp());
    }

    // `/proc` only: not macOS.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn nesting_env_is_refused() {
        // Only the pure helper is testable without touching the process environment.
        assert!(!is_sesa_run_or_mcp(std::process::id()));
    }
}

#[cfg(all(test, windows))]
mod job_tests {
    use super::*;

    fn spec(command: &str, timeout: Option<Duration>) -> ExecSpec {
        let mut spec = ExecSpec::capture_only("t".into(), ExecCommand::Shell(command.into()));
        spec.capture = true;
        spec.timeout = timeout;
        spec
    }

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    async fn run(spec: ExecSpec) -> ExecOutcome {
        let inj = Injection::prepare(&spec, Vec::new(), &[]).unwrap();
        let mut sigs = Signals::install(true).unwrap();
        let nil = GrantId::from_uuid(uuid::Uuid::nil());
        execute(&spec, nil, &inj, OutputMode::Masked, &mut sigs).await.unwrap()
    }

    #[tokio::test]
    async fn a_shell_string_runs_in_cmd_with_its_quotes() {
        let mut sp = spec(r#"echo "a b"& exit /b 3"#, None);
        sp.shell = Some(shell::accepted_shell(Some("cmd")));
        let o = run(sp).await;
        assert_eq!(o.exit_code, 3, "{o:?}");
        assert!(o.stdout.contains(r#""a b""#), "{}", o.stdout);
    }

    #[tokio::test]
    async fn a_timeout_ends_the_whole_job() {
        let start = std::time::Instant::now();
        let mut sp = spec("ping -n 60 127.0.0.1", Some(Duration::from_secs(1)));
        sp.shell = Some(shell::accepted_shell(Some("cmd")));
        let o = run(sp).await;
        assert!(o.timed_out, "{o:?}");
        assert!(start.elapsed() < Duration::from_secs(20));
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[test]
    fn extraction_modes() {
        let out = b"tok_abcdef123\nsecond line\n";
        assert_eq!(extract_value(&Extract::FirstLine, out).as_deref(), Some("tok_abcdef123"));
        assert_eq!(extract_value(&Extract::Stdout, b"abcdef\n\n").as_deref(), Some("abcdef"));
        assert_eq!(
            extract_value(
                &Extract::Regex(r#""token":\s*"(\w+)""#.into()),
                br#"{"token": "abc123xyz"}"#
            )
            .as_deref(),
            Some("abc123xyz")
        );
        assert_eq!(
            extract_value(&Extract::Regex(r"tok_\w+".into()), out).as_deref(),
            Some("tok_abcdef123")
        );
    }

    #[test]
    fn extraction_failures() {
        assert!(extract_value(&Extract::Stdout, b"").is_none());
        assert!(extract_value(&Extract::Stdout, b"\n").is_none());
        assert!(extract_value(&Extract::FirstLine, b"").is_none());
        assert!(extract_value(&Extract::Regex("x(\\d+)".into()), b"nothing").is_none());
        assert!(extract_value(&Extract::Regex("(".into()), b"x").is_none());
        assert!(extract_value(&Extract::Stdout, &[0xff, 0xfe, 0x41, 0x42, 0x43]).is_none());
        // too short to be masked reliably
        assert!(extract_value(&Extract::Stdout, b"abc\n").is_none());
    }
}

// Unix only: raises signals and checks process groups (Windows: see `sys` and `job_tests`).
#[cfg(all(test, unix))]
mod signal_tests {
    use super::*;

    /// The tests share the process-wide handlers of SIGHUP.
    static SIGNAL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A signal that arrives after the handlers exist but before the command is spawned is
    /// reported by `pending` (and consumed), so the run can stop instead of spawning.
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn signal_before_spawn_is_pending() {
        let _g = SIGNAL_TESTS.lock().await;
        let mut sigs = Signals::install(false).unwrap();
        assert_eq!(sigs.pending(), None);
        // SAFETY: SIGHUP has a handler (ours) for the duration of this test.
        unsafe { libc::raise(libc::SIGHUP) };
        let mut got = None;
        for _ in 0..200 {
            got = sigs.pending();
            if got.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(got, Some(1));
        assert_eq!(sigs.fired, Some(1));
        assert_eq!(sigs.pending(), None, "consumed");
        let o = interrupted_outcome(GrantId::from_uuid(uuid::Uuid::nil()), OutputMode::Masked, 1);
        assert_eq!(o.exit_code, 129);
    }

    /// `group` runs stop the whole process group of the command on a signal.
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn group_run_kills_the_process_group() {
        let _g = SIGNAL_TESTS.lock().await;
        let mut spec =
            ExecSpec::capture_only("t".into(), ExecCommand::Shell("sleep 30 & wait".into()));
        spec.capture = true;
        let (mut cmd, _) = make_command(&spec).unwrap();
        cmd.process_group(0).kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        let pid = child.id();
        let mut sigs = Signals::install(true).unwrap();
        let task = tokio::spawn(async move {
            let r = wait_child(&mut child, pid, &spec, &mut sigs).await;
            (r.map(|(s, _)| exit_code(s)), sigs.fired)
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // SAFETY: SIGHUP has a handler (ours).
        unsafe { libc::raise(libc::SIGHUP) };
        let (code, fired) = task.await.unwrap();
        assert_eq!(fired, Some(1));
        assert_eq!(code.unwrap(), 128 + 15, "stopped with SIGTERM");
    }

    fn su_spec(prefix: &[&str]) -> ExecSpec {
        let mut spec = ExecSpec::capture_only("t".into(), ExecCommand::Shell("true".into()));
        spec.capture = true;
        spec.ssh = Some(crate::ssh_exec::SshPlan {
            prefix: prefix.iter().map(|s| (*s).to_owned()).collect(),
            command: "id".into(),
            env: Vec::new(),
            proxy_auth: None,
            sshpass_id: None,
            sshpass: None,
            copy: None,
            session: None,
            shell: crate::ssh_exec::RemoteShell::default(),
            su: Some(crate::ssh_exec::SuPlan {
                user: "root".into(),
                marker: "SESA-SU-READY-t".into(),
                password_id: None,
                password: None,
                tail: Vec::new(),
                ssh_program: prefix[0].to_owned(),
                sshpass_program: None,
                report: crate::ssh_exec::SuReport::default(),
            }),
        });
        spec
    }

    /// `ssh_su_exec` runs ssh in its own process group, which a terminal's Ctrl-C does not
    /// reach: the signals are forwarded to that group (also without `group`/capture mode).
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn su_runs_forward_sigint_to_their_process_group() {
        let _g = SIGNAL_TESTS.lock().await;
        // `sh -c 'sleep 30' x <remote command>`: stands in for ssh
        let mut spec = su_spec(&["sh", "-c", "sleep 30", "sesa-test"]);
        let argv = spec.ssh.as_ref().unwrap().su_argv("id");
        spec.command = ExecCommand::Argv(argv);
        let inj = Injection::prepare(&spec, Vec::new(), &[]).unwrap();
        let mut sigs = Signals::install(false).unwrap();
        let task = tokio::spawn(async move {
            let nil = GrantId::from_uuid(uuid::Uuid::nil());
            let r = execute_su(&spec, nil, &inj, OutputMode::Masked, &mut sigs).await;
            sigs.finish();
            r
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        // SAFETY: SIGINT has a handler (ours) while the run exists.
        unsafe { libc::raise(libc::SIGINT) };
        let o = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the run ends after SIGINT")
            .unwrap()
            .unwrap();
        assert_eq!(o.exit_code, 128 + 2, "{o:?}");
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// A grant without values and files stages nothing: no stage connection, the plain su
    /// command runs once.
    #[tokio::test]
    async fn su_without_values_or_files_is_not_staged() {
        let _g = SIGNAL_TESTS.lock().await;
        // `printf '%s\n' <remote command>` stands in for ssh and prints what it was asked
        let mut spec = su_spec(&["printf", "%s\n"]);
        let inj = Injection::prepare(&spec, Vec::new(), &[]).unwrap();
        let mut sigs = Signals::install(false).unwrap();
        let nil = GrantId::from_uuid(uuid::Uuid::nil());
        let (r, failed) = execute_su_staged(
            &mut spec,
            Vec::new(),
            Vec::new(),
            nil,
            &inj,
            OutputMode::Masked,
            &mut sigs,
        )
        .await;
        sigs.finish();
        let o = r.unwrap();
        assert!(failed.is_none());
        assert!(!o.su_staged);
        assert!(o.stdout.contains(" sesa-su root "), "{}", o.stdout);
        assert!(!o.stdout.contains("sesa-stage"), "{}", o.stdout);
    }

    /// A signal between the exit of the command and the end of the run is not swallowed:
    /// `finish` polls first and records it for the top level.
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn finish_polls_and_records_the_signal() {
        let _g = SIGNAL_TESTS.lock().await;
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut sigs = Signals::install(true).unwrap();
        // SAFETY: SIGHUP has a handler (ours).
        unsafe { libc::raise(libc::SIGHUP) };
        tokio::time::sleep(Duration::from_millis(100)).await;
        sigs.finish();
        assert_eq!(PENDING_SIGNAL.load(std::sync::atomic::Ordering::SeqCst), 1);
        // while the run is still registered, the top level does not raise (another run may be active)
        raise_pending_signal();
        assert_eq!(PENDING_SIGNAL.load(std::sync::atomic::Ordering::SeqCst), 1);
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// An early return that never calls `finish` still records a queued signal (Drop).
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn drop_records_a_queued_signal() {
        let _g = SIGNAL_TESTS.lock().await;
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let sigs = Signals::install(true).unwrap();
        // SAFETY: SIGTERM has a handler (ours).
        unsafe { libc::raise(libc::SIGTERM) };
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(sigs);
        assert_eq!(PENDING_SIGNAL.load(std::sync::atomic::Ordering::SeqCst), 15);
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// With two concurrent runs the first one to finish does not end the process.
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn only_the_last_run_raises() {
        let _g = SIGNAL_TESTS.lock().await;
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut a = Signals::install(true).unwrap();
        let b = Signals::install(true).unwrap();
        // SAFETY: SIGHUP has a handler (ours).
        unsafe { libc::raise(libc::SIGHUP) };
        tokio::time::sleep(Duration::from_millis(100)).await;
        a.finish();
        drop(a);
        // `b` is still active: nothing is raised and the signal stays recorded
        raise_pending_signal();
        assert_eq!(PENDING_SIGNAL.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(b);
        PENDING_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// An inherited `SIG_IGN` is neither overridden by the handlers nor turned into a kill. Runs in
    /// a child process (the disposition is process-wide and tokio installs its handler once).
    #[test]
    fn ignored_signals_stay_ignored() {
        let exe = std::env::current_exe().unwrap();
        let st = std::process::Command::new(exe)
            .args(["--exact", "exec::signal_tests::ignored_child", "--nocapture"])
            .env("SESA_TEST_SIGHUP_IGNORED", "1")
            .status()
            .unwrap();
        assert!(st.success(), "child: {st}");
    }

    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    #[tokio::test]
    async fn ignored_child() {
        if std::env::var_os("SESA_TEST_SIGHUP_IGNORED").is_none() {
            return;
        }
        sesa_pty::keep_ignored(libc::SIGHUP);
        let sigs = Signals::install(true).unwrap();
        assert!(sesa_pty::signal_ignored(libc::SIGHUP), "handler overrode SIG_IGN");
        // would kill this process if the ignored signal were raised with the default action
        crate::sys::raise_default(libc::SIGHUP);
        // SAFETY: SIGHUP is ignored.
        unsafe { libc::raise(libc::SIGHUP) };
        drop(sigs);
    }
}

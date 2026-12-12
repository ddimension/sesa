//! Runs a command with secrets injected into its environment, masks and limits its output and
//! enforces the grant's [`OutputMode`]. Shared by `sesa run` (streaming) and the MCP server
//! (captured). Secret values live only in the child's environment and the masker.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use sesa_core::ids::{GrantId, RequestId};
use sesa_core::model::{AccessMode, OutputMode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::masker::Masker;
use crate::{AccessOutcome, AccessParams, Client, ENV_AGENT, ENV_TOKEN, ENV_TOKEN_FILE};

/// Default cap per captured stream.
pub const DEFAULT_MAX_OUTPUT: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub enum ExecCommand {
    /// Program and arguments, executed directly.
    Argv(Vec<String>),
    /// Executed as `sh -c <string>`.
    Shell(String),
}

impl ExecCommand {
    /// The command line as sent to the daemon (argv is shell-quoted and joined).
    pub fn display(&self) -> String {
        match self {
            Self::Argv(a) => shell_join(a),
            Self::Shell(s) => s.clone(),
        }
    }
}

/// Quotes one word for a POSIX shell.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c))
    {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone)]
pub struct ExecSpec {
    pub item: String,
    pub mapping: String,
    pub reason: String,
    pub command: ExecCommand,
    pub cwd: Option<PathBuf>,
    /// Remove `SESA_TOKEN` / `SESA_TOKEN_FILE` / `SESA_AGENT` from the child environment.
    pub env_clear_tokens: bool,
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
}

impl ExecSpec {
    pub fn new(item: String, mapping: String, reason: String, command: ExecCommand) -> Self {
        Self {
            item,
            mapping,
            reason,
            command,
            cwd: None,
            env_clear_tokens: true,
            timeout: None,
            capture: false,
            mask: true,
            wait: true,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub grant_id: GrantId,
    /// Exit code (`128+n` after a signal). With [`OutputMode::None`] only 0 or 1.
    pub exit_code: i32,
    /// Masked output (capture mode and [`OutputMode::Masked`] only; otherwise empty).
    pub stdout: String,
    pub stderr: String,
    /// Output was cut at `max_output`.
    pub truncated: bool,
    pub timed_out: bool,
    pub output_mode: OutputMode,
    /// Values shorter than the masker minimum, which are not masked.
    pub unmasked_short: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecResult {
    Ran(Box<ExecOutcome>),
    Pending { request_id: RequestId },
    Denied { reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error(transparent)]
    Client(#[from] crate::Error),
    #[error("cannot run `{program}`: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ExecError {
    /// Shell-style exit code for spawn failures (127 not found, 126 otherwise).
    pub fn spawn_exit_code(&self) -> Option<u8> {
        match self {
            Self::Spawn { source, .. } => Some(if source.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            }),
            _ => None,
        }
    }
}

/// Requests access (waiting for approval if `spec.wait`), runs the command with the values in
/// its environment and returns the outcome limited to what the grant's output mode allows.
pub async fn run_with_secrets(client: &Client, spec: ExecSpec) -> Result<ExecResult, ExecError> {
    let params = AccessParams {
        item: spec.item.clone(),
        mapping: spec.mapping.clone(),
        reason: spec.reason.clone(),
        mode: AccessMode::Exec,
        wait: spec.wait,
        command: Some(spec.command.display()),
        dry_run: false,
    };
    let out = if spec.wait {
        client.access_blocking(params).await?
    } else {
        client.access(params).await?
    };
    match out {
        AccessOutcome::Pending { request_id } => Ok(ExecResult::Pending { request_id }),
        AccessOutcome::Denied { reason } => Ok(ExecResult::Denied { reason }),
        AccessOutcome::Granted {
            grant_id,
            values,
            output_mode,
            ..
        } => {
            let o = execute(&spec, grant_id, &values, output_mode).await?;
            Ok(ExecResult::Ran(Box::new(o)))
        }
    }
}

fn make_command(spec: &ExecSpec) -> (tokio::process::Command, String) {
    let (mut cmd, name) = match &spec.command {
        ExecCommand::Argv(a) => {
            let mut c = tokio::process::Command::new(&a[0]);
            c.args(&a[1..]);
            (c, a[0].clone())
        }
        ExecCommand::Shell(s) => {
            let mut c = tokio::process::Command::new("sh");
            c.arg("-c").arg(s);
            (c, "sh".to_owned())
        }
    };
    if let Some(d) = &spec.cwd {
        cmd.current_dir(d);
    }
    if spec.env_clear_tokens {
        cmd.env_remove(ENV_TOKEN)
            .env_remove(ENV_TOKEN_FILE)
            .env_remove(ENV_AGENT);
    }
    (cmd, name)
}

async fn execute(
    spec: &ExecSpec,
    grant_id: GrantId,
    values: &[(String, crate::SecretValue)],
    mode: OutputMode,
) -> Result<ExecOutcome, ExecError> {
    let make_masker = || {
        if spec.mask {
            Masker::new(values.iter().map(|(_, v)| v.expose()))
        } else {
            Masker::new(std::iter::empty())
        }
    };
    let unmasked_short = if spec.mask {
        make_masker().skipped_short()
    } else {
        0
    };
    let (mut cmd, name) = make_command(spec);
    for (k, v) in values {
        cmd.env(k, v.expose());
    }
    cmd.kill_on_drop(spec.capture || spec.timeout.is_some());
    if spec.capture || spec.timeout.is_some() {
        cmd.process_group(0);
    }
    // Output only reaches the caller in masked mode; otherwise it is drained and dropped.
    let show = mode == OutputMode::Masked;
    let inherit_out = !spec.capture && show && !spec.mask;
    if spec.capture {
        cmd.stdin(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit());
    }
    if inherit_out {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|source| ExecError::Spawn {
        program: name,
        source,
    })?;
    let cap = if spec.capture && show {
        spec.max_output
    } else {
        0
    };
    let mut pumps = Vec::new();
    if !inherit_out {
        if let Some(o) = child.stdout.take() {
            pumps.push(tokio::spawn(pump(
                o,
                sink(spec, show, false),
                make_masker(),
                cap,
            )));
        }
        if let Some(e) = child.stderr.take() {
            pumps.push(tokio::spawn(pump(
                e,
                sink(spec, show, true),
                make_masker(),
                cap,
            )));
        }
    }
    let pid = child.id();
    let (status, timed_out) = wait_child(&mut child, pid, spec).await?;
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
    let text = |i: usize| {
        bufs.get(i)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default()
    };
    let raw = exit_code(status);
    let exit_code = if mode == OutputMode::None {
        i32::from(raw != 0)
    } else {
        raw
    };
    Ok(ExecOutcome {
        grant_id,
        exit_code,
        stdout: text(0),
        stderr: text(1),
        truncated,
        timed_out,
        output_mode: mode,
        unmasked_short,
    })
}

enum Sink {
    Capture,
    Stdout,
    Stderr,
    Discard,
}

fn sink(spec: &ExecSpec, show: bool, stderr: bool) -> Sink {
    match (spec.capture, show, stderr) {
        (_, false, _) => Sink::Discard,
        (true, true, _) => Sink::Capture,
        (false, true, false) => Sink::Stdout,
        (false, true, true) => Sink::Stderr,
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .map(|c| c & 0xff)
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

async fn wait_child(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    spec: &ExecSpec,
) -> Result<(std::process::ExitStatus, bool), ExecError> {
    use std::io::IsTerminal;
    use tokio::signal::unix::{SignalKind, signal};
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
    let (mut sigint, mut sigterm) = if spec.capture {
        (None, None)
    } else {
        (
            Some(signal(SignalKind::interrupt())?),
            Some(signal(SignalKind::terminate())?),
        )
    };
    let tty_stdin = std::io::stdin().is_terminal();
    async fn recv(s: &mut Option<tokio::signal::unix::Signal>) {
        match s {
            Some(s) => {
                s.recv().await;
            }
            None => std::future::pending().await,
        }
    }
    loop {
        tokio::select! {
            st = child.wait() => return Ok((st?, false)),
            () = &mut timeout => {
                if let Some(p) = pid {
                    let _ = crate::sys::signal_group(p, KILL);
                }
                let _ = child.start_kill();
                return Ok((child.wait().await?, true));
            }
            () = recv(&mut sigint) => {
                // A terminal delivers Ctrl-C to the whole foreground group itself.
                if !tty_stdin && let Some(p) = pid { let _ = crate::sys::signal_process(p, INT); }
            }
            () = recv(&mut sigterm) => {
                if let Some(p) = pid { let _ = crate::sys::signal_process(p, TERM); }
            }
        }
    }
}

/// Copies `r` through the masker into the sink; captured bytes are capped at `cap` (the rest
/// is read and dropped so the child never blocks). Returns `(captured, truncated)`.
async fn pump<R: AsyncRead + Unpin>(
    mut r: R,
    sink: Sink,
    mut m: Masker,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = vec![0u8; 8192];
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut so = tokio::io::stdout();
    let mut se = tokio::io::stderr();
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let out = m.feed(&buf[..n]);
        emit(
            &sink,
            &out,
            &mut kept,
            cap,
            &mut truncated,
            &mut so,
            &mut se,
        )
        .await?;
    }
    let rest = m.finish();
    emit(
        &sink,
        &rest,
        &mut kept,
        cap,
        &mut truncated,
        &mut so,
        &mut se,
    )
    .await?;
    Ok((kept, truncated))
}

async fn emit(
    sink: &Sink,
    out: &[u8],
    kept: &mut Vec<u8>,
    cap: usize,
    truncated: &mut bool,
    so: &mut (impl AsyncWrite + Unpin),
    se: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    match sink {
        Sink::Discard => {}
        Sink::Capture => {
            let room = cap.saturating_sub(kept.len());
            if out.len() > room {
                *truncated = true;
            }
            kept.extend_from_slice(&out[..out.len().min(room)]);
        }
        Sink::Stdout => {
            so.write_all(out).await?;
            so.flush().await?;
        }
        Sink::Stderr => {
            se.write_all(out).await?;
            se.flush().await?;
        }
    }
    Ok(())
}

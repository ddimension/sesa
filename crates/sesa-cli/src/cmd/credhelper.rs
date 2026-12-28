//! Docker and git credential helpers (ADR 0017): `docker-credential-sesa`,
//! `git-credential-sesa` (the `sesa` binary under another file name) and the hidden
//! `sesa credential-helper <docker|git> <action>`.
//!
//! The helper is a short-lived client of the daemon. Values travel from the daemon to the
//! helper and from there to stdout only: never into argv, logs or error messages.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::PathBuf;

use sesa_client::proto::{ClientKind, HelperKind, HelperOp, HelperOutcome, Response};
use sesa_client::{Client, Error, HelperParams};
use sesa_core::credential::{DOCKER_NOT_FOUND, DockerCreds, GitInput, format_git_get};

use crate::ctx::Ctx;

/// Longest accepted stdin.
const MAX_STDIN: u64 = 1 << 20;

/// Helper selected by the executable name (`docker-credential-sesa`, `git-credential-sesa`,
/// also with a `.exe` suffix), `None` for a normal `sesa` invocation.
pub fn argv0_kind(argv0: &OsStr) -> Option<HelperKind> {
    let name = std::path::Path::new(argv0).file_name()?.to_str()?;
    let name = name.strip_suffix(".exe").unwrap_or(name);
    match name {
        "docker-credential-sesa" => Some(HelperKind::Docker),
        "git-credential-sesa" => Some(HelperKind::Git),
        _ => None,
    }
}

/// Entry for the argv0 dispatch (before clap): `<helper> <action>`.
pub fn run_argv0(kind: HelperKind, args: &[std::ffi::OsString]) -> u8 {
    let action = args.get(1).and_then(|a| a.to_str()).unwrap_or("");
    if action == "--version" || action == "version" {
        println!("{}-sesa {}", kind.command_name(), env!("CARGO_PKG_VERSION"));
        return 0;
    }
    let Ok(ctx) = Ctx::new(None, None, true) else {
        eprintln!("sesa: cannot resolve the configuration paths");
        return 1;
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sesa: cannot start runtime: {e}");
            return 1;
        }
    };
    rt.block_on(run(&ctx, kind, action))
}

/// Reads stdin up to `MAX_STDIN` bytes.
fn read_stdin() -> Result<String, String> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take(MAX_STDIN + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    if buf.len() as u64 > MAX_STDIN {
        return Err("input too large".into());
    }
    String::from_utf8(buf).map_err(|_| "input is not valid UTF-8".to_owned())
}

/// Agent credentials of this process, only when explicitly configured: `SESA_AGENT`,
/// `SESA_TOKEN_FILE`, `SESA_TOKEN` or the project pairing (`.sesa/agent.toml`). The default
/// token file is deliberately not used: without an identity the daemon attributes the caller.
fn explicit_creds(ctx: &Ctx) -> Option<sesa_client::AgentCreds> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let t = crate::cli::TokenArg {
        agent: None,
        key_file: None,
        token_file: None,
        oidc_token_env: None,
        oidc_token_file: None,
    };
    if env(sesa_client::ENV_AGENT).is_some()
        || env(sesa_client::ENV_TOKEN_FILE).is_some()
        || env(sesa_client::ENV_TOKEN).is_some()
    {
        return sesa_client::load_creds(&t.sources(), &ctx.paths.config_file, |k| {
            std::env::var(k).ok()
        })
        .ok();
    }
    ctx.project_creds(&t)
}

/// Connects with explicit agent credentials if configured, else as credential helper.
async fn connect(ctx: &Ctx, kind: HelperKind) -> Result<Client, String> {
    ctx.ensure_daemon().await;
    if let Some(creds) = explicit_creds(ctx)
        && let Ok(c) = Client::connect_creds(&ctx.paths.socket, &creds, ClientKind::Cli).await
    {
        return Ok(c);
    }
    Client::connect_helper(&ctx.paths.socket, kind, ClientKind::Cli).await.map_err(|e| match e {
        Error::Connect { .. } => "sesad is not reachable".to_owned(),
        other => other.to_string(),
    })
}

/// One line without control characters for stderr / stdout messages.
fn one_line(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(300).collect()
}

/// Outcome of one helper request.
enum Answer {
    /// A stored credential.
    Found {
        /// Account name.
        username: String,
        /// The secret in clear, for the helper protocol.
        secret: String,
    },
    /// No credential for the target.
    NotFound,
    /// Store or erase finished.
    Done,
    /// `(server, username)` pairs.
    List(Vec<(String, String)>),
    /// Failure with a one-line message.
    Failed(String),
}

/// Sends one helper request to the daemon.
async fn ask(ctx: &Ctx, kind: HelperKind, p: HelperParams) -> Answer {
    let c = match connect(ctx, kind).await {
        Ok(c) => c,
        Err(m) => return Answer::Failed(format!("sesa: {m}")),
    };
    match c.helper_credential(p).await {
        Ok(Response::Helper { outcome, username, secret, list, .. }) => match outcome {
            HelperOutcome::Found => match (username, secret) {
                (Some(u), Some(s)) => Answer::Found { username: u, secret: s.expose().to_owned() },
                _ => Answer::Failed("sesa: the daemon returned no credential".into()),
            },
            HelperOutcome::NotFound => Answer::NotFound,
            HelperOutcome::Listed => {
                Answer::List(list.into_iter().map(|e| (e.server, e.username)).collect())
            }
            HelperOutcome::Stored | HelperOutcome::Unchanged | HelperOutcome::Erased => {
                Answer::Done
            }
        },
        Ok(Response::AccessDenied { reason }) => {
            Answer::Failed(format!("sesa: {}", one_line(&reason)))
        }
        Ok(other) => Answer::Failed(format!("sesa: unexpected answer ({})", other.type_name())),
        Err(Error::Server { message, .. }) => {
            Answer::Failed(format!("sesa: {}", one_line(&message)))
        }
        Err(e) => Answer::Failed(format!("sesa: {}", one_line(&e.to_string()))),
    }
}

/// Helper request with only kind, operation and target set.
const fn params(kind: HelperKind, op: HelperOp, target: String) -> HelperParams {
    HelperParams {
        helper: kind,
        op,
        target,
        protocol: None,
        path: None,
        username: None,
        secret: None,
        import: false,
    }
}

/// Runs one helper action; returns the process exit code.
pub async fn run(ctx: &Ctx, kind: HelperKind, action: &str) -> u8 {
    let Some(op) = HelperOp::parse(action) else {
        eprintln!("sesa: unknown credential helper action `{}`", one_line(action));
        return 1;
    };
    match kind {
        HelperKind::Docker => docker(ctx, op).await,
        HelperKind::Git => git(ctx, op).await,
        HelperKind::Vault => {
            eprintln!("sesa: the Vault API is not a credential helper");
            1
        }
    }
}

/// Failure output: docker shows stdout in its error text (stderr is discarded), so the message
/// goes to both.
fn docker_fail(msg: &str) -> u8 {
    println!("{msg}");
    eprintln!("{msg}");
    1
}

/// Handles one docker credential helper action; returns the exit code.
async fn docker(ctx: &Ctx, op: HelperOp) -> u8 {
    let kind = HelperKind::Docker;
    let input = match read_stdin() {
        Ok(i) => i,
        Err(m) => return docker_fail(&format!("sesa: {m}")),
    };
    match op {
        HelperOp::Get => {
            let server = input.trim().to_owned();
            if server.is_empty() {
                return docker_fail("sesa: no server URL on stdin");
            }
            match ask(ctx, kind, params(kind, op, server.clone())).await {
                Answer::Found { username, secret } => {
                    let out = DockerCreds { server_url: server, username, secret };
                    match serde_json::to_string(&out) {
                        Ok(j) => {
                            let mut so = std::io::stdout().lock();
                            let _ = writeln!(so, "{j}");
                            let _ = so.flush();
                            0
                        }
                        Err(_) => docker_fail("sesa: cannot encode the credential"),
                    }
                }
                Answer::NotFound => {
                    println!("{DOCKER_NOT_FOUND}");
                    1
                }
                Answer::Failed(m) => docker_fail(&m),
                _ => docker_fail("sesa: unexpected answer"),
            }
        }
        HelperOp::Store => {
            let c: DockerCreds = match serde_json::from_str(&input) {
                Ok(c) => c,
                Err(_) => return docker_fail("sesa: invalid JSON on stdin"),
            };
            let mut p = params(kind, op, c.server_url);
            p.username = Some(c.username);
            p.secret = Some(secrecy::SecretString::from(c.secret));
            match ask(ctx, kind, p).await {
                Answer::Done => 0,
                Answer::Failed(m) => docker_fail(&m),
                _ => docker_fail("sesa: unexpected answer"),
            }
        }
        HelperOp::Erase => {
            // Never deletes anything in the vault; a failure must not break `docker logout`.
            if let Answer::Failed(m) =
                ask(ctx, kind, params(kind, op, input.trim().to_owned())).await
            {
                eprintln!("{m}");
            }
            0
        }
        HelperOp::List => match ask(ctx, kind, params(kind, op, String::new())).await {
            Answer::List(l) => {
                let map: std::collections::BTreeMap<String, String> = l.into_iter().collect();
                println!("{}", serde_json::to_string(&map).unwrap_or_else(|_| "{}".into()));
                0
            }
            Answer::Failed(m) => docker_fail(&m),
            _ => docker_fail("sesa: unexpected answer"),
        },
    }
}

/// Handles one git credential helper action; returns the exit code.
async fn git(ctx: &Ctx, op: HelperOp) -> u8 {
    let kind = HelperKind::Git;
    if op == HelperOp::List {
        eprintln!("sesa: git has no `list` action");
        return 1;
    }
    let input = match read_stdin() {
        Ok(i) => i,
        Err(m) => {
            eprintln!("sesa: {m}");
            return 1;
        }
    };
    let g = match GitInput::parse(&input) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("sesa: {e}");
            return 1;
        }
    };
    // Without a host git has nothing to match (e.g. `credential.helper` used for a file URL).
    let Some(host) = g.host.clone().filter(|h| !h.is_empty()) else {
        return 0;
    };
    let mut p = params(kind, op, host);
    p.protocol = g.protocol.clone();
    p.path = g.path.clone();
    p.username = g.username.clone();
    match op {
        HelperOp::Get => match ask(ctx, kind, p).await {
            Answer::Found { username, secret } => match format_git_get(&username, &secret) {
                Ok(text) => {
                    let mut so = std::io::stdout().lock();
                    let _ = so.write_all(text.as_bytes());
                    let _ = so.flush();
                    0
                }
                Err(e) => {
                    eprintln!("sesa: {e}");
                    1
                }
            },
            // Nothing to offer: git continues with the next helper or prompts.
            Answer::NotFound => 0,
            Answer::Failed(m) => {
                eprintln!("{m}");
                1
            }
            _ => 1,
        },
        HelperOp::Store => {
            let Some(pw) = g.password.clone().filter(|p| !p.is_empty()) else {
                return 0;
            };
            if g.username.as_deref().is_none_or(str::is_empty) {
                return 0;
            }
            p.secret = Some(secrecy::SecretString::from(pw));
            match ask(ctx, kind, p).await {
                Answer::Done => 0,
                Answer::Failed(m) => {
                    eprintln!("{m}");
                    1
                }
                _ => 1,
            }
        }
        _ => {
            if let Answer::Failed(m) = ask(ctx, kind, p).await {
                eprintln!("{m}");
            }
            0
        }
    }
}

/// File name of the helper link (`docker-credential-sesa`, `git-credential-sesa`).
pub fn helper_name(kind: HelperKind) -> String {
    format!("{}-sesa", kind.command_name())
}

/// `which`-style lookup of an executable on `PATH`.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&path).map(|d| d.join(&file)).find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv0_dispatch() {
        let k = |s: &str| argv0_kind(OsStr::new(s));
        assert_eq!(k("docker-credential-sesa"), Some(HelperKind::Docker));
        assert_eq!(k("/home/u/bin/docker-credential-sesa"), Some(HelperKind::Docker));
        assert_eq!(k("git-credential-sesa"), Some(HelperKind::Git));
        assert_eq!(k("git-credential-sesa.exe"), Some(HelperKind::Git));
        assert_eq!(k("docker-credential-sesa.exe"), Some(HelperKind::Docker));
        assert_eq!(k("sesa"), None);
        assert_eq!(k("docker-credential-other"), None);
        assert_eq!(k(""), None);
    }

    #[test]
    fn helper_names() {
        assert_eq!(helper_name(HelperKind::Docker), "docker-credential-sesa");
        assert_eq!(helper_name(HelperKind::Git), "git-credential-sesa");
    }
}

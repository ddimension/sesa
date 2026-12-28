//! `sesa vault token|status` and `sesa run --vault` (ADR 0026): hand a short-lived token of the
//! Vault-compatible API to a tool such as Terraform.

use std::io::IsTerminal;
use std::path::PathBuf;

use sesa_client::config_edit::ConfigFile;
use sesa_client::proto::{Request, Response};

use super::vault_bridge::Bridge;
use crate::cli::{RunArgs, TokenArg, VaultCmd};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};

/// Client timeout the Vault clients get when `VAULT_CLIENT_TIMEOUT` is unset: the first read
/// of an item waits for the approval, the Vault default (60 s) would cut it short.
pub const CLIENT_TIMEOUT_SECS: &str = "300";

/// `sesa vault`.
pub async fn run(ctx: &Ctx, cmd: VaultCmd) -> Res<u8> {
    match cmd {
        VaultCmd::Token { ttl, token } => token_cmd(ctx, ttl, &token).await,
        VaultCmd::Status => status(ctx),
    }
}

/// `(enabled, socket, relay host)` from the configuration; works without a running daemon.
pub fn endpoint(ctx: &Ctx) -> Res<(bool, PathBuf, bool)> {
    // Job containers of a CI runner host have no configuration file: the runner sets the path of
    // the jobs Vault API socket (ADR 0030).
    if let Some(p) = std::env::var_os("SESA_VAULT_SOCKET").filter(|p| !p.is_empty()) {
        return Ok((true, PathBuf::from(p), true));
    }
    let cfg = ConfigFile::load(&ctx.paths.config_file)?.config()?;
    if cfg.is_relay() {
        let s = cfg.relay_vault_socket(&ctx.paths.socket);
        return Ok((s.is_some(), cfg.vault_socket(&ctx.paths.socket), true));
    }
    Ok((cfg.vault_api.enabled, cfg.vault_socket(&ctx.paths.socket), false))
}

/// Error with a hint how to enable the Vault API.
fn not_enabled(relay: bool) -> CliError {
    CliError::err("the Vault API is not enabled").hint(if relay {
        "relay host: set `vault_api = true` in [relay] (and enable [vault_api] on the desktop)"
    } else {
        "set `enabled = true` in [vault_api] (config file, or Settings in the GUI)"
    })
}

/// Requests a token; returns `(token, ttl_secs, socket)`.
pub async fn issue(
    ctx: &Ctx,
    ttl: Option<u64>,
    t: &TokenArg,
) -> Res<(sesa_client::proto::SecretValue, u64, PathBuf)> {
    let (enabled, sock, relay) = endpoint(ctx)?;
    if !enabled {
        return Err(not_enabled(relay));
    }
    let c = ctx.agent(t).await?;
    match c.call(Request::VaultToken { ttl_secs: ttl }).await? {
        Response::VaultToken { token, ttl_secs, .. } => Ok((token, ttl_secs, sock)),
        r => Err(CliError::err(format!("unexpected answer: {}", r.type_name()))),
    }
}

/// `sesa vault token`.
async fn token_cmd(ctx: &Ctx, ttl: Option<String>, t: &TokenArg) -> Res<u8> {
    let ttl = ttl.map(|s| sesa_core::duration::parse_secs(&s)).transpose()?;
    let (token, ttl, sock) = issue(ctx, ttl, t).await?;
    if std::io::stdout().is_terminal() {
        eprintln!(
            "sesa: warning: the token is printed to the terminal; prefer `sesa run --vault -- CMD` \
             or pipe it (`sesa vault token | ...`)"
        );
    }
    if cfg!(windows) {
        eprintln!(
            "sesa: token valid for {ttl}s; tools on Windows cannot open the daemon's pipe: use `sesa run --vault -- CMD`"
        );
    } else {
        eprintln!("sesa: token valid for {ttl}s; VAULT_ADDR=unix://{}", sock.display());
    }
    println!("{}", token.expose());
    Ok(EXIT_OK)
}

/// `sesa vault status`.
fn status(ctx: &Ctx) -> Res<u8> {
    let (enabled, sock, relay) = endpoint(ctx)?;
    println!(
        "vault api{}: {}",
        if relay { " (relay host)" } else { "" },
        if enabled { "enabled" } else { "disabled" }
    );
    println!("socket:    {}", sock.display());
    if cfg!(windows) {
        println!(
            "use:       `sesa run --vault -- CMD` bridges 127.0.0.1 to the pipe while the command runs"
        );
    } else {
        println!("VAULT_ADDR=unix://{}", sock.display());
        println!(
            "tcp tools: `sesa run --vault-tcp -- CMD` bridges to 127.0.0.1 while the command runs"
        );
    }
    if enabled {
        println!("use:       sesa run --vault -- terraform plan");
    }
    Ok(EXIT_OK)
}

/// `sesa run --vault -- CMD`: token only in the child's environment, revoked afterwards.
pub async fn run_vault(ctx: &Ctx, a: &RunArgs) -> Res<u8> {
    let (token, _ttl, sock) = issue(ctx, None, &a.access.token).await?;
    // --vault-tcp: an ephemeral loopback bridge that lives as long as the child.
    // Windows: the tools cannot open the daemon's pipe, so they always get the loopback bridge
    let bridge = if a.vault_tcp || cfg!(windows) {
        match Bridge::start(sock.clone()).await {
            Ok(b) => Some(b),
            Err(e) => {
                revoke(ctx, a, &token).await;
                return Err(CliError::err(format!("cannot open the loopback bridge: {e}")));
            }
        }
    } else {
        None
    };
    let addr = bridge.as_ref().map_or_else(|| format!("unix://{}", sock.display()), Bridge::url);
    let mut cmd = tokio::process::Command::new(&a.command[0]);
    cmd.args(&a.command[1..])
        .env("VAULT_ADDR", addr)
        .env("VAULT_TOKEN", token.expose())
        .env(sesa_client::exec::ENV_RUN_DEPTH, "1");
    // The OIDC token of a CI job must not reach the command.
    if let Some(v) = &a.access.token.oidc_token_env {
        cmd.env_remove(v);
    }
    if std::env::var_os("VAULT_CLIENT_TIMEOUT").is_none() {
        cmd.env("VAULT_CLIENT_TIMEOUT", CLIENT_TIMEOUT_SECS);
    }
    eprintln!(
        "sesa: running with a Vault API token (values are read by the tool; the output is not masked)"
    );
    let status = match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            wait(&mut child, pid).await
        }
        Err(e) => {
            revoke(ctx, a, &token).await;
            return Err(CliError::new(
                if e.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 },
                format!("cannot run {}: {e}", a.command[0]),
            ));
        }
    };
    if let Some(b) = bridge {
        b.close().await;
    }
    revoke(ctx, a, &token).await;
    Ok(status)
}

/// Waits for the child, forwarding signals, and returns its exit code.
#[cfg(unix)]
#[expect(clippy::items_after_statements, reason = "`code` is only the helper of this function")]
async fn wait(child: &mut tokio::process::Child, pid: Option<u32>) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut int), Ok(mut term)) =
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
    else {
        return child.wait().await.map_or(1, code);
    };
    loop {
        tokio::select! {
            st = child.wait() => return st.map_or(1, code),
            _ = int.recv() => {
                if !std::io::stdin().is_terminal() && let Some(p) = pid {
                    let _ = sesa_client::sys::signal_process(p, 2);
                }
            }
            _ = term.recv() => {
                if let Some(p) = pid {
                    let _ = sesa_client::sys::signal_process(p, 15);
                }
            }
        }
    }
    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "exit codes are masked to a byte and 128 + signal fits one"
    )]
    fn code(s: std::process::ExitStatus) -> u8 {
        s.code()
            .map(|c| (c & 0xff) as u8)
            .or_else(|| s.signal().map(|n| (128 + n) as u8))
            .unwrap_or(1)
    }
}

/// Windows: Ctrl+C and Ctrl+Break reach every process of the console, so the child gets them
/// itself and `sesa` stays to revoke the token. A second one, or a closing console, ends it.
#[cfg(windows)]
async fn wait(child: &mut tokio::process::Child, pid: Option<u32>) -> u8 {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    #[expect(clippy::cast_sign_loss, reason = "the exit code is masked to a byte")]
    fn code(s: std::process::ExitStatus) -> u8 {
        s.code().map_or(1, |c| {
            // never turn a failure into success
            match (c & 0xff) as u8 {
                0 if c != 0 => 1,
                low => low,
            }
        })
    }
    let (Ok(mut int), Ok(mut brk), Ok(mut close)) = (ctrl_c(), ctrl_break(), ctrl_close()) else {
        return child.wait().await.map_or(1, code);
    };
    let mut interrupts = 0;
    let kill = |pid: Option<u32>| {
        if let Some(p) = pid {
            let _ = sesa_client::sys::signal_process(p, 15);
        }
    };
    loop {
        tokio::select! {
            st = child.wait() => return st.map_or(1, code),
            _ = int.recv() => { interrupts += 1; if interrupts > 1 { kill(pid); } }
            _ = brk.recv() => { interrupts += 1; if interrupts > 1 { kill(pid); } }
            _ = close.recv() => kill(pid),
        }
    }
}

/// Revokes the vault token of the run, best effort.
async fn revoke(ctx: &Ctx, a: &RunArgs, token: &sesa_client::proto::SecretValue) {
    let Ok(c) = ctx.agent(&a.access.token).await else {
        return;
    };
    let _ = c
        .call(Request::VaultTokenRevoke {
            token: sesa_client::proto::SecretValue::new(token.expose().to_owned()),
        })
        .await;
}

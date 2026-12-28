//! `sesa ssh-agent status|env|keys|enable|disable` (ADR 0012).

use sesa_client::config_edit::{ConfigFile, reload_daemon};

use super::print_json;
use crate::cli::SshAgentCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::table;

/// `sesa ssh-agent`.
pub async fn run(ctx: &Ctx, cmd: SshAgentCmd) -> Res<u8> {
    match cmd {
        SshAgentCmd::Status => status(ctx).await,
        SshAgentCmd::Env => env(ctx).await,
        SshAgentCmd::Keys => keys(ctx).await,
        SshAgentCmd::Enable => set_enabled(ctx, true).await,
        SshAgentCmd::Disable => set_enabled(ctx, false).await,
    }
}

/// Socket path from the configuration (works without a running daemon).
/// On a relay host (`[relay]`, ADR 0022) the socket is the one the relay serves and "enabled"
/// means `[relay] ssh_agent = true`.
fn socket_from_config(ctx: &Ctx) -> Res<(bool, std::path::PathBuf)> {
    let cfg = ConfigFile::load(&ctx.paths.config_file)?.config()?;
    if cfg.is_relay() {
        let enabled = cfg.relay_ssh_socket(&ctx.paths.socket).is_some();
        return Ok((enabled, cfg.ssh_socket(&ctx.paths.socket)));
    }
    Ok((cfg.ssh_agent.enabled, cfg.ssh_socket(&ctx.paths.socket)))
}

/// Command that points the current shell to the agent socket.
#[cfg(unix)]
const USE_HINT: &str = "eval \"$(sesa ssh-agent env)\"";
/// Command that points the current shell to the agent socket.
#[cfg(windows)]
const USE_HINT: &str = "sesa ssh-agent env | Invoke-Expression  (PowerShell)";

/// Single-quotes a path for a POSIX shell.
#[cfg_attr(
    all(windows, not(test)),
    expect(dead_code, reason = "only the Unix output of `env` quotes the socket path")
)]
fn sh_quote(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c)) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// `sesa ssh-agent env`.
async fn env(ctx: &Ctx) -> Res<u8> {
    let (enabled, sock) = socket_from_config(ctx)?;
    if enabled && ConfigFile::load(&ctx.paths.config_file)?.config()?.is_relay() {
        // The relay serves the socket: make sure it runs (it autostarts like for `sesa run`).
        ctx.ensure_daemon().await;
    }
    if !enabled {
        let relay = ConfigFile::load(&ctx.paths.config_file)?.config()?.is_relay();
        eprintln!(
            "sesa: warning: the ssh-agent is not enabled in {} ({})",
            ctx.paths.config_file.display(),
            if relay {
                "relay host: set `ssh_agent = true` in [relay]"
            } else {
                "`sesa ssh-agent enable`"
            }
        );
    }
    // Windows OpenSSH takes the pipe name; the line is PowerShell syntax
    #[cfg(windows)]
    println!(
        "$env:SSH_AUTH_SOCK = '{}'",
        sesa_ipc::transport::pipe_name(&sock)
            .map_err(|e| CliError::err(format!("cannot name the pipe of the ssh-agent: {e}")))?
            .replace('\'', "''")
    );
    #[cfg(unix)]
    println!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;", sh_quote(&sock.display().to_string()));
    Ok(EXIT_OK)
}

/// `sesa ssh-agent status`.
async fn status(ctx: &Ctx) -> Res<u8> {
    let (enabled, sock) = socket_from_config(ctx)?;
    if ConfigFile::load(&ctx.paths.config_file)?.config()?.is_relay() {
        // Relay host: no vault here; the keys live on the desktop.
        let up = sesa_ipc::transport::LocalStream::connect(&sock).await.is_ok();
        println!(
            "ssh-agent (relay host): {} ({})",
            if enabled { "enabled" } else { "disabled" },
            if up { "listening" } else { "not listening" }
        );
        println!("socket:    {}", sock.display());
        println!("keys:      on the desktop (`sesa ssh-agent keys` there)");
        if enabled {
            println!("use:       {USE_HINT}");
        }
        return Ok(EXIT_OK);
    }
    let c = ctx.approver().await?;
    let s = c.ssh_agent_info().await?;
    if ctx.json {
        return print_json(&s);
    }
    println!(
        "ssh-agent: {} ({})",
        if s.enabled { "enabled" } else { "disabled" },
        if s.running { "listening" } else { "not listening" }
    );
    println!("socket:    {}", s.socket);
    println!("expose:    {}", s.expose);
    let exposed = s.identities.iter().filter(|i| i.exposed).count();
    println!("keys:      {} SSH-key item(s), {exposed} listed to ssh clients", s.identities.len());
    if s.enabled {
        println!("use:       {USE_HINT}");
    }
    Ok(EXIT_OK)
}

/// `sesa ssh-agent keys`.
async fn keys(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let s = c.ssh_agent_info().await?;
    if ctx.json {
        return print_json(&s.identities);
    }
    let mut rows = vec![vec![
        "ACCOUNT".into(),
        "NAME".into(),
        "TYPE".into(),
        "FINGERPRINT".into(),
        "LISTED".into(),
        "GRANT".into(),
        "PUBLIC KEY".into(),
    ]];
    for i in &s.identities {
        rows.push(vec![
            i.account.to_string(),
            crate::cmd::approve::clean(&i.item_name),
            i.key_type.clone(),
            i.fingerprint.clone(),
            if i.exposed { "yes" } else { "no" }.into(),
            if i.granted { "yes" } else { "no" }.into(),
            i.public_key.clone(),
        ]);
    }
    print!("{}", table(&rows));
    if s.identities.is_empty() {
        println!("(no SSH-key items in the unlocked accounts)");
    }
    Ok(EXIT_OK)
}

/// `sesa ssh-agent enable` and `disable`.
async fn set_enabled(ctx: &Ctx, enabled: bool) -> Res<u8> {
    let mut f = ConfigFile::load(&ctx.paths.config_file).map_err(CliError::from)?;
    f.set_ssh_agent_enabled(enabled)?;
    f.save()?;
    let note = reload_daemon(&ctx.paths.socket).await;
    println!(
        "ssh-agent {} in {}; {note}",
        if enabled { "enabled" } else { "disabled" },
        ctx.paths.config_file.display()
    );
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::sh_quote;

    #[test]
    fn quotes_socket_paths() {
        assert_eq!(
            sh_quote("/run/user/1000/sesa/ssh-agent.sock"),
            "/run/user/1000/sesa/ssh-agent.sock"
        );
        assert_eq!(sh_quote("/tmp/a b/it's"), "'/tmp/a b/it'\\''s'");
    }
}

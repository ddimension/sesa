//! Command implementations.

mod agent;
mod agent_setup;
mod approve;
mod approver;
mod config_cmd;
mod container_integrate;
pub mod credhelper;
mod daemon_cmd;
mod docker_cmd;
mod doctor;
mod git_cmd;
mod gitlab_runner;
mod hook;
mod hosts;
mod hub;
mod hub_setup;
mod inbox;
mod inbox_bulk;
mod integrate;
mod link_stdio;
mod oidc_cmd;
mod opencode;
mod passkey;
mod pick;
pub mod presence;
mod profile_cmd;
mod relay;
mod remote;
mod secret;
mod server;
mod settings_cmd;
mod share;
mod ssh_agent;
mod status;
mod ttyagent;
mod vault_bridge;
mod vault_cmd;
mod verify;

use crate::cli::{AgentsCmd, Cli, Command, GrantsCmd, HookCmd};
use crate::ctx::{Ctx, EXIT_OK, Res};

/// `sesa proxy-connect`: the `ProxyCommand` helper (ADR 0047). Errors go to stderr, where ssh
/// shows them.
pub fn proxy_connect(a: &crate::cli::ProxyConnectArgs) -> u8 {
    match sesa_client::proxy_connect::run(&a.proxy, &a.host, a.port) {
        Ok(()) => 0,
        Err(m) => {
            eprintln!("sesa proxy-connect: {m}");
            1
        }
    }
}

/// Runs the parsed command and returns the exit code.
pub async fn dispatch(cli: Cli) -> Res<u8> {
    // The agent hooks need neither a daemon nor a configuration: it must stay fast and
    // never fail because of them.
    if let Command::Hook(h) = &cli.command {
        return match h {
            HookCmd::ClaudeCodePretooluse => hook::run(),
            HookCmd::Opencode => hook::run_opencode(),
        };
    }
    // Neither does `link-stdio`, and its stdout belongs to the protocol.
    if let Command::LinkStdio(a) = cli.command {
        return link_stdio::run(a).await;
    }
    let mut ctx = Ctx::new(cli.socket, cli.config, cli.json)?;
    if let Some(h) = cli.hub {
        check_hub_command(&cli.command)?;
        ctx.hub = Some(h);
    }
    match cli.command {
        Command::Status { verbose, window } => status::run(&ctx, verbose, window).await,
        Command::Approver { cmd } => presence::run(&ctx, cmd).await,
        Command::Login(a) => approver::login(&ctx, a).await,
        Command::Unlock(a) => approver::unlock(&ctx, a).await,
        Command::QuickUnlock { cmd } => approver::quick_unlock(&ctx, cmd).await,
        Command::Lock { account } => approver::lock(&ctx, account).await,
        Command::Reconnect { account } => approver::reconnect(&ctx, account).await,
        Command::Approve(a) if a.request_id.is_some() => approver::approve_headless(&ctx, a).await,
        Command::Approve(_) => approve::run(&ctx).await,
        Command::Pending => approver::pending(&ctx).await,
        Command::Decide(a) => approver::decide(&ctx, a).await,
        Command::Grants { agent, cmd } => match cmd {
            None => approver::grants(&ctx, agent).await,
            Some(GrantsCmd::Edit(a)) => approver::grant_edit(&ctx, a).await,
            Some(GrantsCmd::Add(a)) => approver::grant_add(&ctx, a).await,
            Some(GrantsCmd::Duplicate(a)) => approver::grant_duplicate(&ctx, a).await,
            Some(GrantsCmd::Rekey(a)) => approver::grants_rekey(&ctx, a).await,
            Some(GrantsCmd::Adopt(a)) => approver::grants_adopt(&ctx, a).await,
            Some(GrantsCmd::PurgeInvalid(a)) => approver::grants_purge_invalid(&ctx, a).await,
        },
        Command::Revoke { grant_id } => approver::revoke(&ctx, &grant_id).await,
        Command::Agents { cmd } => match cmd.unwrap_or(AgentsCmd::List) {
            AgentsCmd::List => approver::agents(&ctx).await,
            AgentsCmd::Remove { id } => approver::agent_remove(&ctx, &id).await,
            AgentsCmd::RenewInterval { id, duration } => {
                approver::agent_renew_interval(&ctx, &id, &duration).await
            }
            AgentsCmd::Scope { cmd } => approver::agent_scope(&ctx, cmd).await,
            AgentsCmd::Set(a) => approver::agent_set(&ctx, a).await,
        },
        Command::Log { n, follow, container } => {
            approver::log(&ctx, n, follow, container.as_deref()).await
        }
        Command::Items { account, search, token, cmd: None } => {
            pick::items(&ctx, &token, account, search).await
        }
        Command::Items { cmd: Some(crate::cli::ItemsCmd::Policy(a)), .. } => {
            approver::item_policy(&ctx, a).await
        }
        Command::Pick(a) => pick::run(&ctx, a).await,
        Command::Profile(c) => profile_cmd::run(&ctx, c),
        Command::Server(c) => server::server(&ctx, c).await,
        Command::Account(c) => server::account(&ctx, c).await,
        Command::Daemon(c) => daemon_cmd::run(&ctx, c).await,
        Command::Config(c) => config_cmd::run(&ctx, c).await,
        Command::Export(a) => settings_cmd::export(&ctx, a),
        Command::Import(a) => settings_cmd::import(&ctx, a).await,
        Command::Relay(c) => relay::run(&ctx, c).await,
        Command::LinkStdio(a) => link_stdio::run(a).await,
        Command::Remote(c) => remote::run(&ctx, c).await,
        Command::Hub(c) => hub::run(&ctx, c).await,
        Command::Doctor { all_hubs } => doctor::run(&ctx, all_hubs).await,
        Command::Pair(a) => agent::pair(&ctx, a).await,
        Command::Run(a) => agent::run(&ctx, a).await,
        Command::Ssh(a) => Box::pin(agent::ssh(&ctx, a)).await,
        Command::Scp(a) => Box::pin(agent::scp(&ctx, a)).await,
        // handled in `main` before the runtime starts
        Command::ProxyConnect(a) => Ok(proxy_connect(&a)),
        Command::Get(a) => agent::get(&ctx, a).await,
        Command::Renew(t) => agent::renew(&ctx, t).await,
        Command::MyGrants(t) => agent::my_grants(&ctx, t).await,
        Command::Mcp(t) => mcp(&ctx, t).await,
        Command::Secret(c) => secret::run(&ctx, c).await,
        Command::Share(a) => share::share(&ctx, *a).await,
        Command::Verify(a) => verify::run(&ctx, a).await,
        Command::Passkey { cmd } => passkey::run(&ctx, cmd).await,
        Command::Sends { cmd } => share::sends(&ctx, cmd).await,
        Command::Inbox(c) => inbox::run(&ctx, c).await,
        Command::Hosts(c) => hosts::run(&ctx, c).await,
        Command::SshAgent(c) => ssh_agent::run(&ctx, c).await,
        Command::Docker(c) => docker_cmd::run(&ctx, c).await,
        Command::Git(c) => git_cmd::run(&ctx, c),
        Command::Vault(c) => vault_cmd::run(&ctx, c).await,
        Command::Oidc(c) => oidc_cmd::run(&ctx, c).await,
        Command::Hook(HookCmd::ClaudeCodePretooluse) => hook::run(),
        Command::Hook(HookCmd::Opencode) => hook::run_opencode(),
        Command::Integrate { list, cmd } => integrate::run(&ctx, list, cmd).await,
        Command::CredentialHelper { helper, action } => {
            Ok(credhelper::run(&ctx, helper.into_proto(), &action).await)
        }
    }
}

/// `sesa mcp`: stdio MCP server. Logs go to stderr only and never contain values.
async fn mcp(ctx: &Ctx, a: crate::cli::McpArgs) -> Res<u8> {
    let t = a.token;
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    sesa_mcp::run_stdio(sesa_mcp::McpOptions {
        socket: Some(ctx.paths.socket.clone()),
        config: Some(ctx.paths.config_file.clone()),
        token_file: t.token_file,
        agent: t.agent,
        key_file: t.key_file,
        oidc_token_env: t.oidc_token_env,
        oidc_token_file: t.oidc_token_file,
        project: a.project,
        roots_timeout: None,
    })
    .await?;
    Ok(EXIT_OK)
}

/// Prints a JSON document.
pub fn print_json<T: serde::Serialize>(v: &T) -> Res<u8> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(EXIT_OK)
}

/// With `--hub` only the approver commands that the hub's remote approvers may use are allowed;
/// everything else would act on this computer and is refused instead of silently doing so.
fn check_hub_command(c: &Command) -> Res<()> {
    use crate::cli::ConfigCmd;
    let ok = matches!(
        c,
        Command::Status { .. }
            | Command::Pending
            | Command::Decide(_)
            | Command::Approve(_)
            | Command::Unlock(_)
            | Command::Login(_)
            | Command::Lock { .. }
            | Command::Reconnect { .. }
            | Command::Grants { .. }
            | Command::Revoke { .. }
            | Command::Agents { .. }
            | Command::Log { .. }
            | Command::Doctor { .. }
            | Command::Config(ConfigCmd::Pending | ConfigCmd::Accept { .. } | ConfigCmd::Reject)
    );
    if ok {
        Ok(())
    } else {
        Err(crate::ctx::CliError::err(
            "this command cannot act on a hub (`--hub`)",
        )
        .hint("with --hub: status, pending, approve, decide, unlock, lock, reconnect, grants, revoke, agents, log, config pending|accept|reject"))
    }
}

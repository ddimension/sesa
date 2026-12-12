//! `sesa relay pair|status` (run on the REMOTE host; ADR 0016).

use sesa_client::agent_key::AgentKey;
use sesa_client::proto::{ClientKind, key_fingerprint};
use sesa_client::{Client, PairOutcome};
use sesa_core::model::RelayInfo;

use super::print_json;
use crate::cli::RelayCmd;
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_UNREACHABLE, Res};

pub async fn run(ctx: &Ctx, cmd: RelayCmd) -> Res<u8> {
    match cmd {
        RelayCmd::Pair { force } => pair(ctx, force).await,
        RelayCmd::Status => status(ctx).await,
    }
}

fn key_path(ctx: &Ctx) -> std::path::PathBuf {
    ctx.config_dir().join("relay.key")
}

fn upstream(ctx: &Ctx) -> std::path::PathBuf {
    ctx.paths.config.as_ref().map_or_else(
        || {
            ctx.paths
                .socket
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("upstream.sock")
        },
        |c| c.relay_upstream(&ctx.paths.socket),
    )
}

fn identity(ctx: &Ctx) -> (String, String, String) {
    let host = ctx
        .paths
        .config
        .as_ref()
        .and_then(|c| c.relay.as_ref())
        .and_then(|r| r.host.clone());
    sesa_client::proto::relay::local_identity(host.as_deref())
}

async fn pair(ctx: &Ctx, force: bool) -> Res<u8> {
    let path = key_path(ctx);
    let existing = path.exists().then(|| AgentKey::load(&path).ok()).flatten();
    if existing.as_ref().is_some_and(|k| k.agent_id().is_some()) && !force {
        return Err(CliError::err(format!(
            "this relay is already paired (key {}); use --force to pair again",
            path.display()
        )));
    }
    let up = upstream(ctx);
    let (host, user, machine_id) = identity(ctx);
    let key = AgentKey::generate();
    let c = Client::connect_pairing(&up, &format!("relay:{host}"), ClientKind::Cli)
        .await
        .map_err(|e| {
            CliError::from(e).hint(format!(
                "is the ssh session with RemoteForward active? upstream socket: {}",
                up.display()
            ))
        })?;
    let fp = key_fingerprint(&key.public_key_b64());
    let (rid, code) = c
        .pair_start_relay(
            &format!("relay:{host}"),
            key.public_key_b64(),
            RelayInfo {
                host: host.clone(),
                user,
                machine_id,
            },
        )
        .await?;
    eprintln!(
        "Relay pairing request {rid}\nCode: {code}\nKey fingerprint: {fp}\nWaiting for approval on the laptop (the approval shows host `{host}` and this fingerprint)..."
    );
    match c.pair_wait(rid).await? {
        PairOutcome::Denied { reason } => Err(CliError::new(
            EXIT_DENIED,
            format!("relay pairing denied: {reason}"),
        )),
        PairOutcome::Paired { agent_id, .. } => {
            key.with_agent_id(agent_id).save(&path)?;
            if ctx.json {
                return print_json(
                    &serde_json::json!({"relay_id": agent_id, "key_file": path, "fingerprint": fp}),
                );
            }
            println!(
                "relay paired as {agent_id}; key saved to {} (mode 0600)",
                path.display()
            );
            Ok(EXIT_OK)
        }
    }
}

async fn status(ctx: &Ctx) -> Res<u8> {
    let path = key_path(ctx);
    let key = path.exists().then(|| AgentKey::load(&path)).transpose();
    let key = match key {
        Ok(k) => k,
        Err(e) => return Err(CliError::err(e.to_string())),
    };
    let up = upstream(ctx);
    let (host, user, _) = identity(ctx);
    let upstream_ok = tokio::net::UnixStream::connect(&up).await.is_ok();
    let relay_running = sesa_client::daemon::reachable(&ctx.paths.socket).await;
    let fp = key.as_ref().map(|k| key_fingerprint(&k.public_key_b64()));
    let paired = key.as_ref().and_then(AgentKey::agent_id);
    if ctx.json {
        return print_json(&serde_json::json!({
            "host": host, "user": user,
            "key_file": path, "fingerprint": fp,
            "relay_id": paired, "paired": paired.is_some(),
            "upstream": up, "upstream_reachable": upstream_ok,
            "local_socket": ctx.paths.socket, "relay_running": relay_running,
        }));
    }
    println!("relay host:   {host} (user {user})");
    println!("key file:     {}", path.display());
    println!(
        "fingerprint:  {}",
        fp.as_deref().unwrap_or("none (run `sesa relay pair`)")
    );
    match paired {
        Some(id) => println!("paired:       yes ({id})"),
        None => println!("paired:       no (run `sesa relay pair`)"),
    }
    println!(
        "upstream:     {} ({})",
        up.display(),
        if upstream_ok {
            "reachable"
        } else {
            "not reachable: ssh session with RemoteForward not active?"
        }
    );
    println!(
        "local socket: {} ({})",
        ctx.paths.socket.display(),
        if relay_running {
            "relay running"
        } else {
            "not running; started on demand by `sesa run`"
        }
    );
    Ok(if upstream_ok && paired.is_some() {
        EXIT_OK
    } else {
        EXIT_UNREACHABLE
    })
}

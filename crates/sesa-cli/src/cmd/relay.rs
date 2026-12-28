//! `sesa relay pair|status|prune` (run on the REMOTE host; ADR 0016, ADR 0018).
//!
//! One remote account can serve several desktops (laptops): every desktop has its own forward
//! socket in the forward directory and its own key `relays/<desktop id>.key`.

use std::path::{Path, PathBuf};

use sesa_client::agent_key::AgentKey;
use sesa_client::forward::{self, RealProcEnv};
use sesa_client::proto::{ClientKind, key_fingerprint};
use sesa_client::relay_probe::{Probe, desktop_of, probe};
use sesa_client::{Client, PairOutcome};
use sesa_core::model::RelayInfo;

use super::print_json;
use crate::cli::RelayCmd;
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_UNREACHABLE, Res};

/// `sesa relay`.
pub async fn run(ctx: &Ctx, cmd: RelayCmd) -> Res<u8> {
    if cfg!(windows) {
        return Err(CliError::err("`sesa relay` runs on the remote Linux host, not on Windows")
            .hint("run it on that host: ssh <host> sesa relay status"));
    }
    match cmd {
        RelayCmd::Pair { force, forward } => pair(ctx, force, forward).await,
        RelayCmd::Status => status(ctx).await,
        RelayCmd::Prune => prune(ctx),
    }
}

/// Hint shown next to stale forwards.
const STALE_HINT: &str = "removed by the relay within 10 s; if this repeats after reconnecting, set `StreamLocalBindUnlink yes` in sshd_config";

/// `sesa relay prune`: removes the stale forward sockets once (works without the relay daemon).
fn prune(ctx: &Ctx) -> Res<u8> {
    let dir = forward_dir(ctx);
    if dir.exists()
        && let Err(e) = forward::validate_forward_dir(&dir, own_uid())
    {
        return Err(CliError::err(e));
    }
    let (removed, failed) = forward::prune_stale(&dir, own_uid());
    if ctx.json {
        print_json(&serde_json::json!({
            "forward_dir": dir, "removed": removed, "failed": failed,
        }))?;
    } else if removed.is_empty() && failed.is_empty() {
        println!("no stale forward sockets in {}", dir.display());
    } else {
        for p in &removed {
            println!("removed stale forward socket {}", p.display());
        }
        for p in &failed {
            eprintln!("sesa: cannot remove {}", p.display());
        }
    }
    Ok(if failed.is_empty() { EXIT_OK } else { crate::ctx::EXIT_ERROR })
}

/// Environment variable that names the forward to use (like the agent clients).
const ENV_UPSTREAM: &str = "SESA_UPSTREAM";

/// Legacy single upstream: `[relay] upstream`, else `upstream.sock` next to the local socket.
fn legacy_upstream(ctx: &Ctx) -> PathBuf {
    ctx.paths.config.as_ref().map_or_else(
        || ctx.paths.socket.parent().unwrap_or_else(|| Path::new(".")).join("upstream.sock"),
        |c| c.relay_upstream(&ctx.paths.socket),
    )
}

/// Host, user and machine id this relay pairs as.
fn identity(ctx: &Ctx) -> (String, String, String) {
    let host =
        ctx.paths.config.as_ref().and_then(|c| c.relay.as_ref()).and_then(|r| r.host.clone());
    sesa_client::proto::relay::local_identity(host.as_deref())
}

/// Directory of the forwarded desktop sockets.
fn forward_dir(ctx: &Ctx) -> PathBuf {
    ctx.paths
        .config
        .as_ref()
        .and_then(|c| c.relay.as_ref())
        .and_then(|r| r.forward_dir.clone())
        .unwrap_or_else(|| forward::default_forward_dir(&identity(ctx).1))
}

/// Numeric id of the current user (effective uid on Unix).
fn own_uid() -> u32 {
    sesa_platform::user::current_uid()
}

/// All forwards: the discovered ones plus the legacy upstream if it exists.
fn forwards(ctx: &Ctx) -> Vec<PathBuf> {
    let mut v = forward::discover(&forward_dir(ctx), own_uid());
    let legacy = legacy_upstream(ctx);
    if !v.contains(&legacy) && std::fs::symlink_metadata(&legacy).is_ok() {
        v.push(legacy);
    }
    v
}

/// Whether something accepts connections on the socket within 2 s.
async fn is_live(p: &Path) -> bool {
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sesa_ipc::transport::LocalStream::connect(p),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

/// The forward of this ssh session: `--forward`, `SESA_UPSTREAM`, `[relay] upstream`, the
/// forward held by the session this process descends from, else the only live forward.
#[expect(clippy::similar_names, reason = "names follow the domain terms")]
async fn choose_forward(ctx: &Ctx, explicit: Option<PathBuf>) -> Res<PathBuf> {
    let dir = forward_dir(ctx);
    let legacy = legacy_upstream(ctx);
    let named = explicit.or_else(|| std::env::var_os(ENV_UPSTREAM).map(PathBuf::from));
    if let Some(p) = named {
        if forward::is_in_forward_dir(&p, &dir) || p == legacy {
            return Ok(p);
        }
        return Err(CliError::err(format!(
            "{} must name a forward socket inside {} (upstream-*.sock)",
            p.display(),
            dir.display()
        )));
    }
    if ctx
        .paths
        .config
        .as_ref()
        .and_then(|c| c.relay.as_ref())
        .is_some_and(|r| r.upstream.is_some())
    {
        return Ok(legacy);
    }
    let mut live = Vec::new();
    for f in forwards(ctx) {
        if is_live(&f).await {
            live.push(f);
        }
    }
    if live.is_empty() {
        return Err(CliError::err(format!(
            "no live forward found in {} (ssh session with RemoteForward not active?)",
            dir.display()
        ))
        .hint(format!(
            "RemoteForward {} <laptop daemon socket>; create the directory first: mkdir -m 700 {}",
            forward::RECOMMENDED_REMOTE_FORWARD,
            dir.display()
        )));
    }
    if live.len() == 1 {
        return Ok(live.remove(0));
    }
    let pid = std::process::id();
    let l2 = live.clone();
    let m = tokio::task::spawn_blocking(move || {
        forward::map_by_session(&RealProcEnv, pid, own_uid(), &l2)
    })
    .await
    .map_err(|e| CliError::err(e.to_string()))?;
    if let Some(f) = m.forward {
        return Ok(f);
    }
    let mut names = Vec::new();
    for f in &live {
        let n = desktop_of(f).await.map_or_else(|| "unknown desktop".to_owned(), |(_, n)| n);
        names.push((n, f.clone()));
    }
    Err(CliError::err(forward::ambiguous_message(&names)))
}

/// `sesa relay pair`.
async fn pair(ctx: &Ctx, force: bool, forward_opt: Option<PathBuf>) -> Res<u8> {
    let cfg_dir = ctx.config_dir();
    let up = choose_forward(ctx, forward_opt).await?;
    let (host, user, machine_id) = identity(ctx);
    let c = Client::connect_pairing(&up, &format!("relay:{host}"), ClientKind::Cli).await.map_err(
        |e| {
            CliError::from(e).hint(format!(
                "is the ssh session with RemoteForward active? forward socket: {}",
                up.display()
            ))
        },
    )?;
    let (desktop_id, desktop_name) = c.desktop_info().await.map_err(|e| {
        CliError::from(e).hint("the laptop daemon is too old for per-desktop keys; update it")
    })?;
    let path = forward::relay_key_path(&cfg_dir, &desktop_id)
        .ok_or_else(|| CliError::err("the laptop daemon reported an unusable desktop id"))?;
    let existing = path.exists().then(|| AgentKey::load(&path).ok()).flatten();
    if existing.as_ref().is_some_and(|k| k.agent_id().is_some()) && !force {
        return Err(CliError::err(format!(
            "this relay is already paired with desktop {desktop_name} (key {}); use --force to pair again (replaces only this desktop's key)",
            path.display()
        )));
    }
    let legacy = forward::legacy_key_path(&cfg_dir);
    if existing.is_none() && !force && AgentKey::load(&legacy).is_ok_and(|k| k.agent_id().is_some())
    {
        return Err(CliError::err(format!(
            "a key from before per-desktop keys exists ({}); it is assigned to its desktop on first use (any `sesa run` through that desktop). To pair this desktop anew anyway use --force (the old key stays for other desktops)",
            legacy.display()
        )));
    }
    let key = AgentKey::generate();
    let fp = key_fingerprint(&key.public_key_b64());
    let (rid, code) = c
        .pair_start_relay(
            &format!("relay:{host}"),
            key.public_key_b64(),
            RelayInfo { host: host.clone(), user, machine_id, trust: None },
        )
        .await?;
    eprintln!(
        "Relay pairing request {rid} with desktop {desktop_name} ({desktop_id})\nCode: {code}\nKey fingerprint: {fp}\nWaiting for approval on the laptop (the approval shows host `{host}` and this fingerprint)..."
    );
    match c.pair_wait(rid).await? {
        PairOutcome::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("relay pairing denied: {reason}")))
        }
        PairOutcome::Paired { agent_id, .. } => {
            forward::ensure_private_dir(&forward::relays_dir(&cfg_dir))
                .map_err(|e| CliError::err(format!("cannot create the relays directory: {e}")))?;
            key.with_agent_id(agent_id).save(&path)?;
            if ctx.json {
                return print_json(&serde_json::json!({
                    "relay_id": agent_id, "desktop_id": desktop_id, "desktop": desktop_name,
                    "key_file": path, "fingerprint": fp,
                }));
            }
            println!(
                "relay paired with desktop {desktop_name} ({desktop_id}) as {agent_id}; key saved to {} (mode 0600)",
                path.display()
            );
            Ok(EXIT_OK)
        }
    }
}

/// One row of `sesa relay status`.
#[derive(Debug, serde::Serialize)]
struct Row {
    /// Desktop id of the forward socket.
    desktop_id: Option<String>,
    /// Desktop name.
    desktop: Option<String>,
    /// Forwarded socket.
    forward: Option<PathBuf>,
    /// Whether the socket answers.
    forward_live: bool,
    /// Relay key file.
    key_file: Option<PathBuf>,
    /// Fingerprint of the key.
    fingerprint: Option<String>,
    /// Relay agent id.
    relay_id: Option<sesa_core::ids::AgentId>,
    /// Whether the desktop accepts the key.
    paired: bool,
    /// `shared`, `personal`, `personal (legacy)`, `refused`, or `None` when unknown.
    trust: Option<String>,
    /// The forward of this ssh session.
    this_session: bool,
}

/// Fingerprint, agent id and key of a key file.
fn key_info(p: &Path) -> (Option<String>, Option<sesa_core::ids::AgentId>, Option<AgentKey>) {
    match AgentKey::load(p) {
        Ok(k) => (Some(key_fingerprint(&k.public_key_b64())), k.agent_id(), Some(k)),
        Err(_) => (None, None, None),
    }
}

/// Trust level the desktop grants this key.
async fn trust_text(up: &Path, key: &AgentKey, ident: &(String, String, String)) -> String {
    match probe(up, key, ident.clone()).await {
        Probe::Accepted { trust, legacy } => {
            if legacy {
                "personal (legacy)".to_owned()
            } else {
                trust.to_string()
            }
        }
        Probe::Refused => "refused by the laptop (revoked? run `sesa relay pair --force`)".into(),
        Probe::Unreachable => "unknown".into(),
    }
}

/// What `sesa integrate gitlab-runner` checks about the relay of this host.
pub struct Summary {
    /// `sesad --relay` answers on its socket.
    pub running: bool,
    /// Forwards (hub tunnels) that are live.
    pub live: usize,
    /// Live forwards whose desktop this relay is paired with.
    pub paired: usize,
}

/// Short relay health summary.
pub async fn summary(ctx: &Ctx) -> Summary {
    let cfg_dir = ctx.config_dir();
    let mut s = Summary {
        running: sesa_client::daemon::reachable(&ctx.paths.socket).await,
        live: 0,
        paired: 0,
    };
    for f in forwards(ctx) {
        if !is_live(&f).await {
            continue;
        }
        s.live += 1;
        if let Some((id, _)) = desktop_of(&f).await
            && let Some(kp) = forward::relay_key_path(&cfg_dir, &id).filter(|p| p.exists())
            && key_info(&kp).1.is_some()
        {
            s.paired += 1;
        }
    }
    s
}

/// `sesa relay status`.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
async fn status(ctx: &Ctx) -> Res<u8> {
    let cfg_dir = ctx.config_dir();
    let ident = identity(ctx);
    let (host, user, _) = ident.clone();
    let dir = forward_dir(ctx);
    let mine = choose_forward(ctx, None).await.ok();
    let mut rows: Vec<Row> = Vec::new();
    let mut used_keys: Vec<String> = Vec::new();
    let legacy_path = forward::legacy_key_path(&cfg_dir);
    let legacy = AgentKey::load(&legacy_path).ok().filter(|k| k.agent_id().is_some());
    let mut stale: Vec<PathBuf> = Vec::new();
    for f in forwards(ctx) {
        let live = is_live(&f).await;
        // A socket file nobody listens on is a leftover of a closed ssh session, not a desktop.
        if !live
            && forward::is_in_forward_dir(&f, &dir)
            && forward::probe_listener(&f) == forward::Listener::Refused
        {
            stale.push(f);
            continue;
        }
        let d = if live { desktop_of(&f).await } else { None };
        let mut row = Row {
            desktop_id: d.as_ref().map(|(i, _)| i.clone()),
            desktop: d.as_ref().map(|(_, n)| n.clone()),
            forward: Some(f.clone()),
            forward_live: live,
            key_file: None,
            fingerprint: None,
            relay_id: None,
            paired: false,
            trust: None,
            this_session: mine.as_deref() == Some(f.as_path()),
        };
        if let Some((id, _)) = &d {
            used_keys.push(id.clone());
            if let Some(kp) = forward::relay_key_path(&cfg_dir, id).filter(|p| p.exists()) {
                let (fp, rid, key) = key_info(&kp);
                row.key_file = Some(kp);
                row.fingerprint = fp;
                row.relay_id = rid;
                row.paired = rid.is_some();
                if let Some(k) = key.filter(|_| rid.is_some()) {
                    row.trust = Some(trust_text(&f, &k, &ident).await);
                }
            } else if let Some(k) = &legacy
                && let Probe::Accepted { .. } = probe(&f, k, ident.clone()).await
            {
                // The old key belongs to this desktop; it is moved on first use.
                row.key_file = Some(legacy_path.clone());
                row.fingerprint = Some(key_fingerprint(&k.public_key_b64()));
                row.relay_id = k.agent_id();
                row.paired = true;
                row.trust = Some(trust_text(&f, k, &ident).await);
            }
        }
        rows.push(row);
    }
    // Keys whose desktop has no live forward.
    for (id, kp) in forward::list_relay_keys(&cfg_dir) {
        if used_keys.contains(&id) {
            continue;
        }
        let (fp, rid, _) = key_info(&kp);
        rows.push(Row {
            desktop_id: Some(id),
            desktop: None,
            forward: None,
            forward_live: false,
            key_file: Some(kp),
            fingerprint: fp,
            relay_id: rid,
            paired: rid.is_some(),
            trust: None,
            this_session: false,
        });
    }
    if let Some(k) = &legacy
        && !rows.iter().any(|r| r.key_file.as_deref() == Some(&legacy_path))
    {
        rows.push(Row {
            desktop_id: None,
            desktop: None,
            forward: None,
            forward_live: false,
            key_file: Some(legacy_path.clone()),
            fingerprint: Some(key_fingerprint(&k.public_key_b64())),
            relay_id: k.agent_id(),
            paired: true,
            trust: None,
            this_session: false,
        });
    }
    let relay_running = sesa_client::daemon::reachable(&ctx.paths.socket).await;
    let ok = rows
        .iter()
        .filter(|r| mine.is_none() || r.this_session)
        .any(|r| r.paired && r.forward_live);
    if ctx.json {
        print_json(&serde_json::json!({
            "host": host, "user": user,
            "forward_dir": dir,
            "desktops": rows, "stale_forwards": stale,
            "local_socket": ctx.paths.socket, "relay_running": relay_running,
        }))?;
        return Ok(if ok { EXIT_OK } else { EXIT_UNREACHABLE });
    }
    println!("relay host:   {host} (user {user})");
    println!("forward dir:  {}", dir.display());
    if rows.is_empty() {
        println!(
            "desktops:     none (no forward in the forward directory, no key; open `ssh -R {} <laptop daemon socket>` and run `sesa relay pair`)",
            forward::RECOMMENDED_REMOTE_FORWARD
        );
    }
    for r in &rows {
        println!(
            "\ndesktop:      {}{}{}",
            r.desktop.as_deref().unwrap_or("(not reachable)"),
            r.desktop_id.as_deref().map_or_default(|i| format!(" [{i}]")),
            if r.this_session { "  <- this ssh session" } else { "" }
        );
        println!(
            "  forward:    {}",
            match &r.forward {
                Some(f) => format!(
                    "{} ({})",
                    f.display(),
                    if r.forward_live { "live" } else { "not answering" }
                ),
                None => "none".to_owned(),
            }
        );
        println!(
            "  key:        {}",
            r.key_file.as_ref().map_or_else(
                || "none (run `sesa relay pair` through this forward)".to_owned(),
                |p| p.display().to_string()
            )
        );
        if let Some(fp) = &r.fingerprint {
            println!("  fingerprint: {fp}");
        }
        println!(
            "  paired:     {}",
            match r.relay_id {
                Some(id) => format!("yes ({id})"),
                None => "no".to_owned(),
            }
        );
        if let Some(t) = &r.trust {
            println!("  trust:      {t}");
        }
    }
    if !stale.is_empty() {
        println!("\nstale forwards:");
        for f in &stale {
            println!("  forward:    {} (stale: no listener)", f.display());
        }
        println!("  hint:       {STALE_HINT}");
    }
    println!(
        "\nlocal socket: {} ({})",
        ctx.paths.socket.display(),
        if relay_running {
            "relay running"
        } else {
            "not running; started on demand by `sesa run`"
        }
    );
    Ok(if ok { EXIT_OK } else { EXIT_UNREACHABLE })
}

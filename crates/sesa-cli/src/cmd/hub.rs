//! `sesa hub status|key|gateway add|list|remove|test|tunnel restart` (ADR 0027).
//!
//! The commands run on the hub host. They edit the configuration with `config_edit` (comments
//! kept) and ask the daemon to reload; adding a gateway is a guarded change, so the daemon holds
//! it until an approver confirms it (`sesa config accept`). The ssh programs are started with
//! argument vectors built by `sesa_core::hub`, never through a shell.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use sesa_client::config_edit::{ConfigFile, predict_held, reload_daemon};
use sesa_core::config::HubGateway;
use sesa_core::hub::{self, HubPaths};
use sesa_core::model::RelayTrust;

use super::print_json;
use super::status::render_hub;
use crate::cli::{
    HubApproverCmd, HubAttachArgs, HubCmd, HubGatewayAdd, HubGatewayCmd, HubTunnelCmd,
};
use crate::ctx::{CliError, Ctx, EXIT_ERROR, EXIT_OK, Res};
use crate::fmt::table;

/// `sesa hub`.
pub async fn run(ctx: &Ctx, cmd: HubCmd) -> Res<u8> {
    // The hub side is Linux (ADR 0040); a Windows desktop only attaches to one.
    if cfg!(windows) && !matches!(cmd, HubCmd::Attach(_) | HubCmd::Detach { .. } | HubCmd::Targets)
    {
        return Err(CliError::err("the sesa hub runs on Linux, not on Windows").hint(
            "run this on the hub host; a Windows desktop uses `sesa hub targets|detach` and `--hub`",
        ));
    }
    match cmd {
        HubCmd::Status => status(ctx).await,
        HubCmd::Key { force } => key(ctx, force),
        HubCmd::Gateway(HubGatewayCmd::Add(a)) => add(ctx, a).await,
        HubCmd::Gateway(HubGatewayCmd::List) => list(ctx),
        HubCmd::Gateway(HubGatewayCmd::Remove { name, forget_host_key }) => {
            remove(ctx, &name, forget_host_key).await
        }
        HubCmd::Gateway(HubGatewayCmd::Test { name }) => test(ctx, &name).await,
        HubCmd::Tunnel(HubTunnelCmd::Restart { name }) => restart(ctx, &name).await,
        HubCmd::Attach(a) => attach(ctx, a).await,
        HubCmd::Detach { name, ssh_config, ssh_config_only } => {
            detach(ctx, &name, ssh_config.as_deref(), ssh_config_only).await
        }
        HubCmd::Targets => targets(ctx).await,
        HubCmd::Setup(a) => super::hub_setup::run(ctx, a).await,
        HubCmd::Approver(HubApproverCmd::Add { name, pubkey, can_unlock }) => {
            approver_add(ctx, &name, &pubkey, can_unlock).await
        }
        HubCmd::Approver(HubApproverCmd::List) => approver_list(ctx).await,
        HubCmd::Approver(HubApproverCmd::Remove { name }) => approver_remove(ctx, &name).await,
    }
}

/// The ssh program (`SESA_HUB_SSH` for tests, else `ssh`).
fn ssh_program() -> Res<std::ffi::OsString> {
    sesa_client::hub_attach::system_ssh(
        std::env::var_os("SESA_HUB_SSH").unwrap_or_else(|| "ssh".into()),
    )
    .map_err(CliError::err)
}

/// Hub file locations in the state directory.
fn hub_paths(ctx: &Ctx) -> HubPaths {
    HubPaths::new(&ctx.paths.state_dir)
}

/// Creates the hub directory, mode 0700.
fn ensure_dir(paths: &HubPaths) -> Res<()> {
    sesa_platform::fs::create_private_dir_all(&paths.dir)
        .map_err(|e| CliError::err(format!("cannot create {}: {e}", paths.dir.display())))?;
    let _ = sesa_platform::fs::set_private(&paths.dir);
    Ok(())
}

/// Configured gateway by name.
fn gateway_of(ctx: &Ctx, name: &str) -> Res<HubGateway> {
    ctx.paths
        .config
        .as_ref()
        .and_then(|c| c.hub_gateways().iter().find(|g| g.name == name).cloned())
        .ok_or_else(|| {
            CliError::err(format!("no gateway `{name}` in the configuration"))
                .hint("`sesa hub gateway list` shows the configured gateways")
        })
}

/// `sesa hub status`.
async fn status(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let r = c.status_report(None).await?;
    let Some(h) = r.hub else {
        return Err(CliError::err("this daemon is not a hub")
            .hint("run `sesad --hub` or add a [hub] section to the configuration"));
    };
    if ctx.json {
        return print_json(&json!({ "hub": h }));
    }
    print!("{}", render_hub(&h, r.generated_at));
    Ok(EXIT_OK)
}

/// `sesa hub tunnel restart`.
async fn restart(ctx: &Ctx, name: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    c.hub_tunnel_restart(name).await?;
    if ctx.json {
        return print_json(&json!({ "restarted": name }));
    }
    println!("tunnel `{name}` restarts now (`sesa hub status` shows the state)");
    Ok(EXIT_OK)
}

// ---- key ----

/// `sesa hub key`: prints the public hub key, creating it first if missing or `force`.
fn key(ctx: &Ctx, force: bool) -> Res<u8> {
    let paths = hub_paths(ctx);
    ensure_dir(&paths)?;
    let id = paths.identity();
    if id.exists() && force {
        let _ = std::fs::remove_file(&id);
        let _ = std::fs::remove_file(id.with_extension("pub"));
    }
    let pub_path = format!("{}.pub", id.display());
    if !id.exists() {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map_or_default(|s| s.trim().to_owned());
        let out = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C"])
            .arg(format!("sesa-hub@{host}"))
            .arg("-f")
            .arg(&id)
            .output()
            .map_err(|e| CliError::err(format!("cannot run ssh-keygen: {e}")))?;
        if !out.status.success() {
            return Err(CliError::err(format!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    let public = std::fs::read_to_string(&pub_path)
        .map_err(|e| CliError::err(format!("cannot read {pub_path}: {e}")))?
        .trim()
        .to_owned();
    let line = format!("restrict,port-forwarding,command=\"/bin/false\" {public}");
    if ctx.json {
        return print_json(&json!({
            "private_key": id, "public_key": public, "authorized_keys_line": line,
        }));
    }
    println!("hub key: {}", id.display());
    println!("public key: {public}");
    println!("\nadd this line to ~/.ssh/authorized_keys of the gateway account:\n{line}");
    println!("(see docs/integration/hub.md for the matching sshd_config Match block)");
    Ok(EXIT_OK)
}

// ---- host keys ----

/// `host` as ssh writes it in `known_hosts`.
fn known_hosts_name(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if p != 22 => format!("[{host}]:{p}"),
        _ => host.to_owned(),
    }
}

/// Whether `known_hosts` already has a key for `name`.
fn host_known(kh: &Path, name: &str) -> bool {
    kh.exists()
        && std::process::Command::new("ssh-keygen")
            .arg("-F")
            .arg(name)
            .arg("-f")
            .arg(kh)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// One scanned host key: the `known_hosts` line and its fingerprint.
struct ScannedKey {
    /// Line to append to `known_hosts`.
    line: String,
    /// Fingerprint shown to the user for comparison.
    fingerprint: String,
    /// Key type.
    kind: String,
}

/// Fetches the host keys with `ssh-keyscan`; they are unverified until the user confirms.
fn scan_host_keys(host: &str, port: Option<u16>) -> Res<Vec<ScannedKey>> {
    use std::io::Write;
    let mut cmd = std::process::Command::new("ssh-keyscan");
    cmd.args(["-T", "10", "-t", "ed25519,ecdsa,rsa"]);
    if let Some(p) = port {
        cmd.arg("-p").arg(p.to_string());
    }
    cmd.arg("--").arg(host);
    let out = cmd
        .stderr(Stdio::null())
        .output()
        .map_err(|e| CliError::err(format!("cannot run ssh-keyscan: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines: Vec<String> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        return Err(CliError::err(format!("no host key received from {host}"))
            .hint("check the host name and port; behind a ProxyJump, add the host key to the hub's known_hosts yourself"));
    }
    let mut child = std::process::Command::new("ssh-keygen")
        .args(["-l", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CliError::err(format!("cannot run ssh-keygen: {e}")))?;
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(lines.join("\n").as_bytes());
        let _ = si.write_all(b"\n");
    }
    let fp = child.wait_with_output().map_err(|e| CliError::err(e.to_string()))?;
    let fps: Vec<String> = String::from_utf8_lossy(&fp.stdout).lines().map(str::to_owned).collect();
    if fps.len() != lines.len() {
        return Err(CliError::err("could not read the fingerprints of the host keys"));
    }
    Ok(lines
        .into_iter()
        .zip(fps)
        .map(|(line, f)| {
            // `256 SHA256:xxxx host (ED25519)`
            let mut it = f.split_whitespace();
            let _bits = it.next();
            let fingerprint = it.next().unwrap_or_default().to_owned();
            let kind = f.rsplit_once('(').map_or("", |(_, k)| k.trim_end_matches(')')).to_owned();
            ScannedKey { line, fingerprint, kind }
        })
        .collect())
}

/// Fetches the gateway's host keys, asks for the confirmation (or checks the fingerprint) and
/// appends the confirmed keys to the hub's `known_hosts`.
fn trust_host_key(ctx: &Ctx, gw: &HubGateway, fingerprint: Option<&str>) -> Res<()> {
    let paths = hub_paths(ctx);
    let (host, port) = hub::scan_target(gw);
    let alias = gw.ssh_options.iter().find_map(|o| {
        o.split_once('=')
            .filter(|(k, _)| k.eq_ignore_ascii_case("HostKeyAlias"))
            .map(|(_, v)| v.to_owned())
    });
    let name = alias.clone().unwrap_or_else(|| known_hosts_name(&host, port));
    if host_known(&paths.known_hosts(), &name) {
        if !ctx.json {
            println!("host key of {name} is already in {}", paths.known_hosts().display());
        }
        return Ok(());
    }
    let keys = scan_host_keys(&host, port)?;
    let chosen: Vec<&ScannedKey> = if let Some(f) = fingerprint {
        if !hub::valid_fingerprint(f) {
            return Err(CliError::err("--known-host-fingerprint must look like SHA256:..."));
        }
        let m: Vec<&ScannedKey> = keys.iter().filter(|k| k.fingerprint == f).collect();
        if m.is_empty() {
            return Err(CliError::err(format!(
                "the host key fingerprint of {host} does not match: {}",
                keys.iter()
                    .map(|k| k.fingerprint.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .hint("nothing was changed; compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the gateway"));
        }
        m
    } else {
        if ctx.json || !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return Err(CliError::err("the host key needs a confirmation")
                .hint("run in a terminal, or pass --known-host-fingerprint SHA256:..."));
        }
        println!("host keys offered by {name}:");
        for k in &keys {
            println!("  {} {}", k.fingerprint, k.kind);
        }
        let ok = dialoguer::Confirm::new()
            .with_prompt("Do these fingerprints belong to the gateway?")
            .default(false)
            .interact()
            .map_err(|e| CliError::err(e.to_string()))?;
        if !ok {
            return Err(CliError::err("host key not accepted; nothing was changed"));
        }
        keys.iter().collect()
    };
    ensure_dir(&paths)?;
    let mut text = std::fs::read_to_string(paths.known_hosts()).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for k in chosen {
        // Replace the host field of the scanned line by the name ssh will look up.
        let rest = k.line.split_once(' ').map_or("", |(_, r)| r);
        let _ = writeln!(text, "{name} {rest}");
    }
    write_private(&paths.known_hosts(), &text)?;
    if !ctx.json {
        println!("host key stored in {}", paths.known_hosts().display());
    }
    Ok(())
}

/// Writes a file readable only by the owner.
fn write_private(path: &Path, text: &str) -> Res<()> {
    use std::io::Write;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path)
    };
    #[cfg(windows)]
    let file = {
        let _ = std::fs::remove_file(path);
        sesa_platform::fs::create_private_file(path)
    };
    let mut f = file.map_err(|e| CliError::err(format!("cannot write {}: {e}", path.display())))?;
    f.write_all(text.as_bytes())
        .map_err(|e| CliError::err(format!("cannot write {}: {e}", path.display())))
}

// ---- gateway ----

/// `sesa hub gateway add`: stores the host key, writes the gateway and reloads the daemon.
async fn add(ctx: &Ctx, a: HubGatewayAdd) -> Res<u8> {
    let mut gw = HubGateway::new(&a.name, &a.ssh);
    gw.ssh_options = a.ssh_options;
    gw.trust = RelayTrust::parse(&a.trust).unwrap_or(RelayTrust::Shared);
    gw.forward_dir = a.forward_dir;
    gw.validate().map_err(|e| CliError::err(e.to_string()))?;
    // Validate against the file before the host key is stored.
    let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
    cf.add_hub_gateway(&gw)?;
    cf.config()?;
    trust_host_key(ctx, &gw, a.known_host_fingerprint.as_deref())?;
    cf.save()?;
    let held = cf.config().ok().and_then(|c| predict_held(&ctx.paths.state_dir, &c));
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({
            "gateway": gw.name, "reload": note,
            "held": held.as_ref().map(|h| h.iter().map(|w| w.key.clone()).collect::<Vec<_>>()),
        }));
    }
    println!("gateway `{}` added ({}, trust {})", gw.name, gw.ssh, gw.trust);
    println!("{note}");
    match held {
        Some(h) if !h.is_empty() => {
            println!(
                "held: a new gateway is a guarded change; confirm it with `sesa config accept` (see `sesa config pending`)"
            );
        }
        Some(_) => {}
        None => println!(
            "if the daemon holds the change, confirm it with `sesa config accept` (`sesa config pending`)"
        ),
    }
    println!(
        "then pair the relay: on the gateway run `sesa relay pair` and approve it here {}",
        if ctx.gui_only() { "in the sesa GUI" } else { "with `sesa approve`" }
    );
    Ok(EXIT_OK)
}

/// `sesa hub gateway list`.
fn list(ctx: &Ctx) -> Res<u8> {
    let cfg = ConfigFile::load(&ctx.paths.config_file)?.config()?;
    let gws = cfg.hub_gateways();
    if ctx.json {
        return print_json(&json!({ "gateways": gws }));
    }
    if gws.is_empty() {
        println!("no gateways configured (`sesa hub gateway add <name> --ssh <destination>`)");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "NAME".into(),
        "SSH".into(),
        "TRUST".into(),
        "OPTIONS".into(),
        "FORWARD DIR".into(),
    ]];
    for g in gws {
        rows.push(vec![
            g.name.clone(),
            g.ssh.clone(),
            g.trust.to_string(),
            g.ssh_options.join(" "),
            g.forward_dir.clone().unwrap_or_else(|| "(default)".into()),
        ]);
    }
    print!("{}", table(&rows));
    println!("live state: `sesa hub status`");
    Ok(EXIT_OK)
}

/// `sesa hub gateway remove`.
async fn remove(ctx: &Ctx, name: &str, forget_host_key: bool) -> Res<u8> {
    let gw = gateway_of(ctx, name)?;
    let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
    cf.remove_hub_gateway(name)?;
    cf.config()?;
    cf.save()?;
    if forget_host_key {
        let paths = hub_paths(ctx);
        let (host, port) = hub::scan_target(&gw);
        let n = known_hosts_name(&host, port);
        if paths.known_hosts().exists() {
            let _ = std::process::Command::new("ssh-keygen")
                .arg("-R")
                .arg(&n)
                .arg("-f")
                .arg(paths.known_hosts())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = std::fs::remove_file(format!("{}.old", paths.known_hosts().display()));
        }
    }
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({ "removed": name, "reload": note }));
    }
    println!("gateway `{name}` removed; its tunnel stops at the reload");
    println!("{note}");
    println!(
        "the relay pairing stays on this hub: list it with `sesa agents` and remove it with `sesa agents remove <id>` if the gateway is retired"
    );
    Ok(EXIT_OK)
}

/// `sesa hub gateway test`.
async fn test(ctx: &Ctx, name: &str) -> Res<u8> {
    let gw = gateway_of(ctx, name)?;
    let paths = hub_paths(ctx);
    let args = hub::check_args(&gw, &paths, paths.identity().exists()).map_err(CliError::err)?;
    if !paths.known_hosts().exists() {
        return Err(CliError::err("the hub has no known_hosts file yet")
            .hint("`sesa hub gateway add` stores the host key"));
    }
    let mut cmd = tokio::process::Command::new(ssh_program()?);
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::null()).kill_on_drop(true);
    // stderr is piped (Windows: overlapped, as ssh needs it)
    let cannot_run = |e: std::io::Error| CliError::err(format!("cannot run ssh: {e}"));
    let errors = sesa_platform::stdio::Streams { stdin: false, stdout: false, stderr: true };
    let prepared =
        sesa_platform::stdio::prepare(&mut cmd, errors, true).await.map_err(cannot_run)?;
    let mut child = cmd.spawn().map_err(cannot_run)?;
    let stderr = prepared.attach(&mut cmd, &mut child).stderr;
    #[expect(
        clippy::single_match_else,
        reason = "the timeout arm carries its own comment as a `match` arm"
    )]
    let login = match tokio::time::timeout(Duration::from_secs(8), child.wait()).await {
        // Still running after the connect timeout: logged in, host key verified.
        Err(_) => {
            let _ = child.kill().await;
            Ok(())
        }
        Ok(_) => {
            let mut err = String::new();
            if let Some(mut e) = stderr {
                use tokio::io::AsyncReadExt;
                let _ = e.read_to_string(&mut err).await;
            }
            Err(err
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("ssh exited")
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>())
        }
    };
    // Live state of the tunnel (best effort: needs the approver role).
    let live = match ctx.approver().await {
        Ok(c) => c
            .status_report(None)
            .await
            .ok()
            .and_then(|r| r.hub)
            .and_then(|h| h.gateways.into_iter().find(|g| g.name == name)),
        Err(_) => None,
    };
    if ctx.json {
        return print_json(&json!({
            "gateway": name,
            "login_ok": login.is_ok(),
            "error": login.as_ref().err(),
            "tunnel": live,
        }));
    }
    match &login {
        Ok(()) => println!("ssh login to {} works (host key verified, hub key accepted)", gw.ssh),
        Err(e) => println!("ssh login to {} failed: {e}", gw.ssh),
    }
    match &live {
        Some(g) => println!(
            "tunnel: {}{}{}",
            g.state,
            if g.paired { ", relay paired" } else { ", relay not paired" },
            g.last_error.as_deref().map_or_default(|e| format!(", last error: {e}"))
        ),
        None => println!("tunnel: unknown (is the hub daemon running and this gateway confirmed?)"),
    }
    Ok(if login.is_ok() && live.as_ref().is_some_and(|g| g.state == "up") {
        EXIT_OK
    } else {
        EXIT_ERROR
    })
}

// ---- desktop: attach, detach, targets (ADR 0028) ----

/// Desktop ssh config files used for attach records.
fn ssh_files(ctx: &Ctx, explicit: Option<&Path>) -> Res<sesa_client::hub_attach::SshFiles> {
    let home = crate::ctx::home_dir();
    sesa_client::hub_attach::SshFiles::resolve(explicit, home.as_deref())
        .map_err(|e| CliError::err(format!("{e} ({})", ctx.paths.config_file.display())))
}

/// `$XDG_RUNTIME_DIR`.
fn runtime_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from)
}

/// Asks yes/no; without a terminal `--yes` is required.
fn confirm(ctx: &Ctx, prompt: &str, yes: bool) -> Res<bool> {
    if yes {
        return Ok(true);
    }
    if ctx.json || !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(CliError::err("confirmation needs a terminal; use --yes"));
    }
    Ok(dialoguer::Confirm::new().with_prompt(prompt).default(false).interact()?)
}

/// `sesa hub attach`: sets up this computer as a remote approver of a hub.
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of steps; splitting it would only scatter it"
)]
async fn attach(ctx: &Ctx, a: HubAttachArgs) -> Res<u8> {
    use sesa_client::hub_attach::{AttachSpec, plan_attach};
    let ssh_prog = ssh_program()?;
    if a.enroll && !a.dry_run {
        if ctx.json {
            return Err(CliError::err(
                "--enroll is interactive and cannot be combined with --json",
            )
            .hint("run the two commands on the hub by hand (see `sesa hub attach` output)"));
        }
        if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return Err(CliError::err("--enroll needs a terminal (polkit asks there)")
                .hint("run `sesa hub approver add <name> --pubkey '<key>' --can-unlock` and then `sesa config accept` on the hub by hand"));
        }
    }
    let remote = match a.socket_path.clone() {
        Some(p) => p,
        None => {
            if let Some(p) = sesa_client::hub_attach::probe_remote_socket(
                &ssh_prog,
                &a.ssh,
                &a.ssh_options,
                a.ssh_config.as_deref(),
            ) {
                if !ctx.json {
                    println!("approver socket on the hub (probed over ssh): {p}");
                }
                p
            } else {
                eprintln!(
                    "warning: could not find the hub's approver socket over ssh (needs a non-interactive login); using {}. A desktop hub listens on $XDG_RUNTIME_DIR/sesa/approver.sock (e.g. /run/user/1000/sesa/approver.sock): pass `--socket-path`",
                    hub::DEFAULT_REMOTE_APPROVER_SOCKET
                );
                hub::DEFAULT_REMOTE_APPROVER_SOCKET.to_owned()
            }
        }
    };
    let local = ctx
        .paths
        .socket
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("hubs")
        .join(format!("{}.sock", a.name));
    let files = ssh_files(ctx, a.ssh_config.as_deref())?;
    let spec = AttachSpec {
        name: a.name.clone(),
        destination: a.ssh.clone(),
        options: a.ssh_options.clone(),
        local_socket: local,
        remote_socket: remote.clone(),
        resolved: sesa_client::hub_attach::resolve_destination(
            &ssh_prog,
            &a.ssh,
            a.ssh_config.as_deref(),
        ),
    };
    let plan = plan_attach(&files, &spec, runtime_dir().as_deref())?;
    if a.dry_run {
        // The public key exists once the daemon created it (the first attach or an earlier one).
        let public_key = match ctx.approver_raw().await {
            Ok(c) => c.hub_targets().await.ok().and_then(|t| t.0),
            Err(_) => None,
        };
        let enroll_cmd = public_key.as_deref().and_then(|k| {
            sesa_client::hub_attach::enroll_command(&approver_name(&a), k, !a.no_unlock).ok()
        });
        if ctx.json {
            return print_json(&json!({
                "dry_run": true, "alias": plan.alias, "block": plan.block,
                "include": plan.include_line, "modifies_config": plan.modifies_config(),
                "remote_socket": remote,
                "public_key": public_key,
                "enroll_command": enroll_cmd,
                "resolved_host": spec.resolved.as_ref().map(|r| r.hostname.clone()),
            }));
        }
        println!("would write to {}:\n{}", plan.managed_path.display(), plan.block);
        if plan.modifies_config() {
            println!("and add `{}` to {}", plan.include_line, plan.config_path.display());
        }
        if a.enroll {
            match &enroll_cmd {
                Some(c) => println!("and run on the hub (ssh -t {}): {c}", a.ssh),
                None => println!(
                    "and enroll with `sesa hub approver add ...` on the hub (the key exists after the first attach)"
                ),
            }
        }
        return Ok(EXIT_OK);
    }
    if plan.modifies_config() {
        if !ctx.json {
            println!(
                "{} gets the line `{}` as its first line (a backup is kept).",
                plan.config_path.display(),
                plan.include_line
            );
        }
        if !confirm(ctx, "Add the Include line?", a.yes)? {
            println!("not attached");
            return Ok(EXIT_OK);
        }
    }
    if a.ssh_config_only {
        let backups = plan.apply()?;
        if ctx.json {
            return print_json(&json!({
                "attached": a.name, "managed_file": plan.managed_path, "backups": backups,
            }));
        }
        println!("wrote the ssh block `{}`", plan.alias);
        return Ok(EXIT_OK);
    }
    let c = ctx.approver_raw().await?;
    let (target, public_key) =
        c.hub_attach(&a.name, Some(&a.ssh), a.approver_name.as_deref(), Some(&remote)).await?;
    let backups = plan.apply()?;
    if ctx.json {
        return print_json(&json!({
            "attached": a.name, "public_key": public_key, "target": target,
            "managed_file": plan.managed_path, "backups": backups,
        }));
    }
    println!(
        "hub `{}` attached (ssh block `{}` in {})",
        a.name,
        plan.alias,
        plan.managed_path.display()
    );
    println!("approver name on the hub: {}", target.approver_name);
    if a.enroll {
        return enroll(ctx, &a, &ssh_prog, &target.approver_name, &public_key).await;
    }
    println!("\nEnroll this desktop on the hub (on the hub's terminal):");
    println!(
        "  sesa hub approver add {} --pubkey '{public_key}' [--can-unlock]",
        target.approver_name
    );
    println!("  sesa config accept     # confirm the held change there");
    println!("\nConnect once so that ssh can ask for passphrase and host key: ssh {}", plan.alias);
    println!(
        "`sesa hub targets` shows the state; `sesa --hub {} pending` acts on the hub.",
        a.name
    );
    Ok(EXIT_OK)
}

/// The approver name the attach claims (`--approver-name` or the host name).
fn approver_name(a: &HubAttachArgs) -> String {
    a.approver_name.clone().unwrap_or_else(|| sesa_platform::user::host_name().unwrap_or_default())
}

/// `--enroll`: runs the enrollment on the hub over an interactive ssh session, waits for the
/// link and points at an old `sesa remote` entry of the same host.
async fn enroll(
    ctx: &Ctx,
    a: &HubAttachArgs,
    ssh_prog: &std::ffi::OsStr,
    approver: &str,
    public_key: &str,
) -> Res<u8> {
    use sesa_client::hub_attach as ha;
    let command = ha::enroll_command(approver, public_key, !a.no_unlock)?;
    let args = ha::enroll_ssh_args(&a.ssh, &a.ssh_options, a.ssh_config.as_deref(), &command)?;
    println!("\nEnrolling on the hub (ssh -t {}): {command}", a.ssh);
    let status = std::process::Command::new(ssh_prog)
        .args(&args)
        .status()
        .map_err(|e| CliError::err(format!("cannot run ssh: {e}")))?;
    if status.code() == Some(127) {
        return Err(CliError::err("`sesa` was not found on the hub")
            .hint("install sesa on the hub (it must be in the PATH of a non-interactive ssh login), then run `sesa hub attach` with --enroll again"));
    }
    if !status.success() {
        return Err(CliError::err(format!(
            "the enrollment on the hub failed ({status})"
        ))
        .hint("run the printed command on the hub by hand; `sesa config accept` needs an approver (polkit) there"));
    }
    println!("enrolled; waiting for the link ...");
    let c = ctx.approver_raw().await?;
    let mut state = String::new();
    for _ in 0..20 {
        if let Ok((_, targets)) = c.hub_targets().await
            && let Some(t) = targets.iter().find(|t| t.name == a.name)
        {
            state = t.state.clone();
            if state == "attached" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if state == "attached" {
        println!("hub `{}` is attached", a.name);
    } else {
        println!(
            "hub `{}` is not attached yet (state: {}); `sesa hub targets` shows it. Connect once so that ssh can ask for passphrase and host key: ssh sesa-hub-{}",
            a.name,
            if state.is_empty() { "unknown" } else { &state },
            a.name
        );
    }
    suggest_remote_removal(ctx, a, ssh_prog)?;
    Ok(EXIT_OK)
}

/// An old `sesa remote add` entry that resolves to the hub's host is superseded by the hub link:
/// say so and offer to remove it (only after an explicit yes; `--yes` never removes).
fn suggest_remote_removal(ctx: &Ctx, a: &HubAttachArgs, ssh_prog: &std::ffi::OsStr) -> Res<()> {
    use sesa_client::hub_attach as ha;
    let Ok(store) = super::remote::store::Store::load(&ctx.paths.state_dir) else {
        return Ok(());
    };
    let Some(hub) = ha::resolve_destination(ssh_prog, &a.ssh, a.ssh_config.as_deref()) else {
        return Ok(());
    };
    for r in &store.remotes {
        let Some(res) = ha::resolve_destination(ssh_prog, &r.ssh_host, r.ssh_config.as_deref())
        else {
            continue;
        };
        if !ha::same_endpoint(&hub, &res) {
            continue;
        }
        println!(
            "\nnote: the old relay entry `{0}` (`sesa remote list`) points at the same host; the hub link replaces it.",
            r.name
        );
        if a.yes || !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            println!("remove it with: sesa remote remove {}", r.name);
            continue;
        }
        let yes = dialoguer::Confirm::new()
            .with_prompt(format!("Run `sesa remote remove {}` now?", r.name))
            .default(false)
            .interact()?;
        if yes {
            let exe = sesa_platform::process::self_exe().unwrap_or_else(|_| "sesa".into());
            let _ = std::process::Command::new(exe).args(["remote", "remove", &r.name]).status();
        }
    }
    Ok(())
}

/// `sesa hub detach`: removes the ssh block and, unless `ssh_config_only`, the daemon entry.
async fn detach(
    ctx: &Ctx,
    name: &str,
    ssh_config: Option<&Path>,
    ssh_config_only: bool,
) -> Res<u8> {
    let files = ssh_files(ctx, ssh_config)?;
    if !ssh_config_only {
        let c = ctx.approver_raw().await?;
        c.hub_detach(name).await?;
    }
    let removed = sesa_client::hub_attach::detach(&files, name)?;
    if ctx.json {
        return print_json(&json!({ "detached": name, "ssh_block_removed": removed }));
    }
    println!("hub `{name}` detached{}", if removed { " (ssh block removed)" } else { "" });
    println!(
        "the approver key stays; remove its enrollment on the hub with `sesa hub approver remove`"
    );
    Ok(EXIT_OK)
}

/// `sesa hub targets`.
async fn targets(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver_raw().await?;
    let (public_key, targets) = c.hub_targets().await?;
    if ctx.json {
        return print_json(&json!({ "public_key": public_key, "targets": targets }));
    }
    if targets.is_empty() {
        println!("no hub attached (`sesa hub attach <name> --ssh <dest>`)");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "HUB".into(),
        "STATE".into(),
        "VAULT".into(),
        "PENDING".into(),
        "UNLOCK".into(),
        "APPROVER".into(),
        "ERROR".into(),
    ]];
    for t in &targets {
        rows.push(vec![
            t.name.clone(),
            t.state.clone(),
            match t.locked {
                Some(true) => "locked".into(),
                Some(false) => "unlocked".into(),
                None => "?".into(),
            },
            t.pending.to_string(),
            if t.can_unlock { "yes" } else { "no" }.into(),
            t.approver_name.clone(),
            t.last_error.as_deref().map_or_default(|e| {
                // the table shows the start; `--json` has the full text
                let short: String = e.chars().take(160).collect();
                if short.len() < e.len() { format!("{short}...") } else { short }
            }),
        ]);
    }
    print!("{}", table(&rows));
    if let Some(k) = public_key {
        println!("public key of this desktop: {k}");
    }
    Ok(EXIT_OK)
}

// ---- hub: enrolled remote approvers ----

/// `sesa hub approver add`: enrolls a remote approver key in the hub configuration.
async fn approver_add(ctx: &Ctx, name: &str, pubkey: &str, can_unlock: bool) -> Res<u8> {
    let a = sesa_core::config::HubApprover {
        name: name.to_owned(),
        pubkey: pubkey.trim().to_owned(),
        can_unlock,
    };
    a.validate().map_err(|e| CliError::err(e.to_string()))?;
    let fp = hub::parse_ssh_ed25519(&a.pubkey)
        .map(|k| hub::ed25519_fingerprint(&k))
        .map_err(CliError::err)?;
    let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
    cf.add_hub_approver(&a)?;
    cf.config()?;
    cf.save()?;
    let held = cf.config().ok().and_then(|c| predict_held(&ctx.paths.state_dir, &c));
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({
            "approver": name, "fingerprint": fp, "can_unlock": can_unlock, "reload": note,
            "held": held.as_ref().map(|h| h.iter().map(|w| w.key.clone()).collect::<Vec<_>>()),
        }));
    }
    println!("approver `{name}` added ({fp}{})", if can_unlock { ", may unlock" } else { "" });
    println!("{note}");
    println!(
        "a new approver is a guarded change: confirm it on this terminal with `sesa config accept` (`sesa config pending`)"
    );
    Ok(EXIT_OK)
}

/// `sesa hub approver list`.
async fn approver_list(ctx: &Ctx) -> Res<u8> {
    let cfg = ConfigFile::load(&ctx.paths.config_file)?.config()?;
    let configured = cfg.hub_approvers();
    let live = match ctx.approver_raw().await {
        Ok(c) => c.status_report(None).await.ok().and_then(|r| r.hub),
        Err(_) => None,
    };
    if ctx.json {
        return print_json(&json!({ "approvers": configured, "live": live.map(|h| h.approvers) }));
    }
    if configured.is_empty() {
        println!("no remote approver enrolled (`sesa hub approver add <name> --pubkey ...`)");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec!["NAME".into(), "FINGERPRINT".into(), "UNLOCK".into(), "LIVE".into()]];
    for a in configured {
        let fp = hub::parse_ssh_ed25519(&a.pubkey).map_or_default(|k| hub::ed25519_fingerprint(&k));
        let conns = live
            .as_ref()
            .and_then(|h| h.approvers.iter().find(|x| x.name == a.name))
            .map_or("-".to_owned(), |x| format!("{} connection(s)", x.connections));
        rows.push(vec![a.name.clone(), fp, if a.can_unlock { "yes" } else { "no" }.into(), conns]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// `sesa hub approver remove`.
async fn approver_remove(ctx: &Ctx, name: &str) -> Res<u8> {
    let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
    cf.remove_hub_approver(name)?;
    cf.config()?;
    cf.save()?;
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({ "removed": name, "reload": note }));
    }
    println!("approver `{name}` removed; its connections end at the reload");
    println!("{note}");
    Ok(EXIT_OK)
}

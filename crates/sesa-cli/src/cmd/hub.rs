//! `sesa hub status|key|gateway add|list|remove|test|tunnel restart` (ADR 0027).
//!
//! The commands run on the hub host. They edit the configuration with `config_edit` (comments
//! kept) and ask the daemon to reload; adding a gateway is a guarded change, so the daemon holds
//! it until an approver confirms it (`sesa config accept`). The ssh programs are started with
//! argument vectors built by `sesa_core::hub`, never through a shell.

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
use crate::cli::{HubCmd, HubGatewayAdd, HubGatewayCmd, HubTunnelCmd};
use crate::ctx::{CliError, Ctx, EXIT_ERROR, EXIT_OK, Res};
use crate::fmt::table;

pub async fn run(ctx: &Ctx, cmd: HubCmd) -> Res<u8> {
    match cmd {
        HubCmd::Status => status(ctx).await,
        HubCmd::Key { force } => key(ctx, force),
        HubCmd::Gateway(HubGatewayCmd::Add(a)) => add(ctx, a).await,
        HubCmd::Gateway(HubGatewayCmd::List) => list(ctx),
        HubCmd::Gateway(HubGatewayCmd::Remove {
            name,
            forget_host_key,
        }) => remove(ctx, &name, forget_host_key).await,
        HubCmd::Gateway(HubGatewayCmd::Test { name }) => test(ctx, &name).await,
        HubCmd::Tunnel(HubTunnelCmd::Restart { name }) => restart(ctx, &name).await,
    }
}

/// The ssh program (`SESA_HUB_SSH` for tests, else `ssh`).
fn ssh_program() -> std::ffi::OsString {
    std::env::var_os("SESA_HUB_SSH").unwrap_or_else(|| "ssh".into())
}

fn hub_paths(ctx: &Ctx) -> HubPaths {
    HubPaths::new(&ctx.paths.state_dir)
}

fn ensure_dir(paths: &HubPaths) -> Res<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(&paths.dir)
        .map_err(|e| CliError::err(format!("cannot create {}: {e}", paths.dir.display())))?;
    let _ = std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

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
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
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

/// `host` as ssh writes it in known_hosts.
fn known_hosts_name(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if p != 22 => format!("[{host}]:{p}"),
        _ => host.to_owned(),
    }
}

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

/// One scanned host key: the known_hosts line and its fingerprint.
struct ScannedKey {
    line: String,
    fingerprint: String,
    kind: String,
}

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
    let fp = child
        .wait_with_output()
        .map_err(|e| CliError::err(e.to_string()))?;
    let fps: Vec<String> = String::from_utf8_lossy(&fp.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    if fps.len() != lines.len() {
        return Err(CliError::err(
            "could not read the fingerprints of the host keys",
        ));
    }
    Ok(lines
        .into_iter()
        .zip(fps)
        .map(|(line, f)| {
            // `256 SHA256:xxxx host (ED25519)`
            let mut it = f.split_whitespace();
            let _bits = it.next();
            let fingerprint = it.next().unwrap_or_default().to_owned();
            let kind = f
                .rsplit_once('(')
                .map_or("", |(_, k)| k.trim_end_matches(')'))
                .to_owned();
            ScannedKey {
                line,
                fingerprint,
                kind,
            }
        })
        .collect())
}

/// Fetches the gateway's host keys, asks for the confirmation (or checks the fingerprint) and
/// appends the confirmed keys to the hub's known_hosts.
fn trust_host_key(ctx: &Ctx, gw: &HubGateway, fingerprint: Option<&str>) -> Res<()> {
    let paths = hub_paths(ctx);
    let (host, port) = hub::scan_target(gw);
    let alias = gw.ssh_options.iter().find_map(|o| {
        o.split_once('=')
            .filter(|(k, _)| k.eq_ignore_ascii_case("HostKeyAlias"))
            .map(|(_, v)| v.to_owned())
    });
    let name = alias
        .clone()
        .unwrap_or_else(|| known_hosts_name(&host, port));
    if host_known(&paths.known_hosts(), &name) {
        if !ctx.json {
            println!(
                "host key of {name} is already in {}",
                paths.known_hosts().display()
            );
        }
        return Ok(());
    }
    let keys = scan_host_keys(&host, port)?;
    let chosen: Vec<&ScannedKey> = match fingerprint {
        Some(f) => {
            if !hub::valid_fingerprint(f) {
                return Err(CliError::err(
                    "--known-host-fingerprint must look like SHA256:...",
                ));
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
        }
        None => {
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
        }
    };
    ensure_dir(&paths)?;
    let mut text = std::fs::read_to_string(paths.known_hosts()).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for k in chosen {
        // Replace the host field of the scanned line by the name ssh will look up.
        let rest = k.line.split_once(' ').map_or("", |(_, r)| r);
        text.push_str(&format!("{name} {rest}\n"));
    }
    write_private(&paths.known_hosts(), &text)?;
    if !ctx.json {
        println!("host key stored in {}", paths.known_hosts().display());
    }
    Ok(())
}

fn write_private(path: &Path, text: &str) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| CliError::err(format!("cannot write {}: {e}", path.display())))?;
    f.write_all(text.as_bytes())
        .map_err(|e| CliError::err(format!("cannot write {}: {e}", path.display())))
}

// ---- gateway ----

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
    let held = cf
        .config()
        .ok()
        .and_then(|c| predict_held(&ctx.paths.state_dir, &c));
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({
            "gateway": gw.name, "reload": note,
            "held": held.as_ref().map(|h| h.iter().map(|w| w.key.clone()).collect::<Vec<_>>()),
        }));
    }
    println!(
        "gateway `{}` added ({}, trust {})",
        gw.name, gw.ssh, gw.trust
    );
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
        "then pair the relay: on the gateway run `sesa relay pair` and approve it here with `sesa approve`"
    );
    Ok(EXIT_OK)
}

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

async fn test(ctx: &Ctx, name: &str) -> Res<u8> {
    let gw = gateway_of(ctx, name)?;
    let paths = hub_paths(ctx);
    let args = hub::check_args(&gw, &paths, paths.identity().exists()).map_err(CliError::err)?;
    if !paths.known_hosts().exists() {
        return Err(CliError::err("the hub has no known_hosts file yet")
            .hint("`sesa hub gateway add` stores the host key"));
    }
    let mut child = tokio::process::Command::new(ssh_program())
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| CliError::err(format!("cannot run ssh: {e}")))?;
    let login = match tokio::time::timeout(Duration::from_secs(8), child.wait()).await {
        // Still running after the connect timeout: logged in, host key verified.
        Err(_) => {
            let _ = child.kill().await;
            Ok(())
        }
        Ok(_) => {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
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
        Ok(()) => println!(
            "ssh login to {} works (host key verified, hub key accepted)",
            gw.ssh
        ),
        Err(e) => println!("ssh login to {} failed: {e}", gw.ssh),
    }
    match &live {
        Some(g) => println!(
            "tunnel: {}{}{}",
            g.state,
            if g.paired {
                ", relay paired"
            } else {
                ", relay not paired"
            },
            g.last_error
                .as_deref()
                .map(|e| format!(", last error: {e}"))
                .unwrap_or_default()
        ),
        None => println!("tunnel: unknown (is the hub daemon running and this gateway confirmed?)"),
    }
    Ok(
        if login.is_ok() && live.as_ref().is_some_and(|g| g.state == "up") {
            EXIT_OK
        } else {
            EXIT_ERROR
        },
    )
}

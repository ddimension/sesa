//! Hub checks: this machine as a desktop hub (`[hub] desktop = true`) and the hubs attached to
//! this desktop.

use sesa_ipc::proto::{HubTargetInfo, SelfCheckInfo};

use super::{Check, Opts, Status, run_cmd};
use crate::hub_attach::{Resolved, parse_ssh_g};
use crate::paths::Resolved as Paths;

// ---- this machine as a hub ----

/// Checks of this machine in its role as a hub.
pub fn hub_side(paths: &Paths, info: Option<&SelfCheckInfo>, daemon_running: bool) -> Vec<Check> {
    let cfg_hub = paths.config.as_ref().is_some_and(sesa_core::config::Config::is_hub);
    let cfg_desktop = paths.config.as_ref().is_some_and(sesa_core::config::Config::hub_desktop);
    let Some(i) = info else {
        // Without a daemon the mode can only be read from the file.
        return (cfg_hub && !daemon_running)
            .then(|| {
                Check::info(
                    "hubside.mode",
                    format!(
                        "configured as {} (the daemon is not running)",
                        if cfg_desktop { "a desktop hub" } else { "a headless hub" }
                    ),
                )
            })
            .into_iter()
            .collect();
    };
    hub_side_checks(i, cfg_hub, cfg_desktop)
}

/// Pure part of [`hub_side`].
pub fn hub_side_checks(i: &SelfCheckInfo, cfg_hub: bool, cfg_desktop: bool) -> Vec<Check> {
    if !i.hub && !cfg_hub {
        return Vec::new();
    }
    let mut v = Vec::new();
    if !i.hub {
        v.push(
            Check::warn(
                "hubside.mode",
                "config.toml has a [hub] section but the running daemon started without it",
            )
            .detail("the hub mode is read at start")
            .fix(if cfg!(target_os = "macos") {
                "`sesa daemon restart` (locks all accounts)"
            } else {
                "`sesa daemon restart` (locks all accounts) or `systemctl --user restart sesad`"
            }),
        );
        return v;
    }
    if cfg_desktop && !i.hub_desktop {
        v.push(
            Check::warn(
                "hubside.mode",
                "`desktop = true` is configured but the running daemon is a headless hub",
            )
            .fix("`sesa daemon restart`"),
        );
    } else {
        v.push(Check::ok(
            "hubside.mode",
            if i.hub_desktop {
                "mode: desktop with remote approvers"
            } else {
                "mode: headless hub"
            },
        ));
    }
    v.push(match &i.approver_socket {
        Some(s) => Check::ok("hubside.socket", format!("approver socket: {s}")).detail(
            "attach from the other computer: `sesa hub attach <name> --ssh <this host> --enroll`",
        ),
        None => Check::fail("hubside.socket", "the hub's approver socket is not open")
            .detail("remote approvers cannot connect")
            .fix("check `sesad` log (`sesa daemon status`); a bad `[hub] approver_socket` / `approver_group` is the usual reason"),
    });
    let held = i.held_keys.iter().any(|k| k.starts_with("hub.approver"));
    v.push(if i.approvers.is_empty() {
        let c = Check::warn("hubside.approvers", "no remote approver is enrolled")
            .fix("on the other computer `sesa hub attach <name> --ssh <this host> --enroll`, or here `sesa hub approver add <name> --pubkey '...' --can-unlock`");
        if held {
            c.detail("an enrollment is held: confirm it with `sesa config accept`")
        } else {
            c
        }
    } else {
        let names: Vec<String> = i
            .approvers
            .iter()
            .map(|a| format!("{} ({} connected)", a.name, a.connections))
            .collect();
        Check::ok(
            "hubside.approvers",
            format!("{} remote approver(s) enrolled", i.approvers.len()),
        )
        .detail(names.join(", "))
    });
    if held {
        v.push(
            Check::warn(
                "hubside.held",
                "an approver enrollment waits for a confirmation on this machine",
            )
            .fix("`sesa config accept` on a terminal here (or `ssh -t <this host> sesa config accept`)"),
        );
    }
    v
}

// ---- attached hubs ----

/// Checks of each selected attached hub.
pub async fn desktop_side(
    opts: &Opts,
    info: Option<&SelfCheckInfo>,
    daemon_running: bool,
) -> Vec<Check> {
    let Some(i) = info else {
        return if daemon_running && (opts.hub.is_some() || opts.all_hubs) {
            vec![Check::info(
                "hubs.attached",
                "the attached hubs cannot be checked: the daemon does not answer the self check",
            )
            .fix("update and restart sesad (needs 0.2.8), then run `sesa doctor` again")]
        } else {
            Vec::new()
        };
    };
    if i.hub_targets.is_empty() {
        return match &opts.hub {
            Some(n) => vec![
                Check::fail(format!("hub.{n}.link"), format!("no hub `{n}` is attached"))
                    .fix(format!("`sesa hub attach {n} --ssh <host>`")),
            ],
            None => Vec::new(),
        };
    }
    let selected: Vec<&HubTargetInfo> = match (&opts.hub, opts.all_hubs) {
        (Some(n), _) => {
            let t: Vec<_> = i.hub_targets.iter().filter(|t| &t.name == n).collect();
            if t.is_empty() {
                let known: Vec<&str> = i.hub_targets.iter().map(|t| t.name.as_str()).collect();
                return vec![
                    Check::fail(format!("hub.{n}.link"), format!("no hub `{n}` is attached"))
                        .detail(format!("attached: {}", known.join(", ")))
                        .fix("`sesa hub targets` lists the attached hubs"),
                ];
            }
            t
        }
        (None, true) => i.hub_targets.iter().collect(),
        (None, false) => {
            let names: Vec<&str> = i.hub_targets.iter().map(|t| t.name.as_str()).collect();
            return vec![
                Check::info(
                    "hubs.attached",
                    format!("{} hub(s) attached: {}", names.len(), names.join(", ")),
                )
                .fix("`sesa doctor --all-hubs` (or `--hub NAME`) checks the links"),
            ];
        }
    };
    let ssh = std::env::var_os("SESA_HUB_SSH").unwrap_or_else(|| "ssh".into());
    let mut v = Vec::new();
    for t in selected {
        v.push(hub_link_check(t));
        let alias = crate::sshconf::hub_alias(&t.name);
        let block = run_cmd(&ssh, &["-G", "--", &alias]).await.filter(|o| o.ok);
        let dest = match &t.ssh {
            Some(d) => run_cmd(&ssh, &["-G", "--", d]).await.filter(|o| o.ok),
            None => None,
        };
        v.push(ssh_check(
            &t.name,
            t.ssh.as_deref(),
            block.as_ref().map(|o| o.stdout.as_str()),
            dest.as_ref().map(|o| o.stdout.as_str()),
            &t.remote_socket,
        ));
        let reported = i.hub_versions.iter().find(|(n, _)| *n == t.name).map(|(_, v)| v.as_str());
        v.push(hub_version_check(&t.name, &i.version, reported, t.state.as_str()));
    }
    v
}

/// The fix for the last link error: the troubleshooting table of docs/integration/hub.md.
pub fn error_hint(state: &str, err: &str) -> Option<String> {
    let e = err.to_ascii_lowercase();
    let name = "<name>";
    Some(if state == "vault_locked" {
        "unlock this computer's vault (the approver key is a vault item): `sesa login <account>` or the GUI".to_owned()
    } else if state == "not_enrolled" {
        "enroll this desktop on the hub: `sesa hub approver add <approver> --pubkey '...'` there, then `sesa config accept` (or `sesa hub attach --enroll`)".to_owned()
    } else if e.contains("update sesa on") {
        "install a sesa with `sesa link-stdio` on the hub (the same version as this computer)"
            .to_owned()
    } else if e.contains("could not resolve hostname") {
        format!(
            "the ssh block has a host name that does not resolve (an alias, before 0.2.7): `sesa hub attach {name} --ssh <dest>` again"
        )
    } else if e.contains("exit status: 0") || e.contains("ended immediately") {
        format!(
            "ssh needs interaction (passphrase, 2FA, unknown host key) or a shared master took over: run `ssh sesa-hub-{name}` once by hand and put the key into an ssh-agent"
        )
    } else if e.contains("open failed")
        || e.contains("connect failed")
        || e.contains("approver socket was refused")
    {
        format!(
            "wrong approver socket path on the hub: `sesa hub attach {name} --ssh <dest>` again (it probes) or `--socket-path /run/user/<uid>/sesa/approver.sock`; the hub must run (`sesa doctor` there)"
        )
    } else if e.contains("connection reset by peer") {
        "the hub's sshd refuses Unix socket forwards: set `AllowStreamLocalForwarding yes` and `AllowTcpForwarding local` (or yes) there".to_owned()
    } else if e.contains("permission denied") {
        "ssh login refused: check the key (`--ssh-option IdentityFile=...`) and that it is in an ssh-agent".to_owned()
    } else if e.contains("connection refused") || e.contains("timed out") || e.contains("no route")
    {
        "the hub's ssh server is not reachable: check host, port and VPN".to_owned()
    } else if state == "refused" {
        "the hub refused the connection: the hub's id changed (detach and attach again if intended) or the daemon versions differ".to_owned()
    } else {
        return None;
    })
}

/// Link state of one hub, with a repair hint.
pub fn hub_link_check(t: &HubTargetInfo) -> Check {
    let id = format!("hub.{}.link", t.name);
    let err = t.last_error.clone().unwrap_or_default();
    let hint = error_hint(&t.state, &err).map(|h| h.replace("<name>", &t.name));
    let (status, title) = match t.state.as_str() {
        "attached" => (
            Status::Ok,
            format!(
                "hub {} is attached ({})",
                t.name,
                match t.locked {
                    Some(true) => "its vault is locked",
                    Some(false) => "its vault is unlocked",
                    None => "vault state unknown",
                }
            ),
        ),
        "connecting" => (Status::Info, format!("hub {} is still connecting", t.name)),
        "vault_locked" => {
            (Status::Warn, format!("hub {}: this computer's vault is locked", t.name))
        }
        s => (Status::Fail, format!("hub {} is {s}", t.name)),
    };
    let mut c = Check::new(id, status, title);
    if !err.is_empty() && status != Status::Ok {
        let short: String = err.chars().take(300).collect();
        c = c.detail(short);
    }
    if status != Status::Ok
        && let Some(h) = hint
    {
        c = c.fix(h);
    }
    c
}

/// The managed ssh block against the destination of the attach record.
pub fn ssh_check(
    name: &str,
    dest: Option<&str>,
    block_out: Option<&str>,
    dest_out: Option<&str>,
    remote_socket: &str,
) -> Check {
    let id = format!("hub.{name}.ssh");
    let alias = crate::sshconf::hub_alias(name);
    let Some(dest) = dest else {
        return Check::info(&id, "the forward is managed by the user (no ssh destination stored)");
    };
    let Some(block_out) = block_out else {
        return Check::info(&id, "ssh -G is not available: the ssh block was not checked");
    };
    let block: Option<Resolved> = parse_ssh_g(block_out, None);
    let host = block.as_ref().map_or("", |b| b.hostname.as_str());
    if host.is_empty() || host == alias {
        return Check::fail(&id, format!("no ssh block `{alias}` is known to ssh"))
            .detail("`~/.ssh/config` lacks the Include line of the managed file, or the block was removed")
            .fix(format!("`sesa hub attach {name} --ssh {dest}` writes it again"));
    }
    // Windows: the block has no forward; the daemon runs `sesa link-stdio` over it.
    if !cfg!(windows)
        && !block_out.lines().any(|l| {
            l.to_ascii_lowercase().starts_with("localforward") && l.contains(remote_socket)
        })
    {
        return Check::warn(
            &id,
            "the ssh block does not forward the approver socket the daemon expects",
        )
        .detail(format!("expected the hub socket {remote_socket}"))
        .fix(format!("`sesa hub attach {name} --ssh {dest}` again (updates the block)"));
    }
    if let Some(d) = dest_out.and_then(|o| parse_ssh_g(o, None))
        && d.hostname != host
    {
        return Check::warn(
            &id,
            format!("the ssh block connects to {host} but `{dest}` resolves to {} now", d.hostname),
        )
        .detail("the ssh config of the destination changed after the attach")
        .fix(format!("`sesa hub attach {name} --ssh {dest}` again"));
    }
    Check::ok(&id, format!("ssh block {alias} -> {host}"))
}

/// Relation of two build versions (`0.2.7` or `0.2.7+<git id>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRel {
    /// Identical version strings.
    Same,
    /// Same release, other build id.
    Build,
    /// Different releases.
    Differs,
}

/// Compares release and build id separately.
pub fn compare_versions(a: &str, b: &str) -> VersionRel {
    if a == b {
        return VersionRel::Same;
    }
    let core = |v: &str| v.split('+').next().unwrap_or(v).to_owned();
    if core(a) == core(b) { VersionRel::Build } else { VersionRel::Differs }
}

/// Reports a hub that runs another version than this machine.
pub fn hub_version_check(name: &str, own: &str, hub: Option<&str>, state: &str) -> Check {
    let id = format!("hub.{name}.version");
    let Some(h) = hub else {
        return Check::info(
            &id,
            if state == "attached" {
                format!("hub {name} did not report its version (older than 0.2.8?)")
            } else {
                format!("the version of hub {name} is unknown (not connected)")
            },
        );
    };
    match compare_versions(own, h) {
        VersionRel::Same => Check::ok(&id, format!("hub {name} runs the same version ({h})")),
        VersionRel::Build => Check::info(
            &id,
            format!("hub {name} runs {h}, this desktop {own} (same release, other build)"),
        ),
        VersionRel::Differs => {
            Check::warn(&id, format!("hub {name} runs {h}, this desktop's daemon {own}"))
                .detail(
                    "features such as the SSO relay need the same release (0.2.7+) on both sides",
                )
                .fix("update and restart the older one (`sesa daemon restart`)")
        }
    }
}

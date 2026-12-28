//! `sesa status [--verbose] [--json] [--window W]`.
//!
//! Without `--verbose` the output is the classic short account table (JSON: `accounts` and
//! `pending`). With `--verbose` the daemon's status report is printed in sections; with
//! `--json` the full report is printed (stable field names, see `docs/design/interfaces.md`),
//! plus the legacy `pending` key.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use sesa_client::proto::{StatusReport, StatusWindow};
use sesa_client::{BackendStatus, NotificationsReason, NotificationsState};

use super::print_json;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{clean, table, ts};

pub async fn run(ctx: &Ctx, verbose: bool, window: Option<String>) -> Res<u8> {
    if !verbose && !ctx.json {
        return super::approver::status(ctx).await;
    }
    let window = window
        .map(|w| StatusWindow::parse(&w).ok_or_else(|| CliError::err(format!("bad window {w}"))))
        .transpose()?;
    let c = ctx.approver().await?;
    let report = c.status_report(window).await?;
    if ctx.json {
        let mut v = serde_json::to_value(&report).map_err(|e| CliError::err(e.to_string()))?;
        if let Some(o) = v.as_object_mut() {
            // Legacy key of the short JSON output.
            o.insert("pending".into(), report.endpoints.pending_approvals.into());
        }
        return print_json(&v);
    }
    print!("{}", render(&report));
    Ok(EXIT_OK)
}

/// `3 h 12 min`, `45 s`, ...
pub fn duration_label(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs} s"),
        (0, 0, m) => format!("{m} min"),
        (0, h, m) => format!("{h} h {m} min"),
        (d, h, _) => format!("{d} d {h} h"),
    }
}

/// How long ago `t` was, relative to `now` (`3 min ago`); `never` for `None`.
/// How long a resolved error is still shown as history.
const RECOVERED_SHOW_SECS: i64 = 3600;

/// `recovered 14:02 (5 min ago) after (alice): <error>` while the history is fresh; nothing
/// while the account has a current error again or the history is older than an hour.
fn recovered_line(a: &sesa_client::proto::AccountReport, now: DateTime<Utc>) -> Option<String> {
    let (err, at) = (a.recovered_error.as_deref()?, a.recovered_at?);
    if a.last_error.is_some() || (now - at).num_seconds() > RECOVERED_SHOW_SECS {
        return None;
    }
    Some(format!(
        "recovered {} ({}) after ({}): {}",
        at.with_timezone(&chrono::Local).format("%H:%M"),
        ago(Some(at), now),
        clean(&a.account.to_string()),
        clean(err)
    ))
}

pub fn ago(t: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    match t {
        None => "never".to_owned(),
        Some(t) => {
            let s = (now - t).num_seconds();
            if s < 0 {
                "just now".to_owned()
            } else {
                format!("{} ago", duration_label(s.unsigned_abs()))
            }
        }
    }
}

/// `connected`, `off: locked`, `reconnecting, next attempt in 3 min`, ...
pub fn live_label(
    state: NotificationsState,
    reason: Option<NotificationsReason>,
    next_retry_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> String {
    let base = match (state, reason) {
        (NotificationsState::Connected, _) => return "connected".to_owned(),
        (_, Some(NotificationsReason::Locked)) => "off: locked",
        (_, Some(NotificationsReason::SignedOut)) => "off: signed out",
        (_, Some(NotificationsReason::SessionExpired)) => "off: session expired",
        (_, Some(NotificationsReason::NoHub)) => "unavailable: server has no notification hub",
        (NotificationsState::Reconnecting, None) => "reconnecting",
        (NotificationsState::Off, None) => "off",
    };
    match next_retry_at {
        Some(t) => format!("{base}, {}", next_attempt(t, now)),
        None => base.to_owned(),
    }
}

fn next_attempt(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    match (t - now).num_seconds() {
        s if s <= 0 => "next attempt now".to_owned(),
        // Rounded up: a countdown of 2 min 59 s reads "3 min".
        s if s >= 60 => format!(
            "next attempt in {}",
            duration_label(s.unsigned_abs().div_ceil(60) * 60)
        ),
        s => format!("next attempt in {s} s"),
    }
}

/// Human-readable report (pure, for tests).
pub fn render(r: &StatusReport) -> String {
    let now = r.generated_at;
    let mut o = String::new();
    let d = &r.daemon;
    let _ = writeln!(o, "Daemon");
    let _ = writeln!(
        o,
        "  version      {} (protocol {})",
        d.version, d.protocol_version
    );
    let _ = writeln!(
        o,
        "  started      {} (up {})",
        ts(d.started_at),
        duration_label(d.uptime_secs)
    );
    let _ = writeln!(o, "  pid          {}", d.pid);
    let _ = writeln!(o, "  socket       {}", d.socket);
    let _ = writeln!(
        o,
        "  config       {}",
        d.config_path.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(o, "  desktop id   {}", d.desktop_id);

    let _ = writeln!(o, "\nApprover");
    let a = &r.approver;
    let _ = writeln!(
        o,
        "  cli approver {}",
        if a.cli_enabled {
            "enabled"
        } else if cfg!(windows) {
            "disabled (default on Windows; only the sesa GUI approves)"
        } else {
            "disabled (only the sesa GUI approves)"
        }
    );
    if a.presence_off {
        let _ = writeln!(
            o,
            "  WARNING      presence check is OFF ([approver] cli_presence = \"off\"): any process of \
             this user can approve (test mode)"
        );
    }
    if let Some(w) = &a.hello_warning {
        let _ = writeln!(o, "  WARNING      {w}");
    }
    let g = &r.config;
    if g.pending > 0 {
        let _ = writeln!(
            o,
            "  WARNING      {} configuration change(s) held for confirmation ({}): `sesa config pending`",
            g.pending,
            g.pending_keys.join(", ")
        );
    }
    if g.accept_flag {
        let _ = writeln!(
            o,
            "  WARNING      sesad was started with --accept-config: the configuration file was accepted unchecked"
        );
    }
    let _ = writeln!(o, "  sessions     {}", a.sessions.len());
    for s in &a.sessions {
        let _ = writeln!(
            o,
            "    {} via {} (pid {}), until {}, idle until {}",
            s.tty,
            s.method.as_str(),
            s.pid,
            ts(s.expires_at),
            ts(s.idle_expires_at)
        );
    }

    let _ = writeln!(o, "\nAccounts");
    let mut rows = vec![vec![
        "ACCOUNT".into(),
        "SERVER".into(),
        "AUTH".into(),
        "STATE".into(),
        "LAST SYNC".into(),
        "NOTIFICATIONS".into(),
    ]];
    for a in &r.accounts {
        let state = match (&a.quick_unlock, a.status) {
            _ if a.session_expired => super::approver::SESSION_EXPIRED_LABEL.to_owned(),
            (Some(q), BackendStatus::Locked) if q.available => {
                format!("locked (quick unlock: {})", q.method.as_str())
            }
            _ => format!("{:?}", a.status).to_lowercase(),
        };
        rows.push(vec![
            clean(&a.account.to_string()),
            clean(&a.instance_url),
            clean(&a.auth),
            state,
            ago(a.last_sync, now),
            live_label(
                a.notifications,
                a.notifications_reason,
                a.next_retry_at,
                now,
            ),
        ]);
    }
    o.push_str(&indent(&table(&rows)));
    for a in r.accounts.iter().filter(|a| a.last_error.is_some()) {
        let _ = writeln!(
            o,
            "  last error ({}): {}",
            clean(&a.account.to_string()),
            clean(a.last_error.as_deref().unwrap_or(""))
        );
    }
    for a in &r.accounts {
        let g = &a.grant_store;
        if g.state == "unavailable" {
            let _ = writeln!(
                o,
                "  grant store ({}): signing key unavailable, grants are not served: {}",
                clean(&a.account.to_string()),
                clean(g.detail.as_deref().unwrap_or(""))
            );
        }
        if g.invalid > 0 {
            let _ = writeln!(
                o,
                "  grant store ({}): {} grant(s) with an invalid signature are not served",
                clean(&a.account.to_string()),
                g.invalid
            );
        }
        if g.unsigned > 0 {
            let _ = writeln!(
                o,
                "  grant store ({}): {} unsigned grant(s): review and adopt them with `sesa grants adopt`",
                clean(&a.account.to_string()),
                g.unsigned
            );
        }
        if g.pending_revocations > 0 {
            let _ = writeln!(
                o,
                "  grant store ({}): {} revocation(s) not yet written to the vault (kept locally only until then)",
                clean(&a.account.to_string()),
                g.pending_revocations
            );
        }
        if g.signer_removed > 0 {
            let _ = writeln!(
                o,
                "  grant store ({}): {} grant(s) of a removed signer account (`sesa grants purge-invalid`)",
                clean(&a.account.to_string()),
                g.signer_removed
            );
        }
        if g.unexpected_key_items > 0 {
            let _ = writeln!(
                o,
                "  grant store ({}): {} unexpected signing key item(s) in the vault are ignored; check who created them",
                clean(&a.account.to_string()),
                g.unexpected_key_items
            );
        }
    }
    for a in &r.accounts {
        if let Some(line) = recovered_line(a, now) {
            let _ = writeln!(o, "  {line}");
        }
    }

    for a in r
        .accounts
        .iter()
        .filter(|a| a.status == BackendStatus::Unlocked)
    {
        let mode = match a.sync_mode {
            sesa_client::SyncMode::Live => "live updates".to_owned(),
            sesa_client::SyncMode::Polling => format!(
                "live updates unavailable{}, polling every {}{}",
                match (a.notifications_reason, a.hub_error.as_deref()) {
                    (Some(NotificationsReason::NoHub), _) =>
                        ": server has no notification hub".to_owned(),
                    (_, Some(e)) => format!(" ({})", clean(e)),
                    _ => String::new(),
                },
                sesa_core::duration::format_secs(a.poll_interval_secs.unwrap_or(0)),
                a.next_retry_at
                    .map(|t| format!(", {}", next_attempt(t, now)))
                    .unwrap_or_default()
            ),
            sesa_client::SyncMode::Off => "no sync".to_owned(),
        };
        let _ = writeln!(
            o,
            "  sync ({}): {mode}; revision checked {}; {} full syncs, {} item refreshes, {} server errors, {} hub failures",
            clean(&a.account.to_string()),
            ago(a.last_revision_check, now),
            a.full_syncs,
            a.item_refreshes,
            a.server_errors,
            a.hub_failures
        );
    }

    if let Some(h) = &r.hub {
        let _ = writeln!(o, "\nHub (gateways, outbound tunnels)");
        o.push_str(&render_hub(h, now));
    }

    let _ = writeln!(o, "\nRelays (remote hosts)");
    if r.relays.is_empty() {
        let _ = writeln!(o, "  none paired");
    } else {
        let mut rows = vec![vec![
            "HOST".into(),
            "USER".into(),
            "TRUST".into(),
            "CONNECTED".into(),
            "LAST SEEN".into(),
        ]];
        for x in &r.relays {
            rows.push(vec![
                x.host.clone(),
                x.user.clone(),
                x.trust.clone(),
                if x.connected {
                    format!("yes ({} open)", x.open_connections)
                } else {
                    "no".into()
                },
                ago(x.last_seen, now),
            ]);
        }
        o.push_str(&indent(&table(&rows)));
    }

    let _ = writeln!(o, "\nActive agents");
    if r.agents.is_empty() {
        let _ = writeln!(
            o,
            "  none (no open connection, no access in the last 15 min)"
        );
    } else {
        let with_container = r.agents.iter().any(|a| a.container.is_some());
        let mut head: Vec<String> = ["AGENT", "OPEN", "LAST ACCESS", "LEASE", "GRANTS"]
            .map(String::from)
            .into();
        if with_container {
            head.push("CONTAINER".into());
        }
        let mut rows = vec![head];
        for a in &r.agents {
            let mut row = vec![
                clean(&a.name),
                a.open_connections.to_string(),
                ago(a.last_access, now),
                if a.lease_active {
                    format!("active until {}", ts(a.lease_expires_at))
                } else {
                    "expired".into()
                },
                a.active_grants.to_string(),
            ];
            if with_container {
                row.push(a.container.clone().unwrap_or_else(|| "-".into()));
            }
            rows.push(row);
        }
        o.push_str(&indent(&table(&rows)));
    }

    let c = &r.counters;
    let _ = writeln!(
        o,
        "\nCounters (last {}, since {})",
        c.window.as_str(),
        ts(c.since)
    );
    let dl = &c.deliveries;
    let _ = writeln!(
        o,
        "  deliveries   access {}, run {}, ssh signatures {}, vault api {}, credential helper {}, verify {}, sends {}, files {}",
        dl.access,
        dl.run,
        dl.ssh_sign,
        dl.vault_api,
        dl.credential_helper,
        dl.verify,
        dl.send,
        dl.files
    );
    let p = &c.problems;
    let _ = writeln!(
        o,
        "  problems     denied {}, timed out {}, errors {}, relay bypass rejected {}, mirror failed {}, rate limited {}",
        p.denied, p.timed_out, p.errors, p.relay_bypass_rejected, p.mirror_failed, p.rate_limited
    );

    let e = &r.endpoints;
    let _ = writeln!(o, "\nEndpoints");
    let _ = writeln!(
        o,
        "  ssh-agent    {} ({}), {} identities, {}",
        if e.ssh_agent.enabled {
            "enabled"
        } else {
            "disabled"
        },
        if e.ssh_agent.running {
            "running"
        } else {
            "not running"
        },
        e.ssh_agent.identities,
        e.ssh_agent.socket
    );
    let v = &e.vault_api;
    let _ = writeln!(
        o,
        "  vault api    {} ({}), {} active tokens, {}{}",
        if v.enabled { "enabled" } else { "disabled" },
        if v.running { "running" } else { "not running" },
        v.active_tokens,
        v.socket,
        v.tcp
            .as_deref()
            .map(|t| format!(", WARNING: tcp listener {t} (any local process can connect)"))
            .unwrap_or_default()
    );
    let _ = writeln!(
        o,
        "  credential helpers  {} docker entries, {} git entries",
        e.docker_entries, e.git_entries
    );
    let _ = writeln!(
        o,
        "  pending approvals {}, inbox {}",
        e.pending_approvals, e.inbox
    );
    o
}

/// Gateway table of a hub (`sesa status`, `sesa hub status`).
pub fn render_hub(h: &sesa_client::proto::HubReport, now: DateTime<Utc>) -> String {
    let mut o = String::new();
    if h.desktop {
        o.push_str("  mode: desktop with remote approvers (screen-lock locking stays)\n");
    }
    o.push_str(&render_hub_gateways(h, now));
    if let Some(sock) = &h.approver_socket {
        let _ = writeln!(o, "  approver socket: {sock}");
    }
    for a in &h.approvers {
        let _ = writeln!(
            o,
            "  approver {} ({}{}): {} connection(s), last seen {}",
            clean(&a.name),
            clean(&a.fingerprint),
            if a.can_unlock { ", may unlock" } else { "" },
            a.connections,
            ago(a.last_seen, now)
        );
    }
    if !h.notify.is_empty() {
        let _ = writeln!(o, "  notifications: {}", h.notify.join(", "));
    }
    o
}

fn render_hub_gateways(h: &sesa_client::proto::HubReport, now: DateTime<Utc>) -> String {
    if h.gateways.is_empty() {
        return "  no gateways (`sesa hub gateway add <name> --ssh <destination>`)\n".to_owned();
    }
    let mut rows = vec![vec![
        "GATEWAY".into(),
        "SSH".into(),
        "TUNNEL".into(),
        "LAST CONNECT".into(),
        "PAIRED".into(),
        "TRUST".into(),
        "RELAY SEEN".into(),
    ]];
    for g in &h.gateways {
        let tunnel = match g.state.as_str() {
            "backoff" => format!(
                "backoff (failures {}, retry {})",
                g.failures,
                g.next_retry.map_or_else(
                    || "soon".to_owned(),
                    |t| format!(
                        "in {}",
                        duration_label((t - now).num_seconds().max(0).unsigned_abs())
                    )
                )
            ),
            other => other.to_owned(),
        };
        rows.push(vec![
            g.name.clone(),
            g.ssh.clone(),
            tunnel,
            ago(g.last_connect, now),
            match (&g.relay_host, g.paired) {
                (Some(h), _) => format!("yes ({h})"),
                (None, true) => "yes".into(),
                (None, false) => "no".into(),
            },
            g.relay_trust.clone().unwrap_or_else(|| g.trust.clone()),
            ago(g.relay_last_seen, now),
        ]);
    }
    let mut o = indent(&table(&rows));
    for g in h.gateways.iter().filter(|g| g.last_error.is_some()) {
        let _ = writeln!(
            o,
            "  last error ({}): {}",
            clean(&g.name),
            clean(g.last_error.as_deref().unwrap_or(""))
        );
    }
    o
}

fn indent(t: &str) -> String {
    t.lines().fold(String::new(), |mut s, l| {
        let _ = writeln!(s, "  {l}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_client::proto::{
        AccountReport, AgentReport, CountersReport, DaemonReport, DeliveryCounts, EndpointsReport,
        ProblemCounts, RelayReport, SshEndpointReport, VaultEndpointReport,
    };
    use sesa_core::ids::AgentId;

    fn t(s: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + s, 0).unwrap()
    }

    fn fixture() -> StatusReport {
        StatusReport {
            approver: Default::default(),
            config: Default::default(),
            hub: None,
            generated_at: t(7200),
            daemon: DaemonReport {
                version: "0.0.1+x".into(),
                protocol_version: 2,
                pid: 42,
                started_at: t(0),
                uptime_secs: 7200,
                socket: "/run/user/1000/sesa/sesad.sock".into(),
                config_path: None,
                desktop_id: "desk-1".into(),
                hostname: None,
            },
            accounts: vec![AccountReport {
                session_expired: false,
                grant_store: Default::default(),
                account: "alice".into(),
                instance: "home".into(),
                instance_url: "https://vault.example.invalid".into(),
                auth: "password".into(),
                status: BackendStatus::Unlocked,
                quick_unlock: None,
                last_sync: Some(t(7200 - 300)),
                notifications: NotificationsState::Reconnecting,
                notifications_reason: None,
                next_retry_at: None,
                last_error: Some("websocket: connection refused".into()),
                unlock_methods: Vec::new(),
                last_revision_check: Some(t(7200 - 120)),
                sync_mode: sesa_client::SyncMode::Polling,
                full_syncs: 3,
                item_refreshes: 17,
                server_errors: 2,
                hub_failures: 4,
                hub_error: Some("websocket: HTTP error: 502 Bad Gateway".into()),
                poll_interval_secs: Some(300),
                recovered_error: None,
                recovered_at: None,
            }],
            relays: vec![RelayReport {
                id: AgentId::new(),
                host: "build-1".into(),
                user: "ci".into(),
                machine_id: "m".into(),
                trust: "shared".into(),
                connected: true,
                open_connections: 2,
                last_seen: Some(t(7190)),
                reported_desktop_id: None,
            }],
            agents: vec![AgentReport {
                id: AgentId::new(),
                name: "Claude Code".into(),
                open_connections: 1,
                last_access: None,
                lease_expires_at: t(9000),
                lease_active: true,
                active_grants: 3,
                relay_host: None,
                container: None,
            }],
            counters: CountersReport {
                window: StatusWindow::Day,
                since: t(0),
                deliveries: DeliveryCounts {
                    run: 5,
                    ..Default::default()
                },
                problems: ProblemCounts {
                    denied: 2,
                    ..Default::default()
                },
            },
            endpoints: EndpointsReport {
                ssh_agent: SshEndpointReport {
                    enabled: true,
                    running: true,
                    socket: "/run/user/1000/sesa/ssh-agent.sock".into(),
                    identities: 2,
                },
                vault_api: VaultEndpointReport {
                    enabled: true,
                    running: true,
                    socket: "/run/user/1000/sesa/vault.sock".into(),
                    tcp: Some("127.0.0.1:8200".into()),
                    active_tokens: 3,
                },
                docker_entries: 1,
                git_entries: 0,
                pending_approvals: 1,
                inbox: 4,
            },
        }
    }

    #[test]
    fn control_characters_in_errors_and_names_are_filtered() {
        let mut r = fixture();
        r.accounts[0].last_error = Some("boom\x1b]0;pwn\x07\nnext".into());
        r.accounts[0].recovered_error = Some("old\x1b[2J".into());
        let out = render(&r);
        assert!(!out.contains('\x1b') && !out.contains('\x07'), "{out:?}");
        assert!(out.contains("boom?]0;pwn??next"));
        let a = &mut r.accounts[0];
        a.last_error = None;
        a.recovered_at = Some(t(7000));
        let line = recovered_line(a, t(7300)).unwrap();
        assert!(line.contains("old?[2J") && !line.contains('\x1b'));
    }

    #[test]
    fn recovered_error_is_history_and_expires() {
        let mut r = fixture();
        let a = &mut r.accounts[0];
        a.last_error = None;
        a.recovered_error = Some("network error: websocket: Connection reset".into());
        a.recovered_at = Some(t(7000));
        let line = recovered_line(a, t(7300)).unwrap();
        assert!(line.contains("after (alice): network error: websocket: Connection reset"));
        assert!(recovered_line(a, t(7000 + 3601)).is_none());
        a.last_error = Some("again".into());
        assert!(recovered_line(a, t(7300)).is_none());
    }

    #[test]
    fn labels() {
        assert_eq!(duration_label(30), "30 s");
        assert_eq!(duration_label(3 * 3600 + 120), "3 h 2 min");
        assert_eq!(duration_label(90_000), "1 d 1 h");
        assert_eq!(ago(None, t(0)), "never");
        assert_eq!(ago(Some(t(0)), t(300)), "5 min ago");
    }

    #[test]
    fn verbose_output_has_all_sections() {
        let out = render(&fixture());
        for needle in [
            "Daemon",
            "version      0.0.1+x (protocol 2)",
            "up 2 h 0 min",
            "config       (none)",
            "Accounts",
            "https://vault.example.invalid",
            "5 min ago",
            "reconnecting",
            "last error (alice): websocket: connection refused",
            "Relays (remote hosts)",
            "build-1",
            "yes (2 open)",
            "shared",
            "Active agents",
            "Claude Code",
            "active until",
            "Counters (last 24h",
            "run 5",
            "denied 2",
            "Endpoints",
            "2 identities",
            "vault api    enabled (running), 3 active tokens",
            "WARNING: tcp listener 127.0.0.1:8200",
            "pending approvals 1, inbox 4",
        ] {
            assert!(out.contains(needle), "missing `{needle}` in:\n{out}");
        }
    }

    #[test]
    fn hub_section_shows_tunnels() {
        use sesa_client::proto::{HubGatewayReport, HubReport};
        let mut r = fixture();
        assert!(!render(&r).contains("Hub (gateways"));
        let g = |name: &str, state: &str| HubGatewayReport {
            name: name.into(),
            ssh: format!("sesa@{name}"),
            trust: "shared".into(),
            state: state.into(),
            since: None,
            last_connect: Some(t(7200 - 60)),
            last_error: None,
            failures: 0,
            next_retry: None,
            paired: false,
            relay_host: None,
            relay_trust: None,
            relay_last_seen: None,
        };
        let mut down = g("runner-2", "backoff");
        down.failures = 3;
        down.next_retry = Some(t(7200 + 8));
        down.last_error = Some("Permission denied (publickey).".into());
        let mut up = g("runner-1", "up");
        up.paired = true;
        up.relay_host = Some("ci-1".into());
        r.hub = Some(HubReport {
            desktop: true,
            gateways: vec![up, down],
            approvers: vec![sesa_client::proto::HubApproverReport {
                name: "laptop".into(),
                fingerprint: "SHA256:abc".into(),
                can_unlock: true,
                connections: 2,
                last_seen: None,
            }],
            approver_socket: Some("/run/sesa-approvers/approver.sock".into()),
            notify: vec!["ntfy".into()],
        });
        let out = render(&r);
        for needle in [
            "Hub (gateways, outbound tunnels)",
            "mode: desktop with remote approvers",
            "runner-1",
            "sesa@runner-1",
            "up ",
            "yes (ci-1)",
            "backoff (failures 3, retry in 8 s)",
            "last error (runner-2): Permission denied (publickey).",
            "approver laptop (SHA256:abc, may unlock): 2 connection(s)",
            "notifications: ntfy",
        ] {
            assert!(out.contains(needle), "missing `{needle}` in:\n{out}");
        }
        r.hub = Some(HubReport::default());
        assert!(render(&r).contains("no gateways"));
    }

    #[test]
    fn empty_sections_say_so() {
        let mut r = fixture();
        r.relays.clear();
        r.agents.clear();
        let out = render(&r);
        assert!(out.contains("none paired"));
        assert!(out.contains("none (no open connection"));
    }

    #[test]
    fn live_updates_say_why_and_when() {
        use NotificationsReason as Reason;
        use NotificationsState as State;
        let now = Utc::now();
        let due = |s| Some(now + chrono::Duration::seconds(s));
        let label = |state, reason, next| live_label(state, reason, next, now);
        assert_eq!(label(State::Connected, None, None), "connected");
        assert_eq!(label(State::Off, Some(Reason::Locked), None), "off: locked");
        assert_eq!(
            label(State::Off, Some(Reason::SessionExpired), None),
            "off: session expired"
        );
        assert_eq!(
            label(State::Reconnecting, None, due(179)),
            "reconnecting, next attempt in 3 min"
        );
        assert_eq!(
            label(State::Reconnecting, Some(Reason::NoHub), due(3600)),
            "unavailable: server has no notification hub, next attempt in 1 h 0 min"
        );
    }

    #[test]
    fn sync_line_explains_polling() {
        let out = render(&fixture());
        assert!(out.contains("live updates unavailable (websocket: HTTP error: 502 Bad Gateway), polling every 5m"), "{out}");
        assert!(out.contains("3 full syncs, 17 item refreshes, 2 server errors, 4 hub failures"));
    }

    #[test]
    fn json_field_names_are_stable() {
        let v = serde_json::to_value(fixture()).unwrap();
        for k in [
            "generated_at",
            "daemon",
            "accounts",
            "relays",
            "agents",
            "counters",
            "endpoints",
        ] {
            assert!(v.get(k).is_some(), "missing {k}");
        }
        assert_eq!(v["counters"]["window"], "24h");
        assert_eq!(v["counters"]["deliveries"]["run"], 5);
        assert_eq!(v["counters"]["problems"]["denied"], 2);
        assert_eq!(v["accounts"][0]["notifications"], "reconnecting");
        assert_eq!(v["accounts"][0]["sync_mode"], "polling");
        assert_eq!(v["accounts"][0]["full_syncs"], 3);
        assert_eq!(v["accounts"][0]["hub_failures"], 4);
        assert_eq!(v["endpoints"]["ssh_agent"]["identities"], 2);
    }
}

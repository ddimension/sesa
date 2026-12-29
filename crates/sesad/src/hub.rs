//! Hub mode (ADR 0027): a headless daemon that opens the connections to its gateways itself.
//!
//! For every `[[hub.gateway]]` the daemon supervises one outbound
//! `ssh -N -T -o ExitOnForwardFailure=yes ... -R <gateway>/upstream-%C.sock:<hub socket> <dest>`.
//! The gateway runs an unchanged `sesad --relay` that sees the forward as the "upstream"
//! daemon; the hub needs no inbound port. Tunnels restart with an exponential back-off,
//! follow the configuration (added, changed or removed gateways at reload) and stop with the
//! daemon. The `ssh` command line is an argument vector built by [`sesa_core::hub`].

use sesa_platform::stdio::{self, Streams};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use sesa_core::config::HubGateway;
use sesa_core::hub::{self as core_hub, HubPaths};
use sesa_core::ids::AgentId;
use sesa_core::model::{AuditKind, RelayTrust};
use sesa_ipc::proto::{HubGatewayReport, HubReport};
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::Inner;

/// Timing and program of the supervision (tests use short times and a fake `ssh`).
#[derive(Debug, Clone)]
pub struct HubTunables {
    /// The ssh client (`PATH` lookup unless it contains a `/`).
    pub ssh_program: OsString,
    /// First reconnect delay.
    pub backoff_min: Duration,
    /// Longest reconnect delay.
    pub backoff_max: Duration,
    /// A tunnel counts as up when its ssh process still runs this long after the start
    /// (`ExitOnForwardFailure=yes` ends it right after authentication if the forward fails).
    pub up_grace: Duration,
    /// A tunnel that stayed up at least this long starts the back-off from the beginning.
    pub stable_after: Duration,
    /// How often a remote approver connection checks that its enrollment still exists.
    pub enrollment_check: Duration,
    /// Approval events within this window become one notification (ADR 0028).
    pub notify_window: Duration,
    /// Shortest time between two notifications.
    pub notify_min_interval: Duration,
}

impl Default for HubTunables {
    fn default() -> Self {
        Self {
            ssh_program: "ssh".into(),
            backoff_min: core_hub::BACKOFF_MIN,
            backoff_max: core_hub::BACKOFF_MAX,
            up_grace: Duration::from_secs(5),
            stable_after: Duration::from_secs(60),
            enrollment_check: Duration::from_secs(2),
            notify_window: Duration::from_secs(5),
            notify_min_interval: Duration::from_secs(30),
        }
    }
}

/// State of one tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    /// ssh started, not yet up.
    Connecting,
    /// Running past the grace time.
    Up,
    /// Waiting to reconnect.
    Backoff,
}

impl TunnelState {
    /// Name in reports.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Up => "up",
            Self::Backoff => "backoff",
        }
    }
}

/// Observable state of a tunnel.
#[derive(Debug, Clone)]
struct Status {
    /// Current state.
    state: TunnelState,
    /// When the state began.
    since: DateTime<Utc>,
    /// Last time it came up.
    last_connect: Option<DateTime<Utc>>,
    /// Last failure.
    last_error: Option<String>,
    /// Consecutive failures.
    failures: u32,
    /// Time of the next attempt.
    next_retry: Option<DateTime<Utc>>,
    /// Process id of the running ssh (the peer of the connections it forwards).
    pid: Option<u32>,
}

impl Status {
    /// Initial connecting state.
    fn new() -> Self {
        Self {
            state: TunnelState::Connecting,
            since: Utc::now(),
            last_connect: None,
            last_error: None,
            failures: 0,
            next_retry: None,
            pid: None,
        }
    }

    /// Changes state and stamps the time.
    fn set(&mut self, state: TunnelState) {
        self.state = state;
        self.since = Utc::now();
    }
}

/// A supervised gateway tunnel.
struct Tunnel {
    /// Its configuration.
    cfg: HubGateway,
    /// Shared with the task.
    status: Arc<Mutex<Status>>,
    /// Ends ssh to reconnect at once.
    restart: Arc<Notify>,
    /// Supervision task.
    task: JoinHandle<()>,
}

/// Records audit events of the task.
type AuditSink = Arc<dyn Fn(AuditKind, String) + Send + Sync>;

/// Everything a supervision task needs, independent of the daemon.
struct Env {
    /// Timing and program.
    tunables: HubTunables,
    /// Files below `<state>/hub`.
    paths: HubPaths,
    /// Hub socket that is forwarded.
    socket: PathBuf,
    /// Audit callback.
    audit: AuditSink,
}

/// Hub state of the daemon.
pub struct HubState {
    /// Timing and program.
    pub(crate) tunables: HubTunables,
    /// Tunnels by gateway name.
    tunnels: Mutex<HashMap<String, Tunnel>>,
    /// Gateway name -> paired relay (persisted in `<state>/hub/gateways.json`).
    pairings: Mutex<BTreeMap<String, AgentId>>,
    /// The daemon runs as a hub (`sesad --hub`), whatever the configuration says.
    pub(crate) flag: bool,
    /// Connected remote approvers (ADR 0028).
    pub(crate) live: crate::remote_approver::Live,
    /// The open approver socket.
    pub(crate) approver_socket: Mutex<Option<crate::remote_approver::SocketState>>,
    /// The notification task.
    pub(crate) notifier: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for HubState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubState").field("flag", &self.flag).finish_non_exhaustive()
    }
}

/// Locks despite poisoning.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Last non-empty line of ssh's stderr, without control characters, at most 200 characters.
fn clean_line(text: &str) -> Option<String> {
    let l = text
        .lines()
        .rev()
        .map(|l| l.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|l| l.trim().to_owned())
        .find(|l| !l.is_empty())?;
    Some(l.chars().take(200).collect())
}

/// Writes mode 0600 via a temporary file.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = crate::os::private_options().create(true).write(true).truncate(true).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

impl HubState {
    /// Loads persisted pairings.
    #[must_use]
    pub fn new(tunables: HubTunables, flag: bool, state_dir: &Path) -> Self {
        let paths = HubPaths::new(state_dir);
        let pairings: BTreeMap<String, AgentId> = std::fs::read_to_string(paths.pairings())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            tunables,
            tunnels: Mutex::new(HashMap::new()),
            pairings: Mutex::new(pairings),
            flag,
            live: crate::remote_approver::Live::default(),
            approver_socket: Mutex::new(None),
            notifier: Mutex::new(None),
        }
    }

    /// Persists pairings.
    fn save_pairings(&self, paths: &HubPaths) {
        let text = serde_json::to_string_pretty(&*lock(&self.pairings)).unwrap_or_default();
        if let Err(e) = write_private(&paths.pairings(), text.as_bytes()) {
            tracing::warn!("cannot save {}: {e}", paths.pairings().display());
        }
    }

    /// Stops every tunnel (daemon shutdown).
    pub fn stop(&self) {
        for (_, t) in lock(&self.tunnels).drain() {
            t.task.abort();
        }
        if let Some(s) = lock(&self.approver_socket).take() {
            s.stop();
        }
        if let Some(t) = lock(&self.notifier).take() {
            t.abort();
        }
    }

    /// Gateway whose running ssh process is `pid`: the peer of a connection that the tunnel
    /// forwards (the daemon sees the ssh client of the hub, not the relay).
    pub(crate) fn gateway_of_pid(&self, pid: u32) -> Option<HubGateway> {
        lock(&self.tunnels)
            .values()
            .find(|t| lock(&t.status).pid == Some(pid))
            .map(|t| t.cfg.clone())
    }

    /// Trust level configured for pairings through the tunnel with ssh process `pid`.
    pub(crate) fn trust_for_pid(&self, pid: u32) -> Option<RelayTrust> {
        self.gateway_of_pid(pid).map(|g| g.trust)
    }

    /// Remembers that the relay `relay` belongs to the gateway whose ssh process is `pid`.
    pub(crate) fn note_relay(&self, state_dir: &Path, pid: u32, relay: AgentId) -> Option<String> {
        let gw = self.gateway_of_pid(pid)?;
        let changed = lock(&self.pairings).insert(gw.name.clone(), relay) != Some(relay);
        if changed {
            self.save_pairings(&HubPaths::new(state_dir));
        }
        Some(gw.name)
    }

    /// Ends the ssh process of a tunnel so that it reconnects at once.
    pub fn restart(&self, name: &str) -> bool {
        match lock(&self.tunnels).get(name) {
            Some(t) => {
                t.restart.notify_one();
                true
            }
            None => false,
        }
    }

    /// Current state of a gateway's tunnel: `(state name, last error)`.
    pub fn tunnel_state(&self, name: &str) -> Option<(String, Option<String>)> {
        let m = lock(&self.tunnels);
        let s = lock(&m.get(name)?.status).clone();
        Some((s.state.as_str().to_owned(), s.last_error))
    }
}

impl Inner {
    /// Starts, restarts or stops the tunnels according to the configuration.
    pub(crate) fn hub_reconcile(self: &Arc<Self>) {
        self.approver_socket_reconcile();
        self.notifier_reconcile();
        let cfg = self.cfg();
        let want = cfg.hub_gateways();
        let hub = &self.hub;
        let paths = HubPaths::new(&self.state_dir);
        let sink: AuditSink = {
            let w = Arc::downgrade(self);
            Arc::new(move |kind, detail| {
                if let Some(i) = w.upgrade() {
                    let mut ev = i.ev(kind);
                    ev.detail = Some(detail);
                    i.audit.record(ev);
                }
            })
        };
        let mut tunnels = lock(&hub.tunnels);
        if want.is_empty() && tunnels.is_empty() {
            return;
        }
        if cfg!(windows) {
            // ssh cannot forward to a named pipe (ADR 0040 point 9) and the hub side is Linux.
            tracing::error!(
                "hub mode: outbound tunnels are not available on Windows (run the hub on Linux)"
            );
            return;
        }
        let mut forget = Vec::new();
        tunnels.retain(|name, t| {
            if want.iter().any(|g| g.name == *name && *g == t.cfg) {
                return true;
            }
            t.task.abort();
            let st = lock(&t.status).clone();
            if st.state == TunnelState::Up {
                sink(
                    AuditKind::HubTunnelDown,
                    format!("gateway={name} reason=removed or changed in the configuration"),
                );
            }
            tracing::info!(gateway = %name, "hub tunnel stopped (configuration)");
            forget.push(name.clone());
            false
        });
        if !forget.is_empty() {
            let mut p = lock(&hub.pairings);
            for n in &forget {
                p.remove(n);
            }
            drop(p);
            hub.save_pairings(&paths);
        }
        if want.iter().all(|g| tunnels.contains_key(&g.name)) {
            return;
        }
        if let Err(e) = prepare_dir(&paths) {
            tracing::error!("hub: cannot prepare {}: {e}", paths.dir.display());
            return;
        }
        let env = Arc::new(Env {
            tunables: hub.tunables.clone(),
            paths,
            socket: self.daemon_socket.clone(),
            audit: sink,
        });
        for g in want {
            if tunnels.contains_key(&g.name) {
                continue;
            }
            let status = Arc::new(Mutex::new(Status::new()));
            let restart = Arc::new(Notify::new());
            let task =
                tokio::spawn(supervise(g.clone(), env.clone(), status.clone(), restart.clone()));
            tracing::info!(gateway = %g.name, ssh = %g.ssh, "hub tunnel started");
            tunnels.insert(g.name.clone(), Tunnel { cfg: g.clone(), status, restart, task });
        }
    }

    /// The hub section of the status report; `None` on a daemon that is not a hub.
    pub(crate) fn hub_report(&self) -> Option<HubReport> {
        let cfg = self.cfg();
        if !self.hub.flag && !cfg.is_hub() {
            return None;
        }
        let tunnels = lock(&self.hub.tunnels);
        let pairings = lock(&self.hub.pairings).clone();
        let gateways = cfg
            .hub_gateways()
            .iter()
            .map(|g| {
                let st = tunnels.get(&g.name).map(|t| lock(&t.status).clone());
                let relay =
                    pairings.get(&g.name).and_then(|id| self.relay_record(*id).map(|a| (*id, a)));
                HubGatewayReport {
                    name: g.name.clone(),
                    ssh: g.ssh.clone(),
                    trust: g.trust.as_str().to_owned(),
                    state: st.as_ref().map_or("stopped", |s| s.state.as_str()).to_owned(),
                    since: st.as_ref().map(|s| s.since),
                    last_connect: st.as_ref().and_then(|s| s.last_connect),
                    last_error: st.as_ref().and_then(|s| s.last_error.clone()),
                    failures: st.as_ref().map_or(0, |s| s.failures),
                    next_retry: st.as_ref().and_then(|s| s.next_retry),
                    paired: relay.is_some(),
                    relay_host: relay
                        .as_ref()
                        .and_then(|(_, a)| a.relay.as_ref().map(|r| r.host.clone())),
                    relay_trust: relay.as_ref().and_then(|(_, a)| {
                        a.relay
                            .as_ref()
                            .map(|r| r.trust.map_or("legacy", RelayTrust::as_str).to_owned())
                    }),
                    relay_last_seen: relay
                        .as_ref()
                        .and_then(|(id, _)| self.activity.relay(*id).last_seen),
                }
            })
            .collect();
        let approvers = cfg
            .hub_approvers()
            .iter()
            .map(|a| {
                let (connections, last_seen) = self.hub.live.get(&a.name);
                sesa_ipc::proto::HubApproverReport {
                    name: a.name.clone(),
                    fingerprint: core_hub::parse_ssh_ed25519(&a.pubkey)
                        .map_or_default(|k| core_hub::ed25519_fingerprint(&k)),
                    can_unlock: a.can_unlock,
                    connections,
                    last_seen,
                }
            })
            .collect();
        let notify = cfg.hub_notify().map_or_else(Vec::new, |n| {
            let mut v = Vec::new();
            if n.ntfy_url.is_some() {
                v.push("ntfy".to_owned());
            }
            if n.webhook_url.is_some() {
                v.push("webhook".to_owned());
            }
            v
        });
        Some(HubReport {
            desktop: self.gui.has_launcher(),
            gateways,
            approvers,
            approver_socket: self.approver_socket_open().map(|p| p.display().to_string()),
            notify,
        })
    }
}

/// Creates `<state>/hub` (0700) and writes the managed ssh configuration.
fn prepare_dir(paths: &HubPaths) -> std::io::Result<()> {
    std::fs::create_dir_all(&paths.dir)?;
    sesa_platform::fs::set_private(&paths.dir)?;
    let want = core_hub::ssh_config_text();
    if std::fs::read_to_string(paths.ssh_config()).ok().as_deref() != Some(want.as_str()) {
        write_private(&paths.ssh_config(), want.as_bytes())?;
    }
    Ok(())
}

/// How one ssh run ended.
enum Exit {
    /// ssh exited.
    Status(std::io::Result<std::process::ExitStatus>),
    /// A restart was requested.
    Restart,
}

/// The supervision loop of one gateway.
#[expect(clippy::too_many_lines, reason = "one supervision state machine")]
async fn supervise(
    gw: HubGateway,
    env: Arc<Env>,
    status: Arc<Mutex<Status>>,
    restart: Arc<Notify>,
) {
    let t = &env.tunables;
    let mut failures = 0u32;
    let detail = |extra: &str| format!("gateway={} ssh={} {extra}", gw.name, gw.ssh);
    loop {
        {
            let mut s = lock(&status);
            s.set(TunnelState::Connecting);
            s.next_retry = None;
            s.pid = None;
        }
        let started = Instant::now();
        let mut up = false;
        let mut error: Option<String>;
        let mut restarted = false;
        let args =
            core_hub::tunnel_args(&gw, &env.paths, &env.socket, env.paths.identity().exists());
        match args {
            Err(e) => error = Some(clean_line(&e).unwrap_or_default()),
            Ok(args) => {
                let mut cmd = tokio::process::Command::new(&t.ssh_program);
                cmd.args(&args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .kill_on_drop(true);
                // stderr is piped (Windows: overlapped, as ssh needs it)
                let errors = Streams { stdin: false, stdout: false, stderr: true };
                let spawned = match stdio::prepare(&mut cmd, errors, true).await {
                    Ok(prepared) => cmd.spawn().map(|mut child| {
                        let pipes = prepared.attach(&mut cmd, &mut child);
                        (child, pipes.stderr)
                    }),
                    Err(e) => Err(e),
                };
                match spawned {
                    Err(e) => {
                        error =
                            Some(format!("cannot start {}: {e}", t.ssh_program.to_string_lossy()));
                    }
                    Ok((mut child, stderr)) => {
                        lock(&status).pid = child.id();
                        let tail = Arc::new(Mutex::new(String::new()));
                        let reader = stderr.map(|mut er| {
                            let tail = tail.clone();
                            tokio::spawn(async move {
                                let mut buf = [0u8; 2048];
                                while let Ok(n) = er.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut t = lock(&tail);
                                    t.push_str(&String::from_utf8_lossy(&buf[..n]));
                                    if t.len() > 4096 {
                                        let cut = t.len() - 2048;
                                        let at = (cut..t.len())
                                            .find(|i| t.is_char_boundary(*i))
                                            .unwrap_or(t.len());
                                        t.drain(..at);
                                    }
                                }
                            })
                        });
                        let grace = tokio::time::sleep(t.up_grace);
                        tokio::pin!(grace);
                        let exit = loop {
                            tokio::select! {
                                r = child.wait() => break Exit::Status(r),
                                () = &mut grace, if !up => {
                                    up = true;
                                    {
                                        let mut s = lock(&status);
                                        s.set(TunnelState::Up);
                                        s.last_connect = Some(Utc::now());
                                        s.last_error = None;
                                    }
                                    (env.audit)(AuditKind::HubTunnelUp, detail(""));
                                    tracing::info!(gateway = %gw.name, "hub tunnel up");
                                }
                                () = restart.notified() => {
                                    let _ = child.kill().await;
                                    break Exit::Restart;
                                }
                            }
                        };
                        if let Some(r) = reader {
                            let _ = tokio::time::timeout(Duration::from_millis(300), r).await;
                        }
                        error = clean_line(&lock(&tail));
                        match exit {
                            Exit::Restart => restarted = true,
                            Exit::Status(Ok(s)) => {
                                if error.is_none() {
                                    error = Some(format!("ssh exited: {s}"));
                                }
                            }
                            Exit::Status(Err(e)) => {
                                error = Some(format!("waiting for ssh failed: {e}"));
                            }
                        }
                    }
                }
            }
        }
        lock(&status).pid = None;
        let uptime = started.elapsed();
        if restarted {
            if up {
                (env.audit)(AuditKind::HubTunnelDown, detail("reason=restart requested"));
            }
            failures = 0;
            let mut s = lock(&status);
            s.failures = 0;
            continue;
        }
        let msg = error.clone().unwrap_or_default();
        if up {
            (env.audit)(
                AuditKind::HubTunnelDown,
                detail(&format!("up_secs={} error={msg}", uptime.as_secs())),
            );
            if uptime >= t.stable_after {
                failures = 0;
            }
        } else {
            (env.audit)(AuditKind::HubTunnelFailed, detail(&format!("error={msg}")));
        }
        let delay = core_hub::backoff_delay(
            failures,
            t.backoff_min,
            t.backoff_max,
            rand::random_range(-0.2..=0.2),
        );
        failures = failures.saturating_add(1);
        {
            let mut s = lock(&status);
            s.last_error = error;
            s.failures = failures;
            s.set(TunnelState::Backoff);
            s.next_retry = chrono::Duration::from_std(delay).ok().map(|d| Utc::now() + d);
        }
        tracing::warn!(gateway = %gw.name, retry_in_secs = delay.as_secs(), "hub tunnel down: {msg}");
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = restart.notified() => {
                failures = 0;
                lock(&status).failures = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_line_is_the_last_clean_line() {
        assert_eq!(
            clean_line("warning\nPermission denied (publickey).\n\n").as_deref(),
            Some("Permission denied (publickey).")
        );
        assert_eq!(clean_line("\n\n"), None);
        assert_eq!(clean_line("a\u{1b}[31mb\n").as_deref(), Some("a[31mb"));
        assert_eq!(clean_line(&"x".repeat(500)).unwrap().len(), 200);
    }
}

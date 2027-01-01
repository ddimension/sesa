//! The daemon's end of the stdio links (ADR 0040 point 9): an `ssh` child that runs
//! `sesa link-stdio` on a Linux host, with the [`sesa_ipc::mux`] protocol over its stdin and
//! stdout. Attached hubs use it instead of `LocalForward` ([`crate::hublink`]), `sesa remote`
//! hosts instead of `RemoteForward` (the second half of this module).
//!
//! A channel a remote host opens becomes a connection of the daemon's own handler with exactly
//! the trust of a connection forwarded by an ssh client: only a signed relay hello (or the
//! relay pairing) is accepted on it.

use sesa_platform::stdio::{self, Streams};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sesa_core::config::LinkMode;
use sesa_core::model::AuditKind;
use sesa_ipc::mux::{self, Acceptor, Io, Limits, Role};
use sesa_ipc::peer::PeerCred;
use sesa_ipc::proto::{ErrorCode, RemoteLinkInfo, Request, Response};
use tokio::io::AsyncReadExt;
use tokio::process::Child;
use tokio::task::JoinHandle;

use crate::consent::Consent;
use crate::presence::Class;
use crate::transport::{Conn, SockKind};
use crate::{Inner, bad, err, internal};

/// How long ssh may take to log in and `sesa link-stdio` to answer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(40);
/// Longest socket path on the host (`sun_path`).
const MAX_SOCKET_PATH: usize = 107;
/// File of the `sesa remote` links in the state directory.
pub const REMOTE_LINKS_FILE: &str = "remote-links.json";

/// True if `s` can be an argument of the remote command: ssh hands it to the login shell, so
/// only characters no shell interprets.
pub fn safe_remote_arg(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+@%:".contains(c))
        && !s.starts_with('-')
}

/// The ssh client to run. Windows: only the OpenSSH that ships with the system (ADR 0040
/// point 8), found through the system itself (not `%SystemRoot%`, not `PATH`: a planted
/// `ssh.exe` would sit between the desktop and its hub). Elsewhere `program` as it is.
#[cfg_attr(not(windows), expect(clippy::unnecessary_wraps, reason = "only Windows can fail here"))]
pub fn ssh_binary(program: &OsStr) -> Result<OsString, String> {
    #[cfg(windows)]
    if program == "ssh" {
        let dir = sesa_platform::windows::system_directory()
            .map_err(|e| format!("cannot find the system directory: {e}"))?
            .join("OpenSSH");
        let exe = dir.join("ssh.exe");
        for p in [&dir, &exe] {
            sesa_platform::windows::check_system_owned(p).map_err(|e| {
                format!(
                    "`{}` {e}: sesa runs only the OpenSSH of Windows (feature \"OpenSSH Client\")",
                    p.display()
                )
            })?;
        }
        return Ok(exe.into());
    }
    Ok(program.to_owned())
}

/// The command that runs `remote` on `destination` with the link on stdin and stdout.
fn link_command(
    program: &OsStr,
    ssh_config: Option<&Path>,
    destination: &str,
    remote: &[String],
) -> Result<tokio::process::Command, String> {
    let mut c = tokio::process::Command::new(ssh_binary(program)?);
    if let Some(f) = ssh_config {
        c.arg("-F").arg(f);
    }
    c.arg("-T");
    for o in [
        "BatchMode=yes",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "RequestTTY=no",
        // Like the forward links: never a client of a shared master.
        "ControlPath=none",
        "ControlMaster=no",
        "ControlPersist=no",
        // Nothing but this command: no forwards of the ssh configuration, and no agent for a
        // session that stays open.
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
    ] {
        c.args(["-o", o]);
    }
    c.arg("--").arg(destination).args(remote);
    c.kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(c)
}

/// Why a link did not come up.
pub struct StartError {
    /// The host has no `sesa link-stdio`.
    pub update: bool,
    /// Failure text.
    pub message: String,
}

/// A running link: the ssh process and the protocol on top of it.
pub struct StdioSsh {
    /// The ssh process.
    child: Child,
    /// Collected standard error of ssh.
    err: Arc<Mutex<String>>,
    /// Task reading standard error.
    reader: Option<JoinHandle<()>>,
    /// When the process was started.
    started: Instant,
    /// Multiplexer over the process's pipes.
    pub link: mux::Link,
}

impl StdioSsh {
    /// What ssh printed so far.
    pub(crate) fn stderr(&self) -> String {
        self.err.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Ends the process (if it still runs) and describes why the link is over.
    pub(crate) async fn reap(mut self) -> String {
        let why =
            if self.link.is_alive() { None } else { Some(self.link.closed().await.to_string()) };
        let status =
            if let Ok(s) = tokio::time::timeout(Duration::from_secs(1), self.child.wait()).await {
                s.ok()
            } else {
                let _ = self.child.kill().await;
                self.child.wait().await.ok()
            };
        if let Some(r) = self.reader.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), r).await;
        }
        let ssh = crate::hublink::quick_exit_text(status, &self.stderr(), self.started.elapsed());
        match why {
            Some(w) => format!("{w}; {ssh}"),
            None => ssh,
        }
    }
}

/// Explains a failed start from what ssh said.
fn start_error(host: &str, code: Option<i32>, stderr: &str, mux: &str, exit: &str) -> StartError {
    if stderr.contains("link-stdio")
        && (stderr.contains("unrecognized subcommand") || stderr.contains("unexpected argument"))
    {
        return StartError {
            update: true,
            message: format!("update sesa on {host}: its version has no `sesa link-stdio`"),
        };
    }
    if code == Some(127) {
        return StartError {
            update: true,
            message: format!(
                "update sesa on {host}: no `sesa` was found there (a non-interactive ssh login must find it): {exit}"
            ),
        };
    }
    StartError { update: false, message: format!("{mux}; {exit}") }
}

/// Runs `remote` (`sesa link-stdio ...`) on `destination` and performs the handshake.
pub async fn start(
    program: &OsStr,
    ssh_config: Option<&Path>,
    destination: &str,
    remote: &[String],
    expect: Role,
    acceptor: impl FnOnce(u32) -> Option<Acceptor>,
) -> Result<StdioSsh, StartError> {
    let failed = |message: String| StartError { update: false, message };
    let mut command = link_command(program, ssh_config, destination, remote).map_err(failed)?;
    let cannot_start = |e: std::io::Error| failed(format!("cannot start ssh: {e}"));
    let all = Streams { stdin: true, stdout: true, stderr: true };
    let prepared = stdio::prepare(&mut command, all, true).await.map_err(cannot_start)?;
    let mut child = sesa_platform::process::spawning(|| command.spawn()).map_err(cannot_start)?;
    let pipes = prepared.attach(&mut command, &mut child);
    let started = Instant::now();
    let err = Arc::new(Mutex::new(String::new()));
    let reader = pipes.stderr.map(|e| crate::hublink::collect_stderr(e, err.clone()));
    let (Some(mut stdin), Some(mut stdout)) = (pipes.stdin, pipes.stdout) else {
        return Err(failed("ssh has no stdin or stdout".into()));
    };
    let hello =
        mux::handshake(&mut stdout, &mut stdin, Role::Daemon, expect, HANDSHAKE_TIMEOUT).await;
    if let Err(e) = hello {
        drop(stdin);
        // stdout may still hold output; drain it so that ssh can end
        let _drain = tokio::spawn(async move {
            let mut b = [0u8; 4096];
            while stdout.read(&mut b).await.is_ok_and(|n| n > 0) {}
        });
        let status = if let Ok(s) = tokio::time::timeout(Duration::from_secs(3), child.wait()).await
        {
            s.ok()
        } else {
            let _ = child.kill().await;
            child.wait().await.ok()
        };
        if let Some(r) = reader {
            let _ = tokio::time::timeout(Duration::from_millis(500), r).await;
        }
        let text = err.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let exit = crate::hublink::quick_exit_text(status, &text, started.elapsed());
        return Err(start_error(
            destination,
            status.and_then(|s| s.code()),
            &text,
            &e.to_string(),
            &exit,
        ));
    }
    let pid = child.id().unwrap_or(0);
    let link = mux::Link::start(stdout, stdin, acceptor(pid), Limits::default());
    Ok(StdioSsh { child, err, reader, started, link })
}

// ---------------------------------------------------------------------------------------------
// Links to `sesa remote` hosts

/// One link (the record on disk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRec {
    /// Name of the link.
    name: String,
    /// ssh destination.
    host: String,
    /// ssh configuration file to use instead of the default.
    #[serde(default)]
    ssh_config: Option<String>,
    /// Directory of the `sesa` binary on the remote host.
    bin_dir: String,
    /// Directory of the forwarded sockets on the remote host.
    forward_dir: String,
}

/// Contents of the remote links file.
#[derive(Debug, Default, Serialize, Deserialize)]
struct RemoteRecords {
    /// All configured links.
    #[serde(default)]
    links: Vec<RemoteRec>,
}

/// Connection state of a remote link.
#[derive(Debug, Clone)]
struct RemoteState {
    /// `connecting`, `attached` and so on.
    state: &'static str,
    /// When the state began.
    since: DateTime<Utc>,
    /// Last failure.
    last_error: Option<String>,
}

/// A supervised link to a `sesa remote` host.
pub struct RemoteLink {
    /// The configured record.
    rec: RemoteRec,
    /// Socket path on the remote host.
    socket: String,
    /// State reported in the status.
    state: Mutex<RemoteState>,
    /// The supervising task.
    task: Mutex<Option<JoinHandle<()>>>,
}

impl RemoteLink {
    /// Sets the state and last error; the start time changes only with the state.
    fn set(&self, state: &'static str, error: Option<String>) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.state != state {
            s.since = Utc::now();
        }
        s.state = state;
        s.last_error = error;
    }

    /// The link as reported to clients.
    fn info(&self) -> RemoteLinkInfo {
        let s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        RemoteLinkInfo {
            name: self.rec.name.clone(),
            host: self.rec.host.clone(),
            state: s.state.to_owned(),
            socket: self.socket.clone(),
            last_error: s.last_error,
            since: Some(s.since),
        }
    }

    /// Aborts the supervising task.
    pub(crate) fn stop(&self) {
        if let Some(t) = self.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            t.abort();
        }
    }
}

/// A name or host as ssh takes it on its command line.
fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c))
}

/// The ssh configuration files the daemon accepts for a remote link: the user's own file and the
/// one sesa manages. Any other path could name a `ProxyCommand` of the caller's choosing, run by
/// the daemon on every start. Compared as written (no symlink resolution: what was checked is what
/// ssh opens).
fn allowed_ssh_config(file: &str, home: Option<&Path>) -> bool {
    let Some(home) = home else { return false };
    let ssh = home.join(".ssh");
    [ssh.join("config"), ssh.join("config.d").join("sesa")]
        .iter()
        .any(|a| sesa_platform::fs::path_eq(Path::new(file), a))
}

/// Home directory from the environment, only if absolute.
fn home_dir() -> Option<std::path::PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(std::path::PathBuf::from).filter(|p| p.is_absolute())
}

/// What is wrong with a record (from a request or from the file).
fn check_record(r: &RemoteRec, desktop_id: &str) -> Result<(), String> {
    if !valid_token(&r.name) || !valid_token(&r.host) {
        return Err("invalid name or host (letters, digits, . _ - :)".into());
    }
    if let Some(f) = &r.ssh_config
        && (f.chars().any(char::is_control) || !allowed_ssh_config(f, home_dir().as_deref()))
    {
        return Err(
            "the daemon keeps links only with the ssh configuration of the user (~/.ssh/config): \
             put the host there (or in a file it includes) and set the link up without --ssh-config"
                .into(),
        );
    }
    for (what, p) in [("bin_dir", &r.bin_dir), ("forward_dir", &r.forward_dir)] {
        if !p.starts_with('/') || !safe_remote_arg(p) || p.contains("/..") {
            return Err(format!(
                "{what} must be an absolute path of letters, digits and / . _ - + @ % :"
            ));
        }
    }
    if remote_socket(&r.forward_dir, desktop_id, &r.name).len() > MAX_SOCKET_PATH {
        return Err("the socket path on the host would be too long for a Unix socket".into());
    }
    Ok(())
}

/// The forward socket of link `name` of desktop `desktop_id` on the host. Like the `%C` of a
/// `RemoteForward`, one per desktop, so that several desktops share a forward directory.
fn remote_socket(forward_dir: &str, desktop_id: &str, name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{desktop_id}\0{name}"));
    #[expect(clippy::format_collect, reason = "eight bytes, once per link")]
    let id: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{}/upstream-{id}.sock", forward_dir.trim_end_matches('/'))
}

impl Inner {
    /// Path of the remote links file.
    fn remote_links_path(&self) -> std::path::PathBuf {
        self.state_dir.join(REMOTE_LINKS_FILE)
    }

    /// The configured links; empty if the file is missing or unreadable.
    fn remote_records(&self) -> Vec<RemoteRec> {
        std::fs::read_to_string(self.remote_links_path())
            .ok()
            .and_then(|t| serde_json::from_str::<RemoteRecords>(&t).ok())
            .map_or_default(|r| r.links)
    }

    /// Replaces the remote links file.
    fn write_remote_records(&self, links: Vec<RemoteRec>) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(&RemoteRecords { links }).unwrap_or_default();
        crate::hublink::write_private(&self.remote_links_path(), text.as_bytes())
    }

    /// Starts the links of the records at daemon start.
    pub(crate) fn remote_links_start(self: &Arc<Self>) {
        for rec in self.remote_records() {
            self.remote_link_spawn(rec);
        }
    }

    /// Creates a link and starts its supervising task.
    fn remote_link_spawn(self: &Arc<Self>, rec: RemoteRec) -> Arc<RemoteLink> {
        let socket = remote_socket(&rec.forward_dir, &self.desktop_id, &rec.name);
        let link = Arc::new(RemoteLink {
            rec,
            socket,
            state: Mutex::new(RemoteState {
                state: "connecting",
                since: Utc::now(),
                last_error: None,
            }),
            task: Mutex::new(None),
        });
        let task = tokio::spawn(supervise_remote(self.clone(), link.clone()));
        *link.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
        if let Some(old) = self.hublinks.remote_insert(&link.rec.name, link.clone()) {
            old.stop();
        }
        link
    }

    /// Whether links may run at all (`[ssh_forward] link`, always on for Windows).
    fn stdio_links_enabled(&self) -> bool {
        self.cfg().ssh_forward.link.effective() == LinkMode::Stdio
    }

    /// A new or changed link makes the daemon run ssh on every start, outside any sandbox of the
    /// caller, so the approver secret alone is not enough: a presence session of the CLI (or the
    /// GUI), else a Windows Hello / Touch ID confirmation. Where approvals are confirmed too
    /// ([`Inner::hello_required`]), a presence session does not replace the confirmation.
    /// Setting an identical record again (the upgrade restart) needs nothing.
    async fn remote_link_gate(
        self: &Arc<Self>,
        conn: &Conn,
        rec: &RemoteRec,
    ) -> Result<(), Response> {
        if self.remote_records().contains(rec) {
            return Ok(());
        }
        let Some(ac) = conn.approver else {
            return Err(err(ErrorCode::Forbidden, "approvers only"));
        };
        if matches!(ac.class, Class::Remote) {
            return Err(err(
                ErrorCode::Forbidden,
                "a remote approver cannot set up links of this daemon",
            ));
        }
        let proven = self.approver_gate(conn, &Request::RemoteLinks).is_ok();
        // the same decision as for approvals: without one, only the presence rules apply
        let required = self.hello_required().await;
        if proven && !required {
            return Ok(());
        }
        let verifier = self.consent.clone().filter(|_| required);
        let cli_off = !self.cfg().approver.cli;
        let Some(verifier) = verifier else {
            if cli_off && matches!(ac.class, Class::Cli) {
                return Err(err(
                    ErrorCode::Forbidden,
                    "the CLI approver is disabled; use the sesa GUI to add the remote",
                ));
            }
            return Err(err(
                ErrorCode::PresenceRequired,
                "presence required to add or change a remote link: run `sesa remote add` on a \
                 terminal (or `sesa approver unlock` there first)",
            ));
        };
        let _one = self.consent_lock.lock().await;
        let message = format!(
            "sesa: keep an ssh link to `{}` (remote `{}`, started with the daemon)",
            rec.host, rec.name
        );
        let (result, refusal) = match verifier.verify(&message).await {
            Consent::Verified => ("verified", None),
            Consent::Canceled(m) => ("cancelled", Some(m)),
            Consent::Unavailable(m) => ("unavailable", Some(m)),
        };
        let mut ev = self.ev(AuditKind::HelloConfirm);
        ev.detail = Some(format!(
            "result={result} request=remote_link_set name={} host={}",
            rec.name, rec.host
        ));
        self.audit.record(ev);
        match refusal {
            None => Ok(()),
            Some(m) => Err(err(
                ErrorCode::Forbidden,
                format!(
                    "{} confirmation of the remote link failed ({m}); nothing was \
                     changed{}",
                    crate::consent::DEVICE_AUTH,
                    if cli_off { "" } else { ". `sesa approver unlock` on a terminal works too" }
                ),
            )),
        }
    }

    /// Adds or replaces a remote link and starts it.
    pub(crate) async fn remote_link_set(
        self: &Arc<Self>,
        conn: &Conn,
        name: String,
        host: String,
        ssh_config: Option<String>,
        bin_dir: String,
        forward_dir: String,
    ) -> Response {
        let rec = RemoteRec { name: name.clone(), host, ssh_config, bin_dir, forward_dir };
        if let Err(e) = check_record(&rec, &self.desktop_id) {
            return bad(e);
        }
        if !self.stdio_links_enabled() {
            return bad(
                "stdio links are off ([ssh_forward] link = \"forward\"); set it to \"stdio\" \
                 to let the daemon hold links",
            );
        }
        // before the lock: the user may take a minute to answer
        if let Err(refusal) = self.remote_link_gate(conn, &rec).await {
            return refusal;
        }
        let _g = self.op_lock.lock().await;
        let mut recs = self.remote_records();
        recs.retain(|r| r.name != name);
        recs.push(rec.clone());
        if let Err(e) = self.write_remote_records(recs) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::RemoteLinkAdded);
        ev.detail = Some(format!(
            "name={name} host={} ssh_config={} bin_dir={} forward_dir={}",
            rec.host,
            rec.ssh_config.as_deref().unwrap_or("default"),
            rec.bin_dir,
            rec.forward_dir
        ));
        self.audit.record(ev);
        let link = self.remote_link_spawn(rec);
        Response::RemoteLinks { links: vec![link.info()] }
    }

    /// Removes a remote link and stops its task.
    pub(crate) async fn remote_link_remove(self: &Arc<Self>, name: String) -> Response {
        let _g = self.op_lock.lock().await;
        let mut recs = self.remote_records();
        let before = recs.len();
        recs.retain(|r| r.name != name);
        if recs.len() == before {
            return err(ErrorCode::NotFound, format!("no remote link `{name}`"));
        }
        if let Err(e) = self.write_remote_records(recs) {
            return internal(&e);
        }
        if let Some(l) = self.hublinks.remote_remove(&name) {
            l.stop();
        }
        let mut ev = self.ev(AuditKind::RemoteLinkRemoved);
        ev.detail = Some(format!("name={name}"));
        self.audit.record(ev);
        Response::Ok
    }

    /// Lists the remote links with their state.
    pub(crate) fn remote_links(&self) -> Response {
        Response::RemoteLinks {
            links: self.hublinks.remote_all().iter().map(|l| l.info()).collect(),
        }
    }

    /// Accepts the channels of a remote link: each one is a connection of the daemon socket
    /// forwarded by `ssh_pid`.
    fn link_acceptor(self: &Arc<Self>, ssh_pid: u32) -> Acceptor {
        let inner = self.clone();
        Box::new(move || {
            let inner = inner.clone();
            Box::pin(async move {
                let peer = PeerCred::of_child(ssh_pid).map_err(std::io::Error::other)?;
                let (near, far) = sesa_ipc::transport::pair().await?;
                tokio::spawn(crate::transport::connection(inner, far, peer, SockKind::Link));
                Ok(Box::new(near) as Box<dyn Io>)
            })
        })
    }
}

/// Keeps a remote link connected until its task is aborted, waiting longer after each failure.
async fn supervise_remote(inner: Arc<Inner>, link: Arc<RemoteLink>) {
    let t = inner.hub.tunables.clone();
    let mut failures = 0u32;
    let remote = vec![
        format!("{}/sesa", link.rec.bin_dir.trim_end_matches('/')),
        "link-stdio".to_owned(),
        "--mode".to_owned(),
        "listen".to_owned(),
        link.socket.clone(),
    ];
    loop {
        // checked on every round: the file may have been edited, or the mode switched
        let refusal = if inner.stdio_links_enabled() {
            check_record(&link.rec, &inner.desktop_id).err()
        } else {
            Some("stdio links are off ([ssh_forward] link = \"forward\")".to_owned())
        };
        if let Some(why) = refusal {
            if link.info().state != "disabled" {
                let mut ev = inner.ev(AuditKind::RemoteLinkFailed);
                ev.detail = Some(format!("name={} not started: {why}", link.rec.name));
                inner.audit.record(ev);
            }
            link.set("disabled", Some(why));
            tokio::time::sleep(t.backoff_max).await;
            continue;
        }
        link.set("connecting", link.info().last_error);
        let started = Instant::now();
        let outcome = start(
            &t.ssh_program,
            link.rec.ssh_config.as_deref().map(Path::new),
            &link.rec.host,
            &remote,
            Role::Listen,
            |pid| Some(inner.link_acceptor(pid)),
        )
        .await;
        let (state, message) = match outcome {
            Ok(mut ssh) => {
                link.set("up", None);
                ssh.link.closed().await;
                ("ssh_down", ssh.reap().await)
            }
            Err(e) => (if e.update { "update_needed" } else { "ssh_down" }, e.message),
        };
        link.set(state, Some(message.clone()));
        let mut ev = inner.ev(AuditKind::RemoteLinkFailed);
        ev.detail = Some(format!("name={} error={message}", link.rec.name));
        inner.audit.record(ev);
        failures = if started.elapsed() >= t.stable_after { 0 } else { failures.saturating_add(1) };
        let delay =
            sesa_core::hub::backoff_delay(failures.min(10), t.backoff_min, t.backoff_max, 0.0);
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_ssh_forwards_nothing() {
        let c =
            link_command(OsStr::new("myssh"), None, "build", &["sesa".into(), "link-stdio".into()])
                .unwrap();
        let args: Vec<String> =
            c.as_std().get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        for want in
            ["BatchMode=yes", "ControlPath=none", "ClearAllForwardings=yes", "ForwardAgent=no"]
        {
            assert!(args.windows(2).any(|w| w == ["-o", want]), "{want}: {args:?}");
        }
        assert_eq!(&args[args.len() - 4..], ["--", "build", "sesa", "link-stdio"]);
        assert!(!args.iter().any(|a| a == "-R" || a == "-L"));
    }

    #[test]
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "the socket suffix is exactly `.sock`"
    )]
    fn remote_arguments_and_sockets() {
        assert!(safe_remote_arg("/run/user/1000/sesa/approver.sock"));
        for bad in ["", "-x", "/a b", "/a;b", "/$(x)", "/a'b", "/a`b", "/a|b"] {
            assert!(!safe_remote_arg(bad), "{bad}");
        }
        let a = remote_socket("/tmp/sesa-u/", "d1", "build");
        assert!(a.starts_with("/tmp/sesa-u/upstream-") && a.ends_with(".sock"));
        assert!(sesa_ipc::forward::is_forward_name(a.rsplit('/').next().unwrap()));
        assert_ne!(a, remote_socket("/tmp/sesa-u", "d2", "build"));
    }

    #[test]
    fn only_the_users_ssh_configuration_is_accepted() {
        let home = Path::new("/home/u");
        for ok in ["/home/u/.ssh/config", "/home/u/.ssh/config.d/sesa"] {
            assert!(allowed_ssh_config(ok, Some(home)), "{ok}");
        }
        for bad in [
            "/tmp/evil",
            "/home/u/project/ssh_config",
            "/home/u/.ssh/config.d/other",
            "/home/u/.ssh/../.ssh/evil",
            "config",
            "-oProxyCommand=x",
        ] {
            assert!(!allowed_ssh_config(bad, Some(home)), "{bad}");
        }
        assert!(!allowed_ssh_config("/home/u/.ssh/config", None));
    }

    #[test]
    fn an_old_host_asks_for_an_update() {
        let e = start_error(
            "h",
            Some(2),
            "error: unrecognized subcommand 'link-stdio'\n",
            "closed",
            "exit 2",
        );
        assert!(e.update && e.message.starts_with("update sesa on h"), "{}", e.message);
        assert!(start_error("h", Some(127), "sh: sesa: not found", "x", "y").update);
        assert!(!start_error("h", Some(255), "Permission denied", "x", "y").update);
    }
}

//! `ReloadConfig` and `Shutdown`: control of the daemon over IPC, for platforms without
//! signals and for every client that wants an answer.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sesa_ipc::proto::{ErrorCode, Response, Role};

use crate::transport::Conn;
use crate::{Inner, err};

/// Time for the answer of a stop request to reach the client before the daemon ends.
const STOP_GRACE: Duration = Duration::from_millis(200);

/// Only a process on this machine outside any container: what could have sent a signal.
fn local_only(conn: &Conn) -> Result<(), Response> {
    let c = &conn.caller;
    if conn.remote.is_some() || c.remote || c.relay.is_some() || c.container.is_some() {
        return Err(err(
            ErrorCode::Forbidden,
            "only a process of the daemon's user on this machine may do that",
        ));
    }
    Ok(())
}

/// Same pid namespace and same cgroup as the daemon (Linux): a positive sign that the process
/// is one of this service or session. A forwarding `ssh` of a remote host runs in the cgroup of
/// the session that started it. Nothing readable: no.
#[cfg(target_os = "linux")]
fn same_scope(proc_root: &Path, pid: u32) -> bool {
    let read = |p: &Path| std::fs::read_to_string(p).ok().filter(|t| !t.is_empty());
    let cgroup = read(&proc_root.join(pid.to_string()).join("cgroup"));
    let own_cgroup = read(Path::new("/proc/self/cgroup"));
    let namespace = std::fs::read_link(format!("/proc/{pid}/ns/pid")).ok();
    let own_namespace = std::fs::read_link("/proc/self/ns/pid").ok();
    cgroup.is_some() && cgroup == own_cgroup && namespace.is_some() && namespace == own_namespace
}

impl Inner {
    /// Windows has no forwarding of named pipes by ssh: [`local_only`] is the whole check.
    ///
    /// macOS has no cgroups; the positive sign there is the same session as the daemon. A
    /// daemon started by launchd or detached shares it with nobody, so such a stop request is
    /// refused and the client falls back to `SIGTERM`, which a remote host cannot send.
    #[cfg_attr(
        windows,
        expect(
            clippy::missing_const_for_fn,
            reason = "only the Unix variants call into the system"
        )
    )]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(clippy::unused_self, reason = "only the Linux variant reads daemon state")
    )]
    fn beside_the_daemon(&self, pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            same_scope(&self.containers.proc_root, pid)
        }
        #[cfg(target_os = "macos")]
        {
            crate::presence::same_session(pid)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = pid;
            true
        }
    }

    /// Reloads the configuration file for a local approver request and reports what changed.
    pub(crate) async fn reload_request(self: &Arc<Self>, conn: &Conn) -> Response {
        if let Err(r) = local_only(conn) {
            return r;
        }
        if self.config_path.is_none() {
            return err(ErrorCode::BadRequest, "no configuration file to reload");
        }
        match self.reload_guarded().await {
            Ok(r) => {
                tracing::info!(added = ?r.added, removed = ?r.removed, held = ?r.held, "configuration reloaded");
                Response::Ok
            }
            Err(e) => {
                tracing::error!("reload failed: {e}");
                err(ErrorCode::BadRequest, e.to_string())
            }
        }
    }

    /// Stops the daemon for a local approver, or a pairing client that runs beside the daemon.
    pub(crate) fn shutdown_request(self: &Arc<Self>, conn: &Conn) -> Response {
        if let Err(r) = local_only(conn) {
            return r;
        }
        // A remote host whose ssh forwards the daemon socket looks like a local pairing
        // client; it is not one. The approver role proved itself with its secret.
        if conn.role == Role::Pairing && !self.beside_the_daemon(conn.caller.pid) {
            return err(
                ErrorCode::Forbidden,
                "a stop request without the approver secret is only taken from a process of \
                 the daemon's own session; stop the daemon with its service manager or a signal",
            );
        }
        tracing::info!(pid = conn.caller.pid, "stop requested");
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(STOP_GRACE).await;
            me.stop_requested.notify_one();
        });
        Response::Ok
    }
}

//! `Request::SelfCheck`: the facts of the running daemon that `sesa doctor` cannot see from
//! outside (can the daemon read `/proc/<pid>` of its clients, is its binary replaced, which
//! systemd unit it runs in). Read-only, no secrets.

use std::sync::Arc;

use sesa_ipc::proto::{Response, SelfCheckInfo};

use crate::Inner;
use crate::transport::Conn;

/// Splits a `readlink` of `/proc/<pid>/exe` into the path and whether the file was replaced.
pub fn split_deleted(link: &str) -> (String, bool) {
    match link.strip_suffix(" (deleted)") {
        Some(p) => (p.to_owned(), true),
        None => (link.to_owned(), false),
    }
}

/// The systemd unit (`sesad.service`) of a `/proc/<pid>/cgroup` text; `None` outside a unit.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "systemd unit suffixes are case sensitive"
)]
pub fn unit_from_cgroup(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.rsplit(':').next())
        .flat_map(|path| path.rsplit('/'))
        .find(|seg| seg.ends_with(".service") || seg.ends_with(".scope") || seg.ends_with(".slice"))
        .filter(|seg| seg.ends_with(".service"))
        .map(str::to_owned)
}

/// Checks that the daemon can inspect the process `pid` the way the presence and GUI trust
/// checks do. `Err` carries the reason.
pub fn inspect_peer(pid: u32) -> Result<(), String> {
    if pid == 0 {
        return Err("the peer pid is unknown".to_owned());
    }
    #[cfg(windows)]
    {
        sesa_ipc::peer::ProcessInfo::read(pid)
            .ok()
            .and_then(|p| p.exe)
            .map(|_| ())
            .ok_or_else(|| format!("process {pid} cannot be inspected (elevated?)"))
    }
    #[cfg(target_os = "macos")]
    {
        crate::presence::peer_exe_identity(pid)
            .map_err(|e| format!("process {pid}: executable: {e}"))?;
        if crate::presence::stdio_state(pid, 0) == crate::presence::StdioState::Inaccessible {
            return Err(format!("process {pid}: open files: not permitted"));
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    for what in ["exe", "fd/0"] {
        match std::fs::metadata(format!("/proc/{pid}/{what}")) {
            Ok(_) => {}
            // A closed stdin is not a sandbox.
            Err(e) if what == "fd/0" && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("/proc/{pid}/{what}: {e}")),
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(())
}

/// Path of the daemon's binary and whether it is gone. Only Linux marks a replaced file; macOS
/// notices a removed one only.
fn own_exe() -> (Option<String>, bool) {
    #[cfg(any(windows, target_os = "macos"))]
    let link = std::env::current_exe();
    #[cfg(not(any(windows, target_os = "macos")))]
    let link = std::fs::read_link("/proc/self/exe");
    let Ok(path) = link else {
        return (None, false);
    };
    let (exe, deleted) = split_deleted(&path.to_string_lossy());
    let deleted = deleted || (cfg!(target_os = "macos") && !path.exists());
    (Some(exe), deleted)
}

/// The systemd unit of the daemon; there is no systemd outside Linux.
fn own_systemd_unit() -> Option<String> {
    if cfg!(target_os = "macos") {
        return None;
    }
    std::fs::read_to_string("/proc/self/cgroup").ok().and_then(|t| unit_from_cgroup(&t))
}

impl Inner {
    /// Collects the self-check facts.
    pub(crate) async fn self_check(self: &Arc<Self>, conn: &Arc<Conn>) -> Response {
        let cfg = self.cfg();
        let pid = std::process::id();
        let (exe, exe_deleted) = own_exe();
        let peer = conn.caller.pid;
        let inspect = tokio::task::spawn_blocking(move || inspect_peer(peer))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        let hub = self.hub_report();
        let (hub_targets, hub_versions) = self.doctor_targets();
        let guard = self.guard.report();
        Response::SelfCheck {
            info: Box::new(SelfCheckInfo {
                version: sesa_core::version::current(),
                pid,
                exe,
                exe_deleted,
                peer_pid: peer,
                proc_inspect_ok: inspect.is_ok(),
                proc_error: inspect.err(),
                systemd_unit: own_systemd_unit(),
                gui_candidates: crate::presence::default_gui_paths(&cfg.approver)
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                hub: hub.is_some(),
                hub_desktop: hub.as_ref().is_some_and(|h| h.desktop),
                approver_socket: hub.as_ref().and_then(|h| h.approver_socket.clone()),
                approvers: hub.map_or_default(|h| h.approvers),
                held_keys: guard.pending_keys,
                hub_targets,
                hub_versions,
                grant_problems: self.grant_problems().await,
                hello_warning: self.hello_warning().await,
            }),
        }
    }
}

impl Inner {
    /// Problems of the signed grant store, one line each (ADR 0039).
    pub(crate) async fn grant_problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (id, e) in self.accounts.all() {
            let unlocked = e.backend.status().await == sesa_backend::BackendStatus::Unlocked;
            let r = self.grant_store_report(&id, unlocked);
            if r.state == "unavailable" {
                out.push(format!(
                    "account {id}: grants cannot be signed and are not served: {}",
                    r.detail.unwrap_or_default()
                ));
            }
            if r.invalid > 0 {
                out.push(format!(
                    "account {id}: {} grant(s) with an invalid signature are not served",
                    r.invalid
                ));
            }
            if r.unsigned > 0 {
                out.push(format!(
                    "account {id}: {} unsigned grant(s); review them and run `sesa grants adopt`",
                    r.unsigned
                ));
            }
            if r.signer_removed > 0 {
                out.push(format!(
                    "account {id}: {} grant(s) of a removed signer account; `sesa grants purge-invalid` deletes them",
                    r.signer_removed
                ));
            }
            if r.unexpected_key_items > 0 {
                out.push(format!(
                    "account {id}: {} unexpected signing key item(s) in the vault are ignored",
                    r.unexpected_key_items
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_suffix() {
        assert_eq!(split_deleted("/usr/bin/sesad (deleted)"), ("/usr/bin/sesad".into(), true));
        assert_eq!(split_deleted("/usr/bin/sesad"), ("/usr/bin/sesad".into(), false));
    }

    #[test]
    fn unit_names() {
        assert_eq!(
            unit_from_cgroup(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/sesad.service\n"
            ),
            Some("sesad.service".into())
        );
        assert_eq!(unit_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n"), None);
        assert_eq!(unit_from_cgroup(""), None);
    }

    #[test]
    fn own_process_is_inspectable() {
        assert!(inspect_peer(std::process::id()).is_ok());
        assert!(inspect_peer(0).is_err());
    }
}

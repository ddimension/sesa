//! Where the user's own ssh-agent is when `ssh` runs for `[ssh_exec] local_agent`: a process
//! that a desktop app started (`sesa mcp`) often has no `SSH_AUTH_SOCK` although the agent runs.

#[cfg(unix)]
use std::path::{Path, PathBuf};

use crate::ssh_exec::Destination;

/// Added to a failed run that logged in with the user's agent.
pub const REFUSED_NOTE: &str = "the user's ssh-agent offered no accepted key";

/// Error text when neither an agent nor a key file is available.
#[cfg(unix)]
const NOT_FOUND: &str = "the user's ssh-agent is allowed ([ssh_exec] local_agent), but this process has no SSH_AUTH_SOCK, no agent socket was found in $XDG_RUNTIME_DIR and ssh has no key file to fall back on: start the agent and start the program that runs sesa (e.g. the one that launches `sesa mcp`) with SSH_AUTH_SOCK set";

/// Sockets of the systemd units (upstream and Debian), GNOME keyring and gcr, in that order.
#[cfg(unix)]
const SOCKETS: &[&str] = &["ssh-agent.socket", "keyring/ssh", "gcr/ssh", "openssh_agent"];

/// The `SSH_AUTH_SOCK` to set for the ssh child that logs in to `dest` with the user's agent;
/// `None` when ssh finds its login by itself.
///
/// # Errors
///
/// No agent and no key file: ssh could only fail with a bare `Permission denied`.
#[cfg(unix)]
pub(crate) fn env_for(dest: &Destination) -> Result<Option<(String, String)>, String> {
    let uid = sesa_platform::user::current_uid();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(format!("/run/user/{uid}")), PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let own = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
    resolve(dest, own.as_deref(), &runtime, home.as_deref(), uid)
}

/// Windows: the OpenSSH agent listens on a fixed pipe.
#[expect(clippy::missing_const_for_fn, reason = "same signature as the Unix function")]
#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix function")]
pub(crate) fn env_for(_: &Destination) -> Result<Option<(String, String)>, String> {
    Ok(None)
}

/// [`env_for`] with the environment passed in, so that tests can set it.
#[cfg(unix)]
fn resolve(
    dest: &Destination,
    own: Option<&Path>,
    runtime: &Path,
    home: Option<&Path>,
    uid: u32,
) -> Result<Option<(String, String)>, String> {
    // `IdentityAgent` of the ssh configuration wins over the environment anyway
    if dest.identity_agent.is_some() || own.is_some_and(is_socket) {
        return Ok(None);
    }
    if let Some(found) = SOCKETS
        .iter()
        .map(|n| runtime.join(n))
        .find(|p| trusted_socket(p, uid))
        .and_then(|p| p.to_str().map(str::to_owned))
    {
        return Ok(Some(("SSH_AUTH_SOCK".to_owned(), found)));
    }
    // an empty list means unknown (a real `ssh -G` always names the default files)
    let keys = &dest.identity_files;
    if keys.is_empty() || keys.iter().any(|f| may_exist(f, home)) {
        return Ok(None);
    }
    Err(NOT_FOUND.to_owned())
}

/// Whether the path is a socket, following symlinks.
#[cfg(unix)]
fn is_socket(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// A socket another user could have planted would see every signature request.
#[cfg(unix)]
fn trusted_socket(p: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dir = p.parent().and_then(|d| std::fs::metadata(d).ok());
    is_socket(p)
        && std::fs::metadata(p).is_ok_and(|m| m.uid() == uid)
        && dir.is_some_and(|d| d.uid() == uid && d.mode() & 0o022 == 0)
}

/// False only when the file is certainly missing (`%`-tokens are not expanded here).
#[cfg(unix)]
fn may_exist(file: &str, home: Option<&Path>) -> bool {
    if file.contains(['%', '$']) {
        return true;
    }
    match (file.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => h.join(rest).exists(),
        (Some(_), None) => true,
        (None, _) => Path::new(file).exists(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn dest() -> Destination {
        Destination {
            identity_files: vec!["~/.ssh/id_ed25519".to_owned()],
            ..Destination::default()
        }
    }

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn socket(dir: &Path, name: &str) -> (PathBuf, UnixListener) {
        let p = dir.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::set_permissions(p.parent().unwrap(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let l = UnixListener::bind(&p).unwrap();
        (p, l)
    }

    fn run(d: &Destination, own: Option<&Path>, dir: &Path) -> Result<Option<String>, String> {
        let uid = sesa_platform::user::current_uid();
        resolve(d, own, dir, Some(dir), uid).map(|o| o.map(|(_, v)| v))
    }

    #[test]
    fn candidates_in_order_unless_the_environment_has_an_agent() {
        let t = tempfile::tempdir().unwrap();
        let (gcr, _a) = socket(t.path(), "gcr/ssh");
        assert_eq!(run(&dest(), None, t.path()).unwrap().as_deref(), gcr.to_str());
        let (ring, _b) = socket(t.path(), "keyring/ssh");
        assert_eq!(run(&dest(), None, t.path()).unwrap().as_deref(), ring.to_str());
        // a set and working SSH_AUTH_SOCK stays; an empty or dead one falls back
        assert_eq!(run(&dest(), Some(&gcr), t.path()), Ok(None));
        for dead in ["", "/nonexistent"] {
            assert!(run(&dest(), Some(Path::new(dead)), t.path()).unwrap().is_some());
        }
    }

    #[test]
    fn untrusted_or_missing_candidates_are_an_error() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("ssh-agent.socket"), "no socket").unwrap();
        let (ring, _a) = socket(t.path(), "keyring/ssh");
        std::fs::set_permissions(ring.parent().unwrap(), std::fs::Permissions::from_mode(0o770))
            .unwrap();
        assert!(run(&dest(), None, t.path()).unwrap_err().contains("SSH_AUTH_SOCK"));
        assert!(run(&dest(), None, &t.path().join("missing")).is_err());
    }

    #[test]
    fn ssh_configuration_and_key_files_need_no_agent() {
        let t = tempfile::tempdir().unwrap();
        let configured = Destination { identity_agent: Some("/x".to_owned()), ..dest() };
        assert_eq!(run(&configured, None, t.path()), Ok(None));
        std::fs::create_dir(t.path().join(".ssh")).unwrap();
        std::fs::write(t.path().join(".ssh/id_ed25519"), "k").unwrap();
        assert_eq!(run(&dest(), None, t.path()), Ok(None));
    }
}

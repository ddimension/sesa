//! Starting child processes from a hardened process (ADR 0040 point 4).

/// Runs `start` (the call that creates a child process and its pipes) with the normal token
/// default DACL. A no-op unless [`crate::windows_harden::restrict_default_dacl`] ran: the
/// restricted default DACL would be inherited by the child and would make the pipes of a piped
/// child impossible to open. Threads created meanwhile are restricted by the thread callback.
///
/// Wrap every `spawn` / `output` of a process that hardens itself (sesad). Unix: calls `start`.
pub fn spawning<T>(start: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    {
        crate::windows_harden::spawning(start)
    }
    #[cfg(not(windows))]
    {
        start()
    }
}

/// Message of [`self_exe`] when the program was removed or replaced under this process.
pub const SELF_GONE: &str = "sesa was updated or removed while this agent session runs; restart the agent's MCP server (e.g. /mcp reconnect)";

/// The executable of this process, for starting or linking it again.
///
/// Linux reports `/usr/bin/sesa (deleted)` once a package update has replaced the file under a
/// long-running process (`sesa mcp`); such a path cannot be executed. The file now installed
/// under the old name is then used (same installation, newer version), else an error.
///
/// # Errors
/// If the executable path cannot be determined or the file is gone.
pub fn self_exe() -> std::io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "linux")]
    let exe = replaced_exe(exe)?;
    Ok(exe)
}

/// Maps a `(deleted)` executable path to the file now installed under that name.
#[cfg(target_os = "linux")]
fn replaced_exe(exe: std::path::PathBuf) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    if exe.exists() {
        return Ok(exe);
    }
    if let Some(p) = exe.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
        let p = std::path::PathBuf::from(std::ffi::OsString::from_vec(p.to_vec()));
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::NotFound, SELF_GONE))
}

#[cfg(all(test, target_os = "linux"))]
mod self_exe_tests {
    use super::*;

    #[test]
    fn a_replaced_executable_resolves_to_the_installed_file() {
        let dir = std::env::temp_dir().join(format!("sesa-self-exe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("sesa");
        let deleted = dir.join("sesa (deleted)");
        // neither the old nor a new file: a clear error
        let e = replaced_exe(deleted.clone()).unwrap_err();
        assert_eq!(e.to_string(), SELF_GONE);
        std::fs::write(&bin, "x").unwrap();
        assert_eq!(replaced_exe(deleted).unwrap(), bin);
        assert_eq!(replaced_exe(bin.clone()).unwrap(), bin);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

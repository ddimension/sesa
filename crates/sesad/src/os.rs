//! Small platform differences of the daemon that several modules share (ADR 0040): private
//! files and directories, file identity, the names of local endpoints and child processes.

use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};

/// Creates `dir` (and its parents) and restricts it to the current user (`0700` / an owner-only
/// DACL that new files inherit), also when it exists already.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    std::fs::create_dir_all(dir)?;
    #[cfg(windows)]
    sesa_platform::fs::create_private_dir_all(dir)?;
    sesa_platform::fs::set_private(dir)
}

/// Options that create a file only the current user can read: mode `0600`. On Windows the DACL
/// is inherited from the directory, so this is for files below a private directory (the state
/// and runtime directories).
pub fn private_options() -> OpenOptions {
    #[cfg_attr(windows, expect(unused_mut, reason = "only Unix sets a mode"))]
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// (device, inode) of the file at `path`; Windows: (volume serial, file index).
pub fn file_identity(path: &Path) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        sesa_platform::windows::file_identity(path)
    }
}

/// The name of a local endpoint as other programs need it: the socket path, on Windows the pipe
/// name (`\\.\pipe\...`) that the transport derives from it, which `ssh` can open as
/// `IdentityAgent` and every client of sesa accepts.
pub fn endpoint_name(path: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Ok(name) = sesa_ipc::transport::pipe_name(path) {
        return PathBuf::from(name);
    }
    path.to_path_buf()
}

/// A child of the daemon must not open a console window (Windows; the daemon has none).
#[cfg_attr(
    unix,
    expect(
        clippy::missing_const_for_fn,
        reason = "not const on Windows: calls a non-const function"
    )
)]
pub fn no_window(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    #[cfg(not(windows))]
    let _ = cmd;
}

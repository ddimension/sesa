//! The few things of the GUI that differ between Linux and Windows (ADR 0040): child
//! processes, the system browser, autostart, the enrollment terminal and the hardening of the
//! GUI process.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// A child process of the GUI whose output is captured or discarded. Windows: without the
/// console window a console program would otherwise open.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    #[cfg_attr(not(windows), expect(unused_mut, reason = "only Windows sets creation flags"))]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    c
}

/// The home directory of the user (`HOME`; Windows: `USERPROFILE` if `HOME` is not set).
pub fn home_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE"));
    home.map(PathBuf::from)
}

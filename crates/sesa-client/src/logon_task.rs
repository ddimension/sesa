//! Windows: the GUI sets up the logon task of `sesad` once for a user who has none (the MSI
//! registers it for the installing user only). A marker in the state directory records that the
//! task was handled, so that a removed task stays removed. The decision is pure and tested on
//! every platform.

/// What the GUI does about the logon task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Leave everything as it is.
    Nothing,
    /// The task exists: only remember it.
    Record,
    /// Register the task.
    SetUp,
}

/// `autostart_daemon`: the setting that lets clients start `sesad` (config and
/// `SESA_NO_AUTOSTART`).
#[must_use]
pub const fn decide(autostart_daemon: bool, task_exists: bool, marker_exists: bool) -> Step {
    match (autostart_daemon && !marker_exists, task_exists) {
        (false, _) => Step::Nothing,
        (true, true) => Step::Record,
        (true, false) => Step::SetUp,
    }
}

/// The part that talks to the task scheduler.
#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::{Step, decide};

    /// Runs a program without a console window and collects its output.
    fn run(exe: &Path, args: &[&str]) -> io::Result<Output> {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        sesa_platform::process::spawning(|| cmd.spawn())?.wait_with_output()
    }

    /// Registers the logon task of `sesad` for this user if [`decide`] says so, with the
    /// `sesad.exe` next to the running program (`sesad --install-autostart`, which also writes
    /// the marker). `true`: the task was registered now. Blocks.
    ///
    /// # Errors
    ///
    /// Fails if the state directory, the task query or the registration fails.
    pub fn set_up_once(autostart_daemon: bool) -> io::Result<bool> {
        let state_dir = sesa_platform::dirs::standard_dirs()
            .ok_or_else(|| io::Error::other("no home directory"))?
            .state_dir;
        let marker = state_dir.join(sesa_platform::user::LOGON_TASK_MARKER).try_exists()?;
        // no need to ask the task scheduler
        if decide(autostart_daemon, false, marker) == Step::Nothing {
            return Ok(false);
        }
        let sid = sesa_platform::windows::current_user_sid()?;
        let name = sesa_platform::user::logon_task_name(&sid);
        let schtasks = sesa_platform::windows::system_directory()?.join("schtasks.exe");
        let exists = run(&schtasks, &["/Query", "/TN", &name])?.status.success();
        match decide(autostart_daemon, exists, marker) {
            Step::Nothing => Ok(false),
            Step::Record => sesa_platform::user::record_logon_task(&state_dir).map(|()| false),
            Step::SetUp => {
                let sesad = std::env::current_exe()?.with_file_name("sesad.exe");
                let out = run(&sesad, &["--install-autostart"])?;
                if out.status.success() {
                    return Ok(true);
                }
                Err(io::Error::other(format!(
                    "{} --install-autostart failed ({}): {}",
                    sesad.display(),
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )))
            }
        }
    }
}

#[cfg(windows)]
pub use imp::set_up_once;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_task_is_set_up_at_most_once_and_only_with_autostart() {
        assert_eq!(decide(true, false, false), Step::SetUp);
        assert_eq!(decide(true, true, false), Step::Record);
        // removed (or handled) before
        assert_eq!(decide(true, false, true), Step::Nothing);
        assert_eq!(decide(true, true, true), Step::Nothing);
        for (task, marker) in [(false, false), (false, true), (true, false), (true, true)] {
            assert_eq!(decide(false, task, marker), Step::Nothing);
        }
    }
}

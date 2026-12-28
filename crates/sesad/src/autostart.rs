//! Start of the daemon at logon on Windows (ADR 0040 point 6): a scheduled task of the current
//! user, the counterpart of the systemd user service. `sesad --install-autostart` and
//! `sesad --remove-autostart` are what the CLI and the installer call; no administrator rights
//! are needed for the user's own task.
//!
//! The task runs `sesad.exe --foreground --no-console` in the user's interactive session when
//! the user logs on, and starts it again when it fails.

/// Name of the task in the Task Scheduler library.
pub use sesa_platform::user::logon_task_name as task_name;

/// Escapes text for the task definition XML.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The task definition for `exe` and the user `user_sid` (Task Scheduler XML, version 1.3).
#[must_use]
pub fn task_xml(exe: &str, user_sid: &str) -> String {
    let (exe, sid) = (xml_escape(exe), xml_escape(user_sid));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>sesa daemon: approval-based access to vault secrets</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--foreground --no-console</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Logon task handling through `schtasks`.
#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::{task_name, task_xml};

    /// `schtasks.exe` of Windows itself, never one found through `PATH`.
    fn schtasks(args: &[&std::ffi::OsStr]) -> io::Result<()> {
        let exe = sesa_platform::windows::system_directory()?.join("schtasks.exe");
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        let out = sesa_platform::process::spawning(|| cmd.spawn())?.wait_with_output()?;
        if out.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stderr);
        Err(io::Error::other(format!("schtasks failed ({}): {}", out.status, text.trim())))
    }

    /// Registers (or replaces) the logon task of the current user for `exe`.
    ///
    /// # Errors
    ///
    /// If the user, the executable path or the temporary file fails, or `schtasks` refuses the task.
    pub fn install(exe: &Path) -> io::Result<String> {
        let sid = sesa_platform::windows::current_user_sid()?;
        let exe = exe
            .to_str()
            .ok_or_else(|| io::Error::other("the path of sesad is not valid Unicode"))?;
        // schtasks wants UTF-16 with a byte order mark; the file is private and short-lived
        let dirs = sesa_platform::dirs::standard_dirs()
            .ok_or_else(|| io::Error::other("no home directory"))?;
        sesa_platform::fs::create_private_dir_all(&dirs.temp_dir)?;
        let file = dirs.temp_dir.join(format!("sesad-task-{}.xml", std::process::id()));
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(task_xml(exe, &sid).encode_utf16().flat_map(u16::to_le_bytes));
        let _ = std::fs::remove_file(&file);
        std::io::Write::write_all(
            &mut sesa_platform::fs::create_private_temp_file(&file)?,
            &bytes,
        )?;
        let name = task_name(&sid);
        let res = schtasks(&[
            "/Create".as_ref(),
            "/TN".as_ref(),
            name.as_ref(),
            "/XML".as_ref(),
            file.as_os_str(),
            "/F".as_ref(),
        ]);
        let _ = std::fs::remove_file(&file);
        res.map(|()| name)
    }

    /// Removes the logon task of the current user; `Ok` if there is none.
    ///
    /// # Errors
    ///
    /// If the user cannot be determined or `schtasks` cannot delete the task.
    pub fn remove() -> io::Result<()> {
        let name = task_name(&sesa_platform::windows::current_user_sid()?);
        let query = ["/Query".as_ref(), "/TN".as_ref(), name.as_ref()];
        if schtasks(&query).is_err() {
            return Ok(());
        }
        schtasks(&["/Delete".as_ref(), "/TN".as_ref(), name.as_ref(), "/F".as_ref()])
    }
}

#[cfg(windows)]
pub use imp::{install, remove};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_task_runs_for_the_user_at_logon_and_restarts() {
        let sid = "S-1-5-21-1-2-3-1001";
        let xml = task_xml(r"C:\Program Files\A & B\sesad.exe", sid);
        assert!(xml.contains("<LogonTrigger>"));
        assert_eq!(xml.matches(&format!("<UserId>{sid}</UserId>")).count(), 2);
        assert!(xml.contains("LeastPrivilege"));
        assert!(xml.contains("<RestartOnFailure>"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains(r"<Command>C:\Program Files\A &amp; B\sesad.exe</Command>"));
        assert!(xml.contains("--foreground --no-console"));
        assert_eq!(task_name(sid), r"\sesa\sesad-S-1-5-21-1-2-3-1001");
    }
}

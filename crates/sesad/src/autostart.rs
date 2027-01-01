//! Start of the daemon at login: a scheduled task on Windows, a launchd agent on macOS.
//!
//! Windows (ADR 0040 point 6): a scheduled task of the current
//! user, the counterpart of the systemd user service. `sesad --install-autostart` and
//! `sesad --remove-autostart` are what the CLI and the installer call; no administrator rights
//! are needed for the user's own task.
//!
//! The task runs `sesad.exe --foreground --no-console` in the user's interactive session when
//! the user logs on, and starts it again when it fails.
//!
//! macOS: a launch agent in `~/Library/LaunchAgents` ([`agent_plist`]), one of three kinds
//! ([`AgentKind`]). launchd starts it at login and again after a crash; a clean exit
//! (`sesa daemon stop`) stays stopped.
//!
//! * The desktop daemon (`org.sesa.sesad`) runs in the graphical session only: it watches the
//!   screen lock. Installed without a graphical login it starts at the next one.
//! * A headless hub (same label) and a relay (`org.sesa.sesad-relay`) also load without a
//!   graphical session: into `gui/<uid>` if there is one, else into `user/<uid>` (an ssh
//!   login). A job in `user/<uid>` is not kept across a logout or reboot until the user has a
//!   session again; surviving that needs a `LaunchDaemon` with `UserName`, which only root can
//!   install, so sesa does not do it.

use std::path::Path;

/// The path options of `--install-autostart` (macOS): what the agent gets on its command line.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgentPaths<'a> {
    /// `--config`; the file has to exist.
    pub config: Option<&'a Path>,
    /// `--state-dir`.
    pub state_dir: Option<&'a Path>,
    /// `--socket`.
    pub socket: Option<&'a Path>,
    /// `--upstream` (relay).
    pub upstream: Option<&'a Path>,
    /// `--relay-key` (relay).
    pub relay_key: Option<&'a Path>,
}

impl AgentPaths<'_> {
    /// The given options as arguments with absolute paths: launchd starts the agent in `/`.
    ///
    /// # Errors
    ///
    /// If a path cannot be made absolute or is not UTF-8, or the `--config` file does not exist.
    pub fn args(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for (flag, path) in [
            ("--config", self.config),
            ("--state-dir", self.state_dir),
            ("--socket", self.socket),
            ("--upstream", self.upstream),
            ("--relay-key", self.relay_key),
        ] {
            let Some(path) = path else { continue };
            let full =
                std::path::absolute(path).map_err(|e| format!("{flag} {}: {e}", path.display()))?;
            if flag == "--config" && !full.is_file() {
                return Err(format!("{flag} {}: no such file", full.display()));
            }
            let full = full.into_os_string().into_string();
            let full = full.map_err(|_| format!("the {flag} path is not valid UTF-8"))?;
            out.extend([flag.to_owned(), full]);
        }
        Ok(out)
    }
}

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

/// What the launchd agent runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    /// The daemon of a desktop (a desktop hub included).
    Desktop,
    /// A headless hub (`[hub]` without `desktop = true`, or `--hub`).
    HeadlessHub,
    /// `sesad --relay`.
    Relay,
}

impl AgentKind {
    /// The kind for a host that is (`relay`) a relay or runs (`headless`) a hub without a
    /// desktop.
    #[must_use]
    pub const fn of(relay: bool, headless: bool) -> Self {
        match (relay, headless) {
            (true, _) => Self::Relay,
            (false, true) => Self::HeadlessHub,
            (false, false) => Self::Desktop,
        }
    }

    /// Label of the agent.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Relay => sesa_platform::launchd::RELAY_LABEL,
            Self::Desktop | Self::HeadlessHub => sesa_platform::launchd::LABEL,
        }
    }

    /// The launchd domain to load the agent into now; `None`: not before the next graphical
    /// login (a desktop daemon without a graphical session).
    #[must_use]
    pub fn domain(self, uid: u32, gui_session: bool) -> Option<String> {
        if gui_session {
            Some(sesa_platform::launchd::domain(uid))
        } else {
            (self != Self::Desktop).then(|| sesa_platform::launchd::user_domain(uid))
        }
    }
}

/// The launchd agent that runs `exe` as `kind` with the further arguments `extra` and writes its
/// log to `log` (property list).
#[must_use]
pub fn agent_plist(kind: AgentKind, exe: &str, log: &str, extra: &[&str]) -> String {
    let (exe, log, label) = (xml_escape(exe), xml_escape(log), kind.label());
    let mode = (kind == AgentKind::Relay).then_some("--relay");
    let args: String = mode.into_iter().chain(["--foreground"]).chain(extra.iter().copied()).fold(
        String::new(),
        |mut out, a| {
            out.push_str("\n    <string>");
            out.push_str(&xml_escape(a));
            out.push_str("</string>");
            out
        },
    );
    // Both session types: `bootstrap` into `gui/<uid>` refuses a job that is only `Background`.
    let (sessions, process) = if kind == AgentKind::Desktop {
        ("<string>Aqua</string>", "Interactive")
    } else {
        (
            "<array>\n    <string>Aqua</string>\n    <string>Background</string>\n  </array>",
            "Standard",
        )
    };
    // Umask 63 is 0o077: the log file is private.
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>{args}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>LimitLoadToSessionType</key>
  {sessions}
  <key>ProcessType</key>
  <string>{process}</string>
  <key>Umask</key>
  <integer>63</integer>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// launchd agent handling through `launchctl`.
#[cfg(target_os = "macos")]
mod launchd_agent {
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    use sesa_platform::launchd;

    use super::{AgentKind, agent_plist};

    /// The plist of the agent `label` of the current user.
    fn plist_file(label: &str) -> io::Result<PathBuf> {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())
            .map(|h| launchd::plist_path_for(&h, label))
            .ok_or_else(|| io::Error::other("HOME is not set"))
    }

    /// Unloads the agent `label` from wherever it is loaded; not loaded is fine. Each target is
    /// booted out at most once: it may still be printed while it is torn down.
    fn bootout(label: &str) -> io::Result<()> {
        // it may be loaded in both domains
        for target in launchd::service_targets(sesa_platform::user::current_uid(), label) {
            if launchd::launchctl(&["print", &target])?.status.success() {
                launchd::bootout(&target)?;
            }
        }
        Ok(())
    }

    /// Unloads the agent `label` and removes its plist; `Ok` if there is none.
    fn remove_one(label: &str) -> io::Result<()> {
        bootout(label)?;
        match std::fs::remove_file(plist_file(label)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Writes `xml` as the plist `file` of the current user.
    fn write_plist(file: &Path, xml: &str) -> io::Result<()> {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // launchd refuses a plist that others can write
        let tmp = file.with_extension(format!("tmp{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        sesa_platform::fs::create_private_file(&tmp)?.write_all(xml.as_bytes())?;
        std::fs::rename(&tmp, file)
    }

    /// Writes the plist of `kind` for `exe` and loads it (replacing a loaded one, and the other
    /// agent: a host is either a relay or runs the daemon). Returns the plist and whether it was
    /// loaded now ([`AgentKind::domain`]).
    ///
    /// # Errors
    ///
    /// If a path is unusable, the file cannot be written or `launchctl` refuses the agent.
    pub fn install(kind: AgentKind, exe: &Path, extra: &[&str]) -> io::Result<(String, bool)> {
        let dirs = sesa_platform::dirs::standard_dirs()
            .ok_or_else(|| io::Error::other("no home directory"))?;
        sesa_platform::fs::create_private_dir_all(&dirs.state_dir)?;
        let log = dirs.state_dir.join("sesad.log");
        let text = |p: &Path| {
            p.to_str()
                .map(str::to_owned)
                .ok_or_else(|| io::Error::other(format!("{} is not valid UTF-8", p.display())))
        };
        let xml = agent_plist(kind, &text(exe)?, &text(&log)?, extra);
        for other in launchd::LABELS.into_iter().filter(|l| *l != kind.label()) {
            remove_one(other)?;
        }
        let file = plist_file(kind.label())?;
        write_plist(&file, &xml)?;
        bootout(kind.label())?;

        let uid = sesa_platform::user::current_uid();
        let gui = launchd::launchctl(&["print", &launchd::domain(uid)])?.status.success();
        let path = text(&file)?;
        let Some(domain) = kind.domain(uid, gui) else {
            return Ok((path, false));
        };
        launchd::bootstrap(&domain, kind.label(), &path)?;
        Ok((path, true))
    }

    /// Unloads both agents and removes their plists; `Ok` if there are none.
    ///
    /// # Errors
    ///
    /// If `launchctl` cannot unload one or a file cannot be removed.
    pub fn remove() -> io::Result<()> {
        launchd::LABELS.into_iter().try_for_each(remove_one)
    }
}

#[cfg(target_os = "macos")]
pub use launchd_agent::{install, remove};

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
    fn the_agent_runs_at_load_and_restarts_after_a_crash() {
        let xml = agent_plist(
            AgentKind::Desktop,
            "/Applications/A & B/sesad",
            "/Users/a/.local/state/sesa/sesad.log",
            &[],
        );
        assert!(xml.contains("<string>org.sesa.sesad</string>"));
        assert!(xml.contains("<string>/Applications/A &amp; B/sesad</string>\n    <string>--foreground</string>\n  </array>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(xml.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(xml.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
        assert!(!xml.contains("--relay") && !xml.contains("Background"));
        assert_eq!(xml.matches("sesa/sesad.log</string>").count(), 2);
    }

    #[test]
    fn agent_paths_are_absolute() {
        let cwd = std::env::current_dir().unwrap();
        // joined per component: the separator differs on Windows
        let socket = Path::new("run").join("sesa.sock");
        let args = AgentPaths {
            config: Some(Path::new("Cargo.toml")),
            socket: Some(&socket),
            ..AgentPaths::default()
        }
        .args()
        .unwrap();
        let full = |p: &Path| cwd.join(p).to_str().unwrap().to_owned();
        assert_eq!(args, ["--config", &full(Path::new("Cargo.toml")), "--socket", &full(&socket)]);
        let missing = AgentPaths { config: Some(Path::new("nope.toml")), ..AgentPaths::default() };
        assert!(missing.args().unwrap_err().contains("no such file"));
        assert_eq!(AgentPaths::default().args(), Ok(Vec::new()));
    }

    #[test]
    fn relay_and_headless_hub_load_without_a_graphical_session() {
        let relay = agent_plist(AgentKind::Relay, "/x/sesad", "/x/log", &[]);
        assert!(relay.contains("<string>org.sesa.sesad-relay</string>"));
        assert!(relay.contains("<string>--relay</string>\n    <string>--foreground</string>"));
        assert!(relay.contains("<string>Background</string>"));
        let hub = agent_plist(AgentKind::HeadlessHub, "/x/sesad", "/x/log", &["--hub"]);
        assert!(hub.contains("<string>org.sesa.sesad</string>"));
        assert!(hub.contains("<string>--foreground</string>\n    <string>--hub</string>"));
        assert!(hub.contains("<string>Background</string>"));

        assert_eq!(AgentKind::of(true, true), AgentKind::Relay);
        assert_eq!(AgentKind::of(false, true), AgentKind::HeadlessHub);
        assert_eq!(AgentKind::of(false, false), AgentKind::Desktop);
        for kind in [AgentKind::Desktop, AgentKind::HeadlessHub, AgentKind::Relay] {
            assert_eq!(kind.domain(501, true).as_deref(), Some("gui/501"));
        }
        assert_eq!(AgentKind::Relay.domain(501, false).as_deref(), Some("user/501"));
        assert_eq!(AgentKind::HeadlessHub.domain(501, false).as_deref(), Some("user/501"));
        assert_eq!(AgentKind::Desktop.domain(501, false), None);
    }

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

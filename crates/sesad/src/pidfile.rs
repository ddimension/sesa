//! PID file of the relay (`<runtime dir>/relay.pid`): tells `sesa remote upgrade` which process
//! the relay is, also when it was started as a bare `sesad --relay`.
//!
//! Lines: `pid=<pid>`, `exe=<canonical path of the program>` and, on Linux, `start=<start time>`
//! (field 22 of `/proc/<pid>/stat`), so that a stale file cannot name a later process that got the
//! same pid.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sesa_platform::fs;

/// File name in the runtime directory. The restart script of `sesa remote` reads it.
pub const RELAY_PID_FILE: &str = "relay.pid";

/// A written PID file.
#[derive(Debug)]
pub struct PidFile {
    /// The file.
    path: PathBuf,
    /// Process it names.
    pid: u32,
}

impl PidFile {
    /// Writes the file for process `pid` running `exe` into `dir` (atomically, mode 0600).
    ///
    /// # Errors
    /// If the directory or the file cannot be written.
    pub fn write(dir: &Path, pid: u32, exe: &Path) -> io::Result<Self> {
        fs::create_private_dir_all(dir)?;
        let path = dir.join(RELAY_PID_FILE);
        let tmp = dir.join(format!(".{RELAY_PID_FILE}.{pid}"));
        let _ = std::fs::remove_file(&tmp);
        let written = fs::create_private_file(&tmp)
            .and_then(|mut f| {
                writeln!(f, "pid={pid}\nexe={}", exe.display())?;
                match start_time(pid) {
                    Some(t) => writeln!(f, "start={t}"),
                    None => Ok(()),
                }
            })
            .and_then(|()| std::fs::rename(&tmp, &path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.map(|()| Self { path, pid })
    }

    /// [`PidFile::write`] for this process.
    ///
    /// # Errors
    /// As [`PidFile::write`], or the program path cannot be determined.
    pub fn for_this_process(dir: &Path) -> io::Result<Self> {
        let exe = fs::canonicalize(std::env::current_exe()?)?;
        Self::write(dir, std::process::id(), &exe)
    }

    /// Removes the file, unless another process has replaced it meanwhile.
    pub fn remove(&self) {
        let own = format!("pid={}", self.pid);
        if std::fs::read_to_string(&self.path).is_ok_and(|s| s.lines().next() == Some(&own)) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Start time of `pid` in clock ticks since boot (field 22 of `/proc/<pid>/stat`); `None` where
/// there is no such file.
#[must_use]
pub fn start_time(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_start_time(&stat)
}

/// Field 22 of a `/proc/<pid>/stat` line; the command name (field 2) may contain spaces and `)`.
fn parse_start_time(stat: &str) -> Option<String> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let t = rest.split_whitespace().nth(19)?;
    t.bytes().all(|b| b.is_ascii_digit()).then(|| t.to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn writes_and_removes_only_its_own_file() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("run");
        let path = dir.join(RELAY_PID_FILE);
        let a = PidFile::write(&dir, 11, Path::new("/opt/bin/sesad")).unwrap();
        assert!(
            std::fs::read_to_string(&path).unwrap().starts_with("pid=11\nexe=/opt/bin/sesad\n")
        );
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temp file left");
        // a newer relay took over: the old one leaves its file alone
        let b = PidFile::write(&dir, 12, Path::new("/opt/bin/sesad")).unwrap();
        a.remove();
        assert!(path.exists());
        b.remove();
        assert!(!path.exists());
        b.remove();
    }

    #[test]
    fn start_time_is_field_22() {
        let stat = "42 (a b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21\n";
        assert_eq!(parse_start_time(stat).as_deref(), Some("987654"));
        assert_eq!(parse_start_time("garbage"), None);
        #[cfg(target_os = "linux")]
        assert!(start_time(std::process::id()).is_some());
    }
}

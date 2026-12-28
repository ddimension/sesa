//! The shell that runs command strings (`sesa run`, `run_with_secrets`, verify candidates).
//!
//! Unix always uses `sh -c`. Windows (ADR 0040) uses `[exec] shell` of the configuration:
//! `auto` (Git for Windows bash, else PowerShell 7, else `cmd.exe`), `bash`, `pwsh`,
//! `powershell`, `cmd` or an absolute path. A shell receives the secrets of a run, therefore:
//!
//! * named shells are only taken from locations that the user cannot write (`Program Files`,
//!   `System32`; administrator owned),
//! * the setting comes from the daemon only (the value its guard of ADR 0024 accepted, sent with
//!   the hello and by `Request::ExecShell`). The client reads neither its own configuration nor
//!   the guard's snapshot: both are files the calling process can write. Older daemons send
//!   nothing and get `auto`.

use std::path::{Path, PathBuf};

use sesa_core::config::ExecConfig;

use crate::client::Client;

/// Syntax family of a shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    /// POSIX `sh` (Unix).
    Sh,
    /// bash (Git for Windows).
    Bash,
    /// PowerShell 7.
    Pwsh,
    /// Windows PowerShell 5.1.
    WindowsPowerShell,
    /// `cmd.exe`.
    Cmd,
}

/// A resolved shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// Syntax family.
    pub kind: ShellKind,
    /// Executable to start.
    pub program: PathBuf,
}

/// PowerShell reports only 0 or 1 for a command string: hand on the exit code of the last
/// native program.
const PS_EXIT: &str = "\nif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE }; exit 1 }";

impl Shell {
    /// Short name for messages (`sh`, `bash`, ...).
    #[must_use]
    pub fn name(&self) -> String {
        match self.kind {
            ShellKind::Sh => "sh",
            ShellKind::Bash => "bash",
            ShellKind::Pwsh => "pwsh",
            ShellKind::WindowsPowerShell => "powershell",
            ShellKind::Cmd => "cmd.exe",
        }
        .to_owned()
    }

    /// What an agent must know to write a command string.
    #[must_use]
    pub const fn describe(&self) -> &'static str {
        match self.kind {
            ShellKind::Sh => "sh (`sh -c <command>`, POSIX syntax, variables are $NAME)",
            ShellKind::Bash => {
                "Git Bash (`bash -c <command>`, POSIX syntax, variables are $NAME; paths as C:/dir or /c/dir)"
            }
            ShellKind::Pwsh => {
                "PowerShell 7 (`pwsh -NoProfile -Command <command>`, PowerShell syntax, variables are $env:NAME)"
            }
            ShellKind::WindowsPowerShell => {
                "Windows PowerShell 5.1 (`powershell -NoProfile -Command <command>`, PowerShell syntax without && and ||, variables are $env:NAME)"
            }
            ShellKind::Cmd => {
                "cmd.exe (`cmd /d /s /c <command>`, cmd syntax, variables are %NAME%)"
            }
        }
    }

    /// Options that precede the command string.
    const fn flags(&self) -> &'static [&'static str] {
        match self.kind {
            ShellKind::Sh | ShellKind::Bash => &["-c"],
            ShellKind::Pwsh | ShellKind::WindowsPowerShell => {
                &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
            }
            ShellKind::Cmd => &["/d", "/c"],
        }
    }

    /// The command string as passed to the shell.
    fn script(&self, s: &str) -> String {
        match self.kind {
            ShellKind::Pwsh | ShellKind::WindowsPowerShell => format!("{s}{PS_EXIT}"),
            _ => s.to_owned(),
        }
    }

    /// The command that runs the string `s`.
    #[must_use]
    pub fn command(&self, s: &str) -> tokio::process::Command {
        let mut c = tokio::process::Command::new(&self.program);
        #[cfg(windows)]
        match self.kind {
            // `/s` removes exactly the outer quotes, so the string reaches cmd as written
            ShellKind::Cmd => {
                c.raw_arg("/d /s /c").raw_arg(format!("\"{s}\""));
                return c;
            }
            // always quoted: the MSYS runtime expands `*` and `?` in unquoted arguments
            ShellKind::Sh | ShellKind::Bash => {
                c.raw_arg("-c").raw_arg(quote_argument(s));
                return c;
            }
            ShellKind::Pwsh | ShellKind::WindowsPowerShell => {}
        }
        c.args(self.flags()).arg(self.script(s));
        c
    }

    /// The argument vector for a pseudo terminal. `cmd.exe` cannot undo the quoting of an
    /// argument vector, so it takes no strings with quotes.
    ///
    /// # Errors
    ///
    /// Returns a message for a `cmd` string with quotes.
    pub fn argv(&self, s: &str) -> Result<Vec<String>, String> {
        if self.kind == ShellKind::Cmd && s.contains('"') {
            return Err(
                "a cmd command string with quotes is not supported with --pty; give the command as arguments or use another [exec] shell"
                    .to_owned(),
            );
        }
        let mut v = vec![self.program.to_string_lossy().into_owned()];
        v.extend(self.flags().iter().map(|f| (*f).to_owned()));
        v.push(self.script(s));
        Ok(v)
    }

    /// A file path as one word of a command string (`{{file:NAME}}`).
    #[must_use]
    pub fn quote_path(&self, path: &str) -> String {
        match self.kind {
            ShellKind::Sh => crate::exec::shell_quote(path),
            // both MSYS and native programs understand forward slashes
            ShellKind::Bash => crate::exec::shell_quote(&path.replace('\\', "/")),
            ShellKind::Pwsh | ShellKind::WindowsPowerShell => {
                format!("'{}'", path.replace('\'', "''"))
            }
            // a Windows path cannot contain a double quote
            ShellKind::Cmd => format!("\"{path}\""),
        }
    }
}

/// Quotes one argument by the rules of the Microsoft C runtime, always with quotes.
#[cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "only Windows builds raw command lines outside the tests")
)]
fn quote_argument(s: &str) -> String {
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in s.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    out.push('"');
    out
}

/// `MSYS2_ENV_CONV_EXCL` with the injected variable `names` added to the user's `current` value.
pub(crate) fn msys_env_exclusion<'a>(
    current: Option<String>,
    names: impl Iterator<Item = &'a str>,
) -> Option<(&'static str, String)> {
    let mut list: Vec<String> = names.map(str::to_owned).collect();
    if list.is_empty() {
        return None;
    }
    list.extend(current.filter(|c| !c.is_empty()));
    Some(("MSYS2_ENV_CONV_EXCL", list.join(";")))
}

/// Where shells are looked for on Windows (a pure description, so that the choice is testable).
pub struct WindowsProbe<'a> {
    /// Git for Windows installations, in order of preference.
    pub git_dirs: Vec<PathBuf>,
    /// The `Program Files` directories.
    pub program_files: Vec<PathBuf>,
    /// The `System32` directory.
    pub system32: PathBuf,
    /// Ok for an existing program that the user cannot write.
    pub trusted: &'a dyn Fn(&Path) -> Result<(), String>,
}

impl std::fmt::Debug for WindowsProbe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsProbe")
            .field("git_dirs", &self.git_dirs)
            .field("program_files", &self.program_files)
            .field("system32", &self.system32)
            .finish_non_exhaustive()
    }
}

impl WindowsProbe<'_> {
    /// First trusted candidate; the error says why the last one was rejected.
    fn first(&self, candidates: impl Iterator<Item = PathBuf>) -> Result<PathBuf, String> {
        let mut why = "not installed".to_owned();
        for p in candidates {
            match (self.trusted)(&p) {
                Ok(()) => return Ok(p),
                Err(e) => why = format!("{}: {e}", p.display()),
            }
        }
        Err(why)
    }

    /// The shell `bash`, `pwsh` or `powershell`; any other name means `cmd`.
    fn named(&self, name: &str) -> Result<Shell, String> {
        let (kind, found) = match name {
            "bash" => (
                ShellKind::Bash,
                self.first(self.git_dirs.iter().map(|d| d.join("bin").join("bash.exe"))),
            ),
            "pwsh" => (
                ShellKind::Pwsh,
                self.first(
                    self.program_files
                        .iter()
                        .map(|d| d.join("PowerShell").join("7").join("pwsh.exe")),
                ),
            ),
            "powershell" => (
                ShellKind::WindowsPowerShell,
                Ok(self.system32.join("WindowsPowerShell").join("v1.0").join("powershell.exe")),
            ),
            _ => (ShellKind::Cmd, Ok(self.system32.join("cmd.exe"))),
        };
        match found {
            Ok(program) => Ok(Shell { kind, program }),
            Err(why) => Err(format!(
                "[exec] shell = \"{name}\": no usable {name} ({why}). Install it for all users or set the full path in [exec] shell"
            )),
        }
    }
}

/// The Windows choice for the setting. A path is taken as it is: `setting` must be the value the
/// daemon accepted.
///
/// # Errors
///
/// Returns a message if the named shell is not installed or not trusted.
pub fn resolve_windows(setting: &str, probe: &WindowsProbe<'_>) -> Result<Shell, String> {
    if setting == "auto" {
        return probe
            .named("bash")
            .or_else(|_| probe.named("pwsh"))
            .or_else(|_| probe.named("cmd"));
    }
    if !ExecConfig::is_shell_path(setting) {
        return probe.named(setting);
    }
    let file = setting.rsplit(['/', '\\']).next().unwrap_or(setting);
    let lower = file.to_ascii_lowercase();
    let kind = match lower.strip_suffix(".exe").unwrap_or(&lower) {
        "pwsh" => ShellKind::Pwsh,
        "powershell" => ShellKind::WindowsPowerShell,
        "cmd" => ShellKind::Cmd,
        _ => ShellKind::Bash,
    };
    Ok(Shell { kind, program: PathBuf::from(setting) })
}

/// Resolves `setting` on this machine. Unix ignores it.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Windows function")]
#[cfg(unix)]
fn resolve(_setting: &str) -> Result<Shell, String> {
    Ok(Shell { kind: ShellKind::Sh, program: PathBuf::from("sh") })
}

/// Resolves `setting` on this machine.
#[cfg(windows)]
fn resolve(setting: &str) -> Result<Shell, String> {
    use sesa_platform::windows::{
        check_admin_owned, machine_registry_string, program_files_directories, system_directory,
    };

    // from the shell, not from `%ProgramFiles%`: the caller controls the environment
    let program_files = program_files_directories();
    let git_dirs = machine_registry_string(r"SOFTWARE\GitForWindows", "InstallPath")
        .map(PathBuf::from)
        .into_iter()
        .chain(program_files.iter().map(|d| d.join("Git")))
        .collect();
    let trusted = |p: &Path| {
        check_admin_owned(p)
            .and_then(|()| p.parent().map_or(Ok(()), check_admin_owned))
            .map_err(|e| e.to_string())
    };
    resolve_windows(
        setting,
        &WindowsProbe {
            git_dirs,
            program_files,
            system32: system_directory().map_err(|e| e.to_string())?,
            trusted: &trusted,
        },
    )
}

/// The shell without a configuration (`auto`).
///
/// # Errors
///
/// Returns a message if no usable shell is found (Windows only).
pub fn default_shell() -> Result<Shell, String> {
    resolve("auto")
}

/// The shell for the setting a daemon reported (`None`: older daemon or not connected, `auto`).
///
/// # Errors
///
/// Returns a message if the shell cannot be resolved (Windows only).
pub fn accepted_shell(daemon_value: Option<&str>) -> Result<Shell, String> {
    resolve(daemon_value.unwrap_or("auto"))
}

/// The shell the daemon of `client` accepted. Unix always uses `sh` and does not ask.
///
/// # Errors
///
/// Returns a message if the shell cannot be resolved (Windows only).
pub async fn from_daemon(client: &Client) -> Result<Shell, String> {
    if cfg!(unix) {
        return default_shell();
    }
    accepted_shell(client.exec_shell().await.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(trusted: &dyn Fn(&Path) -> Result<(), String>) -> WindowsProbe<'_> {
        WindowsProbe {
            git_dirs: vec![PathBuf::from("/reg/Git"), PathBuf::from("/pf/Git")],
            program_files: vec![PathBuf::from("/pf")],
            system32: PathBuf::from("/sys32"),
            trusted,
        }
    }

    fn having(list: &'static [&str]) -> impl Fn(&Path) -> Result<(), String> {
        move |p: &Path| {
            list.iter().any(|x| p == Path::new(x)).then_some(()).ok_or_else(|| "missing".to_owned())
        }
    }

    #[test]
    fn auto_prefers_git_bash_then_pwsh_then_cmd() {
        let all = having(&["/pf/Git/bin/bash.exe", "/pf/PowerShell/7/pwsh.exe"]);
        let s = resolve_windows("auto", &probe(&all)).unwrap();
        assert_eq!(s.kind, ShellKind::Bash);
        assert_eq!(s.program, Path::new("/pf/Git/bin/bash.exe"));
        let ps = having(&["/pf/PowerShell/7/pwsh.exe"]);
        assert_eq!(resolve_windows("auto", &probe(&ps)).unwrap().kind, ShellKind::Pwsh);
        let none = having(&[]);
        let s = resolve_windows("auto", &probe(&none)).unwrap();
        assert_eq!(s.program, Path::new("/sys32/cmd.exe"));
    }

    #[test]
    fn a_named_shell_that_is_not_trusted_is_an_error() {
        let writable = |_: &Path| Err("writable by the user".to_owned());
        let e = resolve_windows("bash", &probe(&writable)).unwrap_err();
        assert!(e.contains("writable by the user"), "{e}");
        assert!(resolve_windows("pwsh", &probe(&writable)).is_err());
        assert!(resolve_windows("cmd", &probe(&writable)).is_ok());
    }

    #[test]
    fn a_path_of_the_daemon_is_taken_as_it_is() {
        let none = having(&[]);
        let p = r"C:\Users\u\AppData\Local\Programs\Git\bin\bash.exe";
        let s = resolve_windows(p, &probe(&none)).unwrap();
        assert_eq!(s.kind, ShellKind::Bash);
        assert_eq!(s.program, Path::new(p));
        let p = r"D:\ps\PWSH.EXE";
        assert_eq!(resolve_windows(p, &probe(&none)).unwrap().kind, ShellKind::Pwsh);
    }

    #[test]
    fn quoting_and_argv() {
        let sh = |kind| Shell { kind, program: PathBuf::from("x") };
        assert_eq!(sh(ShellKind::Bash).quote_path(r"C:\a b\f"), "'C:/a b/f'");
        assert_eq!(sh(ShellKind::Pwsh).quote_path(r"C:\it's"), r"'C:\it''s'");
        assert_eq!(sh(ShellKind::Cmd).quote_path(r"C:\a b"), "\"C:\\a b\"");
        assert_eq!(sh(ShellKind::Bash).argv("echo \"a\"").unwrap(), ["x", "-c", "echo \"a\""]);
        assert!(sh(ShellKind::Cmd).argv("echo \"a\"").is_err());
        assert!(sh(ShellKind::Pwsh).argv("git x").unwrap()[5].contains("$LASTEXITCODE"));
        assert_eq!(quote_argument(r#"a "b\" c\"#), r#""a \"b\\\" c\\""#);
    }

    #[test]
    fn msys_exclusion_keeps_the_users_value() {
        assert_eq!(msys_env_exclusion(None, std::iter::empty()), None);
        assert_eq!(
            msys_env_exclusion(Some("X".into()), ["A", "B"].into_iter()).unwrap().1,
            "A;B;X"
        );
    }
}

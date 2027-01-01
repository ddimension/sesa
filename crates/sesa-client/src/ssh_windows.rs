//! `ssh_exec` with secrets or files on a Windows remote host (ADR 0038, R1): the remote command
//! line is one `powershell -EncodedCommand` call (works under a `cmd` and a PowerShell login
//! shell; Windows PowerShell 5.1 is part of Windows). It is a FIXED bootstrap: the first line
//! of ssh's stdin is the base64 of the UTF-8 main script (with the command), which the
//! bootstrap runs in the same process. So the command is not in the remote process command line
//! and the line stays within every limit. The main script reads the rest of stdin, the same
//! protocol as the POSIX bootstrap (`NAME=<base64>`, `@FILE=<base64>`, `.`), puts the files
//! into a private directory under `%TEMP%` (`SESA_FILES`, ACL for the current user only,
//! removed in `finally`) and runs the command as a child process.
//!
//! - `cmd`: `%ComSpec% /d /s /c "<command>"`, started with `System.Diagnostics.Process` so that
//!   the command reaches `cmd` exactly as written (no PowerShell argument quoting), stdin
//!   closed; the exit code is the child's. `cmd.exe` takes 8191 characters for that line.
//! - PowerShell: a child with the same bootstrap, its script (the command) written to its stdin,
//!   which is then closed. The exit code is the last native command's, or 1 for a failed cmdlet
//!   (`-Command` alone would report only 0 or 1).

use base64::Engine as _;
use sesa_ipc::proto::RemoteShell;

/// Longest main script (with the command) sent to the remote PowerShell.
pub const MAX_SCRIPT: usize = 1 << 20;

/// Longest command for `cmd`: `cmd.exe` takes 8191 characters including `/d /s /c`.
pub const MAX_CMD_COMMAND: usize = 8000;

/// Fixed `powershell` options before the encoded script.
const POWERSHELL_ARGS: &str =
    "-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand ";

/// The constant bootstrap: runs the script of the first stdin line in this process (`exit` in
/// it ends the process with that code). Other characters than base64 (a byte order mark of the
/// writing side) are dropped.
const BOOTSTRAP: &str = r"$ProgressPreference='SilentlyContinue'
try{$l=[Console]::In.ReadLine() -replace '[^A-Za-z0-9+/=]'
if(!$l){throw 'no script'}
$s=[scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l)))
}catch{[Console]::Error.WriteLine('sesa: cannot read the wrapper script');exit 125}
& $s
";

/// The arguments of `powershell` for [`BOOTSTRAP`].
fn bootstrap_args() -> String {
    let utf16: Vec<u8> = BOOTSTRAP.encode_utf16().flat_map(u16::to_le_bytes).collect();
    format!("{POWERSHELL_ARGS}{}", base64::engine::general_purpose::STANDARD.encode(utf16))
}

/// The remote command line, the same for every run.
#[must_use]
pub fn bootstrap_line() -> String {
    format!("powershell {}", bootstrap_args())
}

/// Start of every script: UTF-8 output, so that the client's masking sees the values' bytes.
const HEAD: &str = r#"$ErrorActionPreference='Stop'
$child=$null
$ProgressPreference='SilentlyContinue'
$d=$null
function f($m){[Console]::Error.WriteLine("sesa: $m");exit 125}
try{[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false}catch{}
try{
"#;

/// The private directory for the files.
const MAKE_DIR: &str = r"$d=Join-Path $env:TEMP ('sesa-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $d
$a=New-Object Security.AccessControl.DirectorySecurity
$a.SetAccessRuleProtection($true,$false)
$a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
(Get-Item -LiteralPath $d).SetAccessControl($a)
[Environment]::SetEnvironmentVariable('SESA_FILES',$d)
";

/// Start of the loop that reads `name=base64` lines from stdin until `.`.
const READ_HEAD: &str = r"while($true){
$l=[Console]::In.ReadLine()
if($null -eq $l){f 'input ended early'}
if($l -ceq '.'){break}
$i=$l.IndexOf('=')
$n=$l.Substring(0,$i)
$v=[Convert]::FromBase64String($l.Substring($i+1))
";

/// A `@NAME` line: a file (Windows device names and trailing dots are refused too).
const READ_FILE: &str = r"if($n.StartsWith('@')){$n=$n.Substring(1)
if($n -cnotmatch '^[A-Za-z0-9._-]+\z' -or $n -match '^-|\.\z|^(con|prn|aux|nul|com\d|lpt\d)(\.|\z)'){f 'invalid file name'}
[IO.File]::WriteAllBytes((Join-Path $d $n),$v)
continue}
";

/// Sets a variable line as environment variable and closes the loop body.
const READ_VAR: &str = r"if($n -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*\z'){f 'invalid variable name'}
[Environment]::SetEnvironmentVariable($n,[Text.Encoding]::UTF8.GetString($v))
}
";

/// Prepares the child process with redirected stdin.
const START: &str = r"$p=New-Object Diagnostics.ProcessStartInfo
$p.UseShellExecute=$false
$p.RedirectStandardInput=$true
";

/// Starts the child, hands on the exit code and removes the private directory.
const TAIL: &str = r"$c=[Diagnostics.Process]::Start($p)
if($child){$c.StandardInput.WriteLine($child)}
$c.StandardInput.Close()
$c.WaitForExit()
exit $c.ExitCode
}catch{f $_.Exception.Message}
finally{if($d){Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue}}
";

/// `s` as a PowerShell single-quoted literal. PowerShell takes the typographic single quotes
/// for quote characters too, so they are doubled like `'`.
#[must_use]
pub fn ps_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// The script for `command` (file placeholders already substituted). `files`: the run has
/// files, so the private directory is made and `@NAME` lines are accepted.
///
/// # Errors
///
/// Returns a message for a POSIX shell or a command that `cmd` cannot take.
pub fn script(shell: RemoteShell, command: &str, files: bool) -> Result<String, String> {
    let start = match shell {
        RemoteShell::Posix => {
            return Err("internal: no PowerShell wrapper for a POSIX shell".into());
        }
        RemoteShell::Cmd => {
            if command.contains(['\n', '\r']) {
                return Err("`cmd` runs only the first line of a command: join the commands with `&` or `&&`, or use shell \"powershell\"".into());
            }
            if command.len() > MAX_CMD_COMMAND {
                return Err(format!(
                    "the command is too long for `cmd`: it has {} characters, `cmd.exe` takes at most 8191 (sesa allows {MAX_CMD_COMMAND}). Use shell \"powershell\", or put the command into a script on the host",
                    command.len()
                ));
            }
            format!(
                "$p.FileName=$env:ComSpec\n$p.Arguments='/d /s /c \"'+{}+'\"'\n",
                ps_literal(command)
            )
        }
        RemoteShell::Powershell => format!(
            "$p.FileName='powershell.exe'\n$p.Arguments='{}'\n$child=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('$ProgressPreference=''SilentlyContinue'''+\"`n\"+{}+\"`n\"+'$ok=$?;if($ok){{exit 0}};if($LASTEXITCODE){{exit $LASTEXITCODE}};exit 1'))\n",
            bootstrap_args(),
            ps_literal(command)
        ),
    };
    let mut s = String::from(HEAD);
    if files {
        s.push_str(MAKE_DIR);
    }
    s.push_str(READ_HEAD);
    if files {
        s.push_str(READ_FILE);
    }
    s.push_str(READ_VAR);
    s.push_str(START);
    s.push_str(&start);
    s.push_str(TAIL);
    Ok(s)
}

/// [`script`] as the first stdin line of [`bootstrap_line`] (base64 of UTF-8, without the line
/// break); fails when the script is longer than [`MAX_SCRIPT`].
///
/// # Errors
///
/// Like [`script`], or when the script is too long.
pub fn script_line(shell: RemoteShell, command: &str, files: bool) -> Result<String, String> {
    let script = script(shell, command, files)?;
    if script.len() > MAX_SCRIPT {
        return Err(format!(
            "the command is too long for a Windows remote host: at most {} KiB",
            MAX_SCRIPT / 1024
        ));
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(script))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_utf16(b64: &str) -> String {
        let b = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        let u: Vec<u16> = b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16(&u).unwrap()
    }

    #[test]
    fn the_line_is_a_constant_bootstrap_and_the_script_travels_on_stdin() {
        let line = bootstrap_line();
        assert!(line.starts_with("powershell -NoProfile -NonInteractive"));
        assert!(!line.contains(['\n', '\'', '"', '&', '|', '%']));
        assert!(line.len() < 2000, "{}", line.len());
        assert_eq!(decode_utf16(line.rsplit(' ').next().unwrap()), BOOTSTRAP);
        for (shell, command) in
            [(RemoteShell::Cmd, "echo 'hi' & echo \u{fc}"), (RemoteShell::Powershell, "Get-Item x")]
        {
            let env = [("A".to_owned(), "v".to_owned())];
            let (remote, payload) =
                crate::ssh_exec::remote_command_for(shell, command, &env, &[]).unwrap();
            assert_eq!(remote, line);
            let payload = String::from_utf8(payload.unwrap().to_vec()).unwrap();
            let (first, rest) = payload.split_once('\n').unwrap();
            let sent = base64::engine::general_purpose::STANDARD.decode(first).unwrap();
            assert_eq!(String::from_utf8(sent).unwrap(), script(shell, command, false).unwrap());
            assert_eq!(rest, "A=dg==\n.\n");
        }
    }

    #[test]
    fn literals_double_every_single_quote() {
        assert_eq!(ps_literal("a'b"), "'a''b'");
        assert_eq!(ps_literal("\u{2019};x"), "'\u{2019}\u{2019};x'");
        assert_eq!(ps_literal("$env:X \"y\" `z"), "'$env:X \"y\" `z'");
    }

    #[test]
    fn files_add_the_private_directory() {
        let without = script(RemoteShell::Cmd, "dir", false).unwrap();
        assert!(!without.contains("SESA_FILES") && !without.contains("WriteAllBytes"));
        let with = script(RemoteShell::Cmd, "dir", true).unwrap();
        let acl = with.find("SetAccessControl").unwrap();
        assert!(acl < with.find("WriteAllBytes").unwrap());
        assert!(with.contains("finally{if($d){Remove-Item"));
        assert!(with.contains("$p.Arguments='/d /s /c \"'+'dir'+'\"'"));
        let ps = script(RemoteShell::Powershell, "Get-Item x", false).unwrap();
        assert!(ps.contains("$p.FileName='powershell.exe'"));
        assert!(ps.contains(&bootstrap_args()) && ps.contains("'Get-Item x'"));
    }

    #[test]
    fn refuses_what_cannot_work() {
        assert!(script(RemoteShell::Posix, "id", false).is_err());
        assert!(script(RemoteShell::Cmd, "a\nb", false).is_err());
        assert!(script(RemoteShell::Powershell, "a\nb", false).is_ok());
        let long = "x".repeat(20_000);
        assert!(script_line(RemoteShell::Powershell, &long, true).is_ok());
        let e = script_line(RemoteShell::Cmd, &long, true).unwrap_err();
        assert!(e.contains("8191"), "{e}");
        assert!(script_line(RemoteShell::Cmd, &"x".repeat(7000), true).is_ok());
        let huge = "x".repeat(MAX_SCRIPT);
        let e = script_line(RemoteShell::Powershell, &huge, false).unwrap_err();
        assert!(e.contains("1024 KiB"), "{e}");
    }

    /// The same scripts in `pwsh` where it is installed: `powershell.exe` and `%ComSpec%` are
    /// stand-ins on `PATH`, and only the Windows ACL calls are cut out.
    #[cfg(unix)]
    mod pwsh {
        use super::*;
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::{Command, Stdio};

        struct Host(tempfile::TempDir);

        impl Host {
            fn new() -> Option<Self> {
                if Command::new("pwsh").arg("-v").output().is_err() {
                    eprintln!("skipped: no pwsh");
                    return None;
                }
                let h = Self(tempfile::tempdir().unwrap());
                h.program("powershell.exe", "exec pwsh \"$@\"");
                // `cmd /d /s /c <command>`
                h.program(
                    "comspec",
                    "[ \"$1 $2 $3\" = '/d /s /c' ] || exit 99\nexec /bin/sh -c \"$4\"",
                );
                std::fs::create_dir(h.0.path().join("temp")).unwrap();
                Some(h)
            }

            fn program(&self, name: &str, body: &str) {
                let p = self.0.path().join(name);
                std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }

            /// Runs the exact bootstrap arguments with `stdin`.
            fn raw(&self, stdin: &str) -> (i32, String, String) {
                let path = format!(
                    "{}:{}",
                    self.0.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                );
                let mut c = Command::new("pwsh")
                    .args(bootstrap_args().split(' '))
                    .env("PATH", path)
                    .env("ComSpec", self.0.path().join("comspec"))
                    .env("TEMP", self.0.path().join("temp"))
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                // the script may exit before it read everything
                let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
                let o = c.wait_with_output().unwrap();
                (
                    o.status.code().unwrap(),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )
            }

            fn run(
                &self,
                shell: RemoteShell,
                command: &str,
                files: bool,
                protocol: &str,
            ) -> (i32, String, String) {
                let mut s = script(shell, command, files).unwrap();
                if files {
                    let from = s.find("$a=New-Object Security").unwrap();
                    let to = s.find("[Environment]::SetEnvironmentVariable('SESA_FILES'").unwrap();
                    s.replace_range(from..to, "");
                }
                self.raw(&format!("{}\n{protocol}", b64(&s)))
            }

            fn leftovers(&self) -> usize {
                std::fs::read_dir(self.0.path().join("temp"))
                    .unwrap()
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("sesa-"))
                    .count()
            }
        }

        fn b64(s: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(s)
        }

        #[test]
        fn the_payload_of_the_client_runs_unchanged() {
            let Some(h) = Host::new() else { return };
            let env = [("SESA_T".to_owned(), "v\u{e4}lue".to_owned())];
            let (line, payload) = crate::ssh_exec::remote_command_for(
                RemoteShell::Powershell,
                "$env:SESA_T; exit 4",
                &env,
                &[],
            )
            .unwrap();
            assert_eq!(line, bootstrap_line());
            let (code, out, err) = h.raw(std::str::from_utf8(&payload.unwrap()).unwrap());
            assert_eq!((code, out.as_str()), (4, "v\u{e4}lue\n"), "{err}");
        }

        #[test]
        fn exit_in_the_script_ends_the_process_with_its_code() {
            let Some(h) = Host::new() else { return };
            for code in [0, 7, 125] {
                let (got, out, err) = h.raw(&format!("{}\n", b64(&format!("exit {code}"))));
                assert_eq!(got, code, "{out}{err}");
            }
        }

        #[test]
        fn a_missing_or_broken_script_line_is_a_protocol_error() {
            let Some(h) = Host::new() else { return };
            for stdin in ["", "\n", "A\n"] {
                let (code, out, err) = h.raw(stdin);
                assert_eq!(code, 125, "{stdin:?}: {out}{err}");
                assert!(err.contains("sesa: cannot read the wrapper script"), "{err}");
            }
        }

        #[test]
        fn a_byte_order_mark_before_the_script_is_ignored() {
            let Some(h) = Host::new() else { return };
            let (code, out, err) = h.raw(&format!("\u{feff}{}\n", b64("exit 3")));
            assert_eq!(code, 3, "{out}{err}");
        }

        #[test]
        fn the_powershell_child_gets_values_and_files_and_returns_its_exit_code() {
            let Some(h) = Host::new() else { return };
            let protocol = format!(
                "@cfg={}\nSESA_T={}\nSESA_NL={}\n.\n",
                b64("from-the-file"),
                b64("v\u{e4}lue \u{20ac}"),
                b64("two\n\n")
            );
            let command = "$env:SESA_T; Get-Content \"$env:SESA_FILES\\cfg\"; \"nl=$($env:SESA_NL.Length)\"; \"stdin=$([Console]::In.ReadToEnd().Length)\"; \"q=a'b\u{2019}c\"; exit 7";
            let (code, out, err) = h.run(RemoteShell::Powershell, command, true, &protocol);
            assert_eq!(code, 7, "{out}{err}");
            assert_eq!(
                out.lines().collect::<Vec<_>>(),
                ["v\u{e4}lue \u{20ac}", "from-the-file", "nl=5", "stdin=0", "q=a'b\u{2019}c"],
                "{err}"
            );
            assert_eq!(h.leftovers(), 0);
        }

        #[test]
        fn exit_codes_of_commands_without_an_explicit_exit() {
            let Some(h) = Host::new() else { return };
            for (command, want) in [
                ("/bin/sh -c 'exit 5'", 5),
                ("Get-Item /nope-sesa", 1),
                ("throw 'x'", 1),
                ("'ok'", 0),
                ("'ok' # comment", 0),
            ] {
                let (code, out, err) = h.run(RemoteShell::Powershell, command, false, ".\n");
                assert_eq!(code, want, "{command}: {out}{err}");
            }
        }

        #[test]
        fn a_long_command_reaches_the_powershell_child() {
            let Some(h) = Host::new() else { return };
            let long = "x".repeat(20_000);
            let command = format!("$a='{long}'; \"len=$($a.Length)\"");
            let (code, out, err) = h.run(RemoteShell::Powershell, &command, false, ".\n");
            assert_eq!((code, out.trim()), (0, "len=20000"), "{err}");
        }

        #[test]
        fn the_comspec_child_gets_the_command_values_files_and_a_closed_stdin() {
            let Some(h) = Host::new() else { return };
            let protocol =
                format!("@cfg={}\nSESA_T={}\n.\n", b64("from-the-file"), b64("v\u{e4}lue"));
            let command =
                "echo $SESA_T; cat $SESA_FILES/cfg; echo; echo stdin=$(wc -c | tr -d ' '); exit 9";
            let (code, out, err) = h.run(RemoteShell::Cmd, command, true, &protocol);
            assert_eq!(code, 9, "{out}{err}");
            assert_eq!(out, "v\u{e4}lue\nfrom-the-file\nstdin=0\n", "{err}");
            assert_eq!(h.leftovers(), 0);
        }

        #[test]
        fn protocol_errors_exit_125_without_running_and_clean_up() {
            let Some(h) = Host::new() else { return };
            let x = b64("x");
            for protocol in [
                format!("@..={x}\n.\n"),
                format!("@a/b={x}\n.\n"),
                format!("@-a={x}\n.\n"),
                format!("@NUL={x}\n.\n"),
                format!("@ok={x}\nA B={x}\n.\n"),
                format!("1A={x}\n.\n"),
                "A=%%%\n.\n".to_owned(),
                "noequals\n.\n".to_owned(),
                format!("A={x}\n"),
            ] {
                let (code, out, err) = h.run(RemoteShell::Cmd, "echo ran", true, &protocol);
                assert_eq!(code, 125, "{protocol:?}: {out}{err}");
                assert!(err.contains("sesa: ") && !out.contains("ran"), "{out}{err}");
                assert_eq!(h.leftovers(), 0, "{protocol:?}");
            }
            // without files a file line is an invalid variable name
            let (code, _, err) =
                h.run(RemoteShell::Cmd, "echo ran", false, &format!("@a={x}\n.\n"));
            assert!(code == 125 && err.contains("invalid variable name"), "{err}");
        }
    }

    /// The real thing on the Windows runner: the bootstrap through `cmd /c`, the script and the
    /// protocol on stdin.
    #[cfg(windows)]
    mod windows {
        use super::*;
        use std::io::Write as _;
        use std::os::windows::process::CommandExt as _;
        use std::process::{Command, Stdio};

        fn b64(s: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(s)
        }

        /// Windows PowerShell 5.1 runs here: wine only ships a stub. Never skipped in CI (`CI`
        /// is set on the hosted runners), so a broken wrapper cannot hide behind the probe.
        fn powershell_runs() -> bool {
            static RUNS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let runs = *RUNS.get_or_init(|| {
                Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-Command", "exit 3"])
                    .stdin(Stdio::null())
                    .output()
                    .is_ok_and(|o| o.status.code() == Some(3))
            });
            assert!(runs || std::env::var_os("CI").is_none(), "Windows PowerShell does not run");
            if !runs {
                eprintln!("skipped: Windows PowerShell does not run here (wine)");
            }
            runs
        }

        fn run(shell: RemoteShell, command: &str, files: bool, stdin: &str) -> (i32, String) {
            let line = bootstrap_line();
            let stdin = format!("{}\n{stdin}", script_line(shell, command, files).unwrap());
            let mut c = Command::new("cmd.exe")
                .raw_arg(format!("/d /s /c \"{line}\""))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
            let o = c.wait_with_output().unwrap();
            (
                o.status.code().unwrap(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            )
        }

        #[test]
        fn delivers_values_and_files_and_passes_the_exit_code() {
            if !powershell_runs() {
                return;
            }
            let stdin =
                format!("@cfg={}\nSESA_T={}\n.\n", b64("from-the-file"), b64("v\u{e4}lue 1"));
            for (shell, command) in [
                (
                    RemoteShell::Cmd,
                    "echo \"%SESA_T%\" & type \"%SESA_FILES%\\cfg\" & echo. & echo dir=%SESA_FILES% & exit 7",
                ),
                (
                    RemoteShell::Powershell,
                    "$env:SESA_T; Get-Content \"$env:SESA_FILES\\cfg\"; \"dir=$env:SESA_FILES\"; exit 7",
                ),
            ] {
                let (code, out) = run(shell, command, true, &stdin);
                assert_eq!(code, 7, "{shell:?}: {out}");
                assert!(out.contains("v\u{e4}lue 1"), "{shell:?}: {out}");
                assert!(out.contains("from-the-file"), "{shell:?}: {out}");
                let dir = out.split("dir=").nth(1).unwrap().lines().next().unwrap();
                assert!(!std::path::Path::new(dir.trim()).exists(), "{dir}");
            }
        }

        #[test]
        fn runs_long_commands() {
            if !powershell_runs() {
                return;
            }
            let long = "x".repeat(20_000);
            let (code, out) = run(
                RemoteShell::Powershell,
                &format!("$a='{long}'; \"len=$($a.Length) $env:A\""),
                false,
                &format!("A={}\n.\n", b64("value")),
            );
            assert_eq!(code, 0, "{out}");
            assert!(out.contains("len=20000 value"), "{out}");
            let long = "x".repeat(7000);
            let (code, out) = run(
                RemoteShell::Cmd,
                &format!("echo {long}"),
                false,
                &format!("A={}\n.\n", b64("value")),
            );
            assert_eq!(code, 0, "{out}");
            assert!(out.contains(&long), "{out}");
        }

        #[test]
        fn exit_codes_without_an_explicit_exit() {
            if !powershell_runs() {
                return;
            }
            for (command, want) in
                [("cmd /c exit 5", 5), ("Get-Item C:\\nope-sesa", 1), ("'ok'", 0)]
            {
                let (code, out) =
                    run(RemoteShell::Powershell, command, false, &format!("A={}\n.\n", b64("v")));
                assert_eq!(code, want, "{command}: {out}");
            }
        }

        #[test]
        fn refuses_bad_names() {
            if !powershell_runs() {
                return;
            }
            for stdin in [
                format!("@..\\x={}\n.\n", b64("x")),
                format!("A B={}\n.\n", b64("x")),
                "A=eA==\n".to_owned(),
            ] {
                let (code, out) = run(RemoteShell::Cmd, "echo ran", true, &stdin);
                assert_eq!(code, 125, "{stdin:?}: {out}");
                assert!(out.contains("sesa: ") && !out.contains("ran"), "{out}");
            }
        }
    }
}

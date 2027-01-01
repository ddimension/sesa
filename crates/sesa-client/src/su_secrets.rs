//! Secrets and files for `ssh_su_exec` (ADR 0038, package S1b).
//!
//! The su run itself has a pseudo terminal as its only input channel (the su password goes
//! through it), so secret values never travel through it. A non-PTY ssh connection (same login,
//! same hardening as `ssh_exec`) stages them and stays open for the whole run:
//!
//! 1. **stage** (as the ssh user): `umask 077; mktemp -d` creates a private directory owned by
//!    the ssh user; the env file (`NAME='<quoted value>'` lines) and the rendered files are
//!    written into it from the call's stdin (base64 lines, closed by a line `.`). Unless the su
//!    user is `root`, the directory and the files are then made readable for the su user only
//!    with POSIX ACLs (`setfacl -m u:USER:rx` on the directory, `u:USER:r` on each file).
//!    Without `setfacl`, or when it fails, the run is refused: the directory is never made
//!    world- or group-readable. The script prints the directory and then BLOCKS on stdin.
//! 2. **run** (as the su user, on the pty; a second ssh login): `set -a; . DIR/.sesa-env;
//!    set +a;` before the command; `{{file:NAME}}` is replaced by `DIR/NAME`.
//! 3. **cleanup**: the client sends `done` (or the connection ends: a crashed client, a lost
//!    network, a signal) and the stage script removes the directory (`trap ... EXIT HUP INT
//!    TERM`). No third login is needed. The su user only reads; the directory stays owned by
//!    the ssh user. A cleanup that fails or is not confirmed is reported in the result and in
//!    the audit.
//!
//! Residual risk: root and the ssh user of the remote host can read the files during the run
//! (as with the files of `ssh_exec`); a killed remote sshd or a crash of the remote host can
//! leave the directory (it lives in the ssh user's `TMPDIR`, mode 0700).

use sesa_platform::stdio::{self, Streams};
use std::time::Duration;

use base64::Engine as _;
use zeroize::Zeroizing;

use crate::exec::{ExecError, Signals, shell_quote};
use crate::ssh_exec::{
    MAX_REMOTE_FILE, MAX_REMOTE_FILES_TOTAL, Payload, RemoteFile, SshPlan, valid_env_name,
    valid_remote_file_name,
};

/// Name of the env file in the private remote directory.
pub const ENV_FILE: &str = ".sesa-env";

/// Start of the warning (and audit note) when the remote directory could not be removed.
pub const CLEANUP_FAILED: &str = "the private remote directory could not be removed";

/// How long the stage call may take until the directory is reported.
const AUX_TIMEOUT: Duration = Duration::from_secs(60);

/// Remote stage script (POSIX sh; needs `base64 -d`, `mktemp -d` and a builtin `printf`, so a
/// secret never appears in an argument list; `setfacl` and a traversable parent chain unless
/// the su user is root; default or inherited ACLs of the new directory are cleared first). `$1`: the su user for the ACL, empty for root. Reads `@NAME=<base64>` lines
/// from stdin until a line `.` (anything else, including end of input, is an error), prints
/// the directory, then blocks on stdin until the client sends a line or closes the connection.
/// The directory is removed on every exit path (`EXIT`; `HUP`/`INT`/`TERM` exit).
pub const STAGE_SCRIPT: &str = r#"umask 077
d=$(mktemp -d) || exit 125
case $d in ""|[!/]*|*[!A-Za-z0-9/._-]*) rm -rf -- "$d"; echo "sesa: unexpected temporary directory name" >&2; exit 125;; esac
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
fail() { echo "sesa: $1" >&2; exit "$2"; }
case $(command -v printf 2>/dev/null) in printf) ;; *) fail "printf is not a shell builtin here: the secrets would appear in a process argument list" 125;; esac
fl=
ok=
while IFS= read -r l; do
[ "$l" = . ] && { ok=1; break; }
case $l in @*) ;; *) fail "invalid input" 125;; esac
l=${l#@}
n=${l%%=*}
b=${l#*=}
case $n in ""|-*|.|..|*[!A-Za-z0-9._-]*) fail "invalid file name" 125;; esac
printf %s "$b" | base64 -d >"$d/$n" || fail "cannot write the files" 125
fl="$fl $n"
done
[ -n "$ok" ] || fail "incomplete input" 125
printf "SESA_FILES='%s'\n" "$d" >>"$d/.sesa-env" || fail "cannot write the env file" 125
if [ -n "$1" ]; then
p=${d%/*}
while [ -n "$p" ]; do
[ -n "$(find -L "$p" -maxdepth 0 -perm -001 2>/dev/null)" ] || fail "the directory $p is not traversable by others, so $1 cannot reach the secrets in $d: set TMPDIR for the ssh user to a directory that is (for example /tmp)" 126
p=${p%/*}
done
command -v setfacl >/dev/null 2>&1 || fail "setfacl (package acl) is not installed on the remote host: the secrets cannot be made readable for $1 only, so sesa does not deliver them" 126
setfacl -b "$d" || fail "setfacl failed on the remote host (no ACL support?): the secrets cannot be made readable for $1 only, so sesa does not deliver them" 126
setfacl -m "u:$1:rx" "$d" || fail "setfacl failed on the remote host (no ACL support?): the secrets cannot be made readable for $1 only, so sesa does not deliver them" 126
for n in $fl; do
setfacl -m "u:$1:r" "$d/$n" || fail "setfacl failed on the remote host (no ACL support?): the secrets cannot be made readable for $1 only, so sesa does not deliver them" 126
done
fi
printf '%s\n' "$d" || fail "cannot report the directory" 125
IFS= read -r l
exit 0"#;

/// The remote command line of the stage call. `su_user` `root` needs no ACL.
#[must_use]
pub fn stage_command(su_user: &str) -> String {
    let acl_user = if su_user == "root" { "" } else { su_user };
    format!("sh -c {} sesa-stage {}", shell_quote(STAGE_SCRIPT), shell_quote(acl_user))
}

/// The env file: one `NAME='value'` line per value (POSIX single-quote quoting), for
/// `set -a; . FILE`.
///
/// # Errors
///
/// Returns a message for an invalid or reserved variable name.
pub fn env_file(env: &[(String, String)]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    for (n, v) in env {
        if !valid_env_name(n) {
            return Err(format!("`{n}` is not a valid environment variable name"));
        }
        if n == "SESA_FILES" {
            return Err("SESA_FILES is reserved for the directory of the files".into());
        }
        out.extend_from_slice(n.as_bytes());
        out.push(b'=');
        // always quoted, also plain words: `shell_quote` leaves safe words bare, which is fine
        // to source but the uniform form is easier to test and read
        out.extend_from_slice(format!("'{}'", v.replace('\'', "'\\''")).as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

/// The stdin payload of the stage call: the env file and the files as `@NAME=<base64>` lines,
/// closed by a line `.`.
///
/// # Errors
///
/// Returns a message for a bad file name or files over the size limits.
pub fn stage_payload(env: &[(String, String)], files: &[RemoteFile]) -> Result<Payload, String> {
    let mut payload = Zeroizing::new(Vec::new());
    let mut total = 0usize;
    let mut line = |name: &str, content: &[u8]| {
        payload.push(b'@');
        payload.extend_from_slice(name.as_bytes());
        payload.push(b'=');
        payload.extend_from_slice(
            base64::engine::general_purpose::STANDARD.encode(content).as_bytes(),
        );
        payload.push(b'\n');
    };
    for f in files {
        if !valid_remote_file_name(&f.name) {
            return Err(format!(
                "`{}` cannot be a file name on the remote host (use letters, digits, `.`, `_` and `-`)",
                f.name
            ));
        }
        if f.name == ENV_FILE || f.name.starts_with(".sesa-") {
            return Err(format!("the file name `{}` is reserved", f.name));
        }
        if f.content.len() > MAX_REMOTE_FILE {
            return Err(format!(
                "the rendered file `{}` is larger than {} KiB",
                f.name,
                MAX_REMOTE_FILE / 1024
            ));
        }
        total += f.content.len();
        if total > MAX_REMOTE_FILES_TOTAL {
            return Err(format!(
                "the rendered files are larger than {} KiB together",
                MAX_REMOTE_FILES_TOTAL / 1024
            ));
        }
        line(&f.name, &f.content);
    }
    let env = env_file(env)?;
    line(ENV_FILE, &env);
    payload.extend_from_slice(b".\n");
    Ok(payload)
}

/// The directory printed by the stage call, validated: absolute, plain characters only (so it
/// needs no quoting in the env file), no `..`, at least two components (never `/` or `/tmp`).
///
/// # Errors
///
/// Returns a message if the directory name is unsafe.
pub fn parse_stage_output(out: &str) -> Result<String, String> {
    let d = out.trim_end_matches('\n');
    let ok = d.starts_with('/')
        && d.len() <= 200
        && d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
        && !d.contains("//")
        && d.split('/').all(|p| p != ".." && p != ".")
        && d.trim_end_matches('/').matches('/').count() >= 2;
    if ok {
        Ok(d.trim_end_matches('/').to_owned())
    } else {
        Err("the remote host returned an unexpected directory name".into())
    }
}

/// The command inside su: sources the env file, then runs `command` with `{{file:NAME}}`
/// replaced by the remote path.
#[must_use]
pub fn inner_command(dir: &str, command: &str, files: &[RemoteFile]) -> String {
    let mut c = command.to_owned();
    for f in files {
        c = c.replace(
            &format!("{{{{file:{}}}}}", f.name),
            &shell_quote(&format!("{dir}/{}", f.name)),
        );
    }
    format!("set -a; . {} || exit 126; set +a; {c}", shell_quote(&format!("{dir}/{ENV_FILE}")))
}

/// Last non-blank line without control characters, capped for messages.
fn last_line(s: &str) -> String {
    s.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect()
}

/// How long ssh gets to confirm the cleanup after `done`.
const FINISH_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the waits of stage and finish look for INT/TERM/HUP.
const POLL: Duration = Duration::from_millis(100);

/// How long the cleanup confirmation may still take once a signal arrived.
const SIGNAL_GRACE: Duration = Duration::from_secs(3);

/// Result of [`stage`]: the open session, or the signal that arrived while staging (the
/// connection is closed, the remote script removes the directory).
pub(crate) enum Staged {
    /// The session is open.
    Ready(Box<StageSession>),
    /// A signal arrived; the number is kept for the exit code.
    Interrupted(i32),
}

/// Awaits `f`, looking for a signal every [`POLL`]: `Err(signal)` when one arrived first.
async fn wait_or_signal<F: std::future::Future>(
    f: F,
    sigs: &mut Signals,
) -> Result<F::Output, i32> {
    tokio::pin!(f);
    loop {
        tokio::select! {
            o = &mut f => return Ok(o),
            () = tokio::time::sleep(POLL) => {
                if let Some(n) = sigs.pending() {
                    return Err(n);
                }
            }
        }
    }
}

/// The open stage connection: the remote private directory exists as long as this lives.
/// Dropping it without [`StageSession::finish`] kills ssh; the remote script then sees the end
/// of its input and removes the directory itself.
pub struct StageSession {
    /// Non-PTY ssh running the stage script.
    child: tokio::process::Child,
    /// Writing `done` or closing it triggers the cleanup.
    stdin: Option<sesa_platform::stdio::ChildIn>,
    /// Collects stderr for error messages.
    stderr: tokio::task::JoinHandle<String>,
    /// Validated remote directory.
    dir: String,
    /// Windows: the job of the ssh process; dropping it ends what is left of it.
    _group: crate::sys::Group,
}

impl std::fmt::Debug for StageSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageSession").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl StageSession {
    /// The remote directory (validated).
    #[must_use]
    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Tells the remote script to remove the directory and waits (bounded) for it. The error
    /// text is for the result and the audit.
    ///
    /// A signal during the wait shortens it ([`SIGNAL_GRACE`]); the connection is closed then,
    /// which makes the remote script remove the directory as well.
    pub(crate) async fn finish(mut self, sigs: &mut Signals) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        if let Some(mut si) = self.stdin.take() {
            let _ = si.write_all(b"done\n").await;
            let _ = si.shutdown().await;
        }
        let waited = {
            let deadline = tokio::time::Instant::now() + FINISH_TIMEOUT;
            let mut grace = deadline;
            let child = &mut self.child;
            let fut = child.wait();
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    r = &mut fut => break Some(r),
                    () = tokio::time::sleep_until(grace.min(deadline)) => break None,
                    () = tokio::time::sleep(POLL) => {
                        if sigs.pending().is_some() {
                            grace = tokio::time::Instant::now() + SIGNAL_GRACE;
                        }
                    }
                }
            }
        };
        match waited.ok_or(()) {
            Err(()) => {
                let _ = self.child.start_kill();
                Err("the removal was not confirmed (the ssh connection did not end in time; the remote script removes the directory when the connection closes)".into())
            }
            Ok(Err(e)) => Err(format!("cannot wait for ssh: {e}")),
            Ok(Ok(st)) if st.success() => Ok(()),
            Ok(Ok(st)) => {
                let why = tokio::time::timeout(Duration::from_secs(2), &mut self.stderr)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                Err(format!(
                    "exit {}: {}",
                    st.code().map_or_else(|| "signal".to_owned(), |c| c.to_string()),
                    last_line(&why)
                ))
            }
        }
    }
}

/// Opens the stage connection: creates the private remote directory, writes env file and
/// files, grants the su user read access (ACL) and returns the open session. The ssh call gets
/// the environment of the run (askpass, sshpass, no agent tokens), keep-alive packets, and its
/// own process group.
pub(crate) async fn stage(
    spec: &crate::exec::ExecSpec,
    plan: &SshPlan,
    su_user: &str,
    env: &[(String, String)],
    files: &[RemoteFile],
    sigs: &mut Signals,
) -> Result<Staged, ExecError> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let payload = stage_payload(env, files).map_err(ExecError::Usage)?;
    let deliver = |e: String| ExecError::Usage(format!("cannot deliver the secrets: {e}"));
    let mut argv = Vec::new();
    if plan.sshpass_id.is_some() {
        argv.extend([plan.sshpass_name(), "-e".to_owned()]);
    }
    let mut prefix = plan.prefix.clone();
    match prefix.get(1).map(String::as_str) {
        Some("-tt") => "-T".clone_into(&mut prefix[1]),
        Some("-T") => {}
        _ => return Err(deliver("internal: unexpected ssh prefix".into())),
    }
    // the connection idles during the run: keep NAT and firewalls from dropping it (the
    // directory would be removed early)
    prefix.splice(2..2, ["-o".to_owned(), "ServerAliveInterval=30".to_owned()]);
    argv.extend(prefix);
    argv.push(stage_command(su_user));
    let mut c = tokio::process::Command::new(&argv[0]);
    c.args(&argv[1..]);
    crate::exec::apply_spawn_env(&mut c, spec);
    c.kill_on_drop(true);
    let cannot_run = |e: std::io::Error| deliver(format!("cannot run ssh: {e}"));
    let all = Streams { stdin: true, stdout: true, stderr: true };
    let prepared = stdio::prepare(&mut c, all, true).await.map_err(cannot_run)?;
    let (mut child, group) = crate::sys::spawn(&mut c, true).map_err(cannot_run)?;
    let pipes = prepared.attach(&mut c, &mut child);
    let (Some(mut stdin), Some(stdout), Some(mut stderr)) =
        (pipes.stdin, pipes.stdout, pipes.stderr)
    else {
        return Err(deliver("internal: ssh pipes missing".into()));
    };
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(8192).read_to_end(&mut buf).await;
        // keep draining so ssh never blocks on a full pipe
        let mut sink = [0u8; 1024];
        while stderr.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        String::from_utf8_lossy(&buf).into_owned()
    });
    let first = wait_or_signal(
        tokio::time::timeout(AUX_TIMEOUT, async {
            // a broken pipe (ssh failed early) shows as the end of stdout and the exit code
            let _ = stdin.write_all(&payload).await;
            let _ = stdin.flush().await;
            let mut line = String::new();
            let n = tokio::io::BufReader::new(stdout.take(512)).read_line(&mut line).await;
            (n, line)
        }),
        sigs,
    )
    .await;
    let first = match first {
        Ok(f) => f,
        Err(n) => {
            // close the connection: the remote script removes the directory at once
            drop(stdin);
            let _ = tokio::time::timeout(SIGNAL_GRACE, child.wait()).await;
            return Ok(Staged::Interrupted(n));
        }
    };
    let line = match first {
        Err(_) => return Err(deliver("the ssh call timed out".into())),
        Ok((Ok(n), line)) if n > 0 && line.ends_with('\n') => line,
        Ok(_) => {
            // ssh ended without a directory: report its exit code and message
            let code = tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|s| s.code());
            let why = tokio::time::timeout(Duration::from_secs(2), stderr_task)
                .await
                .ok()
                .and_then(Result::ok)
                .map_or_default(|e| last_line(&e));
            return Err(ExecError::Usage(format!(
                "cannot deliver the secrets to the remote host (exit {}): {}",
                code.map_or_else(|| "signal".to_owned(), |c| c.to_string()),
                if why.is_empty() { "no message" } else { &why }
            )));
        }
    };
    let dir = parse_stage_output(&line).map_err(ExecError::Usage)?;
    Ok(Staged::Ready(Box::new(StageSession {
        child,
        stdin: Some(stdin),
        stderr: stderr_task,
        dir,
        _group: group,
    })))
}

// Unix only: runs the remote scripts with `/bin/sh` and raises signals.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn rf(n: &str, c: &str) -> RemoteFile {
        RemoteFile { name: n.into(), content: Zeroizing::new(c.as_bytes().to_vec()) }
    }

    #[test]
    fn env_file_quotes_every_value_for_sourcing() {
        let f = env_file(&[
            ("A".into(), "plain".into()),
            ("B".into(), "it's $x `y` \"z\"\nnext".into()),
            ("C".into(), String::new()),
        ])
        .unwrap();
        let t = String::from_utf8(f.to_vec()).unwrap();
        assert_eq!(t, "A='plain'\nB='it'\\''s $x `y` \"z\"\nnext'\nC=''\n");
        assert!(env_file(&[("bad name".into(), "x".into())]).is_err());
        assert!(env_file(&[("SESA_FILES".into(), "x".into())]).is_err());
    }

    #[test]
    fn the_env_file_survives_a_real_shell() {
        let dir = tempfile::tempdir().unwrap();
        let vals = [
            ("V1".to_owned(), "it's \"q\" $HOME `id` \\ end\n\n".to_owned()),
            ("V2".to_owned(), "a b".to_owned()),
        ];
        let f = env_file(&vals).unwrap();
        let p = dir.path().join("e");
        std::fs::write(&p, f.as_slice()).unwrap();
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                ". {}; printf %s \"$V1\" | od -An -c | tr -d ' \\n'; printf '|%s' \"$V2\"",
                shell_quote(&p.display().to_string())
            ))
            .output()
            .unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        assert!(s.ends_with("|a b"), "{s}");
        assert!(s.contains("\\n\\n|a b") && s.starts_with("it'"), "{s}");
    }

    #[test]
    fn payload_carries_files_and_the_env_file_and_rejects_bad_names() {
        let p = stage_payload(&[("K".into(), "v".into())], &[rf("app.conf", "x")]).unwrap();
        let t = String::from_utf8(p.to_vec()).unwrap();
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("@app.conf="));
        assert!(lines[1].starts_with("@.sesa-env="));
        assert_eq!(lines[2], ".");
        assert!(!t.contains("='v'") && !t.contains(" v"), "values are base64");
        for bad in ["a b", "-x", "..", ".sesa-env", ".sesa-x", "a/b", ""] {
            assert!(stage_payload(&[], &[rf(bad, "x")]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn acl_only_for_a_non_root_su_user() {
        let root = stage_command("root");
        assert!(root.ends_with(" sesa-stage ''"), "{root}");
        let pg = stage_command("postgres");
        assert!(pg.ends_with(" sesa-stage postgres"), "{pg}");
        // the script grants exactly the su user, never group or other
        assert!(STAGE_SCRIPT.contains(r#"setfacl -m "u:$1:rx" "$d""#));
        assert!(STAGE_SCRIPT.contains(r#"setfacl -m "u:$1:r" "$d/$n""#));
        assert!(!STAGE_SCRIPT.contains("chmod") && !STAGE_SCRIPT.contains("o+r"));
        assert!(STAGE_SCRIPT.contains("umask 077"));
        assert!(STAGE_SCRIPT.contains("trap 'rm -rf -- \"$d\"' EXIT"));
    }

    #[test]
    fn the_stage_output_is_validated_before_it_is_used() {
        assert_eq!(parse_stage_output("/tmp/tmp.AbC123\n").unwrap(), "/tmp/tmp.AbC123");
        for bad in [
            "",
            "/",
            "/tmp",
            "tmp.x",
            "/tmp/../etc",
            "/tmp/a b",
            "/tmp/a'b",
            "/tmp//x",
            "/tmp/x;rm",
            "/tmp/$x",
            "/tmp/a\n/b",
        ] {
            assert!(parse_stage_output(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_inner_command_sources_the_env_file_and_substitutes_files() {
        let c = inner_command(
            "/tmp/tmp.x",
            "app --conf {{file:app.conf}} --again {{file:app.conf}}",
            &[rf("app.conf", "x")],
        );
        assert_eq!(
            c,
            "set -a; . /tmp/tmp.x/.sesa-env || exit 126; set +a; app --conf /tmp/tmp.x/app.conf --again /tmp/tmp.x/app.conf"
        );
        let c = inner_command("/tmp/tmp.x", "id", &[]);
        assert!(c.ends_with("set +a; id"));
    }

    /// The builtin check must not depend on the language of `type` (bash translates it): run
    /// the check line of the script under bash and dash with a German locale.
    #[test]
    fn the_printf_builtin_check_does_not_depend_on_the_locale() {
        let line =
            STAGE_SCRIPT.lines().find(|l| l.contains("printf is not a shell builtin")).unwrap();
        let script = format!("fail() {{ echo \"FAIL $1\"; exit 9; }}\n{line}\necho OK");
        for sh in ["/bin/sh", "/bin/bash"] {
            if !std::path::Path::new(sh).exists() {
                continue;
            }
            let out = std::process::Command::new(sh)
                .args(["-c", &script])
                .env("LC_ALL", "de_DE.UTF-8")
                .env("LANG", "de_DE.UTF-8")
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "OK",
                "{sh}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// A locally running stage script with its stdin still open.
    struct Run {
        child: std::process::Child,
        out: std::io::BufReader<std::process::ChildStdout>,
    }

    /// Starts the stage script with `payload` written (stdin stays open); `path` is the PATH of
    /// the script.
    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn start_stage(user: &str, payload: &[u8], path: &str, tmp: &std::path::Path) -> Run {
        use std::io::Write;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", STAGE_SCRIPT, "sesa-stage", if user == "root" { "" } else { user }])
            .env("PATH", path)
            .env("TMPDIR", tmp)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(payload).unwrap();
        // watchdog: a script that waits for input forever must not hang the test run
        let pid = child.id();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(30));
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(std::process::Stdio::null())
                .status();
        });
        let out = std::io::BufReader::new(child.stdout.take().unwrap());
        Run { child, out }
    }

    impl Run {
        /// The first stdout line (the directory), empty when the script ended without one.
        #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
        fn dir_line(&mut self) -> String {
            use std::io::BufRead;
            let mut l = String::new();
            self.out.read_line(&mut l).unwrap();
            l
        }

        /// Ends the script: `done` line, end of input (`done` false), or a signal.
        #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
        fn end(mut self, how: &str) -> (i32, String) {
            use std::io::{Read, Write};
            match how {
                "done" => {
                    let mut si = self.child.stdin.take().unwrap();
                    si.write_all(b"done\n").unwrap();
                }
                "eof" => drop(self.child.stdin.take()),
                sig => {
                    let st = std::process::Command::new("kill")
                        .args([&format!("-{sig}"), &self.child.id().to_string()])
                        .status()
                        .unwrap();
                    assert!(st.success());
                }
            }
            let mut err = String::new();
            self.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            let st = self.child.wait().unwrap();
            (st.code().unwrap_or(-1), err)
        }
    }

    /// Runs a stage that must fail: (exit code, stdout, stderr).
    fn run_stage_failing(
        user: &str,
        payload: &[u8],
        path: &str,
        tmp: &std::path::Path,
    ) -> (i32, String, String) {
        let mut r = start_stage(user, payload, path, tmp);
        // the client's input is complete (or cut off): the connection's input ends
        drop(r.child.stdin.take());
        let out = r.dir_line();
        let (code, err) = r.end("eof");
        (code, out, err)
    }

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn tool_dir(with_setfacl: Option<&str>) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for t in ["base64", "mktemp", "rm", "find"] {
            // macOS `mktemp -d` ignores `TMPDIR`: a wrapper stands in for the Linux one
            if t == "mktemp" && cfg!(target_os = "macos") {
                write_tool(d.path(), t, "exec /usr/bin/mktemp -d \"$TMPDIR/tmp.XXXXXXXXXX\"");
                continue;
            }
            let p = ["/usr/bin", "/bin"]
                .iter()
                .map(|x| std::path::Path::new(x).join(t))
                .find(|p| p.exists())
                .unwrap();
            std::os::unix::fs::symlink(p, d.path().join(t)).unwrap();
        }
        if let Some(body) = with_setfacl {
            write_tool(d.path(), "setfacl", body);
        }
        d
    }

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn write_tool(dir: &std::path::Path, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A temporary directory whose parents others can traverse (macOS: `$TMPDIR` is private).
    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn traversable_tempdir() -> tempfile::TempDir {
        if cfg!(target_os = "macos") {
            tempfile::tempdir_in("/private/tmp").unwrap()
        } else {
            tempfile::tempdir().unwrap()
        }
    }

    /// The su user must be able to traverse the temporary directory's parents.
    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn open_dir(p: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    fn entries(tmp: &std::path::Path) -> usize {
        std::fs::read_dir(tmp).unwrap().count()
    }

    #[test]
    fn the_stage_script_refuses_without_setfacl_and_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt;
        let tools = tool_dir(None);
        let tmp = traversable_tempdir();
        open_dir(tmp.path());
        let path = tools.path().display().to_string();
        let payload = stage_payload(&[("K".into(), "v".into())], &[rf("f", "x")]).unwrap();
        let (code, out, err) = run_stage_failing("postgres", &payload, &path, tmp.path());
        assert_eq!(code, 126, "{err}");
        assert_eq!(out, "");
        assert!(err.contains("setfacl") && err.contains("postgres"), "{err}");
        assert_eq!(entries(tmp.path()), 0, "the directory is removed again");
        // root needs no ACL: works without setfacl
        let mut r = start_stage("root", &payload, &path, tmp.path());
        let line = r.dir_line();
        let dir = parse_stage_output(&line).unwrap();
        assert!(std::path::Path::new(&dir).join(".sesa-env").exists());
        assert!(std::path::Path::new(&dir).join("f").exists());
        let env = std::fs::read_to_string(format!("{dir}/.sesa-env")).unwrap();
        assert_eq!(env, format!("K='v'\nSESA_FILES='{dir}'\n"));
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(format!("{dir}/f")).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // the script blocks (the directory stays) until the client says `done`
        std::thread::sleep(Duration::from_millis(300));
        assert!(std::path::Path::new(&dir).exists());
        let (code, err) = r.end("done");
        assert_eq!(code, 0, "{err}");
        assert_eq!(entries(tmp.path()), 0, "removed after `done`");
    }

    #[test]
    fn the_directory_is_removed_when_the_connection_ends_or_the_script_is_signalled() {
        let tools = tool_dir(None);
        let path = tools.path().display().to_string();
        let payload = stage_payload(&[("K".into(), "v".into())], &[]).unwrap();
        for how in ["eof", "TERM", "HUP", "INT"] {
            let tmp = tempfile::tempdir().unwrap();
            let mut r = start_stage("root", &payload, &path, tmp.path());
            let dir = parse_stage_output(&r.dir_line()).unwrap();
            assert!(std::path::Path::new(&dir).exists());
            let (code, err) = r.end(how);
            assert!(code == 0 || code == 1 || code > 128, "{how}: {code} {err}");
            assert_eq!(entries(tmp.path()), 0, "{how}: the directory is gone");
        }
    }

    #[test]
    fn truncated_or_malformed_input_is_an_error_and_leaves_nothing_behind() {
        let tools = tool_dir(None);
        let path = tools.path().display().to_string();
        let full = stage_payload(&[("K".into(), "v".into())], &[rf("f", "x")]).unwrap();
        let text = String::from_utf8(full.to_vec()).unwrap();
        // the final `.` is missing, a line is cut off, nothing at all
        let mut cases: Vec<Vec<u8>> = vec![
            text.trim_end_matches(".\n").as_bytes().to_vec(),
            text.as_bytes()[..text.len() / 2].to_vec(),
            Vec::new(),
            b"@f=eA==\nnot a file line\n.\n".to_vec(),
        ];
        cases.push(b"@a b=eA==\n.\n".to_vec());
        for c in cases {
            let tmp = tempfile::tempdir().unwrap();
            let (code, out, err) = run_stage_failing("root", &c, &path, tmp.path());
            assert_eq!(code, 125, "{err}");
            assert!(out.is_empty(), "no directory is reported: {out:?}");
            assert_ne!(err, "");
            assert_eq!(entries(tmp.path()), 0, "{err}");
        }
    }

    #[test]
    fn an_unexpected_directory_name_is_refused() {
        let tools = tool_dir(None);
        let path = tools.path().display().to_string();
        let base = tempfile::tempdir().unwrap();
        let odd = base.path().join("a b");
        std::fs::create_dir(&odd).unwrap();
        let payload = stage_payload(&[], &[]).unwrap();
        let (code, out, err) = run_stage_failing("root", &payload, &path, &odd);
        assert_eq!(code, 125, "{err}");
        assert!(out.is_empty() && err.contains("unexpected temporary directory"), "{err}");
        assert_eq!(entries(&odd), 0);
    }

    #[test]
    fn a_parent_the_su_user_cannot_traverse_is_a_clear_error() {
        use std::os::unix::fs::PermissionsExt;
        let tools = tool_dir(Some("exit 0"));
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let payload = stage_payload(&[], &[rf("f", "x")]).unwrap();
        let (code, out, err) =
            run_stage_failing("dbu", &payload, &tools.path().display().to_string(), tmp.path());
        assert_eq!(code, 126, "{err}");
        assert_eq!(out, "");
        assert!(err.contains("not traversable") && err.contains("TMPDIR"), "{err}");
        assert_eq!(entries(tmp.path()), 0);
    }

    #[test]
    #[allow(unsafe_code, reason = "libc calls to send or observe signals in a test")]
    fn a_waiting_stage_notices_a_signal_promptly() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut sigs = Signals::install(false).unwrap();
            let t = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                // SAFETY: SIGHUP has a handler (ours).
                unsafe { libc::raise(libc::SIGHUP) };
            });
            let r = tokio::time::timeout(
                Duration::from_secs(10),
                wait_or_signal(std::future::pending::<()>(), &mut sigs),
            )
            .await
            .expect("must not hang");
            assert_eq!(r.err(), Some(1));
            t.await.unwrap();
        });
    }

    #[test]
    fn a_failing_setfacl_refuses_and_a_working_one_is_called_per_path() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("acl.log");
        let payload = stage_payload(&[], &[rf("f", "x")]).unwrap();
        let bad = tool_dir(Some("exit 1"));
        let tdir = traversable_tempdir();
        open_dir(tdir.path());
        let (code, _, err) =
            run_stage_failing("dbu", &payload, &bad.path().display().to_string(), tdir.path());
        assert_eq!(code, 126, "{err}");
        assert!(err.contains("setfacl failed"), "{err}");
        assert_eq!(entries(tdir.path()), 0);
        let good = tool_dir(Some(&format!("echo \"$@\" >> {}", log.display())));
        let mut r = start_stage("dbu", &payload, &good.path().display().to_string(), tdir.path());
        let dir = parse_stage_output(&r.dir_line()).unwrap();
        let l = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = l.lines().collect();
        assert_eq!(lines.len(), 4, "{l}");
        // inherited or default ACLs of the new directory are cleared first
        assert_eq!(lines[0], format!("-b {dir}"));
        assert_eq!(lines[1], format!("-m u:dbu:rx {dir}"));
        assert!(lines[2..].iter().all(|x| x.starts_with("-m u:dbu:r ")));
        assert!(!l.contains("g:") && !l.contains("o:"));
        let (code, err) = r.end("done");
        assert_eq!(code, 0, "{err}");
        assert_eq!(entries(tdir.path()), 0);
    }
}

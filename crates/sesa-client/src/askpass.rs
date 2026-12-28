//! The askpass helper of `ssh_exec` password logins (ADR 0038, package X3).
//!
//! OpenSSH runs `$SSH_ASKPASS <prompt>` (with `SSH_ASKPASS_REQUIRE=force`, OpenSSH 8.4+, even
//! without a terminal or `DISPLAY`) whenever it needs a password or a one-time code. `ssh_exec`
//! points `SSH_ASKPASS` at a symlink named [`HELPER_NAME`] to the `sesa` binary and
//! `SESA_ASKPASS_SOCKET` at a one-shot socket of `sesad`; `sesa` started under that name calls
//! [`run`]. The daemon decides: it answers only a process below the announcing client, only
//! after the command was approved, only a few prompts per execution, and classifies the prompt
//! (password, one-time code, anything else is refused).
//!
//! Windows: the helper is `sesa-askpass.exe` (`sesa.exe` under that name) and, because named
//! pipes have no half-close, it ends the prompt with a line break and the daemon reads one
//! line. The same helper also puts a jump host's askpass variables in front of that hop's ssh
//! ([`env_wrapper`]): OpenSSH starts a `ProxyCommand` without a shell and Windows has no `env`.
//!
//! Protocol: the helper sends the prompt (one line, at most 1 KiB) and closes its write side;
//! the daemon answers `OK\n<value>` or `ERR\n<message>`. The value goes to stdout, a refusal to
//! stderr with exit code 1. Nothing is written to files or logs.

#[cfg(unix)]
use std::io::Read;
use std::io::Write;
use std::time::Duration;

use zeroize::Zeroizing;

/// Environment variable with the one-shot askpass socket (set for the ssh child only).
pub const ENV_SOCKET: &str = "SESA_ASKPASS_SOCKET";
/// File name (`argv[0]`) under which `sesa` acts as the askpass helper.
pub const HELPER_NAME: &str = "sesa-askpass";

/// True when `argv0` is the helper's name (`.../sesa-askpass`).
#[must_use]
pub fn is_helper_name(argv0: &std::ffi::OsStr) -> bool {
    let p = std::path::Path::new(argv0);
    // `sesa-askpass.exe` on Windows
    let name = if cfg!(windows) { p.file_stem() } else { p.file_name() };
    name.is_some_and(|n| n == HELPER_NAME)
}

/// First argument of the helper in its [`env_wrapper`] role.
pub const ENV_WRAPPER_FLAG: &str = "--sesa-env";

/// The variables [`env_wrapper`] may set.
const WRAPPER_ENV: &[&str] = &["SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", ENV_SOCKET];

/// The parsed call `--sesa-env K=V ... -- PROGRAM ARGS...`: the variables, the program and its
/// arguments. `None` when `args` (without `argv[0]`) is not such a call. OpenSSH passes a
/// prompt as exactly one argument, so a prompt can never be taken for this.
#[expect(
    clippy::type_complexity,
    reason = "private parser with one caller; the tuple borrows the parts of `args`"
)]
fn parse_wrapper(
    args: &[std::ffi::OsString],
) -> Option<(Vec<(String, String)>, &std::ffi::OsString, &[std::ffi::OsString])> {
    if args.len() < 3 || args.first()?.to_str()? != ENV_WRAPPER_FLAG {
        return None;
    }
    let end = args.iter().position(|a| a == "--")?;
    let mut env = Vec::new();
    for a in &args[1..end] {
        let (k, v) = a.to_str()?.split_once('=')?;
        if !WRAPPER_ENV.contains(&k) {
            return None;
        }
        env.push((k.to_owned(), v.to_owned()));
    }
    let (program, rest) = args.get(end + 1..)?.split_first()?;
    Some((env, program, rest))
}

/// The helper as the environment wrapper of a jump host (Windows): runs the OpenSSH of Windows
/// (and nothing else) with the askpass variables of that hop, stdio inherited, and returns its
/// exit code. `None`: `args` is no wrapper call.
#[must_use]
pub fn env_wrapper(args: &[std::ffi::OsString]) -> Option<i32> {
    let (env, program, rest) = parse_wrapper(args)?;
    let trusted = crate::ssh_exec::trusted_program("ssh")
        .is_ok_and(|t| sesa_platform::fs::path_eq(std::path::Path::new(&t), program.as_ref()));
    if !trusted {
        eprintln!("sesa-askpass: only the OpenSSH client of the system is started");
        return Some(1);
    }
    Some(match std::process::Command::new(program).args(rest).envs(env).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("sesa-askpass: cannot run ssh: {e}");
            1
        }
    })
}

/// Parses the daemon's answer: `Ok(value)` or `Err(message)`.
///
/// # Errors
///
/// Returns the daemon's message on `ERR`, or a fixed one for an unexpected answer.
pub fn parse_answer(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(v) = raw.strip_prefix(b"OK\n") {
        return Ok(Zeroizing::new(v.to_vec()));
    }
    if let Some(m) = raw.strip_prefix(b"ERR\n") {
        return Err(String::from_utf8_lossy(m).into_owned());
    }
    Err("sesa: unexpected answer of the daemon".to_owned())
}

/// Runs the helper for `prompt`; returns the process exit code.
#[must_use]
pub fn run(prompt: &str) -> i32 {
    let Some(path) = std::env::var_os(ENV_SOCKET) else {
        eprintln!("sesa-askpass: {ENV_SOCKET} is not set (the helper is only for ssh_exec)");
        return 1;
    };
    match ask(std::path::Path::new(&path), prompt) {
        Ok(v) => {
            let mut out = std::io::stdout().lock();
            if out.write_all(&v).and_then(|()| out.write_all(b"\n")).is_err() {
                return 1;
            }
            let _ = out.flush();
            0
        }
        Err(m) => {
            eprintln!("{m}");
            1
        }
    }
}

/// The prompt as one line without control characters.
fn prompt_line(prompt: &str) -> String {
    prompt.chars().map(|c| if c.is_control() { ' ' } else { c }).take(512).collect()
}

/// The socket timeouts keep ssh from hanging if the daemon stops answering.
#[cfg(unix)]
fn ask(path: &std::path::Path, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut s = std::os::unix::net::UnixStream::connect(path)
        .map_err(|e| format!("sesa-askpass: cannot reach the daemon: {e}"))?;
    let t = Some(Duration::from_secs(20));
    let _ = s.set_read_timeout(t);
    let _ = s.set_write_timeout(t);
    let line = prompt_line(prompt);
    s.write_all(line.as_bytes()).map_err(|e| format!("sesa-askpass: {e}"))?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut raw = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut s)
        .take(70_000)
        .read_to_end(&mut raw)
        .map_err(|e| format!("sesa-askpass: {e}"))?;
    parse_answer(&raw)
}

/// The overall timeout keeps ssh from hanging if the daemon stops answering.
#[cfg(windows)]
fn ask(path: &std::path::Path, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use sesa_ipc::transport::LocalStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let err = |e: std::io::Error| format!("sesa-askpass: {e}");
    let line = format!("{}\n", prompt_line(prompt));
    let talk = async {
        let mut s = LocalStream::connect_any_server(path)
            .await
            .map_err(|e| format!("sesa-askpass: cannot reach the daemon: {e}"))?;
        s.write_all(line.as_bytes()).await.map_err(err)?;
        let mut raw = Zeroizing::new(Vec::new());
        (&mut s).take(70_000).read_to_end(&mut raw).await.map_err(err)?;
        parse_answer(&raw)
    };
    // its own thread: the caller may already run inside a runtime
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(err)?;
                rt.block_on(async {
                    tokio::time::timeout(Duration::from_secs(20), talk)
                        .await
                        .map_err(|_| "sesa-askpass: the daemon did not answer".to_owned())?
                })
            })
            .join()
            .unwrap_or_else(|_| Err("sesa-askpass: internal error".to_owned()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_parsed() {
        assert_eq!(parse_answer(b"OK\nhunter2").unwrap().as_slice(), b"hunter2");
        assert_eq!(parse_answer(b"OK\n").unwrap().as_slice(), b"");
        assert_eq!(parse_answer(b"ERR\nno").unwrap_err(), "no");
        assert!(parse_answer(b"").is_err());
        assert!(parse_answer(b"hunter2").is_err());
    }

    #[test]
    fn wrapper_calls_are_recognized_narrowly() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        let a = os(&[
            ENV_WRAPPER_FLAG,
            "SSH_ASKPASS=x",
            "SESA_ASKPASS_SOCKET=p",
            "--",
            "ssh",
            "-W",
            "h:22",
        ]);
        let (env, program, rest) = parse_wrapper(&a).unwrap();
        assert_eq!(env.len(), 2);
        assert_eq!(program, "ssh");
        assert_eq!(rest.len(), 2);
        // a prompt is one argument; other variables and missing parts are refused
        for bad in [
            os(&["--sesa-env"]),
            os(&["Password: "]),
            os(&["--sesa-env SSH_ASKPASS=x -- ssh"]),
            os(&[ENV_WRAPPER_FLAG, "PATH=x", "--", "ssh"]),
            os(&[ENV_WRAPPER_FLAG, "SSH_ASKPASS=x", "--"]),
            os(&[ENV_WRAPPER_FLAG, "SSH_ASKPASS=x", "ssh"]),
        ] {
            assert!(parse_wrapper(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn helper_name() {
        assert!(is_helper_name("/run/user/1/sesa-ssh-x/sesa-askpass".as_ref()));
        assert!(is_helper_name("sesa-askpass".as_ref()));
        assert!(!is_helper_name("/usr/bin/sesa".as_ref()));
        assert!(!is_helper_name("sesa-askpass2".as_ref()));
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread")]
    async fn talks_to_a_pipe() {
        use sesa_ipc::transport::LocalListener;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let sock = std::env::temp_dir().join(format!("sesa-ap-{}", uuid::Uuid::new_v4().simple()));
        let l = LocalListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let c = l.accept().await.unwrap();
            let mut c = tokio::io::BufReader::new(c);
            let mut p = String::new();
            c.read_line(&mut p).await.unwrap();
            assert_eq!(p, "Password: \n");
            c.write_all(b"OK\ndummy-pass").await.unwrap();
            c.shutdown().await.unwrap();
        });
        let v =
            tokio::task::spawn_blocking(move || ask(&sock, "Password: ")).await.unwrap().unwrap();
        assert_eq!(v.as_slice(), b"dummy-pass");
        server.await.unwrap();
    }

    // Unix only: the Windows protocol ends the prompt with a line break (see above).
    #[cfg(unix)]
    #[test]
    fn talks_to_a_socket() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("sesa-ap-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("a.sock");
        let l = UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut p = Vec::new();
            c.read_to_end(&mut p).unwrap();
            assert_eq!(p, b"Password: ");
            c.write_all(b"OK\ndummy-pass").unwrap();
        });
        let v = ask(&sock, "Password: ").unwrap();
        assert_eq!(v.as_slice(), b"dummy-pass");
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}

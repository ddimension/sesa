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
//! Protocol: the helper sends the prompt (one line, at most 1 KiB) and closes its write side;
//! the daemon answers `OK\n<value>` or `ERR\n<message>`. The value goes to stdout, a refusal to
//! stderr with exit code 1. Nothing is written to files or logs.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use zeroize::Zeroizing;

/// Environment variable with the one-shot askpass socket (set for the ssh child only).
pub const ENV_SOCKET: &str = "SESA_ASKPASS_SOCKET";
/// File name (`argv[0]`) under which `sesa` acts as the askpass helper.
pub const HELPER_NAME: &str = "sesa-askpass";

/// True when `argv0` is the helper's name (`.../sesa-askpass`).
pub fn is_helper_name(argv0: &std::ffi::OsStr) -> bool {
    std::path::Path::new(argv0)
        .file_name()
        .is_some_and(|n| n == HELPER_NAME)
}

/// Parses the daemon's answer: `Ok(value)` or `Err(message)`.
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
pub fn run(prompt: &str) -> i32 {
    let Some(path) = std::env::var_os(ENV_SOCKET) else {
        eprintln!("sesa-askpass: {ENV_SOCKET} is not set (the helper is only for ssh_exec)");
        return 1;
    };
    match ask(std::path::Path::new(&path), prompt) {
        Ok(v) => {
            let mut out = std::io::stdout().lock();
            if out
                .write_all(&v)
                .and_then(|()| out.write_all(b"\n"))
                .is_err()
            {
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

fn ask(path: &std::path::Path, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut s = UnixStream::connect(path)
        .map_err(|e| format!("sesa-askpass: cannot reach the daemon: {e}"))?;
    let t = Some(Duration::from_secs(20));
    let _ = s.set_read_timeout(t);
    let _ = s.set_write_timeout(t);
    let line: String = prompt
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect();
    s.write_all(line.as_bytes())
        .map_err(|e| format!("sesa-askpass: {e}"))?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut raw = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut s)
        .take(70_000)
        .read_to_end(&mut raw)
        .map_err(|e| format!("sesa-askpass: {e}"))?;
    parse_answer(&raw)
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
    fn helper_name() {
        assert!(is_helper_name(
            "/run/user/1/sesa-ssh-x/sesa-askpass".as_ref()
        ));
        assert!(is_helper_name("sesa-askpass".as_ref()));
        assert!(!is_helper_name("/usr/bin/sesa".as_ref()));
        assert!(!is_helper_name("sesa-askpass2".as_ref()));
    }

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

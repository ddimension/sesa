//! Test helper for `tests/pty.rs`: runs its arguments with `run_pty`, masking a dummy secret.
//! Env: `PTY_RUNNER_TIMEOUT_MS`, `PTY_RUNNER_CONSOLE` (Windows: open the console as standard
//! handles first, which wine leaves empty); the secret is `dummy-pty-secret-123` (set as `DB_PASS`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

use std::time::Duration;

/// Dummy value the output filter must mask.
const SECRET: &str = "dummy-pty-secret-123";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    #[cfg(windows)]
    if std::env::var_os("PTY_RUNNER_CONSOLE").is_some() {
        open_console();
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let timeout = std::env::var("PTY_RUNNER_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis);
    let cmd = sesa_pty::PtyCommand {
        argv,
        quote_args: false,
        env: vec![("DB_PASS".into(), SECRET.into())],
        env_remove: Vec::new(),
        cwd: None,
        timeout,
        inherit_fds: Vec::new(),
    };
    let filter = |chunk: &[u8], out: &mut Vec<u8>| {
        let s = String::from_utf8_lossy(chunk).replace(SECRET, "<concealed by sesa>");
        out.extend_from_slice(s.as_bytes());
    };
    match sesa_pty::run_pty(cmd, filter, |_| {}).await {
        Ok(o) => {
            println!("RESULT code={} timed_out={}", o.exit_code, o.timed_out);
        }
        Err(e) => {
            eprintln!("ERROR {e:?}");
            std::process::exit(2);
        }
    }
}

/// Points the standard handles at the console of the pseudo terminal.
#[expect(unsafe_code, reason = "std cannot set the standard handles")]
#[cfg(windows)]
fn open_console() {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{
        STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    for (name, which) in [
        ("CONIN$", STD_INPUT_HANDLE),
        ("CONOUT$", STD_OUTPUT_HANDLE),
        ("CONOUT$", STD_ERROR_HANDLE),
    ] {
        let f = std::fs::OpenOptions::new().read(true).write(true).open(name).expect("console");
        // SAFETY: the handle stays open for the rest of the process.
        unsafe {
            SetStdHandle(which, f.into_raw_handle());
        }
    }
}

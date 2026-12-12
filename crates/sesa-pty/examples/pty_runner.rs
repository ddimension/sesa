//! Test helper for `tests/pty.rs`: runs its arguments with `run_pty`, masking a dummy secret.
//! Env: `PTY_RUNNER_TIMEOUT_MS`; the secret is `dummy-pty-secret-123` (set as `DB_PASS`).

use std::time::Duration;

const SECRET: &str = "dummy-pty-secret-123";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let timeout = std::env::var("PTY_RUNNER_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis);
    let cmd = sesa_pty::PtyCommand {
        argv,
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

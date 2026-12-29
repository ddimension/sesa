//! Running commands on the remote host through the user's own `ssh` client.
//!
//! Scripts are fed to `sh -s` on stdin, so the remote login shell (bash, fish, csh) never parses
//! them. Binary data goes through `cat > FILE`. Every remote path is validated before use.

#[cfg(not(windows))]
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// Result of one remote command.
#[derive(Debug, Clone)]
pub struct Out {
    /// Exit code of ssh, 255 if it could not connect.
    pub code: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error, trimmed; empty if passed through.
    pub stderr: String,
}

impl Out {
    /// Whether the command exited with code 0.
    pub const fn ok(&self) -> bool {
        self.code == 0
    }
}

/// Connection to one host. The trait lets the flows run against a test double.
pub trait Transport {
    /// Runs `script` with `sh -s`; stderr is captured.
    fn script(&self, script: &str) -> Result<Out, String>;
    /// Like [`Transport::script`] but with the ssh session's stderr passed through to the user
    /// (pairing prints the code and fingerprint there) and the forwards of the ssh config active.
    fn script_with_forward(&self, script: &str) -> Result<Out, String>;
    /// Writes `data` to the remote file `path` (`cat > path`, mode as the umask gives it).
    fn upload(&self, path: &str, data: &[u8]) -> Result<(), String>;
}

/// The system ssh client.
pub struct RealSsh {
    /// Host or alias.
    pub host: String,
    /// `-F` file instead of the default config.
    pub ssh_config: Option<PathBuf>,
    /// No password prompts (headless or --json).
    pub batch: bool,
}

/// The ssh program (`SESA_REMOTE_SSH` for tests and automation, else `ssh`).
fn ssh_program() -> Result<std::ffi::OsString, String> {
    sesa_client::hub_attach::system_ssh(
        std::env::var_os("SESA_REMOTE_SSH").unwrap_or_else(|| "ssh".into()),
    )
}

/// Rejects characters that could break out of the quoting used in remote scripts.
pub fn safe_remote_path(p: &str) -> Result<(), String> {
    let bad = p.is_empty()
        || p.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '\\' | ';' | '&' | '|' | '<' | '>' | '(' | ')' | '*' | '?'
                )
        });
    if bad { Err(format!("unsupported characters in the remote path {p:?}")) } else { Ok(()) }
}

impl RealSsh {
    /// The `ssh` invocation for the host; `forwards` keeps the configured port forwards.
    fn base(&self, forwards: bool) -> Result<Command, String> {
        let mut c = Command::new(ssh_program()?);
        if let Some(f) = &self.ssh_config {
            c.arg("-F").arg(f);
        }
        // SESA_REMOTE_NO_BATCH: let ssh ask for a password through SSH_ASKPASS (automation, tests).
        if self.batch && std::env::var_os("SESA_REMOTE_NO_BATCH").is_none() {
            c.args(["-o", "BatchMode=yes"]);
        }
        c.args(["-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"]);
        if !forwards {
            // Probes and uploads must not open (or steal) the forward of a running session, and
            // must neither use nor block the multiplexing master of the managed config.
            c.args([
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ControlPath=none",
                "-o",
                "ControlMaster=no",
            ]);
        }
        c.arg("--").arg(&self.host);
        Ok(c)
    }

    /// Runs `cmd` with `stdin` as input and collects its output.
    #[expect(clippy::unused_self, reason = "method of the transport, called like its siblings")]
    fn run(&self, cmd: Command, stdin: &[u8], pass_stderr: bool) -> Result<Out, String> {
        let o = Self::collect(cmd, stdin, pass_stderr)?;
        Ok(Out {
            code: o.status.code().unwrap_or(255),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).trim().to_owned(),
        })
    }

    /// Windows: ssh needs overlapped pipes, and `pass_stderr` must not hand it our own handle.
    #[cfg(windows)]
    fn collect(cmd: Command, stdin: &[u8], pass_stderr: bool) -> Result<Output, String> {
        sesa_platform::stdio::output_blocking(cmd, Some(stdin), pass_stderr)
            .map_err(|e| format!("cannot run ssh: {e}"))
    }

    /// The child with `stdin` written from a thread.
    #[cfg(not(windows))]
    fn collect(mut cmd: Command, stdin: &[u8], pass_stderr: bool) -> Result<Output, String> {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        cmd.stderr(if pass_stderr { Stdio::inherit() } else { Stdio::piped() });
        let mut child = cmd.spawn().map_err(|e| format!("cannot run ssh: {e}"))?;
        let mut si = child.stdin.take().ok_or("no stdin")?;
        let data = stdin.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = si.write_all(&data);
        });
        let o = child.wait_with_output().map_err(|e| e.to_string())?;
        let _ = writer.join();
        Ok(o)
    }
}

impl RealSsh {
    /// Asks the multiplexing master of the host to exit (`ssh -O exit`), best effort: it closes
    /// the forward at once instead of after `ControlPersist`.
    pub fn close_master(&self) {
        let Ok(program) = ssh_program() else { return };
        let mut c = Command::new(program);
        if let Some(f) = &self.ssh_config {
            c.arg("-F").arg(f);
        }
        c.args(["-O", "exit", "--"]).arg(&self.host);
        let _ = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

impl Transport for RealSsh {
    fn script(&self, script: &str) -> Result<Out, String> {
        let mut c = self.base(false)?;
        c.args(["sh", "-s"]);
        self.run(c, script.as_bytes(), false)
    }

    fn script_with_forward(&self, script: &str) -> Result<Out, String> {
        let mut c = self.base(true)?;
        c.args(["sh", "-s"]);
        self.run(c, script.as_bytes(), true)
    }

    fn upload(&self, path: &str, data: &[u8]) -> Result<(), String> {
        safe_remote_path(path)?;
        let mut c = self.base(false)?;
        c.arg(format!("cat > '{path}'"));
        let o = self.run(c, data, false)?;
        if o.ok() {
            Ok(())
        } else {
            Err(format!("upload to {path} failed (exit {}): {}", o.code, o.stderr))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation() {
        assert!(safe_remote_path("/home/a/.local/bin/.sesa.new").is_ok());
        assert!(safe_remote_path("/tmp/a b/c").is_ok());
        for bad in ["", "/a'b", "/a;rm", "/a\nb", "$(x)/a`", "/a\\b"] {
            assert!(safe_remote_path(bad).is_err(), "{bad:?}");
        }
    }
}

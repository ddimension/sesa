//! Runs a command on a pseudo terminal (PTY) for `sesa run --pty`.
//!
//! Output from the pseudo terminal passes through a caller supplied filter (the secret masker)
//! before it reaches our stdout; input from our stdin is forwarded unfiltered. stdout and stderr
//! of the child are merged by the terminal. Our own terminal is put into raw mode (restored by a
//! guard on every exit path, including panics).
//!
//! **Unix:** the child gets the PTY slave as stdin, stdout and stderr and as its controlling
//! terminal (new session, `TIOCSCTTY`); SIGINT, SIGTERM and SIGHUP are forwarded to its process
//! group.
//!
//! **Windows:** `ConPTY` (`CreatePseudoConsole`), the child in a Job Object with
//! `KILL_ON_JOB_CLOSE` (no process of the command outlives the run). Ctrl+C reaches the child as
//! terminal input; Ctrl+Break and closing the console have no signal to forward and end the job
//! (exit codes 143 and 129), a timeout ends it with 137. Batch files (`.cmd`, `.bat`) run through
//! `cmd.exe`, so their arguments must not contain `"`, `%` or line breaks. `ConPTY` does not pass
//! the child's bytes through: it renders its screen and may insert escape sequences (line wrap,
//! runs of blanks), so literal masking of the output is weaker than on Unix.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(any(windows, test))]
mod cmdline;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use std::os::fd::RawFd;
#[cfg(unix)]
pub use unix::{PtySignals, keep_ignored, run_pty, run_pty_with, signal_ignored, stdio_are_ttys};
/// Stand-in for the Unix descriptor type, so [`PtyCommand`] has the same shape everywhere.
#[cfg(windows)]
pub type RawFd = i32;
#[cfg(windows)]
pub use windows::{
    PtySignals, keep_ignored, run_pty, run_pty_with, signal_ignored, stdio_are_ttys,
};

/// What to run.
#[derive(Clone, Default)]
pub struct PtyCommand {
    /// Program and arguments (executed directly, no shell).
    pub argv: Vec<String>,
    /// Windows: quote every argument (needed for MSYS programs such as Git Bash, which expand
    /// wildcards of unquoted arguments). Unix ignores it.
    pub quote_args: bool,
    /// Environment variables to set.
    pub env: Vec<(String, String)>,
    /// Environment variables to remove.
    pub env_remove: Vec<String>,
    /// Working directory; `None` keeps ours.
    pub cwd: Option<PathBuf>,
    /// Kill the process group (Windows: the job) after this long.
    pub timeout: Option<Duration>,
    /// Descriptors (close-on-exec in this process) that the child inherits (`sesa run --file`
    /// memfds). Windows has no memfds: a non-empty list is rejected.
    pub inherit_fds: Vec<RawFd>,
}

// `env` holds injected secrets and the arguments in `argv` can contain one, so both are omitted.
impl std::fmt::Debug for PtyCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyCommand")
            .field("program", &self.argv.first())
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// How a PTY run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyOutcome {
    /// Exit code, `128 + n` after a signal (Windows: after sesa ended the job for it).
    pub exit_code: i32,
    /// Set when the timeout killed the process group.
    pub timed_out: bool,
}

/// Why a PTY run failed.
#[derive(Debug)]
pub enum PtyError {
    /// stdin or stdout of this process is not a terminal.
    NotATty {
        /// `stdin` or `stdout`.
        which: &'static str,
    },
    /// The command could not be started.
    Spawn {
        /// Program that was tried.
        program: String,
        /// Underlying OS error.
        source: io::Error,
    },
    /// PTY, terminal or signal handling failed.
    Io(io::Error),
}

impl std::fmt::Display for PtyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotATty { which } => write!(f, "--pty needs a terminal on {which}"),
            Self::Spawn { program, source } => write!(f, "cannot run `{program}`: {source}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for PtyError {}

impl From<io::Error> for PtyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl PtyError {
    /// Shell-style exit code for spawn failures (127 not found, 126 otherwise).
    #[must_use]
    pub fn spawn_exit_code(&self) -> Option<u8> {
        match self {
            Self::Spawn { source, .. } => {
                Some(if source.kind() == io::ErrorKind::NotFound { 127 } else { 126 })
            }
            _ => None,
        }
    }
}

/// Splits off the program of `cmd`; an empty command is an error.
fn program_of(cmd: &PtyCommand) -> Result<String, PtyError> {
    cmd.argv
        .first()
        .cloned()
        .ok_or_else(|| PtyError::Io(io::Error::new(io::ErrorKind::InvalidInput, "empty command")))
}

#[cfg(test)]
mod tests {
    use super::PtyCommand;

    #[test]
    fn debug_omits_arguments_and_environment() {
        let cmd = PtyCommand {
            argv: vec!["env".to_owned(), "dummy-arg-value".to_owned()],
            env: vec![("DB_PASSWORD".to_owned(), "dummy-env-value".to_owned())],
            ..PtyCommand::default()
        };
        let out = format!("{cmd:?}");
        assert!(out.contains(r#"program: Some("env")"#), "{out}");
        assert!(!out.contains("dummy-arg-value"), "{out}");
        assert!(!out.contains("dummy-env-value"), "{out}");
    }
}

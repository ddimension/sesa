//! Pipes to the standard streams of a child process, for the OpenSSH tools.
//!
//! Windows: the OpenSSH of Windows (`ssh.exe`, `scp.exe`) does overlapped I/O on pipe handles.
//! With the synchronous pipes that std and tokio create for `Stdio::piped()` (and with anonymous
//! `CreatePipe` pipes) it hangs after connecting and never exits (seen with
//! `OpenSSH_for_Windows_9.5p2`). For an `overlapped` child each stream is therefore a named pipe
//! of its own (owner-only DACL, local clients only) whose child end is opened with
//! `FILE_FLAG_OVERLAPPED`. Other programs keep the ordinary pipes: a program that does
//! synchronous I/O is not meant to get an overlapped handle.
//!
//! Unix: the ordinary pipes, `overlapped` has no effect.
//!
//! Use [`prepare`] before the spawn and [`Prepared::attach`] right after it, or [`output`].

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::{Output, Stdio};

use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

#[cfg(windows)]
pub use windows::{ChildErr, ChildIn, ChildOut};

/// Our end of the child's standard input.
#[cfg(not(windows))]
pub type ChildIn = tokio::process::ChildStdin;
/// Our end of the child's standard output.
#[cfg(not(windows))]
pub type ChildOut = tokio::process::ChildStdout;
/// Our end of the child's standard error.
#[cfg(not(windows))]
pub type ChildErr = tokio::process::ChildStderr;

/// The standard streams that are piped. The others keep what the command is configured with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Streams {
    /// Standard input.
    pub stdin: bool,
    /// Standard output.
    pub stdout: bool,
    /// Standard error.
    pub stderr: bool,
}

/// Our ends of the piped streams of a spawned child.
#[derive(Debug, Default)]
pub struct ChildPipes {
    /// Writes to the child; dropping it closes its input.
    pub stdin: Option<ChildIn>,
    /// Reads the child's standard output.
    pub stdout: Option<ChildOut>,
    /// Reads the child's standard error.
    pub stderr: Option<ChildErr>,
}

/// True if `program` is `ssh`, `scp` or `sftp` (by file name): the programs that need
/// `overlapped` pipes on Windows.
#[must_use]
pub fn is_openssh(program: impl AsRef<OsStr>) -> bool {
    Path::new(program.as_ref())
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|s| ["ssh", "scp", "sftp"].iter().any(|n| s.eq_ignore_ascii_case(n)))
}

/// The pipes of a command that is about to be spawned.
#[derive(Debug)]
pub struct Prepared {
    /// Which streams are piped.
    streams: Streams,
    /// Windows, `overlapped`: our ends of the named pipes.
    #[cfg(windows)]
    ours: Option<ChildPipes>,
}

/// Configures the piped `streams` of `cmd`. `overlapped`: the child is an OpenSSH tool (see the
/// module documentation).
///
/// # Errors
///
/// Windows: fails if a pipe cannot be created.
#[cfg_attr(not(windows), expect(clippy::unused_async, reason = "only Windows connects pipes"))]
pub async fn prepare(
    cmd: &mut Command,
    streams: Streams,
    overlapped: bool,
) -> io::Result<Prepared> {
    #[cfg(windows)]
    if overlapped {
        let ours = windows::pipes(cmd, streams).await?;
        return Ok(Prepared { streams, ours: Some(ours) });
    }
    #[cfg(not(windows))]
    let _ = overlapped;
    if streams.stdin {
        cmd.stdin(Stdio::piped());
    }
    if streams.stdout {
        cmd.stdout(Stdio::piped());
    }
    if streams.stderr {
        cmd.stderr(Stdio::piped());
    }
    Ok(Prepared {
        streams,
        #[cfg(windows)]
        ours: None,
    })
}

impl Prepared {
    /// Call right after the spawn: returns our ends. Windows: the handles of the child's ends
    /// that `cmd` still holds are closed here, or the end of the output would never be seen.
    #[cfg_attr(
        not(windows),
        expect(clippy::useless_conversion, reason = "Windows wraps the pipes of std")
    )]
    pub fn attach(self, cmd: &mut Command, child: &mut Child) -> ChildPipes {
        #[cfg(windows)]
        {
            if let Some(ours) = self.ours {
                if self.streams.stdin {
                    cmd.stdin(Stdio::null());
                }
                if self.streams.stdout {
                    cmd.stdout(Stdio::null());
                }
                if self.streams.stderr {
                    cmd.stderr(Stdio::null());
                }
                return ours;
            }
        }
        #[cfg(not(windows))]
        let _ = (cmd, self.streams);
        ChildPipes {
            stdin: child.stdin.take().map(Into::into),
            stdout: child.stdout.take().map(Into::into),
            stderr: child.stderr.take().map(Into::into),
        }
    }
}

/// Like [`Command::output`] for an OpenSSH tool: spawns `cmd` with piped output and waits. The
/// standard input is what the caller configured.
///
/// # Errors
///
/// Fails if the program cannot be started or waited for.
pub async fn output(cmd: &mut Command) -> io::Result<Output> {
    let streams = Streams { stdin: false, stdout: true, stderr: true };
    let prepared = prepare(cmd, streams, true).await?;
    let mut child = crate::process::spawning(|| cmd.spawn())?;
    let pipes = prepared.attach(cmd, &mut child);
    let (status, stdout, stderr) =
        tokio::join!(child.wait(), read_all(pipes.stdout), read_all(pipes.stderr));
    Ok(Output { status: status?, stdout: stdout?, stderr: stderr? })
}

/// Everything a stream delivers.
async fn read_all(stream: Option<impl AsyncReadExt + Unpin>) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    if let Some(mut s) = stream {
        s.read_to_end(&mut all).await?;
    }
    Ok(all)
}

/// [`output`] for blocking callers (Windows only; Unix callers use std as it is): `input` is
/// written to the standard input (else it is empty). With `forward_stderr` the standard error
/// is passed on to ours while the child runs (instead of inheriting our handle, which may be a
/// synchronous pipe) and is not collected.
///
/// # Errors
///
/// Fails if the program cannot be started or waited for.
#[cfg(windows)]
pub fn output_blocking(
    cmd: std::process::Command,
    input: Option<&[u8]>,
    forward_stderr: bool,
) -> io::Result<Output> {
    // a thread of its own: the caller may be inside a runtime
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()?
                    .block_on(windows::run(Command::from(cmd), input, forward_stderr))
            })
            .join()
            .map_err(|_| io::Error::other("the ssh thread panicked"))?
    })
}

#[cfg(windows)]
/// The overlapped pipes.
mod windows {
    use std::io::{self, Write as _};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::OwnedHandle;
    use std::pin::Pin;
    use std::process::{Output, Stdio};
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::process::{ChildStderr, ChildStdin, ChildStdout, Command};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

    use super::{ChildPipes, Streams, prepare, read_all};
    use crate::windows::PrivateDescriptor;

    /// Buffer of a pipe in each direction.
    const BUFFER: u32 = 64 * 1024;

    /// Our end of the child's standard input.
    #[derive(Debug)]
    pub enum ChildIn {
        /// The pipe of std.
        Std(ChildStdin),
        /// A named pipe (overlapped child).
        Named(NamedPipeServer),
    }

    /// Our end of an output stream of the child.
    #[derive(Debug)]
    pub enum Reader {
        /// The standard output pipe of std.
        Out(ChildStdout),
        /// The standard error pipe of std.
        Err(ChildStderr),
        /// A named pipe (overlapped child).
        Named(NamedPipeServer),
    }

    /// Our end of the child's standard output.
    pub type ChildOut = Reader;
    /// Our end of the child's standard error.
    pub type ChildErr = Reader;

    impl From<ChildStdin> for ChildIn {
        fn from(s: ChildStdin) -> Self {
            Self::Std(s)
        }
    }

    impl From<ChildStdout> for Reader {
        fn from(s: ChildStdout) -> Self {
            Self::Out(s)
        }
    }

    impl From<ChildStderr> for Reader {
        fn from(s: ChildStderr) -> Self {
            Self::Err(s)
        }
    }

    impl AsyncRead for Reader {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Out(s) => Pin::new(s).poll_read(cx, buf),
                Self::Err(s) => Pin::new(s).poll_read(cx, buf),
                // the child closed its end: the end of the stream, as with the pipes of std
                Self::Named(s) => match Pin::new(s).poll_read(cx, buf) {
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                },
            }
        }
    }

    impl AsyncWrite for ChildIn {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Std(s) => Pin::new(s).poll_write(cx, buf),
                Self::Named(s) => Pin::new(s).poll_write(cx, buf),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Std(s) => Pin::new(s).poll_flush(cx),
                Self::Named(s) => Pin::new(s).poll_flush(cx),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Std(s) => Pin::new(s).poll_shutdown(cx),
                Self::Named(s) => Pin::new(s).poll_shutdown(cx),
            }
        }
    }

    /// One pipe: our connected end and the child's overlapped end. `to_child`: the child reads.
    async fn pipe(to_child: bool) -> io::Result<(NamedPipeServer, OwnedHandle)> {
        let random = u128::from_le_bytes(crate::windows::random_16()?);
        let name = format!(r"\\.\pipe\sesa-stdio-{}-{random:032x}", std::process::id());
        let server = create(&name, to_child)?;
        // Not inheritable: std duplicates it inheritable for the one child it spawns.
        let child_end = std::fs::OpenOptions::new()
            .read(to_child)
            .write(!to_child)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&name)?;
        // connected already: returns at once (and must happen before the child can exit)
        server.connect().await?;
        Ok((server, child_end.into()))
    }

    /// The server end of a new pipe.
    #[expect(unsafe_code, reason = "std cannot set the security attributes of a named pipe")]
    fn create(name: &str, to_child: bool) -> io::Result<NamedPipeServer> {
        let security = PrivateDescriptor::new(false)?;
        let mut sa = security.attributes();
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .access_inbound(!to_child)
            .access_outbound(to_child)
            .max_instances(1)
            .in_buffer_size(BUFFER)
            .out_buffer_size(BUFFER);
        // SAFETY: `sa` and the descriptor it points to live for the whole call.
        unsafe { options.create_with_security_attributes_raw(name, (&raw mut sa).cast()) }
    }

    /// Creates the pipes of `streams` and hands the child's ends to `cmd`.
    pub(super) async fn pipes(cmd: &mut Command, streams: Streams) -> io::Result<ChildPipes> {
        let mut ours = ChildPipes::default();
        if streams.stdin {
            let (server, child) = pipe(true).await?;
            cmd.stdin(Stdio::from(child));
            ours.stdin = Some(ChildIn::Named(server));
        }
        if streams.stdout {
            let (server, child) = pipe(false).await?;
            cmd.stdout(Stdio::from(child));
            ours.stdout = Some(Reader::Named(server));
        }
        if streams.stderr {
            let (server, child) = pipe(false).await?;
            cmd.stderr(Stdio::from(child));
            ours.stderr = Some(Reader::Named(server));
        }
        Ok(ours)
    }

    /// The body of [`super::output_blocking`].
    pub(super) async fn run(
        mut cmd: Command,
        input: Option<&[u8]>,
        forward_stderr: bool,
    ) -> io::Result<Output> {
        cmd.stdin(Stdio::null());
        let streams = Streams { stdin: input.is_some(), stdout: true, stderr: true };
        let prepared = prepare(&mut cmd, streams, true).await?;
        let mut child = crate::process::spawning(|| cmd.spawn())?;
        let mut pipes = prepared.attach(&mut cmd, &mut child);
        let stdin = pipes.stdin.take();
        let write = async {
            if let (Some(mut si), Some(data)) = (stdin, input) {
                // a child that does not read it all reports that by its exit status
                let _ = si.write_all(data).await;
                let _ = si.shutdown().await;
            }
        };
        let stderr = pipes.stderr.take();
        let errors = async {
            if !forward_stderr {
                return read_all(stderr).await;
            }
            if let Some(mut s) = stderr {
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    let _ = io::stderr().write_all(&buf[..n]);
                }
            }
            Ok(Vec::new())
        };
        let ((), status, stdout, stderr) =
            tokio::join!(write, child.wait(), read_all(pipes.stdout), errors);
        Ok(Output { status: status?, stdout: stdout?, stderr: stderr? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_tools_are_recognized_by_name() {
        for p in ["ssh", "scp", "sftp", "SSH.EXE", "/usr/bin/ssh", "dir/scp.exe"] {
            assert!(is_openssh(p), "{p}");
        }
        for p in ["sh", "sshpass", "ssh-keygen", "cmd.exe", "git"] {
            assert!(!is_openssh(p), "{p}");
        }
    }

    /// A shell that copies its input to stdout and writes to stderr.
    fn echo() -> Command {
        let mut c;
        if cfg!(windows) {
            c = Command::new("cmd");
            c.args(["/c", "findstr x & echo err 1>&2"]);
        } else {
            c = Command::new("sh");
            c.args(["-c", "cat; echo err >&2"]);
        }
        c
    }

    #[tokio::test]
    async fn the_pipes_carry_all_three_streams_to_their_end() {
        use tokio::io::AsyncWriteExt;
        for overlapped in [false, true] {
            let mut cmd = echo();
            cmd.kill_on_drop(true);
            let all = Streams { stdin: true, stdout: true, stderr: true };
            let prepared = prepare(&mut cmd, all, overlapped).await.unwrap();
            let mut child = cmd.spawn().unwrap();
            let mut pipes = prepared.attach(&mut cmd, &mut child);
            let mut stdin = pipes.stdin.take().unwrap();
            let run = async {
                stdin.write_all(b"x1\n").await.unwrap();
                drop(stdin);
                tokio::join!(child.wait(), read_all(pipes.stdout), read_all(pipes.stderr))
            };
            let (status, out, err) =
                tokio::time::timeout(std::time::Duration::from_secs(20), run).await.unwrap();
            assert!(status.unwrap().success(), "overlapped={overlapped}");
            assert_eq!(String::from_utf8(out.unwrap()).unwrap().trim(), "x1");
            assert_eq!(String::from_utf8(err.unwrap()).unwrap().trim(), "err");
        }
    }

    #[tokio::test]
    async fn output_collects_both_streams() {
        let mut cmd = echo();
        cmd.stdin(Stdio::null());
        let o = output(&mut cmd).await.unwrap();
        assert_eq!(String::from_utf8(o.stderr).unwrap().trim(), "err");
    }
}

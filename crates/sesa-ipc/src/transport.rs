//! Local IPC transport (ADR 0040 point 2): Unix domain sockets on Unix, named pipes on Windows.
//!
//! Callers keep naming "sockets" by a path. On Windows that path is only a name: [`pipe_name`]
//! derives the pipe `\\.\pipe\sesa-<user>-<secret>-<file name>-<directory>` from it, where
//! `<user>` is the hash of the user's SID, `<secret>` a random value of this user account
//! (`sesa_platform::user::pipe_secret`) and `<directory>` a short hash of the parent directory (two sockets
//! with the same file name in different directories must not collide). A path that already is a
//! pipe name (`\\.\pipe\...`) is used as it is. No file is created at the path.
//!
//! Windows pipes are created with a DACL for the current user and SYSTEM only, the owner set to
//! the current user, `FILE_FLAG_FIRST_PIPE_INSTANCE` for the first instance (a squatted name is
//! an `AddrInUse` error) and `PIPE_REJECT_REMOTE_CLIENTS`. A client refuses a pipe whose owner
//! is another user **or whose server is not a sesa program** (`windows_image::is_sesa_server`):
//! the user (and therefore any of the user's processes) must hold
//! `FILE_CREATE_PIPE_INSTANCE`, which the server itself needs for its next instance, so
//! another process of the user can add an instance of its own to a running daemon's pipe. Unix sockets are bound as they are; stale files, modes and the check of the
//! directory stay with the caller, as before.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::peer::{PeerCred, PeerError};

#[cfg(unix)]
mod imp {
    pub(super) type Stream = tokio::net::UnixStream;
}

#[cfg(windows)]
mod imp {
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

    pub(super) enum Stream {
        /// The connected instance and when it was connected (a `FILETIME`).
        Server(NamedPipeServer, u64),
        Client(NamedPipeClient, u64),
    }
}

/// A number that identifies the endpoint at `path`; client and server compute it the same way
/// and it is bound into the agent-key signature (a signature for one socket is useless for
/// another). Unix: the inode of the socket file. Windows: a hash of the pipe name.
#[cfg(unix)]
pub fn endpoint_id(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.ino())
}

/// See the Unix version.
#[cfg(windows)]
pub fn endpoint_id(path: &Path) -> io::Result<u64> {
    let name = pipe_name(path)?.to_lowercase();
    u64::from_str_radix(&sesa_platform::user::short_hash(&name), 16).map_err(io::Error::other)
}

/// A connected local stream (server or client end).
pub struct LocalStream(imp::Stream);

/// The halves of [`LocalStream::into_split`]. Unix: the socket's own halves (dropping the write
/// half shuts the sending direction down). Windows: the generic halves; a pipe has no
/// half-close, it closes when both are gone.
#[cfg(unix)]
pub type LocalReadHalf = tokio::net::unix::OwnedReadHalf;
/// See [`LocalReadHalf`].
#[cfg(unix)]
pub type LocalWriteHalf = tokio::net::unix::OwnedWriteHalf;
/// See the Unix version.
#[cfg(windows)]
pub type LocalReadHalf = tokio::io::ReadHalf<LocalStream>;
/// See the Unix version.
#[cfg(windows)]
pub type LocalWriteHalf = tokio::io::WriteHalf<LocalStream>;

/// A listening local endpoint.
pub struct LocalListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(windows)]
    name: String,
    #[cfg(windows)]
    security: sesa_platform::windows::PrivateDescriptor,
    /// The instance the next client connects to.
    #[cfg(windows)]
    next: tokio::sync::Mutex<tokio::net::windows::named_pipe::NamedPipeServer>,
}

#[cfg(unix)]
impl LocalListener {
    /// Binds the socket at `path` (which must not exist).
    pub fn bind(path: &Path) -> io::Result<Self> {
        tokio::net::UnixListener::bind(path).map(Self::from_unix)
    }

    /// Wraps a listener that the caller set up itself (permissions, socket activation).
    pub fn from_unix(inner: tokio::net::UnixListener) -> Self {
        Self { inner }
    }

    /// The socket itself, for Unix-only servers.
    pub fn into_unix(self) -> tokio::net::UnixListener {
        self.inner
    }

    /// Waits for the next client. Cancel safe.
    pub async fn accept(&self) -> io::Result<LocalStream> {
        self.inner.accept().await.map(|(s, _)| LocalStream(s))
    }
}

#[cfg(unix)]
impl LocalStream {
    pub async fn connect(path: &Path) -> io::Result<Self> {
        tokio::net::UnixStream::connect(path).await.map(Self)
    }

    pub fn from_unix(s: tokio::net::UnixStream) -> Self {
        Self(s)
    }

    pub fn into_unix(self) -> tokio::net::UnixStream {
        self.0
    }

    pub fn into_split(self) -> (LocalReadHalf, LocalWriteHalf) {
        self.0.into_split()
    }

    /// The stream of the two halves of one [`LocalStream::into_split`]; `None` if they are not
    /// a pair.
    pub fn reunite(rd: LocalReadHalf, wr: LocalWriteHalf) -> Option<Self> {
        rd.reunite(wr).ok().map(Self)
    }

    /// Credentials of the other end.
    pub fn peer_cred(&self) -> Result<PeerCred, PeerError> {
        PeerCred::from_socket(&self.0)
    }
}

/// Two connected streams inside this process: how the daemon turns a channel of a stdio link
/// (see [`crate::mux`]) into a connection of its own handler.
#[cfg(unix)]
pub async fn pair() -> io::Result<(LocalStream, LocalStream)> {
    let (a, b) = tokio::net::UnixStream::pair()?;
    Ok((LocalStream(a), LocalStream(b)))
}

/// Windows: a pipe with a random name, used once. Another process of this user could be on
/// either end first; the process ids of both ends rule that out.
#[cfg(windows)]
pub async fn pair() -> io::Result<(LocalStream, LocalStream)> {
    let path = std::path::PathBuf::from(format!(
        r"\\.\pipe\sesa-link-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let listener = LocalListener::bind(&path)?;
    let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(LocalStream::connect(&path), listener.accept())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the internal pipe did not connect"))?;
    let (client, server) = (client?, server?);
    let me = std::process::id();
    let both = [client.peer_cred(), server.peer_cred()];
    for peer in both {
        if peer.map_err(io::Error::other)?.pid != me {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "another process connected to the internal pipe",
            ));
        }
    }
    Ok((client, server))
}

/// The pipe name for a configured socket path (see the module documentation).
#[cfg(windows)]
pub fn pipe_name(path: &Path) -> io::Result<String> {
    const PREFIX: &str = r"\\.\pipe\";
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let text = path
        .to_str()
        .ok_or_else(|| invalid("socket path is not valid Unicode"))?;
    if text
        .get(..PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
    {
        return Ok(text.to_owned());
    }
    let file = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("socket path has no file name"))?;
    let dir = path
        .parent()
        .and_then(Path::to_str)
        .unwrap_or_default()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let dir = &sesa_platform::user::short_hash(&dir)[..8];
    let user = sesa_platform::user::user_hash()?;
    // unguessable for other users, who otherwise could create the pipe first
    let secret = sesa_platform::user::pipe_secret()?;
    let name = format!("{PREFIX}sesa-{user}-{secret}-{}-{dir}", file.to_lowercase());
    if name.encode_utf16().count() > 256 {
        return Err(invalid("socket file name is too long for a pipe name"));
    }
    Ok(name)
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::time::{Duration, Instant};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PIPE_BUSY: i32 = 231;
    /// How long a client waits for a free instance.
    const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

    #[allow(unsafe_code)]
    fn instance(
        name: &str,
        security: &sesa_platform::windows::PrivateDescriptor,
        first: bool,
    ) -> io::Result<NamedPipeServer> {
        let mut sa = security.attributes();
        // SAFETY: `sa` is a valid SECURITY_ATTRIBUTES whose descriptor outlives the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(name, (&raw mut sa).cast())
        }
    }

    impl LocalListener {
        /// Creates the first pipe instance for `path`; `AddrInUse` if the name exists already.
        pub fn bind(path: &Path) -> io::Result<Self> {
            let name = pipe_name(path)?;
            let security = sesa_platform::windows::PrivateDescriptor::new(false)?;
            let first = instance(&name, &security, true).map_err(|e| {
                if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                    io::Error::new(io::ErrorKind::AddrInUse, format!("pipe {name} exists"))
                } else {
                    e
                }
            })?;
            Ok(Self {
                name,
                security,
                next: tokio::sync::Mutex::new(first),
            })
        }

        /// Waits for the next client. The following instance exists before the connected one is
        /// handed out, so clients never find the name missing. Cancel safe.
        pub async fn accept(&self) -> io::Result<LocalStream> {
            let mut next = self.next.lock().await;
            let mut failures = 0;
            while let Err(e) = next.connect().await {
                // A client that connected and left before we got here.
                failures += 1;
                if failures > 16 {
                    return Err(e);
                }
                next.disconnect()?;
            }
            let at = crate::peer::now_filetime();
            let fresh = instance(&self.name, &self.security, false)?;
            let connected = std::mem::replace(&mut *next, fresh);
            Ok(LocalStream(imp::Stream::Server(connected, at)))
        }
    }

    impl LocalStream {
        /// Connects to the pipe of `path`; `NotFound` if nobody listens, `PermissionDenied` if
        /// the pipe belongs to another user or is not served by a sesa program. A literal pipe
        /// name (`\\.\pipe\...`) is checked like any other.
        pub async fn connect(path: &Path) -> io::Result<Self> {
            Self::open(path, true).await
        }

        /// [`LocalStream::connect`] without the check of the server program (the owner of the
        /// pipe is still checked). Only for a client that sends nothing secret and needs no
        /// trust in the answer: `sesa-askpass`, which may be a copy of `sesa.exe` in a
        /// directory of its own.
        pub async fn connect_any_server(path: &Path) -> io::Result<Self> {
            Self::open(path, false).await
        }

        async fn open(path: &Path, verify_server: bool) -> io::Result<Self> {
            let name = pipe_name(path)?;
            let start = Instant::now();
            let client = loop {
                match ClientOptions::new().open(&name) {
                    Ok(c) => break c,
                    Err(e)
                        if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                            && start.elapsed() < BUSY_TIMEOUT =>
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(e) => return Err(e),
                }
            };
            let owner = sesa_platform::windows::kernel_object_owner(&client)?;
            if owner != sesa_platform::windows::current_user_sid()? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("pipe {name} belongs to another user"),
                ));
            }
            let at = crate::peer::now_filetime();
            let server = crate::peer::server_pid(&client)?;
            let refuse = |why: String| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("pipe {name} is not served by sesa ({why})"),
                )
            };
            match sesa_platform::windows_image::is_sesa_server(server) {
                _ if !verify_server => {}
                Ok(true) => {}
                Ok(false) => return Err(refuse(format!("process {server} is another program"))),
                Err(e) => return Err(refuse(format!("process {server}: {e}"))),
            }
            Ok(Self(imp::Stream::Client(client, at)))
        }

        pub fn into_split(self) -> (LocalReadHalf, LocalWriteHalf) {
            tokio::io::split(self)
        }

        /// The stream of the two halves of one [`LocalStream::into_split`]; `None` if they are
        /// not a pair.
        pub fn reunite(rd: LocalReadHalf, wr: LocalWriteHalf) -> Option<Self> {
            rd.is_pair_of(&wr).then(|| rd.unsplit(wr))
        }

        /// Credentials of the other end.
        pub fn peer_cred(&self) -> Result<PeerCred, PeerError> {
            let (peer, at) = match &self.0 {
                imp::Stream::Server(s, at) => (PeerCred::from_socket(s)?, *at),
                imp::Stream::Client(c, at) => (PeerCred::from_server_pipe(c)?, *at),
            };
            // a process created after the connection got the pid of one that has exited
            peer.check_created_before(at)?;
            Ok(peer)
        }
    }
}

macro_rules! delegate {
    ($self:ident, $s:ident => $e:expr) => {{
        #[cfg(unix)]
        {
            let $s = &mut $self.get_mut().0;
            $e
        }
        #[cfg(windows)]
        match &mut $self.get_mut().0 {
            imp::Stream::Server($s, _) => $e,
            imp::Stream::Client($s, _) => $e,
        }
    }};
}

impl AsyncRead for LocalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        delegate!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

impl std::fmt::Debug for LocalStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalStream")
    }
}

#[cfg(test)]
mod pair_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_pair_is_connected_both_ways() {
        for _ in 0..3 {
            let (mut a, mut b) = super::pair().await.unwrap();
            a.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            b.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            b.write_all(b"pong").await.unwrap();
            a.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            drop(a);
            assert_eq!(b.read(&mut buf).await.unwrap_or(0), 0);
        }
    }
}

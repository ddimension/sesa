//! `sesa link-stdio` (ADR 0040 point 9): the Linux end of a stdio link. A desktop daemon whose
//! ssh cannot forward Unix sockets (Windows, or `[ssh_forward] link = "stdio"`) runs it over
//! ssh and speaks the [`sesa_ipc::mux`] protocol on stdin and stdout.
//!
//! `--mode listen` takes the place of `RemoteForward`: it binds the socket where sshd would have
//! created it and carries every connection to the desktop. `--mode connect` takes the place of
//! `LocalForward`: every channel of the desktop becomes a connection to the socket (the approver
//! socket of a hub). Nothing but the protocol may go to stdout.

#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use crate::cli::LinkMode;
use crate::cli::LinkStdioArgs;
#[cfg(unix)]
use crate::ctx::EXIT_OK;
use crate::ctx::{CliError, Res};

/// Refuses: the link end runs on the remote Linux host only.
#[cfg(not(unix))]
#[expect(clippy::unused_async, reason = "same signature as the Unix version")]
pub async fn run(_a: LinkStdioArgs) -> Res<u8> {
    Err(CliError::err("`sesa link-stdio` runs on the remote Linux host, not on Windows")
        .hint("sesad on this computer starts it there over ssh"))
}

/// Never returns after a successful start: the blocking read of stdin would keep the runtime
/// from shutting down.
#[cfg(unix)]
pub async fn run(a: LinkStdioArgs) -> Res<u8> {
    use sesa_ipc::mux::Role;
    let code = match a.mode {
        LinkMode::Listen => listen(&a.path, Role::Listen).await,
        LinkMode::Connect => connect(&a.path).await,
    }?;
    std::process::exit(i32::from(code));
}

/// The link itself; Unix only, because it serves Unix sockets.
#[cfg(unix)]
mod imp {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::time::Duration;

    use sesa_ipc::forward::{self, Listener};
    use sesa_ipc::mux::{self, Acceptor, Io, Limits, Link, Role};
    use sesa_ipc::transport::{LocalListener, LocalStream};

    use super::{CliError, EXIT_OK, Path, Res};

    /// Longest wait for the peer to complete the protocol handshake.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

    /// Shorthand for a generic CLI error.
    fn err(m: impl Into<String>) -> CliError {
        CliError::err(m)
    }

    /// Refuses relative socket paths and paths longer than a Unix socket address takes.
    fn check_path(path: &Path) -> Res<()> {
        let limit = sesa_platform::dirs::SUN_PATH_LEN;
        if !path.is_absolute() || sesa_platform::dirs::socket_path_error(path, limit).is_some() {
            return Err(err(format!(
                "{} is not an absolute socket path of at most {} bytes",
                path.display(),
                limit - 1
            )));
        }
        Ok(())
    }

    /// Performs the handshake on stdin/stdout and starts the multiplexer.
    async fn start_link(acceptor: Option<Acceptor>, mine: Role) -> Res<Link> {
        let (mut rd, mut wr) = (tokio::io::stdin(), tokio::io::stdout());
        mux::handshake(&mut rd, &mut wr, mine, Role::Daemon, HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| err(format!("link handshake failed: {e}")))?;
        Ok(Link::start(rd, wr, acceptor, Limits::default()))
    }

    /// Binds the forward socket as sshd would for a `RemoteForward`: in a directory only this
    /// user can use, mode 0600, replacing only a socket nobody listens on.
    fn bind(path: &Path) -> Res<LocalListener> {
        let uid = sesa_platform::user::current_uid();
        let dir = path.parent().ok_or_else(|| err("the socket path has no directory"))?;
        forward::ensure_forward_dir(dir, uid).map_err(err)?;
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(err(format!("{}: {e}", path.display()))),
            Ok(m) if !m.file_type().is_socket() || m.uid() != uid => {
                return Err(err(format!(
                    "{} exists and is not a socket of this user",
                    path.display()
                )));
            }
            Ok(_) => {
                if forward::probe_listener(path) != Listener::Refused {
                    return Err(err(format!(
                        "another process already listens on {}",
                        path.display()
                    )));
                }
                std::fs::remove_file(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
            }
        }
        let l = LocalListener::bind(path)
            .map_err(|e| err(format!("cannot bind {}: {e}", path.display())))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| err(format!("{}: {e}", path.display())))?;
        Ok(l)
    }

    /// `--mode listen`: carries every connection of this user on `path` over the link.
    pub(super) async fn listen(path: &Path, mine: Role) -> Res<u8> {
        check_path(path)?;
        let listener = bind(path)?;
        let ino = std::fs::symlink_metadata(path).map(|m| m.ino()).ok();
        // Removed when the link ends, unless another one has replaced it meanwhile.
        let remove = || {
            if std::fs::symlink_metadata(path).map(|m| m.ino()).ok() == ino {
                let _ = std::fs::remove_file(path);
            }
        };
        let mut link = match start_link(None, mine).await {
            Ok(l) => l,
            Err(e) => {
                remove();
                return Err(e);
            }
        };
        let uid = sesa_platform::user::current_uid();
        let why = loop {
            tokio::select! {
                why = link.closed() => break why,
                acc = listener.accept() => match acc {
                    // whoever a socket of mode 0600 in a private directory lets in
                    Ok(s) => match s.peer_cred() {
                        Ok(p) if p.uid == uid || p.uid == 0 => {
                            // a full link (64 channels) drops the connection
                            if !link.open(s).await {
                                eprintln!("sesa link-stdio: no free channel, connection dropped");
                            }
                        }
                        _ => eprintln!("sesa link-stdio: refused a connection of another user"),
                    },
                    Err(e) => {
                        eprintln!("sesa link-stdio: accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        };
        remove();
        finished(&why)
    }

    /// `--mode connect`: connects every channel of the desktop to the socket at `path`.
    pub(super) async fn connect(path: &Path) -> Res<u8> {
        check_path(path)?;
        let target = path.to_owned();
        let acceptor: Acceptor = Box::new(move || {
            let target = target.clone();
            Box::pin(async move {
                match LocalStream::connect(&target).await {
                    Ok(s) => Ok(Box::new(s) as Box<dyn Io>),
                    Err(e) => {
                        // the desktop reads this to explain why the hub did not answer
                        eprintln!("sesa link-stdio: connect failed: {}: {e}", target.display());
                        Err(e)
                    }
                }
            })
        });
        let mut link = start_link(Some(acceptor), Role::Connect).await?;
        let why = link.closed().await;
        finished(&why)
    }

    /// Exit code for the way the link ended.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "tail expression of `listen` and `connect`, which return `Res`"
    )]
    fn finished(why: &mux::MuxError) -> Res<u8> {
        match why {
            mux::MuxError::Closed => Ok(EXIT_OK),
            e => {
                eprintln!("sesa link-stdio: {e}");
                Ok(crate::ctx::EXIT_ERROR)
            }
        }
    }
}

#[cfg(unix)]
use imp::{connect, listen};

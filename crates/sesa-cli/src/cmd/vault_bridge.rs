//! Ephemeral loopback bridge for `sesa run --vault-tcp` (ADR 0026).
//!
//! Some tools (the Terraform/OpenTofu `vault` provider) cannot talk to a Unix socket. Instead of a
//! permanent daemon TCP listener, the `sesa run` process opens a TCP listener on 127.0.0.1 and a
//! random port for the lifetime of the child and copies bytes to the Vault API Unix socket. The
//! daemon sees the `sesa run` process (Unix peer credentials), not an anonymous TCP peer. The
//! token is still required on every request, so a local user who finds the port gets nothing.

use std::net::SocketAddr;
use std::path::PathBuf;

use sesa_ipc::transport::LocalStream;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A running bridge; dropping it (or `close`) stops the listener and ends all open connections.
pub struct Bridge {
    /// Loopback address the bridge listens on.
    addr: SocketAddr,
    /// Accept loop.
    task: JoinHandle<()>,
}

impl Bridge {
    /// Binds `127.0.0.1:0` and starts proxying to the Unix socket `upstream`.
    pub async fn start(upstream: PathBuf) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(accept_loop(listener, upstream));
        Ok(Self { addr, task })
    }

    #[cfg(all(test, unix))]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://127.0.0.1:<port>`, the value for `VAULT_ADDR`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stops accepting and drops the open connections.
    pub async fn close(self) {
        self.task.abort();
        // `self` is dropped here; the aborted task releases the listener and the connections.
        tokio::task::yield_now().await;
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Forwards each TCP connection from this user to the Unix socket.
async fn accept_loop(listener: TcpListener, upstream: PathBuf) {
    // Aborting this task drops the set and with it every connection task.
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            acc = listener.accept() => {
                let Ok((tcp, peer)) = acc else { continue };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let up = upstream.clone();
                conns.spawn(async move {
                    let Ok(mut unix) = LocalStream::connect(&up).await else { return };
                    let mut tcp = tcp;
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                });
            }
            Some(_) = conns.join_next() => {}
        }
    }
}

// Unix only: the upstream stand-in is a Unix socket.
#[cfg(all(test, unix))]
#[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};

    /// Upstream stand-in: answers every read with `pong:` + what it read.
    fn echo_upstream(dir: &std::path::Path) -> PathBuf {
        let p = dir.join("v.sock");
        let l = UnixListener::bind(&p).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        let mut out = b"pong:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        if s.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        p
    }

    async fn roundtrip(c: &mut TcpStream, msg: &[u8]) -> Vec<u8> {
        c.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; 5 + msg.len()];
        c.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn binds_to_loopback_with_random_port_and_proxies() {
        let d = tempfile::tempdir().unwrap();
        let b = Bridge::start(echo_upstream(d.path())).await.unwrap();
        assert!(b.addr().ip().is_loopback());
        assert_ne!(b.addr().port(), 0);
        assert!(b.url().starts_with("http://127.0.0.1:"));
        let mut c = TcpStream::connect(b.addr()).await.unwrap();
        assert_eq!(roundtrip(&mut c, b"hello").await, b"pong:hello");
        assert_eq!(roundtrip(&mut c, b"x").await, b"pong:x");
        let mut c2 = TcpStream::connect(b.addr()).await.unwrap();
        assert_eq!(roundtrip(&mut c2, b"y").await, b"pong:y");
        b.close().await;
    }

    #[tokio::test]
    async fn two_bridges_get_different_ports() {
        let d = tempfile::tempdir().unwrap();
        let up = echo_upstream(d.path());
        let a = Bridge::start(up.clone()).await.unwrap();
        let b = Bridge::start(up).await.unwrap();
        assert_ne!(a.addr().port(), b.addr().port());
    }

    #[tokio::test]
    async fn close_stops_listener_and_open_connections() {
        let d = tempfile::tempdir().unwrap();
        let b = Bridge::start(echo_upstream(d.path())).await.unwrap();
        let addr = b.addr();
        let mut c = TcpStream::connect(addr).await.unwrap();
        assert_eq!(roundtrip(&mut c, b"a").await, b"pong:a");
        b.close().await;
        let mut rest = Vec::new();
        let r =
            tokio::time::timeout(std::time::Duration::from_secs(5), c.read_to_end(&mut rest)).await;
        assert!(r.is_ok(), "the open connection must end");
        assert!(TcpStream::connect(addr).await.is_err(), "the listener must be gone");
    }

    #[tokio::test]
    async fn dropping_the_bridge_closes_the_listener() {
        let d = tempfile::tempdir().unwrap();
        let b = Bridge::start(echo_upstream(d.path())).await.unwrap();
        let addr = b.addr();
        drop(b);
        for _ in 0..50 {
            if TcpStream::connect(addr).await.is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the listener still accepts after drop");
    }

    #[tokio::test]
    async fn missing_upstream_closes_the_client_connection() {
        let d = tempfile::tempdir().unwrap();
        let b = Bridge::start(d.path().join("none.sock")).await.unwrap();
        let mut c = TcpStream::connect(b.addr()).await.unwrap();
        let mut rest = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), c.read_to_end(&mut rest))
            .await
            .unwrap();
        assert!(n.is_ok_and(|n| n == 0));
    }
}

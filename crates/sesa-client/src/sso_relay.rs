//! Desktop side of a relayed SSO login (ADR 0028 amendment).
//!
//! A hub login of a remote approver opens the identity provider in the browser of the
//! approver's machine, but the redirect to `http://localhost:<port>/` must reach the hub. The
//! hub therefore asks (`OpenBrowser { relay: true }`) for the redirect to be caught here: this
//! module listens once on `127.0.0.1:<port>`, answers the browser with a small page and hands
//! the raw query string over, to be sent as `login_input` `sso_callback:<query>`. The query
//! carries the authorization code: it is never logged. The hub validates it and keeps the PKCE
//! verifier, so the code is useless here.

use std::time::Duration;

use sesa_core::sso_callback::{self as cb, Callback};
use sesa_ipc::proto::SecretValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long the approver has to finish the sign-in.
pub const TIMEOUT: Duration = Duration::from_secs(300);

/// A bound one-shot listener for the redirect.
#[derive(Debug)]
pub struct Catcher {
    /// Loopback only.
    listener: TcpListener,
    /// Path of the redirect URI.
    path: String,
    /// Port the redirect goes to.
    pub port: u16,
}

impl Catcher {
    /// Binds the port named in the `redirect_uri` of the sign-in `url` (only `localhost` ports
    /// 8065-8070). A busy port is an error: the hub's redirect URI cannot be changed here.
    ///
    /// # Errors
    ///
    /// Returns a message if the URL has no allowed redirect port or it is busy.
    pub async fn bind(url: &str) -> Result<Self, String> {
        let t = cb::redirect_target(url)?;
        let listener = TcpListener::bind(("127.0.0.1", t.port)).await.map_err(|e| {
            format!(
                "cannot listen on 127.0.0.1:{} for the SSO redirect ({e}); free the port \
                     (an earlier sign-in attempt may still hold it) and try again",
                t.port
            )
        })?;
        Ok(Self { listener, path: t.path, port: t.port })
    }

    /// Waits for the redirect and returns its raw query string (never log it).
    ///
    /// # Errors
    ///
    /// Returns a message on timeout.
    pub async fn wait(&self, timeout: Duration) -> Result<String, String> {
        tokio::time::timeout(timeout, self.accept_loop())
            .await
            .map_err(|_| "SSO sign-in timed out".to_owned())
    }

    /// Ignores anything but the expected callback.
    async fn accept_loop(&self) -> String {
        loop {
            let Ok((mut s, _)) = self.listener.accept().await else {
                continue;
            };
            let Some(line) = read_request_line(&mut s).await else {
                continue;
            };
            if let Some((path, query)) = cb::parse_request_target(&line)
                && path == self.path
                && cb::parse_query(&query) != Callback::Other
            {
                let _ = s.write_all(cb::response("200 OK", cb::PAGE).as_bytes()).await;
                let _ = s.shutdown().await;
                return query;
            }
            let _ = s.write_all(cb::response("404 Not Found", "Not found.").as_bytes()).await;
        }
    }
}

/// The `login_input` value that relays `query` to the hub.
#[must_use]
pub fn relay_input(query: &str) -> SecretValue {
    SecretValue::new(format!("sso_callback:{query}"))
}

/// First line of the HTTP request; `None` if unusable.
async fn read_request_line(s: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let read = async {
        while buf.len() < 8192 && !buf.contains(&b'\n') {
            let n = s.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Some(())
    };
    tokio::time::timeout(Duration::from_secs(5), read).await.ok()??;
    let end = buf.iter().position(|&b| b == b'\n')?;
    Some(String::from_utf8_lossy(&buf[..end]).trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(port: u16, target: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        out
    }

    fn url(port: u16) -> String {
        format!(
            "https://hub.example/identity/connect/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A{port}&state=s"
        )
    }

    /// First free port of the allowed range, kept bound by the returned listener.
    async fn hold_free_port() -> (u16, TcpListener) {
        for p in cb::PORTS {
            if let Ok(l) = TcpListener::bind(("127.0.0.1", p)).await {
                return (p, l);
            }
        }
        panic!("no free port in the SSO range");
    }

    /// A catcher on a free port of the range. Other test processes (nextest runs tests in
    /// parallel) bind the same range, so a port found free can be taken a moment later:
    /// try every port, a few rounds.
    async fn bind_free() -> (u16, Catcher) {
        for _ in 0..50 {
            for p in cb::PORTS {
                if let Ok(c) = Catcher::bind(&url(p)).await {
                    return (p, c);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no free port in the SSO range");
    }

    #[tokio::test]
    async fn catches_exactly_the_redirect_and_ignores_probes() {
        let (p, c) = bind_free().await;
        assert_eq!(c.port, p);
        let h = tokio::spawn(async move { c.wait(Duration::from_secs(10)).await });
        assert!(get(p, "/favicon.ico").await.contains("404"));
        assert!(get(p, "/?x=1").await.contains("404"));
        let page = get(p, "/?code=C&state=s").await;
        assert!(page.contains("200 OK") && page.contains("close this window"));
        assert_eq!(h.await.unwrap().unwrap(), "code=C&state=s");
    }

    #[tokio::test]
    async fn error_redirect_is_relayed_too() {
        let (p, c) = bind_free().await;
        let h = tokio::spawn(async move { c.wait(Duration::from_secs(10)).await });
        let _ = get(p, "/?error=access_denied").await;
        assert_eq!(h.await.unwrap().unwrap(), "error=access_denied");
    }

    #[tokio::test]
    async fn busy_port_and_bad_url_fail_clearly() {
        // Hold the port with the listener that found it (no drop and re-bind: Windows/wine may
        // refuse an immediate re-bind of a just-released port).
        let (p, _hold) = hold_free_port().await;
        let e = Catcher::bind(&url(p)).await.err().unwrap();
        assert!(e.contains(&p.to_string()) && e.contains("free the port"));
        assert!(Catcher::bind("https://h/a?redirect_uri=http%3A%2F%2Fevil%3A8065").await.is_err());
    }

    #[tokio::test]
    async fn times_out() {
        let (_, c) = bind_free().await;
        assert!(c.wait(Duration::from_millis(50)).await.unwrap_err().contains("timed out"));
    }

    #[test]
    fn relay_input_has_the_prefix() {
        assert_eq!(relay_input("code=a&state=b").expose(), "sso_callback:code=a&state=b");
    }
}

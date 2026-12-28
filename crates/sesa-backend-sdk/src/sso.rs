//! SSO helpers: PKCE (S256), authorize URL and the loopback redirect listener.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use secrecy::SecretString;
use sesa_backend::{BackendError, LoginInteractor, Result};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

pub use sesa_core::sso_callback::PORTS;
/// How long we wait for the browser to come back.
pub const TIMEOUT: Duration = Duration::from_secs(300);

/// PKCE verifier (kept secret until the token exchange) and S256 challenge.
pub struct Pkce {
    /// Secret kept for the token exchange.
    pub verifier: SecretString,
    /// S256 challenge sent in the authorize URL.
    pub challenge: String,
}

/// S256 challenge of a verifier (RFC 7636).
pub fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Fresh random verifier with its challenge.
pub fn new_pkce() -> Pkce {
    let mut b = [0u8; 48];
    rand::rng().fill_bytes(&mut b);
    let verifier = URL_SAFE_NO_PAD.encode(b);
    let challenge = challenge_for(&verifier);
    Pkce { verifier: verifier.into(), challenge }
}

/// Random `state` value against CSRF.
pub fn new_state() -> String {
    let mut b = [0u8; 24];
    rand::rng().fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// Loopback redirect URI.
pub fn redirect_uri(port: u16) -> String {
    format!("http://localhost:{port}")
}

/// `<base>/identity/connect/authorize?...` for the authorization code flow with PKCE.
///
/// # Errors
/// `base` is not a valid URL.
pub fn authorize_url(base: &str, redirect: &str, state: &str, challenge: &str) -> Result<String> {
    let mut u = Url::parse(&format!("{}/identity/connect/authorize", base.trim_end_matches('/')))
        .map_err(|e| BackendError::Internal(e.to_string()))?;
    u.query_pairs_mut()
        .append_pair("client_id", "cli")
        .append_pair("redirect_uri", redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", "api offline_access")
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(u.into())
}

pub use sesa_core::sso_callback::{Callback, PAGE, parse_request_line, response};

/// Waits for the authorization code relayed by the approver (hub login of a remote approver,
/// ADR 0028 amendment). The query goes through the same checks as the loopback redirect.
/// Ends early when the login is cancelled.
pub async fn wait_relayed(
    ui: &dyn LoginInteractor,
    expected_state: &str,
    timeout: Duration,
) -> Result<SecretString> {
    let cancelled = async {
        while !ui.device_login_cancelled() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let query = tokio::select! {
        r = tokio::time::timeout(timeout, ui.sso_callback()) => {
            r.map_err(|_| BackendError::Auth("SSO login timed out".into()))??
        }
        () = cancelled => return Err(BackendError::Auth("SSO login cancelled".into())),
    };
    relayed_code(&query, expected_state)
}

/// Validates a relayed callback query (`code=..&state=..` or `error=..`).
///
/// # Errors
/// Provider error, missing code or `state` mismatch.
pub fn relayed_code(query: &str, expected_state: &str) -> Result<SecretString> {
    sesa_core::sso_callback::check(
        sesa_core::sso_callback::parse_query(query.trim_start_matches('?')),
        expected_state,
    )
    .map(SecretString::from)
    .map_err(BackendError::Auth)
}

/// Bound loopback listener.
pub struct Loopback {
    /// Socket bound to 127.0.0.1.
    listener: TcpListener,
    /// Bound port.
    pub port: u16,
}

impl Loopback {
    /// Binds the first free port of [`PORTS`] on 127.0.0.1.
    ///
    /// # Errors
    /// No port of the range is free.
    pub async fn bind() -> Result<Self> {
        for port in PORTS {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                return Ok(Self { listener, port });
            }
        }
        Err(BackendError::Internal(format!(
            "no free loopback port in {}-{} for the SSO redirect",
            PORTS.start(),
            PORTS.end()
        )))
    }

    /// Waits for the redirect, validates `state` and returns the authorization code.
    ///
    /// # Errors
    /// Timeout, provider error or `state` mismatch.
    pub async fn wait_for_code(
        &self,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<SecretString> {
        tokio::time::timeout(timeout, self.accept_loop(expected_state))
            .await
            .map_err(|_| BackendError::Auth("SSO login timed out".into()))?
    }

    /// Serves connections until one carries the callback.
    async fn accept_loop(&self, expected_state: &str) -> Result<SecretString> {
        loop {
            let Ok((mut s, _)) = self.listener.accept().await else {
                continue;
            };
            let Some(line) = read_request_line(&mut s).await else {
                continue;
            };
            match parse_request_line(&line) {
                Callback::Code { code, state } => {
                    if state != expected_state {
                        let _ = s
                            .write_all(response("400 Bad Request", "State mismatch.").as_bytes())
                            .await;
                        return Err(BackendError::Auth("SSO state mismatch".into()));
                    }
                    let _ = s.write_all(response("200 OK", PAGE).as_bytes()).await;
                    let _ = s.shutdown().await;
                    return Ok(code.into());
                }
                Callback::Error(e) => {
                    let _ =
                        s.write_all(response("400 Bad Request", "Login failed.").as_bytes()).await;
                    let e: String = e.chars().take(100).collect();
                    return Err(BackendError::Auth(format!("SSO provider error: {e}")));
                }
                Callback::Other => {
                    let _ = s.write_all(response("404 Not Found", "Not found.").as_bytes()).await;
                }
            }
        }
    }
}

/// First request line, bounded in size (8 KiB) and time (5 s).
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

    #[test]
    fn pkce_rfc7636_vector() {
        use secrecy::ExposeSecret;
        assert_eq!(
            challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = new_pkce();
        assert_eq!(p.challenge, challenge_for(p.verifier.expose_secret()));
        assert!(p.verifier.expose_secret().len() >= 43);
        assert_ne!(new_state(), new_state());
    }

    #[test]
    fn authorize_url_has_pkce_params() {
        let u = authorize_url("http://h:1/", "http://localhost:8065", "st", "ch").unwrap();
        let u = Url::parse(&u).unwrap();
        assert_eq!(u.path(), "/identity/connect/authorize");
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "cli");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["scope"], "api offline_access");
        assert_eq!(q["redirect_uri"], "http://localhost:8065");
    }

    #[test]
    fn request_line_parsing() {
        assert_eq!(
            parse_request_line("GET /?code=a%20b&state=xyz HTTP/1.1"),
            Callback::Code { code: "a b".into(), state: "xyz".into() }
        );
        assert_eq!(
            parse_request_line("GET /?error=access_denied HTTP/1.1"),
            Callback::Error("access_denied".into())
        );
        assert_eq!(parse_request_line("GET /favicon.ico HTTP/1.1"), Callback::Other);
        assert_eq!(parse_request_line("POST /?code=a&state=b HTTP/1.1"), Callback::Other);
        assert_eq!(parse_request_line(""), Callback::Other);
    }

    async fn get(port: u16, target: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn loopback_roundtrip_and_state_check() {
        use secrecy::ExposeSecret;
        let lb = Loopback::bind().await.unwrap();
        let port = lb.port;
        let h =
            tokio::spawn(async move { lb.wait_for_code("good", Duration::from_secs(10)).await });
        assert!(get(port, "/favicon.ico").await.contains("404"));
        let page = get(port, "/?code=C0DE&state=good").await;
        assert!(page.contains("200 OK") && page.contains("close this window"));
        assert_eq!(h.await.unwrap().unwrap().expose_secret(), "C0DE");

        let lb = Loopback::bind().await.unwrap();
        let port = lb.port;
        let h =
            tokio::spawn(async move { lb.wait_for_code("good", Duration::from_secs(10)).await });
        let _ = get(port, "/?code=x&state=evil").await;
        assert!(matches!(h.await.unwrap(), Err(BackendError::Auth(_))));
    }

    #[tokio::test]
    async fn loopback_times_out() {
        let lb = Loopback::bind().await.unwrap();
        let r = lb.wait_for_code("s", Duration::from_millis(50)).await;
        assert!(matches!(r, Err(BackendError::Auth(_))));
    }

    #[test]
    fn relayed_callback_validation() {
        use secrecy::ExposeSecret;
        assert_eq!(relayed_code("code=C0DE&state=good", "good").unwrap().expose_secret(), "C0DE");
        assert_eq!(relayed_code("?code=C0DE&state=good", "good").unwrap().expose_secret(), "C0DE");
        let e = |q| relayed_code(q, "good").unwrap_err().to_string();
        assert!(e("code=x&state=evil").contains("state mismatch"));
        assert!(e("error=access_denied").contains("access_denied"));
        assert!(e("state=good").contains("no code"));
        assert!(e("").contains("no code"));
    }

    struct Relay {
        query: Option<&'static str>,
        cancelled: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl LoginInteractor for Relay {
        async fn master_password(&self, _: &sesa_core::ids::AccountId) -> Result<SecretString> {
            unreachable!()
        }
        async fn totp_code(&self, _: &sesa_core::ids::AccountId) -> Result<String> {
            unreachable!()
        }
        async fn open_browser(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn sso_relay(&self) -> bool {
            true
        }
        async fn sso_callback(&self) -> Result<String> {
            match self.query {
                Some(q) => Ok(q.to_owned()),
                None => std::future::pending().await,
            }
        }
        fn device_login_cancelled(&self) -> bool {
            self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn wait_relayed_validates_times_out_and_cancels() {
        use secrecy::ExposeSecret;
        let ok = Relay {
            query: Some("code=A&state=s"),
            cancelled: std::sync::atomic::AtomicBool::default(),
        };
        let r = wait_relayed(&ok, "s", Duration::from_secs(5)).await.unwrap();
        assert_eq!(r.expose_secret(), "A");
        let bad = Relay {
            query: Some("code=A&state=other"),
            cancelled: std::sync::atomic::AtomicBool::default(),
        };
        assert!(wait_relayed(&bad, "s", Duration::from_secs(5)).await.is_err());
        let idle = Relay { query: None, cancelled: std::sync::atomic::AtomicBool::default() };
        let e = wait_relayed(&idle, "s", Duration::from_millis(50)).await.unwrap_err();
        assert!(e.to_string().contains("timed out"));
        let gone = Relay { query: None, cancelled: true.into() };
        let e = wait_relayed(&gone, "s", Duration::from_secs(5)).await.unwrap_err();
        assert!(e.to_string().contains("cancelled"));
    }
}

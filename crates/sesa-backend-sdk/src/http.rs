//! HTTP layer: URL building, headers, rate-limit handling and error mapping.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
use sesa_backend::{BackendError, Result};
use url::Url;

/// `Bitwarden-Client-Name` sent with every request. Vaultwarden mirrors the official CLI.
pub const CLIENT_NAME: &str = "cli";
/// `Bitwarden-Client-Version` sent with every request: the Bitwarden compatibility version
/// that Vaultwarden 1.37.x reports (`/api/config`). Bump together with the SDK rev.
pub const CLIENT_VERSION: &str = "2026.11.5";
/// `Device-Type` (25 = Linux CLI).
pub const DEVICE_TYPE: &str = "25";
/// Device name shown in the Vaultwarden "devices" list.
pub const DEVICE_NAME: &str = "sesa";
const USER_AGENT: &str = concat!("sesa/", env!("CARGO_PKG_VERSION"));

/// Retries after HTTP 429 (so up to three attempts in total).
const MAX_429_RETRIES: u32 = 2;
/// Retries of an idempotent `GET` after HTTP 502/503/504 (proxy or server overload).
const MAX_5XX_RETRIES: u32 = 2;
/// Upper bound of one backoff sleep.
const MAX_BACKOFF: Duration = Duration::from_secs(15);

/// HTTP client bound to one Vaultwarden instance.
#[derive(Clone)]
pub struct Http {
    pub client: reqwest::Client,
    base: String,
}

fn net(e: reqwest::Error) -> BackendError {
    // The URL may carry an access token (websocket) - never include it.
    BackendError::Network(e.without_url().to_string())
}

impl Http {
    /// `cookies` enables the cookie store (needed only for SSO).
    pub fn new(base_url: &str, cookies: bool) -> Result<Self> {
        let u = Url::parse(base_url)
            .map_err(|e| BackendError::Internal(format!("invalid instance url: {e}")))?;
        if !matches!(u.scheme(), "http" | "https") {
            return Err(BackendError::Internal(
                "instance url must be http(s)".into(),
            ));
        }
        let mut h = HeaderMap::new();
        h.insert(
            "Bitwarden-Client-Name",
            HeaderValue::from_static(CLIENT_NAME),
        );
        h.insert(
            "Bitwarden-Client-Version",
            HeaderValue::from_static(CLIENT_VERSION),
        );
        h.insert("Device-Type", HeaderValue::from_static(DEVICE_TYPE));
        let tls = sesa_core::tls::http_client_config()
            .map_err(|e| BackendError::Internal(format!("tls configuration: {e}")))?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .default_headers(h)
            .cookie_store(cookies)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(net)?;
        Ok(Self {
            client,
            base: base_url.trim_end_matches('/').to_owned(),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }
    pub fn identity(&self, path: &str) -> String {
        format!("{}/identity{path}", self.base)
    }
    pub fn api(&self, path: &str) -> String {
        format!("{}/api{path}", self.base)
    }

    /// Websocket URL of the notification hub (`http` -> `ws`, `https` -> `wss`).
    pub fn ws_url(&self, access_token: &str) -> Result<Url> {
        let mut u = Url::parse(&format!("{}/notifications/hub", self.base))
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let scheme = if u.scheme() == "https" { "wss" } else { "ws" };
        u.set_scheme(scheme)
            .map_err(|()| BackendError::Internal("scheme".into()))?;
        u.query_pairs_mut()
            .append_pair("access_token", access_token);
        Ok(u)
    }

    /// Sends a request built by `mk`. On HTTP 429 it sleeps (bounded) and retries; a `GET` that
    /// is answered with 502/503/504 is retried twice (`Retry-After` or 1 s, 2 s). Other methods
    /// are never retried after a 5xx answer: they may not be idempotent. After the last retry
    /// the 5xx response is returned to the caller.
    pub async fn send(
        &self,
        mk: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        let mut attempt = 0;
        let mut attempt_5xx = 0;
        loop {
            let req = mk(&self.client).build().map_err(net)?;
            let idempotent = req.method() == reqwest::Method::GET;
            let resp = self.client.execute(req).await.map_err(net)?;
            let status = resp.status().as_u16();
            if idempotent && matches!(status, 502..=504) && attempt_5xx < MAX_5XX_RETRIES {
                let wait = parse_retry_after(resp.headers())
                    .unwrap_or(Duration::from_secs(1u64 << attempt_5xx))
                    .min(MAX_BACKOFF);
                tracing::debug!(status, ?wait, "server unavailable, retrying the GET");
                tokio::time::sleep(wait).await;
                attempt_5xx += 1;
                continue;
            }
            if status != 429 {
                return Ok(resp);
            }
            let retry_after = parse_retry_after(resp.headers());
            if attempt >= MAX_429_RETRIES {
                return Err(BackendError::RateLimited { retry_after });
            }
            let wait = retry_after
                .unwrap_or(Duration::from_secs(2u64 << attempt))
                .min(MAX_BACKOFF);
            tracing::warn!(?wait, "rate limited by server, backing off");
            tokio::time::sleep(wait).await;
            attempt += 1;
        }
    }
}

fn parse_retry_after(h: &HeaderMap) -> Option<Duration> {
    h.get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// Extracts a short human-readable message from a server error body (never the whole body).
pub fn extract_message(body: &str) -> String {
    let msg = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            [
                v.pointer("/ErrorModel/Message"),
                v.pointer("/errorModel/message"),
                v.get("error_description"),
                v.get("message"),
                v.get("Message"),
                v.get("error"),
            ]
            .into_iter()
            .flatten()
            .find_map(|x| x.as_str().map(str::to_owned))
        })
        .unwrap_or_default();
    msg.chars().take(200).collect()
}

/// Maps a non-success API response to a [`BackendError`].
pub fn map_api_error(status: u16, body: &str, retry_after: Option<Duration>) -> BackendError {
    let msg = extract_message(body);
    match status {
        401 => BackendError::Auth("unauthorized".into()),
        403 => BackendError::Forbidden,
        404 => BackendError::NotFound,
        429 => BackendError::RateLimited { retry_after },
        400 if is_stale_revision(&msg) => BackendError::Conflict,
        500..=599 => BackendError::Network(format!("server error {status}")),
        _ => BackendError::Internal(format!("http {status}: {msg}")),
    }
}

/// Vaultwarden answers a stale `lastKnownRevisionDate` with HTTP 400
/// "The client copy of this cipher is out of date. Resync the client and try again.".
pub fn is_stale_revision(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("out of date")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(u: &str) -> Http {
        Http::new(u, false).unwrap()
    }

    #[test]
    fn urls() {
        let h = http("http://localhost:18080/");
        assert_eq!(
            h.identity("/connect/token"),
            "http://localhost:18080/identity/connect/token"
        );
        assert_eq!(h.api("/sync"), "http://localhost:18080/api/sync");
        let h = http("https://vw.example.org/base");
        assert_eq!(
            h.api("/ciphers/x"),
            "https://vw.example.org/base/api/ciphers/x"
        );
    }

    #[test]
    fn ws_urls() {
        let u = http("http://localhost:18080").ws_url("a b+c").unwrap();
        assert_eq!(u.scheme(), "ws");
        assert_eq!(u.path(), "/notifications/hub");
        assert_eq!(u.query_pairs().next().unwrap().1, "a b+c");
        assert_eq!(http("https://x.org").ws_url("t").unwrap().scheme(), "wss");
    }

    #[test]
    fn rejects_bad_urls() {
        assert!(Http::new("ftp://x", false).is_err());
        assert!(Http::new("nonsense", false).is_err());
    }

    #[test]
    fn error_mapping() {
        let stale = r#"{"message":"The client copy of this cipher is out of date. Resync the client and try again."}"#;
        assert!(matches!(
            map_api_error(400, stale, None),
            BackendError::Conflict
        ));
        assert!(matches!(
            map_api_error(401, "", None),
            BackendError::Auth(_)
        ));
        assert!(matches!(
            map_api_error(403, "", None),
            BackendError::Forbidden
        ));
        assert!(matches!(
            map_api_error(404, "", None),
            BackendError::NotFound
        ));
        assert!(matches!(
            map_api_error(429, "", Some(Duration::from_secs(3))),
            BackendError::RateLimited { retry_after: Some(d) } if d.as_secs() == 3
        ));
        assert!(matches!(
            map_api_error(502, "x", None),
            BackendError::Network(_)
        ));
        let e = map_api_error(400, r#"{"ErrorModel":{"Message":"boom"}}"#, None);
        assert!(e.to_string().contains("boom"));
    }

    #[test]
    fn message_is_bounded() {
        let body = format!(r#"{{"message":"{}"}}"#, "x".repeat(1000));
        assert_eq!(extract_message(&body).len(), 200);
        assert_eq!(extract_message("not json"), "");
    }

    // Real sockets: the clock is not paused here (auto-advance would fire the client timeout);
    // `retry-after: 0` keeps the retries instant.

    /// Serves the scripted raw responses in order (one connection each) and counts requests.
    async fn scripted(
        responses: Vec<&'static str>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            for r in responses {
                let Ok((mut c, _)) = l.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let _ = c.read(&mut buf).await;
                h.fetch_add(1, Ordering::SeqCst);
                let _ = c.write_all(r.as_bytes()).await;
                let _ = c.shutdown().await;
            }
        });
        (url, hits)
    }

    const R503: &str = "HTTP/1.1 503 Service Unavailable\r\nretry-after: 0\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const R200: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

    #[tokio::test]
    async fn get_is_retried_after_503() {
        use std::sync::atomic::Ordering;
        let (url, hits) = scripted(vec![R503, R503, R200]).await;
        let h = http(&url);
        let r = h.send(|c| c.get(&url)).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn get_retries_are_bounded() {
        use std::sync::atomic::Ordering;
        let (url, hits) = scripted(vec![R503, R503, R503, R200]).await;
        let h = http(&url);
        let r = h.send(|c| c.get(&url)).await.unwrap();
        assert_eq!(r.status().as_u16(), 503);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn put_and_post_are_not_retried_after_503() {
        use std::sync::atomic::Ordering;
        for put in [true, false] {
            let (url, hits) = scripted(vec![R503, R200]).await;
            let h = http(&url);
            let r = h
                .send(|c| if put { c.put(&url) } else { c.post(&url) })
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 503);
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn retry_after_header() {
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("7"));
        assert_eq!(parse_retry_after(&h), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after(&HeaderMap::new()), None);
    }
}

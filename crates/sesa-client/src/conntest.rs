//! Server connection test and SSO detection (Vaultwarden / Bitwarden API).
//!
//! * `GET <url>/api/config`: version and server name (public, unauthenticated).
//! * `GET <url>/api/alive`: health check (also verifies the database in Vaultwarden).
//! * `GET <url>/identity/sso/prevalidate?domainHint=x`: Vaultwarden answers 200 with a `token`
//!   when SSO is enabled and an error (HTTP 400, "SSO sign-in is not available") otherwise.
//!   Verified against the Vaultwarden 1.37.5 source (`src/api/identity.rs`, route
//!   `/sso/prevalidate`, mounted under `/identity`).

use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;

/// Result of probing a server URL.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Probe {
    /// Probed base URL.
    pub url: String,
    /// The server answered over HTTP(S).
    pub reachable: bool,
    /// `/api/alive` succeeded.
    pub alive: bool,
    /// Server version, if reported.
    pub version: Option<String>,
    /// Server software name, if reported.
    pub server_name: Option<String>,
    /// `None` if it could not be determined.
    pub sso: Option<bool>,
    /// Root cause of a failed probe.
    pub error: Option<String>,
}

impl Probe {
    /// One-line human-readable summary.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut s = format!("{}: ", self.url);
        if !self.reachable {
            let _ = write!(s, "NOT reachable ({})", self.error.as_deref().unwrap_or("no answer"));
            return s;
        }
        s.push_str("reachable");
        if let Some(n) = &self.server_name {
            let _ = write!(s, ", server {n}");
        }
        if let Some(v) = &self.version {
            let _ = write!(s, " {v}");
        }
        s.push_str(if self.alive { ", alive" } else { ", /api/alive failed" });
        s.push_str(match self.sso {
            Some(true) => ", SSO enabled",
            Some(false) => ", SSO not enabled",
            None => ", SSO unknown",
        });
        s
    }
}

/// Normalizes a user-entered URL: adds `https://`, strips trailing slashes.
#[must_use]
pub fn normalize_url(input: &str) -> String {
    let t = input.trim().trim_end_matches('/');
    if t.contains("://") { t.to_owned() } else { format!("https://{t}") }
}

/// Tests a server: reachability, version, health and SSO support.
pub async fn probe(url: &str) -> Probe {
    let url = normalize_url(url);
    let mut p = Probe { url: url.clone(), ..Probe::default() };
    let tls = match sesa_core::tls::http_client_config() {
        Ok(c) => c,
        Err(e) => {
            p.error = Some(e.to_string());
            return p;
        }
    };
    let client = match reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("sesa-client/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            p.error = Some(e.to_string());
            return p;
        }
    };
    match client.get(format!("{url}/api/config")).send().await {
        Ok(r) => {
            p.reachable = true;
            if r.status().is_success() {
                if let Ok(v) = r.json::<serde_json::Value>().await {
                    p.version = v["version"].as_str().map(str::to_owned);
                    p.server_name = v["server"]["name"]
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| v["object"].as_str().map(|_| "Bitwarden-compatible".into()));
                }
            } else {
                p.error = Some(format!("/api/config answered HTTP {}", r.status()));
            }
        }
        Err(e) => {
            p.error = Some(root_cause(&e));
            return p;
        }
    }
    p.alive =
        client.get(format!("{url}/api/alive")).send().await.is_ok_and(|r| r.status().is_success());
    p.sso = match client
        .get(format!("{url}/identity/sso/prevalidate"))
        .query(&[("domainHint", "x")])
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body = r.json::<serde_json::Value>().await.ok();
            Some(body.is_some_and(|b| b.get("token").is_some()))
        }
        // Vaultwarden answers 400 "SSO sign-in is not available" when SSO is disabled.
        Ok(r) if r.status().is_client_error() => Some(false),
        _ => None,
    };
    p
}

/// The innermost cause; reqwest's own message hides it.
fn root_cause(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s = c.to_string();
        src = c.source();
    }
    s
}

/// Suggests an instance id from a URL (first label, skipping generic ones like `vault`).
#[must_use]
pub fn suggest_id(url: &str) -> String {
    let host = url.split("://").last().unwrap_or(url).split(['/', ':']).next().unwrap_or("");
    let generic = ["vault", "vaultwarden", "bitwarden", "bw", "vw", "pw", "passwords", "www"];
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    let pick = labels
        .iter()
        .find(|l| !generic.contains(&l.to_ascii_lowercase().as_str()))
        .or(labels.first())
        .copied()
        .unwrap_or("vault");
    let id: String = pick
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    if id.is_empty() {
        "vault".into()
    } else if id.chars().all(|c| c.is_ascii_digit()) {
        "local".into()
    } else {
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_urls() {
        assert_eq!(suggest_id("https://vault.home.example.org"), "home");
        assert_eq!(suggest_id("http://127.0.0.1:8080"), "local");
        assert_eq!(suggest_id("https://myvw.example"), "myvw");
        assert_eq!(normalize_url(" vault.example.org/ "), "https://vault.example.org");
        assert_eq!(normalize_url("http://x:1//"), "http://x:1");
    }
}

//! URI matching with Bitwarden semantics (ADR 0013): which stored login URIs match a URL or
//! host given by an agent (`uri:<url>` references, `list_items { uri }`).
//!
//! Per stored URI the match type decides: `Domain` (default, same registrable domain),
//! `Host` (host and non-default port), `StartsWith`, `Exact`, `Regex` and `Never`. Nothing in
//! here panics on hostile input: lengths are capped and regular expressions are compiled with
//! size limits.

use std::net::IpAddr;

use url::{Host, Url};

use crate::secret::UriMatch;

/// Match type of a stored URI without an explicit one (Bitwarden default).
pub const DEFAULT_URI_MATCH: UriMatch = UriMatch::Domain;
/// Longest URI (query or stored) that is considered.
pub const MAX_URI_LEN: usize = 2048;
/// Longest regular expression of a `RegularExpression` URI.
const MAX_REGEX_LEN: usize = 512;
const REGEX_SIZE_LIMIT: usize = 1 << 18;

/// Error of a `uri:` reference.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UriError(pub String);

/// A URL or host given by an agent, parsed once and matched against many stored URIs.
#[derive(Debug, Clone)]
pub struct UriQuery {
    raw: String,
    url: Url,
}

/// Parses `host`, `host:port`, `//host/path` or a full URL; a missing scheme means `https`.
fn parse_url(s: &str) -> Option<Url> {
    let s = s.trim();
    if s.is_empty() || s.len() > MAX_URI_LEN || s.chars().any(char::is_control) {
        return None;
    }
    let with_scheme = if s.contains("://") {
        s.to_owned()
    } else if let Some(r) = s.strip_prefix("//") {
        format!("https://{r}")
    } else {
        format!("https://{s}")
    };
    let u = Url::parse(&with_scheme).ok()?;
    u.host()?;
    Some(u)
}

impl UriQuery {
    /// Parses the argument of `uri:<url-or-host>`.
    pub fn parse(s: &str) -> Result<Self, UriError> {
        let raw = s.trim();
        if raw.is_empty() {
            return Err(UriError("empty URI".into()));
        }
        if raw.len() > MAX_URI_LEN {
            return Err(UriError("URI is too long".into()));
        }
        let url = parse_url(raw)
            .ok_or_else(|| UriError(format!("`{raw}` is not a valid URL or host name")))?;
        Ok(Self {
            raw: raw.to_owned(),
            url,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Does the stored URI `stored` with match type `mt` (`None` = default) match?
    pub fn matches(&self, stored: &str, mt: Option<UriMatch>) -> bool {
        let stored = stored.trim();
        if stored.is_empty() || stored.len() > MAX_URI_LEN {
            return false;
        }
        match mt.unwrap_or(DEFAULT_URI_MATCH) {
            UriMatch::Never => false,
            UriMatch::Domain => {
                parse_url(stored).is_some_and(|s| match (base_domain(&s), base_domain(&self.url)) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                })
            }
            UriMatch::Host => parse_url(stored)
                .is_some_and(|s| host_key(&s) == host_key(&self.url) && host_key(&s).is_some()),
            UriMatch::StartsWith => {
                self.raw.starts_with(stored) || self.url.as_str().starts_with(&prefix_of(stored))
            }
            UriMatch::Exact => {
                self.raw == stored
                    || parse_url(stored).is_some_and(|s| s.as_str() == self.url.as_str())
            }
            UriMatch::Regex => regex_matches(stored, &self.raw, self.url.as_str()),
        }
    }
}

/// Normalized form of a stored prefix (lower-case scheme and host, default scheme).
fn prefix_of(stored: &str) -> String {
    let has_path = stored
        .split_once("://")
        .map_or(stored, |(_, r)| r)
        .contains('/');
    match parse_url(stored) {
        Some(u) if has_path => u.as_str().to_owned(),
        Some(u) => u.as_str().trim_end_matches('/').to_owned(),
        None => stored.to_owned(),
    }
}

/// `(host, explicit port)`; the port is `None` for the scheme default (like Bitwarden's `host`).
fn host_key(u: &Url) -> Option<(String, Option<u16>)> {
    let h = match u.host()? {
        Host::Domain(d) => d.trim_end_matches('.').to_owned(),
        Host::Ipv4(i) => IpAddr::V4(i).to_string(),
        Host::Ipv6(i) => IpAddr::V6(i).to_string(),
    };
    Some((h, u.port()))
}

/// Registrable domain (public suffix list), or the whole host for IP addresses, single-label
/// names (`localhost`) and public suffixes themselves.
fn base_domain(u: &Url) -> Option<String> {
    match u.host()? {
        Host::Domain(d) => {
            let d = d.trim_end_matches('.');
            if d.is_empty() {
                return None;
            }
            Some(match psl::domain(d.as_bytes()) {
                Some(dom) => String::from_utf8_lossy(dom.as_bytes()).into_owned(),
                None => d.to_owned(),
            })
        }
        Host::Ipv4(i) => Some(i.to_string()),
        Host::Ipv6(i) => Some(i.to_string()),
    }
}

fn regex_matches(pattern: &str, raw: &str, normalized: &str) -> bool {
    if pattern.len() > MAX_REGEX_LEN {
        return false;
    }
    let Ok(re) = regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(32)
        .build()
    else {
        return false;
    };
    re.is_match(raw) || re.is_match(normalized)
}

/// Host (lower case, punycode) of a stored URI or a URL for display; `None` without a host.
/// Never includes scheme, port, path, query or user info.
pub fn host_only(uri: &str) -> Option<String> {
    let u = parse_url(uri)?;
    match u.host()? {
        Host::Domain(d) => Some(d.trim_end_matches('.').to_owned()),
        Host::Ipv4(i) => Some(i.to_string()),
        Host::Ipv6(i) => Some(i.to_string()),
    }
}

/// Parses `uri:<url-or-host>`; `None` if `s` is not a URI reference.
pub fn parse_uri_ref(s: &str) -> Option<Result<UriQuery, UriError>> {
    let rest = s.trim().strip_prefix(URI_REF_PREFIX)?;
    Some(UriQuery::parse(rest))
}

/// Prefix of a URI item reference.
pub const URI_REF_PREFIX: &str = "uri:";

#[cfg(test)]
mod tests {
    use super::*;
    use UriMatch::*;

    fn m(query: &str, stored: &str, mt: Option<UriMatch>) -> bool {
        UriQuery::parse(query).unwrap().matches(stored, mt)
    }

    #[test]
    fn domain_default() {
        // default match type is Domain
        assert!(m(
            "https://netbox.example.org",
            "https://netbox.example.org",
            None
        ));
        assert!(m(
            "https://netbox.example.org/login?x=1",
            "https://example.org",
            None
        ));
        assert!(m(
            "https://a.example.org",
            "https://b.example.org",
            Some(Domain)
        ));
        assert!(m("netbox.example.org", "https://example.org/path", None));
        assert!(m(
            "https://example.org:8443",
            "http://example.org",
            Some(Domain)
        ));
        assert!(!m(
            "https://example.com",
            "https://example.org",
            Some(Domain)
        ));
        assert!(!m("https://notexample.org", "https://example.org", None));
        // multi-label public suffixes
        assert!(m(
            "https://a.foo.co.uk",
            "https://b.foo.co.uk",
            Some(Domain)
        ));
        assert!(!m(
            "https://a.foo.co.uk",
            "https://a.bar.co.uk",
            Some(Domain)
        ));
        assert!(!m("https://foo.co.uk", "https://bar.co.uk", Some(Domain)));
        // private suffixes do not leak between tenants
        assert!(!m(
            "https://alice.github.io",
            "https://bob.github.io",
            Some(Domain)
        ));
        // case
        assert!(m("https://NetBox.Example.ORG", "https://example.org", None));
    }

    #[test]
    fn domain_ip_and_single_label() {
        assert!(m(
            "https://192.168.1.10:8443/x",
            "http://192.168.1.10",
            Some(Domain)
        ));
        assert!(!m(
            "https://192.168.1.11",
            "http://192.168.1.10",
            Some(Domain)
        ));
        assert!(m("http://[::1]:3000", "http://[::1]", Some(Domain)));
        assert!(m("http://localhost:3000", "http://localhost", Some(Domain)));
        assert!(!m("http://localhost", "http://otherhost", Some(Domain)));
        assert!(m("http://nas", "nas", None));
    }

    #[test]
    fn domain_idn() {
        assert!(m(
            "https://bücher.example.org",
            "https://xn--bcher-kva.example.org",
            Some(Host)
        ));
        assert!(m(
            "https://shop.münchen.de",
            "https://münchen.de",
            Some(Domain)
        ));
        assert!(m(
            "https://xn--mnchen-3ya.de",
            "https://münchen.de",
            Some(Domain)
        ));
        assert!(!m(
            "https://münchen.de",
            "https://muenchen.de",
            Some(Domain)
        ));
    }

    #[test]
    fn host_exact_port() {
        assert!(m(
            "https://netbox.example.org/a",
            "https://netbox.example.org",
            Some(Host)
        ));
        assert!(!m(
            "https://other.example.org",
            "https://netbox.example.org",
            Some(Host)
        ));
        assert!(!m(
            "https://example.org",
            "https://netbox.example.org",
            Some(Host)
        ));
        assert!(m(
            "https://h.example.org:8443",
            "http://h.example.org:8443/x",
            Some(Host)
        ));
        assert!(!m(
            "https://h.example.org:8444",
            "https://h.example.org:8443",
            Some(Host)
        ));
        assert!(!m(
            "https://h.example.org",
            "https://h.example.org:8443",
            Some(Host)
        ));
        // default ports are not explicit
        assert!(m(
            "https://h.example.org:443",
            "https://h.example.org",
            Some(Host)
        ));
        assert!(m("http://10.0.0.1:8080", "10.0.0.1:8080", Some(Host)));
    }

    #[test]
    fn starts_with() {
        let s = Some(StartsWith);
        assert!(m(
            "https://a.example.org/admin/users",
            "https://a.example.org/admin",
            s
        ));
        assert!(!m(
            "https://a.example.org/user",
            "https://a.example.org/admin",
            s
        ));
        assert!(m("https://a.example.org/x", "https://a.example.org", s));
        assert!(m("https://A.example.org/x", "https://a.example.org/", s));
        assert!(!m("http://a.example.org/x", "https://a.example.org", s));
    }

    #[test]
    fn exact() {
        let s = Some(Exact);
        assert!(m(
            "https://a.example.org/login",
            "https://a.example.org/login",
            s
        ));
        assert!(m("https://a.example.org", "https://a.example.org/", s));
        assert!(!m(
            "https://a.example.org/login/",
            "https://a.example.org/login",
            s
        ));
        assert!(!m(
            "https://a.example.org/login?x=1",
            "https://a.example.org/login",
            s
        ));
    }

    #[test]
    fn regex() {
        let s = Some(Regex);
        assert!(m(
            "https://a.example.org/x",
            r"^https://[a-z]+\.example\.org/",
            s
        ));
        assert!(m("https://A.EXAMPLE.org", r"example\.org/?$", s));
        assert!(!m(
            "https://a.example.net/x",
            r"^https://[a-z]+\.example\.org/",
            s
        ));
        // invalid, oversized and pathological expressions never match and never panic
        assert!(!m("https://a.example.org", "([", s));
        assert!(!m(
            "https://a.example.org",
            &"a".repeat(MAX_REGEX_LEN + 1),
            s
        ));
        assert!(!m(
            "https://a.example.org",
            "(((((((((((((((((((((((((((((((((((((((a)))))))))))))))))))))))))))))))))))))))",
            s
        ));
        assert!(!m("https://a.example.org", r"(a{1000}){1000}", s));
    }

    #[test]
    fn never_and_garbage() {
        assert!(!m(
            "https://a.example.org",
            "https://a.example.org",
            Some(Never)
        ));
        for bad in ["", " ", "http://", "://", "https://exa mple.org", "\u{0}"] {
            assert!(UriQuery::parse(bad).is_err(), "{bad:?}");
        }
        assert!(UriQuery::parse(&"a".repeat(MAX_URI_LEN + 1)).is_err());
        let q = UriQuery::parse("https://a.example.org").unwrap();
        assert!(!q.matches("", None));
        assert!(!q.matches("not a url at all ::", Some(Host)));
        assert!(!q.matches(&"x".repeat(MAX_URI_LEN + 1), Some(Exact)));
    }

    #[test]
    fn refs_and_host_only() {
        assert!(parse_uri_ref("vw://x").is_none());
        assert!(parse_uri_ref("uri:").unwrap().is_err());
        assert_eq!(
            parse_uri_ref("uri: https://NetBox.example.org:8443/a?b=1 ")
                .unwrap()
                .unwrap()
                .as_str(),
            "https://NetBox.example.org:8443/a?b=1"
        );
        assert_eq!(
            host_only("https://u:p@Host.Example.org:8443/x?y#z").unwrap(),
            "host.example.org"
        );
        assert_eq!(host_only("bücher.de").unwrap(), "xn--bcher-kva.de");
        assert_eq!(host_only("http://[::1]:80/").unwrap(), "::1");
        assert!(host_only("").is_none());
    }
}

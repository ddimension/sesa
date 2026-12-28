//! Pure helpers of the SSO redirect (ADR 0028 amendment): parsing of the browser's callback
//! and of the `redirect_uri` inside an authorize URL. Shared by the hub's loopback listener
//! (`sesa-backend-sdk`), the validation of a relayed callback and the desktop side that
//! catches the redirect for a hub login (`sesa-client`).

use url::Url;

/// Loopback ports the Bitwarden clients use for the SSO redirect.
pub const PORTS: std::ops::RangeInclusive<u16> = 8065..=8070;

/// Result of parsing the browser's redirect request.
#[derive(Debug, PartialEq, Eq)]
pub enum Callback {
    /// `?code&state`.
    Code {
        /// Authorization code.
        code: String,
        /// Value to compare with the one sent.
        state: String,
    },
    /// `?error=...` from the identity provider.
    Error(String),
    /// Anything else (favicon, probes): answered with 404, we keep waiting.
    Other,
}

/// Parses a query string (without the leading `?`).
#[must_use]
pub fn parse_query(query: &str) -> Callback {
    let (mut code, mut state, mut error) = (None, None, None);
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            _ => {}
        }
    }
    match (code, state, error) {
        (Some(code), Some(state), _) => Callback::Code { code, state },
        (_, _, Some(e)) => Callback::Error(e),
        _ => Callback::Other,
    }
}

/// The request target of `GET <target> HTTP/1.x`: `(path, query)`.
#[must_use]
pub fn parse_request_target(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    if parts.next() != Some("GET") {
        return None;
    }
    let u = Url::parse(&format!("http://localhost{}", parts.next()?)).ok()?;
    Some((u.path().to_owned(), u.query().unwrap_or("").to_owned()))
}

/// Parses the request line (`GET /?code=..&state=.. HTTP/1.1`).
#[must_use]
pub fn parse_request_line(line: &str) -> Callback {
    match parse_request_target(line) {
        Some((_, q)) => parse_query(&q),
        None => Callback::Other,
    }
}

/// Where the desktop has to listen for the redirect of an authorize URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectTarget {
    /// Loopback port to listen on.
    pub port: u16,
    /// Path of the redirect (`/` for the Bitwarden clients).
    pub path: String,
}

/// Extracts `redirect_uri` from an authorize URL. Only `http://localhost|127.0.0.1:<port>` with
/// a port in [`PORTS`] is accepted: a hub must not make the desktop listen anywhere else.
///
/// # Errors
///
/// No `redirect_uri`, or one that is not loopback HTTP on a port in [`PORTS`].
pub fn redirect_target(authorize_url: &str) -> Result<RedirectTarget, String> {
    let u = Url::parse(authorize_url).map_err(|_| "malformed sign-in URL".to_owned())?;
    let redirect = u
        .query_pairs()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.into_owned())
        .ok_or("the sign-in URL has no redirect_uri")?;
    let r = Url::parse(&redirect).map_err(|_| "malformed redirect_uri".to_owned())?;
    let local = matches!(r.host_str(), Some("localhost" | "127.0.0.1"));
    let port = r.port().unwrap_or(0);
    if r.scheme() != "http" || !local || !PORTS.contains(&port) {
        return Err(format!(
            "unexpected redirect_uri (only http://localhost:{}-{} is relayed)",
            PORTS.start(),
            PORTS.end()
        ));
    }
    Ok(RedirectTarget { port, path: r.path().to_owned() })
}

/// "You can close this window" page.
pub const PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>sesa</title></head>\
<body><p>Login complete. You can close this window.</p></body></html>";

/// A minimal HTTP/1.1 answer.
#[must_use]
pub fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
Connection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    )
}

/// Validates a relayed or received callback against the expected `state`; returns the code.
///
/// # Errors
///
/// An identity provider error, a wrong `state` or an unexpected request.
pub fn check(cb: Callback, expected_state: &str) -> Result<String, String> {
    match cb {
        Callback::Code { code, state } => {
            if state == expected_state {
                Ok(code)
            } else {
                Err("SSO state mismatch".into())
            }
        }
        Callback::Error(e) => {
            let e: String = e.chars().take(100).collect();
            Err(format!("SSO provider error: {e}"))
        }
        Callback::Other => Err("the relayed SSO callback carries no code".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_parsing_and_check() {
        assert_eq!(
            parse_query("code=a%20b&state=xyz"),
            Callback::Code { code: "a b".into(), state: "xyz".into() }
        );
        assert_eq!(check(parse_query("code=c&state=s"), "s").unwrap(), "c");
        assert!(check(parse_query("code=c&state=evil"), "s").unwrap_err().contains("mismatch"));
        assert!(
            check(parse_query("error=access_denied"), "s").unwrap_err().contains("access_denied")
        );
        assert!(check(parse_query("state=s"), "s").is_err());
        assert!(check(parse_query(""), "s").is_err());
    }

    #[test]
    fn redirect_target_is_restricted() {
        let ok = |r: &str| {
            redirect_target(&format!(
                "https://v/identity/connect/authorize?x=1&redirect_uri={r}&state=s"
            ))
        };
        assert_eq!(
            ok("http%3A%2F%2Flocalhost%3A8066").unwrap(),
            RedirectTarget { port: 8066, path: "/".into() }
        );
        assert_eq!(ok("http%3A%2F%2F127.0.0.1%3A8065%2Fcb").unwrap().path, "/cb");
        assert!(ok("http%3A%2F%2Flocalhost%3A22").is_err());
        assert!(ok("http%3A%2F%2Fevil.example%3A8065").is_err());
        assert!(ok("https%3A%2F%2Flocalhost%3A8065").is_err());
        assert!(redirect_target("https://v/authorize?state=s").is_err());
        assert!(redirect_target("nonsense").is_err());
    }

    #[test]
    fn request_target() {
        assert_eq!(
            parse_request_target("GET /cb?a=b HTTP/1.1"),
            Some(("/cb".into(), "a=b".into()))
        );
        assert_eq!(parse_request_target("POST / HTTP/1.1"), None);
    }
}

//! Proxy URLs of the ssh tools (ADR 0047): `socks4://`, `socks4a://`, `socks5://`,
//! `socks5h://` and `http://` with `host:port` and optional `user[:password]@`.
//!
//! The same parser serves the client (`sesa proxy-connect`, the `proxy` parameter), the daemon
//! (the `--proxy` marker of an approval string) and pattern matching. No error message ever
//! repeats the input: it may carry a password.

use zeroize::Zeroizing;

/// Environment variable with `user[:password]` for a proxy URL without credentials.
pub const ENV_PROXY_AUTH: &str = "SESA_PROXY_AUTH";

/// What stands for a password in an approval string.
pub const REDACTED: &str = "***";

/// Longest user name or password (SOCKS5, RFC 1929).
const MAX_CREDENTIAL: usize = 255;

/// Which protocol the proxy speaks and who resolves the destination name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    /// SOCKS4, the destination is resolved locally.
    Socks4,
    /// `SOCKS4a`, the proxy resolves the name.
    Socks4a,
    /// SOCKS5, the destination is resolved locally.
    Socks5,
    /// SOCKS5, the proxy resolves the name.
    Socks5h,
    /// HTTP `CONNECT`.
    Http,
}

impl ProxyScheme {
    /// Every scheme.
    const ALL: [Self; 5] = [Self::Socks4, Self::Socks4a, Self::Socks5, Self::Socks5h, Self::Http];

    /// The URL scheme.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
            Self::Http => "http",
        }
    }

    /// The destination name is resolved on this machine, not by the proxy.
    #[must_use]
    pub const fn resolves_locally(self) -> bool {
        matches!(self, Self::Socks4 | Self::Socks5)
    }

    /// SOCKS4 and `SOCKS4a` know only a user id.
    #[must_use]
    pub const fn is_socks4(self) -> bool {
        matches!(self, Self::Socks4 | Self::Socks4a)
    }
}

/// A parsed proxy URL. `Debug` never shows the password.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    /// Protocol.
    pub scheme: ProxyScheme,
    /// Host name or address (an IPv6 literal without brackets), lower case.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User name.
    pub user: Option<String>,
    /// Password.
    pub password: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProxyUrl({})", self.redacted())
    }
}

/// The forms an error message lists.
const FORMS: &str = "expected socks4://, socks4a://, socks5://, socks5h:// or http:// followed by [user[:password]@]host:port (no path, query or fragment; percent-encode special characters in the user and password)";

/// An error message that never repeats the input.
fn err(why: &str) -> String {
    format!("invalid proxy URL: {why}; {FORMS}")
}

/// Decodes `%XX`; `None` for a bad escape or invalid UTF-8.
fn percent_decode(s: &str) -> Option<Zeroizing<String>> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out.to_vec()).ok().map(Zeroizing::new)
}

/// Bounds a user name or password.
fn check_credential(s: &str, what: &str) -> Result<(), String> {
    if s.len() > MAX_CREDENTIAL || s.chars().any(char::is_control) {
        return Err(err(&format!("the {what} is too long or contains control characters")));
    }
    Ok(())
}

impl ProxyUrl {
    /// Parses a proxy URL.
    ///
    /// # Errors
    ///
    /// Returns a message (without the input) for anything but the documented forms.
    pub fn parse(url: &str) -> Result<Self, String> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| err("no scheme"))?;
        let scheme = ProxyScheme::ALL
            .into_iter()
            .find(|s| s.as_str().eq_ignore_ascii_case(scheme))
            .ok_or_else(|| err("unsupported scheme"))?;
        let (userinfo, authority) = match rest.rsplit_once('@') {
            Some((u, a)) => (Some(u), a),
            None => (None, rest),
        };
        if userinfo.is_some_and(|u| u.contains(['/', '?', '#', '@']))
            || authority.contains(['/', '?', '#'])
        {
            return Err(err("a path, query, fragment or unencoded `@`, `/`, `?`, `#`"));
        }
        let (host, port) = if let Some(r) = authority.strip_prefix('[') {
            let (h, tail) = r.split_once(']').ok_or_else(|| err("a `[` without `]`"))?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(err("not an IPv6 address in brackets"));
            }
            (h, tail.strip_prefix(':').ok_or_else(|| err("no port"))?)
        } else {
            let (h, p) = authority.rsplit_once(':').ok_or_else(|| err("no port"))?;
            if h.is_empty()
                || h.starts_with('-')
                || !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(err(
                    "the host may only contain letters, digits, `.`, `_`, `-` (IPv6 in brackets)",
                ));
            }
            (h, p)
        };
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0 && port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| err("invalid port"))?;
        let mut out =
            Self { scheme, host: host.to_ascii_lowercase(), port, user: None, password: None };
        if let Some(info) = userinfo {
            let (user, password) = match info.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (info, None),
            };
            let user = percent_decode(user).ok_or_else(|| err("bad percent encoding"))?;
            let password = password
                .map(|p| percent_decode(p).ok_or_else(|| err("bad percent encoding")))
                .transpose()?;
            out.set_credentials(user.to_string(), password)?;
        }
        Ok(out)
    }

    /// Checks and stores the credentials.
    fn set_credentials(
        &mut self,
        user: String,
        password: Option<Zeroizing<String>>,
    ) -> Result<(), String> {
        if user.is_empty() || user.contains(':') {
            return Err(err("the user name is empty or contains `:`"));
        }
        check_credential(&user, "user name")?;
        if let Some(p) = &password {
            if self.scheme.is_socks4() {
                return Err(err("SOCKS4 has a user id but no password"));
            }
            check_credential(p, "password")?;
        }
        self.user = Some(user);
        self.password = password;
        Ok(())
    }

    /// Takes `user[:password]` of [`ENV_PROXY_AUTH`] when the URL has no user. SOCKS4 uses the
    /// user id only.
    ///
    /// # Errors
    ///
    /// Fails for an unusable value.
    pub fn apply_env_auth(&mut self, value: &str) -> Result<(), String> {
        if self.user.is_some() || value.is_empty() {
            return Ok(());
        }
        let (user, password) = match value.split_once(':') {
            Some((u, p)) => (u, Some(Zeroizing::new(p.to_owned()))),
            None => (value, None),
        };
        let password = password.filter(|_| !self.scheme.is_socks4());
        self.set_credentials(user.to_owned(), password)
            .map_err(|e| format!("{ENV_PROXY_AUTH}: {e}"))
    }

    /// `user[:password]` as [`ENV_PROXY_AUTH`] carries it; `None` without a user.
    #[must_use]
    pub fn auth_value(&self) -> Option<Zeroizing<String>> {
        let user = self.user.as_deref()?;
        Some(Zeroizing::new(match &self.password {
            Some(p) => format!("{user}:{}", p.as_str()),
            None => user.to_owned(),
        }))
    }

    /// `host:port`, an IPv6 literal in brackets.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// `scheme://host:port`, without any credentials.
    #[must_use]
    pub fn without_credentials(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority())
    }

    /// The canonical form of the approval string: the password as `***`, the user
    /// percent-encoded (so it holds no space or glob character).
    #[must_use]
    pub fn redacted(&self) -> String {
        use std::fmt::Write as _;
        let Some(user) = &self.user else {
            return self.without_credentials();
        };
        let mut u = String::new();
        for b in user.bytes() {
            if b.is_ascii_alphanumeric() || b"._~+-".contains(&b) {
                u.push(char::from(b));
            } else {
                let _ = write!(u, "%{b:02X}");
            }
        }
        let pw = if self.password.is_some() { format!(":{REDACTED}") } else { String::new() };
        format!("{}://{u}{pw}@{}", self.scheme.as_str(), self.authority())
    }

    /// True when `s` is exactly the canonical redacted form of a proxy URL.
    #[must_use]
    pub fn is_canonical_marker(s: &str) -> bool {
        Self::parse(s).is_ok_and(|p| p.redacted() == s)
    }
}

/// ` --proxy URL` marker (with a trailing space) of an approval string; empty without a proxy.
#[must_use]
pub fn marker(proxy: Option<&ProxyUrl>) -> String {
    proxy.map_or_else(String::new, |p| format!("--proxy {} ", p.redacted()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_are_parsed_and_redacted() {
        for (url, red) in [
            ("socks4://10.0.0.1:1080", "socks4://10.0.0.1:1080"),
            ("socks4a://me@Proxy.Example:1080", "socks4a://me@proxy.example:1080"),
            ("socks5://[::1]:1080", "socks5://[::1]:1080"),
            ("SOCKS5H://u%40x:p%3A%2F%20w@h:1", "socks5h://u%40x:***@h:1"),
            ("http://u:secret@h:3128", "http://u:***@h:3128"),
            ("socks5://a*b:p@h:2", "socks5://a%2Ab:***@h:2"),
        ] {
            let p = ProxyUrl::parse(url).unwrap();
            assert_eq!(p.redacted(), red, "{url}");
            assert!(ProxyUrl::is_canonical_marker(red), "{red}");
            assert!(!format!("{p:?}").contains("secret"), "{p:?}");
        }
        let p = ProxyUrl::parse("socks5h://u%40x:p%3A%2F%20w@h:1").unwrap();
        assert_eq!(p.auth_value().unwrap().as_str(), "u@x:p:/ w");
        assert_eq!(p.without_credentials(), "socks5h://h:1");
    }

    #[test]
    fn other_forms_are_refused_without_echoing_the_input() {
        for bad in [
            "",
            "h:1080",
            "ftp://h:1",
            "https://h:1",
            "socks5://h",
            "socks5://h:0",
            "socks5://h:70000",
            "socks5://h:+1",
            "socks5://h:1/",
            "socks5://h:1/path",
            "http://h:1?q",
            "http://h:1#f",
            "socks5://::1:1080",
            "socks5://[::1]",
            "socks5://[zz]:1",
            "socks5://-h:1",
            "socks5://a b:1",
            "socks5://a;b:1",
            "socks5://a%25:1",
            "socks5://:1",
            "socks5://@h:1",
            "socks5://:hunter2@h:1",
            "socks5://u:hunter2@@h:1",
            "socks5://u:hunter2%zz@h:1",
            "socks5://u:hun/ter2@h:1",
            "socks5://u:hunter2%0a@h:1",
            "socks4://u:hunter2@h:1",
            "socks5://u%3Av:hunter2@h:1",
        ] {
            let e = ProxyUrl::parse(bad).unwrap_err();
            assert!(!e.contains("hunter2") && !e.contains("hun/ter2"), "{bad}: {e}");
        }
        assert!(!ProxyUrl::is_canonical_marker("socks5://u:real@h:1"));
        assert!(!ProxyUrl::is_canonical_marker("socks5://H:1"));
    }

    #[test]
    fn environment_credentials_fill_a_url_without_user() {
        let mut p = ProxyUrl::parse("socks5h://h:1").unwrap();
        p.apply_env_auth("u:p:w").unwrap();
        assert_eq!(p.password.as_deref().map(String::as_str), Some("p:w"));
        p.apply_env_auth("other:x").unwrap();
        assert_eq!(p.user.as_deref(), Some("u"), "the URL wins");
        let mut s4 = ProxyUrl::parse("socks4a://h:1").unwrap();
        s4.apply_env_auth("u:p").unwrap();
        assert_eq!((s4.user.as_deref(), s4.password.is_none()), (Some("u"), true));
    }
}

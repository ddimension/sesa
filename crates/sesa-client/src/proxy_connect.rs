//! SOCKS4/4a/5/5h and HTTP `CONNECT` for the ssh tools (ADR 0047): the `sesa proxy-connect`
//! helper that OpenSSH runs as `ProxyCommand`, and the `ProxyCommand` sesa builds for it.
//!
//! Error messages go to stderr (ssh shows them); they never contain credentials.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sesa_core::proxy::{ENV_PROXY_AUTH, ProxyScheme, ProxyUrl};

/// Subcommand of `sesa` that is the helper.
pub const SUBCOMMAND: &str = "proxy-connect";

/// Time for the TCP connection and the handshake together.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest HTTP response header of a proxy.
const MAX_HTTP_HEADER: usize = 8 * 1024;

/// The socket while handshaking: every read and write is bounded by one deadline.
struct Handshake {
    /// The connection to the proxy.
    stream: TcpStream,
    /// End of the handshake.
    deadline: Instant,
}

impl Handshake {
    /// The time left, or an error after the deadline.
    fn remaining(&self) -> Result<Duration, String> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "the proxy did not answer in time".to_owned())
    }

    /// Writes all of `data` within the deadline.
    fn send(&mut self, data: &[u8]) -> Result<(), String> {
        let t = self.remaining()?;
        self.stream
            .set_write_timeout(Some(t))
            .and_then(|()| self.stream.write_all(data))
            .map_err(|e| io_error("cannot write to the proxy", &e))
    }

    /// Reads exactly `buf.len()` bytes: nothing of what follows the handshake is consumed.
    fn receive(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0;
        while done < buf.len() {
            let t = self.remaining()?;
            self.stream
                .set_read_timeout(Some(t))
                .map_err(|e| io_error("cannot read from the proxy", &e))?;
            match self.stream.read(&mut buf[done..]) {
                Ok(0) => return Err("the proxy closed the connection".to_owned()),
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error("cannot read from the proxy", &e)),
            }
        }
        Ok(())
    }

    /// Reads one byte.
    fn byte(&mut self) -> Result<u8, String> {
        let mut b = [0];
        self.receive(&mut b)?;
        Ok(b[0])
    }
}

/// Turns a socket error into a message.
fn io_error(what: &str, e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    if matches!(e.kind(), K::WouldBlock | K::TimedOut) {
        "the proxy did not answer in time".to_owned()
    } else {
        format!("{what}: {e}")
    }
}

/// A destination as `%h` or a resolved `HostName` gives it: an IPv6 literal with or without
/// brackets, else a name without anything that could break a request line.
fn destination(host: &str) -> Result<&str, String> {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let ok = !bare.is_empty()
        && bare.len() <= 255
        && bare.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '/' | '@' | '[' | ']'));
    if ok { Ok(bare) } else { Err("invalid destination host".to_owned()) }
}

/// Resolves a name on this machine.
fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let all: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve `{host}` locally: {e}"))?
        .collect();
    if all.is_empty() {
        return Err(format!("cannot resolve `{host}` locally"));
    }
    Ok(all)
}

/// Connects to the proxy and performs the handshake for `host:port`. The returned stream
/// carries the connection to the destination.
///
/// # Errors
///
/// Returns a message (without credentials) if the proxy cannot be reached, refuses or answers
/// something else than the protocol.
pub fn connect(
    proxy: &ProxyUrl,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let host = destination(host)?;
    let deadline = Instant::now() + timeout;
    let mut last = None;
    let mut stream = None;
    for addr in resolve(&proxy.host, proxy.port)
        .map_err(|_| format!("cannot resolve the proxy host `{}`", proxy.host))?
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e.to_string()),
        }
    }
    let stream = stream.ok_or_else(|| {
        format!(
            "cannot connect to the proxy {}: {}",
            proxy.authority(),
            last.unwrap_or_else(|| "timed out".to_owned())
        )
    })?;
    let mut h = Handshake { stream, deadline };
    match proxy.scheme {
        ProxyScheme::Socks4 | ProxyScheme::Socks4a => socks4(&mut h, proxy, host, port)?,
        ProxyScheme::Socks5 | ProxyScheme::Socks5h => socks5(&mut h, proxy, host, port)?,
        ProxyScheme::Http => http_connect(&mut h, proxy, host, port)?,
    }
    h.stream
        .set_read_timeout(None)
        .and_then(|()| h.stream.set_write_timeout(None))
        .map_err(|e| io_error("cannot use the proxy connection", &e))?;
    Ok(h.stream)
}

/// The SOCKS4 / `SOCKS4a` `CONNECT` handshake.
fn socks4(h: &mut Handshake, proxy: &ProxyUrl, host: &str, port: u16) -> Result<(), String> {
    let literal: Option<IpAddr> = host.parse().ok();
    let (address, name) = match literal {
        Some(IpAddr::V4(a)) => (a.octets(), None),
        Some(IpAddr::V6(_)) => return Err("SOCKS4 cannot reach an IPv6 address".to_owned()),
        // SOCKS4a: an address 0.0.0.x (x != 0) says that the name follows
        None if proxy.scheme == ProxyScheme::Socks4a => ([0, 0, 0, 1], Some(host)),
        None => {
            let v4 = resolve(host, port)?
                .into_iter()
                .find_map(|a| match a.ip() {
                    IpAddr::V4(a) => Some(a),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| format!("`{host}` has no IPv4 address (SOCKS4 knows only IPv4)"))?;
            (v4.octets(), None)
        }
    };
    let mut req = vec![4, 1];
    req.extend(port.to_be_bytes());
    req.extend(address);
    req.extend(proxy.user.as_deref().unwrap_or_default().as_bytes());
    req.push(0);
    if let Some(n) = name {
        req.extend(n.as_bytes());
        req.push(0);
    }
    h.send(&req)?;
    let mut reply = [0; 8];
    h.receive(&mut reply)?;
    if reply[0] != 0 {
        return Err("the answer of the proxy is not SOCKS4".to_owned());
    }
    match reply[1] {
        0x5a => Ok(()),
        0x5b => Err("the SOCKS4 proxy rejected or failed the request".to_owned()),
        0x5c => Err("the SOCKS4 proxy cannot reach identd on this machine".to_owned()),
        0x5d => Err("the SOCKS4 proxy refused the user id".to_owned()),
        c => Err(format!("the SOCKS4 proxy answered with the unknown code {c}")),
    }
}

/// The SOCKS5 handshake (RFC 1928, 1929).
fn socks5(h: &mut Handshake, proxy: &ProxyUrl, host: &str, port: u16) -> Result<(), String> {
    let methods: &[u8] = if proxy.user.is_some() { &[0, 2] } else { &[0] };
    let mut hello = vec![5, u8::try_from(methods.len()).unwrap_or(1)];
    hello.extend(methods);
    h.send(&hello)?;
    let mut choice = [0; 2];
    h.receive(&mut choice)?;
    if choice[0] != 5 {
        return Err("the answer of the proxy is not SOCKS5".to_owned());
    }
    match (choice[1], proxy.user.as_deref()) {
        (0, _) => {}
        (2, Some(user)) => {
            let password = proxy.password.as_ref().map_or("", |p| p.as_str());
            let mut auth = zeroize::Zeroizing::new(vec![1]);
            for part in [user, password] {
                auth.push(u8::try_from(part.len()).map_err(|_| "credentials too long")?);
                auth.extend(part.as_bytes());
            }
            h.send(&auth)?;
            let mut status = [0; 2];
            h.receive(&mut status)?;
            if status[1] != 0 {
                return Err("the SOCKS5 proxy refused the user name or password".to_owned());
            }
        }
        _ => {
            return Err(if proxy.user.is_some() {
                "the SOCKS5 proxy accepts none of the offered authentication methods".to_owned()
            } else {
                format!(
                    "the SOCKS5 proxy asks for authentication (give user:password in the proxy URL or in {ENV_PROXY_AUTH})"
                )
            });
        }
    }
    let mut req = vec![5, 1, 0];
    let address = match host.parse::<IpAddr>() {
        Ok(a) => Some(a),
        Err(_) if proxy.scheme == ProxyScheme::Socks5 => Some(resolve(host, port)?[0].ip()),
        Err(_) => None,
    };
    match address {
        Some(IpAddr::V4(a)) => {
            req.push(1);
            req.extend(a.octets());
        }
        Some(IpAddr::V6(a)) => {
            req.push(4);
            req.extend(a.octets());
        }
        None => {
            req.push(3);
            req.push(u8::try_from(host.len()).map_err(|_| "host name too long")?);
            req.extend(host.as_bytes());
        }
    }
    req.extend(port.to_be_bytes());
    h.send(&req)?;
    let mut reply = [0; 4];
    h.receive(&mut reply)?;
    if reply[0] != 5 {
        return Err("the answer of the proxy is not SOCKS5".to_owned());
    }
    if reply[1] != 0 {
        let why = match reply[1] {
            1 => "general failure",
            2 => "the connection is not allowed by its rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!("the SOCKS5 proxy cannot connect to {host}:{port}: {why}"));
    }
    // the bound address: read and dropped
    let len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(h.byte()?),
        _ => return Err("the SOCKS5 proxy sent an unknown address type".to_owned()),
    };
    let mut rest = vec![0; len + 2];
    h.receive(&mut rest)
}

/// The HTTP `CONNECT` handshake.
fn http_connect(h: &mut Handshake, proxy: &ProxyUrl, host: &str, port: u16) -> Result<(), String> {
    use base64::Engine as _;
    let authority = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req =
        zeroize::Zeroizing::new(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"));
    if let Some(user) = &proxy.user {
        let plain = zeroize::Zeroizing::new(format!(
            "{user}:{}",
            proxy.password.as_ref().map_or("", |p| p.as_str())
        ));
        let token = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(plain.as_bytes()),
        );
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&token);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    h.send(req.as_bytes())?;
    // byte by byte: what follows the empty line belongs to the destination
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        if head.len() >= MAX_HTTP_HEADER {
            return Err("the HTTP proxy sent a too long response header".to_owned());
        }
        head.push(h.byte()?);
    }
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next().unwrap_or_default();
    let code = line
        .strip_prefix("HTTP/1.")
        .and_then(|r| r.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "the answer of the proxy is not HTTP".to_owned())?;
    match code {
        200..=299 => Ok(()),
        407 => Err(format!(
            "the HTTP proxy asks for authentication or refused it (407; user:password in the proxy URL or in {ENV_PROXY_AUTH})"
        )),
        403 => Err(format!("the HTTP proxy forbids CONNECT to {authority} (403)")),
        502..=504 => Err(format!("the HTTP proxy cannot reach {authority} ({code})")),
        _ => Err(format!("the HTTP proxy refused CONNECT to {authority} ({code})")),
    }
}

/// The helper: connects, then copies stdin to the socket and the socket to stdout until the
/// destination closes. `proxy` may carry credentials, else [`ENV_PROXY_AUTH`] does.
///
/// # Errors
///
/// Returns a message for an invalid URL, a failed handshake or a broken stdout.
pub fn run(proxy: &str, host: &str, port: u16) -> Result<(), String> {
    let mut proxy = ProxyUrl::parse(proxy)?;
    if let Ok(auth) = std::env::var(ENV_PROXY_AUTH) {
        proxy.apply_env_auth(&zeroize::Zeroizing::new(auth))?;
    }
    let stream = connect(&proxy, host, port, HANDSHAKE_TIMEOUT)?;
    let mut to_socket = stream.try_clone().map_err(|e| io_error("cannot use the socket", &e))?;
    // ends with the process: ssh closes the pipe or kills the helper
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut to_socket);
        let _ = to_socket.shutdown(Shutdown::Write);
    });
    let mut from_socket = stream;
    let mut out = std::io::stdout().lock();
    let mut buf = [0; 16 * 1024];
    loop {
        match from_socket.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => out
                .write_all(&buf[..n])
                .and_then(|()| out.flush())
                .map_err(|e| format!("cannot write to stdout: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error("the proxy connection broke", &e)),
        }
    }
}

/// The `ProxyCommand` value that runs `helper` for `host:port` through `proxy` (credentials are
/// not part of it, they go to the ssh environment as [`ENV_PROXY_AUTH`]).
///
/// # Errors
///
/// Fails if a word cannot be part of a `ProxyCommand` (`%`, control characters).
pub fn proxy_command(
    helper: &Path,
    proxy: &ProxyUrl,
    host: &str,
    port: u16,
) -> Result<String, String> {
    let words = [
        helper.display().to_string(),
        SUBCOMMAND.to_owned(),
        "--".to_owned(),
        proxy.without_credentials(),
        host.to_owned(),
        port.to_string(),
    ];
    crate::route::proxy_command_line(&words)
}

/// The words of a configured command line (`"..."` and `'...'` quoting, no escapes).
fn words(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quote, mut any) = (None, false);
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                any = true;
            }
            None if c.is_ascii_whitespace() => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            None => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    quote.is_none().then_some(out)
}

/// The proxy of a `ProxyCommand` of the ssh configuration that is exactly the helper:
/// `<sesa> proxy-connect [--] URL %h %p`, where `<sesa>` is `sesa` or the path of `helper`.
/// Anything else is `None` (it stays an unhardened `ProxyCommand`).
#[must_use]
pub fn helper_proxy(line: &str, helper: &Path) -> Option<ProxyUrl> {
    let w = words(line)?;
    let (program, rest) = w.split_first()?;
    let rest = match rest {
        [sub, dash, rest @ ..] if sub == SUBCOMMAND && dash == "--" => rest,
        [sub, rest @ ..] if sub == SUBCOMMAND => rest,
        _ => return None,
    };
    let [url, h, p] = rest else {
        return None;
    };
    let named_sesa =
        program == "sesa" || (cfg!(windows) && program.eq_ignore_ascii_case("sesa.exe"));
    let installed = || {
        let real = |p: &Path| std::fs::canonicalize(p).ok();
        Path::new(program).is_absolute()
            && real(&PathBuf::from(program)).is_some_and(|a| Some(a) == real(helper))
    };
    // `%%` is ssh's literal `%` (percent-encoded credentials); any other token is not ours
    if h != "%h" || p != "%p" || url.replace("%%", "").contains('%') {
        return None;
    }
    if !(named_sesa || installed()) {
        return None;
    }
    ProxyUrl::parse(&url.replace("%%", "%")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_helper_command_of_the_config_is_recognized() {
        let me = std::env::current_exe().unwrap();
        let abs = me.display().to_string();
        for ok in [
            "sesa proxy-connect socks5h://127.0.0.1:1080 %h %p".to_owned(),
            "sesa proxy-connect -- http://u:a%%40b@proxy:3128 %h %p".to_owned(),
            format!("\"{abs}\" proxy-connect socks5://[::1]:1 %h %p"),
        ] {
            assert!(helper_proxy(&ok, &me).is_some(), "{ok}");
        }
        for bad in [
            "nc -X 5 -x h:1 %h %p",
            "sesa proxy-connect socks5h://h:1 web1 22",
            "sesa proxy-connect socks5h://h:1 %h %p ; id",
            "sesa proxy-connect socks5h://%h:1 %h %p",
            "exec sesa proxy-connect socks5h://h:1 %h %p",
            "/tmp/other/sesa proxy-connect socks5h://h:1 %h %p",
            "sh -c 'sesa proxy-connect socks5h://h:1 %h %p'",
        ] {
            assert!(helper_proxy(bad, &me).is_none(), "{bad}");
        }
        let p = helper_proxy("sesa proxy-connect http://u:a%%40b@proxy:3128 %h %p", &me).unwrap();
        assert_eq!(p.password.as_deref().map(String::as_str), Some("a@b"));
    }

    #[test]
    fn the_built_command_quotes_and_holds_no_credentials() {
        let p = ProxyUrl::parse("socks5h://u:topsecret@[::1]:1080").unwrap();
        let line = proxy_command(Path::new("/opt/my apps/sesa"), &p, "web1", 22).unwrap();
        if cfg!(windows) {
            assert!(line.starts_with("\"/opt/my apps/sesa\" proxy-connect -- "), "{line}");
        } else {
            assert_eq!(line, "'/opt/my apps/sesa' proxy-connect -- 'socks5h://[::1]:1080' web1 22");
        }
        assert!(proxy_command(Path::new("/x%h/sesa"), &p, "web1", 22).is_err());
    }
}

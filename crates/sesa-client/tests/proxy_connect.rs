//! The `sesa proxy-connect` client (ADR 0047) against tiny in-process SOCKS4/4a/5 and HTTP
//! CONNECT proxies: every scheme, authentication, who resolves the name, refusals, IPv6 and
//! that nothing after the handshake is consumed. Dummy credentials only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use sesa_client::proxy_connect::connect;
use sesa_core::proxy::ProxyUrl;

/// What the test proxy saw.
#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    /// Destination as it arrived: `ip:4.3.2.1`, `ip6:...` or `name:...`, then the port.
    target: String,
    /// `user:password`, or the SOCKS4 user id.
    auth: Option<String>,
}

#[derive(Clone, Copy)]
enum Answer {
    Accept,
    /// SOCKS reply code / HTTP status.
    Refuse(u16),
    /// SOCKS5: refuse the user name and password.
    BadAuth,
}

fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    b
}

fn read_until_nul(s: &mut TcpStream) -> String {
    let mut v = Vec::new();
    loop {
        match read_n(s, 1)[0] {
            0 => return String::from_utf8(v).unwrap(),
            b => v.push(b),
        }
    }
}

/// The banner a "destination" behind the proxy sends right after the handshake answer, in the
/// same write: the client must not swallow it.
const BANNER: &[u8] = b"SSH-2.0-test\r\n";

fn socks4(s: &mut TcpStream, a: Answer) -> Seen {
    let head = read_n(s, 7); // command, port, address (the version is read already)
    assert_eq!(head[0], 1);
    let port = u16::from_be_bytes([head[1], head[2]]);
    let ip = &head[3..7];
    let user = read_until_nul(s);
    let host = if ip[..3] == [0, 0, 0] {
        format!("name:{}", read_until_nul(s))
    } else {
        format!("ip:{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    };
    let code = match a {
        Answer::Accept => 0x5a,
        Answer::Refuse(c) => u8::try_from(c).unwrap(),
        Answer::BadAuth => 0x5d,
    };
    let mut reply = vec![0, code, 0, 0, 0, 0, 0, 0];
    reply.extend(BANNER);
    s.write_all(&reply).unwrap();
    Seen { target: format!("{host}:{port}"), auth: (!user.is_empty()).then_some(user) }
}

fn socks5(s: &mut TcpStream, a: Answer) -> Seen {
    let n = read_n(s, 1)[0];
    let methods = read_n(s, usize::from(n));
    let mut seen = Seen::default();
    if methods.contains(&2) {
        s.write_all(&[5, 2]).unwrap();
        assert_eq!(read_n(s, 1), [1]);
        let n = read_n(s, 1)[0];
        let user = String::from_utf8(read_n(s, usize::from(n))).unwrap();
        let n = read_n(s, 1)[0];
        let pw = String::from_utf8(read_n(s, usize::from(n))).unwrap();
        seen.auth = Some(format!("{user}:{pw}"));
        let bad = matches!(a, Answer::BadAuth);
        s.write_all(&[1, u8::from(bad)]).unwrap();
        if bad {
            return seen;
        }
    } else if matches!(a, Answer::BadAuth) {
        s.write_all(&[5, 0xff]).unwrap();
        return seen;
    } else {
        s.write_all(&[5, 0]).unwrap();
    }
    let head = read_n(s, 4);
    let host = match head[3] {
        1 => {
            let ip = read_n(s, 4);
            format!("ip:{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        4 => {
            let ip: [u8; 16] = read_n(s, 16).try_into().unwrap();
            format!("ip6:{}", std::net::Ipv6Addr::from(ip))
        }
        3 => {
            let n = read_n(s, 1)[0];
            format!("name:{}", String::from_utf8(read_n(s, usize::from(n))).unwrap())
        }
        t => panic!("address type {t}"),
    };
    let port = read_n(s, 2);
    seen.target = format!("{host}:{}", u16::from_be_bytes([port[0], port[1]]));
    let code = match a {
        Answer::Refuse(c) => u8::try_from(c).unwrap(),
        _ => 0,
    };
    let mut reply = vec![5, code, 0, 3, 4, b'b', b'o', b'u', b'n', 0, 0];
    reply.extend(BANNER);
    s.write_all(&reply).unwrap();
    seen
}

fn http(s: &mut TcpStream, first: u8, a: Answer) -> Seen {
    use base64::Engine as _;
    let mut head = vec![first];
    while !head.ends_with(b"\r\n\r\n") {
        head.extend(read_n(s, 1));
    }
    let head = String::from_utf8(head).unwrap();
    let target = head.strip_prefix("CONNECT ").unwrap().split(' ').next().unwrap().to_owned();
    let auth = head.lines().find_map(|l| l.strip_prefix("Proxy-Authorization: Basic ")).map(|b| {
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).unwrap()).unwrap()
    });
    let status = match a {
        Answer::Accept => 200,
        Answer::Refuse(c) => c,
        Answer::BadAuth => 407,
    };
    let mut reply = format!("HTTP/1.1 {status} x\r\nVia: test\r\n\r\n").into_bytes();
    reply.extend(BANNER);
    s.write_all(&reply).unwrap();
    Seen { target, auth }
}

/// A proxy for one connection; the port and what it saw.
fn proxy(bind: &str, answer: Answer) -> (u16, mpsc::Receiver<Seen>) {
    let l = TcpListener::bind((bind, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let first = read_n(&mut s, 1)[0];
        let seen = match first {
            4 => socks4(&mut s, answer),
            5 => socks5(&mut s, answer),
            f => http(&mut s, f, answer),
        };
        tx.send(seen).unwrap();
        // echo what comes after the handshake, until the client closes
        let mut buf = [0; 64];
        while let Ok(n @ 1..) = s.read(&mut buf) {
            if s.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    (port, rx)
}

fn open(url: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    connect(&ProxyUrl::parse(url).unwrap(), host, port, Duration::from_secs(10))
}

/// Connects, checks that the banner survived the handshake and that bytes go both ways.
fn works(scheme: &str, userinfo: &str, host: &str) -> Seen {
    let (port, rx) = proxy("127.0.0.1", Answer::Accept);
    let mut s = open(&format!("{scheme}://{userinfo}127.0.0.1:{port}"), host, 2222)
        .unwrap_or_else(|e| panic!("{scheme} {host}: {e}"));
    let mut banner = vec![0; BANNER.len()];
    s.read_exact(&mut banner).unwrap();
    assert_eq!(banner, BANNER);
    s.write_all(b"ping").unwrap();
    assert_eq!(read_n(&mut s, 4), b"ping");
    rx.recv().unwrap()
}

#[test]
fn every_scheme_connects_and_only_the_h_and_a_forms_leave_the_name_to_the_proxy() {
    let seen = |scheme, host| works(scheme, "", host).target;
    assert_eq!(seen("socks4", "localhost"), "ip:127.0.0.1:2222");
    assert_eq!(seen("socks4", "10.1.2.3"), "ip:10.1.2.3:2222");
    assert_eq!(seen("socks4a", "web1.example.invalid"), "name:web1.example.invalid:2222");
    assert_eq!(seen("socks4a", "10.1.2.3"), "ip:10.1.2.3:2222");
    let local = seen("socks5", "localhost");
    assert!(local.starts_with("ip"), "resolved here: {local}");
    assert_eq!(seen("socks5h", "web1.example.invalid"), "name:web1.example.invalid:2222");
    assert_eq!(seen("socks5h", "10.1.2.3"), "ip:10.1.2.3:2222");
    assert_eq!(seen("socks5h", "2001:db8::7"), "ip6:2001:db8::7:2222");
    assert_eq!(seen("socks5", "[::1]"), "ip6:::1:2222");
    assert_eq!(seen("http", "web1.example.invalid"), "web1.example.invalid:2222");
    assert_eq!(seen("http", "2001:db8::7"), "[2001:db8::7]:2222");
}

#[test]
fn credentials_reach_the_proxy_in_each_protocol() {
    let auth = |scheme| works(scheme, "me:p%40ss@", "web1.example.invalid").auth.unwrap();
    assert_eq!(auth("socks5h"), "me:p@ss");
    assert_eq!(auth("http"), "me:p@ss");
    assert_eq!(works("socks4a", "me@", "web1.example.invalid").auth.as_deref(), Some("me"));
}

#[test]
fn an_ipv6_proxy_is_reached() {
    let Ok(l) = TcpListener::bind("[::1]:0") else {
        return; // no IPv6 loopback here
    };
    drop(l);
    let (port, rx) = proxy("::1", Answer::Accept);
    open(&format!("socks5h://[::1]:{port}"), "web1.example.invalid", 22).unwrap();
    assert_eq!(rx.recv().unwrap().target, "name:web1.example.invalid:22");
}

#[test]
fn refusals_name_the_reason_and_never_the_credentials() {
    for (url, answer, want) in [
        ("socks4a://u@", Answer::Refuse(0x5b), "rejected or failed"),
        ("socks4a://u@", Answer::BadAuth, "refused the user id"),
        ("socks5h://", Answer::Refuse(2), "not allowed"),
        ("socks5h://", Answer::Refuse(5), "connection refused"),
        ("socks5h://", Answer::Refuse(4), "host unreachable"),
        ("socks5h://u:sup3rs3cret@", Answer::BadAuth, "refused the user name or password"),
        ("socks5h://", Answer::BadAuth, "asks for authentication"),
        ("http://u:sup3rs3cret@", Answer::BadAuth, "407"),
        ("http://", Answer::Refuse(403), "forbids CONNECT"),
        ("http://", Answer::Refuse(502), "cannot reach"),
        ("http://", Answer::Refuse(500), "500"),
    ] {
        let (port, _rx) = proxy("127.0.0.1", answer);
        let e = open(&format!("{url}127.0.0.1:{port}"), "web1.example.invalid", 22).unwrap_err();
        assert!(e.contains(want), "{url}: {e}");
        assert!(!e.contains("sup3rs3cret"), "{e}");
    }
}

#[test]
fn silent_and_foreign_peers_end_with_an_error() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let url = ProxyUrl::parse(&format!("socks5h://127.0.0.1:{port}")).unwrap();
    let e = connect(&url, "h", 22, Duration::from_millis(300)).unwrap_err();
    assert!(e.contains("did not answer in time"), "{e}");
    let t = std::thread::spawn(move || {
        // the first (silent) connection is still in the backlog
        let _first = l.accept().unwrap();
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"SSH-2.0-not-a-proxy\r\n\r\n").unwrap();
        let mut b = [0; 64];
        let _ = s.read(&mut b);
    });
    let e = connect(&url, "h", 22, Duration::from_secs(5)).unwrap_err();
    assert!(e.contains("not SOCKS5"), "{e}");
    t.join().unwrap();
    // nobody listens
    let e = open("http://127.0.0.1:1", "h", 22).unwrap_err();
    assert!(e.contains("cannot connect to the proxy 127.0.0.1:1"), "{e}");
    assert!(open("http://127.0.0.1:1", "a b", 22).unwrap_err().contains("invalid destination"));
}

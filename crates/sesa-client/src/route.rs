//! Jump hosts for `ssh_exec`, `ssh_su_exec` and `ssh_copy` (ADR 0038, package J1).
//!
//! The agent names the route with `jump` (`sesa ssh --jump`), or the `ProxyJump` of the user's
//! ssh configuration names it; either way sesa builds the route itself: every hop is an inner
//! `ssh -W host:port` that is hardened exactly like the destination (see
//! [`crate::ssh_exec::build_prefix_via`]), pinned to the hop's host key in the sesa-managed
//! `known_hosts` file and authenticated with the hop's own login (a vault key through its own
//! one-shot agent socket, the caller's agent, or a vault password through its own askpass
//! socket). The inner commands are nested through `-o ProxyCommand=`; OpenSSH runs a
//! `ProxyCommand` with `$SHELL -c "exec <command>"`, so the command is a safely quoted single
//! line (see [`proxy_command_line`]).
//!
//! Windows: OpenSSH starts a `ProxyCommand` with `CreateProcess` (no shell), so the line is
//! quoted by the rules of the C runtime and starts with a quoted program path; a hop's askpass
//! environment is set by `sesa-askpass.exe --sesa-env` (there is no `env`, see
//! [`crate::askpass::env_wrapper`]).

use std::path::{Path, PathBuf};

use sesa_core::proxy::ProxyUrl;

use crate::exec::shell_quote;
use crate::proxy_connect::helper_proxy;
use crate::ssh_exec::{
    Destination, Identity, PasswordAuth, SshTarget, Via, allow_pinned_rsa, build_prefix_via,
    harden_prefix, resolve_destination,
};

/// Most jump hosts of a route.
pub const MAX_HOPS: usize = 3;

/// One jump host as the agent (or the ssh configuration) named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// User to log in with.
    pub user: Option<String>,
    /// Host name or address, without the brackets of an IPv6 literal.
    pub host: String,
    /// Port, if not the default.
    pub port: Option<u16>,
}

/// No leading `-` and only a narrow charset, so the word is safe in argv and shells.
fn word_ok(s: &str, extra: &[char]) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || extra.contains(&c)
        })
}

/// Parses `[user@]host[:port]` (`[user@][addr]:port` for an IPv6 literal). The charset is
/// deliberately narrow (ASCII letters, digits, `.`, `_`, `-`; `+` in user names): a hop value
/// never needs quoting for a shell, never starts with `-`, and never carries whitespace,
/// commas, `%`, quotes or control characters.
///
/// # Errors
///
/// Returns a message for an empty or unsafe token.
pub fn parse_hop(raw: &str) -> Result<Hop, String> {
    let bad = |why: &str| -> String { format!("invalid jump host `{}`: {why}", clean(raw)) };
    let s = raw.trim();
    if s.is_empty() {
        return Err(bad("it is empty"));
    }
    let (user, rest) = match s.rsplit_once('@') {
        Some((u, h)) => {
            if u.contains('@') || !word_ok(u, &['+']) {
                return Err(bad(
                    "the user may only contain letters, digits, `.`, `_`, `-` and `+`",
                ));
            }
            (Some(u.to_owned()), h)
        }
        None => (None, s),
    };
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        let (addr, tail) = r.split_once(']').ok_or_else(|| bad("a `[` without a closing `]`"))?;
        if addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.') {
            return Err(bad("not an IPv6 address"));
        }
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':').ok_or_else(|| bad("expected `:port` after `]`"))?),
        };
        (addr.to_owned(), port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => {
                if h.contains(':') {
                    return Err(bad("write an IPv6 address as `[addr]:port`"));
                }
                (h.to_owned(), Some(p))
            }
            None => (rest.to_owned(), None),
        }
    };
    if !word_ok(&host, &[':']) {
        return Err(bad("the host may only contain letters, digits, `.`, `_` and `-`"));
    }
    let port = match port {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n != 0 && p.bytes().all(|b| b.is_ascii_digit()) => Some(n),
            _ => return Err(bad("invalid port")),
        },
    };
    Ok(Hop { user, host, port })
}

impl Hop {
    /// The normalized `[user@]host[:port]` token (an IPv6 literal in brackets).
    #[must_use]
    pub fn token(&self) -> String {
        let mut s = String::new();
        if let Some(u) = &self.user {
            s.push_str(u);
            s.push('@');
        }
        if self.host.contains(':') {
            s.push('[');
            s.push_str(&self.host);
            s.push(']');
        } else {
            s.push_str(&self.host);
        }
        if let Some(p) = self.port {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s
    }

    /// Target for `ssh -G` resolution.
    fn target(&self) -> SshTarget {
        SshTarget {
            host: self.host.clone(),
            user: self.user.clone(),
            port: self.port,
            ..Default::default()
        }
    }
}

/// Makes untrusted text safe for an error message.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(80).collect()
}

/// Validates and normalizes a `jump` list: at most [`MAX_HOPS`] entries, each a
/// [`parse_hop`] token. Returns the normalized tokens.
///
/// # Errors
///
/// Fails for too many or invalid entries.
pub fn normalize_jump(list: &[String]) -> Result<Vec<String>, String> {
    if list.len() > MAX_HOPS {
        return Err(format!("at most {MAX_HOPS} jump hosts are supported"));
    }
    list.iter().map(|h| parse_hop(h).map(|h| h.token())).collect()
}

/// `-J a,b ` for the approved string; empty without a route.
#[must_use]
pub fn jump_marker(jump: &[String]) -> String {
    if jump.is_empty() { String::new() } else { format!("-J {} ", jump.join(",")) }
}

/// Splits the `ProxyJump` value of `ssh -G` (`a,user@b:2222`) into normalized tokens. Only the
/// plain `[user@]host[:port]` form is supported (no `ssh://` URIs).
///
/// # Errors
///
/// Fails for a URI form or an invalid hop.
pub fn parse_config_jump(value: &str) -> Result<Vec<String>, String> {
    value
        .split(',')
        .map(|p| {
            let p = p.trim();
            if p.contains("://") {
                return Err(format!(
                    "the ProxyJump `{}` of your ssh configuration uses a URI form that sesa does not support: write it as [user@]host[:port] or pass `jump` explicitly",
                    clean(p)
                ));
            }
            parse_hop(p).map(|h| h.token())
        })
        .collect()
}

/// The route the user's ssh configuration gives `dest` through `ProxyJump` (outermost first),
/// followed hop by hop: the first hop's own `ProxyJump` goes in front. A `ProxyCommand` on a
/// hop cannot be hardened and is refused, unless it is exactly the `sesa proxy-connect` helper
/// (returned as the proxy of the route) or the call names its own proxy.
///
/// # Errors
///
/// Fails for invalid, too long or `ProxyCommand` chains, or if `ssh -G` fails.
pub async fn config_route(
    dest: &Destination,
    proxy_given: bool,
    helper: &Path,
) -> Result<(Vec<String>, Option<ProxyUrl>), String> {
    let Some(pj) = &dest.proxy_jump else {
        return Ok((Vec::new(), None));
    };
    let mut route = parse_config_jump(pj)?;
    loop {
        if route.len() > MAX_HOPS {
            return Err(format!(
                "the ProxyJump chain of your ssh configuration has more than {MAX_HOPS} hops; sesa supports at most {MAX_HOPS}"
            ));
        }
        let first = parse_hop(&route[0])?;
        let d = resolve_destination(&first.target()).await?;
        // the outermost hop may use the proxy helper (ADR 0047); a proxy of the call replaces
        // whatever ProxyCommand it has
        if d.proxy_command {
            if proxy_given {
                return Ok((route, None));
            }
            if let Some(p) = d.proxy_command_line.as_deref().and_then(|l| helper_proxy(l, helper)) {
                return Ok((route, Some(p)));
            }
            return Err(format!(
                "the jump host `{}` uses a ProxyCommand in your ssh configuration; sesa cannot harden that. Pass the route explicitly with `jump`",
                clean(&route[0])
            ));
        }
        match &d.proxy_jump {
            None => return Ok((route, None)),
            Some(v) => {
                let mut front = parse_config_jump(v)?;
                front.append(&mut route);
                route = front;
            }
        }
    }
}

/// Resolves every hop of a route with `ssh -G` (the user's configuration supplies `HostName`,
/// `Port`, `User`). A hop's own `ProxyJump`/`ProxyCommand` is overridden by the route.
///
/// # Errors
///
/// Fails if a token is invalid or `ssh -G` fails.
pub async fn resolve_hops(tokens: &[String]) -> Result<Vec<(Hop, Destination)>, String> {
    let mut out = Vec::new();
    for t in tokens {
        let hop = parse_hop(t)?;
        let d = resolve_destination(&hop.target()).await?;
        out.push((hop, d));
    }
    Ok(out)
}

/// Everything needed to build the inner ssh command of one hop.
#[derive(Debug, Clone)]
pub struct HopLaunch {
    /// Host, user and port of the hop as the route names them.
    pub target: SshTarget,
    /// Key or other identity of the hop.
    pub identity: Identity,
    /// `known_hosts` file of the hop.
    pub known_hosts: Option<PathBuf>,
    /// How the hop's password is delivered.
    pub auth: PasswordAuth,
    /// `HostKeyAlias` of the hop (`host` or `[host]:port`, as the inventory stores it).
    pub alias: Option<String>,
    /// Use `KnownHostsCommand`.
    pub known_hosts_command: bool,
    /// Askpass environment of this hop only (`SSH_ASKPASS`, ...): set with `env` in front of the
    /// inner ssh so that it answers prompts of this hop's host and no other.
    pub env: Vec<(String, String)>,
    /// `host:port` this hop connects its stdio to (`-W`): the next hop or the destination.
    pub forward: String,
}

/// The `host:port` argument of `-W` for a resolved host (IPv6 literals in brackets).
#[must_use]
pub fn forward_spec(hostname: &str, port: u16) -> String {
    if hostname.contains(':') {
        format!("[{hostname}]:{port}")
    } else {
        format!("{hostname}:{port}")
    }
}

/// Joins `words` into one shell command line (every word single-quoted when needed). Refuses
/// `%` (ssh expands `%h`, `%p`, ... in a `ProxyCommand`, and nested commands would be expanded
/// once more per level) and control characters.
///
/// # Errors
///
/// Fails for such a word.
pub fn proxy_command_line(words: &[String]) -> Result<String, String> {
    proxy_command_line_for(words, cfg!(windows))
}

/// One argument of a Windows command line (rules of `CommandLineToArgvW`). Words with anything
/// but plain path characters are quoted: OpenSSH also checks the quotes of the whole option
/// line, where `'` and `#` are special outside `"..."`. `force` quotes in any case.
fn windows_quote(w: &str, force: bool) -> String {
    if !force
        && !w.is_empty()
        && w.chars().all(|c| c.is_ascii_alphanumeric() || "_-./:=,@+[]\\".contains(c))
    {
        return w.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in w.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                backslashes = 0;
                out.push('"');
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// [`proxy_command_line`] for one platform.
fn proxy_command_line_for(words: &[String], windows: bool) -> Result<String, String> {
    if let Some(w) = words.iter().find(|w| w.contains('%') || w.chars().any(char::is_control)) {
        return Err(format!(
            "`{}` cannot be part of a ProxyCommand (it contains `%` or a control character)",
            clean(w)
        ));
    }
    Ok(words
        .iter()
        .enumerate()
        // Windows: the program (first word) is quoted always, so that OpenSSH passes the line
        // to `CreateProcess` as it is
        .map(|(i, w)| if windows { windows_quote(w, i == 0) } else { shell_quote(w) })
        .collect::<Vec<_>>()
        .join(" "))
}

/// The `ProxyCommand` that makes an ssh reach its destination through `hops` (outermost first):
/// the command of the last hop, which in turn names the previous hop as its own `ProxyCommand`;
/// the first hop connects directly (`ProxyCommand=none` so that a `ProxyJump`/`ProxyCommand`
/// of the ssh configuration for that host does not apply). `ssh_program` and `env_program` are
/// absolute paths when the caller resolved them from the trusted directories; `env_program`
/// is `env`, on Windows the askpass helper.
///
/// # Errors
///
/// Fails if a hop's command cannot be built.
pub fn build_proxy_command(
    outer: Option<String>,
    hops: &[HopLaunch],
    ssh_program: &str,
    env_program: &str,
    version: Option<(u32, u32)>,
) -> Result<String, String> {
    build_proxy_command_for(outer, hops, ssh_program, env_program, version, cfg!(windows))
}

/// [`build_proxy_command`] for one platform. The hop's own argv is built for the running one.
fn build_proxy_command_for(
    outer: Option<String>,
    hops: &[HopLaunch],
    ssh_program: &str,
    env_program: &str,
    version: Option<(u32, u32)>,
    windows: bool,
) -> Result<String, String> {
    // the outermost hop's own way out: the proxy helper (ADR 0047), else a direct connection
    let mut inner: Option<String> = outer;
    for h in hops {
        let via = Via {
            proxy: Some(inner.take().unwrap_or_else(|| "none".to_owned())),
            forward: Some(h.forward.clone()),
        };
        let mut argv =
            build_prefix_via(&h.target, &h.identity, h.known_hosts.as_deref(), &h.auth, &via)?;
        harden_prefix(&mut argv, h.alias.as_deref(), version, h.known_hosts_command)?;
        allow_pinned_rsa(&mut argv, h.known_hosts.as_deref(), h.alias.as_deref());
        ssh_program.clone_into(&mut argv[0]);
        let mut words = Vec::new();
        if !h.env.is_empty() {
            words.push(env_program.to_owned());
            if windows {
                words.push(crate::askpass::ENV_WRAPPER_FLAG.to_owned());
            }
            words.extend(h.env.iter().map(|(k, v)| format!("{k}={v}")));
            if windows {
                words.push("--".to_owned());
            }
        }
        words.extend(argv);
        inner = Some(proxy_command_line_for(&words, windows)?);
    }
    inner.filter(|_| !hops.is_empty()).ok_or_else(|| "the route has no hops".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CommandLineToArgvW` for the arguments after the program.
    fn crt_split(line: &str) -> Vec<String> {
        let mut out = Vec::new();
        let (mut cur, mut quoted, mut any) = (String::new(), false, false);
        let mut slashes = 0;
        for c in line.chars() {
            match c {
                '\\' => {
                    slashes += 1;
                    any = true;
                }
                '"' => {
                    cur.extend(std::iter::repeat_n('\\', slashes / 2));
                    if slashes % 2 == 1 {
                        cur.push('"');
                    } else {
                        quoted = !quoted;
                    }
                    slashes = 0;
                    any = true;
                }
                c => {
                    cur.extend(std::iter::repeat_n('\\', slashes));
                    slashes = 0;
                    if (c == ' ' || c == '\t') && !quoted {
                        if any {
                            out.push(std::mem::take(&mut cur));
                            any = false;
                        }
                    } else {
                        cur.push(c);
                        any = true;
                    }
                }
            }
        }
        cur.extend(std::iter::repeat_n('\\', slashes));
        if any {
            out.push(cur);
        }
        out
    }

    #[test]
    fn windows_command_lines_round_trip_through_every_level() {
        let inner: Vec<String> = [
            r"C:\Windows\System32\OpenSSH\ssh.exe",
            "-o",
            "UserKnownHostsFile=\"C:/Users/A B/o'brien/kh\"",
            r"SESA_ASKPASS_SOCKET=\\.\pipe\sesa-0-a-1",
            r"C:\a b\",
            "",
        ]
        .map(str::to_owned)
        .to_vec();
        let line = proxy_command_line_for(&inner, true).unwrap();
        assert!(line.starts_with(r#""C:\Windows\System32\OpenSSH\ssh.exe" -o "#), "{line}");
        assert_eq!(crt_split(&line), inner);
        // the whole line as one word of an outer command, twice nested
        let mut nested = line;
        for _ in 0..2 {
            let words: Vec<String> = vec![
                "ssh".into(),
                "-o".into(),
                format!("ProxyCommand={nested}"),
                "--".into(),
                "h".into(),
            ];
            nested = proxy_command_line_for(&words, true).unwrap();
            assert_eq!(crt_split(&nested), words);
        }
        assert!(proxy_command_line_for(&["a%h".to_owned()], true).is_err());
    }

    #[test]
    fn hops_are_parsed_and_normalized() {
        let h = parse_hop(" ops@bastion.example.org:2200 ").unwrap();
        assert_eq!(h.user.as_deref(), Some("ops"));
        assert_eq!(h.host, "bastion.example.org");
        assert_eq!(h.port, Some(2200));
        assert_eq!(h.token(), "ops@bastion.example.org:2200");
        assert_eq!(parse_hop("bastion").unwrap().token(), "bastion");
        let v6 = parse_hop("ops@[fe80::1]:22").unwrap();
        assert_eq!(v6.host, "fe80::1");
        assert_eq!(v6.token(), "ops@[fe80::1]:22");
        assert_eq!(parse_hop("[::1]").unwrap().token(), "[::1]");
    }

    #[test]
    fn odd_but_valid_names_need_no_quoting() {
        for ok in ["a_b.c-d", "u+x@h-1", "10.0.0.5:22", "Bastion"] {
            let t = parse_hop(ok).unwrap().token();
            assert_eq!(shell_quote(&t), t, "{ok}");
        }
    }

    #[test]
    fn hostile_hops_are_rejected() {
        for bad in [
            "",
            " ",
            "-oProxyCommand=x",
            "-J",
            "a b",
            "a,b",
            "a;b",
            "a'b",
            "a\"b",
            "a`b",
            "a$b",
            "a|b",
            "a&b",
            "a\\b",
            "a%h",
            "a\nb",
            "a\tb",
            "u@@h",
            "@h",
            "u@",
            "a@b@c",
            "h:0",
            "h:99999",
            "h:x",
            "::1",
            "fe80::1:22",
            "[::1",
            "[zz]",
            "ssh://u@h",
            "h:22:22",
            "u ser@h",
            "$(id)",
            "a\u{200b}b",
            "h\u{0}",
            "-h",
        ] {
            assert!(parse_hop(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(normalize_jump(&["a".into(), "b".into(), "c".into(), "d".into()]).is_err());
        assert_eq!(
            normalize_jump(&["a".into(), "u@b:22".into()]).unwrap(),
            vec!["a".to_owned(), "u@b:22".to_owned()]
        );
        assert!(normalize_jump(&["a".into(), "-x".into()]).is_err());
    }

    #[test]
    fn marker_and_config_jump() {
        assert_eq!(jump_marker(&[]), "");
        assert_eq!(jump_marker(&["a".into(), "u@b:22".into()]), "-J a,u@b:22 ");
        assert_eq!(
            parse_config_jump("a, u@b:2222").unwrap(),
            vec!["a".to_owned(), "u@b:2222".to_owned()]
        );
        assert!(parse_config_jump("ssh://u@b").is_err());
        assert!(parse_config_jump("a,-b").is_err());
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn proxy_command_lines_are_quoted_and_refuse_percent() {
        let w = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            proxy_command_line(&w(&["ssh", "-o", "A=b c", "it's"])).unwrap(),
            "ssh -o 'A=b c' 'it'\\''s'"
        );
        assert!(proxy_command_line(&w(&["ssh", "%h"])).is_err());
        assert!(proxy_command_line(&w(&["ssh", "a\nb"])).is_err());
    }

    #[cfg(unix)]
    fn launch(host: &str, forward: &str, kh: &str) -> HopLaunch {
        HopLaunch {
            target: SshTarget { host: host.into(), ..Default::default() },
            identity: Identity::LocalAgent,
            known_hosts: Some(PathBuf::from(kh)),
            auth: PasswordAuth::None,
            alias: Some(host.to_owned()),
            known_hosts_command: false,
            env: Vec::new(),
            forward: forward.into(),
        }
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn nested_proxy_commands_carry_the_full_hardening() {
        let hops = vec![
            launch("bastion", "inner:22", "/run/u/kh-1"),
            launch("inner", "target:22", "/run/u/kh-2"),
        ];
        let c =
            build_proxy_command(None, &hops, "/usr/bin/ssh", "/usr/bin/env", Some((9, 6))).unwrap();
        // the outermost command is the LAST hop's; it names the first hop as its ProxyCommand
        assert!(c.starts_with("/usr/bin/ssh -T "), "{c}");
        assert!(c.contains("-W target:22"), "{c}");
        assert!(c.contains("UserKnownHostsFile=/run/u/kh-2"), "{c}");
        assert!(c.contains("'ProxyCommand=/usr/bin/ssh -T "), "{c}");
        assert!(c.contains("-W inner:22"), "{c}");
        assert!(c.contains("UserKnownHostsFile=/run/u/kh-1"), "{c}");
        assert!(c.contains("ProxyCommand=none"), "{c}");
        for o in [
            "BatchMode=yes",
            "ControlMaster=no",
            "ControlPath=none",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "StrictHostKeyChecking=yes",
            "HostKeyAlias=bastion",
            "HostKeyAlias=inner",
            "KnownHostsCommand=none",
        ] {
            assert!(c.contains(o), "{o} missing in {c}");
        }
        assert!(!c.contains('%'));
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn odd_hop_names_cannot_inject_into_the_command() {
        // a user with `+` and a dotted host: still literal words
        let mut h = launch("h-1.example", "t:22", "/run/u/kh");
        h.target.user = Some("u+x".into());
        h.target.port = Some(2200);
        let c = build_proxy_command(None, &[h], "/usr/bin/ssh", "/usr/bin/env", None).unwrap();
        assert!(c.contains("-l u+x"), "{c}");
        assert!(c.contains("-p 2200"), "{c}");
        // a path with a quote is quoted, not interpreted
        let mut h = launch("h", "t:22", "/run/u/k'h");
        h.known_hosts = Some(PathBuf::from("/run/u/k'h"));
        let c = build_proxy_command(None, &[h], "/usr/bin/ssh", "/usr/bin/env", None).unwrap();
        assert!(c.contains("'UserKnownHostsFile=/run/u/k'\\''h'"), "{c}");
        // `%` in a path is refused
        let h = launch("h", "t:22", "/run/u/k%h");
        assert!(build_proxy_command(None, &[h], "/usr/bin/ssh", "/usr/bin/env", None).is_err());
    }

    // Unix forms; the Windows ones have their own tests.
    #[cfg(unix)]
    #[test]
    fn each_hop_gets_its_own_askpass_environment() {
        let mut a = launch("bastion", "t:22", "/run/u/kh-1");
        a.identity = Identity::NoKey;
        a.auth = PasswordAuth::Askpass;
        a.env = vec![
            ("SSH_ASKPASS".into(), "/run/u/ap".into()),
            ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
            ("SESA_ASKPASS_SOCKET".into(), "/run/u/a-1.sock".into()),
        ];
        let b = launch("t", "x:22", "/run/u/kh-2");
        let c = build_proxy_command(None, &[a, b], "ssh", "/usr/bin/env", None).unwrap();
        // only the password hop gets an `env` prefix with ITS socket
        assert_eq!(c.matches("SESA_ASKPASS_SOCKET=").count(), 1, "{c}");
        assert!(c.contains("/usr/bin/env SSH_ASKPASS=/run/u/ap"), "{c}");
        assert!(c.contains("SESA_ASKPASS_SOCKET=/run/u/a-1.sock"), "{c}");
        assert!(c.contains("BatchMode=no"), "{c}");
        assert!(c.contains("PreferredAuthentications=keyboard-interactive,password"), "{c}");
    }

    #[test]
    fn forward_spec_brackets_ipv6() {
        assert_eq!(forward_spec("h", 22), "h:22");
        assert_eq!(forward_spec("fe80::1", 2200), "[fe80::1]:2200");
    }
}

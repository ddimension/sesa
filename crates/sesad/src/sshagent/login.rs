//! Login choice of `ssh_exec` (ADR 0038, package X3): pure helpers.
//!
//! - matching of SSH-key items (`ssh_hosts` / `ssh_user` custom fields) and of login items
//!   (`uri: ssh://host[:port]`) against the destination,
//! - the approved command string with the login source markers the DAEMON inserts
//!   (`ssh -i <fingerprint> --password <item id> [-p PORT] [user@]host command`),
//! - the classification of the prompts that OpenSSH hands to the askpass helper.

use sesa_core::model::glob_match;
use uuid::Uuid;

/// Which login a pick or a remembered choice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoginKind {
    /// An SSH-key item of the vault.
    Key,
    /// A login item whose password ssh gets.
    Password,
    /// The login item whose password `ssh_su_exec` types into su's prompt (S1).
    SuPassword,
    /// The same for a later step of an su chain (`--su a --su b`), counted from 1.
    SuStep(u8),
    /// The login item whose enable password `ssh_session` types into the enable prompt of a
    /// device (ADR 0045).
    EnablePassword,
}

/// The names a destination is matched by: the resolved host name and `hostname:port`
/// (lower case). Neither the label the agent typed nor the inventory name takes part: both come
/// from an agent (an ssh-config alias, the first agent's label) and must not select a login
/// (ADR 0038, review round 2).
#[must_use]
pub fn dest_names(hostname: &str, port: u16) -> Vec<String> {
    let h = hostname.trim().to_ascii_lowercase();
    if h.is_empty() {
        return Vec::new();
    }
    vec![format!("{h}:{port}"), h]
}

/// A remote user name the daemon may put into the approval string: not empty, no leading `-`,
/// no whitespace, control characters or `@` (the same rules as the client).
#[must_use]
pub fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && !u.starts_with('-')
        && !u.contains('@')
        && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Custom field `ssh_hosts` of an SSH-key item: comma-separated globs over the host names
/// (`web*`, `*.example.org`, `10.0.0.*`). `names` are the destination's lower-case names.
#[must_use]
pub fn ssh_hosts_match(field: &str, names: &[String]) -> bool {
    field
        .split(',')
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .any(|p| names.iter().any(|n| glob_match(&p, n)))
}

/// Custom field `ssh_user` of an SSH-key item: comma-separated remote user names (globs
/// allowed). An empty field allows every user; an unknown remote user matches only an empty
/// field.
#[must_use]
pub fn ssh_user_match(field: Option<&str>, user: Option<&str>) -> bool {
    let list: Vec<&str> =
        field.map_or_default(|f| f.split(',').map(str::trim).filter(|p| !p.is_empty()).collect());
    if list.is_empty() {
        return true;
    }
    user.is_some_and(|u| list.iter().any(|p| glob_match(p, u)))
}

/// Whether one of an item's URIs is an `ssh://` URI of the destination.
#[must_use]
pub fn lists_host(uris: &[String], hostname: &str, port: u16) -> bool {
    let names = dest_names(hostname, port);
    uris.iter().any(|u| login_uri_matches(u, &names, port))
}

/// A stored URI of a login item names the destination when it has the scheme `ssh://`, the host
/// is one of the destination's names and the port (if the URI has one) is the destination's.
/// Other schemes (`https://...`) never provide an ssh password.
#[must_use]
pub fn login_uri_matches(uri: &str, names: &[String], port: u16) -> bool {
    let uri = uri.trim();
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("ssh") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let hostport = authority.rsplit('@').next().unwrap_or_default();
    let (host, p) = if let Some(r) = hostport.strip_prefix('[') {
        // [v6]:port
        match r.split_once(']') {
            Some((h, tail)) => (h, tail.strip_prefix(':')),
            None => return false,
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return false;
    }
    if let Some(p) = p.filter(|p| !p.is_empty()) {
        match p.parse::<u16>() {
            Ok(p) if p == port => {}
            _ => return false,
        }
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    names.contains(&host)
}

/// The kind of an announced string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `ssh [-J HOPS] [-p PORT] [user@]host command`
    Ssh,
    /// `scp-up [-p PORT] [user@]host:remote local`
    ScpUp,
    /// `scp-down [-p PORT] [user@]host:remote local`
    ScpDown,
    /// `ssh-su [-p PORT] [user@]host --su SU_USER command` (S1: ssh + `su`).
    SshSu,
    /// `ssh-session [-p PORT] [user@]host --profile NAME|--template HASH -- CMD ; CMD`
    /// (ADR 0045: an interactive device session).
    SshSession,
}

impl Verb {
    /// The verb a command string starts with.
    #[must_use]
    pub fn of(command: &str) -> Option<Self> {
        [Self::Ssh, Self::SshSu, Self::SshSession, Self::ScpUp, Self::ScpDown]
            .into_iter()
            .find(|v| command.strip_prefix(v.word()).is_some_and(|r| r.starts_with(' ')))
    }

    /// Name of the operation as shown and audited.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::SshSu => "ssh-su",
            Self::SshSession => "ssh-session",
            Self::ScpUp => "scp-up",
            Self::ScpDown => "scp-down",
        }
    }

    /// Between host and the rest: a space for `ssh`, a colon for transfers.
    const fn sep(self) -> char {
        if matches!(self, Self::Ssh | Self::SshSu | Self::SshSession) { ' ' } else { ':' }
    }
}

/// The command string an agent announced, taken apart: `ssh [-p PORT] [user@]host rest` or
/// `scp-up|scp-down [-p PORT] [user@]host:rest` (`rest` = `<remote> <local>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// Which command.
    pub verb: Verb,
    /// Port given with `-p`.
    pub port: Option<String>,
    /// Remote user given.
    pub user: Option<String>,
    /// Destination as announced.
    pub host: String,
    /// Remote command, or `<remote> <local>`.
    pub rest: String,
    /// `ssh-su`: the target user of the first `su` step (`--su USER`).
    pub su_user: Option<String>,
    /// `ssh-su` with a chain (`--su root --su postgres`): the target users of the steps after
    /// the first, each with the login item of its password once the daemon chose one (the
    /// client never announces an item).
    pub su_tail: Vec<(String, Option<Uuid>)>,
    /// The jump hosts of the route (`-J a,b`, J1), as the client announced them.
    pub jump: Vec<String>,
    /// The proxy of `--proxy` in its canonical form without the password (ADR 0047).
    pub proxy: Option<String>,
    /// `ssh-session`: the profile or template of the session; `rest` holds the commands.
    pub session: Option<SessionSource>,
}

/// What drives an `ssh-session` (ADR 0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSource {
    /// A built-in profile (`--profile NAME`).
    Profile(String),
    /// A template the agent wrote, named by the SHA-256 of its canonical form
    /// (`--template HASH`).
    Template(String),
}

impl SessionSource {
    /// The marker as it stands in the command string.
    #[must_use]
    pub fn marker(&self) -> String {
        match self {
            Self::Profile(n) => format!("--profile {n}"),
            Self::Template(h) => format!("--template {h}"),
        }
    }
}

/// Most jump hosts of a route.
pub const MAX_HOPS: usize = 3;

/// Splits a hop token `[user@]host[:port]` (`[user@][addr]:port` for IPv6) into user, host and
/// port; `None` unless every part has the narrow charset the client enforces (no whitespace,
/// quotes, commas, `~`, `%`, leading `-`).
#[must_use]
pub fn split_hop(tok: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let ok = |s: &str, extra: &[char]| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || extra.contains(&c)
            })
    };
    let (user, rest) = match tok.rsplit_once('@') {
        Some((u, h)) => {
            if u.contains('@') || !ok(u, &['+']) {
                return None;
            }
            (Some(u.to_owned()), h)
        }
        None => (None, tok),
    };
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        let (addr, tail) = r.split_once(']')?;
        if addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.') {
            return None;
        }
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':')?),
        };
        (addr.to_owned(), port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_owned(), Some(p)),
            Some(_) => return None,
            None => (rest.to_owned(), None),
        }
    };
    if !ok(&host, &[':']) {
        return None;
    }
    let port = match port {
        None => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().ok().filter(|n| *n != 0)?)
        }
        Some(_) => return None,
    };
    Some((user, host, port))
}

/// Parses the value of `-J`: 1 to [`MAX_HOPS`] comma-separated hop tokens.
pub fn parse_jump(list: &str) -> Option<Vec<String>> {
    let toks: Vec<String> = list.split(',').map(str::to_owned).collect();
    (!toks.is_empty() && toks.len() <= MAX_HOPS && toks.iter().all(|t| split_hop(t).is_some()))
        .then_some(toks)
}

/// Parses an announced string for the host `name`; `None` when it has another shape (an option
/// such as a login marker in front of the host included: an agent can never claim a marker).
pub fn parse_announced(command: &str, name: &str) -> Option<Announced> {
    let verb = Verb::of(command)?;
    let body = command.strip_prefix(verb.word())?.strip_prefix(' ')?;
    let (jump, body) = match body.strip_prefix("-J ") {
        Some(r) => {
            let (list, rest) = r.split_once(' ')?;
            (parse_jump(list)?, rest)
        }
        None => (Vec::new(), body),
    };
    let (port, body) = match body.strip_prefix("-p ") {
        Some(r) => {
            let (p, rest) = r.split_once(' ')?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (Some(p.to_owned()), rest)
        }
        None => (None, body),
    };
    let (proxy, body) = match body.strip_prefix("--proxy ") {
        Some(r) => {
            let (url, rest) = r.split_once(' ')?;
            if !sesa_core::proxy::ProxyUrl::is_canonical_marker(url) {
                return None;
            }
            (Some(url.to_owned()), rest)
        }
        None => (None, body),
    };
    let (target, rest) = body.split_once(verb.sep())?;
    if target.starts_with('-') || target.contains(sesa_core::model::SSH_TARGET_REFUSED) {
        return None;
    }
    let (user, host) = match target.split_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, target),
    };
    if host != name || user.as_deref().is_some_and(str::is_empty) || rest.is_empty() {
        return None;
    }
    let mut su_tail = Vec::new();
    let (su_user, rest) = if verb == Verb::SshSu {
        // `--su USER [--su USER ...] <command>`; the su password markers are the daemon's
        // alone, and a command never starts with a marker word (the approval string would be
        // ambiguous)
        let mut users: Vec<String> = Vec::new();
        let mut cmd = rest;
        while let Some(r) = cmd.strip_prefix("--su ") {
            let (u, after) = r.split_once(' ')?;
            if !valid_user(u) || users.len() == sesa_core::model::SU_CHAIN_MAX {
                return None;
            }
            users.push(u.to_owned());
            cmd = after;
        }
        let first = cmd.split_whitespace().next()?;
        if users.is_empty() || first == "--su" || first == "--su-password" {
            return None;
        }
        su_tail = users.split_off(1).into_iter().map(|u| (u, None)).collect();
        (users.pop(), cmd)
    } else {
        (None, rest)
    };
    let (session, rest) = if verb == Verb::SshSession {
        // `--profile NAME -- <commands>` or `--template HASH -- <commands>`; the enable
        // password marker is the daemon's alone
        let (source, r) = if let Some(r) = rest.strip_prefix("--profile ") {
            let (n, r) = r.split_once(' ')?;
            if !sesa_core::device::valid_profile_name(n) {
                return None;
            }
            (SessionSource::Profile(n.to_owned()), r)
        } else {
            let r = rest.strip_prefix("--template ")?;
            let (h, r) = r.split_once(' ')?;
            if !sesa_core::device::valid_template_hash(h) {
                return None;
            }
            (SessionSource::Template(h.to_owned()), r)
        };
        let cmds = r.strip_prefix("-- ")?;
        let list = sesa_core::device::split_commands(cmds);
        if sesa_core::device::validate_commands(&list).is_err() {
            return None;
        }
        (Some(source), cmds)
    } else {
        (None, rest)
    };
    Some(Announced {
        verb,
        port,
        user,
        host: host.to_owned(),
        rest: rest.to_owned(),
        su_user,
        su_tail,
        jump,
        proxy,
        session,
    })
}

/// The approved string with the daemon's login markers:
/// `ssh [-A] [-i FINGERPRINT] [--password ITEM-ID] [-p PORT] [user@]host command` (transfers:
/// `scp-up|scp-down` and `host:remote local`).
/// `user` overrides the announced user (taken from the password item).
#[must_use]
pub fn build_command(
    a: &Announced,
    key_fingerprint: Option<&str>,
    password_item: Option<Uuid>,
    user: Option<&str>,
) -> String {
    build_command_su(a, key_fingerprint, password_item, user, None)
}

/// [`build_command`] with the su password marker of `ssh-su` strings:
/// `ssh-su [-i FP] [--password ID] [-p PORT] [user@]host --su SU_USER [--su-password ID] command`.
#[must_use]
pub fn build_command_su(
    a: &Announced,
    key_fingerprint: Option<&str>,
    password_item: Option<Uuid>,
    user: Option<&str>,
    su_password_item: Option<Uuid>,
) -> String {
    build_command_route(a, key_fingerprint, password_item, user, su_password_item, &[])
}

/// [`build_command_su`] with the daemon's decorated route (J1): `-J hop,hop` after the login
/// markers, each hop `token[~i=FINGERPRINT|~pw=ITEM-ID]` (the login the daemon chose for it).
#[must_use]
pub fn build_command_route(
    a: &Announced,
    key_fingerprint: Option<&str>,
    password_item: Option<Uuid>,
    user: Option<&str>,
    su_password_item: Option<Uuid>,
    hops: &[String],
) -> String {
    build_command_fwd(a, key_fingerprint, password_item, user, su_password_item, hops, false)
}

/// Puts the remote shell marker `--shell cmd|powershell` (R1) into a built `ssh` string,
/// after the verb (and `-A`). Only the daemon inserts it: [`parse_announced`] refuses it.
#[must_use]
pub fn with_shell_marker(command: &str, shell: sesa_ipc::proto::RemoteShell) -> String {
    let Some(rest) = command.strip_prefix("ssh ") else {
        return command.to_owned();
    };
    let (fwd, rest) = match rest.strip_prefix("-A ") {
        Some(r) => ("-A ", r),
        None => ("", rest),
    };
    format!("ssh {fwd}--shell {} {rest}", shell.as_str())
}

/// [`build_command_route`] with the agent forwarding marker (F1): `-A` right after the verb,
/// inserted by the daemon only (an announced `-A` is rejected by [`parse_announced`]).
#[must_use]
pub fn build_command_fwd(
    a: &Announced,
    key_fingerprint: Option<&str>,
    password_item: Option<Uuid>,
    user: Option<&str>,
    su_password_item: Option<Uuid>,
    hops: &[String],
    forward_agent: bool,
) -> String {
    let mut s = String::from(a.verb.word());
    s.push(' ');
    // a session never forwards the agent (a device has no use for it)
    if forward_agent && matches!(a.verb, Verb::Ssh | Verb::SshSu) {
        s.push_str("-A ");
    }
    if let Some(fp) = key_fingerprint {
        s.push_str("-i ");
        s.push_str(fp);
        s.push(' ');
    }
    if let Some(id) = password_item {
        s.push_str("--password ");
        s.push_str(&id.to_string());
        s.push(' ');
    }
    if !hops.is_empty() {
        s.push_str("-J ");
        s.push_str(&hops.join(","));
        s.push(' ');
    }
    if let Some(p) = &a.port {
        s.push_str("-p ");
        s.push_str(p);
        s.push(' ');
    }
    if let Some(p) = &a.proxy {
        s.push_str("--proxy ");
        s.push_str(p);
        s.push(' ');
    }
    if let Some(u) = user.or(a.user.as_deref()) {
        s.push_str(u);
        s.push('@');
    }
    s.push_str(&a.host);
    s.push(a.verb.sep());
    if let Some(su) = &a.su_user {
        s.push_str("--su ");
        s.push_str(su);
        s.push(' ');
        if let Some(id) = su_password_item {
            s.push_str("--su-password ");
            s.push_str(&id.to_string());
            s.push(' ');
        }
        for (user, item) in &a.su_tail {
            s.push_str("--su ");
            s.push_str(user);
            s.push(' ');
            if let Some(id) = item {
                s.push_str("--su-password ");
                s.push_str(&id.to_string());
                s.push(' ');
            }
        }
    }
    if let Some(src) = &a.session {
        // `su_password_item` is the item of the enable password here
        s.push_str(&src.marker());
        s.push(' ');
        if let Some(id) = su_password_item {
            s.push_str("--enable-password ");
            s.push_str(&id.to_string());
            s.push(' ');
        }
        s.push_str("-- ");
    }
    s.push_str(&a.rest);
    s
}

/// What OpenSSH asks through the askpass helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    /// The account password (`user@host's password:`, `Password:`).
    Password,
    /// A one-time code (`Verification code:`, `OTP:`, `Authenticator code:`).
    Otp,
    /// Anything else (key passphrases, host key questions, unknown challenges): never answered.
    Other,
}

/// Classifies a prompt of ssh (argv[1] of the askpass program).
///
/// Heuristic, on the lower-cased prompt: a passphrase, PIN, host key or yes/no question is
/// `Other`; a prompt that mentions a verification/authenticator/one-time/token/OTP/2FA/
/// passcode/"code" is `Otp` (checked BEFORE the password words, so `One-time password:` is a
/// code); a prompt containing `password` is `Password`; everything else is `Other`.
#[must_use]
pub fn classify_prompt(prompt: &str) -> PromptKind {
    let p = prompt.to_ascii_lowercase();
    let words: Vec<&str> =
        p.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let has = |w: &str| words.contains(&w);
    if has("passphrase")
        || has("pin")
        || p.contains("(yes/no")
        || p.contains("fingerprint")
        || p.contains("continue connecting")
    {
        return PromptKind::Other;
    }
    if has("otp")
        || has("totp")
        || has("2fa")
        || has("mfa")
        || has("code")
        || has("passcode")
        || has("token")
        || has("authenticator")
        || p.contains("verification")
        || p.contains("one-time")
        || p.contains("one time")
        || p.contains("two-factor")
        || p.contains("two factor")
    {
        return PromptKind::Otp;
    }
    if has("password") {
        return PromptKind::Password;
    }
    PromptKind::Other
}

/// For a `user@host's password:` prompt (ssh's own password prompt): whether it names the
/// destination (`hostname`, and `user` when known). The prompt of a jump host names another
/// host and must not get the destination's password. Prompts of other shapes (keyboard-
/// interactive texts of the server) carry no machine-readable target and are not judged here.
pub fn prompt_names_destination(
    prompt: &str,
    hostname: Option<&str>,
    port: Option<u16>,
    user: Option<&str>,
) -> bool {
    let Some(idx) = prompt.find("'s password") else {
        return true;
    };
    let before = &prompt[..idx];
    let target = before.rsplit(char::is_whitespace).next().unwrap_or(before);
    let Some((u, h)) = target.rsplit_once('@') else {
        // no `user@host` form: nothing to compare
        return true;
    };
    let Some(hostname) = hostname else {
        return false;
    };
    // ssh names the destination by its `HostKeyAlias` (`[host]:port`) when one is set
    let bare = |x: &str| x.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let want = bare(hostname);
    let host_ok = bare(h) == want
        || port.is_some_and(|p| h.eq_ignore_ascii_case(&format!("[{hostname}]:{p}")));
    host_ok && user.is_none_or(|want| u == want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn ssh_hosts_globs_match_names_and_addresses() {
        let n = dest_names("Web1.example.org", 22);
        assert_eq!(n, ["web1.example.org:22", "web1.example.org"]);
        assert!(ssh_hosts_match("web*", &n));
        assert!(!ssh_hosts_match("web1", &n), "the typed label does not count");
        assert!(ssh_hosts_match("db1, *.EXAMPLE.org", &n));
        assert!(!ssh_hosts_match("db*,mail.example.org", &n));
        assert!(!ssh_hosts_match("", &n));
        assert!(!ssh_hosts_match(" , ", &n));
        let ip = names(&["10.0.0.7"]);
        assert!(ssh_hosts_match("10.0.0.*", &ip));
        assert!(!ssh_hosts_match("10.0.1.*", &ip));
        // the glob is anchored: `web` is not `web1`
        assert!(!ssh_hosts_match("web", &n));
    }

    #[test]
    fn valid_user_rules() {
        assert!(valid_user("deploy"));
        assert!(valid_user("a.b-c_d"));
        assert!(!valid_user(""));
        assert!(!valid_user("John Doe"));
        assert!(!valid_user("-oProxyCommand=x"));
        assert!(!valid_user("a@b"));
        assert!(!valid_user("a\nb"));
    }

    #[test]
    fn ssh_user_restricts_the_remote_user() {
        assert!(ssh_user_match(None, Some("root")));
        assert!(ssh_user_match(Some(""), None));
        assert!(ssh_user_match(Some("deploy, root"), Some("root")));
        assert!(!ssh_user_match(Some("deploy"), Some("root")));
        assert!(ssh_user_match(Some("dep*"), Some("deploy")));
        // an unknown user cannot satisfy a restriction
        assert!(!ssh_user_match(Some("deploy"), None));
    }

    #[test]
    fn login_uris_need_the_ssh_scheme_and_the_host() {
        let n = names(&["web1", "web1.example.org"]);
        assert!(login_uri_matches("ssh://web1", &n, 22));
        assert!(login_uri_matches("SSH://Web1.example.org/", &n, 2222));
        assert!(login_uri_matches("ssh://root@web1:22", &n, 22));
        assert!(login_uri_matches("ssh://web1:2222", &n, 2222));
        // the port, when the URI names one, must be the destination's
        assert!(!login_uri_matches("ssh://web1:2222", &n, 22));
        assert!(!login_uri_matches("ssh://web1:x", &n, 22));
        // other schemes, other hosts, no host
        assert!(!login_uri_matches("https://web1", &n, 22));
        assert!(!login_uri_matches("web1", &n, 22));
        assert!(!login_uri_matches("ssh://web2", &n, 22));
        assert!(!login_uri_matches("ssh://", &n, 22));
        assert!(!login_uri_matches("ssh://example.org", &n, 22));
        assert!(login_uri_matches("ssh://[::1]:22", &names(&["::1"]), 22));
    }

    #[test]
    fn transfers_are_parsed_and_get_their_markers() {
        let a = parse_announced("scp-down -p 2222 root@db1:/var/backups/x ./b/x", "db1").unwrap();
        assert_eq!(a.verb, Verb::ScpDown);
        assert_eq!(a.port.as_deref(), Some("2222"));
        assert_eq!(a.user.as_deref(), Some("root"));
        assert_eq!(a.rest, "/var/backups/x ./b/x");
        let id: Uuid = "6f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        assert_eq!(
            build_command(&a, Some("SHA256:abc"), None, None),
            "scp-down -i SHA256:abc -p 2222 root@db1:/var/backups/x ./b/x"
        );
        assert_eq!(
            build_command(&a, None, Some(id), Some("deploy")),
            format!("scp-down --password {id} -p 2222 deploy@db1:/var/backups/x ./b/x")
        );
        let up = parse_announced("scp-up db1:/tmp/y ./y", "db1").unwrap();
        assert_eq!(up.verb, Verb::ScpUp);
        assert_eq!(build_command(&up, None, None, None), "scp-up db1:/tmp/y ./y");
        // an agent can claim neither markers nor another host; the verbs do not mix with ssh
        for bad in [
            "scp-up -i SHA256:abc db1:/tmp/y ./y",
            "scp-up --password 6f2b0d9c-0000-4000-8000-000000000000 db1:/tmp/y ./y",
            "scp-up db2:/tmp/y ./y",
            "scp-up db1:",
            "scp-up db1 /tmp/y ./y",
            "scp-up -oProxyCommand=x db1:/y ./y",
            "scp-sideways db1:/y ./y",
            "scp-up@db1:/y ./y",
        ] {
            assert_eq!(parse_announced(bad, "db1"), None, "{bad}");
        }
        assert_eq!(Verb::of("ssh web1 ls"), Some(Verb::Ssh));
        assert_eq!(Verb::of("scp-up h:/a b"), Some(Verb::ScpUp));
        assert_eq!(Verb::of("scp h:/a b"), None);
        assert_eq!(Verb::of("ssh"), None);
    }

    #[test]
    fn a_target_with_shell_or_token_characters_is_not_accepted() {
        for c in sesa_core::model::SSH_TARGET_REFUSED {
            let host = format!("web1{c}x");
            for cmd in [
                format!("ssh {host} id"),
                format!("ssh root@{host} id"),
                format!("ssh-su {host} --su root id"),
                format!("ssh-session {host} --profile cisco-ios -- show version"),
                format!("scp-up {host}:/tmp/x ./x"),
            ] {
                assert_eq!(parse_announced(&cmd, &host), None, "{cmd}");
            }
            let user = format!("ro{c}ot");
            assert_eq!(parse_announced(&format!("ssh {user}@web1 id"), "web1"), None, "{user}");
        }
        // the remote command and remote paths may hold them
        assert!(parse_announced("ssh web1 echo \"$HOME\" | wc -c; id", "web1").is_some());
        assert!(parse_announced("scp-down web1:/tmp/a&b ./x", "web1").is_some());
    }

    #[test]
    fn announced_commands_are_parsed_strictly() {
        let a = parse_announced("ssh web1 uptime -p 1", "web1").unwrap();
        assert_eq!(
            (a.port.as_deref(), a.user.as_deref(), a.host.as_str(), a.rest.as_str()),
            (None, None, "web1", "uptime -p 1")
        );
        let a = parse_announced("ssh -p 2222 root@web1 ls -l /", "web1").unwrap();
        assert_eq!(a.port.as_deref(), Some("2222"));
        assert_eq!(a.user.as_deref(), Some("root"));
        assert_eq!(a.rest, "ls -l /");
        // an agent can never claim a marker (or any option) in front of the host
        for bad in [
            "ssh -i SHA256:abc web1 uptime",
            "ssh --password 6f2b0d9c-0000-4000-8000-000000000000 web1 uptime",
            "ssh -oProxyCommand=x web1 uptime",
            "ssh -p 22 -i SHA256:abc web1 uptime",
            "ssh -p x web1 uptime",
            "ssh web2 uptime",
            "ssh @web1 uptime",
            "ssh web1",
            "scp web1 x",
        ] {
            assert_eq!(parse_announced(bad, "web1"), None, "{bad}");
        }
    }

    #[test]
    fn session_strings_carry_profile_or_template_and_the_daemons_marker() {
        let a = parse_announced(
            "ssh-session -p 2222 ops@sw1 --profile cisco-ios -- show version ; show clock",
            "sw1",
        )
        .unwrap();
        assert_eq!(a.verb, Verb::SshSession);
        assert_eq!(a.session, Some(SessionSource::Profile("cisco-ios".into())));
        assert_eq!(a.user.as_deref(), Some("ops"));
        assert_eq!(a.rest, "show version ; show clock");
        let id: Uuid = "6f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        assert_eq!(
            build_command_su(&a, Some("SHA256:abc"), Some(id), None, Some(id)),
            format!(
                "ssh-session -i SHA256:abc --password {id} -p 2222 ops@sw1 --profile cisco-ios --enable-password {id} -- show version ; show clock"
            )
        );
        assert_eq!(
            build_command_su(&a, None, None, None, None),
            "ssh-session -p 2222 ops@sw1 --profile cisco-ios -- show version ; show clock"
        );
        // never `-A`
        assert_eq!(
            build_command_fwd(&a, None, None, None, None, &[], true),
            "ssh-session -p 2222 ops@sw1 --profile cisco-ios -- show version ; show clock"
        );
        let h = "a".repeat(64);
        let t = parse_announced(&format!("ssh-session sw1 --template {h} -- show version"), "sw1")
            .unwrap();
        assert_eq!(t.session, Some(SessionSource::Template(h.clone())));
        // what the daemon builds is what sesa-core takes apart
        let built = build_command_su(&t, None, None, None, Some(id));
        let info = sesa_core::model::ssh_session_info(&built).unwrap();
        assert_eq!((info.template.as_deref(), info.enable_password), (Some(h.as_str()), true));
        assert_eq!(info.commands, ["show version"]);
        // an agent can claim neither markers nor the enable password
        for bad in [
            "ssh-session sw1 show version".to_owned(),
            "ssh-session sw1 -- show version".to_owned(),
            "ssh-session sw1 --profile cisco-ios show version".to_owned(),
            "ssh-session sw1 --profile cisco-ios --".to_owned(),
            "ssh-session sw1 --profile cisco-ios -- ".to_owned(),
            "ssh-session sw1 --profile Cisco -- show version".to_owned(),
            "ssh-session sw1 --profile -x -- show version".to_owned(),
            "ssh-session sw1 --template abc -- show version".to_owned(),
            format!("ssh-session sw1 --template {} -- show version", "A".repeat(64)),
            format!("ssh-session sw1 --profile cisco-ios --enable-password {id} -- show version"),
            format!("ssh-session sw1 --profile cisco-ios -- --enable-password {id}"),
            format!("ssh-session sw1 --profile cisco-ios --template {h} -- show version"),
            "ssh-session -i SHA256:abc sw1 --profile cisco-ios -- show version".to_owned(),
            "ssh-session -A sw1 --profile cisco-ios -- show version".to_owned(),
            "ssh-session sw2 --profile cisco-ios -- show version".to_owned(),
            "ssh-session sw1 --profile cisco-ios -- show\tversion\nreload".to_owned(),
            "ssh-session sw1 --profile cisco-ios -- show version ;  ; reload".to_owned(),
        ] {
            assert_eq!(parse_announced(&bad, "sw1"), None, "{bad}");
        }
        // the other verbs never take the session markers
        let p = parse_announced("ssh sw1 --profile cisco-ios -- show version", "sw1").unwrap();
        assert_eq!((p.session, p.verb), (None, Verb::Ssh));
        assert_eq!(Verb::of("ssh-session sw1 --profile x -- y"), Some(Verb::SshSession));
    }

    /// Chains of su steps: announced without markers, built with one marker per step.
    fn su_chains() {
        let a =
            parse_announced("ssh-su technik@db1 --su root --su postgres psql -l", "db1").unwrap();
        assert_eq!(a.su_user.as_deref(), Some("root"));
        assert_eq!(a.su_tail, vec![("postgres".to_owned(), None)]);
        assert_eq!(a.rest, "psql -l");
        assert_eq!(
            build_command_su(&a, None, None, None, None),
            "ssh-su technik@db1 --su root --su postgres psql -l"
        );
        let (id1, id2) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut b = a.clone();
        b.su_tail[0].1 = Some(id2);
        let built = build_command_su(&b, None, None, None, Some(id1));
        assert_eq!(
            built,
            format!(
                "ssh-su technik@db1 --su root --su-password {id1} --su postgres --su-password {id2} psql -l"
            )
        );
        // what the daemon builds is what the matcher reads
        let i = sesa_core::model::ssh_su_info(&built).unwrap();
        assert_eq!(i.chain, vec![("root".to_owned(), true), ("postgres".to_owned(), true)]);
        assert_eq!(i.command, "psql -l");
        for bad in [
            // a chain the agent decorated, a marker word as the command, too many steps
            "ssh-su db1 --su root --su-password 6f2b0d9c-0000-4000-8000-000000000000 --su postgres id",
            "ssh-su db1 --su root --su postgres --su-password 6f2b0d9c-0000-4000-8000-000000000000 id",
            "ssh-su db1 --su root --su-password",
            "ssh-su db1 --su root --su",
            "ssh-su db1 --su root  --su postgres id",
            "ssh-su db1 --su root --su -x id",
            "ssh-su db1 --su root --su a@b id",
            "ssh-su db1 --su a --su b --su c --su d --su e id",
            "ssh-su db1 --su root --su postgres",
        ] {
            assert!(parse_announced(bad, "db1").is_none(), "{bad}");
        }
        assert!(parse_announced("ssh-su db1 --su a --su b --su c --su d id", "db1").is_some());
    }

    #[test]
    fn ssh_su_strings_carry_the_su_user_and_the_daemons_marker() {
        let a = parse_announced("ssh-su -p 2222 deploy@web1 --su root systemctl restart x", "web1")
            .unwrap();
        assert_eq!(a.verb, Verb::SshSu);
        assert_eq!(a.su_user.as_deref(), Some("root"));
        assert_eq!(a.user.as_deref(), Some("deploy"));
        assert_eq!(a.rest, "systemctl restart x");
        let id: Uuid = "6f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        assert_eq!(
            build_command_su(&a, Some("SHA256:abc"), None, None, Some(id)),
            format!(
                "ssh-su -i SHA256:abc -p 2222 deploy@web1 --su root --su-password {id} systemctl restart x"
            )
        );
        assert_eq!(
            build_command_su(&a, None, None, None, None),
            "ssh-su -p 2222 deploy@web1 --su root systemctl restart x"
        );
        // an agent can claim neither markers nor the su password
        for bad in [
            "ssh-su web1 id",
            "ssh-su web1 --su root",
            "ssh-su web1 --su  id",
            "ssh-su web1 --su -oFoo id",
            "ssh-su web1 --su a@b id",
            "ssh-su web1 --su root --su-password 6f2b0d9c-0000-4000-8000-000000000000 id",
            "ssh-su -i SHA256:abc web1 --su root id",
            "ssh-su web2 --su root id",
        ] {
            assert_eq!(parse_announced(bad, "web1"), None, "{bad}");
        }
        // `ssh` strings carry no su user; the ssh verb never takes `--su`
        su_chains();
        let p = parse_announced("ssh web1 --su root id", "web1").unwrap();
        assert_eq!(p.su_user, None);
        assert_eq!(p.rest, "--su root id");
        assert_eq!(Verb::of("ssh-su web1 --su root id"), Some(Verb::SshSu));
        assert_eq!(Verb::of("ssh web1 id"), Some(Verb::Ssh));
    }

    #[test]
    fn routes_are_parsed_strictly_and_decorated_by_the_daemon() {
        let a = parse_announced("ssh -J bastion,ops@inner:2200 -p 22 web1 uptime", "web1").unwrap();
        assert_eq!(a.jump, vec!["bastion".to_owned(), "ops@inner:2200".to_owned()]);
        assert_eq!(a.port.as_deref(), Some("22"));
        assert_eq!(a.rest, "uptime");
        let id: Uuid = "6f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        let hops = vec!["bastion~i=SHA256:abc".to_owned(), format!("ops@inner:2200~pw={id}")];
        assert_eq!(
            build_command_route(&a, Some("SHA256:xyz"), None, None, None, &hops),
            format!(
                "ssh -i SHA256:xyz -J bastion~i=SHA256:abc,ops@inner:2200~pw={id} -p 22 web1 uptime"
            )
        );
        // transfers and su carry the route too
        let t = parse_announced("scp-up -J bastion db1:/tmp/y ./y", "db1").unwrap();
        assert_eq!(
            build_command_route(&t, None, None, None, None, &["bastion".to_owned()]),
            "scp-up -J bastion db1:/tmp/y ./y"
        );
        let su = parse_announced("ssh-su -J b web1 --su root id", "web1").unwrap();
        assert_eq!(su.jump, vec!["b".to_owned()]);
        // an agent can claim no login marker on a hop, no option, no fourth hop, no odd name
        for bad in [
            "ssh -J bastion~i=SHA256:abc web1 uptime",
            "ssh -J bastion~pw=6f2b0d9c-0000-4000-8000-000000000000 web1 uptime",
            "ssh -J a,b,c,d web1 uptime",
            "ssh -J -oProxyCommand=x web1 uptime",
            "ssh -J a,,b web1 uptime",
            "ssh -J a;b web1 uptime",
            "ssh -J a'b web1 uptime",
            "ssh -J a%h web1 uptime",
            "ssh -J bastion",
            "ssh -J  web1 uptime",
            "ssh -p 22 -J bastion web1 uptime",
        ] {
            assert_eq!(parse_announced(bad, "web1"), None, "{bad}");
        }
        assert_eq!(parse_jump("a,[::1]:22,u@h").map(|v| v.len()), Some(3));
        assert_eq!(
            split_hop("u@[fe80::1]:22"),
            Some((Some("u".into()), "fe80::1".into(), Some(22)))
        );
        assert_eq!(split_hop("h:0"), None);
    }

    #[test]
    fn the_forwarding_marker_is_the_daemons_alone() {
        let a = parse_announced("ssh -p 2222 web1 uptime", "web1").unwrap();
        let fwd = |a: &Announced, fp: Option<&str>, hops: &[String]| {
            build_command_fwd(a, fp, None, None, None, hops, true)
        };
        assert_eq!(fwd(&a, None, &[]), "ssh -A -p 2222 web1 uptime");
        assert_eq!(
            fwd(&a, Some("SHA256:abc"), &["b~i=SHA256:x".to_owned()]),
            "ssh -A -i SHA256:abc -J b~i=SHA256:x -p 2222 web1 uptime"
        );
        let su = parse_announced("ssh-su web1 --su root id", "web1").unwrap();
        assert_eq!(fwd(&su, None, &[]), "ssh-su -A web1 --su root id");
        // transfers never carry it
        let up = parse_announced("scp-up db1:/a ./b", "db1").unwrap();
        assert_eq!(fwd(&up, None, &[]), "scp-up db1:/a ./b");
        // an agent cannot claim it, and cannot hide it either (the flag decides)
        for bad in [
            "ssh -A web1 uptime",
            "ssh -A -p 22 web1 uptime",
            "ssh-su -A web1 --su root id",
            "ssh -J b -A web1 uptime",
        ] {
            assert_eq!(parse_announced(bad, "web1"), None, "{bad}");
        }
        // omitted: the plain string never carries the marker
        assert_eq!(build_command(&a, None, None, None), "ssh -p 2222 web1 uptime");
    }

    #[test]
    fn the_shell_marker_is_the_daemons_alone() {
        use sesa_ipc::proto::RemoteShell::{Cmd, Powershell};
        assert_eq!(with_shell_marker("ssh web1 dir", Cmd), "ssh --shell cmd web1 dir");
        let a =
            parse_announced("ssh -p 22 --proxy socks5h://u:***@p:1080 web1 id", "web1").unwrap();
        assert_eq!(a.proxy.as_deref(), Some("socks5h://u:***@p:1080"));
        assert_eq!(
            build_command(&a, Some("SHA256:abc"), None, None),
            "ssh -i SHA256:abc -p 22 --proxy socks5h://u:***@p:1080 web1 id"
        );
        for bad in [
            "ssh --proxy socks5h://u:clear@p:1080 web1 id",
            "ssh --proxy ftp://p:1 web1 id",
            "ssh --proxy socks5://p:1;x web1 id",
            "ssh --proxy socks5://p:1 -p 22 web1 id",
        ] {
            assert_eq!(parse_announced(bad, "web1"), None, "{bad}");
        }
        assert_eq!(
            with_shell_marker("ssh -A -i SHA256:a -p 22 web1 dir", Powershell),
            "ssh -A --shell powershell -i SHA256:a -p 22 web1 dir"
        );
        assert_eq!(with_shell_marker("ssh-su web1 --su root id", Cmd), "ssh-su web1 --su root id");
        assert_eq!(parse_announced("ssh --shell cmd web1 dir", "web1"), None);
    }

    #[test]
    fn markers_are_built_by_the_daemon() {
        let a = parse_announced("ssh -p 2222 web1 uptime", "web1").unwrap();
        let id: Uuid = "6f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        assert_eq!(build_command(&a, None, None, None), "ssh -p 2222 web1 uptime");
        assert_eq!(
            build_command(&a, Some("SHA256:abc"), None, None),
            "ssh -i SHA256:abc -p 2222 web1 uptime"
        );
        assert_eq!(
            build_command(&a, None, Some(id), Some("root")),
            format!("ssh --password {id} -p 2222 root@web1 uptime")
        );
        assert_eq!(
            build_command(&a, Some("SHA256:abc"), Some(id), None),
            format!("ssh -i SHA256:abc --password {id} -p 2222 web1 uptime")
        );
        // a key login, a password login and another item are different strings (grants)
        let other: Uuid = "7f2b0d9c-0000-4000-8000-000000000000".parse().unwrap();
        let k = build_command(&a, Some("SHA256:abc"), None, None);
        let p = build_command(&a, None, Some(id), None);
        let p2 = build_command(&a, None, Some(other), None);
        assert!(k != p && p != p2);
    }

    #[test]
    fn prompts_are_classified() {
        use PromptKind::*;
        for (p, k) in [
            ("root@web1's password: ", Password),
            ("Password: ", Password),
            ("Password:", Password),
            ("(root@web1) Password: ", Password),
            ("Verification code: ", Otp),
            ("(root@web1) Verification code: ", Otp),
            ("One-time password (OATH) for `root': ", Otp),
            ("Authenticator code:", Otp),
            ("OTP: ", Otp),
            ("Enter your 2FA token", Otp),
            ("Passcode: ", Otp),
            ("Enter passphrase for key '/home/u/.ssh/id_ed25519': ", Other),
            ("Enter PIN for 'token': ", Other),
            ("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", Other),
            ("The authenticity of host 'web1' can't be established.", Other),
            ("Answer: ", Other),
            ("", Other),
        ] {
            assert_eq!(classify_prompt(p), k, "{p:?}");
        }
    }

    #[test]
    fn password_prompts_must_name_the_destination() {
        let ok =
            |p: &str, h: &str, u: Option<&str>| prompt_names_destination(p, Some(h), Some(22), u);
        assert!(ok("root@web1.example.org's password: ", "web1.example.org", Some("root")));
        assert!(ok("root@WEB1.example.org's password: ", "web1.example.org", None));
        assert!(!ok("root@jump.example.org's password: ", "web1.example.org", Some("root")));
        assert!(!ok("bob@web1.example.org's password: ", "web1.example.org", Some("root")));
        assert!(ok("bob@web1.example.org's password: ", "web1.example.org", None));
        assert!(!prompt_names_destination("root@web1's password: ", None, None, None));
        // other shapes are not judged
        assert!(ok("Password: ", "web1", Some("root")));
        assert!(ok("Verification code: ", "web1", Some("root")));
        assert!(ok("root@[::1]'s password: ", "::1", Some("root")));
        // the HostKeyAlias form of a non-default port
        assert!(prompt_names_destination(
            "root@[web1]:2222's password: ",
            Some("web1"),
            Some(2222),
            Some("root")
        ));
        assert!(!prompt_names_destination(
            "root@[web1]:2222's password: ",
            Some("web1"),
            Some(22),
            Some("root")
        ));
    }
}

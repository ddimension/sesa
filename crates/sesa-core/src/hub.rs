//! Hub mode helpers (ADR 0027): validation of gateway settings, the `ssh` command line of a
//! tunnel (an argument vector, never a shell string), the hub's file layout and the reconnect
//! back-off. Pure logic: no I/O.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::HubGateway;

/// Directory of the hub files below the state directory.
pub const HUB_DIR: &str = "hub";
/// Default forward directory on a gateway (`[relay] forward_dir` there); `%r` is expanded by the
/// ssh client to the remote user.
pub const DEFAULT_FORWARD_DIR: &str = "/tmp/sesa-%r";
/// Longest wait between two connection attempts.
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// First wait after a failure.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);

/// ssh options a gateway may set (`Key=Value`, key matched case-insensitively). Everything that
/// can run a program (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`, `Include`, ...) or
/// that the hub fixes for safety (`StrictHostKeyChecking`, `UserKnownHostsFile`, forwardings,
/// multiplexing, ...) is deliberately absent; `ProxyJump` replaces `ProxyCommand`.
pub const ALLOWED_SSH_OPTIONS: &[&str] = &[
    "AddressFamily",
    "BindAddress",
    "CertificateFile",
    "Compression",
    "ConnectionAttempts",
    "ConnectTimeout",
    "HostKeyAlias",
    "HostName",
    "IdentitiesOnly",
    "IdentityAgent",
    "IdentityFile",
    "IPQoS",
    "Port",
    "PreferredAuthentications",
    "ProxyJump",
    "PubkeyAuthentication",
    "TCPKeepAlive",
    "User",
];

/// A gateway name: 1 to 32 letters, digits, `-` and `_`.
#[must_use]
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// An ssh destination `[user@]host`: no option, no whitespace, no shell or `ssh_config` syntax.
///
/// # Errors
/// With the reason if `d` is empty or contains anything but a plain user and host.
pub fn valid_destination(d: &str) -> Result<(), String> {
    if d.is_empty() || d.len() > 255 {
        return Err("must be 1 to 255 characters".into());
    }
    if d.starts_with('-') {
        return Err("must not start with `-`".into());
    }
    if let Some(c) = d.chars().find(|c| {
        !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':' | '[' | ']' | '%'))
    }) {
        return Err(format!("character {c:?} is not allowed in a destination"));
    }
    let host = d.rsplit_once('@').map_or(d, |(_, h)| h);
    if host.is_empty() || host.starts_with('-') {
        return Err("host name missing or starts with `-`".into());
    }
    if d.matches('@').count() > 1 {
        return Err("at most one `@`".into());
    }
    Ok(())
}

/// One `-o` option: `Key=Value` with an allowed key and a printable value without quotes.
///
/// # Errors
///
/// A disallowed key or an unsafe value.
pub fn valid_ssh_option(o: &str) -> Result<(), String> {
    let Some((k, v)) = o.split_once('=') else {
        return Err(format!("`{o}` is not Key=Value"));
    };
    if !ALLOWED_SSH_OPTIONS.iter().any(|a| a.eq_ignore_ascii_case(k)) {
        return Err(format!(
            "option `{k}` is not allowed (allowed: {})",
            ALLOWED_SSH_OPTIONS.join(", ")
        ));
    }
    if v.is_empty() || v.len() > 512 {
        return Err(format!("value of `{k}` must be 1 to 512 characters"));
    }
    if v.chars().any(|c| c.is_control() || c == '"' || c == '\'') {
        return Err(format!("value of `{k}` contains a control or quote character"));
    }
    if v.starts_with('-') && !k.eq_ignore_ascii_case("ConnectTimeout") {
        // `-o Key=-x` is harmless for ssh, but a leading dash is never a legitimate value.
        return Err(format!("value of `{k}` must not start with `-`"));
    }
    Ok(())
}

/// The forward directory on the gateway: absolute, no `:` (it separates the two paths of `-R`),
/// no whitespace or control characters.
///
/// # Errors
///
/// A directory that is unsafe in a `-R` argument.
pub fn valid_forward_dir(d: &str) -> Result<(), String> {
    if !d.starts_with('/') || d.len() > 200 {
        return Err("must be an absolute path of at most 200 characters".into());
    }
    if d.chars().any(|c| c.is_whitespace() || c.is_control() || c == ':') {
        return Err("must not contain whitespace, control characters or `:`".into());
    }
    Ok(())
}

/// File layout of the hub below the state directory.
#[derive(Debug, Clone)]
pub struct HubPaths {
    /// The hub directory itself.
    pub dir: PathBuf,
}

impl HubPaths {
    /// Layout below `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self { dir: state_dir.join(HUB_DIR) }
    }
    /// Managed ssh client configuration (`ssh -F`), rewritten by the daemon.
    #[must_use]
    pub fn ssh_config(&self) -> PathBuf {
        self.dir.join("ssh_config")
    }
    /// The only `known_hosts` file the tunnels use.
    #[must_use]
    pub fn known_hosts(&self) -> PathBuf {
        self.dir.join("known_hosts")
    }
    /// The hub's ssh key (`sesa hub key`); used when present.
    #[must_use]
    pub fn identity(&self) -> PathBuf {
        self.dir.join("id_ed25519")
    }
    /// Which relay (agent id) belongs to which gateway.
    #[must_use]
    pub fn pairings(&self) -> PathBuf {
        self.dir.join("gateways.json")
    }
}

/// Content of the managed ssh configuration: defaults for every connection of the hub. The
/// command line repeats the security relevant values, so the file can only add to them.
#[must_use]
pub fn ssh_config_text() -> String {
    "# Managed by sesad --hub; rewritten at every start. Do not edit.\n\
     Host *\n\
     \x20   ForwardAgent no\n\
     \x20   ForwardX11 no\n\
     \x20   ControlMaster no\n\
     \x20   ControlPath none\n\
     \x20   StrictHostKeyChecking yes\n\
     \x20   HashKnownHosts no\n\
     \x20   UpdateHostKeys no\n\
     \x20   BatchMode yes\n"
        .to_owned()
}

/// A path as the value of an ssh option (quoted when it has whitespace). On Windows the
/// separators are written as `/`, which OpenSSH accepts and does not treat as an escape.
fn opt_path(p: &Path) -> Result<OsString, String> {
    let b = p.as_os_str().as_encoded_bytes();
    let bad = |c: &u8| *c == b'"' || (!cfg!(windows) && *c == b'\\') || *c < 0x20;
    if b.iter().any(bad) {
        return Err(format!(
            "path {} contains a quote, backslash or control character",
            p.display()
        ));
    }
    #[cfg(windows)]
    let value = OsString::from(
        p.to_str()
            .ok_or_else(|| format!("path {} is not valid Unicode", p.display()))?
            .replace('\\', "/"),
    );
    #[cfg(not(windows))]
    let value = p.as_os_str().to_owned();
    if b.iter().any(u8::is_ascii_whitespace) {
        let mut q = OsString::from("\"");
        q.push(value);
        q.push("\"");
        return Ok(q);
    }
    Ok(value)
}

/// Appends `-o key=value`.
fn push_o(args: &mut Vec<OsString>, key: &str, value: impl AsRef<std::ffi::OsStr>) {
    args.push("-o".into());
    let mut kv = OsString::from(format!("{key}="));
    kv.push(value.as_ref());
    args.push(kv);
}

/// Options every ssh run of the hub starts with (tunnels and one-off sessions). They come first
/// on the command line, where ssh takes the first value it sees, so a gateway's own options can
/// never override them.
fn base_args(
    gw: &HubGateway,
    paths: &HubPaths,
    with_identity: bool,
) -> Result<Vec<OsString>, String> {
    let mut a: Vec<OsString> = vec!["-F".into(), paths.ssh_config().into_os_string()];
    push_o(&mut a, "BatchMode", "yes");
    push_o(&mut a, "StrictHostKeyChecking", "yes");
    push_o(&mut a, "UserKnownHostsFile", opt_path(&paths.known_hosts())?);
    push_o(&mut a, "GlobalKnownHostsFile", "/dev/null");
    push_o(&mut a, "UpdateHostKeys", "no");
    push_o(&mut a, "ControlMaster", "no");
    push_o(&mut a, "ControlPath", "none");
    push_o(&mut a, "ForwardAgent", "no");
    push_o(&mut a, "ForwardX11", "no");
    push_o(&mut a, "ServerAliveInterval", "15");
    push_o(&mut a, "ServerAliveCountMax", "3");
    push_o(&mut a, "LogLevel", "ERROR");
    if with_identity {
        push_o(&mut a, "IdentitiesOnly", "yes");
        a.push("-i".into());
        a.push(paths.identity().into_os_string());
    }
    for o in &gw.ssh_options {
        valid_ssh_option(o)?;
        a.push("-o".into());
        a.push(o.into());
    }
    Ok(a)
}

/// The `-R` argument: `<forward dir on the gateway>/upstream-%C.sock:<hub socket>`. The ssh
/// client expands `%r` (remote user) and `%C` (hash of the connection) itself.
///
/// # Errors
///
/// An invalid forward directory or an unrepresentable socket path.
pub fn forward_spec(gw: &HubGateway, hub_socket: &Path) -> Result<OsString, String> {
    let dir = gw.forward_dir.as_deref().unwrap_or(DEFAULT_FORWARD_DIR);
    let dir = dir.trim_end_matches('/');
    if hub_socket.as_os_str().to_string_lossy().contains(':') {
        return Err("the hub socket path must not contain `:` (ssh -R separator)".into());
    }
    let mut s = OsString::from(format!("{dir}/upstream-%C.sock:"));
    s.push(hub_socket.as_os_str());
    Ok(s)
}

/// Argument vector of the supervised tunnel
/// `ssh -N -T -o ExitOnForwardFailure=yes ... -R <forward>:<hub socket> -- <destination>`.
///
/// # Errors
///
/// An invalid destination, option or forward directory.
pub fn tunnel_args(
    gw: &HubGateway,
    paths: &HubPaths,
    hub_socket: &Path,
    with_identity: bool,
) -> Result<Vec<OsString>, String> {
    valid_destination(&gw.ssh)?;
    let mut a = vec![OsString::from("-N"), OsString::from("-T")];
    a.extend(base_args(gw, paths, with_identity)?);
    push_o(&mut a, "ExitOnForwardFailure", "yes");
    push_o(&mut a, "StreamLocalBindUnlink", "yes");
    push_o(&mut a, "RequestTTY", "no");
    a.push("-R".into());
    a.push(forward_spec(gw, hub_socket)?);
    a.push("--".into());
    a.push((&gw.ssh).into());
    Ok(a)
}

/// Argument vector of the login check of `sesa hub gateway test`: the strict options, `-N` (no
/// command: a gateway key with a forced command works), no forwarding, a short connect timeout.
///
/// # Errors
///
/// An invalid destination or option.
pub fn check_args(
    gw: &HubGateway,
    paths: &HubPaths,
    with_identity: bool,
) -> Result<Vec<OsString>, String> {
    valid_destination(&gw.ssh)?;
    let mut a = vec![OsString::from("-N"), OsString::from("-T")];
    a.extend(base_args(gw, paths, with_identity)?);
    push_o(&mut a, "ClearAllForwardings", "yes");
    push_o(&mut a, "ConnectTimeout", "6");
    a.push("--".into());
    a.push((&gw.ssh).into());
    Ok(a)
}

/// Host and port of a destination plus `Port=` / `HostName=` options, for `ssh-keyscan`.
#[must_use]
pub fn scan_target(gw: &HubGateway) -> (String, Option<u16>) {
    let dest = gw.ssh.rsplit_once('@').map_or(gw.ssh.as_str(), |(_, h)| h);
    let opt = |key: &str| {
        gw.ssh_options.iter().find_map(|o| {
            o.split_once('=')
                .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.to_owned())
        })
    };
    let host = opt("HostName")
        .unwrap_or_else(|| dest.trim_start_matches('[').trim_end_matches(']').to_owned());
    (host, opt("Port").and_then(|p| p.parse().ok()))
}

/// Reconnect delay after `attempt` consecutive failures (0 = the first): `min * 2^attempt`,
/// capped at `max`, scaled by `1 + jitter` (`jitter` in -0.2..=0.2) and capped again.
#[must_use]
pub fn backoff_delay(attempt: u32, min: Duration, max: Duration, jitter: f64) -> Duration {
    let base = min.as_secs_f64() * 2f64.powi(i32::try_from(attempt.min(30)).unwrap_or(30));
    let d = base.min(max.as_secs_f64()) * (1.0 + jitter.clamp(-0.2, 0.2));
    Duration::from_secs_f64(d.min(max.as_secs_f64()).max(0.0))
}

/// Parses a fingerprint argument (`SHA256:...`), returning it unchanged when it is well formed.
#[must_use]
pub fn valid_fingerprint(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        (40..=50).contains(&b.len())
            && b.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
    })
}

// ---------------------------------------------------------------------------------------------
// Remote approvers and notifications (H1b, ADR 0028)

/// Name of the approver socket next to the agent socket.
pub const APPROVER_SOCKET_NAME: &str = "approver.sock";
/// Default path of the approver socket on the hub as seen by `sesa hub attach` (the layout of
/// the systemd unit in `contrib/systemd`).
pub const DEFAULT_REMOTE_APPROVER_SOCKET: &str = "/run/sesa-approvers/approver.sock";

/// Key type of the only accepted keys.
const SSH_ED25519: &str = "ssh-ed25519";

/// Appends an SSH wire string (length prefixed).
fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(s);
}

/// The SSH wire blob of an Ed25519 public key.
fn ed25519_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    put_str(&mut blob, SSH_ED25519.as_bytes());
    put_str(&mut blob, key);
    blob
}

/// Parses an OpenSSH public key line `ssh-ed25519 AAAA... [comment]` into the 32 key bytes.
///
/// # Errors
///
/// Not an `ssh-ed25519` public key line.
pub fn parse_ssh_ed25519(line: &str) -> Result<[u8; 32], String> {
    use base64::Engine as _;
    let mut f = line.split_whitespace();
    if f.next() != Some(SSH_ED25519) {
        return Err("must be an `ssh-ed25519 AAAA...` public key".into());
    }
    let b64 = f.next().ok_or("the key blob is missing")?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "the key blob is not base64")?;
    let mut key = [0u8; 32];
    let want = ed25519_blob(&key);
    if blob.len() != want.len() || blob[..want.len() - 32] != want[..want.len() - 32] {
        return Err("the key blob is not an Ed25519 public key".into());
    }
    key.copy_from_slice(&blob[blob.len() - 32..]);
    Ok(key)
}

/// `ssh-ed25519 AAAA... comment` for a public key.
#[must_use]
pub fn ed25519_line(key: &[u8; 32], comment: &str) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(ed25519_blob(key));
    let comment: String = comment.chars().filter(char::is_ascii_graphic).take(64).collect();
    if comment.is_empty() {
        format!("{SSH_ED25519} {b64}")
    } else {
        format!("{SSH_ED25519} {b64} {comment}")
    }
}

/// OpenSSH style fingerprint `SHA256:...` of an Ed25519 public key.
#[must_use]
pub fn ed25519_fingerprint(key: &[u8; 32]) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(ed25519_blob(key));
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(d))
}

/// A Unix group name as `/etc/group` lists it (conservative).
#[must_use]
pub fn valid_group_name(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 32
        && !g.starts_with('-')
        && g.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// A notification URL: `https`, or `http` to a loopback host (a relay on the hub itself); no
/// credentials in the URL, no fragment.
///
/// # Errors
///
/// A URL that is not HTTPS (or loopback HTTP), or carries credentials or a fragment.
pub fn valid_notify_url(u: &str) -> Result<(), String> {
    let url = url::Url::parse(u).map_err(|e| format!("not a URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials (use token_file)".into());
    }
    if url.fragment().is_some() {
        return Err("must not contain a fragment".into());
    }
    let host = url.host_str().ok_or("host missing")?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]") => Ok(()),
        _ => Err("must be an https:// URL (http:// only for localhost)".into()),
    }
}

/// How the hub words a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyItem {
    /// Agent name.
    pub agent: String,
    /// Item name.
    pub item: String,
}

/// Keeps a name short and printable for a notification.
fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(48).collect::<String>()
}

/// Title and body of a notification. `minimal` only counts; `names` adds agent and item names.
/// Values never appear: the inputs are names the approval prompt shows anyway.
#[must_use]
pub fn notify_text(
    hub: &str,
    pending: &[NotifyItem],
    detail: crate::config::NotifyDetail,
) -> (String, String) {
    let n = pending.len();
    let title = format!("sesa hub {}", clip(hub));
    let mut body = format!("{n} approval(s) pending on hub {}", clip(hub));
    if detail == crate::config::NotifyDetail::Names && n > 0 {
        let list: Vec<String> = pending
            .iter()
            .take(5)
            .map(|p| format!("{} -> {}", clip(&p.agent), clip(&p.item)))
            .collect();
        let _ = write!(body, ": {}", list.join("; "));
        if n > 5 {
            let _ = write!(body, "; and {} more", n - 5);
        }
    }
    (title, body)
}

/// Coalesces approval events into notifications: the first event opens a `window`, one message
/// goes out when it ends, and the next one at the earliest `min_interval` after the previous.
#[derive(Debug, Clone)]
pub struct Debounce {
    /// How long events are collected.
    window: Duration,
    /// Shortest gap between two messages.
    min_interval: Duration,
    /// Time of the first pending event.
    first: Option<Duration>,
    /// Time of the last message.
    last_sent: Option<Duration>,
}

impl Debounce {
    /// Coalescer with nothing pending.
    #[must_use]
    pub const fn new(window: Duration, min_interval: Duration) -> Self {
        Self { window, min_interval, first: None, last_sent: None }
    }

    /// An event at time `now` (any monotonic origin).
    pub fn event(&mut self, now: Duration) {
        self.first.get_or_insert(now);
    }

    /// How long to wait from `now` until a message may go out; `None` = nothing pending.
    #[must_use]
    pub fn wait(&self, now: Duration) -> Option<Duration> {
        let first = self.first?;
        let mut at = first + self.window;
        if let Some(l) = self.last_sent {
            at = at.max(l + self.min_interval);
        }
        Some(at.saturating_sub(now))
    }

    /// The message goes out now: clears the pending state.
    pub const fn sent(&mut self, now: Duration) {
        self.first = None;
        self.last_sent = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gw() -> HubGateway {
        HubGateway::new("runner-1", "sesa@runner-1.example.org")
    }

    fn strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn names_destinations_and_options() {
        assert!(valid_name("runner-1") && valid_name("a_b"));
        assert!(!valid_name("") && !valid_name("a b") && !valid_name("a/b"));
        assert!(!valid_name(&"x".repeat(33)));
        for ok in ["host", "sesa@runner-1", "u@10.0.0.1", "u@[::1]", "u@fe80::1%eth0"] {
            assert!(valid_destination(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "u@-host",
            "a b",
            "u@h;rm",
            "u@h$(x)",
            "u@h`x`",
            "a@b@c",
            "u@",
            "h\n",
            "h'x",
        ] {
            assert!(valid_destination(bad).is_err(), "{bad:?}");
        }
        assert!(valid_ssh_option("Port=2222").is_ok());
        assert!(valid_ssh_option("identityfile=/var/lib/sesa/id").is_ok());
        for bad in [
            "ProxyCommand=nc %h %p",
            "LocalCommand=id",
            "PermitLocalCommand=yes",
            "KnownHostsCommand=x",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "RemoteForward=1:2",
            "Include=/etc/x",
            "Port",
            "Port=",
            "User=a\nProxyCommand=x",
            "User=\"x",
            "User=-x",
        ] {
            assert!(valid_ssh_option(bad).is_err(), "{bad:?}");
        }
        assert!(valid_forward_dir("/srv/sesa").is_ok());
        assert!(valid_forward_dir("relative").is_err());
        assert!(valid_forward_dir("/a:b").is_err());
        assert!(valid_forward_dir("/a b").is_err());
    }

    #[test]
    fn tunnel_args_are_a_vector_with_fixed_options() {
        let paths = HubPaths::new(Path::new("/var/lib/sesa"));
        let mut g = gw();
        g.ssh_options = vec!["Port=2222".into(), "ProxyJump=jump@bastion".into()];
        let a = strs(&tunnel_args(&g, &paths, Path::new("/run/sesa/sesad.sock"), false).unwrap());
        assert_eq!(&a[..2], ["-N", "-T"]);
        for want in [
            "ExitOnForwardFailure=yes",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=3",
            "StreamLocalBindUnlink=yes",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=/var/lib/sesa/hub/known_hosts",
            "GlobalKnownHostsFile=/dev/null",
            "ControlMaster=no",
            "ControlPath=none",
            "BatchMode=yes",
            "Port=2222",
        ] {
            assert!(a.iter().any(|x| x == want), "missing {want}: {a:?}");
        }
        // our fixed options come before the gateway's own ones (ssh: first value wins)
        let pos = |s: &str| a.iter().position(|x| x == s).unwrap();
        assert!(pos("StrictHostKeyChecking=yes") < pos("Port=2222"));
        let r = pos("-R");
        assert_eq!(a[r + 1], "/tmp/sesa-%r/upstream-%C.sock:/run/sesa/sesad.sock");
        assert_eq!(a[r + 2], "--");
        assert_eq!(a[r + 3], "sesa@runner-1.example.org");
        assert_eq!(a.len(), r + 4);
        assert!(!a.iter().any(|x| x == "-i"));
        let with_key =
            strs(&tunnel_args(&g, &paths, Path::new("/run/sesa/sesad.sock"), true).unwrap());
        // `Path` equality: Windows joins with `\`.
        assert!(with_key.iter().any(|a| Path::new(a) == Path::new("/var/lib/sesa/hub/id_ed25519")));
        assert!(with_key.contains(&"IdentitiesOnly=yes".to_owned()));
    }

    #[test]
    fn tunnel_args_reject_unsafe_input_and_quote_paths() {
        let paths = HubPaths::new(Path::new("/var/lib/sesa"));
        let sock = Path::new("/run/sesa/sesad.sock");
        let mut g = gw();
        g.ssh = "-oProxyCommand=x".into();
        assert!(tunnel_args(&g, &paths, sock, false).is_err());
        let mut g = gw();
        g.ssh_options = vec!["ProxyCommand=x".into()];
        assert!(tunnel_args(&g, &paths, sock, false).is_err());
        assert!(tunnel_args(&gw(), &paths, Path::new("/run/a:b/s.sock"), false).is_err());
        let spaced = HubPaths::new(Path::new("/var/lib/my sesa"));
        let a = strs(&tunnel_args(&gw(), &spaced, sock, false).unwrap());
        assert!(a.contains(&"UserKnownHostsFile=\"/var/lib/my sesa/hub/known_hosts\"".to_owned()));
        let quoted = HubPaths::new(Path::new("/var/lib/my\"sesa"));
        assert!(tunnel_args(&gw(), &quoted, sock, false).is_err());
        let mut g = gw();
        g.forward_dir = Some("/srv/relay/".into());
        let a = strs(&tunnel_args(&g, &paths, sock, false).unwrap());
        assert!(a.contains(&"/srv/relay/upstream-%C.sock:/run/sesa/sesad.sock".to_owned()));
    }

    #[test]
    fn check_args_have_no_forwarding_and_no_command() {
        let paths = HubPaths::new(Path::new("/s"));
        let a = strs(&check_args(&gw(), &paths, false).unwrap());
        assert_eq!(&a[..2], ["-N", "-T"]);
        assert!(a.contains(&"ClearAllForwardings=yes".to_owned()));
        assert!(!a.contains(&"-R".to_owned()));
        let n = a.len();
        assert_eq!(&a[n - 2..], ["--", "sesa@runner-1.example.org"]);
    }

    #[test]
    fn scan_target_uses_host_and_port_options() {
        let mut g = HubGateway::new("a", "u@[::1]");
        assert_eq!(scan_target(&g), ("::1".to_owned(), None));
        g.ssh_options = vec!["Port=2200".into(), "HostName=10.1.1.1".into()];
        assert_eq!(scan_target(&g), ("10.1.1.1".to_owned(), Some(2200)));
    }

    #[test]
    fn backoff_doubles_caps_and_jitters() {
        let (min, max) = (BACKOFF_MIN, BACKOFF_MAX);
        let secs = |n, j| backoff_delay(n, min, max, j).as_secs_f64();
        assert_eq!(secs(0, 0.0), 1.0);
        assert_eq!(secs(1, 0.0), 2.0);
        assert_eq!(secs(4, 0.0), 16.0);
        assert_eq!(secs(8, 0.0), 256.0);
        assert_eq!(secs(9, 0.0), 300.0);
        assert_eq!(secs(1000, 0.0), 300.0);
        assert!((secs(3, 0.2) - 9.6).abs() < 1e-9);
        assert!((secs(3, -0.2) - 6.4).abs() < 1e-9);
        // jitter is clamped and never exceeds the cap
        assert_eq!(secs(20, 0.2), 300.0);
        assert!((secs(0, 5.0) - 1.2).abs() < 1e-9);
    }

    #[test]
    fn fingerprints() {
        assert!(valid_fingerprint("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"));
        assert!(!valid_fingerprint("MD5:aa:bb"));
        assert!(!valid_fingerprint("SHA256:short"));
        assert!(!valid_fingerprint("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8;x"));
    }

    #[test]
    fn ssh_config_is_strict() {
        let t = ssh_config_text();
        assert!(t.contains("StrictHostKeyChecking yes") && t.contains("ControlMaster no"));
    }

    #[test]
    fn approver_keys_roundtrip() {
        let key = [7u8; 32];
        let line = ed25519_line(&key, "sesa-approver@desk top");
        assert!(line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
        assert_eq!(parse_ssh_ed25519(&line).unwrap(), key);
        assert_eq!(parse_ssh_ed25519(&ed25519_line(&key, "")).unwrap(), key);
        assert!(ed25519_fingerprint(&key).starts_with("SHA256:"));
        for bad in [
            "",
            "ssh-rsa AAAA",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAA",
        ] {
            assert!(parse_ssh_ed25519(bad).is_err(), "{bad:?}");
        }
        // a blob of another key type with the right length is refused
        let other = line.replacen("AAAAC3NzaC1lZDI1NTE5", "AAAAC3NzaC1lZDI1NTE4", 1);
        assert!(parse_ssh_ed25519(&other).is_err());
    }

    #[test]
    fn notify_urls_and_groups() {
        assert!(valid_notify_url("https://ntfy.example.org/sesa").is_ok());
        assert!(valid_notify_url("http://127.0.0.1:8080/x").is_ok());
        assert!(valid_notify_url("http://localhost/x").is_ok());
        for bad in [
            "http://ntfy.example.org/x",
            "https://u:p@h.example.org/x",
            "ftp://h/x",
            "not a url",
            "https://h.example.org/x#f",
        ] {
            assert!(valid_notify_url(bad).is_err(), "{bad}");
        }
        assert!(valid_group_name("sesa-approvers"));
        assert!(!valid_group_name("") && !valid_group_name("a b") && !valid_group_name("-x"));
    }

    #[test]
    fn notify_text_is_minimal_or_names() {
        use crate::config::NotifyDetail::{Minimal, Names};
        let p = |a: &str, i: &str| NotifyItem { agent: a.into(), item: i.into() };
        let one = [p("ci-runner", "DB prod")];
        let (t, b) = notify_text("hub1", &one, Minimal);
        assert_eq!(t, "sesa hub hub1");
        assert_eq!(b, "1 approval(s) pending on hub hub1");
        assert!(!b.contains("ci-runner") && !b.contains("DB prod"));
        let (_, b) = notify_text("hub1", &one, Names);
        assert_eq!(b, "1 approval(s) pending on hub hub1: ci-runner -> DB prod");
        let many: Vec<_> = (0..7).map(|i| p(&format!("a{i}"), "x")).collect();
        let (_, b) = notify_text("h", &many, Names);
        assert!(b.starts_with("7 approval(s)") && b.ends_with("and 2 more"));
        let (_, b) = notify_text("h\nx", &[p("a\u{1b}[31m", "i")], Names);
        assert!(!b.contains('\u{1b}'));
    }

    #[test]
    fn debounce_coalesces_and_rate_limits() {
        let s = Duration::from_secs;
        let mut d = Debounce::new(s(5), s(60));
        assert_eq!(d.wait(s(0)), None);
        d.event(s(10));
        d.event(s(12));
        assert_eq!(d.wait(s(10)), Some(s(5)));
        assert_eq!(d.wait(s(13)), Some(s(2)));
        assert_eq!(d.wait(s(40)), Some(s(0)));
        d.sent(s(15));
        assert_eq!(d.wait(s(16)), None);
        // a new event right after: the window passes but the minimum interval holds it back
        d.event(s(20));
        assert_eq!(d.wait(s(20)), Some(s(55)));
        assert_eq!(d.wait(s(75)), Some(s(0)));
    }
}

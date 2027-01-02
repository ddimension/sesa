//! Learning host keys with `ssh-keyscan` (or `ssh` itself) and building the sesa-managed
//! `known_hosts` file.
//!
//! A scan opens as few connections as possible, normally one, and never retries by itself: hosts
//! commonly limit new connections on the ssh port (an nftables/iptables `limit rate` rule that
//! silently drops the rest), and without `-t` `ssh-keyscan` opens one connection per key type.
//! So it asks for one type: the stored one of a known host, else `ed25519`. A known host keeps
//! one key type that way, which is enough: ssh prefers the key types it finds in `known_hosts`.
//!
//! `ssh` is asked instead (one connection, all algorithms of interest; the host picks one) when
//! the host answered but `ssh-keyscan` got no key for a new host, when `ssh-keyscan` fails after
//! the host answered, and always on Windows: the `ssh-keyscan` that ships with Windows (9.5)
//! cannot finish the key exchange with servers that prefer `sntrup761x25519-sha512`, while
//! `ssh.exe` of the same release can. `ssh` runs with an empty configuration, no authentication
//! method and a private `known_hosts` file; it stores the key it saw there and fails to log in.
//! Only the key exchange, cipher and MAC lists come from the user's configuration (`ssh -G`),
//! so that a legacy host the user allowed there can be scanned.
//!
//! No key type list is fixed: a new host is asked for all types `ssh -Q` knows, and a stored
//! type that sesa does not know is asked for by its name through `ssh`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sesa_platform::ssh_alg::{host_key_algorithms, valid_algorithm_name, with_negotiation_hint};

use super::model::{HostKey, HostRecord};
use crate::sshagent::known_hosts;

/// Seconds `ssh-keyscan -T` waits per connection.
const SCAN_TIMEOUT_SECS: u64 = 5;

/// Longest the `ssh-keyscan` call may take.
const KEYSCAN_TIMEOUT: Duration = Duration::from_secs(SCAN_TIMEOUT_SECS * 2 + 2);

/// Longest the `ssh` of a scan may take.
const SSH_SCAN_TIMEOUT: Duration = Duration::from_secs(SCAN_TIMEOUT_SECS * 3);

/// One kind of host key: how `ssh-keyscan -t` and `ssh`'s `HostKeyAlgorithms` name it.
#[derive(Debug)]
struct Family {
    /// `-t` of `ssh-keyscan`.
    keyscan: &'static str,
    /// `HostKeyAlgorithms` of `ssh` (comma list).
    algorithms: &'static str,
}

/// The kinds of host keys, in the order in which ssh prefers them.
const FAMILIES: [Family; 5] = [
    Family { keyscan: "ed25519", algorithms: "ssh-ed25519" },
    Family {
        keyscan: "ecdsa",
        algorithms: "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
    },
    Family { keyscan: "ecdsa-sk", algorithms: "sk-ecdsa-sha2-nistp256@openssh.com" },
    Family { keyscan: "ed25519-sk", algorithms: "sk-ssh-ed25519@openssh.com" },
    // `ssh-rsa`: legacy servers offer nothing else (the key itself is `ssh-rsa` either way)
    Family { keyscan: "rsa", algorithms: "rsa-sha2-512,rsa-sha2-256,ssh-rsa" },
];

/// The family of a key type as `known_hosts` names it.
fn family_of(key_type: &str) -> Option<&'static Family> {
    let name = match key_type {
        "ssh-ed25519" => "ed25519",
        "ssh-rsa" => "rsa",
        "sk-ssh-ed25519@openssh.com" => "ed25519-sk",
        "sk-ecdsa-sha2-nistp256@openssh.com" => "ecdsa-sk",
        t if t.starts_with("ecdsa-sha2-") => "ecdsa",
        _ => return None,
    };
    FAMILIES.iter().find(|f| f.keyscan == name)
}

/// The key type ssh would prefer of `types`: a known kind, else the first other one (a type
/// newer than this list; DSA and certificates are never picked).
#[must_use]
pub fn preferred_type<'a>(types: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let rank = |t: &str| match family_of(t) {
        Some(f) => FAMILIES.iter().position(|x| x.keyscan == f.keyscan),
        None => (valid_algorithm_name(t) && t != "ssh-dss" && !t.contains("-cert-"))
            .then_some(FAMILIES.len()),
    };
    types
        .into_iter()
        .filter_map(|t| rank(t).map(|r| (r, t)))
        .min_by_key(|(r, _)| *r)
        .map(|(_, t)| t)
}

/// A host name safe to pass as an `ssh-keyscan` argument and to write into `known_hosts`.
#[must_use]
pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 255
        && !h.starts_with('-')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// Parses the stdout of `ssh-keyscan`: `<host> <type> <base64>` lines; comments and lines
/// that are not plausible keys are skipped; one key per type (the first).
#[must_use]
pub fn parse_keyscan(out: &str) -> Vec<HostKey> {
    let mut keys: Vec<HostKey> = Vec::new();
    for l in out.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut w = l.split_whitespace();
        let (Some(_host), Some(ty), Some(b64)) = (w.next(), w.next(), w.next()) else {
            continue;
        };
        if let Some(k) = HostKey::parse(ty, b64)
            && !keys.iter().any(|x| x.key_type == k.key_type)
        {
            keys.push(k);
        }
    }
    keys
}

/// The programs a scan runs (tests put fakes here).
#[derive(Debug, Clone)]
struct Programs {
    /// `ssh-keyscan`; `None`: `ssh` does the scan (Windows).
    keyscan: Option<PathBuf>,
    /// `ssh`.
    ssh: PathBuf,
}

impl Programs {
    /// The programs of the system.
    fn system() -> Self {
        Self { keyscan: (!cfg!(windows)).then(|| PathBuf::from("ssh-keyscan")), ssh: ssh_program() }
    }
}

/// Why a scan of a known host returned no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The host answered, but not with a key of the stored type.
    NotOffered,
    /// No answer (or no way to ask): nothing is known about the host's keys.
    Failed(String),
}

/// What to add to a failure to reach a host.
pub(crate) fn limit_hint(port: u16) -> String {
    format!("a firewall or a rate limit for new connections to port {port} can cause this")
}

/// Scans the key of a host in the inventory: only the type ssh prefers of the `stored` ones,
/// with one connection. `user` (the remote user of the call, when known) is only used by `ssh`,
/// so that the server's log does not name an unknown account.
///
/// # Errors
///
/// If the host did not offer that type, or could not be asked.
pub async fn scan_known(
    hostname: &str,
    port: u16,
    user: Option<&str>,
    stored: &[HostKey],
) -> Result<Vec<HostKey>, ScanError> {
    scan_known_with(&Programs::system(), hostname, port, user, stored).await
}

/// [`scan_known`] with the given programs.
async fn scan_known_with(
    programs: &Programs,
    hostname: &str,
    port: u16,
    user: Option<&str>,
    stored: &[HostKey],
) -> Result<Vec<HostKey>, ScanError> {
    if !valid_hostname(hostname) {
        return Err(ScanError::Failed("invalid host name".into()));
    }
    let stored_type = preferred_type(stored.iter().map(|k| k.key_type.as_str()))
        .ok_or_else(|| ScanError::Failed("the stored key type cannot be scanned".into()))?;
    let family = family_of(stored_type);
    // `ssh-keyscan -t` names cannot be derived for a type sesa does not know: `ssh` scans it
    let algorithms = family.map_or(stored_type, |f| f.algorithms);
    if let (Some(program), Some(family)) = (&programs.keyscan, family) {
        match keyscan(program, hostname, port, family.keyscan).await {
            Keyscan::Keys(k) => return Ok(k),
            Keyscan::NoKey => return Err(ScanError::NotOffered),
            Keyscan::NoAnswer(e) => {
                return Err(ScanError::Failed(format!("ssh-keyscan: {e} ({})", limit_hint(port))));
            }
            Keyscan::Failed(e) => {
                tracing::warn!("ssh-keyscan of {hostname}:{port} failed, trying ssh: {e}");
            }
        }
    }
    ssh_scan(&programs.ssh, hostname, port, user, algorithms).await.map_err(|e| {
        if e.contains("no matching host key type") {
            ScanError::NotOffered
        } else {
            ScanError::Failed(ssh_error(&format!("ssh: {e}"), &e, port))
        }
    })
}

/// Scans the key of a host that is new (or is being re-keyed): one connection with
/// `ssh-keyscan` for `known_type` (what the user's `known_hosts` has) or `ed25519`, and one with
/// `ssh` only when the host answered without such a key.
///
/// # Errors
///
/// If the host name is invalid or no key was returned.
pub async fn scan(
    hostname: &str,
    port: u16,
    user: Option<&str>,
    known_type: Option<&str>,
) -> Result<Vec<HostKey>, String> {
    scan_with(&Programs::system(), hostname, port, user, known_type).await
}

/// [`scan`] with the given programs.
async fn scan_with(
    programs: &Programs,
    hostname: &str,
    port: u16,
    user: Option<&str>,
    known_type: Option<&str>,
) -> Result<Vec<HostKey>, String> {
    if !valid_hostname(hostname) {
        return Err("invalid host name".into());
    }
    let family = known_type.and_then(family_of);
    // a type without a family: only `ssh` can be asked for it
    let unknown = known_type.filter(|_| family.is_none());
    let mut before = String::new();
    if let (Some(program), None) = (&programs.keyscan, unknown) {
        match keyscan(program, hostname, port, family.map_or("ed25519", |f| f.keyscan)).await {
            Keyscan::Keys(k) => return Ok(k),
            Keyscan::NoKey => {}
            Keyscan::NoAnswer(e) => {
                return Err(format!(
                    "no host key from {hostname}:{port}: ssh-keyscan: {e} ({})",
                    limit_hint(port)
                ));
            }
            Keyscan::Failed(e) => {
                tracing::warn!("ssh-keyscan of {hostname}:{port} failed, trying ssh: {e}");
                before = format!("ssh-keyscan: {e}; ");
            }
        }
    }
    let first: Vec<&str> =
        family.map_or_else(|| unknown.into_iter().collect(), |f| f.algorithms.split(',').collect());
    let algorithms = host_key_algorithms(&programs.ssh, &first);
    ssh_scan(&programs.ssh, hostname, port, user, &algorithms).await.map_err(|e| {
        ssh_error(&format!("no host key from {hostname}:{port}: {before}ssh: {e}"), &e, port)
    })
}

/// `msg` with the hint that fits `stderr` of ssh: what to allow for a host that only offers
/// legacy algorithms, else the firewall / rate limit hint.
fn ssh_error(msg: &str, stderr: &str, port: u16) -> String {
    let hinted = with_negotiation_hint(msg.to_owned(), stderr);
    if hinted.len() > msg.len() { hinted } else { format!("{msg} ({})", limit_hint(port)) }
}

/// `ssh` from `PATH`; Windows: the one of the OpenSSH that ships with Windows, like the tools.
fn ssh_program() -> PathBuf {
    #[cfg(windows)]
    if let Ok(dir) = sesa_platform::windows::system_directory() {
        return dir.join("OpenSSH").join("ssh.exe");
    }
    PathBuf::from("ssh")
}

/// The argv (without the program) of the `ssh` of a scan. `config` is an empty file,
/// `known_hosts` receives the key.
fn ssh_scan_args(
    hostname: &str,
    port: u16,
    user: Option<&str>,
    algorithm: &str,
    config: &Path,
    known_hosts: &Path,
    windows: bool,
) -> Vec<String> {
    let known_hosts = if windows {
        // OpenSSH splits the value at spaces and reads `\\` as an escape
        format!("\"{}\"", known_hosts.display().to_string().replace('\\', "/"))
    } else {
        known_hosts.display().to_string()
    };
    let mut a = vec!["-T".to_owned(), "-F".to_owned(), config.display().to_string()];
    for o in [
        format!("HostKeyAlgorithms={algorithm}"),
        format!("UserKnownHostsFile={known_hosts}"),
        "GlobalKnownHostsFile=none".to_owned(),
        "StrictHostKeyChecking=no".to_owned(),
        "HashKnownHosts=no".to_owned(),
        "CheckHostIP=no".to_owned(),
        "UpdateHostKeys=no".to_owned(),
        "BatchMode=yes".to_owned(),
        "PreferredAuthentications=none".to_owned(),
        "IdentityAgent=none".to_owned(),
        "IdentitiesOnly=yes".to_owned(),
        "IdentityFile=none".to_owned(),
        "ControlMaster=no".to_owned(),
        "ControlPath=none".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        format!("ConnectTimeout={SCAN_TIMEOUT_SECS}"),
    ] {
        a.push("-o".to_owned());
        a.push(o);
    }
    a.push("-p".to_owned());
    a.push(port.to_string());
    if let Some(u) = user.filter(|u| crate::sshagent::login::valid_user(u)) {
        a.push("-l".to_owned());
        a.push(u.to_owned());
    }
    a.push("--".to_owned());
    a.push(hostname.to_owned());
    a
}

/// Runs one `ssh`: the key lines it stored, or its error.
async fn ssh_run(program: &Path, args: Vec<String>, known_hosts: &Path) -> Result<String, String> {
    let mut c = tokio::process::Command::new(program);
    crate::os::no_window(&mut c);
    c.args(args).stdin(std::process::Stdio::null()).kill_on_drop(true);
    // (Windows: overlapped pipes, as ssh needs them)
    let run = sesa_platform::stdio::output(&mut c);
    let out = tokio::time::timeout(SSH_SCAN_TIMEOUT, run)
        .await
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| format!("cannot run `ssh`: {e}"))?;
    match std::fs::read_to_string(known_hosts) {
        Ok(t) if !t.trim().is_empty() => Ok(t),
        _ => Err(String::from_utf8_lossy(&out.stderr)
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("no host key returned")
            .trim()
            .to_owned()),
    }
}

/// The `-o` options that take the key exchange, cipher and MAC lists from `ssh -G` output
/// (the user's configuration for the host, or ssh's defaults).
fn configured_algorithms(g: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in g.lines() {
        let Some((key, value)) = l.trim().split_once(' ') else { continue };
        let option = match key {
            "kexalgorithms" => "KexAlgorithms",
            "ciphers" => "Ciphers",
            "macs" => "MACs",
            _ => continue,
        };
        if value.split(',').all(valid_algorithm_name) {
            out.push("-o".to_owned());
            out.push(format!("{option}={value}"));
        }
    }
    out
}

/// [`configured_algorithms`] of `hostname`: `ssh -G` reads the user's configuration and does
/// not connect. Any failure leaves the defaults of ssh.
async fn user_algorithms(program: &Path, hostname: &str, port: u16) -> Vec<String> {
    let mut c = tokio::process::Command::new(program);
    crate::os::no_window(&mut c);
    c.arg("-G")
        .arg("-p")
        .arg(port.to_string())
        .arg("--")
        .arg(hostname)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let run = sesa_platform::stdio::output(&mut c);
    match tokio::time::timeout(Duration::from_secs(SCAN_TIMEOUT_SECS), run).await {
        Ok(Ok(o)) if o.status.success() => {
            configured_algorithms(&String::from_utf8_lossy(&o.stdout))
        }
        _ => Vec::new(),
    }
}

/// Removes the scratch directory of the fallback.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The host key as `ssh` sees it: one connection, the host picks one of `algorithms`.
async fn ssh_scan(
    program: &Path,
    hostname: &str,
    port: u16,
    user: Option<&str>,
    algorithms: &str,
) -> Result<Vec<HostKey>, String> {
    let dir = std::env::temp_dir().join(format!("sesa-scan-{}", uuid::Uuid::new_v4().simple()));
    let io = |e: std::io::Error| format!("cannot prepare the scan: {e}");
    create_private_dir(&dir).map_err(io)?;
    let dir = ScratchDir(dir);
    let config = dir.0.join("config");
    write_private(&config, "").map_err(io)?;
    let known = dir.0.join("kh");
    let mut args = ssh_scan_args(hostname, port, user, algorithms, &config, &known, cfg!(windows));
    // before `-p`, after the fixed options (ssh takes the first value of an option)
    let at = args.iter().position(|w| w == "-p").unwrap_or(args.len());
    args.splice(at..at, user_algorithms(program, hostname, port).await);
    let keys = parse_keyscan(&ssh_run(program, args, &known).await?);
    if keys.is_empty() {
        return Err("no host key returned".to_owned());
    }
    Ok(keys)
}

/// A new directory only the owner can access.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut, reason = "only unix sets a mode"))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

/// What one `ssh-keyscan` call found.
enum Keyscan {
    /// Keys of the asked type.
    Keys(Vec<HostKey>),
    /// The host answered (banner) and has no key of the type.
    NoKey,
    /// `ssh-keyscan` failed although the host answered, or failed locally (could not be run,
    /// unknown key type or option): `ssh` may succeed.
    Failed(String),
    /// No answer from the host: do not connect again.
    NoAnswer(String),
}

/// `ssh-keyscan -T 5 -t TYPE -p PORT HOST` (argv, no shell): one connection.
async fn keyscan(program: &Path, hostname: &str, port: u16, key_type: &str) -> Keyscan {
    let mut c = tokio::process::Command::new(program);
    crate::os::no_window(&mut c);
    c.arg("-T")
        .arg(SCAN_TIMEOUT_SECS.to_string())
        .arg("-t")
        .arg(key_type)
        .arg("-p")
        .arg(port.to_string())
        .arg("--")
        .arg(hostname)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let run = async { sesa_platform::process::spawning(|| c.spawn())?.wait_with_output().await };
    match tokio::time::timeout(KEYSCAN_TIMEOUT, run).await {
        Err(_) => Keyscan::NoAnswer("timed out".to_owned()),
        Ok(Err(e)) => Keyscan::Failed(format!("cannot run `ssh-keyscan`: {e}")),
        Ok(Ok(out)) => classify_keyscan(
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ),
    }
}

/// What `ssh-keyscan` prints when it fails before it connects (lower case): an older release
/// that does not know a key type or an option.
const LOCAL_ERRORS: [&str; 5] =
    ["unknown key type", "unknown option", "illegal option", "invalid option", "usage:"];

/// Reads the output of `ssh-keyscan`. The comment `# host:port SSH-2.0-...` (stdout, older
/// releases: stderr) says that the host answered.
fn classify_keyscan(stdout: &str, stderr: &str) -> Keyscan {
    let keys = parse_keyscan(stdout);
    if !keys.is_empty() {
        return Keyscan::Keys(keys);
    }
    let answered =
        stdout.lines().chain(stderr.lines()).any(|l| l.starts_with("# ") && l.contains(" SSH-"));
    let local = stderr.lines().find(|l| {
        let l = l.to_ascii_lowercase();
        LOCAL_ERRORS.iter().any(|m| l.contains(m))
    });
    if let (false, Some(e)) = (answered, local) {
        return Keyscan::Failed(e.trim().to_owned());
    }
    let error = stderr.lines().rev().find(|l| !l.starts_with('#') && !l.trim().is_empty());
    match (answered, error) {
        (true, None) => Keyscan::NoKey,
        (true, Some(e)) => Keyscan::Failed(e.trim().to_owned()),
        (false, e) => Keyscan::NoAnswer(e.unwrap_or("no answer").trim().to_owned()),
    }
}

/// Result of comparing scanned keys with the stored ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCheck {
    /// Every scanned key of a stored type is the stored key, and at least one type overlaps.
    Same,
    /// A stored type came back with another key.
    Changed,
    /// None of the scanned keys has a stored type: a partial scan, or a host that does not offer
    /// the stored types any more. The caller asks for the stored types before it decides, and
    /// treats a host that does not offer them like a changed one.
    NotOffered,
}

/// Compares the scanned keys with the stored ones by key type.
#[must_use]
pub fn compare(stored: &[HostKey], scanned: &[HostKey]) -> KeyCheck {
    let mut overlap = false;
    for s in scanned {
        if let Some(o) = stored.iter().find(|o| o.key_type == s.key_type) {
            if o.blob() != s.blob() {
                return KeyCheck::Changed;
            }
            overlap = true;
        }
    }
    if overlap { KeyCheck::Same } else { KeyCheck::NotOffered }
}

/// What the user's own `known_hosts` says about the scanned keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserKnown {
    /// Lists a scanned key.
    Match,
    /// No entry for the destination.
    NoEntry,
    /// Lists other keys only.
    Different,
}

impl UserKnown {
    /// Word shown to the approver for the comparison result.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::NoEntry => "no entry",
            Self::Different => "DIFFERENT",
        }
    }
}

/// How the scanned keys relate to the user's own `known_hosts` entries of the destination.
#[must_use]
pub fn user_known_hosts(
    files: &[PathBuf],
    hostname: &str,
    port: u16,
    scanned: &[HostKey],
) -> UserKnown {
    let entries = known_hosts::entries_for(files, hostname, port);
    if entries.is_empty() {
        return UserKnown::NoEntry;
    }
    let mut matched = false;
    for s in scanned {
        let blob = s.blob();
        for (ty, b) in &entries {
            if *ty == s.key_type {
                if *b == blob {
                    matched = true;
                } else {
                    return UserKnown::Different;
                }
            }
        }
    }
    if matched { UserKnown::Match } else { UserKnown::NoEntry }
}

/// The keys a first contact stores: all scanned keys when the user's `known_hosts` has no entry
/// for the destination (the approval shows all of them); otherwise only the scanned keys the
/// user's `known_hosts` already lists with the same blob, so a type the user never verified is
/// not added. When none matches (the approval shows "DIFFERENT") the shown set is kept.
#[must_use]
pub fn keys_to_store(
    files: &[PathBuf],
    hostname: &str,
    port: u16,
    scanned: &[HostKey],
) -> Vec<HostKey> {
    let entries = known_hosts::entries_for(files, hostname, port);
    if entries.is_empty() {
        return scanned.to_vec();
    }
    let matching: Vec<HostKey> = scanned
        .iter()
        .filter(|s| {
            let blob = s.blob();
            entries.iter().any(|(ty, b)| *ty == s.key_type && *b == blob)
        })
        .cloned()
        .collect();
    if matching.is_empty() { scanned.to_vec() } else { matching }
}

/// `known_hosts` text for ssh: every key of every inventory entry plus the scanned keys of a
/// destination that is about to be added (first contact). Names are the plain `host` /
/// `[host]:port` forms ssh looks up.
#[must_use]
pub fn known_hosts_text(records: &[HostRecord], extra: Option<(&str, u16, &[HostKey])>) -> String {
    let mut s = String::from("# generated by sesa from the host inventory; do not edit\n");
    let mut add = |host: &str, port: u16, keys: &[HostKey]| {
        if !valid_hostname(host) {
            return;
        }
        let pat = known_hosts::host_pattern(host, port);
        for k in keys {
            let _ = writeln!(s, "{pat} {} {}", k.key_type, k.b64);
        }
    };
    for r in records {
        add(&r.hostname, r.port, &r.keys);
    }
    if let Some((h, p, k)) = extra {
        add(h, p, k);
    }
    s
}

/// Writes `text` to `path` with mode 0600 (replacing the file).
///
/// # Errors
///
/// If the file cannot be created or written.
pub fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let _ = std::fs::remove_file(path);
    let mut f = sesa_platform::fs::create_private_file(path)?;
    f.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::model::tests::{key, record};
    use base64::Engine as _;

    #[test]
    #[expect(clippy::assert_is_empty, reason = "the assertion is clear as written")]
    fn keyscan_output_is_parsed() {
        let k1 = key(1);
        let rsa = HostKey {
            key_type: "ssh-rsa".into(),
            b64: base64::engine::general_purpose::STANDARD.encode([9u8; 40]),
        };
        let out = format!(
            "# web1:22 SSH-2.0-OpenSSH_9.2\nweb1 {} {}\n[web1]:2222 ssh-rsa {}\nweb1 ssh-ed25519 {}\nbroken line\nweb1 ssh-dss !!!notbase64\n",
            k1.key_type,
            k1.b64,
            rsa.b64,
            key(5).b64
        );
        let keys = parse_keyscan(&out);
        // the second ed25519 line is ignored (first wins); garbage is skipped
        assert_eq!(keys, [k1, rsa]);
        assert!(parse_keyscan("# only comments\n").is_empty());
    }

    #[test]
    fn first_contact_stores_what_the_user_trusts() {
        let dir = tempfile::tempdir().unwrap();
        let ed = key(1);
        let rsa = HostKey {
            key_type: "ssh-rsa".into(),
            b64: base64::engine::general_purpose::STANDARD.encode([9u8; 40]),
        };
        let scanned = vec![ed.clone(), rsa.clone()];
        let kh = dir.path().join("kh");
        // no entry: all scanned (and shown) keys
        assert_eq!(keys_to_store(std::slice::from_ref(&kh), "web1", 22, &scanned), scanned);
        // the user knows only the rsa key: only that one is stored
        std::fs::write(&kh, format!("web1 ssh-rsa {}\n", rsa.b64)).unwrap();
        assert_eq!(
            keys_to_store(std::slice::from_ref(&kh), "web1", 22, &scanned),
            vec![rsa.clone()]
        );
        // nothing matches (DIFFERENT): the shown set stays
        std::fs::write(&kh, format!("web1 ssh-ed25519 {}\n", key(7).b64)).unwrap();
        assert_eq!(keys_to_store(&[kh], "web1", 22, &scanned), scanned);
    }

    #[test]
    fn hostnames_are_validated() {
        for ok in ["web1", "web1.example.org", "10.0.0.1", "::1", "a_b-c"] {
            assert!(valid_hostname(ok), "{ok}");
        }
        for bad in ["", "-oProxyCommand=x", "a b", "a;b", "a\nb", "a/b"] {
            assert!(!valid_hostname(bad), "{bad:?}");
        }
    }

    #[test]
    fn change_detection() {
        let stored = vec![key(1)];
        assert_eq!(compare(&stored, &[key(1)]), KeyCheck::Same);
        assert_eq!(compare(&stored, &[key(2)]), KeyCheck::Changed);
        // extra key types alongside the stored one are fine
        let rsa = HostKey { key_type: "ssh-rsa".into(), b64: "AAAA".into() };
        assert_eq!(compare(&stored, &[rsa.clone(), key(1)]), KeyCheck::Same);
        // no overlapping type: the stored type has to be asked for
        assert_eq!(compare(&stored, &[rsa]), KeyCheck::NotOffered);
        assert_eq!(compare(&stored, &[]), KeyCheck::NotOffered);
    }

    #[test]
    fn known_hosts_file_is_generated_from_the_inventory() {
        let r = record(); // web1.example.org:2222
        let mut other = record();
        other.hostname = "db1.example.org".into();
        other.port = 22;
        let extra = [key(7)];
        let t = known_hosts_text(&[r.clone(), other], Some(("new.example.org", 22, &extra)));
        assert!(t.contains(&format!("[web1.example.org]:2222 ssh-ed25519 {}", key(1).b64)));
        assert!(t.contains("\ndb1.example.org ssh-ed25519 "));
        assert!(t.contains(&format!("\nnew.example.org ssh-ed25519 {}", key(7).b64)));
        // a hostile name is never written
        let mut bad = r;
        bad.hostname = "x y".into();
        assert!(!known_hosts_text(&[bad], None).contains("x y"));
    }

    #[test]
    fn user_known_hosts_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("kh");
        let k = key(1);
        std::fs::write(&f, format!("web1.example.org {} {}\n", k.key_type, k.b64)).unwrap();
        let files = vec![f];
        assert_eq!(user_known_hosts(&files, "web1.example.org", 22, &[key(1)]), UserKnown::Match);
        assert_eq!(
            user_known_hosts(&files, "web1.example.org", 22, &[key(2)]),
            UserKnown::Different
        );
        assert_eq!(
            user_known_hosts(&files, "other.example.org", 22, &[key(1)]),
            UserKnown::NoEntry
        );
        assert_eq!(
            user_known_hosts(&files, "web1.example.org", 2222, &[key(1)]),
            UserKnown::NoEntry
        );
        assert_eq!(UserKnown::Different.text(), "DIFFERENT");
    }

    #[test]
    fn the_ssh_fallback_is_locked_down() {
        let a = ssh_scan_args(
            "web1.example.org",
            2200,
            Some("ops"),
            "rsa-sha2-512",
            Path::new("/tmp/d/config"),
            Path::new("/tmp/d/kh0"),
            false,
        );
        assert_eq!(a[..3], ["-T", "-F", "/tmp/d/config"]);
        for o in [
            "HostKeyAlgorithms=rsa-sha2-512",
            "UserKnownHostsFile=/tmp/d/kh0",
            "GlobalKnownHostsFile=none",
            "StrictHostKeyChecking=no",
            "BatchMode=yes",
            "PreferredAuthentications=none",
            "IdentityAgent=none",
            "IdentityFile=none",
            "ControlPath=none",
            "ClearAllForwardings=yes",
        ] {
            assert!(a.iter().any(|w| w == o), "{o}: {a:?}");
        }
        assert_eq!(a[a.len() - 6..], ["-p", "2200", "-l", "ops", "--", "web1.example.org"]);
        let w = ssh_scan_args(
            "h",
            22,
            Some("-oProxyCommand=x"),
            "ssh-ed25519",
            Path::new(r"C:\Users\A B\Temp\d\config"),
            Path::new(r"C:\Users\A B\Temp\d\kh0"),
            true,
        );
        assert!(w.iter().any(|x| x.starts_with("UserKnownHostsFile=\"C:/Users/A B/")), "{w:?}");
        assert!(!w.iter().any(|x| x == "-l"), "{w:?}");
    }

    /// Fake `ssh-keyscan` and `ssh`, both logging their call. `ssh-keyscan -t T` prints a banner
    /// and the file `key-T`; with the file `down` nothing answers, with `kex` it fails after the
    /// banner. `ssh` stores the file `ssh-key` in the `known_hosts` file.
    #[cfg(unix)]
    fn fakes(dir: &Path) -> Programs {
        use std::os::unix::fs::PermissionsExt as _;
        let script = |name: &str, body: &str| {
            let f = dir.join(name);
            std::fs::write(&f, format!("#!/bin/sh\nd=\"$(dirname \"$0\")\"\n{body}")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            f
        };
        Programs {
            keyscan: Some(script(
                "ssh-keyscan",
                r##"echo "keyscan $*" >> "$d/log"
[ -f "$d/down" ] && exit 1
[ -f "$d/old" ] && { echo "Unknown key type \"$4\"" >&2; exit 255; }
echo "# web1:22 SSH-2.0-fake"
[ -f "$d/kex" ] && { echo "choose_kex: unsupported KEX method x" >&2; exit 1; }
[ -f "$d/key-$4" ] && echo "web1 $(cat "$d/key-$4")"
exit 0
"##,
            )),
            ssh: script(
                "ssh",
                r#"[ "$1" = -Q ] && { [ -f "$d/query" ] && cat "$d/query" && exit 0; exit 1; }
[ "$1" = -G ] && { [ -f "$d/config-g" ] && cat "$d/config-g"; exit 0; }
printf '%s\n' "$@" > "$d/argv"
for a; do case "$a" in
  UserKnownHostsFile=*) f=${a#*=};;
  HostKeyAlgorithms=*) alg=${a#*=};;
esac; done
echo "ssh $alg" >> "$d/log"
[ -f "$d/ssh-key" ] && echo "web1 $(cat "$d/ssh-key")" > "$f"
echo "Unable to negotiate with web1 port 22: no matching host key type found." >&2
exit 255
"#,
            ),
        }
    }

    #[cfg(unix)]
    fn line(k: &HostKey) -> String {
        format!("{} {}\n", k.key_type, k.b64)
    }

    /// The calls since the last look.
    #[cfg(unix)]
    fn log(dir: &Path) -> Vec<String> {
        let t = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        let _ = std::fs::remove_file(dir.join("log"));
        t.lines().map(str::to_owned).collect()
    }

    #[cfg(unix)]
    fn rsa_key() -> HostKey {
        HostKey {
            key_type: "ssh-rsa".into(),
            b64: base64::engine::general_purpose::STANDARD.encode([9u8; 40]),
        }
    }

    #[cfg(unix)]
    const ALL: &str = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256,ssh-rsa";

    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_host_is_scanned_with_one_connection() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        let call = "keyscan -T 5 -t ed25519 -p 22 -- web1";
        std::fs::write(dir.path().join("key-ed25519"), line(&key(1))).unwrap();
        assert_eq!(scan_with(&p, "web1", 22, None, None).await.unwrap(), [key(1)]);
        assert_eq!(log(dir.path()), [call]);
        // the type the user's known_hosts has
        std::fs::write(dir.path().join("key-rsa"), line(&rsa_key())).unwrap();
        let got = scan_with(&p, "web1", 22, None, Some("ssh-rsa")).await.unwrap();
        assert_eq!(got, [rsa_key()]);
        assert_eq!(log(dir.path()), ["keyscan -T 5 -t rsa -p 22 -- web1"]);
        // no answer: one call, no retry, no ssh
        std::fs::write(dir.path().join("down"), "").unwrap();
        let e = scan_with(&p, "web1", 22, None, None).await.unwrap_err();
        assert!(e.contains("rate limit"), "{e}");
        assert_eq!(log(dir.path()), [call]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_is_asked_once_when_the_host_answered_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        std::fs::write(dir.path().join("ssh-key"), line(&key(3))).unwrap();
        for broken in [false, true] {
            if broken {
                std::fs::write(dir.path().join("kex"), "").unwrap();
            }
            assert_eq!(scan_with(&p, "web1", 22, None, None).await.unwrap(), [key(3)]);
            let l = log(dir.path());
            assert_eq!(l.len(), 2, "{l:?}");
            assert_eq!(l[1], format!("ssh {ALL}"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_known_host_is_asked_for_its_stored_type_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        let stored = [rsa_key(), key(1)];
        let call = "keyscan -T 5 -t ed25519 -p 22 -- web1";
        std::fs::write(dir.path().join("key-ed25519"), line(&key(1))).unwrap();
        let got = scan_known_with(&p, "web1", 22, None, &stored).await;
        assert_eq!(got, Ok(vec![key(1)]));
        assert_eq!(log(dir.path()), [call]);
        // answered without the type: no second connection
        std::fs::remove_file(dir.path().join("key-ed25519")).unwrap();
        let got = scan_known_with(&p, "web1", 22, None, &stored).await;
        assert_eq!(got, Err(ScanError::NotOffered));
        assert_eq!(log(dir.path()), [call]);
        // no answer
        std::fs::write(dir.path().join("down"), "").unwrap();
        let got = scan_known_with(&p, "web1", 22, None, &stored).await;
        assert!(matches!(got, Err(ScanError::Failed(_))), "{got:?}");
        assert_eq!(log(dir.path()), [call]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_legacy_rsa_server_can_be_asked_through_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let p = Programs { keyscan: None, ..fakes(dir.path()) };
        std::fs::write(dir.path().join("ssh-key"), line(&rsa_key())).unwrap();
        let got = scan_known_with(&p, "web1", 22, None, &[rsa_key()]).await;
        assert_eq!(got, Ok(vec![rsa_key()]));
        assert_eq!(log(dir.path()), ["ssh rsa-sha2-512,rsa-sha2-256,ssh-rsa"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_ssh_keyscan_that_does_not_know_the_type_leaves_it_to_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        let sk = HostKey { key_type: "sk-ssh-ed25519@openssh.com".into(), ..key(1) };
        std::fs::write(dir.path().join("old"), "").unwrap();
        std::fs::write(dir.path().join("ssh-key"), line(&sk)).unwrap();
        let got = scan_known_with(&p, "web1", 22, None, std::slice::from_ref(&sk)).await;
        assert_eq!(got, Ok(vec![sk]));
        assert_eq!(
            log(dir.path()),
            ["keyscan -T 5 -t ed25519-sk -p 22 -- web1", "ssh sk-ssh-ed25519@openssh.com"]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_ssh_fallback_asks_for_every_type_ssh_knows() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        std::fs::write(
            dir.path().join("query"),
            "ssh-ed25519\nssh-ed25519-cert-v01@openssh.com\nssh-rsa\nrsa-sha2-512\nssh-new-pq\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("ssh-key"), line(&key(3))).unwrap();
        assert_eq!(scan_with(&p, "web1", 22, None, None).await.unwrap(), [key(3)]);
        assert_eq!(log(dir.path())[1], "ssh ssh-ed25519,rsa-sha2-512,ssh-new-pq,ssh-rsa");
        // a type without a family from the user's known_hosts: ssh only, that type first
        assert_eq!(scan_with(&p, "web1", 22, None, Some("ssh-new-pq")).await.unwrap(), [key(3)]);
        assert_eq!(log(dir.path()), ["ssh ssh-new-pq,ssh-ed25519,rsa-sha2-512,ssh-rsa"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unknown_stored_type_is_scanned_through_ssh_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let p = fakes(dir.path());
        let pq = HostKey { key_type: "ssh-new-pq@openssh.com".into(), ..key(1) };
        std::fs::write(dir.path().join("ssh-key"), line(&pq)).unwrap();
        let got = scan_known_with(&p, "web1", 22, None, std::slice::from_ref(&pq)).await;
        assert_eq!(got, Ok(vec![pq.clone()]));
        assert_eq!(log(dir.path()), ["ssh ssh-new-pq@openssh.com"]);
        // a known type is preferred
        assert_eq!(
            preferred_type([pq.key_type.as_str(), "ssh-rsa"]),
            Some("ssh-rsa"),
            "known first"
        );
        assert_eq!(preferred_type([pq.key_type.as_str()]), Some("ssh-new-pq@openssh.com"));
        assert_eq!(preferred_type(["ssh-dss"]), None);
        // a stored type that could change the meaning of the option is never passed on
        let bad = HostKey { key_type: "-x".into(), ..key(1) };
        let got = scan_known_with(&p, "web1", 22, None, &[bad]).await;
        assert!(matches!(got, Err(ScanError::Failed(_))), "{got:?}");
        assert_eq!(log(dir.path()), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_ssh_scan_takes_the_users_algorithms_and_explains_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let p = Programs { keyscan: None, ..fakes(dir.path()) };
        std::fs::write(
            dir.path().join("config-g"),
            "user ops\nkexalgorithms diffie-hellman-group14-sha1\nciphers aes128-cbc\nmacs $(x)\nproxycommand evil\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("ssh-key"), line(&key(1))).unwrap();
        scan_with(&p, "web1", 22, None, None).await.unwrap();
        let argv = std::fs::read_to_string(dir.path().join("argv")).unwrap();
        assert!(argv.contains("KexAlgorithms=diffie-hellman-group14-sha1\n"), "{argv}");
        assert!(argv.contains("Ciphers=aes128-cbc\n"), "{argv}");
        assert!(!argv.contains("MACs=") && !argv.contains("evil"), "{argv}");
        std::fs::remove_file(dir.path().join("ssh-key")).unwrap();
        let e = scan_with(&p, "web1", 22, None, None).await.unwrap_err();
        assert!(e.contains("`HostKeyAlgorithms +<alg>`"), "{e}");
    }

    #[test]
    fn a_local_error_of_ssh_keyscan_is_not_a_silent_host() {
        for e in [
            "Unknown key type \"ed25519-sk\"\n",
            "unknown option -- O\nusage: ssh-keyscan [-46cDHv] [-f file]\n\t[host ...]\n",
        ] {
            assert!(matches!(classify_keyscan("", e), Keyscan::Failed(_)), "{e}");
        }
        for e in ["", "connect (`web1'): Connection refused\n"] {
            assert!(matches!(classify_keyscan("", e), Keyscan::NoAnswer(_)), "{e}");
        }
    }

    /// Windows: `ssh` is the scan, with one connection.
    #[cfg(unix)]
    #[tokio::test]
    async fn without_ssh_keyscan_ssh_connects_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = Programs { keyscan: None, ..fakes(dir.path()) };
        let got = scan_known_with(&p, "web1", 22, None, &[key(1)]).await;
        assert_eq!(got, Err(ScanError::NotOffered));
        assert_eq!(log(dir.path()), ["ssh ssh-ed25519"]);
        std::fs::write(dir.path().join("ssh-key"), line(&key(1))).unwrap();
        assert_eq!(scan_with(&p, "web1", 22, None, None).await.unwrap(), [key(1)]);
        assert_eq!(log(dir.path()), [format!("ssh {ALL}")]);
    }

    /// The `ssh` fallback against a real sshd (the test environment):
    /// `SESA_SCAN_TEST_PORT=18022 ... --ignored`.
    #[tokio::test]
    #[ignore = "needs a real sshd on 127.0.0.1"]
    async fn the_ssh_fallback_learns_the_keys_of_a_real_sshd() {
        let port = std::env::var("SESA_SCAN_TEST_PORT").unwrap().parse().unwrap();
        let p = Programs::system();
        let by_ssh =
            scan_with(&Programs { keyscan: None, ..p.clone() }, "127.0.0.1", port, None, None)
                .await
                .unwrap();
        let by_keyscan = scan_with(&p, "127.0.0.1", port, Some("sesa"), None).await.unwrap();
        eprintln!("ssh: {:?}", by_ssh.iter().map(|k| &k.key_type).collect::<Vec<_>>());
        assert_eq!(by_ssh.len(), by_keyscan.len(), "{by_keyscan:?}");
        assert_eq!(compare(&by_keyscan, &by_ssh), KeyCheck::Same);
    }
}

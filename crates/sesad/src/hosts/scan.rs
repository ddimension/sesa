//! Learning host keys with `ssh-keyscan` (fallback: `ssh` itself) and building the
//! sesa-managed `known_hosts` file.
//!
//! The fallback exists because the `ssh-keyscan` that ships with Windows (9.5) cannot finish the
//! key exchange with servers that prefer `sntrup761x25519-sha512`, while `ssh.exe` of the same
//! release can. It runs `ssh` once per host key algorithm, with an empty configuration, no
//! authentication method and a private `known_hosts` file; `ssh` stores the key it saw there and
//! fails to log in.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::model::{HostKey, HostRecord};
use crate::sshagent::known_hosts;

/// Seconds `ssh-keyscan -T` waits per connection.
const SCAN_TIMEOUT_SECS: u64 = 5;

/// Host key algorithms the `ssh` fallback asks for, one connection each.
const SCAN_ALGORITHMS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
];

/// Longest one `ssh` of the fallback may take.
const SSH_SCAN_TIMEOUT: Duration = Duration::from_secs(SCAN_TIMEOUT_SECS * 3);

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

/// `ssh-keyscan` from `PATH`; Windows: the one of the OpenSSH that ships with Windows (ADR 0040).
fn keyscan_program() -> std::path::PathBuf {
    #[cfg(windows)]
    if let Ok(dir) = sesa_platform::windows::system_directory() {
        return dir.join("OpenSSH").join("ssh-keyscan.exe");
    }
    std::path::PathBuf::from("ssh-keyscan")
}

/// Scans the host keys of `hostname:port`: `ssh-keyscan`, and `ssh` itself when that fails or
/// returns no key. `user` (the remote user of the call, when known) is only used by the
/// fallback, so that the server's log does not name an unknown account.
///
/// # Errors
///
/// If the host name is invalid or neither way returns a key.
pub async fn scan(hostname: &str, port: u16, user: Option<&str>) -> Result<Vec<HostKey>, String> {
    if !valid_hostname(hostname) {
        return Err("invalid host name".into());
    }
    let keyscan = match keyscan(hostname, port).await {
        Ok(k) => return Ok(k),
        Err(e) => e,
    };
    tracing::warn!("ssh-keyscan of {hostname}:{port} failed, trying ssh: {keyscan}");
    ssh_scan(hostname, port, user)
        .await
        .map_err(|ssh| format!("ssh-keyscan: {keyscan}; ssh: {ssh}"))
}

/// `ssh` from `PATH`; Windows: the one of the OpenSSH that ships with Windows, like the tools.
fn ssh_program() -> PathBuf {
    #[cfg(windows)]
    if let Ok(dir) = sesa_platform::windows::system_directory() {
        return dir.join("OpenSSH").join("ssh.exe");
    }
    PathBuf::from("ssh")
}

/// The argv (without the program) of one `ssh` of the fallback. `config` is an empty file,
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

/// One `ssh` of the fallback: the key lines it stored, or its error.
async fn ssh_scan_one(args: Vec<String>, known_hosts: PathBuf) -> Result<String, String> {
    let mut c = tokio::process::Command::new(ssh_program());
    crate::os::no_window(&mut c);
    c.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let run = async { sesa_platform::process::spawning(|| c.spawn())?.wait_with_output().await };
    let out = tokio::time::timeout(SSH_SCAN_TIMEOUT, run)
        .await
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| format!("cannot run `ssh`: {e}"))?;
    match std::fs::read_to_string(&known_hosts) {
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

/// Removes the scratch directory of the fallback.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The host keys as `ssh` sees them, one connection per algorithm.
async fn ssh_scan(hostname: &str, port: u16, user: Option<&str>) -> Result<Vec<HostKey>, String> {
    let dir = std::env::temp_dir().join(format!("sesa-scan-{}", uuid::Uuid::new_v4().simple()));
    let io = |e: std::io::Error| format!("cannot prepare the scan: {e}");
    create_private_dir(&dir).map_err(io)?;
    let dir = ScratchDir(dir);
    let config = dir.0.join("config");
    write_private(&config, "").map_err(io)?;
    let mut set = tokio::task::JoinSet::new();
    for (i, alg) in SCAN_ALGORITHMS.iter().enumerate() {
        let known = dir.0.join(format!("kh{i}"));
        let args = ssh_scan_args(hostname, port, user, alg, &config, &known, cfg!(windows));
        set.spawn(async move { (i, ssh_scan_one(args, known).await) });
    }
    let mut results = set.join_all().await;
    results.sort_by_key(|(i, _)| *i);
    let mut text = String::new();
    let mut error = None;
    for (_, r) in results {
        match r {
            Ok(t) => text.push_str(&t),
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    let keys = parse_keyscan(&text);
    if keys.is_empty() {
        return Err(error.unwrap_or_else(|| "no host key returned".to_owned()));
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

/// `ssh-keyscan -T 5 -p PORT HOST` (argv, no shell). Errors when no key was returned.
async fn keyscan(hostname: &str, port: u16) -> Result<Vec<HostKey>, String> {
    let mut c = tokio::process::Command::new(keyscan_program());
    crate::os::no_window(&mut c);
    c.arg("-T")
        .arg(SCAN_TIMEOUT_SECS.to_string())
        .arg("-p")
        .arg(port.to_string())
        .arg("--")
        .arg(hostname)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let run = async { sesa_platform::process::spawning(|| c.spawn())?.wait_with_output().await };
    let out = tokio::time::timeout(Duration::from_secs(SCAN_TIMEOUT_SECS * 3 + 5), run)
        .await
        .map_err(|_| "ssh-keyscan timed out".to_owned())?
        .map_err(|e| format!("cannot run `ssh-keyscan` (is OpenSSH installed?): {e}"))?;
    let keys = parse_keyscan(&String::from_utf8_lossy(&out.stdout));
    if keys.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = err
            .lines()
            .rev()
            .find(|l| !l.starts_with('#') && !l.trim().is_empty())
            .unwrap_or("no host key returned");
        return Err(format!("no host key from {hostname}:{port}: {err}"));
    }
    Ok(keys)
}

/// Result of comparing scanned keys with the stored ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCheck {
    /// Every scanned key of a stored type is the stored key, and at least one type overlaps.
    Same,
    /// A stored type came back with another key, or no stored type is offered any more.
    Changed,
}

/// Compares the scanned keys with the stored ones by key type. No common type counts as changed.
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
    if overlap { KeyCheck::Same } else { KeyCheck::Changed }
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
        // no overlapping type any more: changed
        assert_eq!(compare(&stored, &[rsa]), KeyCheck::Changed);
        assert_eq!(compare(&stored, &[]), KeyCheck::Changed);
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

    /// The `ssh` fallback against a real sshd (the test environment):
    /// `SESA_SCAN_TEST_PORT=18022 ... --ignored`.
    #[tokio::test]
    #[ignore = "needs a real sshd on 127.0.0.1"]
    async fn the_ssh_fallback_learns_the_keys_of_a_real_sshd() {
        let port = std::env::var("SESA_SCAN_TEST_PORT").unwrap().parse().unwrap();
        let by_ssh = ssh_scan("127.0.0.1", port, Some("sesa")).await.unwrap();
        let by_keyscan = keyscan("127.0.0.1", port).await.unwrap();
        eprintln!("ssh: {:?}", by_ssh.iter().map(|k| &k.key_type).collect::<Vec<_>>());
        assert_eq!(by_ssh.len(), by_keyscan.len(), "{by_keyscan:?}");
        assert_eq!(compare(&by_keyscan, &by_ssh), KeyCheck::Same);
    }
}

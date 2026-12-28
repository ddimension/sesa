//! Learning host keys with `ssh-keyscan` and building the sesa-managed `known_hosts` file.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::model::{HostKey, HostRecord};
use crate::sshagent::known_hosts;

/// Seconds `ssh-keyscan -T` waits per connection.
const SCAN_TIMEOUT_SECS: u64 = 5;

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

/// `ssh-keyscan -T 5 -p PORT HOST` (argv, no shell). Errors when no key was returned.
///
/// # Errors
///
/// If the host name is invalid, `ssh-keyscan` cannot run or times out, or it returns no key.
pub async fn scan(hostname: &str, port: u16) -> Result<Vec<HostKey>, String> {
    if !valid_hostname(hostname) {
        return Err("invalid host name".into());
    }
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
}

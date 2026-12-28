//! Best-effort destination host name for an ssh-agent request.
//!
//! `session-bind@openssh.com` carries the destination's host KEY, not its name. The name is
//! recovered by looking the key up in `known_hosts` files (read only). Hashed entries
//! (`|1|salt|hash`) are matched against candidate names taken from the requesting `ssh`
//! command line, so a name is only reported when `known_hosts` attests that this host key
//! belongs to it: a client cannot make the daemon show a name it merely claims.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// Default `known_hosts` locations (user file first).
pub fn default_files() -> Vec<PathBuf> {
    let mut v = Vec::new();
    let absolute = |k: &str| std::env::var_os(k).filter(|h| Path::new(h).is_absolute());
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Some(h) = absolute(home) {
        v.push(PathBuf::from(h).join(".ssh").join("known_hosts"));
    }
    if cfg!(windows) {
        // the system-wide file of Windows OpenSSH
        if let Some(d) = absolute("ProgramData") {
            v.push(PathBuf::from(d).join("ssh").join("ssh_known_hosts"));
        }
    } else {
        v.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    }
    v
}

/// Names that appear on the command line of an `ssh` client (`ssh -p 2222 user@host cmd`
/// yields `host`, `[host]:2222`, `cmd`, ...); verification against `known_hosts` weeds out the
/// wrong ones.
pub fn candidates(cmdline: &[String]) -> Vec<String> {
    const WITH_ARG: &str = "BbcDEeFIiJLlmOopQRSWw";
    let mut hosts: Vec<String> = Vec::new();
    let mut port: Option<String> = None;
    let mut it = cmdline.iter().skip(1);
    while let Some(a) = it.next() {
        if let Some(flags) = a.strip_prefix('-') {
            // `-p 22` consumes the next argument; `-p22` carries it inline.
            let mut chars = flags.chars();
            while let Some(c) = chars.next() {
                if WITH_ARG.contains(c) {
                    let rest = chars.as_str();
                    let val = if rest.is_empty() {
                        it.next().cloned()
                    } else {
                        Some(rest.to_owned())
                    };
                    match (c, val) {
                        ('p', Some(v)) => port = Some(v),
                        ('o', Some(v)) => {
                            if let Some(p) =
                                v.strip_prefix("Port=").or_else(|| v.strip_prefix("Port "))
                            {
                                port = Some(p.trim().to_owned());
                            }
                        }
                        _ => {}
                    }
                    break;
                }
            }
            continue;
        }
        let host = a.rsplit_once('@').map_or(a.as_str(), |(_, h)| h);
        let host = host.strip_prefix("ssh://").unwrap_or(host);
        if !host.is_empty() && host.len() <= 255 && !host.contains(['/', ' ', '\n']) {
            hosts.push(host.to_owned());
        }
        if hosts.len() >= 4 {
            break;
        }
    }
    let port = port.filter(|p| p.parse::<u16>().is_ok_and(|p| p != 22));
    let mut out = Vec::new();
    for h in hosts {
        if let Some(p) = &port {
            out.push(format!("[{h}]:{p}"));
        }
        out.push(h);
    }
    out
}

fn hashed_matches(pattern: &str, name: &str) -> bool {
    // |1|base64(salt)|base64(HMAC-SHA1(salt, name))
    let mut parts = pattern.strip_prefix("|1|").map(|r| r.split('|'));
    let (Some(salt), Some(hash)) = (
        parts.as_mut().and_then(Iterator::next),
        parts.as_mut().and_then(Iterator::next),
    ) else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (B64.decode(salt), B64.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

fn plain_name(p: &str) -> Option<String> {
    if p.starts_with(['!', '|']) || p.contains(['*', '?']) {
        return None;
    }
    let n = match p.strip_prefix('[').and_then(|r| r.split_once("]:")) {
        Some((h, _port)) => h,
        None => p,
    };
    (!n.is_empty()).then(|| n.to_owned())
}

/// Looks up the name of the host with `host_key` (wire blob) in `files`.
pub fn resolve(files: &[PathBuf], host_key: &[u8], candidates: &[String]) -> Option<String> {
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("@revoked") {
                continue;
            }
            let line = line.strip_prefix("@cert-authority").unwrap_or(line).trim();
            let mut f = line.split_whitespace();
            let (Some(hosts), Some(_ty), Some(key)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            if B64.decode(key).ok().as_deref() != Some(host_key) {
                continue;
            }
            let mut plain: Vec<String> = Vec::new();
            for pat in hosts.split(',') {
                if pat.starts_with("|1|") {
                    if let Some(c) = candidates.iter().find(|c| hashed_matches(pat, c)) {
                        return plain_name(c).or_else(|| Some(c.clone()));
                    }
                } else if let Some(n) = plain_name(pat) {
                    plain.push(n);
                }
            }
            // A plain entry attests the name for this key; prefer the one the client addressed.
            if let Some(n) = plain
                .iter()
                .find(|n| candidates.contains(n))
                .or_else(|| plain.first())
            {
                return Some(n.clone());
            }
        }
    }
    None
}

/// The `known_hosts` name of a destination: `host` for port 22, `[host]:port` otherwise.
pub fn host_pattern(hostname: &str, port: u16) -> String {
    if port == 22 {
        hostname.to_owned()
    } else {
        format!("[{hostname}]:{port}")
    }
}

/// Key entries (type, key blob) the `files` hold for the destination `hostname:port`: plain
/// names (also in a comma list) and hashed entries; wildcard patterns and `@revoked` lines are
/// skipped. Read only.
pub fn entries_for(files: &[PathBuf], hostname: &str, port: u16) -> Vec<(String, Vec<u8>)> {
    let name = host_pattern(hostname, port);
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let mut w = line.split_whitespace();
            let (Some(hosts), Some(ty), Some(key)) = (w.next(), w.next(), w.next()) else {
                continue;
            };
            let hit = hosts.split(',').any(|p| {
                if p.starts_with("|1|") {
                    hashed_matches(p, &name)
                } else {
                    p.eq_ignore_ascii_case(&name)
                }
            });
            if hit && let Ok(blob) = B64.decode(key) {
                out.push((ty.to_owned(), blob));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashed(name: &str) -> String {
        let salt = [5u8; 20];
        let mut mac = Hmac::<Sha1>::new_from_slice(&salt).unwrap();
        mac.update(name.as_bytes());
        format!(
            "|1|{}|{}",
            B64.encode(salt),
            B64.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn candidates_skip_options() {
        let c = |s: &str| candidates(&s.split(' ').map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(
            c("ssh -p 22 -i key sesa@host.example true"),
            ["host.example", "true"]
        );
        assert_eq!(c("ssh -o StrictHostKeyChecking=no host"), ["host"]);
        assert_eq!(c("ssh -vvv -p22 h"), ["h"]);
        assert!(c("ssh").is_empty());
    }

    #[test]
    fn resolves_plain_and_hashed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let key = b"host-key-blob";
        let b64 = B64.encode(key);
        let other = B64.encode(b"another");
        let f = dir.path().join("kh");
        std::fs::write(
            &f,
            format!(
                "# comment\nother.example ssh-ed25519 {other}\nplain.example,10.0.0.1 ssh-ed25519 {b64}\n{} ssh-ed25519 {b64}\n",
                hashed("secret.example")
            ),
        )
        .unwrap();
        let files = vec![f];
        assert_eq!(resolve(&files, key, &[]).as_deref(), Some("plain.example"));
        assert_eq!(
            resolve(&files, key, &["10.0.0.1".into()]).as_deref(),
            Some("10.0.0.1")
        );
        // A claimed name that known_hosts does not attest is never reported.
        assert_eq!(
            resolve(&files, key, &["evil.example".into()]).as_deref(),
            Some("plain.example")
        );
        assert_eq!(resolve(&files, b"unknown", &[]), None);
        // Hashed entries need a matching candidate.
        let only_hashed = dir.path().join("kh2");
        std::fs::write(
            &only_hashed,
            format!("{} ssh-ed25519 {b64}\n", hashed("secret.example")),
        )
        .unwrap();
        let files = vec![only_hashed];
        assert_eq!(resolve(&files, key, &[]), None);
        assert_eq!(
            resolve(&files, key, &["x".into(), "secret.example".into()]).as_deref(),
            Some("secret.example")
        );
        // Non-default ports are hashed as `[host]:port` and reported without the port.
        let ported = dir.path().join("kh3");
        std::fs::write(
            &ported,
            format!("{} ssh-ed25519 {b64}\n", hashed("[h.example]:2222")),
        )
        .unwrap();
        assert_eq!(
            resolve(
                &[ported],
                key,
                &["[h.example]:2222".into(), "h.example".into()]
            )
            .as_deref(),
            Some("h.example")
        );
    }

    #[test]
    fn entries_for_matches_plain_hashed_and_ports() {
        let dir = tempfile::tempdir().unwrap();
        let b64 = B64.encode(b"k1");
        let f = dir.path().join("kh");
        std::fs::write(
            &f,
            format!(
                "web1.example ssh-ed25519 {b64}\n[web1.example]:2222 ssh-rsa {b64}\n{} ssh-ed25519 {b64}\n*.wild ssh-ed25519 {b64}\n@revoked x ssh-ed25519 {b64}\n",
                hashed("[hashed.example]:2200")
            ),
        )
        .unwrap();
        let files = vec![f];
        assert_eq!(
            entries_for(&files, "web1.example", 22),
            [("ssh-ed25519".to_owned(), b"k1".to_vec())]
        );
        assert_eq!(entries_for(&files, "web1.example", 2222)[0].0, "ssh-rsa");
        assert_eq!(entries_for(&files, "hashed.example", 2200).len(), 1);
        assert!(entries_for(&files, "hashed.example", 22).is_empty());
        assert!(entries_for(&files, "a.wild", 22).is_empty());
        assert_eq!(host_pattern("h", 22), "h");
        assert_eq!(host_pattern("h", 2222), "[h]:2222");
    }

    #[test]
    fn hashed_entry_known_answer() {
        let entry = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|DnpHtKjaC+vTmgwkAZCf9SqxJN8=";
        assert!(hashed_matches(entry, "[host.example]:2222"));
        assert!(!hashed_matches(entry, "host.example"));
    }
}

//! What sesa asks the installed OpenSSH about algorithms, shared by the daemon's host key scan
//! and the client's host key discovery (ADR 0038), and the hint for a failed negotiation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The usual host key algorithms, in the order in which sesa asks for them; also the list used
/// when `ssh -Q` does not answer. `ssh-rsa` (SHA-1) is last: only legacy servers need it.
const USUAL: [&str; 7] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-rsa",
];

/// True for a name that can be put into an ssh algorithm option as it is. The first character
/// is a letter or digit, so that it cannot be read as a list modifier (`+`, `-`, `^`) and
/// there is no pattern character.
#[must_use]
pub fn valid_algorithm_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '@' | '.' | '_'))
}

/// Types a scan never asks for by itself: certificates, security keys and DSA.
fn wanted(name: &str) -> bool {
    valid_algorithm_name(name)
        && !name.contains("-cert-")
        && !name.starts_with("sk-")
        && !name.starts_with("webauthn-sk-")
        && name != "ssh-dss"
}

/// `ssh -Q HostKeyAlgorithms`; `None` when it fails (older releases) or lists nothing.
fn query(program: &Path) -> Option<Vec<String>> {
    let mut c = Command::new(program);
    c.args(["-Q", "HostKeyAlgorithms"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // CREATE_NO_WINDOW
        c.creation_flags(0x0800_0000);
    }
    let out = crate::process::spawning(|| c.spawn()).ok()?.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let list: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    (!list.is_empty()).then_some(list)
}

/// [`query`], run once per program path.
fn queried(program: &Path) -> Option<Vec<String>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Option<Vec<String>>>>> = OnceLock::new();
    CACHE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(program.to_path_buf())
        .or_insert_with(|| query(program))
        .clone()
}

/// The `HostKeyAlgorithms` list for a connection that learns the key of a host: `first`, the
/// usual types, then every other plain type `program` knows (so that new types need no change
/// here), and `ssh-rsa` last.
#[must_use]
pub fn host_key_algorithms(program: &Path, first: &[&str]) -> String {
    list_from(queried(program).as_deref(), first)
}

/// [`host_key_algorithms`] for the given answer of `ssh -Q`.
fn list_from(listed: Option<&[String]>, first: &[&str]) -> String {
    let listed: Option<Vec<&str>> =
        listed.map(|l| l.iter().map(String::as_str).collect::<Vec<_>>());
    let has = |n: &str| listed.as_ref().map_or_else(|| USUAL.contains(&n), |l| l.contains(&n));
    let mut out: Vec<&str> = Vec::new();
    // asked for explicitly: also a security key or DSA type, if ssh knows it
    for n in first {
        let known = has(n) || (listed.is_none() && n.starts_with("sk-"));
        if valid_algorithm_name(n) && known && !out.contains(n) {
            out.push(n);
        }
    }
    let others = listed.iter().flatten().copied().filter(|n| wanted(n));
    let usual = USUAL.iter().copied().filter(|n| *n != "ssh-rsa" && has(n));
    for n in
        usual.chain(others.filter(|n| *n != "ssh-rsa")).chain(has("ssh-rsa").then_some("ssh-rsa"))
    {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out.join(",")
}

/// What ssh says when it cannot agree on an algorithm, and the option that changes it.
const NEGOTIATION: [(&str, &str); 4] = [
    ("no matching key exchange method found", "KexAlgorithms"),
    ("no matching host key type found", "HostKeyAlgorithms"),
    ("no matching cipher found", "Ciphers"),
    ("no matching mac found", "MACs"),
];

/// The hint for an ssh that could not negotiate an algorithm with the host (`None` for every
/// other error). The offer comes from the server: only plausible algorithm names are repeated.
#[must_use]
pub fn negotiation_hint(stderr: &str) -> Option<String> {
    let (line, option) = stderr.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("unable to negotiate with") {
            return None;
        }
        NEGOTIATION.iter().find(|(m, _)| lower.contains(m)).map(|(_, o)| (line, *o))
    })?;
    let offer: Vec<&str> = line
        .split_once("Their offer:")
        .map(|(_, o)| o.trim().split(',').map(str::trim))
        .into_iter()
        .flatten()
        // `kex-strict-*` and `ext-info-*` are markers, not algorithms
        .filter(|a| valid_algorithm_name(a) && !a.starts_with("kex-") && !a.starts_with("ext-info"))
        .take(8)
        .collect();
    let shown = if offer.is_empty() {
        String::new()
    } else {
        format!(" (Their offer: {})", offer.join(","))
    };
    let alg = offer.first().copied().unwrap_or("<alg>");
    Some(format!(
        "the host only offers legacy algorithms{shown}: add `{option} +{alg}` to ~/.ssh/config in a `Host` block that matches the host's name and its resolved address (e.g. `Host oldbox 10.0.0.5`); once OpenSSH no longer supports them, reach the host through a jump host (`jump`)"
    ))
}

/// `msg` with the [`negotiation_hint`] of `stderr`, once.
#[must_use]
pub fn with_negotiation_hint(msg: String, stderr: &str) -> String {
    match negotiation_hint(stderr) {
        Some(h) if !msg.contains(&h) => format!("{msg}; {h}"),
        _ => msg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn the_list_follows_what_ssh_knows() {
        let l = listed(&[
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
            "ssh-rsa",
            "ssh-dss",
            "rsa-sha2-512",
            "ssh-new-pq",
        ]);
        assert_eq!(list_from(Some(&l), &[]), "ssh-ed25519,rsa-sha2-512,ssh-new-pq,ssh-rsa");
        assert_eq!(
            list_from(Some(&l), &["ssh-new-pq"]),
            "ssh-new-pq,ssh-ed25519,rsa-sha2-512,ssh-rsa"
        );
        // a first type ssh does not know, or one that is no name, is left out
        assert_eq!(
            list_from(Some(&l), &["ssh-unknown", "+ssh-rsa"]),
            "ssh-ed25519,rsa-sha2-512,ssh-new-pq,ssh-rsa"
        );
    }

    #[test]
    fn without_an_answer_of_ssh_the_usual_list_is_used() {
        assert_eq!(list_from(None, &[]), USUAL.join(","));
        assert!(list_from(None, &["sk-ssh-ed25519@openssh.com"]).starts_with("sk-ssh-ed25519@"));
        let missing = Path::new("/nonexistent/sesa-test-ssh");
        assert_eq!(host_key_algorithms(missing, &[]), USUAL.join(","));
    }

    #[test]
    fn algorithm_names_are_validated() {
        for ok in ["ssh-ed25519", "ssh-mldsa-x@openssh.com"] {
            assert!(valid_algorithm_name(ok), "{ok}");
        }
        for bad in ["", "+ssh-rsa", "-x", "^a", "a,b", "a*", "a b", "a\"b"] {
            assert!(!valid_algorithm_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_failed_negotiation_gets_a_hint() {
        let kex = "Unable to negotiate with 10.0.0.1 port 22: no matching key exchange method found. Their offer: diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,kex-strict-s-v00@openssh.com\r\n";
        let h = negotiation_hint(kex).unwrap();
        assert!(
            h.contains("(Their offer: diffie-hellman-group14-sha1,diffie-hellman-group1-sha1)"),
            "{h}"
        );
        assert!(h.contains("`KexAlgorithms +diffie-hellman-group14-sha1`"), "{h}");
        assert!(h.contains("`jump`"), "{h}");
        for (m, o) in
            [("host key type", "HostKeyAlgorithms"), ("cipher", "Ciphers"), ("MAC", "MACs")]
        {
            let e = format!("Unable to negotiate with h port 22: no matching {m} found.");
            let h = negotiation_hint(&e).unwrap();
            assert!(h.contains(&format!("`{o} +<alg>`")), "{h}");
            assert!(!h.contains("Their offer"), "{h}");
        }
        // a hostile offer is not repeated
        let e = "Unable to negotiate with h port 22: no matching cipher found. Their offer: $(x),run this now";
        assert!(!negotiation_hint(e).unwrap().contains("run this"));
        assert_eq!(negotiation_hint("Permission denied (publickey)."), None);
        assert_eq!(negotiation_hint("echo no matching cipher found"), None);
        let once = with_negotiation_hint("ssh: failed".into(), kex);
        assert_eq!(with_negotiation_hint(once.clone(), kex), once);
        assert_eq!(with_negotiation_hint("x".into(), "other"), "x");
    }
}

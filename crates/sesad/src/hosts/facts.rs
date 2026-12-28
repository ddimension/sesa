//! Parsing of the facts probe output (`sesa_ipc::proto::hosts::FACTS_COMMAND`).

use chrono::{DateTime, Utc};
use sesa_ipc::proto::hosts::{FACTS_MARKER, classify_shell};
use sesa_ipc::proto::{HostFacts, RemoteShell};

fn clean(s: &str) -> Option<String> {
    let t: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .to_owned();
    (!t.is_empty()).then_some(t)
}

fn unquote(v: &str) -> &str {
    let v = v.trim();
    v.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(v)
}

/// Parses `uname -srm`, `/etc/os-release` and `hostname` separated by `---` lines, and
/// classifies the login shell. Errors when nothing usable is in the output.
pub fn parse(output: &str, now: DateTime<Utc>) -> Result<HostFacts, String> {
    let shell = classify_shell(output);
    // `cmd` echoes the whole probe line: there is nothing else to read
    if shell == Some(RemoteShell::Cmd) {
        return Ok(HostFacts {
            shell,
            collected_at: Some(now),
            ..HostFacts::default()
        });
    }
    let mut sections: Vec<Vec<&str>> = vec![Vec::new()];
    for l in output.lines().filter(|l| l.trim() != FACTS_MARKER) {
        if l.trim() == "---" {
            sections.push(Vec::new());
        } else {
            sections.last_mut().unwrap_or(&mut Vec::new()).push(l);
        }
    }
    let first = |i: usize| {
        sections
            .get(i)
            .and_then(|s| s.iter().find_map(|l| clean(l)))
    };
    let mut f = HostFacts {
        uname: first(0),
        hostname: first(2),
        collected_at: Some(now),
        shell,
        ..HostFacts::default()
    };
    for l in sections.get(1).into_iter().flatten() {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let v = clean(unquote(v));
        match k.trim() {
            "ID" => f.os_id = v,
            "VERSION_ID" => f.os_version_id = v,
            "PRETTY_NAME" => f.os_pretty_name = v,
            _ => {}
        }
    }
    if f.uname.is_none() && f.os_id.is_none() && f.hostname.is_none() {
        return Err("the probe returned no usable output".into());
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_probe_output() {
        let out = "Linux 6.1.0-18-amd64 x86_64\n---\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n---\nweb1\n";
        let f = parse(out, Utc::now()).unwrap();
        assert_eq!(f.uname.as_deref(), Some("Linux 6.1.0-18-amd64 x86_64"));
        assert_eq!(f.os_id.as_deref(), Some("debian"));
        assert_eq!(f.os_version_id.as_deref(), Some("12"));
        assert_eq!(
            f.os_pretty_name.as_deref(),
            Some("Debian GNU/Linux 12 (bookworm)")
        );
        assert_eq!(f.hostname.as_deref(), Some("web1"));
    }

    #[test]
    fn detects_the_shell() {
        use sesa_ipc::proto::RemoteShell::{Cmd, Posix, Powershell};
        let f = parse("%OS%\nLinux 6.1 x86_64\n---\n---\nweb1\n", Utc::now()).unwrap();
        assert_eq!(f.shell, Some(Posix));
        assert_eq!(f.uname.as_deref(), Some("Linux 6.1 x86_64"));
        let f = parse("Windows_NT; uname -srm; echo ---\r\n", Utc::now()).unwrap();
        assert!(f.shell == Some(Cmd) && f.uname.is_none() && f.hostname.is_none());
        let f = parse("%OS%\r\n---\r\n---\r\nPC1\r\n", Utc::now()).unwrap();
        assert!(f.shell == Some(Powershell) && f.uname.is_none());
        assert_eq!(f.hostname.as_deref(), Some("PC1"));
    }

    #[test]
    fn tolerates_a_missing_os_release_and_rejects_garbage() {
        let f = parse("FreeBSD 14.0 amd64\n---\n---\nbsd1\n", Utc::now()).unwrap();
        assert!(f.os_id.is_none() && f.hostname.as_deref() == Some("bsd1"));
        assert!(parse("", Utc::now()).is_err());
        assert!(parse("---\n---\n", Utc::now()).is_err());
        // control characters are dropped
        let f = parse("Li\u{1b}nux\n---\n---\nh\n", Utc::now()).unwrap();
        assert_eq!(f.uname.as_deref(), Some("Linux"));
    }
}

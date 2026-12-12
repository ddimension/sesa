//! Remote hosts (R1b): the GUI drives `sesa remote ...` as a child process and parses its JSON.
//! One implementation of the flow (the CLI), no second code path; the child talks to the same
//! daemon socket and uses the same ssh client as the user's terminal would.
//!
//! Nothing here handles secrets: the CLI output contains paths, versions and ssh config diffs.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

/// Locates `sesa`: next to the GUI binary (same release folder or `~/bin`), then `~/bin/sesa`, then `PATH`.
pub fn find_sesa(exe: Option<&Path>, home: Option<&str>, path: Option<&str>) -> Option<PathBuf> {
    let is_file = |p: &PathBuf| p.is_file();
    if let Some(p) = exe.and_then(Path::parent).map(|d| d.join("sesa"))
        && is_file(&p)
    {
        return Some(p);
    }
    if let Some(h) = home {
        let p = PathBuf::from(h).join("bin/sesa");
        if is_file(&p) {
            return Some(p);
        }
    }
    path?
        .split(':')
        .filter(|d| !d.is_empty())
        .map(|d| PathBuf::from(d).join("sesa"))
        .find(is_file)
}

/// Arguments after the global ones: `sesa --socket S --config C --json remote <args>`.
pub fn build_args(socket: &Path, config: &Path, args: &[&str]) -> Vec<String> {
    build_args_in("remote", socket, config, args)
}

/// Like [`build_args`] for another command group (`hub` for `sesa hub attach|detach`).
pub fn build_args_in(group: &str, socket: &Path, config: &Path, args: &[&str]) -> Vec<String> {
    let mut v = vec![
        "--socket".to_owned(),
        socket.display().to_string(),
        "--config".to_owned(),
        config.display().to_string(),
        "--json".to_owned(),
        group.to_owned(),
    ];
    v.extend(args.iter().map(|s| (*s).to_owned()));
    v
}

/// Arguments for `remote add`: host and name are validated here too (they come from a text field
/// and must never be taken for an option).
pub fn add_args<'a>(
    host: &'a str,
    name: Option<&'a str>,
    extra: &[&'a str],
) -> Result<Vec<&'a str>, String> {
    let ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    };
    if !ok(host) {
        return Err(format!("invalid host {host:?}"));
    }
    let mut v = vec!["add", host];
    if let Some(n) = name.filter(|n| !n.is_empty()) {
        if !ok(n) {
            return Err(format!("invalid name {n:?}"));
        }
        v.push("--name");
        v.push(n);
    }
    v.extend_from_slice(extra);
    Ok(v)
}

/// The error of the child: with `--json` the CLI prints `{"error": ..}` on stderr; otherwise the
/// last non-empty line is the best hint.
fn error_text(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines
        .iter()
        .rev()
        .find_map(|l| {
            serde_json::from_str::<Value>(l)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
        })
        .or_else(|| lines.last().map(|l| (*l).to_owned()))
        .unwrap_or_else(|| "sesa remote failed".to_owned())
}

/// Runs `sesa remote <args>` and returns its JSON output. Blocking: call from `spawn_blocking`.
pub fn run(sesa: &Path, socket: &Path, config: &Path, args: &[&str]) -> Result<Value, String> {
    run_in("remote", sesa, socket, config, args)
}

/// Runs `sesa <group> <args>` (see [`run`]).
pub fn run_in(
    group: &str,
    sesa: &Path,
    socket: &Path,
    config: &Path,
    args: &[&str],
) -> Result<Value, String> {
    let o = Command::new(sesa)
        .args(build_args_in(group, socket, config, args))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", sesa.display()))?;
    if !o.status.success() {
        return Err(error_text(&String::from_utf8_lossy(&o.stderr)));
    }
    serde_json::from_slice(&o.stdout).map_err(|e| format!("unexpected output of sesa remote: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_sesa_next_to_the_gui_first() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("rel");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("sesa"), "").unwrap();
        let gui = bin.join("sesa-gui");
        assert_eq!(find_sesa(Some(&gui), None, None), Some(bin.join("sesa")));
        let home = d.path().join("home");
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::write(home.join("bin/sesa"), "").unwrap();
        assert_eq!(
            find_sesa(None, home.to_str(), None),
            Some(home.join("bin/sesa"))
        );
        let p = format!("/nonexistent:{}", bin.display());
        assert_eq!(find_sesa(None, None, Some(&p)), Some(bin.join("sesa")));
        assert_eq!(find_sesa(None, None, Some("/nonexistent")), None);
    }

    #[test]
    fn builds_arguments() {
        let a = build_args(Path::new("/s.sock"), Path::new("/c.toml"), &["list"]);
        assert_eq!(
            a,
            [
                "--socket", "/s.sock", "--config", "/c.toml", "--json", "remote", "list"
            ]
        );
        assert_eq!(
            add_args("build", None, &["--dry-run"]).unwrap(),
            ["add", "build", "--dry-run"]
        );
        assert_eq!(
            add_args("build", Some("b"), &["--yes"]).unwrap(),
            ["add", "build", "--name", "b", "--yes"]
        );
        assert!(add_args("-oProxyCommand=x", None, &[]).is_err());
        assert!(add_args("me@host", None, &[]).is_err());
        assert!(add_args("host", Some("a b"), &[]).is_err());
        assert!(add_args("", None, &[]).is_err());
    }

    #[test]
    fn extracts_the_error() {
        assert_eq!(
            error_text(
                "Relay pairing request r1\n{\"error\":\"ssh could not connect: refused\",\"exit_code\":1}\n"
            ),
            "ssh could not connect: refused"
        );
        assert_eq!(error_text("boom\n"), "boom");
        assert_eq!(error_text(""), "sesa remote failed");
    }
}

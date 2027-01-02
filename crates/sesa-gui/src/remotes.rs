//! Remote hosts (R1b): the GUI drives `sesa remote ...` as a child process and parses its JSON.
//! One implementation of the flow (the CLI), no second code path; the child talks to the same
//! daemon socket and uses the same ssh client as the user's terminal would.
//!
//! The child is a CLI approver without a terminal: it never holds a presence session (ADR 0023),
//! and on Windows the CLI approver is off by default (ADR 0040). So the GUI sends the approver
//! requests of a flow itself, over its own connection, and the child only does the rest. No token
//! or secret is passed to it.
//!
//! Nothing here handles secrets: the CLI output contains paths, versions and ssh config diffs.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::Value;

/// Locates `sesa`: next to the GUI binary (same release folder or `~/bin`), then `~/bin/sesa`, then `PATH`.
pub fn find_sesa(exe: Option<&Path>, home: Option<&str>, path: Option<&str>) -> Option<PathBuf> {
    let is_file = |p: &PathBuf| p.is_file();
    let binary = format!("sesa{}", std::env::consts::EXE_SUFFIX);
    if let Some(p) = exe.and_then(Path::parent).map(|d| d.join(&binary))
        && is_file(&p)
    {
        return Some(p);
    }
    if let Some(h) = home {
        let p = PathBuf::from(h).join("bin").join(&binary);
        if is_file(&p) {
            return Some(p);
        }
    }
    std::env::split_paths(path?)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(&binary))
        .find(is_file)
}

/// Arguments after the global ones: `sesa --socket S --config C --json remote <args>`.
#[must_use]
pub fn build_args(socket: &Path, config: &Path, args: &[&str]) -> Vec<String> {
    build_args_in("remote", socket, config, args)
}

/// Like [`build_args`] for another command group (`hub` for `sesa hub attach|detach`).
#[must_use]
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
///
/// # Errors
/// Invalid host or name.
pub fn add_args<'a>(
    host: &'a str,
    name: Option<&'a str>,
    extra: &[&'a str],
) -> Result<Vec<&'a str>, String> {
    let ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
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

/// `link_request` of a `remote add --dry-run` result: the stdio link (ADR 0040 point 9) the
/// daemon has to keep. Absent with `[ssh_forward] link = "forward"`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct LinkRequest {
    /// Name of the remote.
    pub name: String,
    /// ssh destination of the remote.
    pub host: String,
    /// ssh config file to use instead of the default.
    pub ssh_config: Option<PathBuf>,
    /// Directory of the sesa programs on the remote.
    pub bin_dir: String,
    /// Directory on the remote for the forwarded endpoint.
    pub forward_dir: String,
}

/// The stdio link a dry-run plan asks for; `None` if it asks for none.
///
/// # Errors
/// `link_request` does not have the expected shape.
pub fn link_request(plan: &Value) -> Result<Option<LinkRequest>, String> {
    plan.get("link_request")
        .map(|v| {
            serde_json::from_value(v.clone())
                .map_err(|e| format!("unexpected output of sesa remote: {e}"))
        })
        .transpose()
}

/// The relay id of the remote `name` in `sesa remote list --json` output.
pub fn relay_id_of(list: &Value, name: &str) -> Option<String> {
    list["remotes"].as_array()?.iter().find(|r| r["name"] == name)?["relay_id"]
        .as_str()
        .map(str::to_owned)
}

/// Whether the configuration asks for stdio links (always on Windows). An unreadable
/// configuration counts as the default.
#[must_use]
pub fn stdio_links(config: &Path) -> bool {
    std::fs::read_to_string(config)
        .ok()
        .and_then(|t| sesa_core::config::Config::from_toml_str(&t).ok())
        .map_or_else(Default::default, |c| c.ssh_forward.link)
        .effective()
        == sesa_core::config::LinkMode::Stdio
}

/// Fills the relay state of `sesa remote list --json` output from the daemon's relay reports.
///
/// The CLI child has no terminal and therefore no approver presence (ADR 0023), so it cannot
/// ask the daemon; the GUI can (its own approver connection) and merges the answer by relay id.
/// `reports == None` means the GUI's daemon connection is down: `daemon` is false and the relay
/// fields are null.
pub fn merge_relay_state(list: &mut Value, reports: Option<&[sesa_client::proto::RelayReport]>) {
    let Some(obj) = list.as_object_mut() else {
        return;
    };
    obj.insert("daemon".into(), Value::Bool(reports.is_some()));
    obj.insert(
        "daemon_state".into(),
        Value::from(if reports.is_some() { "running" } else { "not_running" }),
    );
    // what the child saw without a presence session is replaced, never kept
    obj.remove("orphan_relays");
    let Some(rows) = obj.get_mut("remotes").and_then(Value::as_array_mut) else {
        return;
    };
    // a record without a relay id may account for any relay: no hint then (see `sesa remote list`)
    let unknown = rows.iter().any(|r| r["relay_id"].as_str().is_none());
    let orphans = reports.map(|v| {
        if unknown {
            return Vec::new();
        }
        let recorded: Vec<&str> = rows.iter().filter_map(|r| r["relay_id"].as_str()).collect();
        sesa_client::proto::orphan_relays(v, &recorded)
    });
    for row in rows {
        let Some(r) = row.as_object_mut() else {
            continue;
        };
        let rep = reports.and_then(|v| {
            let id = r.get("relay_id")?.as_str()?;
            v.iter().find(|x| x.id.to_string() == id)
        });
        r.insert("paired".into(), reports.map_or(Value::Null, |_| Value::Bool(rep.is_some())));
        r.insert("trust".into(), rep.map_or(Value::Null, |x| Value::from(x.trust.clone())));
        r.insert("connected".into(), rep.map_or(Value::Null, |x| Value::Bool(x.connected)));
        r.insert(
            "open_connections".into(),
            rep.map_or(Value::Null, |x| Value::from(x.open_connections)),
        );
        r.insert(
            "last_seen".into(),
            rep.and_then(|x| x.last_seen).map_or(Value::Null, |t| {
                Value::from(t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
            }),
        );
    }
    if let Some(o) = orphans {
        obj.insert("orphan_relays".into(), serde_json::json!(o));
    }
}

/// The error of the child: with `--json` the CLI prints `{"error": ..}` on stderr; otherwise the
/// last non-empty line is the best hint.
fn error_text(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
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

/// `sesa remote status` of an unreachable host exits with an error but says why on stdout.
fn unreachable_text(stdout: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(stdout).ok()?;
    let r = v["remotes"].as_array()?.iter().find(|r| r["reachable"] == false)?;
    r["error"].as_str().map(|e| format!("not reachable: {e}"))
}

/// Runs `sesa remote <args>` and returns its JSON output. Blocking: call from `spawn_blocking`.
///
/// # Errors
/// See [`run_in`].
pub fn run(sesa: &Path, socket: &Path, config: &Path, args: &[&str]) -> Result<Value, String> {
    run_in("remote", sesa, socket, config, args)
}

/// Runs `sesa <group> <args>` (see [`run`]).
///
/// # Errors
/// The child cannot be started, fails or prints no JSON.
pub fn run_in(
    group: &str,
    sesa: &Path,
    socket: &Path,
    config: &Path,
    args: &[&str],
) -> Result<Value, String> {
    let o = crate::os::command(sesa)
        .args(build_args_in(group, socket, config, args))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", sesa.display()))?;
    if !o.status.success() {
        return Err(unreachable_text(&o.stdout)
            .unwrap_or_else(|| error_text(&String::from_utf8_lossy(&o.stderr))));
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
        assert_eq!(find_sesa(None, home.to_str(), None), Some(home.join("bin/sesa")));
        let p = format!("/nonexistent:{}", bin.display());
        assert_eq!(find_sesa(None, None, Some(&p)), Some(bin.join("sesa")));
        assert_eq!(find_sesa(None, None, Some("/nonexistent")), None);
    }

    #[test]
    fn builds_arguments() {
        let a = build_args(Path::new("/s.sock"), Path::new("/c.toml"), &["list"]);
        assert_eq!(a, ["--socket", "/s.sock", "--config", "/c.toml", "--json", "remote", "list"]);
        assert_eq!(add_args("build", None, &["--dry-run"]).unwrap(), ["add", "build", "--dry-run"]);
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
    fn reads_the_link_request_of_a_plan() {
        let plan = serde_json::json!({"dry_run": true, "link_request": {
            "name": "b", "host": "build", "ssh_config": null,
            "bin_dir": "/home/u/.local/bin", "forward_dir": "/tmp/sesa-u",
        }});
        let l = link_request(&plan).unwrap().unwrap();
        assert_eq!((l.name.as_str(), l.host.as_str()), ("b", "build"));
        assert_eq!(l.ssh_config, None);
        assert_eq!(link_request(&serde_json::json!({"dry_run": true})).unwrap(), None);
        assert!(link_request(&serde_json::json!({"link_request": {}})).is_err());
    }

    #[test]
    fn stdio_links_follow_the_configuration() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.toml");
        assert_eq!(stdio_links(&p), cfg!(windows));
        std::fs::write(&p, "[ssh_forward]\nlink = \"stdio\"\n").unwrap();
        assert!(stdio_links(&p));
    }

    #[test]
    fn reads_why_a_status_check_failed() {
        let out = br#"{"remotes":[{"name":"a","reachable":false,"error":"refused"}]}"#;
        assert_eq!(unreachable_text(out).as_deref(), Some("not reachable: refused"));
        assert_eq!(unreachable_text(b""), None);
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

    fn report(
        id: sesa_core::ids::AgentId,
        trust: &str,
        connected: bool,
    ) -> sesa_client::proto::RelayReport {
        serde_json::from_value(serde_json::json!({
            "id": id, "host": "h", "user": "u", "machine_id": "m", "trust": trust,
            "connected": connected, "open_connections": 2,
            "last_seen": "2026-12-14T10:00:00Z",
        }))
        .unwrap()
    }

    fn list_of(ids: &[Option<String>]) -> Value {
        serde_json::json!({
            "daemon": false, "daemon_state": "presence_required",
            "remotes": ids.iter().map(|i| serde_json::json!({
                "name": "n", "relay_id": i, "paired": null, "trust": null,
            })).collect::<Vec<_>>(),
        })
    }

    #[test]
    fn merges_relay_state_by_id() {
        let a = sesa_core::ids::AgentId::new();
        let b = sesa_core::ids::AgentId::new();
        let mut v = list_of(&[Some(a.to_string()), Some(b.to_string()), None]);
        merge_relay_state(&mut v, Some(&[report(a, "personal", true)]));
        assert_eq!(v["daemon"], true);
        assert_eq!(v["daemon_state"], "running");
        let r = &v["remotes"];
        assert_eq!(r[0]["paired"], true);
        assert_eq!(r[0]["trust"], "personal");
        assert_eq!(r[0]["connected"], true);
        assert_eq!(r[0]["open_connections"], 2);
        assert_eq!(r[0]["last_seen"], "2026-12-14T10:00:00Z");
        assert_eq!(r[1]["paired"], false);
        assert!(r[1]["trust"].is_null());
        assert!(r[1]["connected"].is_null());
        assert_eq!(r[2]["paired"], false);
        assert_eq!(v["orphan_relays"], serde_json::json!([]));
        let mut v = list_of(&[Some(b.to_string())]);
        merge_relay_state(&mut v, Some(&[report(a, "personal", true)]));
        assert_eq!(v["orphan_relays"][0]["relay_id"], a.to_string());
        // a record without a relay id may be that relay: no hint
        let mut v = list_of(&[Some(b.to_string()), None]);
        merge_relay_state(&mut v, Some(&[report(a, "personal", true)]));
        assert_eq!(v["orphan_relays"], serde_json::json!([]));
    }

    #[test]
    fn merge_without_daemon_leaves_relay_fields_null() {
        let a = sesa_core::ids::AgentId::new();
        let mut v = list_of(&[Some(a.to_string())]);
        merge_relay_state(&mut v, None);
        assert_eq!(v["daemon"], false);
        assert_eq!(v["daemon_state"], "not_running");
        for k in ["paired", "trust", "connected", "open_connections", "last_seen"] {
            assert!(v["remotes"][0][k].is_null(), "{k}");
        }
    }

    #[test]
    fn relay_id_comes_from_the_listed_record() {
        let v = serde_json::json!({"remotes": [
            {"name": "a", "relay_id": null},
            {"name": "b", "relay_id": "id-b"},
        ]});
        assert_eq!(relay_id_of(&v, "b").as_deref(), Some("id-b"));
        assert_eq!(relay_id_of(&v, "a"), None);
        assert_eq!(relay_id_of(&v, "c"), None);
        assert_eq!(relay_id_of(&serde_json::json!({}), "b"), None);
    }
}

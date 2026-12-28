//! `sesa git setup|status` (ADR 0017): configures `credential.helper sesa` through the `git`
//! executable (so `GIT_CONFIG_GLOBAL` and friends behave as for git itself).

use std::process::Command;

use serde_json::json;
use sesa_client::proto::HelperKind;

use super::credhelper::{find_on_path, helper_name};
use super::docker_cmd::path_warning;
use super::print_json;
use crate::cli::{GitCmd, GitSetupArgs};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};

/// Value of `credential.helper` that selects sesa.
const HELPER: &str = "sesa";

/// `sesa git`.
pub fn run(ctx: &Ctx, cmd: GitCmd) -> Res<u8> {
    match cmd {
        GitCmd::Setup(a) => setup(ctx, &a, &[]),
        GitCmd::Status => status(ctx, &[]),
    }
}

// ---------------------------------------------------------------------------------------------
// git invocation

/// Git configuration file that is read or changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// `--global`
    Global,
    /// `--local`
    Local,
}

impl Scope {
    /// The `git config` option of this level.
    const fn flag(self) -> &'static str {
        match self {
            Self::Global => "--global",
            Self::Local => "--local",
        }
    }
    /// Level name for output.
    const fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Local => "local",
        }
    }
}

/// Result of a `git` call.
struct GitOut {
    /// Exit code.
    code: i32,
    /// Standard output.
    stdout: String,
    /// Standard error.
    stderr: String,
}

/// Runs `git <args>`; `env` entries are set on the child only.
fn git(args: &[&str], env: &[(&str, &str)]) -> Res<GitOut> {
    let mut c = Command::new("git");
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().map_err(|e| {
        CliError::err(format!("cannot run git: {e}")).hint("is git installed and on PATH?")
    })?;
    Ok(GitOut {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    })
}

/// CLI error from git's first stderr line.
fn git_error(o: &GitOut) -> CliError {
    let line = o.stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("git failed");
    CliError::err(format!(
        "git: {}",
        line.chars().filter(|c| !c.is_control()).take(300).collect::<String>()
    ))
}

// ---------------------------------------------------------------------------------------------
// Pure logic

/// Values of `git config --get-all` output (one per line, empty lines dropped).
pub fn parse_values(out: &str) -> Vec<String> {
    out.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect()
}

/// Entries of `git config --get-regexp` output: `key value` per line (the value may be empty).
pub fn parse_regexp(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| {
            let l = l.trim_end();
            if l.is_empty() {
                return None;
            }
            let (k, v) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            Some((k.to_owned(), v.trim().to_owned()))
        })
        .collect()
}

/// Is a configured helper value sesa (`sesa`, `!git-credential-sesa`, or a path to it)?
fn is_sesa(value: &str) -> bool {
    let v = value.trim_start_matches('!');
    v == HELPER
        || v.split_whitespace().next().is_some_and(|c| {
            let file = c.rsplit(['/', '\\']).next().unwrap_or(c);
            file.strip_suffix(".exe").unwrap_or(file) == "git-credential-sesa"
        })
}

/// What setup does with the helpers already configured.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// sesa is the only helper.
    Already,
    /// sesa is configured next to other helpers and `--force` was not given.
    AlreadyWithOthers(Vec<String>),
    /// No helper configured: add sesa.
    Add,
    /// Replace all values (`--force`).
    Replace(Vec<String>),
    /// Other helpers exist and `--force` was not given.
    Refuse(Vec<String>),
}

/// Decides what to do with the configured helpers.
pub fn plan(existing: &[String], force: bool) -> Plan {
    let others: Vec<String> = existing.iter().filter(|v| !is_sesa(v)).cloned().collect();
    let has_sesa = existing.iter().any(|v| is_sesa(v));
    match (has_sesa, others.is_empty(), force) {
        (true, true, _) => Plan::Already,
        (true, false, false) => Plan::AlreadyWithOthers(others),
        (false, true, _) => Plan::Add,
        (_, false, true) => Plan::Replace(others),
        (false, false, false) => Plan::Refuse(others),
    }
}

/// Config keys for the given hosts (`credential.https://HOST.helper`), or the generic key.
pub fn config_keys(hosts: &[String]) -> Result<Vec<String>, String> {
    if hosts.is_empty() {
        return Ok(vec!["credential.helper".into()]);
    }
    let mut keys = Vec::new();
    for h in hosts {
        let h = h.trim();
        let ok =
            !h.is_empty() && h.chars().all(|c| c.is_ascii_alphanumeric() || "-._:*[]".contains(c));
        if !ok {
            return Err(format!("invalid host `{}`", h.chars().take(80).collect::<String>()));
        }
        let k = format!("credential.https://{h}.helper");
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    Ok(keys)
}

// ---------------------------------------------------------------------------------------------
// setup

/// All values of `key` in the scope, empty if the key is not set.
fn get_all(scope: Scope, key: &str, env: &[(&str, &str)]) -> Res<Vec<String>> {
    let o = git(&["config", scope.flag(), "--get-all", key], env)?;
    match o.code {
        0 => Ok(parse_values(&o.stdout)),
        1 => Ok(Vec::new()), // key not set
        _ => Err(git_error(&o)),
    }
}

/// `sesa git setup`.
fn setup(ctx: &Ctx, a: &GitSetupArgs, env: &[(&str, &str)]) -> Res<u8> {
    let scope = if a.local { Scope::Local } else { Scope::Global };
    let keys = config_keys(&a.host).map_err(CliError::err)?;
    let r = execute_setup(scope, &keys, a.force, env)?;
    let mut warnings: Vec<String> = path_warning(HelperKind::Git).into_iter().collect();
    warnings.extend(r.warnings.iter().cloned());
    if ctx.json {
        return print_json(&json!({
            "scope": scope.name(),
            "keys": keys,
            "changed": r.changed,
            "warnings": warnings,
        }));
    }
    for l in &r.lines {
        println!("{l}");
    }
    for w in &warnings {
        eprintln!("sesa: warning: {w}");
    }
    Ok(EXIT_OK)
}

/// What a setup run did.
struct SetupResult {
    /// Whether the config was written.
    changed: bool,
    /// Messages for the user.
    lines: Vec<String>,
    /// Problems that do not stop the setup.
    warnings: Vec<String>,
}

/// Sets the helper for every key. All keys are checked before the first one is written, so a
/// refusal changes nothing.
fn execute_setup(
    scope: Scope,
    keys: &[String],
    force: bool,
    env: &[(&str, &str)],
) -> Res<SetupResult> {
    let mut plans = Vec::new();
    for k in keys {
        let existing = get_all(scope, k, env)?;
        let p = plan(&existing, force);
        if let Plan::Refuse(o) = &p {
            return Err(CliError::err(format!(
                "{k} ({}) already has the helper(s) {}; sesa is not added next to them",
                scope.name(),
                o.join(", ")
            ))
            .hint("rerun with --force to replace them with sesa"));
        }
        plans.push(p);
    }
    let mut res = SetupResult { changed: false, lines: Vec::new(), warnings: Vec::new() };
    for (k, p) in keys.iter().zip(plans) {
        let write = |mode: &str| -> Res<()> {
            let o = git(&["config", scope.flag(), mode, k, HELPER], env)?;
            if o.code == 0 { Ok(()) } else { Err(git_error(&o)) }
        };
        match p {
            Plan::Already => res.lines.push(format!("{k}: already configured")),
            Plan::AlreadyWithOthers(o) => {
                let m = format!(
                    "{k}: sesa is configured, but also {}; use --force to keep only sesa",
                    o.join(", ")
                );
                res.lines.push(m.clone());
                res.warnings.push(m);
            }
            Plan::Add => {
                write("--add")?;
                res.changed = true;
                res.lines.push(format!("{k}: set to `{HELPER}` ({})", scope.name()));
            }
            Plan::Replace(o) => {
                write("--replace-all")?;
                res.changed = true;
                res.lines.push(format!(
                    "{k}: replaced {} with `{HELPER}` ({})",
                    o.join(", "),
                    scope.name()
                ));
            }
            Plan::Refuse(_) => unreachable!("refused above"),
        }
    }
    Ok(res)
}

// ---------------------------------------------------------------------------------------------
// status

/// All `credential.*helper` entries of the scope as (key, value).
fn scope_entries(scope: Scope, env: &[(&str, &str)]) -> Res<Vec<(String, String)>> {
    let o = git(&["config", scope.flag(), "--get-regexp", r"^credential\..*helper$"], env)?;
    match o.code {
        0 => Ok(parse_regexp(&o.stdout)),
        1 => Ok(Vec::new()),
        _ => Err(git_error(&o)),
    }
}

/// `sesa git status`.
fn status(ctx: &Ctx, env: &[(&str, &str)]) -> Res<u8> {
    let in_repo = git(&["rev-parse", "--is-inside-work-tree"], env).is_ok_and(|o| o.code == 0);
    let mut scopes = vec![(Scope::Global, scope_entries(Scope::Global, env)?)];
    if in_repo {
        scopes.push((Scope::Local, scope_entries(Scope::Local, env)?));
    }
    let name = helper_name(HelperKind::Git);
    let path = find_on_path(&name);
    if ctx.json {
        let s: Vec<_> = scopes
            .iter()
            .map(|(sc, e)| {
                json!({
                    "scope": sc.name(),
                    "helpers": e.iter().map(|(k, v)| json!({"key": k, "value": v, "sesa": is_sesa(v)})).collect::<Vec<_>>(),
                })
            })
            .collect();
        return print_json(&json!({
            "scopes": s,
            "helper": {"name": name, "found": path.is_some(), "path": path.map(|p| p.display().to_string())},
        }));
    }
    for (sc, e) in &scopes {
        println!("{}:", sc.name());
        if e.is_empty() {
            println!("  (no credential helper configured)");
        }
        for (k, v) in e {
            let k: String = k.chars().filter(|c| !c.is_control()).collect();
            let v: String = v.chars().filter(|c| !c.is_control()).collect();
            println!("  {k} = {v}{}", if is_sesa(&v) { "  (sesa)" } else { "" });
        }
    }
    match path {
        Some(p) => println!("{name}: {}", p.display()),
        None => println!("{name}: not found on PATH"),
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parses_config_output() {
        assert_eq!(
            parse_values("store\n\ncache --timeout 60\n"),
            v(&["store", "cache --timeout 60"])
        );
        let r = parse_regexp(
            "credential.helper store\ncredential.https://github.com.helper sesa\ncredential.helper\n",
        );
        assert_eq!(
            r,
            vec![
                ("credential.helper".into(), "store".into()),
                ("credential.https://github.com.helper".into(), "sesa".into()),
                ("credential.helper".into(), String::new()),
            ]
        );
    }

    #[test]
    fn recognises_sesa() {
        assert!(is_sesa("sesa"));
        assert!(is_sesa("!/home/u/bin/git-credential-sesa get"));
        assert!(!is_sesa("store"));
        assert!(!is_sesa("osxkeychain"));
    }

    #[test]
    fn plans() {
        assert_eq!(plan(&[], false), Plan::Add);
        assert_eq!(plan(&v(&["sesa"]), false), Plan::Already);
        assert_eq!(plan(&v(&["store"]), false), Plan::Refuse(v(&["store"])));
        assert_eq!(plan(&v(&["store"]), true), Plan::Replace(v(&["store"])));
        assert_eq!(plan(&v(&["cache", "sesa"]), false), Plan::AlreadyWithOthers(v(&["cache"])));
        assert_eq!(plan(&v(&["cache", "sesa"]), true), Plan::Replace(v(&["cache"])));
    }

    #[test]
    fn keys() {
        assert_eq!(config_keys(&[]).unwrap(), v(&["credential.helper"]));
        assert_eq!(
            config_keys(&v(&["github.com", "*.example.org:8443"])).unwrap(),
            v(&[
                "credential.https://github.com.helper",
                "credential.https://*.example.org:8443.helper"
            ])
        );
        assert!(config_keys(&v(&["a b"])).is_err());
        assert!(config_keys(&v(&["a/b"])).is_err());
    }

    fn have_git() -> bool {
        Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success())
    }

    #[test]
    fn setup_against_temp_global_config() {
        if !have_git() {
            eprintln!("git not available, skipping");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("gitconfig");
        std::fs::write(&cfg, "").unwrap();
        let cfg_s = cfg.to_str().unwrap();
        let env = [("GIT_CONFIG_GLOBAL", cfg_s), ("GIT_CONFIG_NOSYSTEM", "1")];
        let keys = config_keys(&[]).unwrap();

        let r = execute_setup(Scope::Global, &keys, false, &env).unwrap();
        assert!(r.changed);
        assert_eq!(get_all(Scope::Global, "credential.helper", &env).unwrap(), v(&["sesa"]));
        let r = execute_setup(Scope::Global, &keys, false, &env).unwrap();
        assert!(!r.changed);

        // a plaintext store helper is refused without --force
        std::fs::write(&cfg, "[credential]\n\thelper = store\n").unwrap();
        let e = execute_setup(Scope::Global, &keys, false, &env).err().unwrap();
        assert!(e.msg.contains("store"), "{}", e.msg);
        assert_eq!(get_all(Scope::Global, "credential.helper", &env).unwrap(), v(&["store"]));
        let r = execute_setup(Scope::Global, &keys, true, &env).unwrap();
        assert!(r.changed);
        assert_eq!(get_all(Scope::Global, "credential.helper", &env).unwrap(), v(&["sesa"]));

        // per-host key
        let hk = config_keys(&v(&["github.com"])).unwrap();
        execute_setup(Scope::Global, &hk, false, &env).unwrap();
        let text = std::fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("https://github.com"), "{text}");
        assert_eq!(
            get_all(Scope::Global, "credential.https://github.com.helper", &env).unwrap(),
            v(&["sesa"])
        );
        let entries = scope_entries(Scope::Global, &env).unwrap();
        assert_eq!(entries.len(), 2);
    }
}

//! `sesa docker setup|status|import` (ADR 0017): registers `docker-credential-sesa` in docker's
//! (or podman's) configuration and moves plaintext `auths` entries into the inbox.
//!
//! The logic on `serde_json::Value` is pure (`apply_setup`, `summarize`, `plan_import`); file
//! handling is separate. Values of `auths` are never printed.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use secrecy::SecretString;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sesa_client::proto::{ClientKind, ErrorCode, HelperKind, HelperOp, HelperOutcome, Response};
use sesa_client::{Client, Error, HelperParams};
use sesa_core::credential::{DOCKER_HUB_HOST, TOKEN_USERNAME, normalize_server};

use super::credhelper::{find_on_path, helper_name};
use super::print_json;
use crate::cli::{DockerCmd, DockerImportArgs, DockerSetupArgs};
use crate::ctx::{CliError, Ctx, EXIT_ERROR, EXIT_OK, Res, write_private};

/// Helper name docker resolves to `docker-credential-sesa`.
const HELPER: &str = "sesa";
/// Key docker uses for Docker Hub.
const DOCKER_HUB_KEY: &str = "https://index.docker.io/v1/";

/// `sesa docker`.
pub async fn run(ctx: &Ctx, cmd: DockerCmd) -> Res<u8> {
    match cmd {
        DockerCmd::Setup(a) => setup(ctx, a),
        DockerCmd::Status { config_dir } => status(ctx, config_dir.as_deref()),
        DockerCmd::Import(a) => import(ctx, a).await,
    }
}

// ---------------------------------------------------------------------------------------------
// Locations and files

/// Environment variable `k`, `None` if unset, empty or not Unicode.
fn env_nonempty(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

/// Docker's `config.json`, or podman's `auth.json`.
pub fn config_path(
    config_dir: Option<&Path>,
    podman: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Res<PathBuf> {
    let home = || {
        crate::ctx::home_dir_from(env).ok_or_else(|| {
            CliError::err(if cfg!(windows) {
                "cannot determine the home directory (USERPROFILE is not set)"
            } else {
                "cannot determine the home directory ($HOME is not set)"
            })
        })
    };
    if podman {
        let base = match env("XDG_CONFIG_HOME") {
            Some(x) => PathBuf::from(x),
            None => home()?.join(".config"),
        };
        return Ok(base.join("containers").join("auth.json"));
    }
    let dir = match config_dir {
        Some(d) => d.to_owned(),
        None => match env("DOCKER_CONFIG") {
            Some(d) => PathBuf::from(d),
            None => home()?.join(".docker"),
        },
    };
    Ok(dir.join("config.json"))
}

/// Docker or podman config file for this environment.
fn real_config_path(config_dir: Option<&Path>, podman: bool) -> Res<PathBuf> {
    config_path(config_dir, podman, &env_nonempty)
}

/// Reads a config file: `None` when it does not exist, `{}` when it is empty.
fn read_config(path: &Path) -> Res<Option<Value>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::err(format!("cannot read {}: {e}", path.display())));
        }
    };
    if text.trim().is_empty() {
        return Ok(Some(json!({})));
    }
    serde_json::from_str(&text).map(Some).map_err(|e| {
        CliError::err(format!("{} is not valid JSON: {e}", path.display()))
            .hint("fix or move the file; sesa does not touch it")
    })
}

/// Writes `value` atomically (mode 0600). An existing file is copied to `<file>.bak` (0600,
/// replacing an older backup) first. Returns the backup path.
fn write_config(path: &Path, value: &Value) -> Res<Option<PathBuf>> {
    let mut backup = None;
    if path.exists() {
        let old = std::fs::read(path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))?;
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".bak");
        let bak = path.with_file_name(name);
        write_private(&bak, &old)
            .map_err(|e| CliError::err(format!("cannot write {}: {e}", bak.display())))?;
        backup = Some(bak);
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    write_private(path, text.as_bytes())
        .map_err(|e| CliError::err(format!("cannot write {}: {e}", path.display())))?;
    Ok(backup)
}

/// Warning when the helper executable is not on PATH.
pub(super) fn path_warning(kind: HelperKind) -> Option<String> {
    let name = helper_name(kind);
    if find_on_path(&name).is_some() {
        return None;
    }
    Some(format!(
        "`{name}` was not found on PATH: {} resolves it from PATH only, also in non-interactive \
         shells, so ~/bin must be on PATH there; `scripts/install.sh` creates the link",
        kind.as_str()
    ))
}

/// One line without control characters.
fn one_line(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(300).collect()
}

// ---------------------------------------------------------------------------------------------
// setup

/// Options of `sesa docker setup`.
#[derive(Debug, Clone, Default)]
pub struct SetupOpts {
    /// Registries that get a `credHelpers` entry.
    pub registries: Vec<String>,
    /// Set sesa as `credsStore` for all registries.
    pub all: bool,
    /// Replace other helpers.
    pub force: bool,
}

/// One helper entry and what happens to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Action {
    /// `credsStore` or `credHelpers[<key>]`.
    pub target: String,
    /// `added`, `replaced` or `unchanged`.
    pub change: &'static str,
    /// Helper configured before.
    pub previous: Option<String>,
}

/// Why the config cannot be changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    /// Neither a registry nor `all` given.
    NoTarget,
    /// Not a usable registry name.
    BadRegistry(String),
    /// The config file has an unexpected shape.
    Invalid(String),
    /// Another helper is configured and `force` is off.
    Foreign {
        /// The entry that is already set.
        target: String,
        /// Helper it names.
        existing: String,
    },
}

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTarget => f.write_str("give at least one --registry or --all"),
            Self::BadRegistry(r) => write!(f, "invalid registry `{r}`"),
            Self::Invalid(m) => f.write_str(m),
            Self::Foreign { target, existing } => write!(
                f,
                "{target} already uses the helper `{existing}`; use --force to replace it"
            ),
        }
    }
}

/// The key docker uses for a registry.
fn registry_key(input: &str) -> Result<String, SetupError> {
    let n = normalize_server(input).map_err(|_| SetupError::BadRegistry(one_line(input)))?;
    Ok(if n == DOCKER_HUB_HOST { DOCKER_HUB_KEY.to_owned() } else { n })
}

/// Sets one helper entry, refusing to replace another helper without `force`.
fn set_helper(
    map: &mut Map<String, Value>,
    key: &str,
    target: String,
    force: bool,
) -> Result<Action, SetupError> {
    let previous = match map.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => Some("<non-string value>".to_owned()),
    };
    let change = match previous.as_deref() {
        Some(HELPER) => "unchanged",
        Some(other) => {
            if !force {
                return Err(SetupError::Foreign { target, existing: one_line(other) });
            }
            "replaced"
        }
        None => "added",
    };
    if change != "unchanged" {
        map.insert(key.to_owned(), Value::String(HELPER.into()));
    }
    Ok(Action { target, change, previous: previous.filter(|p| p != HELPER) })
}

/// Applies the setup to a parsed config; every other key keeps its value and position.
pub fn apply_setup(mut root: Value, opts: &SetupOpts) -> Result<(Value, Vec<Action>), SetupError> {
    if !opts.all && opts.registries.is_empty() {
        return Err(SetupError::NoTarget);
    }
    let mut keys = Vec::new();
    for r in &opts.registries {
        let k = registry_key(r)?;
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let obj = root
        .as_object_mut()
        .ok_or_else(|| SetupError::Invalid("the top-level JSON value is not an object".into()))?;
    let mut actions = Vec::new();
    if opts.all {
        actions.push(set_helper(obj, "credsStore", "credsStore".into(), opts.force)?);
    }
    if !keys.is_empty() {
        let helpers = obj.entry("credHelpers").or_insert_with(|| Value::Object(Map::new()));
        let helpers = helpers
            .as_object_mut()
            .ok_or_else(|| SetupError::Invalid("`credHelpers` is not an object".into()))?;
        for k in keys {
            actions.push(set_helper(helpers, &k, format!("credHelpers[{k}]"), opts.force)?);
        }
    }
    Ok((root, actions))
}

/// Result of a setup run.
#[derive(Debug, Serialize)]
pub struct SetupReport {
    /// Config file path.
    pub file: String,
    /// Whether any entry changes.
    pub changed: bool,
    /// Nothing was written.
    pub dry_run: bool,
    /// Path of the backup copy.
    pub backup: Option<String>,
    /// Per-entry results.
    pub actions: Vec<Action>,
    /// Notes for the user, such as a helper missing on `PATH`.
    pub warnings: Vec<String>,
}

/// Reads, applies and (unless `dry_run` or nothing changes) writes the config file.
pub fn execute_setup(path: &Path, opts: &SetupOpts, dry_run: bool) -> Res<SetupReport> {
    let root = read_config(path)?.unwrap_or_else(|| json!({}));
    let (new, actions) =
        apply_setup(root, opts).map_err(|e| CliError::err(format!("{}: {e}", path.display())))?;
    let changed = actions.iter().any(|a| a.change != "unchanged");
    let mut backup = None;
    if changed && !dry_run {
        backup = write_config(path, &new)?.map(|b| b.display().to_string());
    }
    Ok(SetupReport {
        file: path.display().to_string(),
        changed,
        dry_run,
        backup,
        actions,
        warnings: path_warning(HelperKind::Docker).into_iter().collect(),
    })
}

/// `sesa docker setup`.
fn setup(ctx: &Ctx, a: DockerSetupArgs) -> Res<u8> {
    let path = real_config_path(a.config_dir.as_deref(), a.podman)?;
    let opts = SetupOpts { registries: a.registry, all: a.all, force: a.force };
    let r = execute_setup(&path, &opts, a.dry_run).map_err(|e| {
        if e.msg.contains("--force") {
            e.hint("the existing helper is kept; rerun with --force to replace it")
        } else {
            e
        }
    })?;
    if ctx.json {
        return print_json(&r);
    }
    print!("{}", render_setup(&r));
    for w in &r.warnings {
        eprintln!("sesa: warning: {w}");
    }
    Ok(EXIT_OK)
}

/// Text output of a setup run.
fn render_setup(r: &SetupReport) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let _ = writeln!(o, "file: {}", r.file);
    for a in &r.actions {
        let _ = match (a.change, &a.previous) {
            ("unchanged", _) => writeln!(o, "  {}: already configured", a.target),
            ("replaced", Some(p)) => {
                writeln!(o, "  {}: replace `{}` with `{HELPER}`", a.target, one_line(p))
            }
            _ => writeln!(o, "  {}: set `{HELPER}`", a.target),
        };
    }
    if !r.changed {
        o.push_str("nothing to change\n");
    } else if r.dry_run {
        o.push_str("dry run: nothing written\n");
    } else {
        o.push_str("written");
        if let Some(b) = &r.backup {
            let _ = write!(o, " (previous file saved as {b})");
        }
        o.push('\n');
    }
    o
}

// ---------------------------------------------------------------------------------------------
// status

/// Helper configuration of a Docker config file, without any credential values.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FileSummary {
    /// Global `credsStore`.
    pub creds_store: Option<String>,
    /// `registry -> helper`.
    pub cred_helpers: Vec<(String, String)>,
    /// Registries whose helper is sesa.
    pub sesa_helpers: Vec<String>,
    /// Number of `auths` entries with an `auth` or `identitytoken` (values are never read out).
    pub plaintext_auths: usize,
}

/// Non-empty string member of a JSON object.
fn nonempty_str<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Collects the helper configuration; never reads credential values.
pub fn summarize(root: &Value) -> FileSummary {
    let creds_store = nonempty_str(root, "credsStore").map(str::to_owned);
    let cred_helpers: Vec<(String, String)> =
        root.get("credHelpers").and_then(Value::as_object).map_or_default(|m| {
            m.iter().filter_map(|(k, v)| v.as_str().map(|h| (k.clone(), h.to_owned()))).collect()
        });
    let sesa_helpers =
        cred_helpers.iter().filter(|(_, h)| h == HELPER).map(|(k, _)| k.clone()).collect();
    let plaintext_auths = root.get("auths").and_then(Value::as_object).map_or(0, |m| {
        m.values()
            .filter(|e| {
                nonempty_str(e, "auth").is_some() || nonempty_str(e, "identitytoken").is_some()
            })
            .count()
    });
    FileSummary { creds_store, cred_helpers, sesa_helpers, plaintext_auths }
}

/// Name and `PATH` location of a helper binary as JSON.
fn helper_path_json(kind: HelperKind) -> Value {
    let p = find_on_path(&helper_name(kind));
    json!({"name": helper_name(kind), "found": p.is_some(), "path": p.map(|p| p.display().to_string())})
}

/// Text status of one config file.
fn render_file(kind: &str, path: &Path, s: Option<&FileSummary>) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let _ = writeln!(o, "{kind}: {}", path.display());
    let Some(s) = s else {
        o.push_str("  (file does not exist)\n");
        return o;
    };
    let _ =
        writeln!(o, "  credsStore:   {}", s.creds_store.as_deref().map_or("-".into(), one_line));
    if s.cred_helpers.is_empty() {
        o.push_str("  credHelpers:  -\n");
    }
    for (k, h) in &s.cred_helpers {
        let _ = writeln!(
            o,
            "  credHelpers:  {} -> {}{}",
            one_line(k),
            one_line(h),
            if h == HELPER { " (sesa)" } else { "" }
        );
    }
    let _ = writeln!(o, "  plaintext auths: {}", s.plaintext_auths);
    if s.plaintext_auths > 0 {
        o.push_str("  (move them with `sesa docker import`)\n");
    }
    o
}

/// `sesa docker status`.
fn status(ctx: &Ctx, config_dir: Option<&Path>) -> Res<u8> {
    let mut files: Vec<(&str, PathBuf, Option<FileSummary>)> = Vec::new();
    let dpath = real_config_path(config_dir, false)?;
    let dsum = read_config(&dpath)?.map(|v| summarize(&v));
    files.push(("docker", dpath, dsum));
    if let Ok(ppath) = real_config_path(None, true)
        && ppath.exists()
    {
        let sum = read_config(&ppath)?.map(|v| summarize(&v));
        files.push(("podman", ppath, sum));
    }
    if ctx.json {
        let list: Vec<Value> = files
            .iter()
            .map(|(k, p, s)| {
                json!({"kind": k, "file": p.display().to_string(), "exists": s.is_some(), "config": s})
            })
            .collect();
        return print_json(&json!({
            "files": list,
            "helpers": {
                "docker": helper_path_json(HelperKind::Docker),
                "git": helper_path_json(HelperKind::Git),
            }
        }));
    }
    for (k, p, s) in &files {
        print!("{}", render_file(k, p, s.as_ref()));
    }
    for kind in [HelperKind::Docker, HelperKind::Git] {
        let name = helper_name(kind);
        match find_on_path(&name) {
            Some(p) => println!("{name}: {}", p.display()),
            None => println!("{name}: not found on PATH"),
        }
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------------------------
// import

/// What `sesa docker import` does with one `auths` entry.
#[derive(Debug)]
pub enum Planned {
    /// Move the credential into the store.
    Import {
        /// Registry host.
        server: String,
        /// Account name.
        username: String,
        /// Password or token.
        secret: SecretString,
    },
    /// No credentials in the entry (e.g. only `email`).
    Skip {
        /// Registry host.
        server: String,
    },
    /// `auth` cannot be decoded.
    Invalid {
        /// Registry host.
        server: String,
    },
}

impl Planned {
    /// Registry of the entry.
    fn server(&self) -> &str {
        match self {
            Self::Import { server, .. } | Self::Skip { server } | Self::Invalid { server } => {
                server
            }
        }
    }
}

/// `user:password` (split on the first colon) from a base64 `auth` value.
fn decode_auth(auth: &str) -> Option<(String, SecretString)> {
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
    ];
    let bytes = engines.iter().find_map(|e| e.decode(auth.trim()).ok())?;
    let text = String::from_utf8(bytes).ok()?;
    let (user, pass) = text.split_once(':')?;
    if pass.is_empty() {
        return None;
    }
    Some((user.to_owned(), SecretString::from(pass.to_owned())))
}

/// What `docker import` would do for every `auths` entry.
pub fn plan_import(root: &Value) -> Vec<Planned> {
    let Some(auths) = root.get("auths").and_then(Value::as_object) else {
        return Vec::new();
    };
    auths
        .iter()
        .map(|(server, e)| {
            let server = server.clone();
            if let Some(tok) = nonempty_str(e, "identitytoken") {
                return Planned::Import {
                    server,
                    username: TOKEN_USERNAME.to_owned(),
                    secret: SecretString::from(tok.to_owned()),
                };
            }
            match nonempty_str(e, "auth") {
                None => Planned::Skip { server },
                Some(a) => match decode_auth(a) {
                    Some((username, secret)) => Planned::Import { server, username, secret },
                    None => Planned::Invalid { server },
                },
            }
        })
        .collect()
}

/// Outcome of one imported entry.
#[derive(Debug, Serialize)]
struct ImportResult {
    /// Registry host.
    server: String,
    /// What happened to the entry.
    result: String,
}

/// Text output of an import.
fn render_import(results: &[ImportResult]) -> String {
    let mut o = String::new();
    for r in results {
        let _ = writeln!(o, "{}: {}", one_line(&r.server), r.result);
    }
    if results.is_empty() {
        o.push_str("no auths entries\n");
    }
    o
}

/// `sesa docker import`.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
async fn import(ctx: &Ctx, a: DockerImportArgs) -> Res<u8> {
    let path = real_config_path(a.config_dir.as_deref(), false)?;
    let Some(mut root) = read_config(&path)? else {
        return Err(CliError::err(format!("{} does not exist", path.display())));
    };
    let plan = plan_import(&root);
    let mut results: Vec<ImportResult> = Vec::new();
    let mut imported: Vec<String> = Vec::new();
    let mut failed = false;
    let mut fatal: Option<CliError> = None;

    if a.dry_run {
        for p in &plan {
            let result = match p {
                Planned::Import { .. } => "would import",
                Planned::Skip { .. } => "skipped (no credentials)",
                Planned::Invalid { .. } => "failed: auth value is not valid base64 user:password",
            };
            results.push(ImportResult { server: p.server().to_owned(), result: result.into() });
        }
    } else {
        let client = if plan.iter().any(|p| matches!(p, Planned::Import { .. })) {
            ctx.ensure_daemon().await;
            let c = Client::connect_helper(&ctx.paths.socket, HelperKind::Docker, ClientKind::Cli)
                .await?;
            ctx.warn_version(&c);
            Some(c)
        } else {
            None
        };
        for p in plan {
            let server = p.server().to_owned();
            let result = match (p, &client) {
                (Planned::Skip { .. }, _) => "skipped (no credentials)".to_owned(),
                (Planned::Invalid { .. }, _) => {
                    failed = true;
                    "failed: auth value is not valid base64 user:password".to_owned()
                }
                (Planned::Import { username, secret, .. }, Some(c)) => {
                    let params = HelperParams {
                        helper: HelperKind::Docker,
                        op: HelperOp::Store,
                        target: server.clone(),
                        protocol: None,
                        path: None,
                        username: Some(username),
                        secret: Some(secret),
                        import: true,
                    };
                    match c.helper_credential(params).await {
                        Ok(Response::Helper { outcome: HelperOutcome::Stored, .. }) => {
                            imported.push(server.clone());
                            "imported".into()
                        }
                        Ok(Response::Helper { outcome: HelperOutcome::Unchanged, .. }) => {
                            imported.push(server.clone());
                            "already in inbox".into()
                        }
                        Ok(Response::AccessDenied { reason }) => {
                            failed = true;
                            format!("failed: {}", one_line(&reason))
                        }
                        Ok(_) => {
                            failed = true;
                            "failed: unexpected answer from the daemon".into()
                        }
                        Err(Error::Server { code, message }) if code != ErrorCode::Locked => {
                            failed = true;
                            format!("failed: {}", one_line(&message))
                        }
                        Err(e) => {
                            fatal = Some(CliError::from(e));
                            break;
                        }
                    }
                }
                (Planned::Import { .. }, None) => unreachable!("client exists for imports"),
            };
            results.push(ImportResult { server, result });
        }
        if !imported.is_empty() {
            if let Some(auths) = root.get_mut("auths").and_then(Value::as_object_mut) {
                for s in &imported {
                    auths.shift_remove(s);
                }
            }
            write_config(&path, &root)?;
        }
    }

    if ctx.json {
        print_json(&results)?;
    } else {
        print!("{}", render_import(&results));
        if !imported.is_empty() {
            println!(
                "removed {} entr{} from {} (previous file: {}.bak)",
                imported.len(),
                if imported.len() == 1 { "y" } else { "ies" },
                path.display(),
                path.display()
            );
        }
    }
    if let Some(e) = fatal {
        return Err(e);
    }
    Ok(if failed { EXIT_ERROR } else { EXIT_OK })
}

// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn opts(regs: &[&str], all: bool, force: bool) -> SetupOpts {
        SetupOpts { registries: regs.iter().map(|s| (*s).to_owned()).collect(), all, force }
    }

    fn sample() -> Value {
        json!({
            "auths": {"ghcr.io": {"auth": "dXNlcjpwYXNz"}},
            "HttpHeaders": {"User-Agent": "x"},
            "currentContext": "default"
        })
    }

    #[test]
    fn preserves_keys_and_order_and_adds_helpers() {
        let (v, a) =
            apply_setup(sample(), &opts(&["ghcr.io", "docker.io", "GHCR.io"], false, false))
                .unwrap();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["auths", "HttpHeaders", "currentContext", "credHelpers"]);
        assert_eq!(v["auths"], sample()["auths"]);
        assert_eq!(v["credHelpers"]["ghcr.io"], "sesa");
        assert_eq!(v["credHelpers"]["https://index.docker.io/v1/"], "sesa");
        assert_eq!(a.len(), 2);
        assert!(a.iter().all(|x| x.change == "added"));
    }

    #[test]
    fn all_sets_creds_store() {
        let (v, a) = apply_setup(sample(), &opts(&[], true, false)).unwrap();
        assert_eq!(v["credsStore"], "sesa");
        assert!(v.get("credHelpers").is_none());
        assert_eq!(a[0].target, "credsStore");
    }

    #[test]
    fn no_target_is_an_error() {
        assert_eq!(
            apply_setup(sample(), &opts(&[], false, false)).unwrap_err(),
            SetupError::NoTarget
        );
    }

    #[test]
    fn refuses_foreign_helper_without_force() {
        let root = json!({"credsStore": "desktop", "credHelpers": {"ghcr.io": "pass"}});
        let e = apply_setup(root.clone(), &opts(&[], true, false)).unwrap_err();
        assert!(e.to_string().contains("desktop"), "{e}");
        let e = apply_setup(root.clone(), &opts(&["ghcr.io"], false, false)).unwrap_err();
        assert!(e.to_string().contains("pass"), "{e}");
        let (v, a) = apply_setup(root.clone(), &opts(&["ghcr.io"], true, true)).unwrap();
        assert_eq!(v["credsStore"], "sesa");
        assert_eq!(v["credHelpers"]["ghcr.io"], "sesa");
        assert!(a.iter().all(|x| x.change == "replaced"));
        assert_eq!(a[1].previous.as_deref(), Some("pass"));
    }

    #[test]
    fn idempotent() {
        let (v, _) = apply_setup(sample(), &opts(&["ghcr.io"], true, false)).unwrap();
        let (v2, a) = apply_setup(v.clone(), &opts(&["ghcr.io"], true, false)).unwrap();
        assert_eq!(v, v2);
        assert!(a.iter().all(|x| x.change == "unchanged"));
    }

    #[test]
    fn rejects_bad_shapes() {
        assert!(apply_setup(json!([]), &opts(&["a.io"], false, false)).is_err());
        assert!(apply_setup(json!({"credHelpers": 1}), &opts(&["a.io"], false, false)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn execute_creates_file_backup_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new/.docker/config.json");
        let o = opts(&["ghcr.io"], false, false);
        // dry run writes nothing
        let r = execute_setup(&path, &o, true).unwrap();
        assert!(r.changed && r.dry_run);
        assert!(!path.exists());
        // creates file and dirs
        let r = execute_setup(&path, &o, false).unwrap();
        assert!(r.changed && r.backup.is_none());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        // second run: unchanged, no backup
        let r = execute_setup(&path, &o, false).unwrap();
        assert!(!r.changed && r.backup.is_none());
        // change an existing file: backup holds the old content
        let old = std::fs::read_to_string(&path).unwrap();
        let r = execute_setup(&path, &opts(&["quay.io"], false, false), false).unwrap();
        let bak = PathBuf::from(r.backup.unwrap());
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), old);
        assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o600);
        // no temp files left
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"config.json".into()) && names.contains(&"config.json.bak".into()));
    }

    #[cfg(unix)]
    #[test]
    fn paths() {
        let env = |m: &'static [(&'static str, &'static str)]| {
            move |k: &str| m.iter().find(|(a, _)| *a == k).map(|(_, v)| (*v).to_owned())
        };
        let e = env(&[("HOME", "/h")]);
        assert_eq!(config_path(None, false, &e).unwrap(), PathBuf::from("/h/.docker/config.json"));
        assert_eq!(
            config_path(None, true, &e).unwrap(),
            PathBuf::from("/h/.config/containers/auth.json")
        );
        let e = env(&[("HOME", "/h"), ("DOCKER_CONFIG", "/d"), ("XDG_CONFIG_HOME", "/x")]);
        assert_eq!(config_path(None, false, &e).unwrap(), PathBuf::from("/d/config.json"));
        assert_eq!(
            config_path(Some(Path::new("/c")), false, &e).unwrap(),
            PathBuf::from("/c/config.json")
        );
        assert_eq!(config_path(None, true, &e).unwrap(), PathBuf::from("/x/containers/auth.json"));
    }

    #[test]
    fn status_counts_without_leaking() {
        let root = json!({
            "auths": {
                "a.io": {"auth": "c2VjcmV0dXNlcjpzZWNyZXRwdw=="},
                "b.io": {"identitytoken": "tok-SECRET-123"},
                "c.io": {"email": "x@example.org"},
                "d.io": {"auth": ""}
            },
            "credsStore": "sesa",
            "credHelpers": {"ghcr.io": "sesa", "quay.io": "pass"}
        });
        let s = summarize(&root);
        assert_eq!(s.plaintext_auths, 2);
        assert_eq!(s.sesa_helpers, ["ghcr.io"]);
        let text = render_file("docker", Path::new("/x/config.json"), Some(&s));
        let js = serde_json::to_string(&s).unwrap();
        for out in [&text, &js] {
            assert!(!out.contains("c2VjcmV0"), "{out}");
            assert!(!out.contains("SECRET"), "{out}");
        }
        assert!(text.contains("plaintext auths: 2"));
    }

    #[test]
    fn import_plan() {
        let root = json!({"auths": {
            "a.io": {"auth": "dXNlcjpwYXNz"},
            "b.io": {"identitytoken": "tok"},
            "c.io": {"email": "x@example.org"},
            "d.io": {"auth": "dXNlcjpwYTpzcw=="},
            "e.io": {"auth": "!!!"}
        }});
        let p = plan_import(&root);
        match &p[0] {
            Planned::Import { username, secret, .. } => {
                assert_eq!(username, "user");
                assert_eq!(secret.expose_secret(), "pass");
            }
            o => panic!("{o:?}"),
        }
        match &p[1] {
            Planned::Import { username, secret, .. } => {
                assert_eq!(username, "<token>");
                assert_eq!(secret.expose_secret(), "tok");
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(p[2], Planned::Skip { .. }));
        match &p[3] {
            Planned::Import { username, secret, .. } => {
                assert_eq!(username, "user");
                assert_eq!(secret.expose_secret(), "pa:ss");
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(p[4], Planned::Invalid { .. }));
        assert!(plan_import(&json!({})).is_empty());
    }
}

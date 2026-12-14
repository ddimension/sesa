//! Settings transfer between hosts: `sesa export`, `sesa import` and the GUI Settings page
//! (ADR 0034).
//!
//! An export holds the settings of `config.toml` only: the `[[instance]]` servers, the
//! `[[account]]` entries (no login data: id, server, e-mail and unlock choices) and every
//! setting that the schema of `sesa_core::config_schema` describes and the file sets. Agents,
//! grants, pairings, tokens, relay keys, keyring entries, device ids, passwords, the state
//! database and the audit log are not part of it and cannot get into it: the export is built
//! from the parsed configuration and the schema, never from the raw file.
//!
//! Settings that are bound to the machine (`SettingSchema::host_specific`: paths, sockets, the
//! relay section) are left out unless asked for.
//!
//! Import is a merge with a preview: [`plan_import`] computes what would change and the
//! validated resulting file without touching anything; [`commit`] writes it (backup first,
//! atomic write that keeps the file mode). Weakening of guarded settings is not decided here:
//! the daemon holds such a change until an approver confirms it (ADR 0024), like for
//! `sesa config set`.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sesa_core::config::{AccountConfig, Config, InstanceConfig};
use sesa_core::config_schema as schema;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use crate::config_edit::{ConfigFile, FieldError, SettingChange, predict_held, set_key};
use crate::error::{Error, Result as Res};
use crate::fsutil::{write_keep_mode, write_private};

/// Format version of the export file (`[sesa_export] format`).
pub const FORMAT: u32 = 1;

/// Keys that may appear in `[sesa_export]`.
const META_KEYS: &[&str] = &[
    "format",
    "sesa_version",
    "exported_at",
    "host",
    "host_specific",
];
const INSTANCE_KEYS: &[&str] = &["id", "url", "sso"];
const ACCOUNT_KEYS: &[&str] = &[
    "id",
    "instance",
    "email",
    "auth",
    "default",
    "unlock",
    "quick_unlock",
];

// --- export -------------------------------------------------------------------------------------

/// What `sesa export` leaves in or out.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    /// Also export host-specific settings (paths, sockets, the relay section).
    pub include_host_specific: bool,
}

/// The settings of one host, ready to be written as TOML or JSON.
#[derive(Debug, Clone, Serialize)]
pub struct ExportData {
    pub format: u32,
    pub sesa_version: String,
    pub exported_at: DateTime<Utc>,
    /// Name of the host the settings come from.
    pub host: String,
    /// Host-specific settings are included.
    pub host_specific: bool,
    pub servers: Vec<InstanceConfig>,
    pub accounts: Vec<AccountConfig>,
    /// Settings the file sets explicitly, by `config.toml` path, in schema order.
    pub settings: Map<String, Value>,
}

/// Host name for the export header.
pub fn local_host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".to_owned())
}

/// A value without the `null` members of its objects (the editors report unset optional table
/// columns as `null`).
fn strip_nulls(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .filter(|(_, x)| !x.is_null())
                .map(|(k, x)| (k.clone(), strip_nulls(x)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(strip_nulls).collect()),
        x => x.clone(),
    }
}

/// Collects the exportable settings of a config file. The file must be valid.
pub fn export_data(
    cf: &ConfigFile,
    opts: ExportOptions,
    sesa_version: &str,
    now: DateTime<Utc>,
    host: &str,
) -> Res<ExportData> {
    let cfg = cf.config()?;
    let snap = cf.get_settings();
    let mut settings = Map::new();
    for spec in schema::schema().settings {
        if spec.host_specific && !opts.include_host_specific {
            continue;
        }
        if snap.set.contains(&spec.key) {
            let v = snap.values.get(&spec.key).map_or(Value::Null, strip_nulls);
            if !v.is_null() {
                settings.insert(spec.key, v);
            }
        }
    }
    Ok(ExportData {
        format: FORMAT,
        sesa_version: sesa_version.to_owned(),
        exported_at: now,
        host: host.to_owned(),
        host_specific: opts.include_host_specific,
        servers: cfg.instances,
        accounts: cfg.accounts,
        settings,
    })
}

impl ExportData {
    /// The export as a TOML document with a header comment.
    pub fn to_toml(&self) -> Res<String> {
        let mut doc = DocumentMut::new();
        let mut meta = Table::new();
        meta["format"] = value(i64::from(self.format));
        meta["sesa_version"] = value(self.sesa_version.as_str());
        meta["exported_at"] = value(self.exported_at.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        meta["host"] = value(self.host.as_str());
        meta["host_specific"] = value(self.host_specific);
        doc["sesa_export"] = Item::Table(meta);
        if !self.servers.is_empty() {
            let mut aot = ArrayOfTables::new();
            for i in &self.servers {
                aot.push(entry(i, &["sso"])?);
            }
            doc["instance"] = Item::ArrayOfTables(aot);
        }
        if !self.accounts.is_empty() {
            let mut aot = ArrayOfTables::new();
            for a in &self.accounts {
                aot.push(entry(a, &["default"])?);
            }
            doc["account"] = Item::ArrayOfTables(aot);
        }
        for (key, v) in &self.settings {
            let spec = schema::setting(key)
                .ok_or_else(|| Error::Config(format!("unknown setting `{key}`")))?;
            set_key(&mut doc, &spec, Some(v)).map_err(Error::Config)?;
        }
        Ok(format!(
            "# sesa settings export (format {})\n# sesa version: {}\n# exported:     {}\n# source host:  {}\n#\n# Settings only: servers, accounts without login data, and the settings of config.toml.\n# No agents, grants, tokens, keys or passwords. Import with `sesa import <file>`.\n\n{}",
            self.format,
            self.sesa_version,
            self.exported_at.format("%Y-%m-%dT%H:%M:%SZ"),
            self.host.replace(['\n', '\r'], " "),
            doc
        ))
    }
}

fn entry<T: Serialize>(v: &T, drop_false: &[&str]) -> Res<Table> {
    let text = toml::to_string(v).map_err(|e| Error::Config(e.to_string()))?;
    let doc = text
        .parse::<DocumentMut>()
        .map_err(|e| Error::Config(e.to_string()))?;
    let mut t = doc.as_table().clone();
    for k in drop_false {
        if t.get(k).and_then(Item::as_bool) == Some(false) {
            t.remove(k);
        }
    }
    Ok(t)
}

// --- parsing an export ----------------------------------------------------------------------------

/// A parsed export file.
#[derive(Debug, Clone)]
pub struct ImportFile {
    pub format: u32,
    pub sesa_version: Option<String>,
    pub host: Option<String>,
    pub servers: Vec<InstanceConfig>,
    pub accounts: Vec<AccountConfig>,
    /// Validated settings in schema order.
    pub settings: Vec<(String, Value)>,
    /// Keys of the file that this version does not know (reported; `--ignore-unknown` skips).
    pub unknown: Vec<String>,
}

fn json_of(v: &toml::Value) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Parses and checks an export file. Refuses a missing or unknown format version and values
/// that the settings schema rejects; unknown keys are collected in [`ImportFile::unknown`].
pub fn parse_export(text: &str) -> Res<ImportFile> {
    let root: toml::Table =
        toml::from_str(text).map_err(|e| Error::Config(format!("not a valid TOML file: {e}")))?;
    let meta = root
        .get("sesa_export")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            Error::Config("not a sesa export file (the [sesa_export] table is missing)".into())
        })?;
    let format = meta
        .get("format")
        .and_then(toml::Value::as_integer)
        .ok_or_else(|| Error::Config("[sesa_export] format is missing".into()))?;
    if format != i64::from(FORMAT) {
        return Err(Error::Config(format!(
            "unsupported export format {format} (this sesa reads format {FORMAT}); use the sesa version that wrote the file or a newer one"
        )));
    }
    let mut unknown = Vec::new();
    for k in meta.keys().filter(|k| !META_KEYS.contains(&k.as_str())) {
        unknown.push(format!("sesa_export.{k}"));
    }
    let mut out = ImportFile {
        format: FORMAT,
        sesa_version: meta
            .get("sesa_version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
        host: meta
            .get("host")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
        servers: Vec::new(),
        accounts: Vec::new(),
        settings: Vec::new(),
        unknown: Vec::new(),
    };
    let mut found: Vec<(String, Value)> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    for (top, v) in &root {
        match top.as_str() {
            "sesa_export" => {}
            "instance" => {
                for t in list_of_tables(top, v)? {
                    for k in t.keys().filter(|k| !INSTANCE_KEYS.contains(&k.as_str())) {
                        unknown.push(format!("instance.{k}"));
                    }
                    let mut known = t.clone();
                    known.retain(|k, _| INSTANCE_KEYS.contains(&k));
                    out.servers.push(
                        toml::Value::Table(known)
                            .try_into()
                            .map_err(|e| Error::Config(format!("[[instance]]: {e}")))?,
                    );
                }
            }
            "account" => {
                for t in list_of_tables(top, v)? {
                    for k in t.keys().filter(|k| !ACCOUNT_KEYS.contains(&k.as_str())) {
                        unknown.push(format!("account.{k}"));
                    }
                    let mut known = t.clone();
                    known.retain(|k, _| ACCOUNT_KEYS.contains(&k));
                    out.accounts.push(
                        toml::Value::Table(known)
                            .try_into()
                            .map_err(|e| Error::Config(format!("[[account]]: {e}")))?,
                    );
                }
            }
            _ => match v {
                toml::Value::Table(t) => {
                    for (k, x) in t {
                        found.push((format!("{top}.{k}"), json_of(x)));
                    }
                }
                x => found.push((top.clone(), json_of(x))),
            },
        }
    }
    for (key, v) in found {
        match schema::setting(&key) {
            None => unknown.push(key),
            Some(spec) => match schema::validate_value(&spec, &v) {
                Ok(()) => out.settings.push((key, v)),
                Err(m) => invalid.push(format!("{key}: {m}")),
            },
        }
    }
    if !invalid.is_empty() {
        return Err(Error::Config(format!(
            "invalid values in the export file:\n{}",
            invalid.join("\n")
        )));
    }
    check_unique("server", out.servers.iter().map(|i| i.id.as_str()))?;
    check_unique("account", out.accounts.iter().map(|a| a.id.as_str()))?;
    let order: Vec<String> = schema::schema()
        .settings
        .into_iter()
        .map(|s| s.key)
        .collect();
    out.settings
        .sort_by_key(|(k, _)| order.iter().position(|o| o == k).unwrap_or(usize::MAX));
    unknown.sort();
    unknown.dedup();
    out.unknown = unknown;
    Ok(out)
}

fn list_of_tables<'a>(name: &str, v: &'a toml::Value) -> Res<Vec<&'a toml::Table>> {
    v.as_array()
        .and_then(|a| {
            a.iter()
                .map(toml::Value::as_table)
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| Error::Config(format!("`{name}` is not a list of tables ([[{name}]])")))
}

fn check_unique<'a>(what: &str, ids: impl Iterator<Item = &'a str>) -> Res<()> {
    let mut seen = std::collections::HashSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(Error::Config(format!(
                "the export file lists the {what} `{id}` twice"
            )));
        }
    }
    Ok(())
}

// --- import plan ----------------------------------------------------------------------------------

/// Options of an import.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImportOptions {
    /// Replace servers and accounts that exist locally with a different definition.
    pub overwrite: bool,
    /// Also take host-specific settings of the file.
    pub include_host_specific: bool,
    /// Skip unknown keys instead of refusing the file.
    pub ignore_unknown: bool,
}

/// What kind of entry a plan line is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Server,
    Account,
    Setting,
}

/// What the import does with an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// New locally.
    Added,
    /// The local entry or value is replaced.
    Changed,
    /// Same as local, nothing to do.
    Unchanged,
    /// Not imported (exists locally and `--overwrite` is not set, or host-specific).
    Skipped,
}

/// One line of the preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub kind: ItemKind,
    /// Server or account id, or the `config.toml` path of the setting.
    pub key: String,
    pub status: Status,
    /// Local value (shown for changed and skipped entries).
    pub old: Option<String>,
    /// Value of the file.
    pub new: Option<String>,
    /// Why an entry is skipped, or a hint.
    pub note: Option<String>,
    /// A guarded setting: the daemon holds a weakening until an approver confirms it.
    #[serde(default)]
    pub guarded: bool,
    /// The setting takes effect after a daemon restart.
    #[serde(default)]
    pub restart: bool,
}

/// A weakening that the daemon will hold for a confirmation (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldChange {
    pub key: String,
    pub accepted: String,
    pub requested: String,
}

/// The preview of an import and everything needed to apply it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportPlan {
    pub items: Vec<PlanItem>,
    /// Unknown keys of the file that are skipped (`--ignore-unknown`).
    pub ignored_unknown: Vec<String>,
    /// Source of the file (from its header).
    pub source_host: Option<String>,
    pub source_version: Option<String>,
    /// Accounts that need `sesa login <account>` on this host (added or replaced).
    pub login_accounts: Vec<String>,
    /// Weakenings of guarded settings that the daemon will hold, if it can be predicted.
    pub held: Option<Vec<HeldChange>>,
    /// Something is written.
    pub changed: bool,
    /// Hash of the local file the plan was computed from.
    pub base_hash: String,
    /// The validated resulting file.
    #[serde(skip)]
    pub new_text: String,
}

impl ImportPlan {
    /// Number of entries with a status.
    pub fn count(&self, s: Status) -> usize {
        self.items.iter().filter(|i| i.status == s).count()
    }
}

fn server_text(i: &InstanceConfig) -> String {
    format!("{}{}", i.url, if i.sso { " (sso)" } else { "" })
}

fn account_text(a: &AccountConfig) -> String {
    let mut t = format!("{} on {}", a.email, a.instance);
    if let Some(m) = a.auth {
        t.push_str(&format!(", {m:?}").to_lowercase());
    }
    if a.default {
        t.push_str(", default");
    }
    t
}

fn plan_error(errors: &[FieldError]) -> Error {
    Error::Config(
        errors
            .iter()
            .map(|e| {
                if e.key.is_empty() {
                    e.message.clone()
                } else {
                    format!("{}: {}", e.key, e.message)
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Computes the merge of `imp` into the local `cf` without writing anything. Fails (nothing to
/// write) when the file has unknown keys (unless ignored), when the local file is not valid or
/// when the merged configuration does not validate.
pub fn plan_import(
    cf: &ConfigFile,
    imp: &ImportFile,
    opts: ImportOptions,
    state_dir: Option<&Path>,
) -> Res<ImportPlan> {
    if !imp.unknown.is_empty() && !opts.ignore_unknown {
        return Err(Error::Config(format!(
            "the export file has keys this sesa does not know (a newer version?):\n  {}\nUse --ignore-unknown to skip them.",
            imp.unknown.join("\n  ")
        )));
    }
    let local = cf.config().map_err(|e| {
        Error::Config(format!(
            "the local config file is not valid, fix it first: {e}"
        ))
    })?;
    let snap = cf.get_settings();
    let mut work = cf.clone();
    let mut items = Vec::new();
    let mut login = Vec::new();

    for i in &imp.servers {
        let have = local.instances.iter().find(|l| l.id == i.id);
        let (status, old, note) = match have {
            None => {
                work.put_instance(i, false)?;
                (Status::Added, None, None)
            }
            Some(l) if l == i => (Status::Unchanged, None, None),
            Some(l) if opts.overwrite => {
                work.put_instance(i, true)?;
                (Status::Changed, Some(server_text(l)), None)
            }
            Some(l) => (
                Status::Skipped,
                Some(server_text(l)),
                Some("exists locally with another definition; use --overwrite".to_owned()),
            ),
        };
        items.push(PlanItem {
            kind: ItemKind::Server,
            key: i.id.to_string(),
            status,
            old,
            new: Some(server_text(i)),
            note,
            guarded: true,
            restart: false,
        });
    }

    // The default account of this host stays the default.
    let mut default_taken = local.accounts.iter().any(|a| a.default);
    for a in &imp.accounts {
        let have = local.accounts.iter().find(|l| l.id == a.id);
        let mut a = a.clone();
        let mut note = None;
        if a.default && have.is_none_or(|l| !l.default) && default_taken {
            a.default = false;
            note =
                Some("the default flag is not taken: this host has a default account".to_owned());
        }
        let (status, old, note) = match have {
            None => {
                default_taken |= a.default;
                work.put_account(&a, false)?;
                login.push(a.id.to_string());
                (Status::Added, None, note)
            }
            Some(l) if *l == a => (Status::Unchanged, None, None),
            Some(l) if opts.overwrite => {
                work.put_account(&a, true)?;
                login.push(a.id.to_string());
                (Status::Changed, Some(account_text(l)), note)
            }
            Some(l) => (
                Status::Skipped,
                Some(account_text(l)),
                Some("exists locally with another definition; use --overwrite".to_owned()),
            ),
        };
        items.push(PlanItem {
            kind: ItemKind::Account,
            key: a.id.to_string(),
            status,
            old,
            new: Some(account_text(&a)),
            note,
            guarded: false,
            restart: false,
        });
    }

    let mut changes = Vec::new();
    for (key, v) in &imp.settings {
        let Some(spec) = schema::setting(key) else {
            continue;
        };
        let mut item = PlanItem {
            kind: ItemKind::Setting,
            key: key.clone(),
            status: Status::Unchanged,
            old: None,
            new: Some(schema::display_value(&spec, v)),
            note: None,
            guarded: spec.guarded,
            restart: spec.restart,
        };
        if spec.host_specific && !opts.include_host_specific {
            item.status = Status::Skipped;
            item.note = Some("host-specific; use --include-host-specific".to_owned());
        } else {
            let cur = snap.values.get(key).map_or(Value::Null, strip_nulls);
            if cur == strip_nulls(v) {
                item.status = Status::Unchanged;
            } else {
                item.old = Some(schema::display_value(&spec, &cur));
                item.status = if snap.set.contains(key) {
                    Status::Changed
                } else {
                    Status::Added
                };
                changes.push(SettingChange {
                    key: key.clone(),
                    value: Some(v.clone()),
                });
            }
        }
        items.push(item);
    }
    work.apply_changes(&changes).map_err(|e| plan_error(&e))?;
    let merged = work.config()?;
    let held = state_dir.and_then(|d| predict_held(d, &merged)).map(|w| {
        w.into_iter()
            .map(|w| HeldChange {
                key: w.key,
                accepted: w.accepted,
                requested: w.requested,
            })
            .collect()
    });
    let new_text = work.text();
    Ok(ImportPlan {
        changed: new_text != cf.text(),
        items,
        ignored_unknown: imp.unknown.clone(),
        source_host: imp.host.clone(),
        source_version: imp.sesa_version.clone(),
        login_accounts: login,
        held,
        base_hash: cf.hash(),
        new_text,
    })
}

/// Name of the backup of `path` made at `now`.
pub fn backup_path(path: &Path, now: DateTime<Utc>) -> PathBuf {
    let name = path.file_name().map_or_else(
        || "config.toml".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let stamp = now.format("%Y%m%dT%H%M%SZ");
    let mut p = path.with_file_name(format!("{name}.bak-{stamp}"));
    let mut n = 1;
    while p.exists() {
        p = path.with_file_name(format!("{name}.bak-{stamp}-{n}"));
        n += 1;
    }
    p
}

/// Writes the plan: a backup of the existing file (0600), then the validated result through the
/// atomic writer (an existing file keeps its mode). Returns the backup path, or `None` when
/// nothing had to be written. Fails without writing if the file changed since the plan.
pub fn commit(path: &Path, plan: &ImportPlan, now: DateTime<Utc>) -> Res<Option<PathBuf>> {
    if !plan.changed {
        return Ok(None);
    }
    Config::from_toml_str(&plan.new_text).map_err(|e| Error::Config(e.to_string()))?;
    let current = ConfigFile::load(path)?;
    if current.hash() != plan.base_hash {
        return Err(Error::Config(
            "the config file changed since the preview; run the import again".into(),
        ));
    }
    let backup = if path.exists() {
        let b = backup_path(path, now);
        let old = std::fs::read(path)
            .map_err(|e| Error::Config(format!("cannot read {}: {e}", path.display())))?;
        write_private(&b, &old)
            .map_err(|e| Error::Config(format!("cannot write the backup {}: {e}", b.display())))?;
        Some(b)
    } else {
        None
    };
    write_keep_mode(path, plan.new_text.as_bytes())
        .map_err(|e| Error::Config(format!("cannot write {}: {e}", path.display())))?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_core::ids::InstanceId;
    use std::os::unix::fs::PermissionsExt;

    fn now() -> DateTime<Utc> {
        "2026-12-14T10:20:30Z".parse().unwrap()
    }

    const SOURCE: &str = r#"
# my vaults
[[instance]]
id = "home"
url = "https://vw.example"

[[instance]]
id = "work"
url = "https://sso.example"
sso = true

[[account]]
id = "alice"
instance = "home"
email = "alice@example.org"
default = true

[[account]]
id = "alice-work"
instance = "work"
email = "alice@work.example"
auth = "sso"

[policy]
allow_reveal = true
max_grant_secs = 7200

[send]
max_expiry = "2d"

[mcp]
max_exec_timeout = "30m"

[paths]
socket = "/run/user/1000/sesa/sesad.sock"

[ssh_agent]
enabled = true
socket = "/run/user/1000/sesa/agent.sock"

[relay]
shared_max_grant = "5m"
host = "build-1"

[[credential_helpers.docker]]
server = "registry.example.org"
item = "registry-login"
"#;

    fn file(text: &str) -> (tempfile::TempDir, ConfigFile) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sesa/config.toml");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        if !text.is_empty() {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let c = ConfigFile::load(&p).unwrap();
        (d, c)
    }

    fn export(cf: &ConfigFile, host_specific: bool) -> String {
        export_data(
            cf,
            ExportOptions {
                include_host_specific: host_specific,
            },
            "0.2.3",
            now(),
            "laptop",
        )
        .unwrap()
        .to_toml()
        .unwrap()
    }

    fn settings_of(
        cf: &ConfigFile,
    ) -> (Vec<InstanceConfig>, Vec<AccountConfig>, Map<String, Value>) {
        let c = cf.config().unwrap();
        // effective values of every setting that is not host-specific
        let host: Vec<String> = schema::schema()
            .settings
            .into_iter()
            .filter(|s| s.host_specific)
            .map(|s| s.key)
            .collect();
        let values = cf
            .get_settings()
            .values
            .into_iter()
            .filter(|(k, _)| !host.contains(k))
            .collect();
        (c.instances, c.accounts, values)
    }

    fn apply(cf: &mut ConfigFile, text: &str, opts: ImportOptions) -> ImportPlan {
        let imp = parse_export(text).unwrap();
        let plan = plan_import(cf, &imp, opts, None).unwrap();
        commit(&cf.path, &plan, now()).unwrap();
        *cf = ConfigFile::load(&cf.path).unwrap();
        plan
    }

    #[test]
    fn export_carries_header_settings_and_no_host_specific_by_default() {
        let (_d, cf) = file(SOURCE);
        let t = export(&cf, false);
        assert!(t.starts_with("# sesa settings export (format 1)"), "{t}");
        assert!(t.contains("# source host:  laptop"));
        assert!(t.contains("[sesa_export]") && t.contains("format = 1"));
        assert!(t.contains("sesa_version = \"0.2.3\""));
        assert!(t.contains("exported_at = \"2026-12-14T10:20:30Z\""));
        assert!(t.contains("id = \"home\"") && t.contains("alice@example.org"));
        assert!(t.contains("allow_reveal = true") && t.contains("max_expiry = \"2d\""));
        assert!(
            t.contains("shared_max_grant = \"5m\""),
            "policy of the laptop stays:\n{t}"
        );
        assert!(t.contains("registry-login"));
        // host-specific: paths, sockets and the relay section stay out
        for s in ["/run/user/1000", "agent.sock", "build-1", "[paths]"] {
            assert!(!t.contains(s), "{s} must not be exported:\n{t}");
        }
        assert!(t.contains("enabled = true"));
        let with = export(&cf, true);
        assert!(
            with.contains("/run/user/1000/sesa/sesad.sock") && with.contains("host = \"build-1\"")
        );
        assert!(with.contains("host_specific = true"));
        // comments of the source file are not copied
        assert!(!t.contains("my vaults"));
    }

    #[test]
    fn round_trip_into_an_empty_config_gives_equal_settings() {
        let (_d, src) = file(SOURCE);
        let text = export(&src, false);
        let (_d2, mut dst) = file("");
        let plan = apply(&mut dst, &text, ImportOptions::default());
        assert!(plan.changed);
        assert_eq!(plan.count(Status::Skipped), 0);
        assert!(plan.count(Status::Added) >= 9, "{:?}", plan.items);
        assert_eq!(plan.login_accounts, ["alice", "alice-work"]);
        let (si, sa, ss) = settings_of(&src);
        let (di, da, ds) = settings_of(&dst);
        assert_eq!(si, di);
        assert_eq!(sa, da);
        assert_eq!(ss, ds);
        // a second import changes nothing
        let imp = parse_export(&text).unwrap();
        let again = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        assert!(!again.changed);
        assert_eq!(
            again.count(Status::Unchanged),
            again.items.len(),
            "{:?}",
            again.items
        );
        // and the exported text of the copy is the same
        assert_eq!(
            export(&dst, false).split_once("\n\n").unwrap().1,
            text.split_once("\n\n").unwrap().1
        );
    }

    #[test]
    fn host_specific_settings_are_skipped_unless_asked_for() {
        let (_d, src) = file(SOURCE);
        let text = export(&src, true);
        let (_d2, mut dst) = file("");
        let imp = parse_export(&text).unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        let skipped: Vec<&str> = plan
            .items
            .iter()
            .filter(|i| i.status == Status::Skipped)
            .map(|i| i.key.as_str())
            .collect();
        assert!(
            skipped.contains(&"paths.socket") && skipped.contains(&"relay.host"),
            "{skipped:?}"
        );
        assert!(!plan.new_text.contains("sesad.sock"));
        apply(
            &mut dst,
            &text,
            ImportOptions {
                include_host_specific: true,
                ..Default::default()
            },
        );
        assert!(dst.text().contains("sesad.sock") && dst.text().contains("build-1"));
    }

    #[test]
    fn existing_servers_and_accounts_are_skipped_or_replaced() {
        let (_d, src) = file(SOURCE);
        let text = export(&src, false);
        let local = "[[instance]]\nid = \"home\"\nurl = \"https://other.example\"\n\n[[account]]\nid = \"alice\"\ninstance = \"home\"\nemail = \"old@example.org\"\ndefault = true\n\n[policy]\nallow_reveal = false\n";
        let (_d2, mut dst) = file(local);
        let imp = parse_export(&text).unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        let by = |k: &str| plan.items.iter().find(|i| i.key == k).unwrap();
        assert_eq!(by("home").status, Status::Skipped);
        assert!(by("home").old.as_deref().unwrap().contains("other.example"));
        assert_eq!(by("work").status, Status::Added);
        assert_eq!(by("alice").status, Status::Skipped);
        assert_eq!(by("alice-work").status, Status::Added);
        assert_eq!(by("policy.allow_reveal").status, Status::Changed);
        assert_eq!(by("policy.allow_reveal").old.as_deref(), Some("false"));
        assert_eq!(by("policy.allow_reveal").new.as_deref(), Some("true"));
        assert_eq!(by("policy.max_grant_secs").status, Status::Added);
        assert_eq!(plan.login_accounts, ["alice-work"]);
        apply(&mut dst, &text, ImportOptions::default());
        let c = dst.config().unwrap();
        assert_eq!(c.instances.len(), 2);
        assert_eq!(
            c.instance(&InstanceId::from("home")).unwrap().url,
            "https://other.example"
        );
        assert_eq!(
            c.accounts
                .iter()
                .find(|a| a.id.as_str() == "alice")
                .unwrap()
                .email,
            "old@example.org"
        );
        // overwrite replaces both
        apply(
            &mut dst,
            &text,
            ImportOptions {
                overwrite: true,
                ..Default::default()
            },
        );
        let c = dst.config().unwrap();
        assert_eq!(
            c.instance(&InstanceId::from("home")).unwrap().url,
            "https://vw.example"
        );
        assert_eq!(
            c.accounts
                .iter()
                .find(|a| a.id.as_str() == "alice")
                .unwrap()
                .email,
            "alice@example.org"
        );
    }

    #[test]
    fn the_local_default_account_stays_the_default() {
        let (_d, src) = file(SOURCE);
        let text = export(&src, false);
        let local = "[[instance]]\nid = \"mine\"\nurl = \"https://mine.example\"\n\n[[account]]\nid = \"me\"\ninstance = \"mine\"\nemail = \"me@example.org\"\ndefault = true\n";
        let (_d2, mut dst) = file(local);
        let plan = apply(&mut dst, &text, ImportOptions::default());
        let a = plan.items.iter().find(|i| i.key == "alice").unwrap();
        assert!(a.note.as_deref().unwrap().contains("default flag"));
        let c = dst.config().unwrap();
        assert_eq!(c.accounts.iter().filter(|a| a.default).count(), 1);
        assert!(
            c.accounts
                .iter()
                .find(|a| a.id.as_str() == "me")
                .unwrap()
                .default
        );
    }

    #[test]
    fn import_goes_through_the_guard_snapshot_not_around_it() {
        // The import only writes the file; a weakening is held by the daemon from the
        // snapshot of the accepted values. The plan predicts it.
        let (d, src) = file(SOURCE);
        let text = export(&src, false);
        let (_d2, dst) = file("[policy]\nallow_reveal = false\n");
        let state = d.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let accepted = Config::from_toml_str("[policy]\nallow_reveal = false\n").unwrap();
        std::fs::write(
            state.join(sesa_core::config_guard::SNAPSHOT_FILE),
            sesa_core::config_guard::GuardedSettings::from_config(&accepted)
                .to_toml()
                .unwrap(),
        )
        .unwrap();
        let imp = parse_export(&text).unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), Some(&state)).unwrap();
        let held = plan.held.expect("predicted");
        assert!(
            held.iter().any(|h| h.key == "policy.allow_reveal"),
            "{held:?}"
        );
        assert!(
            plan.items
                .iter()
                .any(|i| i.key == "policy.allow_reveal" && i.guarded)
        );
        // the file itself is written as requested; the snapshot is untouched
        assert!(plan.new_text.contains("allow_reveal = true"));
    }

    #[test]
    fn invalid_files_write_nothing() {
        let (_d, mut dst) = file("[policy]\nallow_reveal = false\n");
        let before = dst.text();
        // unsupported and missing format, not TOML
        for (text, want) in [
            ("[sesa_export]\nformat = 2\n", "unsupported export format 2"),
            (
                "[policy]\nallow_reveal = true\n",
                "[sesa_export] table is missing",
            ),
            ("= nope", "not a valid TOML"),
            (
                "[sesa_export]\nformat = 1\n[send]\nmax_expiry = \"30y\"\n",
                "send.max_expiry",
            ),
            (
                "[sesa_export]\nformat = 1\n[[account]]\nid = \"a\"\ninstance = \"missing\"\nemail = \"a@b.c\"\n",
                "",
            ),
        ] {
            let res = parse_export(text)
                .and_then(|imp| plan_import(&dst, &imp, ImportOptions::default(), None));
            let err = res.expect_err(text).to_string();
            assert!(err.contains(want), "{text}: {err}");
        }
        assert_eq!(dst.text(), before);
        assert_eq!(std::fs::read_to_string(&dst.path).unwrap(), before);
        assert!(
            !std::fs::read_dir(dst.path.parent().unwrap())
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().contains(".bak-"))
        );
        dst = ConfigFile::load(&dst.path).unwrap();
        assert_eq!(dst.text(), before);
    }

    #[test]
    fn unknown_keys_are_reported_and_can_be_ignored() {
        let text = "[sesa_export]\nformat = 1\nfuture = 1\n\n[policy]\nallow_reveal = true\nnew_option = 3\n\n[brand_new]\nx = 1\n\n[[instance]]\nid = \"h\"\nurl = \"https://h.example\"\nextra = 1\n";
        let imp = parse_export(text).unwrap();
        assert_eq!(
            imp.unknown,
            [
                "brand_new.x",
                "instance.extra",
                "policy.new_option",
                "sesa_export.future"
            ]
        );
        let (_d, mut dst) = file("");
        let err = plan_import(&dst, &imp, ImportOptions::default(), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("policy.new_option") && err.contains("--ignore-unknown"),
            "{err}"
        );
        let plan = apply(
            &mut dst,
            text,
            ImportOptions {
                ignore_unknown: true,
                ..Default::default()
            },
        );
        assert_eq!(plan.ignored_unknown.len(), 4);
        assert!(dst.text().contains("allow_reveal = true") && dst.text().contains("h.example"));
        assert!(!dst.text().contains("new_option"));
    }

    #[test]
    fn a_backup_is_made_next_to_the_file_with_mode_0600() {
        let (_d, src) = file(SOURCE);
        let text = export(&src, false);
        let (_d2, mut dst) = file("# keep me\n[policy]\nallow_reveal = false\n");
        std::fs::set_permissions(&dst.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let imp = parse_export(&text).unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        let backup = commit(&dst.path, &plan, now()).unwrap().expect("backup");
        assert_eq!(
            backup.file_name().unwrap(),
            "config.toml.bak-20261214T102030Z"
        );
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "# keep me\n[policy]\nallow_reveal = false\n"
        );
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // the file keeps its mode and its comments
        assert_eq!(
            std::fs::metadata(&dst.path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        dst = ConfigFile::load(&dst.path).unwrap();
        assert!(dst.text().contains("# keep me") && dst.text().contains("allow_reveal = true"));
        // a second backup in the same second does not overwrite the first
        let imp =
            parse_export("[sesa_export]\nformat = 1\n[policy]\nallow_reveal = false\n").unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        let b2 = commit(&dst.path, &plan, now()).unwrap().unwrap();
        assert_ne!(b2, backup);
        assert!(backup.exists());
        // a changed file is refused
        let imp =
            parse_export("[sesa_export]\nformat = 1\n[policy]\nallow_reveal = false\n").unwrap();
        let plan = plan_import(&dst, &imp, ImportOptions::default(), None).unwrap();
        std::fs::write(&dst.path, "# other edit\n").unwrap();
        assert!(
            commit(&dst.path, &plan, now())
                .unwrap_err()
                .to_string()
                .contains("changed since")
        );
        assert_eq!(
            std::fs::read_to_string(&dst.path).unwrap(),
            "# other edit\n"
        );
    }

    #[test]
    fn nothing_secret_or_agent_related_is_exported() {
        // A file with all kinds of other sections: only schema settings survive.
        let src = format!(
            "{SOURCE}\n[hub]\n[[hub.gateway]]\nname = \"g\"\nssh = \"sesa@g\"\n\n[hub.notify]\nntfy_url = \"https://ntfy.example/secret-topic\"\n"
        );
        let (_d, cf) = file(&src);
        let t = export(&cf, true);
        let body = t.split_once("[sesa_export]").unwrap().1.to_lowercase();
        for s in [
            "gateway",
            "pubkey",
            "ntfy",
            "secret-topic",
            "token",
            "password",
            "agent_id",
            "grants",
            "keyring",
        ] {
            assert!(!body.contains(s), "`{s}` must not be exported:\n{t}");
        }
        // account entries carry only the config fields
        assert!(!body.contains("client_id") && !body.contains("device"));
        let imp = parse_export(&t).unwrap();
        assert!(imp.unknown.is_empty(), "{:?}", imp.unknown);
    }
}

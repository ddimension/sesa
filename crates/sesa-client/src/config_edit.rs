//! Comment-preserving editing of `config.toml` (`toml_edit`), validated with `sesa-core`.
//!
//! Shared by `sesa server/account/config` and the GUI. Every change is validated before the
//! file is written atomically (tmp file + rename; an existing file keeps its mode, a new one
//! gets 0600).
//!
//! Besides the dedicated server/account operations there is a generic settings editor driven by
//! the schema of `sesa_core::config_schema`: [`ConfigFile::get_settings`] and
//! [`ConfigFile::apply_settings`] (ADR 0025).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sesa_core::config::{AuthMethod, Config, ConfigError};
use sesa_core::config_guard::{GuardedSettings, SNAPSHOT_FILE, Weakening, guard, hash_bytes};
use sesa_core::config_schema::{self as schema, SettingKind, SettingSchema};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, value};

use crate::error::{Error, Result as Res};
use crate::fsutil::write_keep_mode;

/// One change of a setting: `value = None` removes the key (the default applies again).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingChange {
    /// `config.toml` path, e.g. `policy.allow_reveal`.
    pub key: String,
    /// New value.
    #[serde(default)]
    pub value: Option<Value>,
}

/// A rejected change. `key` is empty for a problem of the file as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// Key the problem belongs to.
    pub key: String,
    /// Why the change was rejected.
    pub message: String,
}

/// The settings of the file as the editors show them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsSnapshot {
    /// Path of the config file.
    pub file: String,
    /// Why the file is not valid (the values then fall back to the defaults).
    pub config_error: Option<String>,
    /// Effective values (file or default) by key.
    pub values: Map<String, Value>,
    /// Keys that the file sets explicitly.
    pub set: Vec<String>,
    /// Hash of the file bytes (`sesa_core::config_guard::hash_bytes`).
    pub hash: String,
    /// This host runs as a relay (`[relay]` section with relay keys).
    pub relay_mode: bool,
}

/// An editable `config.toml` document.
#[derive(Clone)]
pub struct ConfigFile {
    /// Where [`Self::save`] writes.
    pub path: PathBuf,
    /// Parsed with `toml_edit` to keep comments and layout.
    doc: DocumentMut,
}

impl std::fmt::Debug for ConfigFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigFile").field("path", &self.path).finish_non_exhaustive()
    }
}

/// Array of tables `[[key]]`, created if missing.
fn tables<'a>(doc: &'a mut DocumentMut, key: &str) -> Res<&'a mut ArrayOfTables> {
    let item = doc.as_table_mut().entry(key).or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
    item.as_array_of_tables_mut().ok_or_else(|| {
        Error::Config(format!("`{key}` in the config file is not an array of tables ([[{key}]])"))
    })
}

/// The TOML table of a config entry, without the listed keys when they are `false`.
fn entry_table<T: Serialize>(v: &T, drop_false: &[&str]) -> Res<Table> {
    let text = toml::to_string(v).map_err(|e| Error::Config(e.to_string()))?;
    let doc = text.parse::<DocumentMut>().map_err(|e| Error::Config(e.to_string()))?;
    let mut t = doc.as_table().clone();
    for k in drop_false {
        if t.get(k).and_then(Item::as_bool) == Some(false) {
            t.remove(k);
        }
    }
    Ok(t)
}

/// First string value among the key and its aliases.
fn str_of<'a>(t: &'a Table, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| t.get(k).and_then(Item::as_str))
}

impl ConfigFile {
    /// Loads the file; a missing file starts as an empty document.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read or is not TOML.
    pub fn load(path: &Path) -> Res<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(Error::Config(format!("cannot read {}: {e}", path.display())));
            }
        };
        let doc = text
            .parse::<DocumentMut>()
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        Ok(Self { path: path.to_owned(), doc })
    }

    /// The document as TOML.
    #[must_use]
    pub fn text(&self) -> String {
        self.doc.to_string()
    }

    /// Parsed and validated configuration of the current document.
    ///
    /// # Errors
    ///
    /// Fails if the document is not a valid configuration.
    pub fn config(&self) -> Res<Config> {
        Config::from_toml_str(&self.text()).map_err(|e| Error::Config(e.to_string()))
    }

    /// Appends an `[[instance]]` entry.
    ///
    /// # Errors
    ///
    /// Fails if the id is invalid or taken, or the entry cannot be added.
    pub fn add_instance(&mut self, id: &str, url: &str, sso: bool) -> Res<()> {
        check_id(id)?;
        if self.config_lenient().instances.iter().any(|i| i.id.as_str() == id) {
            return Err(Error::Config(format!("server `{id}` already exists")));
        }
        let mut t = Table::new();
        t["id"] = value(id);
        t["url"] = value(url);
        if sso {
            t["sso"] = value(true);
        }
        tables(&mut self.doc, "instance")?.push(t);
        Ok(())
    }

    /// Removes a server entry.
    ///
    /// # Errors
    ///
    /// Fails if the server does not exist or cannot be removed.
    pub fn remove_instance(&mut self, id: &str) -> Res<()> {
        let users: Vec<String> = tables(&mut self.doc, "account")?
            .iter()
            .filter(|a| str_of(a, &["instance"]) == Some(id))
            .filter_map(|a| str_of(a, &["id", "alias"]).map(str::to_owned))
            .collect();
        if !users.is_empty() {
            return Err(Error::Config(format!(
                "server `{id}` is used by account(s) {}; remove them first",
                users.join(", ")
            )));
        }
        let aot = tables(&mut self.doc, "instance")?;
        let idx = aot
            .iter()
            .position(|t| str_of(t, &["id"]) == Some(id))
            .ok_or_else(|| Error::Config(format!("no server `{id}`")))?;
        aot.remove(idx);
        Ok(())
    }

    /// Changes URL and SSO flag of a server.
    ///
    /// # Errors
    ///
    /// Fails if the server does not exist or `[[instance]]` is malformed.
    pub fn edit_instance(&mut self, id: &str, url: Option<&str>, sso: Option<bool>) -> Res<()> {
        let aot = tables(&mut self.doc, "instance")?;
        let t = aot
            .iter_mut()
            .find(|t| str_of(t, &["id"]) == Some(id))
            .ok_or_else(|| Error::Config(format!("no server `{id}`")))?;
        if let Some(u) = url {
            t["url"] = value(u);
        }
        if let Some(s) = sso {
            t["sso"] = value(s);
        }
        Ok(())
    }

    /// Appends an `[[account]]` entry.
    ///
    /// # Errors
    ///
    /// Fails if the id is invalid or taken, or `[[account]]` is malformed.
    pub fn add_account(
        &mut self,
        id: &str,
        instance: &str,
        email: &str,
        auth: Option<AuthMethod>,
        default: bool,
    ) -> Res<()> {
        check_id(id)?;
        if self.config_lenient().accounts.iter().any(|a| a.id.as_str() == id) {
            return Err(Error::Config(format!("account `{id}` already exists")));
        }
        if default {
            for a in tables(&mut self.doc, "account")?.iter_mut() {
                a.remove("default");
            }
        }
        let mut t = Table::new();
        t["id"] = value(id);
        t["instance"] = value(instance);
        t["email"] = value(email);
        if let Some(a) = auth {
            t["auth"] = value(match a {
                AuthMethod::Sso => "sso",
                AuthMethod::Password => "password",
                AuthMethod::ApiKey => "api_key",
            });
        }
        if default {
            t["default"] = value(true);
        }
        tables(&mut self.doc, "account")?.push(t);
        Ok(())
    }

    /// Removes an account entry.
    ///
    /// # Errors
    ///
    /// Fails if there is no such account.
    pub fn remove_account(&mut self, id: &str) -> Res<()> {
        let aot = tables(&mut self.doc, "account")?;
        let idx = aot
            .iter()
            .position(|t| str_of(t, &["id", "alias"]) == Some(id))
            .ok_or_else(|| Error::Config(format!("no account `{id}`")))?;
        aot.remove(idx);
        Ok(())
    }

    /// Appends a `[[hub.gateway]]` entry (the `[hub]` section is created when missing).
    ///
    /// # Errors
    ///
    /// Fails if the gateway is invalid or already exists.
    pub fn add_hub_gateway(&mut self, g: &sesa_core::config::HubGateway) -> Res<()> {
        g.validate().map_err(|e| Error::Config(e.to_string()))?;
        if self.config_lenient().hub_gateways().iter().any(|x| x.name == g.name) {
            return Err(Error::Config(format!("gateway `{}` already exists", g.name)));
        }
        let mut t = Table::new();
        t["name"] = value(g.name.as_str());
        t["ssh"] = value(g.ssh.as_str());
        if !g.ssh_options.is_empty() {
            t["ssh_options"] = value(g.ssh_options.iter().map(String::as_str).collect::<Array>());
        }
        t["trust"] = value(g.trust.as_str());
        if let Some(d) = &g.forward_dir {
            t["forward_dir"] = value(d.as_str());
        }
        let hub = self
            .doc
            .as_table_mut()
            .entry("hub")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| Error::Config("`hub` in the config file is not a table".into()))?;
        let aot = hub
            .entry("gateway")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .ok_or_else(|| {
                Error::Config("`hub.gateway` in the config file is not [[hub.gateway]]".into())
            })?;
        aot.push(t);
        Ok(())
    }

    /// Removes the `[[hub.gateway]]` entry `name`.
    ///
    /// # Errors
    ///
    /// Fails if there is no such gateway.
    pub fn remove_hub_gateway(&mut self, name: &str) -> Res<()> {
        let aot = self
            .doc
            .as_table_mut()
            .get_mut("hub")
            .and_then(Item::as_table_mut)
            .and_then(|h| h.get_mut("gateway"))
            .and_then(Item::as_array_of_tables_mut)
            .ok_or_else(|| Error::Config(format!("no gateway `{name}`")))?;
        let idx = aot
            .iter()
            .position(|t| str_of(t, &["name"]) == Some(name))
            .ok_or_else(|| Error::Config(format!("no gateway `{name}`")))?;
        aot.remove(idx);
        Ok(())
    }

    /// `[hub]` table, created if missing.
    fn hub_table(&mut self) -> Res<&mut Table> {
        self.doc
            .as_table_mut()
            .entry("hub")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| Error::Config("`hub` in the config file is not a table".into()))
    }

    /// Appends a `[[hub.approver]]` entry (ADR 0028; the `[hub]` section is created when
    /// missing).
    ///
    /// # Errors
    ///
    /// Fails if the approver is invalid or already exists.
    pub fn add_hub_approver(&mut self, a: &sesa_core::config::HubApprover) -> Res<()> {
        a.validate().map_err(|e| Error::Config(e.to_string()))?;
        if self.config_lenient().hub_approvers().iter().any(|x| x.name == a.name) {
            return Err(Error::Config(format!(
                "approver `{}` already exists (remove it first to change its key)",
                a.name
            )));
        }
        let mut t = Table::new();
        t["name"] = value(a.name.as_str());
        t["pubkey"] = value(a.pubkey.as_str());
        t["can_unlock"] = value(a.can_unlock);
        let aot = self
            .hub_table()?
            .entry("approver")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .ok_or_else(|| {
                Error::Config("`hub.approver` in the config file is not [[hub.approver]]".into())
            })?;
        aot.push(t);
        Ok(())
    }

    /// Removes the `[[hub.approver]]` entry `name`.
    ///
    /// # Errors
    ///
    /// Fails if there is no such approver.
    pub fn remove_hub_approver(&mut self, name: &str) -> Res<()> {
        let aot = self
            .doc
            .as_table_mut()
            .get_mut("hub")
            .and_then(Item::as_table_mut)
            .and_then(|h| h.get_mut("approver"))
            .and_then(Item::as_array_of_tables_mut)
            .ok_or_else(|| Error::Config(format!("no approver `{name}`")))?;
        let idx = aot
            .iter()
            .position(|t| str_of(t, &["name"]) == Some(name))
            .ok_or_else(|| Error::Config(format!("no approver `{name}`")))?;
        aot.remove(idx);
        Ok(())
    }

    /// Sets `[hub.notify]` (replaces the section).
    ///
    /// # Errors
    ///
    /// Fails if the settings are invalid or `[hub]` is malformed.
    pub fn set_hub_notify(&mut self, n: &sesa_core::config::HubNotify) -> Res<()> {
        n.validate().map_err(|e| Error::Config(e.to_string()))?;
        let mut t = Table::new();
        if let Some(u) = &n.ntfy_url {
            t["ntfy_url"] = value(u.as_str());
        }
        if let Some(u) = &n.webhook_url {
            t["webhook_url"] = value(u.as_str());
        }
        t["detail"] = value(match n.detail {
            sesa_core::config::NotifyDetail::Minimal => "minimal",
            sesa_core::config::NotifyDetail::Names => "names",
        });
        if let Some(f) = &n.token_file {
            t["token_file"] = value(f.display().to_string());
        }
        self.hub_table()?.insert("notify", Item::Table(t));
        Ok(())
    }

    /// Removes `[hub.notify]`; true if it existed.
    ///
    /// # Errors
    ///
    /// Fails if `[hub]` is not a table.
    pub fn unset_hub_notify(&mut self) -> Res<bool> {
        Ok(self.hub_table()?.remove("notify").is_some())
    }

    /// Adds the `[[instance]]` entry, or (`replace`) replaces the one with the same id; an
    /// existing entry keeps its position and the comments around it. Returns true if an entry
    /// was replaced. Nothing is validated here (the caller validates the whole document).
    ///
    /// # Errors
    ///
    /// Fails if the entry exists and `replace` is false, or it cannot be serialized.
    pub fn put_instance(
        &mut self,
        i: &sesa_core::config::InstanceConfig,
        replace: bool,
    ) -> Res<bool> {
        let new = entry_table(i, &["sso"])?;
        self.put_entry("instance", i.id.as_str(), &["id"], new, replace)
    }

    /// [`Self::put_instance`] for an `[[account]]` entry.
    ///
    /// # Errors
    ///
    /// Fails if the entry exists and `replace` is false, or it cannot be serialized.
    pub fn put_account(
        &mut self,
        a: &sesa_core::config::AccountConfig,
        replace: bool,
    ) -> Res<bool> {
        let new = entry_table(a, &["default"])?;
        self.put_entry("account", a.id.as_str(), &["id", "alias"], new, replace)
    }

    /// Appends or replaces the entry with `id` in `[[list]]`.
    fn put_entry(
        &mut self,
        list: &str,
        id: &str,
        id_keys: &[&str],
        new: Table,
        replace: bool,
    ) -> Res<bool> {
        let aot = tables(&mut self.doc, list)?;
        let Some(idx) = aot.iter().position(|t| str_of(t, id_keys) == Some(id)) else {
            aot.push(new);
            return Ok(false);
        };
        if !replace {
            return Err(Error::Config(format!("`{id}` already exists in [[{list}]]")));
        }
        if let Some(t) = aot.get_mut(idx) {
            let decor = t.decor().clone();
            *t = new;
            *t.decor_mut() = decor;
        }
        Ok(true)
    }

    /// Best-effort parse that ignores validation errors (used for duplicate checks).
    fn config_lenient(&self) -> Config {
        toml::from_str(&self.text()).unwrap_or_default()
    }

    /// Sets `[ssh_agent] enabled` (ADR 0012), keeping comments and other keys.
    ///
    /// # Errors
    ///
    /// Fails if `ssh_agent` is not a table.
    pub fn set_ssh_agent_enabled(&mut self, enabled: bool) -> Res<()> {
        let t = self
            .doc
            .as_table_mut()
            .entry("ssh_agent")
            .or_insert(Item::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(|| Error::Config("`ssh_agent` in the config file is not a table".into()))?;
        t["enabled"] = value(enabled);
        Ok(())
    }

    /// Sets `[hub] desktop` (the hub features on a daemon that stays a desktop, ADR 0036),
    /// keeping comments and other keys; the `[hub]` section is created when missing. Turning
    /// it on is not a guarded weakening, turning it off is.
    ///
    /// # Errors
    ///
    /// Fails if `hub` is not a table.
    pub fn set_hub_desktop(&mut self, on: bool) -> Res<()> {
        self.hub_table()?["desktop"] = value(on);
        Ok(())
    }

    /// Hash of the current document text (equals the hash of the file once it is written).
    #[must_use]
    pub fn hash(&self) -> String {
        hash_bytes(self.text().as_bytes())
    }

    /// Effective values, explicit keys and file hash for the settings editors.
    #[must_use]
    pub fn get_settings(&self) -> SettingsSnapshot {
        let (cfg, config_error) = match self.config() {
            Ok(c) => (c, None),
            Err(e) => (self.config_lenient(), Some(e.to_string())),
        };
        let set = schema::schema()
            .settings
            .into_iter()
            .filter(|s| item_at(self.doc.as_table(), &s.key).is_some())
            .map(|s| s.key)
            .collect();
        SettingsSnapshot {
            file: self.path.display().to_string(),
            config_error,
            values: schema::effective_values(&cfg),
            set,
            hash: self.hash(),
            relay_mode: cfg.is_relay(),
        }
    }

    /// Applies setting changes to the document only (nothing is written): every value is
    /// checked against the schema, then the whole result against the `Config` rules. On error
    /// the document stays as it was and the errors name the keys.
    ///
    /// # Errors
    ///
    /// Returns one error per rejected key; the document is unchanged then.
    #[expect(clippy::similar_names, reason = "names follow the domain terms")]
    pub fn apply_changes(&mut self, changes: &[SettingChange]) -> Result<(), Vec<FieldError>> {
        let mut doc = self.doc.clone();
        let mut errors = Vec::new();
        let mut changed = Vec::new();
        for ch in changes {
            let Some(spec) = schema::setting(&ch.key) else {
                errors.push(FieldError { key: ch.key.clone(), message: "unknown setting".into() });
                continue;
            };
            let v = ch.value.clone().filter(|v| !v.is_null());
            if let Some(v) = &v
                && let Err(message) = schema::validate_value(&spec, v)
            {
                errors.push(FieldError { key: ch.key.clone(), message });
                continue;
            }
            if let Err(message) = set_key(&mut doc, &spec, v.as_ref()) {
                errors.push(FieldError { key: ch.key.clone(), message });
                continue;
            }
            changed.push(ch.key.as_str());
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        if let Err(e) = Config::from_toml_str(&doc.to_string()) {
            return Err(attribute(&e, &changed));
        }
        self.doc = doc;
        Ok(())
    }

    /// [`Self::apply_changes`], then writes the file atomically. Returns the hash of the bytes
    /// written. Nothing is written on error.
    ///
    /// # Errors
    ///
    /// Returns one error per rejected key, or a file-level error if writing fails.
    pub fn apply_settings(&mut self, changes: &[SettingChange]) -> Result<String, Vec<FieldError>> {
        self.apply_changes(changes)?;
        self.save().map_err(|e| vec![FieldError { key: String::new(), message: e.to_string() }])?;
        Ok(self.hash())
    }

    /// Validates, then atomically writes the file (an existing file keeps its mode, a new one gets 0600).
    ///
    /// # Errors
    ///
    /// Fails if the document is invalid or cannot be written.
    pub fn save(&self) -> Res<()> {
        self.config()?;
        write_keep_mode(&self.path, self.text().as_bytes())?;
        Ok(())
    }
}

/// The item at a dotted key if the file sets it.
fn item_at<'a>(root: &'a Table, key: &str) -> Option<&'a Item> {
    let mut parts = key.split('.').peekable();
    let mut cur: &dyn TableLike = root;
    loop {
        let part = parts.next()?;
        let item = cur.get(part)?;
        if parts.peek().is_none() {
            return (!item.is_none()).then_some(item);
        }
        cur = item.as_table_like()?;
    }
}

/// The table of a key's section (`policy` for `policy.allow_reveal`, `review.llm` for
/// `review.llm.model`), created when `create`.
fn section_of<'a>(
    doc: &'a mut DocumentMut,
    section: &str,
    create: bool,
) -> Result<Option<&'a mut dyn TableLike>, String> {
    let path: Vec<&str> = section.split('.').collect();
    table_at(doc.as_table_mut(), &path, create, section)
}

/// Walks `path`, creating missing tables when `create`.
fn table_at<'a>(
    t: &'a mut dyn TableLike,
    path: &[&str],
    create: bool,
    whole: &str,
) -> Result<Option<&'a mut dyn TableLike>, String> {
    let Some((first, rest)) = path.split_first() else {
        return Ok(Some(t));
    };
    if !t.contains_key(first) {
        if !create {
            return Ok(None);
        }
        let mut n = Table::new();
        // a parent that only holds a sub-table is written as `[review.llm]` alone
        n.set_implicit(!rest.is_empty());
        t.insert(first, Item::Table(n));
    }
    let next = t
        .get_mut(first)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| format!("`{whole}` in the config file is not a table"))?;
    table_at(next, rest, create, whole)
}

/// Removes the (nested) section tables that became empty and carry no comment.
fn prune_sections(doc: &mut DocumentMut, section: &str) {
    let path: Vec<&str> = section.split('.').collect();
    for depth in (1..=path.len()).rev() {
        let Ok(Some(parent)) = table_at(doc.as_table_mut(), &path[..depth - 1], false, section)
        else {
            return;
        };
        let child = path[depth - 1];
        let empty = parent
            .get(child)
            .and_then(Item::as_table_like)
            .is_some_and(toml_edit::TableLike::is_empty);
        if !empty || has_comment(parent.get(child)) {
            return;
        }
        parent.remove(child);
    }
}

/// TOML array of the string elements of a JSON array.
fn str_array(v: &Value) -> Array {
    let mut a = Array::new();
    for t in v.as_array().into_iter().flatten().filter_map(Value::as_str) {
        a.push(t);
    }
    a
}

/// The TOML item for a validated JSON value.
pub(crate) fn to_item(kind: &SettingKind, v: &Value) -> Item {
    match kind {
        SettingKind::Bool => value(v.as_bool().unwrap_or(false)),
        SettingKind::Int { .. } | SettingKind::Secs { .. } => {
            value(i64::try_from(v.as_u64().unwrap_or(0)).unwrap_or(i64::MAX))
        }
        SettingKind::Duration { .. }
        | SettingKind::Enum { .. }
        | SettingKind::Path
        | SettingKind::Text => value(v.as_str().unwrap_or_default().trim()),
        SettingKind::StringList | SettingKind::PathList | SettingKind::EnumList { .. } => {
            value(str_array(v))
        }
        SettingKind::Tables { fields } => {
            let mut aot = ArrayOfTables::new();
            for row in v.as_array().into_iter().flatten() {
                let mut t = Table::new();
                for f in fields {
                    if let Some(x) = row.get(f.key).and_then(Value::as_str)
                        && !x.trim().is_empty()
                    {
                        t[f.key] = value(x.trim());
                    }
                }
                aot.push(t);
            }
            Item::ArrayOfTables(aot)
        }
    }
}

/// Sets (`Some`) or removes (`None`) one setting in the document, keeping comments, key order
/// and the layout of the neighbours.
#[expect(clippy::similar_names, reason = "names follow the domain terms")]
pub(crate) fn set_key(
    doc: &mut DocumentMut,
    spec: &SettingSchema,
    v: Option<&Value>,
) -> Result<(), String> {
    let (section, name) =
        spec.key.rsplit_once('.').map_or((None, spec.key.as_str()), |(s, n)| (Some(s), n));
    let is_empty_list = matches!(spec.kind, SettingKind::Tables { .. })
        && v.and_then(Value::as_array).is_some_and(Vec::is_empty);
    let v = v.filter(|_| !is_empty_list);
    let Some(v) = v else {
        // remove
        match section {
            None => {
                doc.as_table_mut().remove(name);
            }
            Some(sec) => {
                if let Some(t) = section_of(doc, sec, false)? {
                    // `[relay]` without other keys than `shared_max_grant` is the laptop side
                    // form; an empty `[relay]` makes the host a relay, so a relay section that
                    // had relay keys stays when they are removed
                    let relay_keys = t.iter().any(|(k, _)| k != "shared_max_grant");
                    t.remove(name);
                    let empty = t.is_empty();
                    let keep = sec == "relay" && relay_keys;
                    if empty && !keep {
                        prune_sections(doc, sec);
                    }
                }
            }
        }
        return Ok(());
    };
    let mut item = to_item(&spec.kind, v);
    let table: &mut dyn TableLike = match section {
        None => doc.as_table_mut(),
        Some(sec) => section_of(doc, sec, true)?.ok_or("cannot create the section")?,
    };
    match table.get_mut(name) {
        Some(old) => {
            // keep the comment after the old value
            if let (Some(o), Some(n)) = (old.as_value(), item.as_value_mut()) {
                *n.decor_mut() = o.decor().clone();
            }
            *old = item;
        }
        None => {
            table.insert(name, item);
        }
    }
    Ok(())
}

/// Comments keep an emptied table alive.
fn has_comment(t: Option<&Item>) -> bool {
    t.and_then(Item::as_table).is_some_and(|t| {
        t.decor().prefix().and_then(|p| p.as_str()).is_some_and(|p| p.contains('#'))
    })
}

/// Names the keys a validation error belongs to; falls back to a file level error.
fn attribute(e: &ConfigError, changed: &[&str]) -> Vec<FieldError> {
    use sesa_core::policy::PolicyError;
    let m = e.to_string();
    let candidates: Vec<&str> = match e {
        ConfigError::BadQuickUnlock => {
            vec!["quick_unlock.max_pin_attempts", "quick_unlock.lifetime_secs"]
        }
        ConfigError::BadApprover(msg) => {
            if msg.contains("cli_session_idle") {
                vec!["approver.cli_session_idle"]
            } else if msg.contains("cli_session") {
                vec!["approver.cli_session"]
            } else if msg.contains("methods") {
                vec!["approver.methods"]
            } else {
                vec![]
            }
        }
        ConfigError::BadMcp(msg) => {
            if msg.contains("default_exec_timeout must not exceed") {
                vec!["mcp.default_exec_timeout", "mcp.max_exec_timeout"]
            } else if msg.contains("default_exec_timeout") {
                vec!["mcp.default_exec_timeout"]
            } else {
                vec!["mcp.max_exec_timeout"]
            }
        }
        ConfigError::BadLimits => vec!["limits.attachment_max_bytes"],
        ConfigError::BadSend => vec!["send.max_expiry"],
        ConfigError::BadSendAccess => vec!["send.max_access_count"],
        ConfigError::BadSharedMaxGrant => vec!["relay.shared_max_grant"],
        ConfigError::BadCredentialHelper(msg) => {
            if msg.contains("docker") {
                vec!["credential_helpers.docker"]
            } else if msg.contains("git") {
                vec!["credential_helpers.git"]
            } else {
                vec!["credential_helpers.docker", "credential_helpers.git"]
            }
        }
        ConfigError::Policy(PolicyError::VerifyRate) => vec!["policy.verify_max_per_hour"],
        ConfigError::Policy(_) => vec!["policy.default_renew_secs", "policy.max_renew_secs"],
        ConfigError::UnknownInboxAccount(_) => vec!["inbox.account"],
        ConfigError::BadInbox(_) => vec!["inbox.existing_item_grant_expiry"],
        _ => vec![],
    };
    let hit: Vec<FieldError> = candidates
        .into_iter()
        .filter(|k| changed.contains(k))
        .map(|k| FieldError { key: k.to_owned(), message: m.clone() })
        .collect();
    if hit.is_empty() { vec![FieldError { key: String::new(), message: m }] } else { hit }
}

/// The weakenings that the daemon will hold for `cfg`, computed from the snapshot of the accepted
/// values in `state_dir` (what the daemon would do on the next reload). `None` if there is no
/// readable snapshot (then the daemon accepts the file at its first start).
#[must_use]
pub fn predict_held(state_dir: &Path, cfg: &Config) -> Option<Vec<Weakening>> {
    let text = std::fs::read_to_string(state_dir.join(SNAPSHOT_FILE)).ok()?;
    let accepted = GuardedSettings::from_toml(&text).ok()?;
    Some(guard(&accepted, cfg).1)
}

/// Ids are limited to `[A-Za-z0-9_-]`.
fn check_id(id: &str) -> Res<()> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        Ok(())
    } else {
        Err(Error::Config(format!("invalid id `{id}` (use letters, digits, `-`, `_`)")))
    }
}

/// Asks a running daemon to reload its configuration (`ReloadConfig`, or `SIGHUP` for an
/// older daemon). It connects with the pairing role, which needs no credentials. Returns a
/// human-readable note.
pub async fn reload_daemon(socket: &Path) -> String {
    use crate::Client;
    use crate::client::Reload;
    use sesa_ipc::proto::ClientKind;
    let Ok(c) = Client::connect_pairing(socket, "sesa-config-reload", ClientKind::Cli).await else {
        return "sesad is not running; the change applies when it starts".into();
    };
    let pid = c.daemon_pid().unwrap_or(0);
    match c.reload_daemon().await {
        Ok(Reload::Done) => format!("sesad (pid {pid}) reloaded the configuration"),
        Ok(Reload::Signalled) => {
            format!("sent SIGHUP to sesad (pid {pid}); it reloads the configuration")
        }
        Err(e) => format!("sesad did not reload the configuration: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    const SAMPLE: &str = "# my vaults\n[[instance]]\nid = \"home\" # main\nurl = \"https://vw.example\"\n\n[policy]\n# be strict\nallow_unlimited = false\n";

    fn file(text: &str) -> (tempfile::TempDir, ConfigFile) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sesa/config.toml");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        let c = ConfigFile::load(&p).unwrap();
        (d, c)
    }

    #[test]
    fn hub_gateways_are_added_and_removed_keeping_comments() {
        let (_d, mut c) = file(&format!("{SAMPLE}\n[hub] # headless\n"));
        let mut g = sesa_core::config::HubGateway::new("runner-1", "sesa@runner-1");
        g.ssh_options = vec!["Port=2222".into()];
        c.add_hub_gateway(&g).unwrap();
        c.add_hub_gateway(&sesa_core::config::HubGateway::new("b", "sesa@b")).unwrap();
        assert!(c.add_hub_gateway(&g).is_err());
        assert!(
            c.add_hub_gateway(&sesa_core::config::HubGateway::new("c", "-oProxyCommand=x"))
                .is_err()
        );
        c.save().unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        assert!(out.contains("# headless") && out.contains("# be strict"), "{out}");
        let cfg = ConfigFile::load(&c.path).unwrap().config().unwrap();
        assert_eq!(cfg.hub_gateways().len(), 2);
        assert_eq!(cfg.hub_gateways()[0].ssh_options, ["Port=2222"]);
        let mut c = ConfigFile::load(&c.path).unwrap();
        c.remove_hub_gateway("runner-1").unwrap();
        assert!(c.remove_hub_gateway("runner-1").is_err());
        assert_eq!(c.config().unwrap().hub_gateways().len(), 1);
        // a file without [hub] gets the section
        let (_d2, mut c2) = file(SAMPLE);
        c2.add_hub_gateway(&g).unwrap();
        assert!(c2.text().contains("[[hub.gateway]]"), "{}", c2.text());
        assert_eq!(c2.config().unwrap().hub_gateways().len(), 1);
    }

    #[test]
    fn ssh_agent_switch_keeps_other_keys() {
        let (_d, mut c) = file(&format!("{SAMPLE}\n[ssh_agent]\nexpose = \"list\" # mine\n"));
        c.set_ssh_agent_enabled(true).unwrap();
        c.save().unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        assert!(out.contains("# mine") && out.contains("enabled = true"));
        let cfg = ConfigFile::load(&c.path).unwrap().config().unwrap();
        assert!(cfg.ssh_agent.enabled);
        // Without a section the table is created.
        let (_d2, mut c2) = file(SAMPLE);
        c2.set_ssh_agent_enabled(false).unwrap();
        assert!(c2.text().contains("[ssh_agent]"));
    }

    #[test]
    fn hub_desktop_keeps_comments_and_other_keys() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("config.toml");
        std::fs::write(&f, "# mine\n[policy]\nrequire_reason = true # keep\n").unwrap();
        let mut cf = ConfigFile::load(&f).unwrap();
        cf.set_hub_desktop(true).unwrap();
        cf.save().unwrap();
        let t = std::fs::read_to_string(&f).unwrap();
        assert!(t.contains("# mine") && t.contains("# keep"), "{t}");
        assert!(ConfigFile::load(&f).unwrap().config().unwrap().hub_desktop());
        // an existing [hub] section keeps its other keys
        let mut cf = ConfigFile::load(&f).unwrap();
        cf.set_hub_desktop(false).unwrap();
        cf.set_hub_desktop(true).unwrap();
        assert!(cf.config().unwrap().hub_desktop());
    }

    // Unix only: mode bits.
    #[cfg(unix)]
    #[test]
    fn preserves_comments_and_mode() {
        let (_d, mut c) = file(SAMPLE);
        std::fs::set_permissions(&c.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        c.add_account("alice", "home", "a@x.example", Some(AuthMethod::Password), true).unwrap();
        c.save().unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        for keep in ["# my vaults", "# main", "# be strict", "allow_unlimited = false"] {
            assert!(out.contains(keep), "lost `{keep}` in\n{out}");
        }
        let cfg = Config::from_toml_str(&out).unwrap();
        assert_eq!(cfg.accounts.len(), 1);
        assert!(cfg.accounts[0].default);
        // an existing file keeps its mode
        let mode = std::fs::metadata(&c.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        // no leftover temp files
        let n = std::fs::read_dir(c.path.parent().unwrap()).unwrap().count();
        assert_eq!(n, 1);
    }

    #[test]
    fn validation_blocks_writes() {
        let (_d, mut c) = file(SAMPLE);
        // SSO account on a non-SSO server is rejected by sesa-core validation.
        c.add_account("a", "home", "a@x.example", Some(AuthMethod::Sso), false).unwrap();
        assert!(c.save().is_err());
        assert_eq!(std::fs::read_to_string(&c.path).unwrap(), SAMPLE);
        // Bad URL
        let (_d2, mut c2) = file(SAMPLE);
        c2.add_instance("bad", "ftp://x", false).unwrap();
        assert!(c2.save().is_err());
        assert!(c2.add_instance("home", "https://y", false).is_err());
    }

    #[test]
    fn remove_edit_and_defaults() {
        let (_d, mut c) = file(SAMPLE);
        c.add_account("a", "home", "a@x", None, true).unwrap();
        c.add_account("b", "home", "b@x", None, true).unwrap();
        let cfg = c.config().unwrap();
        assert_eq!(cfg.accounts.iter().filter(|a| a.default).count(), 1);
        assert!(cfg.accounts[1].default);
        assert!(c.remove_instance("home").is_err());
        c.remove_account("a").unwrap();
        c.edit_instance("home", Some("https://new.example"), Some(true)).unwrap();
        let cfg = c.config().unwrap();
        assert_eq!(cfg.instances[0].url, "https://new.example");
        assert!(cfg.instances[0].sso);
        c.remove_account("b").unwrap();
        c.remove_instance("home").unwrap();
        assert_eq!(c.config().unwrap().instances, [] as [sesa_core::config::InstanceConfig; 0]);
        assert!(c.text().contains("# be strict"));
    }

    #[test]
    fn missing_file_starts_empty() {
        let d = tempfile::tempdir().unwrap();
        let mut c = ConfigFile::load(&d.path().join("new/config.toml")).unwrap();
        c.add_instance("x", "http://localhost:1", false).unwrap();
        c.save().unwrap();
        assert!(d.path().join("new/config.toml").exists());
        // a new file is private
        sesa_platform::fs::check_private(&c.path).unwrap();
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&c.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // ---- generic settings editor ----

    use serde_json::json;

    const WITH_ACCOUNT: &str = "# my vaults\n[[instance]]\nid = \"home\" # main\nurl = \"https://vw.example\"\n\n[[account]]\nid = \"example\"\ninstance = \"home\"\nemail = \"a@x.example\"\n\n[policy]\n# be strict\nallow_unlimited = false\nmax_renew_secs = 86400   # one day\n";

    const BASE: &str = "# my vaults\n[[instance]]\nid = \"home\" # main\nurl = \"https://vw.example\"\n\n[[account]]\nid = \"example\"\ninstance = \"home\"\nemail = \"a@x.example\"\n";

    fn set(key: &str, v: Value) -> SettingChange {
        SettingChange { key: key.into(), value: Some(v) }
    }

    fn unset(key: &str) -> SettingChange {
        SettingChange { key: key.into(), value: None }
    }

    #[test]
    fn settings_edit_keeps_comments_and_neighbours() {
        let (_d, mut c) = file(WITH_ACCOUNT);
        let hash = c
            .apply_settings(&[
                set("policy.max_renew_secs", json!(7200)),
                set("policy.allow_reveal", json!(true)),
                set("autostart_daemon", json!(false)),
                set("lock.idle_lock_secs", json!(900)),
            ])
            .unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        assert_eq!(hash, hash_bytes(out.as_bytes()));
        for keep in [
            "# my vaults",
            "# main",
            "# be strict",
            "allow_unlimited = false",
            "# one day",
            "max_renew_secs = 7200",
            "allow_reveal = true",
            "autostart_daemon = false",
            "[lock]",
            "idle_lock_secs = 900",
        ] {
            assert!(out.contains(keep), "lost `{keep}` in\n{out}");
        }
        // the new top-level key is not swallowed by a table
        let cfg = Config::from_toml_str(&out).unwrap();
        assert!(!cfg.autostart_daemon && cfg.policy.allow_reveal);
        assert_eq!(cfg.lock.idle_lock_secs, 900);
        assert_eq!(cfg.policy.max_renew_secs, 7200);
        assert_eq!(cfg.accounts.len(), 1);
    }

    #[test]
    fn removal_returns_to_the_default() {
        let (_d, mut c) = file(WITH_ACCOUNT);
        c.apply_settings(&[
            set("lock.idle_lock_secs", json!(900)),
            set("gui.autostart_on_approval", json!(false)),
        ])
        .unwrap();
        let snap = c.get_settings();
        assert!(snap.set.contains(&"lock.idle_lock_secs".to_owned()));
        assert_eq!(snap.values["lock.idle_lock_secs"], json!(900));
        c.apply_settings(&[
            unset("lock.idle_lock_secs"),
            unset("gui.autostart_on_approval"),
            unset("policy.max_renew_secs"),
        ])
        .unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        // emptied sections disappear, sections with content and comments stay
        assert!(!out.contains("[lock]") && !out.contains("[gui]"), "{out}");
        assert!(out.contains("[policy]") && out.contains("# be strict"));
        assert!(!out.contains("max_renew_secs"));
        let snap = ConfigFile::load(&c.path).unwrap().get_settings();
        assert!(!snap.set.contains(&"lock.idle_lock_secs".to_owned()));
        assert_eq!(snap.values["lock.idle_lock_secs"], json!(0));
        assert_eq!(snap.values["policy.max_renew_secs"], json!(2_592_000));
        // removing a key that is not there is fine
        c.apply_settings(&[unset("send.allowed")]).unwrap();
    }

    #[test]
    fn relay_section_stays_when_emptied() {
        let (_d, mut c) = file(WITH_ACCOUNT);
        c.apply_settings(&[set("relay.host", json!("build-1"))]).unwrap();
        assert!(c.get_settings().relay_mode);
        c.apply_settings(&[unset("relay.host")]).unwrap();
        assert!(c.text().contains("[relay]"));
        // the laptop side key alone is not relay mode
        let (_d, mut c) = file(WITH_ACCOUNT);
        c.apply_settings(&[set("relay.shared_max_grant", json!("30m"))]).unwrap();
        assert!(!c.get_settings().relay_mode);
    }

    #[test]
    fn lists_and_nested_tables() {
        let (_d, mut c) = file(WITH_ACCOUNT);
        c.apply_settings(&[
            set("approver.methods", json!(["password", "pin"])),
            set("ssh_agent.expose", json!("list")),
            set("ssh_agent.keys", json!(["deploy key", "uuid-1"])),
            set("ssh_agent.known_hosts", json!(["/home/x/.ssh/known_hosts"])),
            set("ssh_forward.ssh_clients", json!(["ssh", "mosh"])),
            set(
                "credential_helpers.docker",
                json!([{"server": "registry.example.org", "item": "registry login", "username": "literal:bot", "secret": ""}]),
            ),
            set(
                "credential_helpers.git",
                json!([{"host": "git.example.org", "path_prefix": "group/", "item": "git token"},
                       {"host": "*.example.net", "item": "other"}]),
            ),
        ])
        .unwrap();
        let cfg = ConfigFile::load(&c.path).unwrap().config().unwrap();
        assert_eq!(cfg.approver.methods.len(), 2);
        assert_eq!(cfg.ssh_agent.keys, ["deploy key", "uuid-1"]);
        assert_eq!(cfg.ssh_forward.ssh_clients, ["ssh", "mosh"]);
        assert_eq!(cfg.credential_helpers.docker.len(), 1);
        assert_eq!(cfg.credential_helpers.docker[0].username.as_deref(), Some("literal:bot"));
        assert_eq!(cfg.credential_helpers.docker[0].secret, None);
        assert_eq!(cfg.credential_helpers.git.len(), 2);
        assert_eq!(cfg.credential_helpers.git[0].path_prefix.as_deref(), Some("group/"));
        let out = c.text();
        assert!(
            out.contains("[[credential_helpers.docker]]")
                && out.contains("[[credential_helpers.git]]")
        );
        // replace one list, empty the other
        c.apply_settings(&[
            set("credential_helpers.git", json!([{"host": "h.example", "item": "i"}])),
            set("credential_helpers.docker", json!([])),
            set("ssh_agent.keys", json!([])),
        ])
        .unwrap();
        let cfg = ConfigFile::load(&c.path).unwrap().config().unwrap();
        assert_eq!(cfg.credential_helpers.git.len(), 1);
        assert_eq!(cfg.credential_helpers.docker, [] as [sesa_core::config::DockerHelperEntry; 0]);
        assert_eq!(cfg.ssh_agent.keys, [] as [std::string::String; 0]);
        assert!(c.text().contains("# be strict"));
        // an unreadable list element is rejected with the key
        let e = c
            .apply_settings(&[set(
                "credential_helpers.docker",
                json!([{"server": "bad host", "item": "x"}]),
            )])
            .unwrap_err();
        assert_eq!(e[0].key, "credential_helpers.docker", "{e:?}");
    }

    #[test]
    fn invalid_changes_write_nothing_and_name_the_field() {
        let (_d, mut c) = file(WITH_ACCOUNT);
        let before = std::fs::read_to_string(&c.path).unwrap();
        let e = c
            .apply_settings(&[
                set("policy.verify_max_per_hour", json!(0)),
                set("approver.cli_session", json!("9h")),
                set("policy.allow_reveal", json!("yes")),
                set("nonsense.key", json!(1)),
                set("policy.require_reason", json!(false)),
            ])
            .unwrap_err();
        let keys: Vec<&str> = e.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "policy.verify_max_per_hour",
                "approver.cli_session",
                "policy.allow_reveal",
                "nonsense.key"
            ]
        );
        assert!(e.iter().all(|f| !f.message.is_empty()));
        assert_eq!(std::fs::read_to_string(&c.path).unwrap(), before);
        assert_eq!(c.text(), before);
        // instances and accounts are not settings
        assert!(c.apply_settings(&[set("instance", json!([]))]).is_err());
        // cross field rules are attributed to the changed keys
        let e = c.apply_settings(&[set("policy.default_renew_secs", json!(172_800))]).unwrap_err();
        assert_eq!(e[0].key, "policy.default_renew_secs", "{e:?}");
        let e = c.apply_settings(&[set("inbox.account", json!("nobody"))]).unwrap_err();
        assert_eq!(e[0].key, "inbox.account", "{e:?}");
        assert_eq!(std::fs::read_to_string(&c.path).unwrap(), before);
        // a pre-existing problem of the file is reported without a key
        let (_d2, mut c2) = file("[[instance]]\nid = \"a\"\nurl = \"ftp://x\"\n");
        let e = c2.apply_settings(&[set("policy.allow_reveal", json!(true))]).unwrap_err();
        assert_eq!(e[0].key, "");
    }

    #[test]
    fn every_schema_key_round_trips() {
        let sch = schema::schema();
        for spec in &sch.settings {
            let (_d, mut c) = file(BASE);
            let mut example = schema::example_value(spec);
            // the examples of path settings are Unix paths, which are not absolute on Windows
            if cfg!(windows)
                && matches!(spec.kind, SettingKind::Path)
                && let Some(p) = example.as_str()
            {
                example = json!(format!("C:{p}"));
            }
            // enabling the model review needs a model (validated together)
            let needs_model = spec.key == "review.llm.enabled";
            let mut changes = vec![set(&spec.key, example.clone())];
            if needs_model {
                changes.push(set("review.llm.model", json!("m")));
            }
            c.apply_settings(&changes).unwrap_or_else(|e| panic!("{}: {e:?}", spec.key));
            let cfg = Config::load(&c.path).unwrap_or_else(|e| panic!("{}: {e}", spec.key));
            let snap = ConfigFile::load(&c.path).unwrap().get_settings();
            assert!(snap.config_error.is_none(), "{}", spec.key);
            assert!(snap.set.contains(&spec.key), "{} not reported as set", spec.key);
            let got = &snap.values[&spec.key];
            match &spec.kind {
                SettingKind::Tables { fields } => {
                    // compare the required columns
                    let rows = got.as_array().unwrap();
                    assert_eq!(rows.len(), example.as_array().unwrap().len(), "{}", spec.key);
                    for f in fields.iter().filter(|f| f.required) {
                        assert_eq!(rows[0][f.key], example[0][f.key], "{}.{}", spec.key, f.key);
                    }
                }
                _ => assert_eq!(got, &example, "{}", spec.key),
            }
            drop(cfg);
            // and back to the default
            let mut unsets = vec![unset(&spec.key)];
            if needs_model {
                unsets.push(unset("review.llm.model"));
            }
            c.apply_settings(&unsets).unwrap();
            let snap = ConfigFile::load(&c.path).unwrap().get_settings();
            assert!(!snap.set.contains(&spec.key), "{} still set", spec.key);
            assert_eq!(&snap.values[&spec.key], &spec.default, "{}", spec.key);
            // a relay section that had relay keys stays (an empty `[relay]` = relay mode)
            let rest = if spec.relay_only { format!("{BASE}\n[relay]\n") } else { BASE.to_owned() };
            assert_eq!(c.text(), rest, "{} left traces", spec.key);
        }
    }

    #[test]
    fn missing_file_and_snapshot_hash() {
        let d = tempfile::tempdir().unwrap();
        let mut c = ConfigFile::load(&d.path().join("sesa/config.toml")).unwrap();
        assert_eq!(c.get_settings().hash, hash_bytes(b""));
        let h = c.apply_settings(&[set("policy.allow_reveal", json!(true))]).unwrap();
        assert_eq!(h, hash_bytes(&std::fs::read(&c.path).unwrap()));
        assert_eq!(c.get_settings().hash, h);
    }

    #[test]
    fn predicts_held_weakenings_from_the_snapshot() {
        let d = tempfile::tempdir().unwrap();
        // no snapshot yet: no prediction
        let cfg = Config::default();
        assert!(predict_held(d.path(), &cfg).is_none());
        let snap = GuardedSettings::from_config(&cfg).to_toml().unwrap();
        std::fs::write(d.path().join(SNAPSHOT_FILE), snap).unwrap();
        let (_d, mut c) = file(WITH_ACCOUNT);
        c.apply_changes(&[
            set("policy.allow_reveal", json!(true)),
            set("lock.on_sleep", json!(false)),
        ])
        .unwrap();
        let held = predict_held(d.path(), &c.config().unwrap()).unwrap();
        let keys: Vec<&str> = held.iter().map(|w| w.key.as_str()).collect();
        assert!(
            keys.contains(&"policy.allow_reveal") && keys.contains(&"lock.on_sleep"),
            "{keys:?}"
        );
        // stricter values are not held
        c.apply_changes(&[
            set("policy.allow_reveal", json!(false)),
            set("policy.require_reason", json!(true)),
        ])
        .unwrap();
        let held = predict_held(d.path(), &c.config().unwrap()).unwrap();
        assert!(!held.iter().any(|w| w.key == "policy.allow_reveal"));
    }
}

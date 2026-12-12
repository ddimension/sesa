//! Comment-preserving editing of `config.toml` (toml_edit), validated with `sesa-core`.
//!
//! Shared by `sesa server/account` and the GUI. Every change is validated before the file is
//! written atomically (tmp file + rename, mode 0600).

use std::path::{Path, PathBuf};

use sesa_core::config::{AuthMethod, Config};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use crate::error::{Error, Result as Res};
use crate::fsutil::write_private;

/// An editable `config.toml` document.
pub struct ConfigFile {
    pub path: PathBuf,
    doc: DocumentMut,
}

fn tables<'a>(doc: &'a mut DocumentMut, key: &str) -> Res<&'a mut ArrayOfTables> {
    let item = doc
        .as_table_mut()
        .entry(key)
        .or_insert(Item::ArrayOfTables(ArrayOfTables::new()));
    item.as_array_of_tables_mut().ok_or_else(|| {
        Error::Config(format!(
            "`{key}` in the config file is not an array of tables ([[{key}]])"
        ))
    })
}

fn str_of<'a>(t: &'a Table, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| t.get(k).and_then(Item::as_str))
}

impl ConfigFile {
    /// Loads the file; a missing file starts as an empty document.
    pub fn load(path: &Path) -> Res<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(Error::Config(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        let doc = text
            .parse::<DocumentMut>()
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        Ok(Self {
            path: path.to_owned(),
            doc,
        })
    }

    pub fn text(&self) -> String {
        self.doc.to_string()
    }

    /// Parsed and validated configuration of the current document.
    pub fn config(&self) -> Res<Config> {
        Config::from_toml_str(&self.text()).map_err(|e| Error::Config(e.to_string()))
    }

    pub fn add_instance(&mut self, id: &str, url: &str, sso: bool) -> Res<()> {
        check_id(id)?;
        if self
            .config_lenient()
            .instances
            .iter()
            .any(|i| i.id.as_str() == id)
        {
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

    pub fn add_account(
        &mut self,
        id: &str,
        instance: &str,
        email: &str,
        auth: Option<AuthMethod>,
        default: bool,
    ) -> Res<()> {
        check_id(id)?;
        if self
            .config_lenient()
            .accounts
            .iter()
            .any(|a| a.id.as_str() == id)
        {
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

    pub fn remove_account(&mut self, id: &str) -> Res<()> {
        let aot = tables(&mut self.doc, "account")?;
        let idx = aot
            .iter()
            .position(|t| str_of(t, &["id", "alias"]) == Some(id))
            .ok_or_else(|| Error::Config(format!("no account `{id}`")))?;
        aot.remove(idx);
        Ok(())
    }

    /// Best-effort parse that ignores validation errors (used for duplicate checks).
    fn config_lenient(&self) -> Config {
        toml::from_str(&self.text()).unwrap_or_default()
    }

    /// Sets `[ssh_agent] enabled` (ADR 0012), keeping comments and other keys.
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

    /// Validates, then atomically writes the file (mode 0600).
    pub fn save(&self) -> Res<()> {
        self.config()?;
        write_private(&self.path, self.text().as_bytes())?;
        Ok(())
    }
}

fn check_id(id: &str) -> Res<()> {
    if !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "invalid id `{id}` (use letters, digits, `-`, `_`)"
        )))
    }
}

/// Asks a running daemon to reload its configuration (SIGHUP). The pid comes from the peer
/// credentials of a pairing-role connection, which needs no credentials. Returns a
/// human-readable note.
pub async fn reload_daemon(socket: &Path) -> String {
    use crate::Client;
    use sesa_ipc::proto::ClientKind;
    match Client::connect_pairing(socket, "sesa-config-reload", ClientKind::Cli).await {
        Ok(c) => match c.reload_daemon() {
            Ok(()) => format!(
                "sent SIGHUP to sesad (pid {}); it reloads the configuration",
                c.daemon_pid().unwrap_or(0)
            ),
            Err(e) => {
                format!("could not signal sesad: {e}; reload it manually (`pkill -HUP sesad`)")
            }
        },
        Err(_) => "sesad is not running; the change applies when it starts".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn ssh_agent_switch_keeps_other_keys() {
        let (_d, mut c) = file(&format!(
            "{SAMPLE}\n[ssh_agent]\nexpose = \"list\" # mine\n"
        ));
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
    fn preserves_comments_and_writes_0600() {
        let (_d, mut c) = file(SAMPLE);
        c.add_account(
            "alice",
            "home",
            "a@x.example",
            Some(AuthMethod::Password),
            true,
        )
        .unwrap();
        c.save().unwrap();
        let out = std::fs::read_to_string(&c.path).unwrap();
        for keep in [
            "# my vaults",
            "# main",
            "# be strict",
            "allow_unlimited = false",
        ] {
            assert!(out.contains(keep), "lost `{keep}` in\n{out}");
        }
        let cfg = Config::from_toml_str(&out).unwrap();
        assert_eq!(cfg.accounts.len(), 1);
        assert!(cfg.accounts[0].default);
        let mode = std::fs::metadata(&c.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // no leftover temp files
        let n = std::fs::read_dir(c.path.parent().unwrap()).unwrap().count();
        assert_eq!(n, 1);
    }

    #[test]
    fn validation_blocks_writes() {
        let (_d, mut c) = file(SAMPLE);
        // SSO account on a non-SSO server is rejected by sesa-core validation.
        c.add_account("a", "home", "a@x.example", Some(AuthMethod::Sso), false)
            .unwrap();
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
        c.edit_instance("home", Some("https://new.example"), Some(true))
            .unwrap();
        let cfg = c.config().unwrap();
        assert_eq!(cfg.instances[0].url, "https://new.example");
        assert!(cfg.instances[0].sso);
        c.remove_account("b").unwrap();
        c.remove_instance("home").unwrap();
        assert!(c.config().unwrap().instances.is_empty());
        assert!(c.text().contains("# be strict"));
    }

    #[test]
    fn missing_file_starts_empty() {
        let d = tempfile::tempdir().unwrap();
        let mut c = ConfigFile::load(&d.path().join("new/config.toml")).unwrap();
        c.add_instance("x", "http://localhost:1", false).unwrap();
        c.save().unwrap();
        assert!(d.path().join("new/config.toml").exists());
    }
}

//! Local ssh files of `sesa hub attach|detach` (ADR 0028), shared by the CLI and the GUI.
//!
//! The forward to a hub lives in the managed block `Host sesa-hub-<name>` of
//! `~/.ssh/config.d/sesa` (see [`crate::sshconf`]); `~/.ssh/config` only gets the `Include` line
//! as its first line. Planning is pure text (what the preview shows); [`AttachPlan::apply`] writes
//! the files, keeping a backup of an existing `~/.ssh/config`.

use std::path::{Path, PathBuf};

use sesa_core::hub as core_hub;

use crate::error::{Error, Result};
use crate::sshconf::{self, HubBlock};

/// The user's ssh files.
#[derive(Debug, Clone)]
pub struct SshFiles {
    /// The main configuration (`~/.ssh/config` or `--ssh-config`).
    pub config: PathBuf,
    /// The managed file (`config.d/sesa` next to it).
    pub managed: PathBuf,
    /// `config` is `~/.ssh/config` (the include is written relative to `~/.ssh`).
    pub default_config: bool,
}

impl SshFiles {
    /// Resolves the files: `explicit` (`--ssh-config`) or `$HOME/.ssh/config`.
    pub fn resolve(explicit: Option<&Path>, home: Option<&Path>) -> Result<Self> {
        let (config, default_config) = match explicit {
            Some(p) => (p.to_path_buf(), false),
            None => {
                let home = home.ok_or_else(|| Error::Other("HOME is not set".into()))?;
                (home.join(".ssh/config"), true)
            }
        };
        let config = std::fs::canonicalize(&config).unwrap_or(config);
        let dir = config
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Ok(Self {
            managed: dir.join("config.d/sesa"),
            config,
            default_config,
        })
    }

    /// Private directory for the multiplexing sockets; the whole `ControlPath` must fit a Unix
    /// socket address, so a long ssh dir falls back to `$XDG_RUNTIME_DIR/sesa-cm`.
    pub fn control_dir(&self, runtime_dir: Option<&Path>) -> Option<PathBuf> {
        let fits = |p: &PathBuf| p.as_os_str().len() <= sshconf::MAX_CONTROL_DIR;
        let near = self.config.parent()?.join("sesa-cm");
        if fits(&near) {
            return Some(near);
        }
        let rt = runtime_dir?.join("sesa-cm");
        fits(&rt).then_some(rt)
    }
}

/// What to attach.
#[derive(Debug, Clone)]
pub struct AttachSpec {
    pub name: String,
    /// `[user@]host`.
    pub destination: String,
    /// Extra `Key=Value` ssh options (allow-list of `sesa_core::hub::valid_ssh_option`).
    pub options: Vec<String>,
    /// The socket the forward creates on this desktop.
    pub local_socket: PathBuf,
    /// The approver socket on the hub.
    pub remote_socket: String,
}

/// The planned changes of the ssh files.
#[derive(Debug, Clone)]
pub struct AttachPlan {
    pub alias: String,
    /// The block as written to the managed file.
    pub block: String,
    pub managed_path: PathBuf,
    pub managed_old: Option<String>,
    pub managed_new: Option<String>,
    pub config_path: PathBuf,
    pub config_old: Option<String>,
    /// New content of the main config (only the `Include` line is added or moved).
    pub config_new: Option<String>,
    pub include_line: String,
    /// The user's own ssh config sets multiplexing for the alias (sesa does not override it).
    pub user_control: Option<String>,
    /// Private directory of the multiplexing sockets; created by `apply` (ssh does not).
    pub control_dir: Option<PathBuf>,
}

fn read_opt(p: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Other(format!("{}: {e}", p.display()))),
    }
}

/// Atomic write; an existing file is copied to `<name>.sesa-bak-<time>` first and keeps its mode.
fn write_local(p: &Path, content: &str, new_mode: u32) -> Result<Option<PathBuf>> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = p.parent()
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut backup = None;
    let mut mode = new_mode;
    let name = p
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    if let Ok(md) = std::fs::metadata(p) {
        mode = md.permissions().mode() & 0o777;
        let b = p.with_file_name(format!(
            "{name}.sesa-bak-{}",
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        ));
        std::fs::copy(p, &b)?;
        backup = Some(b);
    }
    let tmp = p.with_file_name(format!(".{name}.sesa-tmp"));
    std::fs::write(&tmp, content)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, p)?;
    Ok(backup)
}

/// Plans the managed block of `spec`.
pub fn plan_attach(
    files: &SshFiles,
    spec: &AttachSpec,
    runtime_dir: Option<&Path>,
) -> Result<AttachPlan> {
    if !core_hub::valid_name(&spec.name) {
        return Err(Error::Config(
            "invalid hub name (1 to 32 letters, digits, `-`, `_`)".into(),
        ));
    }
    core_hub::valid_destination(&spec.destination)
        .map_err(|m| Error::Config(format!("ssh destination: {m}")))?;
    for o in &spec.options {
        core_hub::valid_ssh_option(o).map_err(Error::Config)?;
    }
    let (user, host) = sshconf::split_destination(&spec.destination);
    let alias = sshconf::hub_alias(&spec.name);
    let cfg_text = read_opt(&files.config)?;
    let managed_old = read_opt(&files.managed)?;
    let user_control = cfg_text
        .as_deref()
        .and_then(|t| sshconf::find_user_control(t, &alias));
    let control_dir = if user_control.is_some() {
        None
    } else {
        files.control_dir(runtime_dir)
    };
    let control_path = control_dir.as_ref().map(|d| format!("{}/%C", d.display()));
    let block = HubBlock {
        name: spec.name.clone(),
        host,
        user,
        options: spec.options.clone(),
        local_socket: spec.local_socket.display().to_string(),
        remote_socket: spec.remote_socket.clone(),
        control_path,
    };
    let managed_text = sshconf::upsert_hub(managed_old.as_deref().unwrap_or(""), &block);
    let include_line = sshconf::include_line(&files.managed, files.default_config);
    let config_new = sshconf::ensure_include(cfg_text.as_deref().unwrap_or(""), &include_line);
    Ok(AttachPlan {
        alias,
        block: sshconf::render_hub_block(&block),
        managed_path: files.managed.clone(),
        managed_new: (managed_old.as_deref() != Some(managed_text.as_str()))
            .then_some(managed_text),
        managed_old,
        config_path: files.config.clone(),
        config_old: cfg_text,
        config_new,
        include_line,
        user_control,
        control_dir,
    })
}

impl AttachPlan {
    /// True if the main ssh config has to change (the caller asks the user first).
    pub fn modifies_config(&self) -> bool {
        self.config_new.is_some()
    }

    /// Writes the managed file and, if needed, the `Include` line. Returns the backups made.
    pub fn apply(&self) -> Result<Vec<PathBuf>> {
        use std::os::unix::fs::PermissionsExt;
        let mut backups = Vec::new();
        if let Some(d) = &self.control_dir {
            std::fs::create_dir_all(d)?;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
        if let Some(m) = &self.managed_new {
            backups.extend(write_local(&self.managed_path, m, 0o600)?);
        }
        if let Some(c) = &self.config_new {
            backups.extend(write_local(&self.config_path, c, 0o600)?);
        }
        Ok(backups)
    }
}

/// Removes the block of hub `name` from the managed file (the file goes when it was the last
/// block; the `Include` line stays, it is harmless). Returns whether a block existed.
pub fn detach(files: &SshFiles, name: &str) -> Result<bool> {
    let Some(text) = read_opt(&files.managed)? else {
        return Ok(false);
    };
    let (new, found) = sshconf::remove_hub(&text, name);
    if !found {
        return Ok(false);
    }
    if sshconf::is_empty(&new) {
        std::fs::remove_file(&files.managed)?;
    } else {
        write_local(&files.managed, &new, 0o600)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> AttachSpec {
        AttachSpec {
            name: "hub1".into(),
            destination: "admin@hub.example.org".into(),
            options: vec!["Port=2222".into()],
            local_socket: "/run/user/1000/sesa/hubs/hub1.sock".into(),
            remote_socket: "/run/sesa-approvers/approver.sock".into(),
        }
    }

    #[test]
    fn plan_apply_and_detach_in_a_scratch_home() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(
            home.path().join(".ssh/config"),
            "Host *\n    ForwardAgent no\n",
        )
        .unwrap();
        let files = SshFiles::resolve(None, Some(home.path())).unwrap();
        let plan = plan_attach(&files, &spec(), None).unwrap();
        assert_eq!(plan.alias, "sesa-hub-hub1");
        assert!(plan.block.contains(
            "LocalForward /run/user/1000/sesa/hubs/hub1.sock /run/sesa-approvers/approver.sock"
        ));
        assert!(plan.modifies_config());
        assert!(
            plan.config_new
                .as_deref()
                .unwrap()
                .starts_with("Include config.d/sesa\n")
        );
        // nothing written by planning
        assert!(!files.managed.exists());
        let backups = plan.apply().unwrap();
        assert_eq!(backups.len(), 1, "only the existing config is backed up");
        assert!(
            std::fs::read_to_string(&files.managed)
                .unwrap()
                .contains("Host sesa-hub-hub1")
        );
        // ssh does not create the multiplexing directory: apply does (private)
        let cd = files.control_dir(None).unwrap();
        assert!(cd.is_dir(), "{}", cd.display());
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&cd).unwrap().permissions())
                & 0o777,
            0o700
        );
        let cfg = std::fs::read_to_string(&files.config).unwrap();
        assert!(cfg.starts_with("Include config.d/sesa\n") && cfg.contains("ForwardAgent no"));
        // idempotent: a second plan changes nothing
        let again = plan_attach(&files, &spec(), None).unwrap();
        assert!(again.managed_new.is_none() && !again.modifies_config());
        // detach removes the block and the file
        assert!(detach(&files, "hub1").unwrap());
        assert!(!files.managed.exists());
        assert!(!detach(&files, "hub1").unwrap());
        // the real home was never touched
        assert!(home.path().starts_with(std::env::temp_dir()));
    }

    #[test]
    fn unsafe_input_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let files = SshFiles::resolve(None, Some(home.path())).unwrap();
        let mut s = spec();
        s.destination = "-oProxyCommand=x".into();
        assert!(plan_attach(&files, &s, None).is_err());
        let mut s = spec();
        s.options = vec!["ProxyCommand=x".into()];
        assert!(plan_attach(&files, &s, None).is_err());
        let mut s = spec();
        s.name = "a b".into();
        assert!(plan_attach(&files, &s, None).is_err());
    }
}

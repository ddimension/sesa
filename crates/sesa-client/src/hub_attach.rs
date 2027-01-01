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
    ///
    /// # Errors
    ///
    /// Fails if neither `explicit` nor `home` is given.
    pub fn resolve(explicit: Option<&Path>, home: Option<&Path>) -> Result<Self> {
        let (config, default_config) = if let Some(p) = explicit {
            (p.to_path_buf(), false)
        } else {
            let home = home.ok_or_else(|| Error::Other("HOME is not set".into()))?;
            (home.join(".ssh/config"), true)
        };
        let config = sesa_platform::fs::canonicalize(&config).unwrap_or(config);
        let dir = config.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Ok(Self { managed: dir.join("config.d/sesa"), config, default_config })
    }

    /// Private directory for the multiplexing sockets; the whole `ControlPath` must fit a Unix
    /// socket address, so a long ssh dir falls back to `$XDG_RUNTIME_DIR/sesa-cm`.
    #[must_use]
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
    /// Hub name.
    pub name: String,
    /// `[user@]host`.
    pub destination: String,
    /// Extra `Key=Value` ssh options (allow-list of `sesa_core::hub::valid_ssh_option`).
    pub options: Vec<String>,
    /// The socket the forward creates on this desktop.
    pub local_socket: PathBuf,
    /// The approver socket on the hub.
    pub remote_socket: String,
    /// What `ssh -G <destination>` resolved (an existing `Host` alias of the user's ssh config);
    /// `None` writes the destination literally.
    pub resolved: Option<Resolved>,
}

/// The parts of `ssh -G <destination>` that the managed block needs (see [`parse_ssh_g`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// `HostName` of the block.
    pub hostname: String,
    /// Only when not 22.
    pub port: Option<u16>,
    /// Remote user.
    pub user: Option<String>,
    /// Jump host specification.
    pub proxy_jump: Option<String>,
}

/// The ssh client to run for `program` (normally `ssh`): on Windows the verified OpenSSH of
/// Windows ([`crate::ssh_exec::local_program`], ADR 0040 point 8), never `%SystemRoot%` or the
/// first `ssh` in `PATH`; an error if it cannot be trusted. Elsewhere `program` as it is.
///
/// # Errors
///
/// Returns a message if the OpenSSH of Windows cannot be trusted.
pub fn system_ssh(program: std::ffi::OsString) -> std::result::Result<std::ffi::OsString, String> {
    if cfg!(windows) && program == "ssh" {
        return crate::ssh_exec::local_program("ssh").map(Into::into);
    }
    Ok(program)
}

/// Parses the output of `ssh -G`: `hostname`, `port` (not 22), `user`, `proxyjump` (not `none`).
/// `local_user` (the current user) is not copied: ssh uses it anyway.
#[must_use]
pub fn parse_ssh_g(out: &str, local_user: Option<&str>) -> Option<Resolved> {
    let mut r = Resolved::default();
    for line in out.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else {
            continue;
        };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "hostname" if r.hostname.is_empty() => v.clone_into(&mut r.hostname),
            "port" if r.port.is_none() => {
                r.port = v.parse::<u16>().ok().filter(|p| *p != 22);
            }
            "user" if r.user.is_none() && Some(v) != local_user => r.user = Some(v.to_owned()),
            "proxyjump" if r.proxy_jump.is_none() && !v.eq_ignore_ascii_case("none") => {
                r.proxy_jump = Some(v.to_owned());
            }
            _ => {}
        }
    }
    let safe = |v: &str| !v.is_empty() && !v.chars().any(|c| c.is_control() || c.is_whitespace());
    (safe(&r.hostname)
        && r.user.as_deref().is_none_or(safe)
        && r.proxy_jump.as_deref().is_none_or(safe))
    .then_some(r)
}

/// Resolves `destination` with `ssh -G` (no connection is made). `None` if ssh fails or prints
/// nothing usable; the caller then keeps the destination as it is.
#[must_use]
pub fn resolve_destination(
    ssh_program: &std::ffi::OsStr,
    destination: &str,
    ssh_config: Option<&Path>,
) -> Option<Resolved> {
    let mut c = std::process::Command::new(ssh_program);
    if let Some(f) = ssh_config {
        c.arg("-F").arg(f);
    }
    let out = c
        .arg("-G")
        .arg("--")
        .arg(destination)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let local = std::env::var("USER").ok();
    parse_ssh_g(&String::from_utf8_lossy(&out.stdout), local.as_deref())
}

/// The shell snippet that prints the first approver socket that exists on the hub: the headless
/// hub's group socket, then the one of a desktop hub (`[hub] desktop = true`).
pub const PROBE_SNIPPET: &str = "for s in /run/sesa-approvers/approver.sock \"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/sesa/approver.sock\"; do if [ -S \"$s\" ]; then echo \"$s\"; exit 0; fi; done; exit 1";

/// Picks the first absolute path line of the probe output.
pub fn parse_probe(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .find(|l| l.starts_with('/') && !l.chars().any(|c| c.is_whitespace() || c == ':'))
        .map(str::to_owned)
}

/// Asks the hub over ssh (non-interactive, no multiplexing) which approver socket exists.
#[must_use]
pub fn probe_remote_socket(
    ssh_program: &std::ffi::OsStr,
    destination: &str,
    options: &[String],
    ssh_config: Option<&Path>,
) -> Option<String> {
    if core_hub::valid_destination(destination).is_err()
        || options.iter().any(|o| core_hub::valid_ssh_option(o).is_err())
    {
        return None;
    }
    let mut c = std::process::Command::new(ssh_program);
    if let Some(f) = ssh_config {
        c.arg("-F").arg(f);
    }
    c.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ControlPath=none",
        "-o",
        "ClearAllForwardings=yes",
    ]);
    for o in options {
        c.arg("-o").arg(o);
    }
    c.arg("--")
        .arg(destination)
        .arg(PROBE_SNIPPET)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Windows: ssh needs overlapped pipes
    #[cfg(windows)]
    let out = sesa_platform::stdio::output_blocking(c, None, false).ok()?;
    #[cfg(not(windows))]
    let out = c.output().ok()?;
    out.status.success().then(|| parse_probe(&String::from_utf8_lossy(&out.stdout))).flatten()
}

/// `ssh-ed25519 AAAA...` with an optional comment, single line, nothing a shell could use
/// inside single quotes (`^ssh-ed25519 [A-Za-z0-9+/=]+( [^'"\\$`]*)?$`).
#[expect(clippy::doc_markdown, reason = "the pattern itself contains a backtick")]
#[must_use]
pub fn valid_enroll_pubkey(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("ssh-ed25519 ") else {
        return false;
    };
    let (blob, comment) = match rest.split_once(' ') {
        Some((b, c)) => (b, Some(c)),
        None => (rest, None),
    };
    !blob.is_empty()
        && blob.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        && comment.is_none_or(|c| {
            !c.chars().any(|ch| ch.is_control() || matches!(ch, '\'' | '"' | '\\' | '$' | '`'))
        })
}

/// The one-line command that enrolls this desktop on the hub (`sesa hub approver add ... &&
/// sesa config accept`), to run there (`ssh -t DEST <this>`). Everything from outside is
/// validated first and single-quoted.
///
/// # Errors
///
/// Fails if the approver name or public key is invalid.
pub fn enroll_command(approver: &str, pubkey: &str, can_unlock: bool) -> Result<String> {
    if approver.is_empty()
        || approver.len() > 64
        || !approver.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Config(format!(
            "invalid approver name `{approver}` (letters, digits, `-`, `_`)"
        )));
    }
    if !valid_enroll_pubkey(pubkey) {
        return Err(Error::Config("not a single-line ssh-ed25519 public key".into()));
    }
    Ok(format!(
        "sesa hub approver add '{approver}' --pubkey '{pubkey}'{} && sesa config accept",
        if can_unlock { " --can-unlock" } else { "" }
    ))
}

/// The ssh argument vector (after the program name) that runs [`enroll_command`] interactively
/// (`-t`: polkit asks through pkttyagent in this terminal). `destination` and `options` are
/// checked like in the attach plan.
///
/// # Errors
///
/// Fails if the destination or an option is not allowed.
pub fn enroll_ssh_args(
    destination: &str,
    options: &[String],
    ssh_config: Option<&Path>,
    command: &str,
) -> Result<Vec<std::ffi::OsString>> {
    core_hub::valid_destination(destination).map_err(Error::Config)?;
    let mut v: Vec<std::ffi::OsString> = Vec::new();
    if let Some(f) = ssh_config {
        v.push("-F".into());
        v.push(f.into());
    }
    v.push("-t".into());
    for o in options {
        core_hub::valid_ssh_option(o).map_err(Error::Config)?;
        v.push("-o".into());
        v.push(o.into());
    }
    v.push("--".into());
    v.push(destination.into());
    v.push(command.into());
    Ok(v)
}

/// Whether two resolved ssh destinations are the same endpoint (host name case-insensitive and
/// port; the user does not matter). Used to find an old `sesa remote` relay entry of the hub.
#[must_use]
pub fn same_endpoint(a: &Resolved, b: &Resolved) -> bool {
    a.hostname.eq_ignore_ascii_case(&b.hostname) && a.port.unwrap_or(22) == b.port.unwrap_or(22)
}

/// The planned changes of the ssh files.
#[derive(Debug, Clone)]
pub struct AttachPlan {
    /// Host alias of the managed block.
    pub alias: String,
    /// The block as written to the managed file.
    pub block: String,
    /// sesa's own ssh config file.
    pub managed_path: PathBuf,
    /// Its content before the change.
    pub managed_old: Option<String>,
    /// Its new content; `None` leaves it as is.
    pub managed_new: Option<String>,
    /// The user's main ssh config.
    pub config_path: PathBuf,
    /// Its content before the change.
    pub config_old: Option<String>,
    /// New content of the main config (only the `Include` line is added or moved).
    pub config_new: Option<String>,
    /// `Include` line for the managed file.
    pub include_line: String,
    /// The user's own ssh config sets multiplexing for the alias (sesa does not override it).
    pub user_control: Option<String>,
    /// Private directory of the multiplexing sockets; created by `apply` (ssh does not).
    pub control_dir: Option<PathBuf>,
}

/// `None` if the file does not exist.
fn read_opt(p: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Other(format!("{}: {e}", p.display()))),
    }
}

/// Creates `dir` (and parents) and restricts it to the current user.
fn create_private(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    sesa_platform::fs::set_private(dir)
}

/// Atomic write; an existing file is copied to `<name>.sesa-bak-<time>` first and keeps its mode.
fn write_local(p: &Path, content: &str, new_mode: u32) -> Result<Option<PathBuf>> {
    if let Some(dir) = p.parent()
        && !dir.exists()
    {
        create_private(dir)?;
    }
    let mut backup = None;
    #[cfg_attr(
        windows,
        expect(unused_mut, unused_variables, reason = "only Unix reads and sets the file mode")
    )]
    let mut mode = new_mode;
    let name = p.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    if let Ok(md) = std::fs::metadata(p) {
        #[cfg(unix)]
        {
            mode = std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o777;
        }
        #[cfg(windows)]
        let _ = md;
        let b = p.with_file_name(format!(
            "{name}.sesa-bak-{}",
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        ));
        std::fs::copy(p, &b)?;
        backup = Some(b);
    }
    let tmp = p.with_file_name(format!(".{name}.sesa-tmp"));
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    std::fs::set_permissions(
        &tmp,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode),
    )?;
    std::fs::rename(&tmp, p)?;
    Ok(backup)
}

/// Plans the managed block of `spec`.
///
/// # Errors
///
/// Fails if the spec is invalid or the ssh files cannot be read.
pub fn plan_attach(
    files: &SshFiles,
    spec: &AttachSpec,
    runtime_dir: Option<&Path>,
) -> Result<AttachPlan> {
    if !core_hub::valid_name(&spec.name) {
        return Err(Error::Config("invalid hub name (1 to 32 letters, digits, `-`, `_`)".into()));
    }
    core_hub::valid_destination(&spec.destination)
        .map_err(|m| Error::Config(format!("ssh destination: {m}")))?;
    for o in &spec.options {
        core_hub::valid_ssh_option(o).map_err(Error::Config)?;
    }
    let (user, mut host) = sshconf::split_destination(&spec.destination);
    let mut user = user;
    let mut options = spec.options.clone();
    if let Some(r) = &spec.resolved {
        // The destination may be an alias of the user's ssh config; the block must not depend
        // on it (and `HostName <alias>` would not resolve): write what ssh made of it.
        let has = |k: &str| {
            spec.options
                .iter()
                .any(|o| o.split_once('=').is_some_and(|(n, _)| n.eq_ignore_ascii_case(k)))
        };
        if !has("HostName") {
            host.clone_from(&r.hostname);
        }
        if user.is_none() && !has("User") {
            user.clone_from(&r.user);
        }
        if let (Some(p), false) = (r.port, has("Port")) {
            options.push(format!("Port={p}"));
        }
        if let (Some(j), false) = (&r.proxy_jump, has("ProxyJump")) {
            options.push(format!("ProxyJump={j}"));
        }
    }
    let alias = sshconf::hub_alias(&spec.name);
    let cfg_text = read_opt(&files.config)?;
    let managed_old = read_opt(&files.managed)?;
    let user_control = cfg_text.as_deref().and_then(|t| sshconf::find_user_control(t, &alias));
    // Windows OpenSSH has no connection multiplexing.
    let control_dir =
        if user_control.is_some() || cfg!(windows) { None } else { files.control_dir(runtime_dir) };
    let control_path = control_dir.as_ref().map(|d| format!("{}/%C", d.display()));
    let block = HubBlock {
        name: spec.name.clone(),
        host,
        user,
        options,
        // Windows OpenSSH cannot forward to a local pipe (ADR 0040 point 9): the daemon runs
        // `sesa link-stdio` over this block instead.
        local_socket: (!cfg!(windows)).then(|| spec.local_socket.display().to_string()),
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
    #[must_use]
    pub const fn modifies_config(&self) -> bool {
        self.config_new.is_some()
    }

    /// Writes the managed file and, if needed, the `Include` line. Returns the backups made.
    ///
    /// # Errors
    ///
    /// Fails if a directory or file cannot be written.
    pub fn apply(&self) -> Result<Vec<PathBuf>> {
        let mut backups = Vec::new();
        if let Some(d) = &self.control_dir {
            create_private(d)?;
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
///
/// # Errors
///
/// Fails if the managed file cannot be read or written.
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

// Unix only: the block with the `LocalForward` (Windows has none, see [`plan_attach`]).
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn spec() -> AttachSpec {
        AttachSpec {
            name: "hub1".into(),
            destination: "admin@hub.example.org".into(),
            options: vec!["Port=2222".into()],
            local_socket: "/run/user/1000/sesa/hubs/hub1.sock".into(),
            remote_socket: "/run/sesa-approvers/approver.sock".into(),
            resolved: None,
        }
    }

    #[test]
    fn ssh_g_output_is_parsed() {
        let out = "user avalentin\nhostname 192.168.3.44\nport 22\nproxyjump none\nidentityfile ~/.ssh/id\n";
        let r = parse_ssh_g(out, Some("avalentin")).unwrap();
        assert_eq!(r.hostname, "192.168.3.44");
        assert!(r.port.is_none() && r.user.is_none() && r.proxy_jump.is_none());
        let out = "User admin\nHostName hub.example.org\nPort 2222\nProxyJump jump@bastion\n";
        let r = parse_ssh_g(out, Some("me")).unwrap();
        assert_eq!(
            r,
            Resolved {
                hostname: "hub.example.org".into(),
                port: Some(2222),
                user: Some("admin".into()),
                proxy_jump: Some("jump@bastion".into()),
            }
        );
        assert!(parse_ssh_g("port 22\n", None).is_none());
        assert!(parse_ssh_g("hostname a b\n", None).is_none());
    }

    #[test]
    fn a_resolved_alias_replaces_the_literal_host_in_the_block() {
        let home = tempfile::tempdir().unwrap();
        let files = SshFiles::resolve(None, Some(home.path())).unwrap();
        let mut sp = spec();
        sp.destination = "varus".into();
        sp.options = vec![];
        sp.resolved = Some(Resolved {
            hostname: "192.168.3.44".into(),
            port: Some(2200),
            user: Some("avalentin".into()),
            proxy_jump: None,
        });
        let plan = plan_attach(&files, &sp, None).unwrap();
        assert!(plan.block.contains("HostName 192.168.3.44"), "{}", plan.block);
        assert!(plan.block.contains("User avalentin") && plan.block.contains("Port 2200"));
        assert!(!plan.block.contains("HostName varus"));
        // an explicit user@ wins
        sp.destination = "root@varus".into();
        let plan = plan_attach(&files, &sp, None).unwrap();
        assert!(plan.block.contains("User root") && !plan.block.contains("User avalentin"));
    }

    #[test]
    fn the_probe_output_is_parsed() {
        assert_eq!(
            parse_probe("motd\n/run/user/1000/sesa/approver.sock\n").as_deref(),
            Some("/run/user/1000/sesa/approver.sock")
        );
        assert!(parse_probe("").is_none() && parse_probe("no socket here\n").is_none());
    }

    #[test]
    fn plan_apply_and_detach_in_a_scratch_home() {
        // macOS: `$TMPDIR` is too long for a `ControlPath`
        let base = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = tempfile::tempdir_in(&base).unwrap();
        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(home.path().join(".ssh/config"), "Host *\n    ForwardAgent no\n").unwrap();
        let files = SshFiles::resolve(None, Some(home.path())).unwrap();
        let plan = plan_attach(&files, &spec(), None).unwrap();
        assert_eq!(plan.alias, "sesa-hub-hub1");
        assert!(plan.block.contains(
            "LocalForward /run/user/1000/sesa/hubs/hub1.sock /run/sesa-approvers/approver.sock"
        ));
        assert!(plan.modifies_config());
        assert!(plan.config_new.as_deref().unwrap().starts_with("Include config.d/sesa\n"));
        // nothing written by planning
        assert!(!files.managed.exists());
        let backups = plan.apply().unwrap();
        assert_eq!(backups.len(), 1, "only the existing config is backed up");
        assert!(std::fs::read_to_string(&files.managed).unwrap().contains("Host sesa-hub-hub1"));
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
        assert!(home.path().starts_with(&base));
    }

    #[test]
    fn enroll_command_is_quoted_and_validated() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdummy+/= sesa@laptop";
        assert!(valid_enroll_pubkey(key));
        assert!(valid_enroll_pubkey("ssh-ed25519 AAAA"));
        for bad in [
            "ssh-rsa AAAA",
            "ssh-ed25519 ",
            "ssh-ed25519 AAAA;rm -rf /",
            "ssh-ed25519 AAAA c'x",
            "ssh-ed25519 AAAA $(x)",
            "ssh-ed25519 AAAA `x`",
            "ssh-ed25519 AAAA a\"b",
            "ssh-ed25519 AAAA a\\b",
            "ssh-ed25519 AAAA a\nb",
        ] {
            assert!(!valid_enroll_pubkey(bad), "{bad:?}");
            assert!(enroll_command("laptop", bad, true).is_err());
        }
        assert_eq!(
            enroll_command("laptop", key, true).unwrap(),
            format!(
                "sesa hub approver add 'laptop' --pubkey '{key}' --can-unlock && sesa config accept"
            )
        );
        assert!(!enroll_command("laptop", key, false).unwrap().contains("--can-unlock"));
        assert!(enroll_command("a b", key, true).is_err());
        assert!(enroll_command("a';x", key, true).is_err());
        assert!(enroll_command("", key, true).is_err());
        let a = enroll_ssh_args("admin@hub", &["Port=2222".into()], None, "x").unwrap();
        assert_eq!(a[0], "-t");
        assert_eq!(a[a.len() - 3], "--");
        assert!(enroll_ssh_args("-oProxyCommand=x", &[], None, "x").is_err());
        assert!(enroll_ssh_args("h", &["ProxyCommand=x".into()], None, "x").is_err());
    }

    #[test]
    fn same_endpoint_compares_host_and_port() {
        let r = |h: &str, p: Option<u16>| Resolved {
            hostname: h.into(),
            port: p,
            ..Default::default()
        };
        assert!(same_endpoint(&r("Hub.Example.org", None), &r("hub.example.org", None)));
        assert!(!same_endpoint(&r("hub", None), &r("hub", Some(2222))));
        assert!(!same_endpoint(&r("hub", None), &r("other", None)));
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

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn the_block_has_no_forward_and_no_multiplexing() {
        let home = tempfile::tempdir().unwrap();
        let files = SshFiles::resolve(None, Some(home.path())).unwrap();
        let spec = AttachSpec {
            name: "hub1".into(),
            destination: "admin@hub.example.org".into(),
            options: vec![],
            local_socket: r"C:\Users\a\hubs\hub1.sock".into(),
            remote_socket: "/run/sesa-approvers/approver.sock".into(),
            resolved: None,
        };
        let plan = plan_attach(&files, &spec, None).unwrap();
        assert!(plan.block.contains("HostName hub.example.org"), "{}", plan.block);
        for not in ["LocalForward", "ControlMaster", "ControlPath", "StreamLocal"] {
            assert!(!plan.block.contains(not), "{not}: {}", plan.block);
        }
        assert!(plan.control_dir.is_none());
        plan.apply().unwrap();
        assert!(detach(&files, "hub1").unwrap());
    }
}

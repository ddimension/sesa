//! The flows behind `sesa remote add|list|status|remove|upgrade`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{Value, json};
use sesa_client::Client;
use sesa_client::proto::ClientKind;
use sesa_core::config::LinkMode;
use sesa_ipc::proto::RemoteLinkInfo;

use super::probe::{self, Probe};
use super::store::{Remote, Store};
use super::transport::{RealSsh, Transport, safe_remote_path};
use super::{diff, rconfig, sshconf, ver};
use crate::cli::{RemoteAddArgs, RemoteCommon, RemoteRemoveArgs, RemoteUpgradeArgs};
use crate::cmd::print_json;
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_UNREACHABLE, Res};

// ---------------------------------------------------------------- reporting

/// Progress output: human lines on stderr, or a list of steps in the JSON result.
struct Report {
    /// JSON output: collect the steps instead of printing them.
    json: bool,
    /// Dry run.
    dry: bool,
    /// Steps recorded so far.
    steps: Vec<Value>,
}

impl Report {
    /// Empty report; `dry` marks a run that changes nothing.
    const fn new(ctx: &Ctx, dry: bool) -> Self {
        Self { json: ctx.json, dry, steps: Vec::new() }
    }

    /// `state`: `done`, `planned` (dry run), `skipped` or `warning`.
    fn step(&mut self, id: &str, state: &str, title: &str, detail: Option<&str>) {
        let state = if self.dry && state == "done" { "planned" } else { state };
        if !self.json {
            let tag = match state {
                "planned" => "plan",
                "skipped" => "skip",
                "warning" => "warn",
                _ => "done",
            };
            eprintln!("[{tag}] {title}");
            if let Some(d) = detail {
                for l in d.lines() {
                    eprintln!("       {l}");
                }
            }
        }
        self.steps.push(json!({"id": id, "state": state, "title": title, "detail": detail}));
    }
}

/// Shorthand for a plain CLI error.
fn err(m: impl Into<String>) -> CliError {
    CliError::err(m)
}

/// Asks before a change; `false` without a terminal unless `--yes`.
fn confirm(ctx: &Ctx, c: &RemoteCommon, prompt: &str) -> Res<bool> {
    if c.yes {
        return Ok(true);
    }
    if !ctx.interactive() {
        return Ok(false);
    }
    Ok(dialoguer::Confirm::new().with_prompt(prompt).default(false).interact()?)
}

/// ssh transport to a remote; batch mode without a terminal.
fn transport(ctx: &Ctx, host: &str, cfg: Option<&Path>) -> RealSsh {
    RealSsh {
        host: host.to_owned(),
        ssh_config: cfg.map(Path::to_path_buf),
        batch: !ctx.interactive(),
    }
}

/// Rejects values that ssh or a shell could read as options or syntax.
fn valid_token(s: &str, what: &str) -> Res<()> {
    let ok = !s.is_empty()
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
    if ok {
        Ok(())
    } else {
        Err(err(format!(
            "invalid {what} {s:?}: use the host name or alias exactly as for `ssh <host>` (letters, digits . _ - :); set the user with `User` in the ssh config"
        )))
    }
}

/// Last word of a `--version` output, which is the version number.
fn short_ver(v: Option<&str>) -> Option<String> {
    v.and_then(|s| s.split_whitespace().last()).map(str::to_owned)
}

// ---------------------------------------------------------------- local ssh files

/// The local ssh client files that `remote` reads and edits.
struct SshFiles {
    /// Main ssh config.
    config: PathBuf,
    /// The file sesa manages.
    managed: PathBuf,
    /// Whether the main config is `~/.ssh/config`.
    default_config: bool,
}

/// Resolves the ssh configuration files.
fn ssh_files(opt: Option<&Path>) -> Res<SshFiles> {
    let (config, default_config) = if let Some(p) = opt {
        (p.to_path_buf(), false)
    } else {
        let home = crate::ctx::home_dir().ok_or_else(|| err("HOME is not set"))?;
        (home.join(".ssh").join("config"), true)
    };
    let config = sesa_platform::fs::canonicalize(&config).unwrap_or(config);
    let dir = config.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    Ok(SshFiles { managed: dir.join("config.d/sesa"), config, default_config })
}

/// Reads a file, `None` if it does not exist.
fn read_opt(p: &Path) -> Res<Option<String>> {
    match std::fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(format!("{}: {e}", p.display()))),
    }
}

/// Atomic write; an existing file is copied to `<name>.sesa-bak-<time>` first and keeps its mode.
fn write_local(p: &Path, content: &str, new_mode: u32) -> Res<Option<PathBuf>> {
    if let Some(dir) = p.parent()
        && !dir.exists()
    {
        sesa_platform::fs::create_private_dir_all(dir)?;
    }
    let mut backup = None;
    #[cfg_attr(
        windows,
        expect(unused_mut, unused_variables, reason = "only Unix reads and sets the file mode")
    )]
    let mut mode = new_mode;
    if let Ok(md) = std::fs::metadata(p) {
        #[cfg(unix)]
        {
            mode = std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o777;
        }
        #[cfg(windows)]
        let _ = md;
        let name = p.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let b = p.with_file_name(format!("{name}.sesa-bak-{}", Utc::now().format("%Y%m%d%H%M%S")));
        std::fs::copy(p, &b)?;
        backup = Some(b);
    }
    let tmp = p.with_file_name(format!(
        ".{}.sesa-tmp",
        p.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    ));
    #[cfg(unix)]
    {
        std::fs::write(&tmp, content)?;
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    }
    // Windows: the files are private
    #[cfg(windows)]
    {
        use std::io::Write;
        let _ = std::fs::remove_file(&tmp);
        sesa_platform::fs::create_private_file(&tmp)?.write_all(content.as_bytes())?;
    }
    std::fs::rename(&tmp, p)?;
    Ok(backup)
}

/// Private directory for the multiplexing sockets (`<ssh dir>/sesa-cm`); the whole `ControlPath`
/// must fit a Unix socket address, so a long ssh dir falls back to `$XDG_RUNTIME_DIR/sesa-cm`.
fn control_dir(sf: &SshFiles) -> Option<PathBuf> {
    let fits = |p: &PathBuf| p.as_os_str().len() <= sshconf::MAX_CONTROL_DIR;
    let near = sf.config.parent()?.join("sesa-cm");
    if fits(&near) {
        return Some(near);
    }
    let rt = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join("sesa-cm");
    fits(&rt).then_some(rt)
}

// ---------------------------------------------------------------- daemon access

/// Approver connection to the local daemon, `None` if it cannot be had.
async fn approver(ctx: &Ctx) -> Option<Client> {
    Client::connect_approver(&ctx.paths.socket, &ctx.paths.state_dir, ClientKind::Cli).await.ok()
}

/// What the local daemon told about the relays.
enum Daemon {
    /// Answered; reports per relay id.
    Running(Vec<sesa_client::proto::RelayReport>),
    /// No daemon answers.
    NotRunning,
    /// Answered, but refuses approver requests without a presence session (ADR 0023).
    PresenceRequired,
    /// Answered, but the CLI approver is switched off (`[approver] cli = false`).
    CliDisabled,
}

impl Daemon {
    /// State name used in the JSON output.
    const fn state(&self) -> &'static str {
        match self {
            Self::Running(_) => "running",
            Self::NotRunning => "not_running",
            Self::PresenceRequired => "presence_required",
            Self::CliDisabled => "cli_disabled",
        }
    }

    /// `"daemon"` of the JSON output: true when the daemon answered at all.
    const fn answered(&self) -> bool {
        !matches!(self, Self::NotRunning)
    }

    /// Relay reports, if the daemon answered.
    fn reports(&self) -> Option<&[sesa_client::proto::RelayReport]> {
        match self {
            Self::Running(v) => Some(v),
            _ => None,
        }
    }
}

/// Sorts the outcome of the status request into a [`Daemon`] state.
fn classify(r: Result<Vec<sesa_client::proto::RelayReport>, sesa_client::Error>) -> Daemon {
    use sesa_client::Error as E;
    match r {
        Ok(v) => Daemon::Running(v),
        Err(E::Server { code: sesa_client::proto::ErrorCode::PresenceRequired, .. }) => {
            Daemon::PresenceRequired
        }
        Err(E::Server { code: sesa_client::proto::ErrorCode::Forbidden, message })
            if message.starts_with(crate::ctx::CLI_DISABLED) =>
        {
            Daemon::CliDisabled
        }
        Err(_) => Daemon::NotRunning,
    }
}

/// Relay reports from the daemon. On a terminal (not --json) the presence check is asked once
/// first; without one a daemon that needs it yields `PresenceRequired`, not an error.
async fn relay_state(ctx: &Ctx) -> Daemon {
    let Some(c) = approver(ctx).await else {
        return Daemon::NotRunning;
    };
    if ctx.interactive() {
        // A refused or cancelled check shows up as `presence_required` below.
        let _ = crate::cmd::presence::ensure(ctx, &c).await;
    }
    // the GUI runs `remote list` every few seconds without a terminal: do not send a request
    // that is bound to be refused (and audited)
    if let Ok(p) = c.approver_presence().await
        && let Some(d) = refused_without_asking(&p)
    {
        return d;
    }
    classify(c.status_report(None).await.map(|r| r.relays))
}

/// The state the daemon would refuse a status request with, known from the presence answer.
fn refused_without_asking(p: &sesa_client::proto::ApproverPresenceInfo) -> Option<Daemon> {
    if p.class != sesa_client::proto::ApproverClassInfo::Cli {
        None
    } else if !p.cli_enabled {
        Some(Daemon::CliDisabled)
    } else if !p.presence_off && p.session.is_none() {
        Some(Daemon::PresenceRequired)
    } else {
        None
    }
}

// ---------------------------------------------------------------- remote scripts

/// Puts `s` in single quotes without escaping; only for values that cannot contain `'`.
fn q(s: &str) -> String {
    format!("'{s}'")
}

/// `upstream`: the socket of a stdio link; without it the forward of the ssh session is used.
fn pair_script(bin_dir: &str, upstream: Option<&str>) -> String {
    let up = upstream
        .map_or_else(String::new, |u| format!("SESA_UPSTREAM={}; export SESA_UPSTREAM\n", q(u)));
    format!(
        "PATH={}:\"$PATH\"; export PATH\n{up}echo '@@pair'\nsesa --json relay pair\necho \"@@pair_exit=$?\"\necho '@@status'\nsesa --json relay status\n",
        bin_dir_q(bin_dir)
    )
}

// ---------------------------------------------------------------- stdio links

/// Whether the links of this desktop go over `sesa link-stdio` (always on Windows).
fn stdio_links(ctx: &Ctx) -> bool {
    ctx.paths.config.as_ref().map_or_default(|c| c.ssh_forward.link).effective() == LinkMode::Stdio
}

/// How long a new link may take to log in and answer.
const LINK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// An approver connection for the link requests (they need no presence session, so this also
/// works without a terminal, e.g. run by the GUI).
async fn link_approver(ctx: &Ctx) -> Res<Client> {
    ctx.ensure_daemon().await;
    approver(ctx).await.ok_or_else(|| {
        err("the daemon on this computer is not running (it holds the link to the host)")
    })
}

/// Asks the daemon for the link and waits until it is up. A new or changed link needs a
/// presence check (or a Windows Hello confirmation); on a terminal it is asked for here.
async fn open_link(ctx: &Ctx, c: &Client, r: &Remote, fwd: &str) -> Res<String> {
    let set = || c.remote_link_set(&r.name, &r.ssh_host, r.ssh_config.as_deref(), &r.bin_dir, fwd);
    let mut info = match set().await {
        Err(sesa_client::Error::Server {
            code: sesa_client::proto::ErrorCode::PresenceRequired,
            ..
        }) if ctx.interactive() => {
            crate::cmd::presence::ensure(ctx, c).await?;
            set().await?
        }
        other => other?,
    };
    let start = std::time::Instant::now();
    loop {
        if info.state == "up" {
            return Ok(info.socket);
        }
        // `connecting` carries no error yet on the first attempt
        if info.state != "connecting" || start.elapsed() > LINK_WAIT {
            return Err(err(format!(
                "the link to {} did not come up: {}",
                r.ssh_host,
                info.last_error.as_deref().unwrap_or("timed out")
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        info = c
            .remote_links()
            .await?
            .into_iter()
            .find(|l| l.name == r.name)
            .ok_or_else(|| err("the link was removed meanwhile"))?;
    }
}

/// The links by name, if the daemon answers (without asking for a presence check).
async fn link_states(ctx: &Ctx) -> Vec<RemoteLinkInfo> {
    match approver(ctx).await {
        Some(c) => c.remote_links().await.unwrap_or_default(),
        None => Vec::new(),
    }
}

/// Remote script that prints the relay status as JSON.
fn status_script(bin_dir: &str) -> String {
    format!("PATH={}:\"$PATH\"; export PATH\nsesa --json relay status\n", bin_dir_q(bin_dir))
}

/// Remote script for `relay prune`.
fn prune_script(bin_dir: &str) -> String {
    format!("PATH={}:\"$PATH\"; export PATH\nsesa --json relay prune\n", bin_dir_q(bin_dir))
}

/// Bin dirs are absolute paths from the probe (no variables left); quote them anyway.
fn bin_dir_q(b: &str) -> String {
    q(b)
}

/// Text after `marker` up to the next `@@` marker.
fn section<'a>(out: &'a str, marker: &str) -> &'a str {
    let Some(i) = out.find(marker) else { return "" };
    let rest = &out[i + marker.len()..];
    rest.find("@@").map_or(rest, |j| &rest[..j])
}

/// Parsed result of the pair script.
struct PairResult {
    /// Relay agent id.
    relay_id: Option<String>,
    /// Granted trust level.
    trust: Option<String>,
    /// Desktop name.
    desktop: Option<String>,
    /// Was paired before.
    already: bool,
}

/// This ssh session's row, else the only one.
fn row_of_session(status: &Value) -> Option<&Value> {
    status.get("desktops")?.as_array()?.iter().find(|r| r["this_session"] == true).or_else(|| {
        let rows = status.get("desktops")?.as_array()?;
        if rows.len() == 1 { rows.first() } else { None }
    })
}

/// Parses the pair script output; fails if pairing failed.
fn parse_pair(out: &str) -> Res<PairResult> {
    let exit: i32 = section(out, "@@pair_exit=").trim().parse().unwrap_or(1);
    let status: Value =
        serde_json::from_str(section(out, "@@status").trim()).unwrap_or(Value::Null);
    let row = row_of_session(&status);
    let paired_row = row.filter(|r| r["paired"] == true);
    if exit == 0 {
        let pj: Value = serde_json::from_str(section(out, "@@pair").trim()).unwrap_or(Value::Null);
        return Ok(PairResult {
            relay_id: pj["relay_id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| paired_row.and_then(|r| r["relay_id"].as_str().map(str::to_owned))),
            trust: paired_row.and_then(|r| r["trust"].as_str().map(str::to_owned)),
            desktop: pj["desktop"].as_str().map(str::to_owned),
            already: false,
        });
    }
    if let Some(r) = paired_row {
        // `sesa relay pair` refuses a second pairing: the relay is already paired (idempotent).
        return Ok(PairResult {
            relay_id: r["relay_id"].as_str().map(str::to_owned),
            trust: r["trust"].as_str().map(str::to_owned),
            desktop: r["desktop"].as_str().map(str::to_owned),
            already: true,
        });
    }
    if exit == i32::from(EXIT_DENIED) {
        return Err(CliError::new(
            EXIT_DENIED,
            "the pairing was denied (or timed out) on this desktop",
        ));
    }
    Err(err(format!(
        "pairing failed (exit {exit}); is the ssh forward active and the daemon running on this desktop? See the messages above"
    ))
    .hint("run `sesa relay pair` on the remote host inside an ssh session with the forward to see the details"))
}

// ---------------------------------------------------------------- add

/// `sesa remote add`: installs sesa on the host and connects it to this daemon.
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of steps; splitting it would only scatter it"
)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
pub async fn add(ctx: &Ctx, a: RemoteAddArgs) -> Res<u8> {
    let stdio = stdio_links(ctx);
    let c = &a.common;
    let host = a.host.clone();
    valid_token(&host, "host")?;
    let name = a.name.clone().unwrap_or_else(|| host.clone());
    valid_token(&name, "name")?;
    let mut rep = Report::new(ctx, c.dry_run);
    let mut store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    if let Some(ex) = store.get(&name)
        && ex.ssh_host != host
    {
        return Err(err(format!(
            "the name {name} is already used for the host {}; choose another with --name",
            ex.ssh_host
        )));
    }
    let bin_arg = probe::normalize_bin_dir(&a.bin_dir).map_err(err)?;
    if !a.forward_dir.starts_with('/') || safe_remote_path(&a.forward_dir).is_err() {
        return Err(err(format!(
            "--forward-dir must be an absolute path (got {:?})",
            a.forward_dir
        )));
    }
    let sf = ssh_files(c.ssh_config.as_deref())?;
    let t = transport(ctx, &host, c.ssh_config.as_deref());

    // 1. Probe.
    let mut p = probe::probe(&t, &bin_arg).map_err(|e| {
        err(e).hint(format!(
            "check that `ssh {host}` works without a prompt (key or agent; accept the host key once with a normal `ssh {host}`)"
        ))
    })?;
    if p.os != "Linux" {
        return Err(err(format!("{host} runs {} (only Linux is supported)", p.os)));
    }
    let mut detail = format!(
        "user {}, {} {}, bin dir {}\nsesa: {}, sesad: {}",
        p.user,
        p.os,
        p.arch,
        p.bin_dir,
        p.sesa_version.as_deref().unwrap_or("not installed"),
        p.sesad_version.as_deref().unwrap_or("not installed"),
    );
    if p.host_version() != p.sesad_version.as_deref() {
        let _ = write!(detail, "\nsesad in use: {}", p.host_version().unwrap_or("?"));
    }
    let mut sshd_warning: Option<String> = None;
    match (&p.sshd_streamlocalbindunlink, &p.sshd_allowstreamlocalforwarding) {
        (None, None) => {
            detail.push_str("\nsshd settings are not readable (non-root)");
            sshd_warning = Some(
                "sshd StreamLocalBindUnlink unknown: set it to yes in sshd_config on the host (and keep AllowStreamLocalForwarding at its default yes); without it a stale forward socket can block the next ssh forward (docs/integration/remote-ssh.md)"
                    .to_owned(),
            );
        }
        (u, f) => {
            let _ = write!(
                detail,
                "\nsshd: StreamLocalBindUnlink {}, AllowStreamLocalForwarding {}",
                u.as_deref().unwrap_or("?"),
                f.as_deref().unwrap_or("?")
            );
            if u.as_deref() != Some("yes") {
                detail.push_str("\nwarning: without `StreamLocalBindUnlink yes` a stale socket after a dropped session blocks the next forward (docs/integration/remote-ssh.md)");
            }
            if matches!(f.as_deref(), Some("no" | "local")) {
                detail.push_str("\nwarning: AllowStreamLocalForwarding forbids remote forwards on this server; the relay cannot work");
            }
        }
    }
    rep.step("probe", "done", &format!("probed {host}"), Some(&detail));
    if let Some(w) = &sshd_warning {
        rep.step("sshd_streamlocalbindunlink", "warning", w, None);
    }

    if p.stale_bin_copy() {
        rep.step("stale_bin_copy", "warning", &probe::stale_copy_message(&host), None);
    }

    // 2. Binaries.
    // A managed host keeps its own sesa unless the user insists with `--install` (`--yes` alone
    // does not).
    let keep_own = p.managed() && !a.install;
    let src = probe::load_source(c.source.as_deref());
    let mut installed_version: Option<String> = None;
    let mut do_install = false;
    match (&src, a.no_install) {
        _ if keep_own => {
            if p.host_version().is_none() && p.sesa_in_path.is_none() {
                return Err(err(format!(
                    "{host}: {}, but no sesa was found there; repair it there or pass --install",
                    probe::managed_message(&host)
                )));
            }
            rep.step(
                "install",
                "warning",
                &format!(
                    "binaries not copied: {} (--install copies them anyway)",
                    probe::managed_message(&host)
                ),
                None,
            );
            installed_version = short_ver(p.host_version());
        }
        (_, true) => {
            if p.host_version().is_none() && p.sesa_in_path.is_none() {
                return Err(err("sesa is not installed on the host and --no-install was given"));
            }
            rep.step("install", "skipped", "binaries: --no-install", None);
        }
        (Err(e), false) => {
            if p.host_version().is_some() {
                rep.step(
                    "install",
                    "warning",
                    &format!("cannot check for newer binaries: {e}"),
                    None,
                );
            } else {
                return Err(err(e.clone()));
            }
        }
        (Ok(s), false) => {
            let rel = ver::relation(p.host_version(), &s.version);
            let sha_diff = s.files.iter().any(|(n, _, sha)| {
                (if *n == "sesa" { &p.sesa_sha } else { &p.sesad_sha }).as_deref()
                    != Some(sha.as_str())
            });
            // a newer copy in the bin dir is not overwritten either
            let newer_copy = p.sesad_version.is_some()
                && ver::relation(p.sesad_version.as_deref(), &s.version) == ver::Relation::Newer;
            let newer = rel == ver::Relation::Newer || newer_copy;
            do_install = !newer && (rel.needs_upgrade() || sha_diff);
            let gate = probe::source_gate(
                &s.version,
                s.explicit,
                p.host_version(),
                &sesa_core::version::current(),
            );
            if do_install {
                match gate {
                    probe::Gate::Refuse(m) => return Err(err(format!("{host}: {m}"))),
                    probe::Gate::Warn(m) => rep.step("source", "warning", &m, None),
                    probe::Gate::Allow => {}
                }
                if p.managed() {
                    rep.step(
                        "managed",
                        "warning",
                        &format!(
                            "installing anyway (--install): {}",
                            probe::managed_message(&host)
                        ),
                        None,
                    );
                }
                if !probe::bundle_runs_on(&p.arch) {
                    return Err(err(format!(
                        "the static binaries here ({}) do not run on {host} ({}); install sesa there by hand and use --no-install",
                        probe::BUNDLE_DIR,
                        p.arch
                    )));
                }
                let q = format!("Install sesa and sesad {} on {host} in {}?", s.version, p.bin_dir);
                if !(a.install || confirm(ctx, c, &q)? || c.dry_run) {
                    return Err(err(
                        "binaries need to be installed or updated: pass --install (or --yes), or use --no-install",
                    ));
                }
            } else {
                let have = if newer_copy { p.sesad_version.as_deref() } else { p.host_version() };
                let have = have.unwrap_or("?");
                let (state, title) = if newer {
                    (
                        "warning",
                        format!("not downgrading: the host has {have}, newer than {}", s.version),
                    )
                } else {
                    ("skipped", format!("binaries are current ({have})"))
                };
                rep.step("install", state, &title, None);
                installed_version = short_ver(p.host_version());
            }
        }
    }

    // Nothing copied to a managed host: pair and link with the sesa it uses, not with whatever
    // lies (or does not) in the bin dir.
    if !do_install
        && p.managed()
        && let Some(d) = &p.used_dir
    {
        p.bin_dir.clone_from(d);
    }

    // 3. Plan the local ssh files.
    let user = p.user.clone();
    let fwd_resolved = a.forward_dir.replace("%r", &user);
    safe_remote_path(&fwd_resolved).map_err(err)?;
    let cfg_file = format!("{}/config.toml", p.config_dir);
    safe_remote_path(&cfg_file).map_err(err)?;
    let cfg_text = read_opt(&sf.config)?;
    let managed_text = read_opt(&sf.managed)?;
    let has_block = managed_text.as_deref().is_some_and(|t| sshconf::hosts(t).contains(&host));
    // The directory of the multiplexing sockets, when the new block uses it.
    let mut control: Option<PathBuf> = None;
    let (managed_new, cfg_new) = if stdio {
        // The daemon holds the link: no forward in the ssh configuration (one left from an
        // earlier setup goes).
        let m = managed_text.as_deref().filter(|_| has_block).map(|t| sshconf::remove(t, &host).0);
        (m, None)
    } else {
        // Connection multiplexing: one connection (and one forward) per host for all terminals.
        let user_control = cfg_text.as_deref().and_then(|t| sshconf::find_user_control(t, &host));
        let control_dir = control_dir(&sf);
        let control_path = if user_control.is_some() {
            None
        } else {
            control_dir.as_ref().map(|d| format!("{}/%C", d.display()))
        };
        if let Some(l) = &user_control {
            rep.step(
            "ssh_control",
            "warning",
            &format!("your ssh config sets connection multiplexing for {host}; sesa does not override it. Make sure all sessions to the host share one connection (ControlMaster), otherwise a second terminal replaces the forward of the first"),
            Some(l),
        );
        } else if control_dir.is_none() {
            rep.step(
            "ssh_control",
            "warning",
            "no short private directory for the ControlPath socket was found; multiplexing is not configured, a second terminal replaces the forward of the first",
            None,
        );
        }
        let block = sshconf::Block {
            host: host.clone(),
            remote_path: format!("{}/upstream-%C.sock", a.forward_dir),
            local_socket: ctx.paths.socket.display().to_string(),
            control_path,
        };
        let own_forward = cfg_text.as_deref().and_then(|t| sshconf::find_user_forward(t, &host));
        if block.control_path.is_some() {
            control.clone_from(&control_dir);
        }
        if let Some(l) = &own_forward {
            rep.step(
            "ssh_config",
            "warning",
            &format!("your ssh config already forwards the sesa socket for {host}; not adding another forward"),
            Some(l),
        );
        }
        if own_forward.is_some() && !has_block {
            (None, None)
        } else {
            let m = sshconf::upsert(managed_text.as_deref().unwrap_or(""), &block);
            let inc = sshconf::include_line(&sf.managed, sf.default_config);
            let cfg_new = sshconf::ensure_include(cfg_text.as_deref().unwrap_or(""), &inc);
            ((managed_text.as_deref() != Some(m.as_str())).then_some(m), cfg_new)
        }
    };
    if let Some(m) = &managed_new {
        let d = diff::unified(
            &sf.managed.display().to_string(),
            managed_text.as_deref().unwrap_or(""),
            m,
        );
        rep.step(
            "ssh_managed",
            "done",
            &format!("managed ssh config {}", sf.managed.display()),
            Some(&d),
        );
    }
    if let Some(n) = &cfg_new {
        let d =
            diff::unified(&sf.config.display().to_string(), cfg_text.as_deref().unwrap_or(""), n);
        rep.step(
            "ssh_include",
            "done",
            &format!(
                "{} gets the line `{}` as its first line",
                sf.config.display(),
                n.lines().next().unwrap_or("")
            ),
            Some(&d),
        );
        if !c.dry_run
            && !confirm(
                ctx,
                c,
                &format!("Modify {} as shown above (a backup is kept)?", sf.config.display()),
            )?
        {
            return Err(err(format!(
                "{} must contain the Include line; confirm the change (--yes) or add `{}` as the first line yourself",
                sf.config.display(),
                n.lines().next().unwrap_or("")
            )));
        }
    }

    // 4. Remote config plan (read-only).
    let cur_cfg = if p.has_config {
        let o = t.script(&format!("cat {}", q(&cfg_file))).map_err(err)?;
        if !o.ok() {
            return Err(err(format!("cannot read {cfg_file}: {}", o.stderr)));
        }
        o.stdout
    } else {
        String::new()
    };
    let mut new_cfg = rconfig::merge_relay(&cur_cfg, &fwd_resolved).map_err(err)?;
    if a.ssh_agent {
        new_cfg = rconfig::merge_relay_ssh_agent(&new_cfg).map_err(err)?;
    }
    let cfg_changed = new_cfg != cur_cfg;

    // Dry run: print what would happen remotely and stop.
    if c.dry_run {
        if do_install && let Ok(s) = &src {
            {
                let list: Vec<String> = s
                    .files
                    .iter()
                    .map(|(n, d, sha)| {
                        format!(
                            "{n} ({} bytes, sha256 {}...) -> {}/{n}",
                            d.len(),
                            &sha[..12],
                            p.bin_dir
                        )
                    })
                    .collect();
                rep.step(
                    "install",
                    "done",
                    &format!("copy the static binaries {} from {}", s.version, s.dir.display()),
                    Some(&list.join("\n")),
                );
            }
        }
        rep.step(
            "remote_dir",
            "done",
            &format!("ssh {host}: mkdir -p -m 700 {fwd_resolved}"),
            None,
        );
        if cfg_changed {
            let d = diff::unified(&cfg_file, &cur_cfg, &new_cfg);
            rep.step(
                "remote_config",
                "done",
                &format!("update {cfg_file} on {host} (backup kept)"),
                Some(&d),
            );
        } else {
            rep.step(
                "remote_config",
                "skipped",
                &format!("{cfg_file} is already up to date ([relay])"),
                None,
            );
        }
        if stdio {
            rep.step(
                "link",
                "done",
                &format!("sesad keeps `ssh {host} sesa link-stdio` running for {fwd_resolved}"),
                None,
            );
        }
        rep.step(
            "pair",
            "done",
            &format!("ssh {host} sesa relay pair (waits for your approval on this desktop)"),
            None,
        );
        rep.step(
            "prune",
            "done",
            &format!("ssh {host} sesa relay prune (stale forward sockets of ended sessions)"),
            None,
        );
        rep.step(
            "record",
            "done",
            &format!("record {name} in {}", super::store::path(&ctx.paths.state_dir).display()),
            None,
        );
        let mut plan = json!({"dry_run": true, "name": name, "host": host});
        if stdio {
            // What the daemon will be asked to keep. The GUI sends this itself as the approver:
            // this command, run by the GUI, has no presence session (ADR 0023).
            plan["link_request"] = json!({
                "name": name, "host": host,
                "ssh_config": c.ssh_config.as_ref().map(|p| p.display().to_string()),
                "bin_dir": p.bin_dir, "forward_dir": fwd_resolved,
            });
        }
        return finish_add(ctx, &rep, &plan);
    }

    // ---- execute
    if do_install && let Ok(s) = &src {
        probe::install(&t, &p.bin_dir, s)
            .map_err(|e| err(e).hint("nothing was changed in your ssh config"))?;
        installed_version = Some(s.version.clone());
        rep.step(
            "install",
            "done",
            &format!("installed sesa and sesad {} in {}", s.version, p.bin_dir),
            None,
        );
    }
    let o = t
        .script(&format!("mkdir -p -m 700 {d} && chmod 700 {d}", d = q(&fwd_resolved)))
        .map_err(err)?;
    if !o.ok() {
        return Err(err(format!("cannot prepare {fwd_resolved} on {host}: {}", o.stderr)));
    }
    rep.step("remote_dir", "done", &format!("forward directory {fwd_resolved} (0700)"), None);
    if cfg_changed {
        write_remote_config(&t, &p, &cfg_file, &new_cfg)?;
        let d = diff::unified(&cfg_file, &cur_cfg, &new_cfg);
        rep.step("remote_config", "done", &format!("updated {cfg_file} on {host}"), Some(&d));
    } else {
        rep.step(
            "remote_config",
            "skipped",
            &format!("{cfg_file} is already up to date ([relay])"),
            None,
        );
    }
    if let Some(d) = &control {
        sesa_platform::fs::create_private_dir_all(d)?;
        sesa_platform::fs::set_private(d)?;
    }
    if let Some(m) = &managed_new {
        write_local(&sf.managed, m, 0o600)?;
    }
    if let Some(n) = &cfg_new {
        let b = write_local(&sf.config, n, 0o600)?;
        if let Some(b) = b {
            rep.step(
                "ssh_backup",
                "done",
                &format!("backup of the ssh config: {}", b.display()),
                None,
            );
        }
    }

    // 5. Pair through the link: the forward of the pairing session, or the daemon's stdio link.
    ctx.ensure_daemon().await;
    let mut rec = Remote {
        name: name.clone(),
        ssh_host: host.clone(),
        ssh_config: c.ssh_config.clone(),
        remote_user: user,
        bin_dir: p.bin_dir.clone(),
        forward_dir: a.forward_dir.clone(),
        version: installed_version.clone().or_else(|| short_ver(p.host_version())),
        // just probed, and what was installed is what is there now
        checked_at: Some(Utc::now()),
        managed: p.managed(),
        // what `--install` just copied next to the packaged one is such a copy, too
        stale_bin_copy: p.stale_bin_copy() || (do_install && p.managed()),
        relay_id: None,
        added_at: store.get(&name).map_or_else(Utc::now, |r| r.added_at),
        link: stdio.then(|| "stdio".to_owned()),
    };
    let (link, upstream) = if stdio {
        let o = t
            .script(&format!(
                "{} link-stdio --help >/dev/null 2>&1",
                q(&format!("{}/sesa", p.bin_dir))
            ))
            .map_err(err)?;
        if !o.ok() {
            return Err(err(format!(
                "update sesa on {host}: its version has no `sesa link-stdio`"
            )));
        }
        let c = link_approver(ctx).await?;
        match open_link(ctx, &c, &rec, &fwd_resolved).await {
            Ok(socket) => {
                rep.step(
                    "link",
                    "done",
                    &format!("sesad holds the link to {host} ({socket})"),
                    None,
                );
                (Some(c), Some(socket))
            }
            Err(e) => {
                // only a link this run added: re-adding must not delete a working one
                if store.get(&name).is_none() {
                    let _ = c.remote_link_remove(&name).await;
                }
                return Err(e);
            }
        }
    } else {
        (None, None)
    };
    if !ctx.json {
        let or_cli = if ctx.gui_only() { "" } else { ", or `sesa approve`" };
        eprintln!(
            "Pairing: approve the relay on this desktop (GUI Approvals page{or_cli}). Compare the fingerprint shown below."
        );
    }
    let paired = match t.script_with_forward(&pair_script(&p.bin_dir, upstream.as_deref())) {
        Ok(o) if o.code == 255 => {
            Err(err("ssh failed during the pairing session").hint("run `ssh <host>` once by hand"))
        }
        Ok(o) => parse_pair(&o.stdout),
        Err(e) => Err(err(e)),
    };
    let pr = match paired {
        Ok(pr) => pr,
        Err(e) => {
            // no half set-up link
            if let Some(c) = &link
                && store.get(&name).is_none()
            {
                let _ = c.remote_link_remove(&name).await;
            }
            return Err(e);
        }
    };
    rep.step(
        "pair",
        "done",
        &if pr.already {
            "relay was already paired".to_owned()
        } else {
            format!("paired the relay ({})", pr.relay_id.as_deref().unwrap_or("?"))
        },
        pr.trust.as_deref().map(|t| format!("trust: {t}")).as_deref(),
    );

    // 5b. The pairing session is over: its forward socket may be left behind (sshd without
    // StreamLocalBindUnlink) and would block the next ssh. Warning only.
    match t.script(&prune_script(&p.bin_dir)) {
        Ok(o) if o.ok() => {
            let removed: Vec<String> = serde_json::from_str::<Value>(o.stdout.trim())
                .ok()
                .and_then(|v| {
                    v["removed"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                })
                .unwrap_or_default();
            if removed.is_empty() {
                rep.step("prune", "skipped", "no stale forward sockets on the host", None);
            } else {
                rep.step(
                    "prune",
                    "done",
                    &format!("removed {} stale forward socket(s) on {host}", removed.len()),
                    Some(&removed.join("\n")),
                );
            }
        }
        Ok(o) => rep.step(
            "prune",
            "warning",
            "could not remove stale forward sockets on the host",
            Some(&format!(
                "run `sesa relay prune` there; {}",
                o.stderr.lines().next().unwrap_or("")
            )),
        ),
        Err(e) => rep.step(
            "prune",
            "warning",
            "could not remove stale forward sockets on the host",
            Some(&e),
        ),
    }

    // 6. Record.
    rec.relay_id.clone_from(&pr.relay_id);
    store.upsert(rec);
    store.save(&ctx.paths.state_dir).map_err(err)?;
    rep.step("record", "done", &format!("recorded {name}"), None);
    finish_add(
        ctx,
        &rep,
        &json!({
            "status": "ok", "name": name, "host": host, "remote_user": p.user,
            "link": if stdio { "stdio" } else { "forward" },
            "version": installed_version, "relay_id": pr.relay_id, "trust": pr.trust,
            "already_paired": pr.already, "desktop": pr.desktop,
        }),
    )
}

/// Prints the final result of `remote add`.
fn finish_add(ctx: &Ctx, rep: &Report, base: &Value) -> Res<u8> {
    if ctx.json {
        let mut v = base.clone();
        v["steps"] = Value::Array(rep.steps.clone());
        return print_json(&v);
    }
    if rep.dry {
        println!("dry run: nothing was changed");
    } else if base["link"] == "stdio" {
        println!(
            "remote {} is set up. sesad on this computer holds the link; run agents on {}.",
            base["name"].as_str().unwrap_or(""),
            base["host"].as_str().unwrap_or("")
        );
    } else {
        println!(
            "remote {} is set up. Open the forward with `ssh {}` (RemoteForward comes from the managed ssh config), then run agents there.",
            base["name"].as_str().unwrap_or(""),
            base["host"].as_str().unwrap_or("")
        );
    }
    Ok(EXIT_OK)
}

/// Replaces the remote config file, keeping a backup.
fn write_remote_config(t: &dyn Transport, p: &Probe, cfg_file: &str, content: &str) -> Res<()> {
    let tmp = format!("{cfg_file}.sesa-new");
    let o = t.script(&format!("mkdir -p -m 700 {}", q(&p.config_dir))).map_err(err)?;
    if !o.ok() {
        return Err(err(format!("cannot create {}: {}", p.config_dir, o.stderr)));
    }
    t.upload(&tmp, content.as_bytes()).map_err(err)?;
    let script = format!(
        "chmod 600 {tmp}\n[ -f {cfg} ] && cp -p {cfg} {cfg}.sesa-bak-{ts}\nmv -f {tmp} {cfg}\n",
        tmp = q(&tmp),
        cfg = q(cfg_file),
        ts = Utc::now().format("%Y%m%d%H%M%S")
    );
    let o = t.script(&script).map_err(err)?;
    if o.ok() { Ok(()) } else { Err(err(format!("cannot write {cfg_file}: {}", o.stderr))) }
}

// ---------------------------------------------------------------- list / status

/// Version of the sesa binaries that can be installed from here, if any.
fn installable() -> Option<String> {
    probe::find_dir(None).and_then(|(_, v)| v)
}

/// What a probe learned about a remote, kept in the record for `list` and the GUI.
fn remember(r: &mut Remote, p: &Probe) {
    r.version = short_ver(p.host_version());
    r.managed = p.managed();
    r.stale_bin_copy = p.stale_bin_copy();
    r.checked_at = Some(Utc::now());
}

/// Relays of the daemon that no record accounts for; `None` when the daemon did not tell.
fn orphans(
    relays: Option<&[sesa_client::proto::RelayReport]>,
    store: &Store,
) -> Option<Vec<sesa_client::proto::OrphanRelay>> {
    // A record without a relay id (older records, pairing output without one) may account for
    // any relay: no hint then, rather than one that tells to revoke a relay in use.
    if store.remotes.iter().any(|r| r.relay_id.is_none()) {
        return relays.map(|_| Vec::new());
    }
    let recorded: Vec<&str> = store.remotes.iter().filter_map(|r| r.relay_id.as_deref()).collect();
    relays.map(|v| sesa_client::proto::orphan_relays(v, &recorded))
}

/// Table output of [`orphans`].
fn warn_orphans(orphans: Option<&[sesa_client::proto::OrphanRelay]>) {
    let hint = sesa_client::proto::ORPHAN_RELAY_HINT;
    for o in orphans.into_iter().flatten() {
        eprintln!("sesa: relay {} ({}@{}): {hint}", o.relay_id, o.user, o.host);
    }
}

/// `sesa remote list`.
pub async fn list(ctx: &Ctx) -> Res<u8> {
    let store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    let daemon = relay_state(ctx).await;
    let relays = daemon.reports();
    let inst = installable();
    let links = if store.remotes.iter().any(|r| r.link.is_some()) {
        link_states(ctx).await
    } else {
        Vec::new()
    };
    let own = sesa_core::version::current();
    let local = inst.clone().unwrap_or(own);
    let rows: Vec<Value> = store
        .remotes
        .iter()
        .map(|r| {
            let rep = relays.and_then(|v| v.iter().find(|x| Some(x.id.to_string()) == r.relay_id));
            let rel = ver::relation(r.version.as_deref(), &local);
            json!({
                "name": r.name, "ssh_host": r.ssh_host, "remote_user": r.remote_user,
                "bin_dir": r.bin_dir, "forward_dir": r.forward_dir, "version": r.version,
                "relay_id": r.relay_id, "added_at": r.added_at,
                "upgrade_available": !r.managed && inst.is_some() && rel.needs_upgrade(),
                "managed": r.managed, "version_checked_at": r.checked_at,
                "stale_bin_copy": r.stale_bin_copy,
                "paired": relays.map(|_| rep.is_some()),
                "trust": rep.map(|x| x.trust.clone()),
                "connected": rep.map(|x| x.connected),
                "open_connections": rep.map(|x| x.open_connections),
                "last_seen": rep.and_then(|x| x.last_seen),
                "link": r.link,
                "link_state": links.iter().find(|l| l.name == r.name).map(|l| &l.state),
                "link_error": links.iter().find(|l| l.name == r.name).and_then(|l| l.last_error.as_ref()),
            })
        })
        .collect();
    let orphans = orphans(relays, &store);
    if ctx.json {
        let mut out = json!({
            "daemon": daemon.answered(), "daemon_state": daemon.state(),
            "installable_version": inst, "local_version": local, "remotes": rows,
        });
        if let Some(o) = orphans {
            out["orphan_relays"] = json!(o);
        }
        return print_json(&out);
    }
    warn_orphans(orphans.as_deref());
    if rows.is_empty() {
        println!("no remotes (add one with `sesa remote add <ssh-host>`)");
        return Ok(EXIT_OK);
    }
    match daemon {
        Daemon::NotRunning => {
            eprintln!("sesa: the daemon is not running: pairing state is not shown");
        }
        Daemon::PresenceRequired => {
            eprintln!("sesa: relay pairing: unknown (run `sesa approver unlock`)");
        }
        Daemon::CliDisabled => {
            eprintln!("sesa: relay pairing: not shown (the CLI approver is disabled; see the GUI)");
        }
        Daemon::Running(_) => {}
    }
    println!(
        "{:<16} {:<22} {:<10} {:<24} {:<9} {:<10} LAST SEEN",
        "NAME", "HOST", "USER", "VERSION", "TRUST", "FORWARD"
    );
    for r in &rows {
        if let Some(e) = r["link_error"].as_str() {
            eprintln!("sesa: link of {}: {e}", r["name"].as_str().unwrap_or(""));
        }
        let s = |k: &str| r[k].as_str().unwrap_or("-").to_owned();
        println!(
            "{:<16} {:<22} {:<10} {:<24} {:<9} {:<10} {}",
            s("name"),
            s("ssh_host"),
            s("remote_user"),
            format!(
                "{}{}",
                s("version"),
                if r["upgrade_available"] == true { " (upgrade)" } else { "" }
            ),
            match r["paired"].as_bool() {
                Some(true) => s("trust"),
                Some(false) => "unpaired".into(),
                None => "?".into(),
            },
            match (r["link_state"].as_str(), r["connected"].as_bool()) {
                (Some(s), _) if s != "up" => s,
                (_, Some(true)) => "live",
                (Some(_), _) => "up",
                (None, Some(false)) => "down",
                (None, None) => "?",
            },
            r["last_seen"].as_str().unwrap_or("-")
        );
    }
    Ok(EXIT_OK)
}

/// Keeps what `status` read from the hosts in the records.
fn remember_probes(ctx: &Ctx, probed: Vec<(String, Probe)>) -> Res<()> {
    if probed.is_empty() {
        return Ok(());
    }
    // Reloaded: the probes take a while, and another command may have changed the file.
    let mut store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    for (name, p) in probed {
        if let Some(mut r) = store.get(&name).cloned() {
            remember(&mut r, &p);
            store.upsert(r);
        }
    }
    store.save(&ctx.paths.state_dir).map_err(err)
}

/// The human output of `status`.
fn print_status(out: &[Value], inst: &str) {
    if out.is_empty() {
        println!("no remotes");
    }
    for v in out {
        if v["reachable"] == true {
            println!(
                "{}: reachable; version {} (local {}, {}); forward {}; relay {} {}",
                v["name"].as_str().unwrap_or(""),
                v["remote_version"].as_str().unwrap_or("not installed"),
                inst,
                v["relation"].as_str().unwrap_or("?"),
                if v["forward_live"] == true {
                    "live".to_owned()
                } else if let Some(l) = v.get("link") {
                    format!(
                        "not open (link of sesad: {}{})",
                        l["state"].as_str().unwrap_or("unknown, is the daemon running?"),
                        l["last_error"].as_str().map_or_default(|e| format!(": {e}"))
                    )
                } else {
                    "not open (no ssh session with the forward)".to_owned()
                },
                if v["paired"] == true { "paired" } else { "NOT paired" },
                v["trust"].as_str().map_or_default(|t| format!("({t})")),
            );
            if v["managed"] == true {
                println!("  {}", probe::managed_message(v["name"].as_str().unwrap_or("this host")));
            }
            if v["stale_bin_copy"] == true {
                println!(
                    "  warning: {}",
                    probe::stale_copy_message(v["name"].as_str().unwrap_or("this host"))
                );
            }
            if let Some(a) = v["stale_forwards"].as_array().filter(|a| !a.is_empty()) {
                println!(
                    "  stale forward sockets on the host ({}): the relay removes them within 10 s, or run `sesa relay prune` there; if this repeats set `StreamLocalBindUnlink yes` in sshd_config",
                    a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
                );
            }
        } else {
            println!(
                "{}: NOT reachable: {}",
                v["name"].as_str().unwrap_or(""),
                v["error"].as_str().unwrap_or("")
            );
        }
    }
}

/// `sesa remote status`: probes one or all remotes and returns a failing exit code if one is not well.
pub async fn status(ctx: &Ctx, name: Option<String>) -> Res<u8> {
    let store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    let recs: Vec<&Remote> = match &name {
        Some(n) => vec![store.get(n).ok_or_else(|| err(format!("no remote named {n}")))?],
        None => store.remotes.iter().collect(),
    };
    let inst = installable().unwrap_or_else(sesa_core::version::current);
    let mut out = Vec::new();
    let mut probed = Vec::new();
    let mut worst = EXIT_OK;
    for r in recs {
        let t = transport(ctx, &r.ssh_host, r.ssh_config.as_deref());
        let mut v = json!({"name": r.name, "ssh_host": r.ssh_host, "local_version": inst});
        if r.link.is_some() {
            let l = link_states(ctx).await.into_iter().find(|l| l.name == r.name);
            v["link"] = json!(l);
        }
        match t.script(&status_script(&r.bin_dir)) {
            Ok(o) if o.code != 255 => {
                let st: Value = serde_json::from_str(o.stdout.trim()).unwrap_or(Value::Null);
                let rows = st["desktops"].as_array().cloned().unwrap_or_default();
                let mine =
                    rows.iter().find(|d| d["relay_id"].as_str() == r.relay_id.as_deref()).cloned();
                let pv = probe::probe(&t, &r.bin_dir).ok();
                let rv = pv.as_ref().and_then(|p| short_ver(p.host_version()));
                if let Some(p) = &pv {
                    v["managed"] = json!(p.managed());
                    v["stale_bin_copy"] = json!(p.stale_bin_copy());
                    probed.push((r.name.clone(), p.clone()));
                }
                v["reachable"] = json!(true);
                v["remote_version"] = json!(rv);
                v["relation"] = json!(ver::relation(rv.as_deref(), &inst));
                v["forward_live"] = json!(mine.as_ref().is_some_and(|d| d["forward_live"] == true));
                v["paired"] = json!(mine.as_ref().is_some_and(|d| d["paired"] == true));
                v["trust"] = mine.as_ref().map_or(Value::Null, |d| d["trust"].clone());
                v["stale_forwards"] = st["stale_forwards"].clone();
                v["relay_status"] = st;
            }
            Ok(o) => {
                v["reachable"] = json!(false);
                v["error"] = json!(o.stderr);
                worst = EXIT_UNREACHABLE;
            }
            Err(e) => {
                v["reachable"] = json!(false);
                v["error"] = json!(e);
                worst = EXIT_UNREACHABLE;
            }
        }
        out.push(v);
    }
    remember_probes(ctx, probed)?;
    if ctx.json {
        print_json(&json!({"remotes": out}))?;
        return Ok(worst);
    }
    print_status(&out, &inst);
    Ok(worst)
}

// ---------------------------------------------------------------- upgrade

/// `sesa remote upgrade`: installs the current binaries on one or all remotes.
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of steps; splitting it would only scatter it"
)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
pub async fn upgrade(ctx: &Ctx, a: RemoteUpgradeArgs) -> Res<u8> {
    let c = &a.common;
    let mut store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    let names: Vec<String> = match (&a.name, a.all) {
        (Some(n), _) => vec![n.clone()],
        (None, true) => store.remotes.iter().map(|r| r.name.clone()).collect(),
        (None, false) => return Err(err("name a remote or use --all")),
    };
    let src = probe::load_source(c.source.as_deref()).map_err(err)?;
    let mut rep = Report::new(ctx, c.dry_run);
    let mut results = Vec::new();
    let own = sesa_core::version::current();
    for n in names {
        let r = store.get(&n).cloned().ok_or_else(|| err(format!("no remote named {n}")))?;
        let t = transport(ctx, &r.ssh_host, r.ssh_config.as_deref());
        let p = probe::probe(&t, &r.bin_dir).map_err(|e| err(format!("{n}: {e}")))?;
        let mut seen = r.clone();
        remember(&mut seen, &p);
        if !c.dry_run {
            store.upsert(seen.clone());
            store.save(&ctx.paths.state_dir).map_err(err)?;
        }
        // A host that cannot be upgraded fails a single upgrade and is skipped by `--all`.
        let refuse = |rep: &mut Report, results: &mut Vec<Value>, why: String| -> Res<()> {
            if !a.all {
                return Err(err(why));
            }
            rep.step("upgrade", "warning", &format!("{n}: skipped: {why}"), None);
            results.push(json!({
                "name": n, "upgraded": false, "managed": p.managed(), "reason": why,
                "version": short_ver(p.host_version()),
            }));
            Ok(())
        };
        if p.managed() {
            refuse(&mut rep, &mut results, probe::managed_message(&n))?;
            continue;
        }
        let gate = probe::source_gate(&src.version, src.explicit, p.host_version(), &own);
        let rel = ver::relation(p.host_version(), &src.version);
        // a newer host is refused (an older-than-this-program source only when it would be copied)
        if rel == ver::Relation::Newer
            && let probe::Gate::Refuse(why) = &gate
        {
            refuse(&mut rep, &mut results, why.clone())?;
            continue;
        }
        let sha_diff = src.files.iter().any(|(nm, _, sha)| {
            (if *nm == "sesa" { &p.sesa_sha } else { &p.sesad_sha }).as_deref()
                != Some(sha.as_str())
        });
        if !(rel.needs_upgrade() || sha_diff) {
            rep.step(
                "upgrade",
                "skipped",
                &format!("{n}: already current ({})", p.host_version().unwrap_or("?")),
                None,
            );
            results.push(
                json!({"name": n, "upgraded": false, "version": short_ver(p.host_version())}),
            );
            continue;
        }
        match gate {
            probe::Gate::Refuse(why) => {
                refuse(&mut rep, &mut results, why)?;
                continue;
            }
            probe::Gate::Warn(m) => rep.step("upgrade", "warning", &format!("{n}: {m}"), None),
            probe::Gate::Allow => {}
        }
        let title =
            format!("{n}: {} -> {}", p.host_version().unwrap_or("not installed"), src.version);
        if c.dry_run {
            rep.step(
                "upgrade",
                "done",
                &format!("{title} (copy binaries to {}, restart the relay)", p.bin_dir),
                None,
            );
            results.push(json!({"name": n, "upgraded": false, "planned": true}));
            continue;
        }
        if !confirm(ctx, c, &format!("Upgrade {title}? The relay on the host is restarted."))? {
            return Err(err("not confirmed (use --yes)"));
        }
        probe::install(&t, &p.bin_dir, &src).map_err(|e| err(format!("{n}: {e}")))?;
        let script =
            probe::restart_relay_script(&p.bin_dir, probe::RelayAction::Restart).map_err(err)?;
        let relay_restarted = match t.script(&script) {
            Ok(o) if o.ok() => true,
            Ok(o) => {
                let m = format!("{n}: the relay was not restarted: {}", o.stderr);
                rep.step("relay", "warning", &m, None);
                false
            }
            Err(e) => {
                rep.step(
                    "relay",
                    "warning",
                    &format!("{n}: the relay was not restarted: {e}"),
                    None,
                );
                false
            }
        };
        if r.link.is_some() {
            // the running `link-stdio` is the old binary: connect again
            let fwd = r.forward_dir.replace("%r", &r.remote_user);
            let restarted = match link_approver(ctx).await {
                Ok(c) => open_link(ctx, &c, &r, &fwd).await.map(|_| ()),
                Err(e) => Err(e),
            };
            if let Err(e) = restarted {
                rep.step(
                    "link",
                    "warning",
                    &format!("{n}: the link was not restarted: {}", e.msg),
                    None,
                );
            }
        }
        let mut upd = seen;
        upd.version = Some(src.version.clone());
        store.upsert(upd);
        store.save(&ctx.paths.state_dir).map_err(err)?;
        let relay = if relay_restarted { ", relay restarted" } else { "" };
        rep.step("upgrade", "done", &format!("{title}: done{relay}"), None);
        results.push(json!({"name": n, "upgraded": true, "version": src.version}));
    }
    if ctx.json {
        return print_json(
            &json!({"status": "ok", "dry_run": c.dry_run, "remotes": results, "steps": rep.steps}),
        );
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------- remove

/// `sesa remote remove`: undoes `add` here and on the host.
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of steps; splitting it would only scatter it"
)]
#[expect(
    clippy::many_single_char_names,
    reason = "short names follow the flag and field names in a narrow scope"
)]
pub async fn remove(ctx: &Ctx, a: RemoteRemoveArgs) -> Res<u8> {
    let c = &a.common;
    let mut store = Store::load(&ctx.paths.state_dir).map_err(err)?;
    let r =
        store.get(&a.name).cloned().ok_or_else(|| err(format!("no remote named {}", a.name)))?;
    let mut rep = Report::new(ctx, c.dry_run);
    let sf = ssh_files(c.ssh_config.as_deref().or(r.ssh_config.as_deref()))?;

    // The stdio link the daemon holds.
    if r.link.is_some() {
        if !c.dry_run {
            match link_approver(ctx).await {
                Ok(cl) => {
                    let _ = cl.remote_link_remove(&r.name).await;
                }
                Err(e) => return Err(e),
            }
        }
        rep.step("link", "done", "ended the link of sesad to the host", None);
    }

    // Managed ssh config block. The multiplexing master (and its forward) is closed first.
    if !c.dry_run && !cfg!(windows) {
        transport(ctx, &r.ssh_host, r.ssh_config.as_deref()).close_master();
    }
    match read_opt(&sf.managed)? {
        Some(m) => {
            let (new, found) = sshconf::remove(&m, &r.ssh_host);
            if found {
                let d = diff::unified(&sf.managed.display().to_string(), &m, &new);
                if !c.dry_run {
                    if sshconf::is_empty(&new) {
                        write_local(&sf.managed, &new, 0o600)?;
                        std::fs::remove_file(&sf.managed)?;
                    } else {
                        write_local(&sf.managed, &new, 0o600)?;
                    }
                }
                rep.step(
                    "ssh_managed",
                    "done",
                    &format!(
                        "removed the Host block of {} from {}",
                        r.ssh_host,
                        sf.managed.display()
                    ),
                    Some(&d),
                );
            } else {
                rep.step("ssh_managed", "skipped", "no managed ssh block for this host", None);
            }
        }
        None => rep.step("ssh_managed", "skipped", "no managed ssh config file", None),
    }

    // Remote uninstall (before revoking: it reads the relay status). Best effort.
    if a.uninstall {
        let t = transport(ctx, &r.ssh_host, r.ssh_config.as_deref());
        match uninstall_remote(ctx, c, &t, &r, &mut rep) {
            Ok(()) => {}
            Err(e) => rep.step(
                "uninstall",
                "warning",
                &format!("remote uninstall skipped: {}", e.msg),
                None,
            ),
        }
    }

    // Revoke the relay on this desktop.
    let mut revoked = false;
    if a.keep_pairing {
        rep.step(
            "revoke",
            "skipped",
            "--keep-pairing: the relay stays paired on this desktop",
            None,
        );
    } else if let Some(id) = &r.relay_id {
        if c.dry_run {
            rep.step(
                "revoke",
                "done",
                &format!("revoke relay {id} on this desktop (sesa agents remove)"),
                None,
            );
        } else if let Some(cl) = approver(ctx).await {
            match id.parse() {
                Ok(aid) => match cl.remove_agent(aid).await {
                    Ok(()) => {
                        revoked = true;
                        rep.step("revoke", "done", &format!("revoked relay {id}"), None);
                    }
                    Err(e) => rep.step(
                        "revoke",
                        "warning",
                        &format!("relay {id}: {e} (already removed?)"),
                        None,
                    ),
                },
                Err(_) => rep.step("revoke", "warning", &format!("invalid relay id {id}"), None),
            }
        } else {
            rep.step(
                "revoke",
                "warning",
                &format!("the daemon is not running: revoke later with `sesa agents remove {id}`"),
                None,
            );
        }
    } else {
        rep.step("revoke", "skipped", "no relay id recorded", None);
    }

    if !c.dry_run {
        store.remove(&a.name);
        store.save(&ctx.paths.state_dir).map_err(err)?;
    }
    rep.step("record", "done", &format!("removed the record {}", a.name), None);
    if ctx.json {
        return print_json(
            &json!({"status": "ok", "name": a.name, "dry_run": c.dry_run, "revoked": revoked, "steps": rep.steps}),
        );
    }
    println!("{}", if c.dry_run { "dry run: nothing was changed" } else { "removed" });
    Ok(EXIT_OK)
}

/// The bin dir of a managed host can be where its own sesa lives: that is not ours to delete.
fn hosts_own_sesa(t: &dyn Transport, record: &Remote) -> Res<bool> {
    if !record.managed {
        return Ok(false);
    }
    let found = probe::probe(t, &record.bin_dir).map_err(err)?;
    Ok(found.managed() && found.used_dir.as_deref() == Some(record.bin_dir.as_str()))
}

/// Removes relay configuration and binaries from the remote.
fn uninstall_remote(
    ctx: &Ctx,
    c: &RemoteCommon,
    t: &RealSsh,
    r: &Remote,
    rep: &mut Report,
) -> Res<()> {
    let o = t.script(&status_script(&r.bin_dir)).map_err(err)?;
    if o.code == 255 {
        return Err(err(format!("{} is not reachable: {}", r.ssh_host, o.stderr)));
    }
    let st: Value = serde_json::from_str(o.stdout.trim()).unwrap_or(Value::Null);
    let rows = st["desktops"].as_array().cloned().unwrap_or_default();
    let key = rows
        .iter()
        .find(|d| d["relay_id"].as_str() == r.relay_id.as_deref() && r.relay_id.is_some())
        .and_then(|d| d["key_file"].as_str().map(str::to_owned));
    let others = rows
        .iter()
        .filter(|d| d["key_file"].as_str().is_some() && d["key_file"].as_str() != key.as_deref())
        .count();
    let own_sesa = hosts_own_sesa(t, r)?;
    let q2 = format!(
        "Delete the relay key{} on {}?",
        if others == 0 && own_sesa {
            ", the [relay] section and the forward directory"
        } else if others == 0 {
            ", the binaries, the [relay] section and the forward directory"
        } else {
            ""
        },
        r.ssh_host
    );
    if c.dry_run {
        rep.step(
            "uninstall",
            "done",
            &format!("{q2} ({others} other desktop key(s) on the host)"),
            None,
        );
        return Ok(());
    }
    if !confirm(ctx, c, &q2)? {
        rep.step("uninstall", "skipped", "remote uninstall not confirmed", None);
        return Ok(());
    }
    let mut script = String::new();
    if let Some(k) = &key {
        safe_remote_path(k).map_err(err)?;
        let _ = writeln!(script, "rm -f {}", q(k));
    }
    if others == 0 {
        let cfg_dir = key.as_deref().and_then(|k| {
            Path::new(k).parent().and_then(Path::parent).map(|p| p.display().to_string())
        });
        if !own_sesa {
            let stop = probe::RelayAction::Stop;
            script.push_str(&probe::restart_relay_script(&r.bin_dir, stop).map_err(err)?);
        }
        let fwd = r.forward_dir.replace("%r", &r.remote_user);
        safe_remote_path(&fwd).map_err(err)?;
        if !own_sesa {
            let dir = q(&r.bin_dir);
            let _ = writeln!(script, "rm -f {dir}/sesa {dir}/sesad\nrmdir {dir} 2>/dev/null");
        }
        let _ = write!(
            script,
            "rm -f {f}/upstream-*.sock 2>/dev/null\nrmdir {f} 2>/dev/null\nrmdir {c}/relays 2>/dev/null\n",
            f = q(&fwd),
            c = q(cfg_dir.as_deref().unwrap_or("/nonexistent")),
        );
        // Config: drop the [relay] section (with a backup).
        if let Some(cd) = &cfg_dir {
            let file = format!("{cd}/config.toml");
            let cur = t.script(&format!("cat {} 2>/dev/null", q(&file))).map_err(err)?.stdout;
            let new = rconfig::remove_relay(&cur);
            if new != cur {
                write_remote_config_raw(t, &file, &new)?;
            }
        }
    }
    let o = t.script(&script).map_err(err)?;
    if !o.ok() {
        return Err(err(format!("remote uninstall failed: {}", o.stderr)));
    }
    rep.step(
        "uninstall",
        "done",
        &format!(
            "removed the relay key{} on {}",
            match (others, own_sesa) {
                (0, false) => ", binaries and relay config",
                (0, true) => " and relay config",
                _ => "",
            },
            r.ssh_host
        ),
        None,
    );
    Ok(())
}

/// Uploads a file over the remote config, keeping a backup.
fn write_remote_config_raw(t: &dyn Transport, file: &str, content: &str) -> Res<()> {
    let tmp = format!("{file}.sesa-new");
    t.upload(&tmp, content.as_bytes()).map_err(err)?;
    let o = t
        .script(&format!(
            "chmod 600 {tmp}\ncp -p {f} {f}.sesa-bak-{ts}\nmv -f {tmp} {f}\n",
            tmp = q(&tmp),
            f = q(file),
            ts = Utc::now().format("%Y%m%d%H%M%S")
        ))
        .map_err(err)?;
    if o.ok() { Ok(()) } else { Err(err(o.stderr)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_status_request_without_a_presence_session() {
        use sesa_client::proto::{ApproverClassInfo, ApproverPresenceInfo};
        let mut p = ApproverPresenceInfo {
            class: ApproverClassInfo::Cli,
            cli_enabled: true,
            presence_off: false,
            methods: Vec::new(),
            session: None,
        };
        assert!(matches!(refused_without_asking(&p), Some(Daemon::PresenceRequired)));
        p.presence_off = true;
        assert!(refused_without_asking(&p).is_none());
        p.cli_enabled = false;
        assert!(matches!(refused_without_asking(&p), Some(Daemon::CliDisabled)));
    }

    #[test]
    fn daemon_states() {
        use sesa_client::Error as E;
        use sesa_client::proto::ErrorCode;
        let d = classify(Ok(Vec::new()));
        assert_eq!((d.state(), d.answered()), ("running", true));
        let d = classify(Err(E::Server {
            code: ErrorCode::PresenceRequired,
            message: "presence required".into(),
        }));
        assert_eq!((d.state(), d.answered()), ("presence_required", true));
        assert!(d.reports().is_none());
        let d = classify(Err(E::Config("x".into())));
        assert_eq!((d.state(), d.answered()), ("not_running", false));
    }

    #[test]
    fn host_validation() {
        assert!(valid_token("build.example.org", "host").is_ok());
        assert!(valid_token("me@build", "host").is_err());
        assert!(valid_token("-oProxyCommand=x", "host").is_err());
        assert!(valid_token("a b", "host").is_err());
        assert!(valid_token("", "host").is_err());
    }

    #[test]
    fn pair_output_parsing() {
        let ok = "@@pair\n{\"relay_id\":\"r1\",\"desktop\":\"laptop\"}\n@@pair_exit=0\n@@status\n{\"desktops\":[{\"this_session\":true,\"paired\":true,\"relay_id\":\"r1\",\"trust\":\"shared\"}]}\n";
        let r = parse_pair(ok).unwrap();
        assert_eq!(r.relay_id.as_deref(), Some("r1"));
        assert_eq!(r.trust.as_deref(), Some("shared"));
        assert!(!r.already);
        let already = "@@pair\n@@pair_exit=1\n@@status\n{\"desktops\":[{\"this_session\":true,\"paired\":true,\"relay_id\":\"r1\",\"trust\":\"personal\"}]}\n";
        assert!(parse_pair(already).unwrap().already);
        let denied = "@@pair\n@@pair_exit=3\n@@status\n{\"desktops\":[]}\n";
        assert_eq!(parse_pair(denied).err().unwrap().code, EXIT_DENIED);
        let broken = "@@pair\n@@pair_exit=1\n@@status\n\n";
        assert!(parse_pair(broken).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn local_write_keeps_mode_and_backs_up() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config");
        std::fs::write(&p, "old\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let b = write_local(&p, "new\n", 0o600).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "old\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        let n = d.path().join("config.d/sesa");
        assert!(write_local(&n, "x", 0o600).unwrap().is_none());
        assert_eq!(
            std::fs::metadata(n.parent().unwrap()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

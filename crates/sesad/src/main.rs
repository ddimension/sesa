//! `sesad [--config P] [--state-dir D] [--socket S] [--mock] [--foreground]`, `sesad --hub`,
//! `sesad --relay`
//!
//! Windows: the desktop daemon only (the hub and relay side run on Linux, ADR 0040), plus
//! `--install-autostart` / `--remove-autostart` (the logon task) and `--no-console`.
//!
//! macOS: `--install-autostart` / `--remove-autostart` handle the launchd agent.

use std::path::PathBuf;
use std::sync::Arc;

use sesa_core::config::{Config, Dirs};
use sesa_platform::statelock;
use sesad::accounts::BackendFactory;
use sesad::{Daemon, DaemonOptions, hardening};

/// Parsed command line.
#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "command line flags")]
struct Cli {
    /// `--config`.
    config: Option<PathBuf>,
    /// `--state-dir`.
    state_dir: Option<PathBuf>,
    /// `--socket`.
    socket: Option<PathBuf>,
    /// `--mock` backends.
    mock: bool,
    /// `--accept-config`.
    accept_config: bool,
    /// `--relay`.
    relay: bool,
    /// `--hub`.
    hub: bool,
    /// `--upstream` (relay).
    upstream: Option<PathBuf>,
    /// `--relay-key` (relay).
    relay_key: Option<PathBuf>,
    /// Windows: give up the console and log to `sesad.log` (the logon task).
    no_console: bool,
    /// `--install-autostart`.
    install_autostart: bool,
    /// `--remove-autostart`.
    remove_autostart: bool,
}

/// Help and error text.
const USAGE: &str = "usage: sesad [--config PATH] [--state-dir DIR] [--socket PATH] [--mock] [--accept-config] [--foreground]\n       sesad --hub [--config PATH] [--state-dir DIR] [--socket PATH]
       sesad --relay [--upstream PATH] [--relay-key PATH] [--socket PATH] [--config PATH]\n       sesad --install-autostart | --remove-autostart   (Windows: task at logon, macOS: launchd agent)\n       sesad --version | -h | --help";

/// Parses the arguments; prints and exits for version and help.
fn parse_args() -> Result<Cli, String> {
    let mut cli = Cli::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--config" => cli.config = Some(val("--config")?.into()),
            "--state-dir" => cli.state_dir = Some(val("--state-dir")?.into()),
            "--socket" => cli.socket = Some(val("--socket")?.into()),
            "--mock" => cli.mock = true,
            "--accept-config" => cli.accept_config = true,
            "--relay" => cli.relay = true,
            "--hub" => cli.hub = true,
            "--upstream" => cli.upstream = Some(val("--upstream")?.into()),
            "--relay-key" => cli.relay_key = Some(val("--relay-key")?.into()),
            "--foreground" => {} // the only mode in Phase 1
            "--no-console" => cli.no_console = true,
            "--install-autostart" => cli.install_autostart = true,
            "--remove-autostart" => cli.remove_autostart = true,
            "-V" | "--version" => {
                println!("sesad {}", sesa_core::version::build_version());
                std::process::exit(0);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(cli)
}

/// The backend factory for `--mock` or the real backend, as far as this build has it.
#[expect(
    clippy::unnecessary_wraps,
    reason = "it fails in builds without one of the backend features"
)]
fn factory(mock: bool, config: &Config) -> Result<Arc<dyn BackendFactory>, String> {
    let _ = config; // only the real backend reads the configuration
    if mock {
        #[cfg(feature = "mock")]
        return Ok(Arc::new(sesad::accounts::MockFactory::new()));
        #[cfg(not(feature = "mock"))]
        return Err("this build has no mock backend (feature `mock`)".into());
    }
    #[cfg(feature = "sdk")]
    return Ok(Arc::new(sesad::accounts::SdkFactory {
        poll_interval: config.sync.poll_interval(),
    }));
    #[cfg(not(feature = "sdk"))]
    Err("this build has no real backend (feature `sdk`); run with --mock".into())
}

/// Sets up logging to the file, else to stdout; `RUST_LOG` sets the level.
fn init_logging(log_file: Option<std::fs::File>) {
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|s| s.parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    let builder = tracing_subscriber::fmt().with_max_level(level).with_target(false);
    match log_file {
        Some(f) => builder.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        // The log usually goes to `sesad.log` (autostart): no escape codes there.
        None => builder.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout())).init(),
    }
}

/// `--no-console` (Windows, started by the logon task): detach from the console that came with
/// the process and log to `<state dir>\sesad.log`, as the autostart of the clients does.
#[cfg(windows)]
fn leave_console(cli: &Cli) -> Option<std::fs::File> {
    if !cli.no_console {
        return None;
    }
    // SAFETY: plain call; without a console it only fails.
    #[expect(unsafe_code, reason = "std has no FreeConsole")]
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole()
    };
    let dir = cli.state_dir.clone().or_else(|| Dirs::from_env().ok().map(|d| d.state_dir))?;
    sesa_platform::fs::create_private_dir_all(&dir).ok()?;
    let log = dir.join("sesad.log");
    if std::fs::metadata(&log).is_ok_and(|m| m.len() > 10 * 1024 * 1024) {
        let _ = std::fs::rename(&log, dir.join("sesad.log.1"));
    }
    std::fs::OpenOptions::new().create(true).append(true).open(log).ok()
}

/// Unix has no console to give up: no log file.
#[cfg(not(windows))]
const fn leave_console(cli: &Cli) -> Option<std::fs::File> {
    let _ = cli.no_console;
    None
}

/// `--install-autostart` / `--remove-autostart`.
#[cfg(windows)]
fn autostart(cli: &Cli) -> Result<(), String> {
    if cli.remove_autostart {
        // first: a removal that was asked for is never undone by the GUI
        record_logon_task();
        sesad::autostart::remove().map_err(|e| e.to_string())?;
        println!("the logon task of sesad is removed");
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let name = sesad::autostart::install(&exe).map_err(|e| e.to_string())?;
    record_logon_task();
    println!("sesad starts at logon (scheduled task {name})");
    Ok(())
}

/// Marks that this user's logon task was handled, so the GUI does not set it up (again).
#[cfg(windows)]
fn record_logon_task() {
    let res = sesa_platform::dirs::standard_dirs()
        .ok_or_else(|| std::io::Error::other("no home directory"))
        .and_then(|d| sesa_platform::user::record_logon_task(&d.state_dir));
    if let Err(e) = res {
        eprintln!("sesad: cannot record the logon task choice: {e}");
    }
}

/// `--install-autostart` / `--remove-autostart`: the launchd agent. The configuration (and
/// `--relay` / `--hub`) decides which one: desktop daemon, headless hub or relay.
#[cfg(target_os = "macos")]
fn autostart(cli: &Cli) -> Result<(), String> {
    use sesad::autostart::AgentKind;
    if cli.remove_autostart {
        sesad::autostart::remove().map_err(|e| e.to_string())?;
        println!("the launchd agent of sesad is removed");
        return Ok(());
    }
    // launchd starts the agent in `/`: only absolute paths go into the plist.
    let paths = sesad::autostart::AgentPaths {
        config: cli.config.as_deref(),
        state_dir: cli.state_dir.as_deref(),
        socket: cli.socket.as_deref(),
        upstream: cli.upstream.as_deref(),
        relay_key: cli.relay_key.as_deref(),
    }
    .args()?;
    if let Some(socket) = &cli.socket {
        check_socket_paths(&std::path::absolute(socket).map_err(|e| e.to_string())?)?;
    }
    let file = match &cli.config {
        Some(f) => f.clone(),
        None => Dirs::from_env().map_err(|e| e.to_string())?.config_file,
    };
    let config = if file.exists() {
        Config::load(&file).map_err(|e| e.to_string())?
    } else {
        Config::default()
    };
    let relay = cli.relay || config.is_relay();
    if relay && (cli.hub || config.is_hub()) {
        return Err("a host is either a relay or a hub, not both".into());
    }
    let kind = AgentKind::of(relay, config.headless(cli.hub));
    let mut extra = Vec::new();
    if cli.hub {
        extra.push("--hub");
    }
    extra.extend(paths.iter().map(String::as_str));
    // the program itself, not a symlink to it: inside the app bundle when it runs from there
    let exe = std::env::current_exe().and_then(|e| e.canonicalize()).map_err(|e| e.to_string())?;
    if let Some(why) = sesa_platform::app_bundle::temporary_location(&exe.to_string_lossy()) {
        return Err(why.to_owned());
    }
    let (plist, loaded) =
        sesad::autostart::install(kind, &exe, &extra).map_err(|e| e.to_string())?;
    if loaded {
        println!("sesad starts at login (launchd agent {plist})");
    } else {
        println!(
            "launchd agent {plist} installed; without a graphical session sesad starts at the \
             next graphical login"
        );
    }
    Ok(())
}

/// The logon task exists on Windows only.
#[cfg(not(any(windows, target_os = "macos")))]
fn autostart(_cli: &Cli) -> Result<(), String> {
    Err("the logon task exists on Windows only; on Linux use the systemd user unit".into())
}

fn main() {
    // Windows: before anything creates a thread (ADR 0040 point 4).
    hardening::early();
    let cli = parse_args();
    let log = cli.as_ref().ok().and_then(leave_console);
    init_logging(log);
    let result = match cli {
        Ok(cli) if cli.install_autostart || cli.remove_autostart => autostart(&cli),
        Ok(cli) => {
            hardening::apply();
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .on_thread_start(hardening::protect_thread)
                .build()
                .map_err(|e| e.to_string())
                .and_then(|rt| rt.block_on(run(cli)))
        }
        Err(e) => Err(format!("{e}\n{USAGE}")),
    };
    if let Err(e) = result {
        // with `--no-console` there is no terminal: the log has it
        tracing::debug!("{e}");
        eprintln!("sesad: {e}");
        std::process::exit(1);
    }
}

/// macOS: `sun_path` is short (104 bytes), so the socket and the ones next to it are checked
/// with a clear message before anything binds them.
fn check_socket_paths(socket: &std::path::Path) -> Result<(), String> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    // the longest fixed name the daemon puts next to its socket
    [socket.to_path_buf(), socket.with_file_name("ssh-agent.sock")]
        .iter()
        .find_map(|p| sesa_platform::dirs::socket_path_error(p, sesa_platform::dirs::SUN_PATH_LEN))
        .map_or(Ok(()), Err)
}

/// Takes the lock of the state directory. A daemon that is just stopping (restart) may still
/// hold it for a moment; another one that keeps it ends this process with
/// [`statelock::EXIT_ALREADY_RUNNING`].
async fn lock_state_dir(
    state_dir: &std::path::Path,
    socket: &std::path::Path,
) -> Result<statelock::StateLock, String> {
    let fail = |e: std::io::Error| format!("cannot lock {}: {e}", state_dir.display());
    sesa_platform::fs::create_private_dir_all(state_dir).map_err(fail)?;
    for _ in 0..20 {
        if let Some(lock) = statelock::try_acquire(state_dir, socket).map_err(fail)? {
            return Ok(lock);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let other = statelock::owner_socket(state_dir)
        .map_or_else(String::new, |s| format!(" at {}", s.display()));
    let message = format!(
        "another sesad already runs for the state directory {}{other}; this one would listen on \
         {}",
        state_dir.display(),
        socket.display()
    );
    tracing::debug!("{message}");
    eprintln!("sesad: {message}");
    std::process::exit(statelock::EXIT_ALREADY_RUNNING);
}

/// Loads the configuration and runs the daemon or the relay until it is stopped.
async fn run(cli: Cli) -> Result<(), String> {
    // The hub and the relay side run on Linux (ADR 0040 point 9).
    if cfg!(windows) && (cli.hub || cli.relay) {
        return Err(
            "--hub and --relay are not available on Windows: run the hub or relay on Linux".into(),
        );
    }
    let dirs = Dirs::from_env().map_err(|e| e.to_string())?;
    let config_file = cli.config.clone().unwrap_or_else(|| dirs.config_file.clone());
    let config = if config_file.exists() {
        Config::load(&config_file).map_err(|e| e.to_string())?
    } else if cli.mock {
        tracing::warn!("no config file; using a built-in mock account");
        Config::from_toml_str(
            "[[instance]]\nid = \"mock\"\nurl = \"https://mock.invalid\"\n[[account]]\nid = \"mock\"\ninstance = \"mock\"\nemail = \"mock@example.invalid\"\nauth = \"password\"\ndefault = true\n",
        )
        .map_err(|e| e.to_string())?
    } else {
        tracing::warn!(
            "config file {} not found; starting without accounts",
            config_file.display()
        );
        Config::default()
    };
    if cli.relay && (cli.hub || config.is_hub()) {
        return Err(
            "a host is either a relay or a hub, not both (--relay with --hub / [hub])".into()
        );
    }
    if cli.relay {
        return run_relay(&cli, &config, &dirs, &config_file).await;
    }
    let state_dir = cli.state_dir.clone().unwrap_or_else(|| config.state_dir(&dirs));
    let socket = cli.socket.clone().unwrap_or_else(|| config.socket(&dirs));
    check_socket_paths(&socket)?;
    // One daemon per state directory, before any socket, database or hub link is opened.
    let _state_lock = lock_state_dir(&state_dir, &socket).await?;
    let factory = factory(cli.mock, &config)?;
    let mut opts = DaemonOptions::new(config, state_dir, socket, factory);
    // Remember the path even if the file does not exist yet: `sesa server add` / the GUI may
    // create it later and trigger a reload (SIGHUP). Only the built-in mock setup has no path.
    opts.accept_config = cli.accept_config;
    // The ssh program of the hub tunnels and of the desktop's links to attached hubs.
    if let Some(p) = std::env::var_os("SESA_HUB_SSH") {
        opts.hub.ssh_program = p;
    }
    // Hub features (approver socket, notifications, gateways) follow `--hub` or `[hub]`.
    opts.hub_mode = cli.hub || opts.config.is_hub();
    if cfg!(windows) && opts.hub_mode {
        tracing::error!("[hub] is ignored: hub features are not available on Windows");
        opts.hub_mode = false;
    }
    if opts.config.headless(cli.hub) && !cfg!(windows) {
        // Headless (ADR 0027): no GUI, no screen-lock / suspend events; tunnels follow `[hub]`.
        opts.session_source = None;
        tracing::info!("hub mode: headless, outbound tunnels to the configured gateways");
    } else {
        opts.gui_launcher = Some(Arc::new(sesad::gui_launch::ProcessLauncher::new()));
        if opts.hub_mode {
            tracing::info!("hub features on a desktop (`[hub] desktop = true`, ADR 0036)");
        }
    }
    opts.config_path = (config_file.exists() || !cli.mock).then_some(config_file);
    let daemon = Daemon::start(opts).await.map_err(|e| e.to_string())?;
    tracing::info!(socket = %daemon.socket_path().display(), "sesad started");

    serve_until_stopped(&daemon).await?;
    tracing::info!("shutting down: locking all accounts");
    daemon.shutdown().await;
    Ok(())
}

/// Runs until a stop is asked for: `SIGTERM` / `SIGINT` (`SIGHUP` reloads) or a `Shutdown`
/// request.
#[cfg(unix)]
async fn serve_until_stopped(daemon: &Daemon) -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            () = daemon.shutdown_requested() => break,
            _ = hup.recv() => match daemon.reload_config().await {
                Ok(r) => tracing::info!(added = ?r.added, removed = ?r.removed, held = ?r.held, "configuration reloaded"),
                Err(e) => tracing::error!("reload failed: {e}"),
            },
        }
    }
    Ok(())
}

/// Runs until a stop is asked for: a `Shutdown` request, or a console event when started in a
/// terminal (Ctrl+C, window closed, logoff, system shutdown). Reload is a request as well.
#[cfg(windows)]
async fn serve_until_stopped(daemon: &Daemon) -> Result<(), String> {
    use tokio::signal::windows::{ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let mut int = ctrl_c().map_err(|e| e.to_string())?;
    let mut close = ctrl_close().map_err(|e| e.to_string())?;
    let mut logoff = ctrl_logoff().map_err(|e| e.to_string())?;
    let mut shutdown = ctrl_shutdown().map_err(|e| e.to_string())?;
    tokio::select! {
        _ = int.recv() => {},
        _ = close.recv() => {},
        _ = logoff.recv() => {},
        _ = shutdown.recv() => {},
        () = daemon.shutdown_requested() => {},
    }
    Ok(())
}

/// Relay mode is not supported on Windows.
#[cfg(windows)]
#[expect(clippy::unused_async, reason = "same signature as the Unix variant")]
async fn run_relay(
    _cli: &Cli,
    _config: &Config,
    _dirs: &Dirs,
    _config_file: &std::path::Path,
) -> Result<(), String> {
    Err("relay mode is not available on Windows: run the relay on Linux (ADR 0040)".into())
}

/// Relay mode (ADR 0016): no vault, no accounts, no approver; forwards to the upstream socket.
#[cfg(unix)]
#[expect(clippy::items_after_statements, reason = "the signal import stays next to its use")]
async fn run_relay(
    cli: &Cli,
    config: &Config,
    dirs: &Dirs,
    config_file: &std::path::Path,
) -> Result<(), String> {
    let socket = cli.socket.clone().unwrap_or_else(|| config.socket(dirs));
    check_socket_paths(&socket)?;
    let upstream_explicit =
        cli.upstream.is_some() || config.relay.as_ref().is_some_and(|r| r.upstream.is_some());
    let upstream = cli.upstream.clone().unwrap_or_else(|| config.relay_upstream(&socket));
    let config_dir =
        config_file.parent().unwrap_or_else(|| std::path::Path::new(".")).to_path_buf();
    let host_override = config.relay.as_ref().and_then(|r| r.host.as_deref());
    let (host, user, machine_id) = sesa_ipc::proto::relay::local_identity(host_override);
    let mut opts = sesad::relay::RelayOptions::new(
        socket,
        upstream.clone(),
        config_dir,
        host,
        user,
        machine_id,
    );
    opts.upstream_explicit = upstream_explicit;
    opts.ssh_socket = config.relay_ssh_socket(&opts.socket);
    opts.vault_socket = config.relay_vault_socket(&opts.socket);
    opts.vault_tcp = config.relay_vault_tcp();
    if let Some(r) = &config.relay {
        opts.jobs_socket = r.jobs_socket.clone();
        opts.jobs_vault_socket = r.jobs_vault_socket.clone();
        opts.jobs_group = r.jobs_group();
        opts.jobs_mode = r.jobs_mode().map_err(|e| e.to_string())?;
    }
    if let Some(d) = config.relay.as_ref().and_then(|r| r.forward_dir.clone()) {
        opts.forward_dir = d;
    }
    if let Some(k) = &cli.relay_key {
        // Test/legacy switch: a key file outside the config directory is used as the legacy key.
        if let Some(dir) = k.parent() {
            opts.config_dir = dir.to_path_buf();
        }
    }
    let relay = sesad::relay::Relay::start(opts).await.map_err(|e| e.to_string())?;
    // tells `sesa remote upgrade` which process to restart
    let pid_file = sesa_platform::dirs::standard_dirs().and_then(|d| {
        sesad::pidfile::PidFile::for_this_process(&d.runtime_dir)
            .map_err(|e| tracing::warn!("cannot write the relay PID file: {e}"))
            .ok()
    });
    tracing::info!(socket = %relay.socket_path().display(), upstream = %upstream.display(), ssh_agent = ?relay.ssh_socket_path(), vault_api = ?relay.vault_socket_path(), jobs = ?relay.jobs_socket_paths(), "sesad relay started");
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
    }
    relay.shutdown().await;
    if let Some(p) = pid_file {
        p.remove();
    }
    Ok(())
}

//! `sesad [--config P] [--state-dir D] [--socket S] [--mock] [--foreground]`, `sesad --hub`,
//! `sesad --relay`

use std::path::PathBuf;
use std::sync::Arc;

use sesa_core::config::{Config, Dirs};
use sesad::accounts::BackendFactory;
use sesad::{Daemon, DaemonOptions, hardening};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Default)]
struct Cli {
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    socket: Option<PathBuf>,
    mock: bool,
    accept_config: bool,
    relay: bool,
    hub: bool,
    upstream: Option<PathBuf>,
    relay_key: Option<PathBuf>,
}

const USAGE: &str = "usage: sesad [--config PATH] [--state-dir DIR] [--socket PATH] [--mock] [--accept-config] [--foreground]\n       sesad --hub [--config PATH] [--state-dir DIR] [--socket PATH]
       sesad --relay [--upstream PATH] [--relay-key PATH] [--socket PATH] [--config PATH]\n       sesad --version | -h | --help";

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

fn init_logging() {
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|s| s.parse::<tracing::Level>().ok())
        .unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        // The log usually goes to `sesad.log` (autostart): no escape codes there.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
}

#[tokio::main]
async fn main() {
    init_logging();
    if let Err(e) = run().await {
        eprintln!("sesad: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = parse_args().map_err(|e| format!("{e}\n{USAGE}"))?;
    hardening::apply();
    let dirs = Dirs::from_env().map_err(|e| e.to_string())?;
    let config_file = cli
        .config
        .clone()
        .unwrap_or_else(|| dirs.config_file.clone());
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
            "a host is either a relay or a hub, not both (--relay with --hub / [hub])".into(),
        );
    }
    if cli.relay {
        return run_relay(&cli, &config, &dirs, &config_file).await;
    }
    let state_dir = cli
        .state_dir
        .clone()
        .unwrap_or_else(|| config.state_dir(&dirs));
    let socket = cli.socket.clone().unwrap_or_else(|| config.socket(&dirs));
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
    if opts.config.headless(cli.hub) {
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

    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => match daemon.reload_config().await {
                Ok(r) => tracing::info!(added = ?r.added, removed = ?r.removed, held = ?r.held, "configuration reloaded"),
                Err(e) => tracing::error!("reload failed: {e}"),
            },
        }
    }
    tracing::info!("shutting down: locking all accounts");
    daemon.shutdown().await;
    Ok(())
}

/// Relay mode (ADR 0016): no vault, no accounts, no approver; forwards to the upstream socket.
async fn run_relay(
    cli: &Cli,
    config: &Config,
    dirs: &Dirs,
    config_file: &std::path::Path,
) -> Result<(), String> {
    let socket = cli.socket.clone().unwrap_or_else(|| config.socket(dirs));
    let upstream_explicit =
        cli.upstream.is_some() || config.relay.as_ref().is_some_and(|r| r.upstream.is_some());
    let upstream = cli
        .upstream
        .clone()
        .unwrap_or_else(|| config.relay_upstream(&socket));
    let config_dir = config_file
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();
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
    let relay = sesad::relay::Relay::start(opts)
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!(socket = %relay.socket_path().display(), upstream = %upstream.display(), ssh_agent = ?relay.ssh_socket_path(), vault_api = ?relay.vault_socket_path(), jobs = ?relay.jobs_socket_paths(), "sesad relay started");
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
    }
    relay.shutdown().await;
    Ok(())
}

//! `sesa`: command line client of `sesad` (approver, agent, server/account management).

mod cli;
mod cmd;
mod ctx;
mod fmt;
mod picker;
mod profile;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Windows: before anything is spawned, keep the handles of our caller (the agent harness'
    // pipes, e.g. the MCP JSON-RPC stream) away from every child process. Covers all modes,
    // also the askpass helper and its `--sesa-env` wrapper.
    #[cfg(windows)]
    sesa_client::sys::seal_inherited_handles();
    // `docker-credential-sesa` / `git-credential-sesa` are `sesa` under another file name.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // `sesa-askpass` is `sesa` under another file name: OpenSSH runs it as `$SSH_ASKPASS` for
    // the password logins of `ssh_exec` (ADR 0038, X3).
    if args.first().is_some_and(|a| sesa_client::askpass::is_helper_name(a)) {
        if let Some(code) = sesa_client::askpass::env_wrapper(&args[1..]) {
            return ExitCode::from(u8::try_from(code).unwrap_or(1));
        }
        let prompt = args.get(1).map_or_default(|a| a.to_string_lossy().into_owned());
        return ExitCode::from(u8::try_from(sesa_client::askpass::run(&prompt)).unwrap_or(1));
    }
    if let Some(kind) = args.first().and_then(|a| cmd::credhelper::argv0_kind(a)) {
        return ExitCode::from(cmd::credhelper::run_argv0(kind, &args));
    }
    let cli = cli::Cli::parse_ordered();
    // the ProxyCommand helper needs neither the runtime nor a configuration
    if let cli::Command::ProxyConnect(a) = &cli.command {
        return ExitCode::from(cmd::proxy_connect(a));
    }
    let json = cli.json;
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sesa: cannot start runtime: {e}");
            return ExitCode::from(ctx::EXIT_ERROR);
        }
    };
    let result = rt.block_on(cmd::dispatch(cli));
    // A run that was interrupted by a signal ends the process with it, now that every guard
    // of the command (files, private directories) is gone.
    sesa_client::exec::raise_pending_signal();
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            if json {
                eprintln!("{}", serde_json::json!({"error": e.msg, "exit_code": e.code}));
            } else {
                eprintln!("sesa: {}", e.msg);
                if let Some(h) = &e.hint {
                    eprintln!("hint: {h}");
                }
            }
            ExitCode::from(e.code)
        }
    }
}

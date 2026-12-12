//! `sesa`: command line client of `sesad` (approver, agent, server/account management).

mod cli;
mod cmd;
mod ctx;
mod fmt;
mod picker;
mod profile;

use std::process::ExitCode;

fn main() -> ExitCode {
    // `docker-credential-sesa` / `git-credential-sesa` are `sesa` under another file name.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(kind) = args.first().and_then(|a| cmd::credhelper::argv0_kind(a)) {
        return ExitCode::from(cmd::credhelper::run_argv0(kind, &args));
    }
    let cli = cli::Cli::parse_ordered();
    let json = cli.json;
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sesa: cannot start runtime: {e}");
            return ExitCode::from(ctx::EXIT_ERROR);
        }
    };
    match rt.block_on(cmd::dispatch(cli)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({"error": e.msg, "exit_code": e.code})
                );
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

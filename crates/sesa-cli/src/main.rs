//! `sesa`: command line client of `sesad` (approver, agent, server/account management).

mod cli;
mod cmd;
mod confedit;
mod ctx;
mod fmt;
mod picker;
mod probe;
mod profile;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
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

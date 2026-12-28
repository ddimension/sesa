//! CLI approver presence (ADR 0023): `sesa approver unlock|lock|status` and the automatic
//! check in front of every approver command.
//!
//! The daemon enforces the check; this module only asks the user (PIN / master password on a
//! terminal, polkit / fingerprint through the system) and hands the answer to the daemon.

use std::io::IsTerminal;

use dialoguer::Password;
use sesa_client::proto::{ApproverClassInfo, ApproverPresenceInfo, ErrorCode};
use sesa_client::{Client, Error, SecretValue};
use sesa_core::config::PresenceMethod;

use super::print_json;
use crate::cli::ApproverCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::ts;

/// Attempts to enter the PIN or password.
const MAX_PROMPTS: usize = 3;

/// Terminal on stdin and stdout (what the daemon requires for a presence check).
fn on_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Hint shown when no presence method is usable.
pub const NO_METHOD_HELP: &str = "no presence method is available: unlock an account on this \
terminal with `sesa login <account>`, set a quick-unlock PIN, or use the sesa GUI";

/// Makes sure the daemon accepts approver requests from this terminal; asks for the presence
/// check on a terminal if it does not. Errors with a clear message otherwise.
pub async fn ensure(ctx: &Ctx, c: &Client) -> Res<()> {
    let info = c.approver_presence().await?;
    if info.class == ApproverClassInfo::Cli && !info.cli_enabled {
        return Err(crate::ctx::cli_disabled());
    }
    if info.class == ApproverClassInfo::Gui || info.presence_off || info.session.is_some() {
        return Ok(());
    }
    if ctx.json || !on_terminal() {
        return Err(CliError::new(
            crate::ctx::EXIT_LOCKED,
            "presence required: the approver functions of the CLI need a terminal and a presence check",
        )
        .hint("run `sesa approver unlock` on a terminal, or use the sesa GUI"));
    }
    eprintln!("sesa: approver presence check (the CLI approver session of this terminal)");
    open_session(c, &info, None, None).await?;
    Ok(())
}

/// Asks for the secret a method needs, `None` if it needs none here.
fn prompt_for(method: PresenceMethod) -> Res<Option<SecretValue>> {
    let text = match method {
        PresenceMethod::Pin => "Quick-unlock PIN",
        PresenceMethod::Password => "Master password",
        PresenceMethod::Polkit | PresenceMethod::Fprint => return Ok(None),
    };
    let v = Password::new().with_prompt(text).interact()?;
    Ok(Some(SecretValue::new(v)))
}

/// Presence check on the terminal with the first (or the requested) method.
async fn open_session(
    c: &Client,
    info: &ApproverPresenceInfo,
    method: Option<PresenceMethod>,
    account: Option<String>,
) -> Res<ApproverPresenceInfo> {
    let method = match method {
        Some(m) => m,
        None => *info
            .methods
            .first()
            .ok_or_else(|| CliError::new(crate::ctx::EXIT_LOCKED, NO_METHOD_HELP))?,
    };
    if !info.methods.contains(&method) {
        return Err(CliError::err(format!(
            "the method `{}` is not available now (available: {})",
            method.as_str(),
            methods_label(&info.methods)
        )));
    }
    // polkit: a terminal agent asks for the password when no desktop agent serves this session.
    let agent = if method == PresenceMethod::Polkit {
        Some(super::ttyagent::TtyAgent::start().await)
    } else {
        None
    };
    let res = prompt_loop(c, method, account).await;
    if let Some(a) = agent {
        a.stop().await;
    }
    res
}

/// Retries the presence check until it succeeds or the attempts run out.
async fn prompt_loop(
    c: &Client,
    method: PresenceMethod,
    account: Option<String>,
) -> Res<ApproverPresenceInfo> {
    for attempt in 1..=MAX_PROMPTS {
        let secret = prompt_for(method)?;
        match c.approver_unlock(method, secret, account.as_deref().map(Into::into)).await {
            Ok(i) => return Ok(i),
            Err(Error::Server { code: ErrorCode::Unauthorized, message })
                if attempt < MAX_PROMPTS =>
            {
                eprintln!("{message}; try again");
            }
            Err(Error::Server {
                code: code @ (ErrorCode::Unsupported | ErrorCode::Unavailable | ErrorCode::Locked),
                message,
            }) => {
                return Err(CliError::new(crate::ctx::EXIT_LOCKED, message)
                    .hint(format!("{NO_METHOD_HELP} ({code:?})")));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(CliError::err("presence check failed"))
}

/// Comma separated method names.
fn methods_label(m: &[PresenceMethod]) -> String {
    if m.is_empty() {
        "none".into()
    } else {
        m.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", ")
    }
}

/// Prints the approver session state.
fn print_info(i: &ApproverPresenceInfo) {
    println!(
        "approver class   {}",
        match i.class {
            ApproverClassInfo::Gui => "gui",
            ApproverClassInfo::Cli => "cli",
            ApproverClassInfo::Remote => "remote",
        }
    );
    println!(
        "cli approver     {}",
        match i.cli_enabled {
            true => "enabled",
            false if cfg!(windows) => "disabled (the default on Windows)",
            false => "disabled",
        }
    );
    if i.presence_off {
        println!("presence check   OFF (test mode: cli_presence = \"off\")");
    }
    println!("methods          {}", methods_label(&i.methods));
    match &i.session {
        Some(s) => println!(
            "session          open on {} via {} until {} (idle until {})",
            s.tty,
            s.method.as_str(),
            ts(s.expires_at),
            ts(s.idle_expires_at)
        ),
        None => println!("session          none for this terminal"),
    }
}

/// `sesa approver ...`.
pub async fn run(ctx: &Ctx, cmd: ApproverCmd) -> Res<u8> {
    let c = ctx.approver_raw().await?;
    let info = c.approver_presence().await?;
    match cmd {
        ApproverCmd::Status => {
            if ctx.json {
                return print_json(&info);
            }
            print_info(&info);
        }
        ApproverCmd::Unlock { method, account } => {
            if info.class == ApproverClassInfo::Cli && !info.cli_enabled {
                let mut e = crate::ctx::cli_disabled();
                // `approver unlock` reports a plain error, not a locked vault
                e.code = crate::ctx::EXIT_ERROR;
                return Err(e);
            }
            if info.class == ApproverClassInfo::Gui || info.presence_off {
                if ctx.json {
                    return print_json(&info);
                }
                println!("no presence check needed (GUI approver or presence check off)");
                return Ok(EXIT_OK);
            }
            if ctx.json || !on_terminal() {
                return Err(CliError::new(
                    crate::ctx::EXIT_LOCKED,
                    "the presence check needs a terminal on stdin and stdout",
                ));
            }
            let method = method
                .as_deref()
                .map(str::parse::<PresenceMethod>)
                .transpose()
                .map_err(CliError::err)?;
            let i = open_session(&c, &info, method, account).await?;
            print_info(&i);
        }
        ApproverCmd::Lock => {
            let i = c.approver_lock().await?;
            if ctx.json {
                return print_json(&i);
            }
            println!("approver session of this terminal ended");
        }
    }
    Ok(EXIT_OK)
}

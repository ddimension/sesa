//! `sesa config pending|accept|reject`: the configuration change the daemon holds (ADR 0024).

use std::io::IsTerminal;

use sesa_client::proto::PendingConfigInfo;

use super::print_json;
use crate::cli::ConfigCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{table, ts};

pub async fn run(ctx: &Ctx, cmd: ConfigCmd) -> Res<u8> {
    match cmd {
        ConfigCmd::Pending => pending(ctx).await,
        ConfigCmd::Accept { yes } => decide(ctx, true, yes).await,
        ConfigCmd::Reject => decide(ctx, false, true).await,
    }
}

fn print_pending(p: &PendingConfigInfo) {
    let mut rows = vec![vec![
        "SETTING".into(),
        "ACCEPTED (in effect)".into(),
        "REQUESTED (held)".into(),
    ]];
    for w in &p.weakenings {
        rows.push(vec![w.key.clone(), w.accepted.clone(), w.requested.clone()]);
    }
    print!("{}", table(&rows));
    println!(
        "requested at {} (hash {})",
        ts(p.requested_at),
        &p.hash[..12.min(p.hash.len())]
    );
}

async fn pending(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let p = c.config_pending().await?;
    if ctx.json {
        return print_json(&serde_json::json!({ "pending": p }));
    }
    match p {
        None => println!("no configuration change is waiting for a confirmation"),
        Some(p) => {
            println!(
                "the configuration file weakens guarded settings; the accepted values stay in effect:"
            );
            print_pending(&p);
            println!(
                "confirm with `sesa config accept` (or in the sesa GUI), discard with `sesa config reject`"
            );
        }
    }
    Ok(EXIT_OK)
}

async fn decide(ctx: &Ctx, accept: bool, yes: bool) -> Res<u8> {
    let c = ctx.approver().await?;
    let Some(p) = c.config_pending().await? else {
        if ctx.json {
            return print_json(&serde_json::json!({"pending": null, "decided": false}));
        }
        println!("no configuration change is waiting for a confirmation");
        return Ok(EXIT_OK);
    };
    if !ctx.json {
        print_pending(&p);
    }
    if accept && !yes {
        if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return Err(CliError::err(
                "confirmation needs a terminal; use --yes to accept without asking",
            ));
        }
        let ok = dialoguer::Confirm::new()
            .with_prompt("Apply these weaker settings?")
            .default(false)
            .interact()
            .map_err(|e| CliError::err(e.to_string()))?;
        if !ok {
            println!("not applied");
            return Ok(EXIT_OK);
        }
    }
    c.config_decide(&p.hash, accept).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"decided": true, "accepted": accept}));
    }
    println!(
        "{}",
        if accept {
            "applied: the weaker settings are now in effect"
        } else {
            "rejected: the accepted values stay in effect"
        }
    );
    Ok(EXIT_OK)
}

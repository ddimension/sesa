//! `sesa export` and `sesa import`: move the settings (servers, accounts without login data and
//! the settings of config.toml) to another host (ADR 0034). The logic lives in
//! `sesa_client::settings_transfer`; this file only prints and asks.

use std::fmt::Write as _;
use std::io::{IsTerminal, Read};

use chrono::Utc;
use serde_json::json;
use sesa_client::config_edit::{ConfigFile, reload_daemon};
use sesa_client::settings_transfer::{
    self as transfer, ExportOptions, ImportOptions, ImportPlan, ItemKind, Status,
};

use super::print_json;
use crate::cli::{ExportArgs, ImportArgs};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::table;

/// CLI error from a client library error.
#[expect(clippy::needless_pass_by_value, reason = "used as a `map_err` function")]
fn cfg_err(e: sesa_client::Error) -> CliError {
    CliError::err(e.to_string())
}

/// `sesa export`.
#[expect(clippy::needless_pass_by_value, reason = "same signature as the other command handlers")]
pub fn export(ctx: &Ctx, a: ExportArgs) -> Res<u8> {
    let cf = ConfigFile::load(&ctx.paths.config_file).map_err(cfg_err)?;
    let data = transfer::export_data(
        &cf,
        ExportOptions { include_host_specific: a.include_host_specific },
        env!("CARGO_PKG_VERSION"),
        Utc::now(),
        &transfer::local_host_name(),
    )
    .map_err(|e| {
        CliError::err(e.to_string()).hint("fix the config file first (`sesa config get`)")
    })?;
    let text = if ctx.json {
        serde_json::to_string_pretty(&data)? + "\n"
    } else {
        data.to_toml().map_err(cfg_err)?
    };
    match &a.output {
        Some(p) => {
            sesa_client::fsutil::write_private(p, text.as_bytes())
                .map_err(|e| CliError::err(format!("cannot write {}: {e}", p.display())))?;
            eprintln!(
                "exported {} server(s), {} account(s), {} setting(s) to {} ({})",
                data.servers.len(),
                data.accounts.len(),
                data.settings.len(),
                p.display(),
                crate::ctx::PRIVATE_FILE
            );
        }
        None => print!("{text}"),
    }
    Ok(EXIT_OK)
}

/// Status name for output.
const fn status_label(s: Status) -> &'static str {
    match s {
        Status::Added => "added",
        Status::Changed => "changed",
        Status::Unchanged => "unchanged",
        Status::Skipped => "skipped",
    }
}

/// Prints what an import would change.
fn print_plan(plan: &ImportPlan) {
    if let Some(h) = &plan.source_host {
        println!(
            "export from {h}{}",
            plan.source_version.as_deref().map_or_default(|v| format!(" (sesa {v})"))
        );
    }
    let mut rows =
        vec![vec!["KIND".into(), "NAME".into(), "STATUS".into(), "LOCAL -> IMPORTED".into()]];
    for i in &plan.items {
        let kind = match i.kind {
            ItemKind::Server => "server",
            ItemKind::Account => "account",
            ItemKind::Setting => "setting",
        };
        let mut change = match (&i.old, &i.new) {
            (Some(o), Some(n)) => format!("{o} -> {n}"),
            (None, Some(n)) => n.clone(),
            _ => String::new(),
        };
        if i.status == Status::Unchanged {
            change.clear();
        }
        if let Some(n) = &i.note {
            if !change.is_empty() {
                change.push_str("  ");
            }
            let _ = write!(change, "({n})");
        }
        rows.push(vec![kind.into(), i.key.clone(), status_label(i.status).into(), change]);
    }
    print!("{}", table(&rows));
    println!(
        "{} added, {} changed, {} unchanged, {} skipped",
        plan.count(Status::Added),
        plan.count(Status::Changed),
        plan.count(Status::Unchanged),
        plan.count(Status::Skipped)
    );
    if !plan.ignored_unknown.is_empty() {
        println!("ignored unknown keys: {}", plan.ignored_unknown.join(", "));
    }
    if let Some(h) = plan.held.as_ref().filter(|h| !h.is_empty()) {
        println!("the daemon will hold these weaker settings until an approver confirms them:");
        for w in h {
            println!("  {}: {} -> {}", w.key, w.accepted, w.requested);
        }
    } else if plan
        .items
        .iter()
        .any(|i| i.guarded && matches!(i.status, Status::Added | Status::Changed))
    {
        println!(
            "guarded settings change: if one gets weaker the daemon holds it until you confirm (`sesa config pending`)"
        );
    }
}

/// Reads a file, or stdin for `-`.
fn read_input(path: &std::path::Path) -> Res<String> {
    if path.as_os_str() == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| CliError::err(format!("cannot read standard input: {e}")))?;
        return Ok(s);
    }
    std::fs::read_to_string(path)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))
}

/// `sesa import`.
pub async fn import(ctx: &Ctx, a: ImportArgs) -> Res<u8> {
    let text = read_input(&a.file)?;
    let imp = transfer::parse_export(&text).map_err(cfg_err)?;
    let cf = ConfigFile::load(&ctx.paths.config_file).map_err(cfg_err)?;
    let opts = ImportOptions {
        overwrite: a.overwrite,
        include_host_specific: a.include_host_specific,
        ignore_unknown: a.ignore_unknown,
    };
    let plan = transfer::plan_import(&cf, &imp, opts, Some(&ctx.paths.state_dir))
        .map_err(|e| CliError::err(e.to_string()).hint("nothing was written"))?;
    if !ctx.json {
        print_plan(&plan);
    }
    if a.dry_run || !plan.changed {
        if ctx.json {
            return print_json(&json!({"plan": plan, "applied": false}));
        }
        println!(
            "{}",
            if plan.changed { "dry run: nothing was written" } else { "nothing to change" }
        );
        return Ok(EXIT_OK);
    }
    if !a.yes {
        if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return Err(CliError::err(
                "confirmation needs a terminal; use --yes to import without asking",
            ));
        }
        let ok = dialoguer::Confirm::new()
            .with_prompt("Import these settings?")
            .default(false)
            .interact()
            .map_err(|e| CliError::err(e.to_string()))?;
        if !ok {
            println!("not imported");
            return Ok(EXIT_OK);
        }
    }
    let backup = transfer::commit(&ctx.paths.config_file, &plan, Utc::now())
        .map_err(|e| CliError::err(e.to_string()).hint("nothing was written"))?;
    let note = reload_daemon(&ctx.paths.socket).await;
    let running = !note.contains("not running");
    if ctx.json {
        return print_json(&json!({
            "plan": plan, "applied": true, "backup": backup, "reload": note,
            "daemon_running": running,
        }));
    }
    if let Some(b) = &backup {
        println!("backup of the old file: {}", b.display());
    }
    println!("written: {}", ctx.paths.config_file.display());
    if running {
        println!("{note}");
    } else {
        println!("sesad is not running: start sesad (`sesa daemon start`) to apply the settings");
    }
    if plan.items.iter().any(|i| i.restart && matches!(i.status, Status::Added | Status::Changed)) {
        println!("some settings take effect after a daemon restart (`sesa daemon restart`)");
    }
    println!("next steps:");
    for acc in &plan.login_accounts {
        println!("  sesa login {acc}");
    }
    println!(
        "  pair your agents and relays anew here (`sesa pair`, `sesa remote add`): agents, grants and pairings are not part of an export"
    );
    Ok(EXIT_OK)
}

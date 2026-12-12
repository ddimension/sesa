//! `sesa config get|set|unset` (settings editor, ADR 0025) and `pending|accept|reject`: the
//! configuration change the daemon holds (ADR 0024).

use std::io::IsTerminal;

use serde_json::{Value, json};
use sesa_client::config_edit::{
    ConfigFile, FieldError, SettingChange, predict_held, reload_daemon,
};
use sesa_client::proto::PendingConfigInfo;
use sesa_core::config_schema::{self as schema, SettingKind, SettingSchema};

use super::print_json;
use crate::cli::ConfigCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{table, ts};

pub async fn run(ctx: &Ctx, cmd: ConfigCmd) -> Res<u8> {
    match cmd {
        ConfigCmd::Get { key } => get(ctx, key.as_deref()),
        ConfigCmd::Set { key, value } => set(ctx, &key, Some(&value)).await,
        ConfigCmd::Unset { key } => set(ctx, &key, None).await,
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

fn lookup(key: &str) -> Res<SettingSchema> {
    schema::setting(key).ok_or_else(|| {
        let near: Vec<String> = schema::schema()
            .settings
            .into_iter()
            .map(|s| s.key)
            .filter(|k| {
                key.rsplit('.')
                    .next()
                    .is_some_and(|last| !last.is_empty() && k.contains(last))
            })
            .take(5)
            .collect();
        let e = CliError::err(format!("unknown setting `{key}`"));
        if near.is_empty() {
            e.hint("`sesa config get` lists all settings (servers and accounts: `sesa server`, `sesa account`)")
        } else {
            e.hint(format!("did you mean: {}?", near.join(", ")))
        }
    })
}

/// Value as shown on the command line (`3600 (1h)` for seconds).
fn show(spec: &SettingSchema, v: &Value) -> String {
    match (&spec.kind, v) {
        (_, Value::Null) => spec
            .null_label
            .map_or_else(|| "(not set)".to_owned(), |l| format!("(not set: {l})")),
        (SettingKind::Secs { zero, .. }, Value::Number(n)) => match n.as_u64() {
            Some(0) if zero.is_some() => zero.unwrap_or("0").to_owned(),
            Some(s) => format!("{s} ({})", sesa_core::duration::format_secs(s)),
            None => n.to_string(),
        },
        (_, Value::String(t)) => t.clone(),
        (_, Value::Array(a)) if a.iter().all(Value::is_string) => {
            if a.is_empty() {
                "[]".to_owned()
            } else {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        (_, v) => v.to_string(),
    }
}

fn snapshot(ctx: &Ctx) -> Res<sesa_client::config_edit::SettingsSnapshot> {
    Ok(ConfigFile::load(&ctx.paths.config_file)?.get_settings())
}

fn get(ctx: &Ctx, key: Option<&str>) -> Res<u8> {
    let snap = snapshot(ctx)?;
    if let Some(e) = &snap.config_error {
        eprintln!(
            "sesa: warning: {} is not valid ({e}); showing defaults",
            snap.file
        );
    }
    let is_set = |k: &str| snap.set.iter().any(|s| s == k);
    if let Some(key) = key {
        let spec = lookup(key)?;
        let v = &snap.values[key];
        if ctx.json {
            return print_json(&json!({
                "key": key,
                "value": v,
                "default": spec.default,
                "set": is_set(key),
                "guarded": spec.guarded,
                "help": spec.help,
            }));
        }
        println!("{}", show(&spec, v));
        return Ok(EXIT_OK);
    }
    let all = schema::schema().settings;
    if ctx.json {
        let items: Vec<Value> = all
            .iter()
            .map(|s| {
                json!({
                    "key": s.key, "value": snap.values[&s.key], "default": s.default,
                    "set": is_set(&s.key), "guarded": s.guarded,
                })
            })
            .collect();
        return print_json(&json!({ "file": snap.file, "settings": items }));
    }
    let mut rows = vec![vec![
        "SETTING".into(),
        "VALUE".into(),
        "SOURCE".into(),
        "GUARDED".into(),
    ]];
    for s in &all {
        rows.push(vec![
            s.key.clone(),
            show(s, &snap.values[&s.key]),
            if is_set(&s.key) { "file" } else { "default" }.into(),
            if s.guarded { "yes" } else { "" }.into(),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

fn field_errors(errors: &[FieldError]) -> CliError {
    let msg = errors
        .iter()
        .map(|e| {
            if e.key.is_empty() {
                e.message.clone()
            } else {
                format!("{}: {}", e.key, e.message)
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    CliError::err(msg).hint("nothing was written")
}

async fn set(ctx: &Ctx, key: &str, value: Option<&str>) -> Res<u8> {
    let spec = lookup(key)?;
    let v = match value {
        Some(t) => Some(
            schema::parse_cli_value(&spec, t).map_err(|m| CliError::err(format!("{key}: {m}")))?,
        ),
        None => None,
    };
    let mut cf = ConfigFile::load(&ctx.paths.config_file)?;
    cf.apply_settings(&[SettingChange {
        key: key.to_owned(),
        value: v.clone(),
    }])
    .map_err(|e| field_errors(&e))?;
    let held = cf
        .config()
        .ok()
        .and_then(|c| predict_held(&ctx.paths.state_dir, &c));
    let note = reload_daemon(&ctx.paths.socket).await;
    if ctx.json {
        return print_json(&json!({
            "key": key, "value": v, "reload": note,
            "held": held.as_ref().map(|h| h.iter().map(|w| json!({
                "key": w.key, "accepted": w.accepted, "requested": w.requested})).collect::<Vec<_>>()),
        }));
    }
    match &v {
        Some(v) => println!("{key} = {}", show(&spec, v)),
        None => println!("{key}: removed (default: {})", show(&spec, &spec.default)),
    }
    println!("{note}");
    match held {
        Some(h) if !h.is_empty() => {
            println!("held: the daemon keeps the accepted values until you confirm:");
            let mut rows = vec![vec![
                "SETTING".into(),
                "ACCEPTED (in effect)".into(),
                "REQUESTED (held)".into(),
            ]];
            for w in &h {
                rows.push(vec![w.key.clone(), w.accepted.clone(), w.requested.clone()]);
            }
            print!("{}", table(&rows));
            println!(
                "confirm with `sesa config accept` (or in the sesa GUI), see `sesa config pending`"
            );
        }
        Some(_) => {}
        None if spec.guarded => println!(
            "{key} is a guarded setting: if the change weakens it the daemon holds it, see `sesa config pending`"
        ),
        None => {}
    }
    if spec.restart {
        println!("{key} takes effect after a daemon restart (`sesa daemon restart`)");
    }
    Ok(EXIT_OK)
}

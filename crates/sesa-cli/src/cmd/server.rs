//! `sesa server ...` and `sesa account ...`: edit `config.toml`, then reload the daemon.

use std::time::Duration;

use dialoguer::{Confirm, Input, Select};
use sesa_client::Client;
use sesa_client::proto::ClientKind;
use sesa_core::config::AuthMethod;

use super::approver::do_login;
use super::print_json;
use crate::cli::{AccountCmd, AuthArg, ServerCmd, SsoMode};
use crate::confedit::ConfigFile;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::table;
use crate::probe::{self, Probe, normalize_url, suggest_id};

/// Sends SIGHUP to a running daemon. The pid comes from the peer credentials of a (pairing role)
/// connection, which needs no approver key. Returns a human-readable note.
async fn reload(ctx: &Ctx) -> String {
    match Client::connect_pairing(&ctx.paths.socket, "sesa-config-reload", ClientKind::Cli).await {
        Ok(c) => match c.reload_daemon() {
            Ok(()) => format!(
                "sent SIGHUP to sesad (pid {}); it reloads the configuration",
                c.daemon_pid().unwrap_or(0)
            ),
            Err(e) => {
                format!("could not signal sesad: {e}; reload it manually (`pkill -HUP sesad`)")
            }
        },
        Err(_) => "sesad is not running; the change applies when it starts".into(),
    }
}

fn done(ctx: &Ctx, what: &str, note: &str) -> Res<u8> {
    if ctx.json {
        return print_json(&serde_json::json!({"ok": true, "change": what, "daemon": note}));
    }
    println!("{what}");
    println!("{note}");
    Ok(EXIT_OK)
}

fn sso_bool(mode: SsoMode, detected: Option<bool>, interactive: bool) -> Res<bool> {
    match mode {
        SsoMode::True => Ok(true),
        SsoMode::False => Ok(false),
        SsoMode::Auto => match (detected, interactive) {
            (Some(d), true) => Ok(Confirm::new()
                .with_prompt(format!(
                    "SSO {} on this server. Use SSO?",
                    if d { "is enabled" } else { "is not enabled" }
                ))
                .default(d)
                .interact()?),
            (Some(d), false) => Ok(d),
            (None, true) => Ok(Confirm::new()
                .with_prompt("Could not detect SSO. Does this server use SSO?")
                .default(false)
                .interact()?),
            (None, false) => Err(CliError::err("cannot detect SSO; pass --sso true|false")),
        },
    }
}

fn report(ctx: &Ctx, p: &Probe) {
    if !ctx.json {
        eprintln!("{}", p.describe());
    }
}

pub async fn server(ctx: &Ctx, cmd: ServerCmd) -> Res<u8> {
    let path = &ctx.paths.config_file;
    match cmd {
        ServerCmd::Add {
            id,
            url,
            sso,
            skip_test,
        } => {
            let interactive = ctx.interactive();
            let url = match url {
                Some(u) => normalize_url(&u),
                None if interactive => {
                    let u: String = Input::new()
                        .with_prompt("Server URL (e.g. https://vault.example.org)")
                        .interact_text()?;
                    normalize_url(&u)
                }
                None => {
                    return Err(CliError::err(
                        "--url is required (no terminal for the wizard)",
                    ));
                }
            };
            let mut detected = None;
            if !skip_test {
                let p = probe::probe(&url).await;
                report(ctx, &p);
                if !p.reachable {
                    if interactive {
                        if !Confirm::new()
                            .with_prompt("Server not reachable. Add it anyway?")
                            .default(false)
                            .interact()?
                        {
                            return Err(CliError::err("aborted"));
                        }
                    } else if sso == SsoMode::Auto {
                        return Err(CliError::err(format!(
                            "{url} is not reachable: {}",
                            p.error.unwrap_or_default()
                        ))
                        .hint("fix the URL, or pass --sso true|false --skip-test"));
                    }
                }
                detected = p.sso;
            }
            let sso = sso_bool(sso, detected, interactive)?;
            let id = match id {
                Some(i) => i,
                None if interactive => Input::new()
                    .with_prompt("Server id")
                    .with_initial_text(suggest_id(&url))
                    .interact_text()?,
                None => suggest_id(&url),
            };
            let mut cf = ConfigFile::load(path)?;
            cf.add_instance(&id, &url, sso)?;
            cf.save()?;
            let note = reload(ctx).await;
            done(
                ctx,
                &format!("added server `{id}` ({url}, sso = {sso})"),
                &note,
            )
        }
        ServerCmd::List => {
            let cfg = ConfigFile::load(path)?.config()?;
            if ctx.json {
                return print_json(&cfg.instances);
            }
            let mut rows = vec![vec![
                "SERVER".into(),
                "URL".into(),
                "SSO".into(),
                "ACCOUNTS".into(),
            ]];
            for i in &cfg.instances {
                let n = cfg.accounts.iter().filter(|a| a.instance == i.id).count();
                rows.push(vec![
                    i.id.to_string(),
                    i.url.clone(),
                    i.sso.to_string(),
                    n.to_string(),
                ]);
            }
            print!("{}", table(&rows));
            Ok(EXIT_OK)
        }
        ServerCmd::Remove { id } => {
            let mut cf = ConfigFile::load(path)?;
            cf.remove_instance(&id)?;
            cf.save()?;
            let note = reload(ctx).await;
            done(ctx, &format!("removed server `{id}`"), &note)
        }
        ServerCmd::Test { id } => {
            let cfg = ConfigFile::load(path)?.config()?;
            let inst = cfg
                .instances
                .iter()
                .find(|i| i.id.as_str() == id)
                .ok_or_else(|| CliError::err(format!("no server `{id}`")))?;
            let p = probe::probe(&inst.url).await;
            if ctx.json {
                print_json(&serde_json::json!({
                    "server": id, "probe": p, "configured_sso": inst.sso,
                    "sso_matches_config": p.sso.is_none_or(|s| s == inst.sso),
                }))?;
            } else {
                println!("{}", p.describe());
                if p.sso.is_some_and(|s| s != inst.sso) {
                    println!(
                        "warning: config says sso = {}, the server reports otherwise",
                        inst.sso
                    );
                }
            }
            Ok(if p.reachable { EXIT_OK } else { 1 })
        }
        ServerCmd::Edit { id, url, sso } => {
            let url = url.map(|u| normalize_url(&u));
            let sso =
                match sso {
                    None => None,
                    Some(SsoMode::Auto) => {
                        let cfg = ConfigFile::load(path)?.config()?;
                        let target = url.clone().or_else(|| {
                            cfg.instances
                                .iter()
                                .find(|i| i.id.as_str() == id)
                                .map(|i| i.url.clone())
                        });
                        let p = probe::probe(
                            &target.ok_or_else(|| CliError::err(format!("no server `{id}`")))?,
                        )
                        .await;
                        report(ctx, &p);
                        Some(p.sso.ok_or_else(|| {
                            CliError::err("cannot detect SSO; pass --sso true|false")
                        })?)
                    }
                    Some(m) => Some(m == SsoMode::True),
                };
            if url.is_none() && sso.is_none() {
                return Err(CliError::err("nothing to change: pass --url and/or --sso"));
            }
            let mut cf = ConfigFile::load(path)?;
            cf.edit_instance(&id, url.as_deref(), sso)?;
            cf.save()?;
            let note = reload(ctx).await;
            done(ctx, &format!("updated server `{id}`"), &note)
        }
    }
}

fn sanitize_id(s: &str) -> String {
    let id: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if id.is_empty() { "account".into() } else { id }
}

pub async fn account(ctx: &Ctx, cmd: AccountCmd) -> Res<u8> {
    let path = &ctx.paths.config_file;
    match cmd {
        AccountCmd::Add {
            id,
            server,
            email,
            auth,
            default,
        } => {
            let interactive = ctx.interactive();
            let mut cf = ConfigFile::load(path)?;
            let cfg = cf.config()?;
            if cfg.instances.is_empty() {
                return Err(
                    CliError::err("no servers configured").hint("add one first: `sesa server add`")
                );
            }
            let server = match server {
                Some(s) => s,
                None if cfg.instances.len() == 1 && !interactive => cfg.instances[0].id.to_string(),
                None if interactive => {
                    let names: Vec<String> = cfg
                        .instances
                        .iter()
                        .map(|i| format!("{} ({})", i.id, i.url))
                        .collect();
                    let i = Select::new()
                        .with_prompt("Server")
                        .items(&names)
                        .default(0)
                        .interact()?;
                    cfg.instances[i].id.to_string()
                }
                None => return Err(CliError::err("--server is required")),
            };
            let inst = cfg
                .instances
                .iter()
                .find(|i| i.id.as_str() == server)
                .ok_or_else(|| CliError::err(format!("no server `{server}`")))?;
            let email = match email {
                Some(e) => e,
                None if interactive => Input::new().with_prompt("Email").interact_text()?,
                None => return Err(CliError::err("--email is required")),
            };
            let auth = match auth {
                Some(AuthArg::Sso) => Some(AuthMethod::Sso),
                Some(AuthArg::Password) => Some(AuthMethod::Password),
                None if interactive && inst.sso => {
                    let i = Select::new()
                        .with_prompt("Login method")
                        .items(["sso", "password"])
                        .default(0)
                        .interact()?;
                    Some(if i == 0 {
                        AuthMethod::Sso
                    } else {
                        AuthMethod::Password
                    })
                }
                None => None,
            };
            let mut id = match id {
                Some(i) => i,
                None => {
                    let base = sanitize_id(email.split('@').next().unwrap_or(&email));
                    let taken = |n: &str| cfg.accounts.iter().any(|a| a.id.as_str() == n);
                    let mut cand = base.clone();
                    if taken(&cand) {
                        cand = format!("{base}-{server}");
                    }
                    cand
                }
            };
            if interactive && id.is_empty() {
                id = Input::new().with_prompt("Account id").interact_text()?;
            }
            cf.add_account(&id, &server, &email, auth, default)?;
            cf.save()?;
            let note = reload(ctx).await;
            let rc = done(
                ctx,
                &format!("added account `{id}` on server `{server}`"),
                &note,
            )?;
            if interactive
                && Confirm::new()
                    .with_prompt(format!("Log in to `{id}` now?"))
                    .default(true)
                    .interact()?
            {
                login_when_known(ctx, &id).await?;
            } else if !ctx.json {
                println!("next: `sesa login {id}`");
            }
            Ok(rc)
        }
        AccountCmd::List => {
            let cfg = ConfigFile::load(path)?.config()?;
            if ctx.json {
                return print_json(&cfg.accounts);
            }
            let mut rows = vec![vec![
                "ACCOUNT".into(),
                "SERVER".into(),
                "EMAIL".into(),
                "AUTH".into(),
                "DEFAULT".into(),
            ]];
            for a in &cfg.accounts {
                rows.push(vec![
                    a.id.to_string(),
                    a.instance.to_string(),
                    a.email.clone(),
                    format!("{:?}", cfg.auth_of(a)).to_lowercase(),
                    if a.default {
                        "yes".into()
                    } else {
                        String::new()
                    },
                ]);
            }
            print!("{}", table(&rows));
            Ok(EXIT_OK)
        }
        AccountCmd::Remove { id } => {
            let mut cf = ConfigFile::load(path)?;
            cf.remove_account(&id)?;
            cf.save()?;
            let note = reload(ctx).await;
            done(ctx, &format!("removed account `{id}`"), &note)
        }
    }
}

/// Waits until the daemon knows the new account (reload is asynchronous), then logs in.
async fn login_when_known(ctx: &Ctx, id: &str) -> Res<()> {
    let c = ctx.approver().await?;
    for _ in 0..40 {
        if c.status().await?.iter().any(|a| a.account.as_str() == id) {
            do_login(ctx, &c, id, false).await?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(CliError::err(format!(
        "the daemon did not pick up account `{id}`; try `sesa login {id}` later"
    )))
}

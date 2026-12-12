//! Approver commands that talk to the daemon without interaction (plus `login`).

use crate::cmd::approve::clean;
use std::io::{BufRead, IsTerminal};

use dialoguer::{Input, Password};
use sesa_client::proto::{Event, LoginPromptKind, PendingKind};
use sesa_client::{Client, SecretValue};
use sesa_core::duration::{GrantDuration, parse_renew};
use sesa_core::ids::{AgentId, GrantId, RequestId};
use sesa_core::model::{AccessMode, AuditEvent};
use sesa_core::policy::ApprovalReason;

use super::print_json;
use crate::cli::{DecideArgs, LoginArgs};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{table, ts, ts_opt};
use crate::picker::scope_label;

pub fn why_text(why: ApprovalReason) -> &'static str {
    match why {
        ApprovalReason::NoGrant => "no grant for this item yet",
        ApprovalReason::LeaseExpired => "agent lease expired (renewal)",
        ApprovalReason::GrantExpired => "previous grant expired",
        ApprovalReason::FieldsNotCovered => {
            "requested fields are not covered by the existing grant"
        }
        ApprovalReason::BindingMismatch => "caller does not match the grant bindings",
        ApprovalReason::CommandNotCovered => {
            "the command is not covered by the existing (command-bound) grant"
        }
    }
}

pub async fn status(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let accounts = c.status().await?;
    let pending = c.list_pending().await?;
    if ctx.json {
        return print_json(&serde_json::json!({"accounts": accounts, "pending": pending.len()}));
    }
    let mut rows = vec![vec!["ACCOUNT".into(), "SERVER".into(), "STATE".into()]];
    for a in &accounts {
        rows.push(vec![
            a.account.to_string(),
            a.instance.to_string(),
            format!("{:?}", a.status).to_lowercase(),
        ]);
    }
    print!("{}", table(&rows));
    println!("pending requests: {}", pending.len());
    Ok(EXIT_OK)
}

fn read_stdin_line() -> Res<String> {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\n', '\r']).to_owned())
}

/// Runs the login prompt loop for `account`. Also used by `account add`.
pub async fn do_login(ctx: &Ctx, c: &Client, account: &str, password_stdin: bool) -> Res<u8> {
    let mut stream = c.login_start(account.into()).await?;
    loop {
        let (session, kind) = stream.next().await?;
        match kind {
            LoginPromptKind::MasterPassword => {
                let pw = if password_stdin {
                    read_stdin_line()?
                } else if std::io::stdin().is_terminal() && !ctx.json {
                    Password::new()
                        .with_prompt(format!("Master password for {account}"))
                        .interact()?
                } else {
                    return Err(CliError::err(
                        "no terminal for the master password prompt; use --password-stdin",
                    ));
                };
                stream.input(session, SecretValue::new(pw)).await?;
            }
            LoginPromptKind::Totp if password_stdin => {
                // Automation: the code is the next line on stdin (after the master password).
                let code = read_stdin_line()?;
                stream.input(session, SecretValue::new(code.trim())).await?;
            }
            LoginPromptKind::Totp => {
                if !std::io::stdin().is_terminal() || ctx.json {
                    return Err(CliError::err(
                        "the account needs a TOTP code: run `sesa login` on a terminal",
                    ));
                }
                let code: String = Input::new()
                    .with_prompt(format!("TOTP code for {account}"))
                    .interact_text()?;
                stream.input(session, SecretValue::new(code.trim())).await?;
            }
            LoginPromptKind::OpenBrowser { url } => {
                eprintln!("Open this URL to sign in:\n  {url}");
                open_browser(&url);
            }
            LoginPromptKind::Done => {
                if ctx.json {
                    return print_json(
                        &serde_json::json!({"account": account, "status": "unlocked"}),
                    );
                }
                println!("account `{account}` is unlocked");
                return Ok(EXIT_OK);
            }
            LoginPromptKind::Failed { message } => {
                return Err(CliError::err(format!("login failed: {message}")));
            }
        }
    }
}

/// Best effort: `xdg-open` / `open`. The URL is always printed as well.
fn open_browser(url: &str) {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return;
    }
    for prog in ["xdg-open", "open"] {
        if std::process::Command::new(prog)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            return;
        }
    }
}

pub async fn login(ctx: &Ctx, a: LoginArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    do_login(ctx, &c, &a.account, a.password_stdin).await
}

pub async fn lock(ctx: &Ctx, account: Option<String>) -> Res<u8> {
    let c = ctx.approver().await?;
    c.lock(account.as_deref().map(Into::into)).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"locked": account.unwrap_or_else(|| "all".into())}));
    }
    println!("locked");
    Ok(EXIT_OK)
}

pub async fn pending(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let p = c.list_pending().await?;
    if ctx.json {
        return print_json(&p);
    }
    if p.is_empty() {
        println!("no pending requests");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "REQUEST".into(),
        "AGENT".into(),
        "WHAT".into(),
        "CALLER".into(),
        "EXPIRES".into(),
    ]];
    for r in &p {
        let what = match &r.kind {
            PendingKind::Pairing { code, project, .. } => match project {
                Some(p) => format!("pairing, code {code}, project {}", p.display()),
                None => format!("pairing, code {code}"),
            },
            PendingKind::Access {
                item,
                item_display,
                mapping,
                mode,
                why,
                command,
                ..
            } => format!(
                "{} [{}]{} ({}){}",
                item_display.clone().unwrap_or_else(|| item.to_string()),
                mapping_names(mapping),
                if *mode == AccessMode::Reveal {
                    " REVEAL"
                } else {
                    ""
                },
                why_text(*why),
                command
                    .as_deref()
                    .map(|c| format!(" cmd: {}", crate::cmd::approve::clean(c)))
                    .unwrap_or_default()
            ),
        };
        rows.push(vec![
            r.id.to_string(),
            r.agent_name.clone(),
            what,
            r.caller.summary(),
            ts(r.expires_at),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// `TARGET<-selector` list; values never appear.
pub fn mapping_names(m: &sesa_core::mapping::Mapping) -> String {
    m.entries()
        .iter()
        .map(|e| format!("{}<-{}", e.target, e.selector))
        .collect::<Vec<_>>()
        .join(", ")
}

pub async fn decide(ctx: &Ctx, a: DecideArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let request_id: RequestId = a.request_id.parse()?;
    let duration: GrantDuration = a.duration.as_deref().unwrap_or("1h").parse()?;
    let renew_secs = a.renew.as_deref().map(parse_renew).transpose()?;
    c.decide(sesa_client::DecideParams {
        request_id,
        approve: a.approve,
        duration,
        renew_secs,
        mapping: a.mapping,
        bindings: None,
        note: a.note,
        output_mode: a
            .output_mode
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(CliError::err)?,
        command_pattern: a.command_pattern,
    })
    .await?;
    if ctx.json {
        return print_json(&serde_json::json!({"request": request_id, "approved": a.approve}));
    }
    println!(
        "{} {request_id}",
        if a.approve { "approved" } else { "denied" }
    );
    Ok(EXIT_OK)
}

async fn resolve_agent(c: &Client, who: &str) -> Res<AgentId> {
    if let Ok(id) = who.parse::<AgentId>() {
        return Ok(id);
    }
    let agents = c.list_agents().await?;
    let hits: Vec<_> = agents.iter().filter(|a| a.display_name == who).collect();
    match hits.as_slice() {
        [one] => Ok(one.id),
        [] => Err(CliError::err(format!("no agent `{who}`"))),
        _ => Err(CliError::err(format!(
            "several agents are named `{who}`; use the id"
        ))),
    }
}

pub async fn grants(ctx: &Ctx, agent: Option<String>) -> Res<u8> {
    let c = ctx.approver().await?;
    let mut all = c.list_all_grants().await?;
    if let Some(a) = agent {
        let id = resolve_agent(&c, &a).await?;
        all.retain(|g| g.agent_id == id);
    }
    if ctx.json {
        return print_json(&all);
    }
    let mut rows = vec![vec![
        "GRANT".into(),
        "AGENT".into(),
        "ITEM".into(),
        "MAPPING".into(),
        "STATUS".into(),
        "EXPIRES".into(),
        "USES".into(),
        "OUTPUT".into(),
        "COMMAND".into(),
    ]];
    for g in &all {
        rows.push(vec![
            g.id.to_string(),
            g.agent_id.to_string(),
            g.item.display_name.clone(),
            mapping_names(&g.mapping),
            g.status.to_string(),
            if g.once {
                "once".into()
            } else {
                ts_opt(g.expires_at)
            },
            g.uses.to_string(),
            g.output_mode.to_string(),
            g.command_pattern.clone().unwrap_or_else(|| "-".into()),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

pub async fn revoke(ctx: &Ctx, grant_id: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let id: GrantId = grant_id.parse()?;
    c.revoke(id).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"revoked": id}));
    }
    println!("revoked {id}");
    Ok(EXIT_OK)
}

pub async fn agents(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let list = c.list_agents().await?;
    if ctx.json {
        return print_json(&list);
    }
    let mut rows = vec![vec![
        "AGENT".into(),
        "NAME".into(),
        "RENEW".into(),
        "LEASE UNTIL".into(),
        "PAIRED".into(),
        "PROJECT".into(),
    ]];
    for a in &list {
        rows.push(vec![
            a.id.to_string(),
            a.display_name.clone(),
            sesa_core::duration::format_secs(a.renew_interval_secs),
            ts(a.lease_expires_at),
            ts(a.created_at),
            a.project
                .as_ref()
                .map(|p| clean(&p.display().to_string()))
                .unwrap_or_default(),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

pub async fn agent_remove(ctx: &Ctx, id: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let id = resolve_agent(&c, id).await?;
    c.remove_agent(id).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"removed": id}));
    }
    println!("removed agent {id} and revoked its grants");
    Ok(EXIT_OK)
}

pub async fn agent_renew_interval(ctx: &Ctx, id: &str, duration: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let id = resolve_agent(&c, id).await?;
    let secs = parse_renew(duration)?;
    c.set_renew_interval(id, secs).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"agent": id, "renew_secs": secs}));
    }
    println!(
        "renewal interval of {id} is now {}",
        sesa_core::duration::format_secs(secs)
    );
    Ok(EXIT_OK)
}

fn audit_line(e: &AuditEvent) -> String {
    let kind = serde_json::to_value(e.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let mut s = format!("{}  {kind}", ts(e.timestamp));
    if let Some(a) = e.agent_id {
        s.push_str(&format!("  agent={a}"));
    }
    if let Some(i) = &e.item {
        s.push_str(&format!("  item={i}"));
    }
    if let Some(c) = &e.caller {
        s.push_str(&format!("  caller={c}"));
    }
    if let Some(d) = &e.detail {
        s.push_str(&format!("  {d}"));
    }
    s
}

pub async fn log(ctx: &Ctx, n: usize, follow: bool) -> Res<u8> {
    let c = ctx.approver().await?;
    let mut rx = if follow {
        Some(c.subscribe().await?)
    } else {
        None
    };
    let tail = c.audit_tail(n).await?;
    let print = |e: &AuditEvent| {
        if ctx.json {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        } else {
            println!("{}", audit_line(e));
        }
    };
    tail.iter().for_each(print);
    let Some(rx) = rx.as_mut() else {
        return Ok(EXIT_OK);
    };
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(Event::Audit { event }) => print(&event),
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => return Err(CliError::err("connection to the daemon closed")),
            },
            _ = tokio::signal::ctrl_c() => return Ok(EXIT_OK),
        }
    }
}

pub async fn items(ctx: &Ctx, account: Option<String>, search: Option<String>) -> Res<u8> {
    let c = ctx.approver().await?;
    let mut items = c.list_items(account.as_deref().map(Into::into)).await?;
    if let Some(s) = search {
        let s = s.to_lowercase();
        items.retain(|i| i.item.name.to_lowercase().contains(&s));
    }
    if ctx.json {
        return print_json(&items);
    }
    let mut rows = vec![vec![
        "ACCOUNT".into(),
        "ITEM".into(),
        "SCOPE".into(),
        "FIELDS".into(),
        "FLAGS".into(),
    ]];
    for i in &items {
        let mut flags = Vec::new();
        if i.item.reprompt {
            flags.push("reprompt");
        }
        if !i.item.writable {
            flags.push("read-only");
        }
        rows.push(vec![
            i.account.to_string(),
            i.item.name.clone(),
            scope_label(&i.item.scope),
            i.item
                .fields
                .iter()
                .map(|f| f.selector.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            flags.join(","),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

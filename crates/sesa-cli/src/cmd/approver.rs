//! Approver commands that talk to the daemon without interaction (plus `login`).

use crate::cmd::approve::clean;
use std::io::{BufRead, IsTerminal};

use dialoguer::{Input, Password, Select};
use sesa_client::proto::{Event, GrantChanges, LoginPromptKind, PendingKind};
use sesa_client::proto::{QuickUnlockOutcome, ReconnectOutcome};
use sesa_client::sso_relay;
use sesa_client::{BackendStatus, Client, NotificationsReason, SecretValue};
use sesa_core::config::{QuickMethod, UnlockMethod};
use sesa_core::duration::{GrantDuration, parse_renew};
use sesa_core::ids::{AgentId, GrantId, RequestId};
use sesa_core::model::{AccessMode, AuditEvent, Grant, OutputMode};
use sesa_core::policy::ApprovalReason;

use super::print_json;
use crate::cli::{
    ApproveArgs, DecideArgs, GrantAddArgs, GrantDuplicateArgs, GrantEditArgs, LoginArgs,
    QuickUnlockCmd, UnlockArgs,
};
use crate::ctx::{CliError, Ctx, EXIT_LOCKED, EXIT_OK, Res};
use crate::fmt::{host_label, table, ts, ts_opt};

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
        ApprovalReason::ManyCompares => {
            "many compares: more than the allowed number within the hour"
        }
        ApprovalReason::ConfirmUse => "a live grant covers this use; confirm it once",
    }
}

pub(super) async fn status(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let accounts = c.status().await?;
    let pending = c.list_pending().await?;
    let presence = c.approver_presence().await?;
    if presence.presence_off && !ctx.json {
        eprintln!(
            "WARNING: the approver presence check is OFF ([approver] cli_presence = \"off\"): any \
             process of this user can approve requests (test mode)"
        );
    }
    if let Some(p) = c.config_pending().await?
        && !ctx.json
    {
        eprintln!(
            "WARNING: {} configuration change(s) weaken guarded settings and are held \
             (`sesa config pending`, `sesa config accept`, or the sesa GUI)",
            p.weakenings.len()
        );
    }
    // Links of `sesa remote` the daemon holds (none with `RemoteForward`, older daemons).
    let links = c.remote_links().await.unwrap_or_default();
    if ctx.json {
        let mut v = serde_json::json!({"accounts": accounts, "pending": pending.len()});
        if !links.is_empty() {
            v["remote_links"] = serde_json::json!(links);
        }
        return print_json(&v);
    }
    let mut rows = vec![vec!["ACCOUNT".into(), "SERVER".into(), "STATE".into()]];
    for a in &accounts {
        rows.push(vec![
            a.account.to_string(),
            a.instance.to_string(),
            state_label(a),
        ]);
    }
    print!("{}", table(&rows));
    // Only what the STATE column does not already say: an unlocked account that is waiting.
    let now = chrono::Utc::now();
    for a in &accounts {
        if let Some(l) = &a.live_updates
            && a.status == BackendStatus::Unlocked
            && !a.session_expired
            && (l.next_retry_at.is_some() || l.reason == Some(NotificationsReason::NoHub))
        {
            println!(
                "live updates ({}): {} (`sesa reconnect`)",
                a.account,
                super::status::live_label(l.state, l.reason, l.next_retry_at, now)
            );
        }
    }
    println!("pending requests: {}", pending.len());
    for l in &links {
        println!("remote link {}: {} ({})", l.name, l.host, l.state);
    }
    Ok(EXIT_OK)
}

pub const SESSION_EXPIRED_LABEL: &str = "session expired \u{2014} sign in again";

/// `locked (quick unlock available: pin)` etc.
pub fn state_label(a: &sesa_client::proto::AccountStatus) -> String {
    if a.session_expired {
        return SESSION_EXPIRED_LABEL.to_owned();
    }
    let base = format!("{:?}", a.status).to_lowercase();
    match (&a.quick_unlock, a.status) {
        (Some(q), BackendStatus::Locked) if q.available => {
            format!("{base} (quick unlock available: {})", q.method.as_str())
        }
        (Some(q), BackendStatus::Unlocked) if q.needs_pin => {
            format!("{base} (quick unlock: set a PIN)")
        }
        _ => base,
    }
}

fn read_stdin_line() -> Res<String> {
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\n', '\r']).to_owned())
}

/// Runs the login prompt loop for `account`. Also used by `account add`.
pub async fn do_login(ctx: &Ctx, c: &Client, account: &str, password_stdin: bool) -> Res<u8> {
    do_login_with(ctx, c, account, password_stdin, false).await
}

/// Like [`do_login`]; `device` picks "login with device" if the account allows it.
pub async fn do_login_with(
    ctx: &Ctx,
    c: &Client,
    account: &str,
    password_stdin: bool,
    device: bool,
) -> Res<u8> {
    let mut stream = c.login_start(account.into()).await?;
    // Listener of a relayed SSO sign-in (hub login); ends with the login.
    let mut _catcher: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        let (session, kind) = stream.next().await?;
        match kind {
            LoginPromptKind::ChooseMethod { methods } => {
                let want = if device {
                    UnlockMethod::Device
                } else if password_stdin || !std::io::stdin().is_terminal() || ctx.json {
                    UnlockMethod::Password
                } else {
                    let labels: Vec<&str> = methods
                        .iter()
                        .map(|m| match m {
                            UnlockMethod::Password => "Master password",
                            UnlockMethod::Device => "Login with device (approve on your phone)",
                        })
                        .collect();
                    let i = Select::new()
                        .with_prompt(format!("Unlock method for {account}"))
                        .items(&labels)
                        .default(0)
                        .interact()?;
                    methods[i]
                };
                if !methods.contains(&want) {
                    let _ = c.login_cancel(session).await;
                    return Err(CliError::err(
                        "this unlock method is not allowed for the account (see `unlock` in the config)",
                    ));
                }
                let v = match want {
                    UnlockMethod::Password => "password",
                    UnlockMethod::Device => "device",
                };
                stream.input(session, SecretValue::new(v)).await?;
            }
            LoginPromptKind::DeviceApproval {
                fingerprint,
                timeout_secs,
            } => {
                eprintln!(
                    "Confirm on your other device; fingerprint: {fingerprint}\n\
                     Open the Bitwarden app (or web vault) on a device that is logged in, check that it shows \
                     the same phrase and approve the request (waiting up to {} min, Ctrl-C cancels).",
                    timeout_secs.div_ceil(60)
                );
                // Ctrl-C cancels the wait on the daemon side, then the stream ends with `failed`.
                let c2 = c.clone();
                tokio::spawn(async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        let _ = c2.login_cancel(session).await;
                    }
                });
            }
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
            LoginPromptKind::OpenBrowser { url, relay } => {
                if relay {
                    // Hub login: the redirect to localhost must be caught on this machine and
                    // relayed to the hub (ADR 0028 amendment).
                    match sso_relay::Catcher::bind(&url).await {
                        Ok(catcher) => {
                            let c2 = stream.client();
                            if let Some(old) = _catcher.replace(tokio::spawn(async move {
                                let ok = match catcher.wait(sso_relay::TIMEOUT).await {
                                    Ok(q) => c2
                                        .login_input(session, sso_relay::relay_input(&q))
                                        .await
                                        .is_ok(),
                                    Err(_) => false,
                                };
                                if !ok {
                                    let _ = c2.login_cancel(session).await;
                                }
                            })) {
                                old.abort();
                            }
                        }
                        Err(m) => {
                            let _ = c.login_cancel(session).await;
                            return Err(CliError::err(m));
                        }
                    }
                }
                eprintln!("Open this URL to sign in:\n  {url}");
                if relay {
                    eprintln!(
                        "The sign-in finishes on this machine and is relayed to the hub (waiting up to 5 min)."
                    );
                }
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

/// Only web URLs are handed to the system: the URL comes from the server, and anything else (a
/// path, another protocol handler) could start a program.
fn is_web_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"')
}

/// The programs that may open `url` in the default browser, tried in order. No shell is
/// involved: the URL is one argument (`cmd /c start` would interpret its `&`).
fn browser_commands(url: &str) -> Vec<std::process::Command> {
    #[cfg(windows)]
    let commands = {
        // System32 from the API, not from %SystemRoot% (any process can set that variable)
        match sesa_platform::windows::system_directory() {
            Ok(dir) => {
                let mut c = std::process::Command::new(dir.join("rundll32.exe"));
                c.args(["url.dll,FileProtocolHandler", url]);
                vec![c]
            }
            Err(_) => Vec::new(),
        }
    };
    #[cfg(not(windows))]
    let commands = ["xdg-open", "open"]
        .map(|prog| {
            let mut c = std::process::Command::new(prog);
            c.arg(url);
            c
        })
        .into();
    commands
}

/// Best effort: `xdg-open` / `open`, on Windows the default URL handler. The URL is always
/// printed as well.
fn open_browser(url: &str) {
    if !is_web_url(url) {
        return;
    }
    for mut c in browser_commands(url) {
        if c.stdin(std::process::Stdio::null())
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
    // The login asks for the master password itself: on a terminal it opens the approver session.
    let c = ctx.approver_raw().await?;
    do_login_with(ctx, &c, &a.account, a.password_stdin, a.device).await
}

/// PIN from a terminal prompt or the first stdin line.
fn read_pin(ctx: &Ctx, prompt: &str, from_stdin: bool, confirm: bool) -> Res<String> {
    if from_stdin {
        return read_stdin_line();
    }
    if !std::io::stdin().is_terminal() || ctx.json {
        return Err(CliError::err(
            "no terminal for the PIN prompt; pass the PIN on stdin (--pin / --pin-stdin)",
        ));
    }
    let mut p = Password::new().with_prompt(prompt.to_owned());
    if confirm {
        p = p.with_confirmation("Repeat PIN", "The PINs do not match");
    }
    Ok(p.interact()?)
}

/// Account argument or the only candidate.
fn pick_account(
    accounts: &[sesa_client::proto::AccountStatus],
    given: Option<&str>,
    want: impl Fn(&sesa_client::proto::AccountStatus) -> bool,
) -> Res<String> {
    if let Some(a) = given {
        return Ok(a.to_owned());
    }
    let c: Vec<_> = accounts.iter().filter(|a| want(a)).collect();
    match c.as_slice() {
        [one] => Ok(one.account.to_string()),
        [] => Err(CliError::err("no account to act on")),
        _ => Err(CliError::err("several accounts match; name the account")),
    }
}

pub async fn unlock(ctx: &Ctx, a: UnlockArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let accounts = c.status().await?;
    let account = pick_account(&accounts, a.account.as_deref(), |s| {
        s.status != BackendStatus::Unlocked || s.session_expired
    })?;
    let Some(st) = accounts.iter().find(|s| s.account.as_str() == account) else {
        return Err(CliError::err(format!(
            "account `{account}` is not configured"
        )));
    };
    if st.status == BackendStatus::Unlocked && !st.session_expired {
        println!("account `{account}` is already unlocked");
        return Ok(EXIT_OK);
    }
    // quick unlock needs the session, so an expired one goes straight to the full sign-in
    if let Some(q) = st
        .quick_unlock
        .as_ref()
        .filter(|q| q.available && !st.session_expired)
    {
        let interactive = std::io::stdin().is_terminal() && !ctx.json;
        let mut attempts = 0;
        loop {
            let pin = if q.method == QuickMethod::Pin {
                Some(SecretValue::new(read_pin(
                    ctx,
                    &format!("PIN for {account}"),
                    a.pin,
                    false,
                )?))
            } else {
                eprintln!("Waiting for {} authentication ...", q.method.as_str());
                None
            };
            let agent = if q.method == QuickMethod::Polkit {
                Some(super::ttyagent::TtyAgent::start().await)
            } else {
                None
            };
            let outcome = c.quick_unlock(account.as_str().into(), pin).await;
            if let Some(a) = agent {
                a.stop().await;
            }
            match outcome? {
                QuickUnlockOutcome::Unlocked => {
                    if ctx.json {
                        return print_json(
                            &serde_json::json!({"account": account, "status": "unlocked", "method": "quick"}),
                        );
                    }
                    println!("account `{account}` is unlocked (quick unlock)");
                    return Ok(EXIT_OK);
                }
                QuickUnlockOutcome::WrongPin { attempts_left } => {
                    eprintln!("wrong PIN ({attempts_left} attempts left)");
                    attempts += 1;
                    if !interactive || a.pin || attempts >= 5 {
                        return Err(CliError::err("wrong PIN"));
                    }
                }
                QuickUnlockOutcome::Denied { message } => {
                    return Err(CliError::err(format!("quick unlock denied: {message}")));
                }
                QuickUnlockOutcome::Wiped { reason }
                | QuickUnlockOutcome::Unavailable { message: reason } => {
                    eprintln!("quick unlock not possible: {reason}");
                    break; // fall back to the full login
                }
            }
        }
    }
    do_login_with(ctx, &c, &account, false, false).await
}

pub async fn quick_unlock(ctx: &Ctx, cmd: QuickUnlockCmd) -> Res<u8> {
    let c = ctx.approver().await?;
    match cmd {
        QuickUnlockCmd::Status => {
            let accounts = c.status().await?;
            if ctx.json {
                let v: Vec<_> = accounts
                    .iter()
                    .map(|a| serde_json::json!({"account": a.account, "quick_unlock": a.quick_unlock}))
                    .collect();
                return print_json(&v);
            }
            let mut rows = vec![vec![
                "ACCOUNT".into(),
                "QUICK UNLOCK".into(),
                "LIFETIME".into(),
            ]];
            for a in &accounts {
                rows.push(match &a.quick_unlock {
                    None => vec![a.account.to_string(), "off".into(), "-".into()],
                    Some(q) => vec![
                        a.account.to_string(),
                        format!(
                            "{}{}",
                            q.method.as_str(),
                            if q.available {
                                " (armed)"
                            } else if q.needs_pin {
                                " (needs PIN)"
                            } else {
                                ""
                            }
                        ),
                        sesa_core::duration::format_secs(q.lifetime_secs),
                    ],
                });
            }
            print!("{}", table(&rows));
            Ok(EXIT_OK)
        }
        QuickUnlockCmd::Disable { account } => {
            let accounts = c.status().await?;
            let account = pick_account(&accounts, account.as_deref(), |_| true)?;
            c.set_quick_unlock(account.as_str().into(), false, None, None, None)
                .await?;
            println!("quick unlock disabled for `{account}`");
            Ok(EXIT_OK)
        }
        QuickUnlockCmd::Enable {
            account,
            method,
            lifetime,
            pin_stdin,
        } => {
            let accounts = c.status().await?;
            let account = pick_account(&accounts, account.as_deref(), |s| {
                s.status == BackendStatus::Unlocked
            })?;
            let st = accounts.iter().find(|s| s.account.as_str() == account);
            let method: Option<QuickMethod> = method
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(CliError::err)?;
            let lifetime = lifetime
                .as_deref()
                .map(sesa_core::duration::parse_secs)
                .transpose()
                .map_err(|e| CliError::err(e.to_string()))?;
            let effective = method.or(st.and_then(|s| s.quick_unlock.as_ref().map(|q| q.method)));
            // PIN method (also the default): ask for the PIN while the account is unlocked
            let pin = if effective.is_none_or(|m| m == QuickMethod::Pin) {
                Some(SecretValue::new(read_pin(
                    ctx,
                    &format!("New quick unlock PIN for {account}"),
                    pin_stdin,
                    true,
                )?))
            } else {
                None
            };
            c.set_quick_unlock(account.as_str().into(), true, method, pin, lifetime)
                .await?;
            println!("quick unlock enabled for `{account}`");
            Ok(EXIT_OK)
        }
    }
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

pub async fn reconnect(ctx: &Ctx, account: Option<String>) -> Res<u8> {
    let c = ctx.approver().await?;
    let named = account.is_some();
    let results = c.reconnect(account.map(Into::into)).await?;
    // Asked for one account that cannot reconnect: that is a failure.
    let code = match results.first() {
        Some(r) if named && !reconnects(r.outcome) => EXIT_LOCKED,
        _ => EXIT_OK,
    };
    if ctx.json {
        print_json(&serde_json::json!({ "accounts": results }))?;
        return Ok(code);
    }
    for r in &results {
        println!("{}: {}", r.account, outcome_label(r.outcome));
    }
    Ok(code)
}

fn reconnects(o: ReconnectOutcome) -> bool {
    matches!(
        o,
        ReconnectOutcome::Reconnecting | ReconnectOutcome::Connected
    )
}

fn outcome_label(o: ReconnectOutcome) -> &'static str {
    match o {
        ReconnectOutcome::Reconnecting => "reconnecting (see `sesa status`)",
        ReconnectOutcome::Connected => "already connected",
        ReconnectOutcome::Locked => "locked",
        ReconnectOutcome::SignedOut => "signed out",
        ReconnectOutcome::SessionExpired => SESSION_EXPIRED_LABEL,
        ReconnectOutcome::Unsupported => "no live updates for this account",
    }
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
            PendingKind::CaptureCommand {
                command, captures, ..
            } => format!(
                "capture-only command ({} capture(s)) cmd: {}",
                captures.len(),
                clean(command)
            ),
            PendingKind::PickItem {
                targets,
                hint,
                mode,
                command,
                renders,
                not_found,
                ..
            } => format!(
                "{}pick an item for [{}]{}{}{}{}",
                not_found
                    .as_deref()
                    .map(|n| format!("NOT FOUND \"{}\": ", clean(n)))
                    .unwrap_or_default(),
                targets
                    .iter()
                    .map(|t| match &t.selector {
                        Some(s) => format!("{}={}", t.target, s),
                        None => t.target.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                hint.as_deref()
                    .map(|h| format!(", hint: {}", clean(h)))
                    .unwrap_or_default(),
                if *mode == AccessMode::Reveal {
                    " REVEAL"
                } else {
                    ""
                },
                command
                    .as_deref()
                    .map(|c| format!(" cmd: {}", clean(c)))
                    .unwrap_or_default(),
                renders_note(renders)
            ),
            PendingKind::Multi {
                parts,
                pick_targets,
                mode,
                command,
                renders,
                ..
            } => format!(
                "{} parts: {}{}{}{}",
                parts.len() + usize::from(!pick_targets.is_empty()),
                parts
                    .iter()
                    .map(|p| format!(
                        "{} [{}]{}",
                        p.item_display.clone().unwrap_or_else(|| p.item.to_string()),
                        mapping_names(&p.mapping),
                        if p.why.is_none() { " (covered)" } else { "" }
                    ))
                    .chain(
                        (!pick_targets.is_empty())
                            .then(|| {
                                format!(
                                    "pick item for [{}]",
                                    pick_targets
                                        .iter()
                                        .map(|t| t.target.clone())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            })
                            .into_iter()
                    )
                    .collect::<Vec<_>>()
                    .join("; "),
                if *mode == AccessMode::Reveal {
                    " REVEAL"
                } else {
                    ""
                },
                renders_note(renders),
                command
                    .as_deref()
                    .map(|c| format!(" cmd: {}", crate::cmd::approve::clean(c)))
                    .unwrap_or_default(),
            ),
            PendingKind::Send {
                item_display,
                fields,
                attachment,
                recipient_hint,
                max_access_count,
                expires_in_secs,
                password_protect,
                deliver,
                ..
            } => format!(
                "SEND (creates a link anyone can open) {} [{}] to \"{}\", max {} access(es), {}, password {}, deliver {}",
                clean(item_display),
                match attachment {
                    Some(a) => format!("attachment {}", clean(&a.name)),
                    None => clean(&fields.join(", ")),
                },
                clean(recipient_hint),
                max_access_count,
                sesa_core::duration::format_secs(*expires_in_secs),
                if *password_protect { "yes" } else { "no" },
                deliver.as_str(),
            ),
            PendingKind::Access {
                item,
                item_display,
                mapping,
                mode,
                why,
                command,
                existing_grants,
                renders,
                outside_scope,
                verify,
                ..
            } => format!(
                "{} [{}]{}{} ({}){}{}{}",
                item_display.clone().unwrap_or_else(|| item.to_string()),
                mapping_names(mapping),
                if *mode == AccessMode::Reveal {
                    " REVEAL"
                } else if verify.is_some() {
                    " COMPARE ONLY"
                } else {
                    ""
                },
                if *outside_scope {
                    " OUTSIDE SEARCH SCOPE"
                } else {
                    ""
                },
                why_text(*why),
                command
                    .as_deref()
                    .map(|c| format!(" cmd: {}", crate::cmd::approve::clean(c)))
                    .unwrap_or_default(),
                renders_note(renders),
                if existing_grants.is_empty() {
                    String::new()
                } else {
                    format!(
                        " existing grants: {}",
                        existing_grants
                            .iter()
                            .map(|g| g.grant_id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            ),
        };
        let what = if r.review_state == sesa_client::proto::ReviewState::Running {
            format!("{what} [local model reviewing]")
        } else {
            what
        };
        let what = if r.findings.is_empty() {
            what
        } else {
            format!(
                "{what} {}",
                r.findings
                    .iter()
                    .map(crate::cmd::approve::finding_line)
                    .collect::<Vec<_>>()
                    .join(" ")
            )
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

/// ` renders N file(s): a, b` for listings (template names only), empty without renders.
pub fn renders_note(renders: &[String]) -> String {
    if renders.is_empty() {
        String::new()
    } else {
        format!(
            " renders {} file(s): {}",
            renders.len(),
            renders
                .iter()
                .map(|r| crate::cmd::approve::clean(r))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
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
    // A send request is approved through `decide_send` (limits, URL and password for the
    // approver); denying works like for every other request.
    let pending_send = if a.approve {
        c.list_pending()
            .await?
            .into_iter()
            .find(|p| p.id == request_id)
            .filter(|p| matches!(p.kind, PendingKind::Send { .. }))
    } else {
        None
    };
    if let Some(p) = pending_send {
        let e = super::share::edit_from_flags(&p.kind, &a.send)?;
        let done = super::share::approve_send(&c, request_id, e.decision(&p.kind)).await?;
        return super::share::print_approved(&done, ctx.json);
    }
    if super::share::has_send_flags(&a.send) {
        return Err(CliError::err(
            "--max-access, --expires, --password, --no-password and --deliver apply to send requests only",
        ));
    }
    // A request through a shared relay (ADR 0018) defaults to a single use.
    let shared = c
        .list_pending()
        .await?
        .into_iter()
        .find(|p| p.id == request_id)
        .is_some_and(|p| p.caller.relay.as_ref().is_some_and(|r| r.is_shared()));
    let duration: GrantDuration = a
        .duration
        .as_deref()
        .unwrap_or(if shared { "once" } else { "1h" })
        .parse()?;
    let renew_secs = a.renew.as_deref().map(parse_renew).transpose()?;
    let extend_grant: Option<GrantId> = a.extend.as_deref().map(str::parse).transpose()?;
    let scope = if a.no_scope {
        Some(Vec::new())
    } else if a.scope.is_empty() {
        None
    } else {
        let mut v = Vec::new();
        for s in &a.scope {
            v.push(c.scope_resolve(s, false).await?.entry);
        }
        Some(v)
    };
    c.decide(sesa_client::DecideParams {
        scope,
        request_id,
        approve: a.approve,
        duration,
        renew_secs,
        mapping: a.mapping,
        bindings: if a.claims.is_empty() && !a.container.any() {
            None
        } else {
            Some(sesa_core::model::Bindings {
                claims: sesa_core::oidc::parse_constraints(&a.claims).map_err(CliError::err)?,
                container: a.container.binding(),
                ..Default::default()
            })
        },
        note: a.note,
        output_mode: a
            .output_mode
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(CliError::err)?,
        command_pattern: a.command_pattern,
        extend_grant,
        item: a.item,
        groups: a
            .group
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| sesa_client::PickGroup {
                item: c[0].clone(),
                mapping: c[1].clone(),
            })
            .collect(),
        relay_trust: a.relay_trust,
        confirm_each_use: a.confirm_each_use,
        remote_trust: a.remote_trust,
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

/// `sesa approve <request-id> [--item REF --map M ...]`: headless approval.
pub async fn approve_headless(ctx: &Ctx, a: ApproveArgs) -> Res<u8> {
    let id = a
        .request_id
        .ok_or_else(|| CliError::err("a request id is needed"))?;
    decide(
        ctx,
        DecideArgs {
            request_id: id,
            approve: true,
            deny: false,
            duration: a.duration,
            renew: a.renew,
            mapping: a.map,
            item: a.item,
            group: a.group,
            extend: a.extend,
            note: a.note,
            output_mode: a.output_mode,
            command_pattern: a.command_pattern,
            scope: a.scope,
            no_scope: a.no_scope,
            relay_trust: a.relay_trust,
            remote_trust: a.remote_trust,
            send: a.send,
            confirm_each_use: false,
            claims: a.claims,
            container: a.container,
        },
    )
    .await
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
        "CLAIMS".into(),
        "CONTAINER".into(),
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
            if g.bindings.claims.is_empty() {
                "-".into()
            } else {
                clean(&sesa_core::oidc::constraints_text(&g.bindings.claims))
            },
            g.bindings
                .container
                .as_ref()
                .map_or_else(|| "-".into(), |c| clean(&c.to_line())),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// Builds the change set of `sesa grants edit` from the flags.
pub fn changes_from_args(a: &GrantEditArgs) -> Res<GrantChanges> {
    Ok(GrantChanges {
        expires: a.expires.as_deref().map(str::parse).transpose()?,
        mapping: a.map.clone(),
        reason: a.reason.clone(),
        output_mode: a
            .output
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(CliError::err)?,
        command_pattern: if a.clear_command_pattern {
            Some(None)
        } else {
            a.command_pattern.clone().map(Some)
        },
        cwd_prefix: if a.clear_cwd_prefix {
            Some(None)
        } else {
            a.cwd_prefix.clone().map(|p| Some(p.into()))
        },
        host: if a.local_only {
            Some(None)
        } else {
            a.host.clone().map(Some)
        },
        confirm_each_use: a.confirm_each_use,
        container: if a.clear_container {
            Some(None)
        } else {
            a.container.binding().map(Some)
        },
        claims: if a.clear_claims {
            Some(Vec::new())
        } else if a.claims.is_empty() {
            None
        } else {
            Some(sesa_core::oidc::parse_constraints(&a.claims).map_err(CliError::err)?)
        },
    })
}

/// Prompts for every attribute with the current value as default; only differences are sent.
fn prompt_changes(g: &Grant) -> Res<GrantChanges> {
    let mut ch = GrantChanges::default();
    let cur_exp = if g.once {
        "once".to_owned()
    } else {
        g.expires_at.map_or_else(|| "unlimited".to_owned(), ts)
    };
    let exp: String = Input::new()
        .with_prompt(format!(
            "Expires from now (keep, once, unlimited, <n>[smhd]); now: {cur_exp}"
        ))
        .default("keep".to_owned())
        .interact_text()?;
    if exp.trim() != "keep" {
        ch.expires = Some(exp.trim().parse()?);
    }
    let cur_map = g.mapping.to_string();
    let m: String = Input::new()
        .with_prompt("Mapping")
        .with_initial_text(cur_map.clone())
        .interact_text()?;
    if m.trim() != cur_map {
        ch.mapping = Some(m.trim().to_owned());
    }
    let r: String = Input::new()
        .with_prompt("Reason")
        .with_initial_text(g.reason.clone())
        .interact_text()?;
    if r.trim() != g.reason {
        ch.reason = Some(r.trim().to_owned());
    }
    let modes = [
        OutputMode::Masked,
        OutputMode::ExitCodeOnly,
        OutputMode::None,
    ];
    let i = Select::new()
        .with_prompt("Output the agent may see")
        .items(modes.map(|m| m.as_str()))
        .default(modes.iter().position(|m| *m == g.output_mode).unwrap_or(0))
        .interact()?;
    if modes[i] != g.output_mode {
        ch.output_mode = Some(modes[i]);
    }
    let cur = g.command_pattern.clone().unwrap_or_default();
    let p: String = Input::new()
        .with_prompt("Command pattern (empty = any command)")
        .with_initial_text(cur.clone())
        .allow_empty(true)
        .interact_text()?;
    if p.trim() != cur {
        ch.command_pattern = Some(Some(p.trim().to_owned()).filter(|s| !s.is_empty()));
    }
    let cur = g
        .bindings
        .cwd_prefix
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let d: String = Input::new()
        .with_prompt("Working directory prefix (empty = anywhere)")
        .with_initial_text(cur.clone())
        .allow_empty(true)
        .interact_text()?;
    if d.trim() != cur {
        ch.cwd_prefix =
            Some(Some(d.trim().into()).filter(|p: &std::path::PathBuf| !p.as_os_str().is_empty()));
    }
    Ok(ch)
}

pub async fn grant_edit(ctx: &Ctx, a: GrantEditArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let id: GrantId = a.grant_id.parse()?;
    let tty = std::io::stdin().is_terminal() && !ctx.json;
    let changes = if a.no_changes() {
        if !tty {
            return Err(CliError::err(
                "nothing to change: give at least one attribute flag (see `sesa grants edit --help`)",
            ));
        }
        let g = c
            .list_all_grants()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| CliError::err(format!("no grant {id}")))?;
        prompt_changes(&g)?
    } else {
        changes_from_args(&a)?
    };
    if changes.is_empty() {
        println!("nothing changed");
        return Ok(EXIT_OK);
    }
    if tty && changes.expires == Some(GrantDuration::Unlimited) {
        let typed: String = Input::new()
            .with_prompt("Unlimited access. Type \"unlimited\" to confirm")
            .allow_empty(true)
            .interact_text()?;
        if typed.trim() != "unlimited" {
            return Err(CliError::err("not confirmed"));
        }
    }
    let g = c.update_grant(id, changes).await?;
    if ctx.json {
        return print_json(&g);
    }
    println!("updated {}", g.id);
    println!("  status:   {}", g.status);
    println!("  mapping:  {}", mapping_names(&g.mapping));
    println!(
        "  expires:  {}",
        if g.once {
            "once".into()
        } else {
            ts_opt(g.expires_at)
        }
    );
    println!("  reason:   {}", clean(&g.reason));
    println!("  output:   {}", g.output_mode);
    println!(
        "  command:  {}",
        g.command_pattern
            .as_deref()
            .map_or_else(|| "-".to_owned(), clean)
    );
    println!(
        "  cwd:      {}",
        g.bindings
            .cwd_prefix
            .as_ref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string())
    );
    println!(
        "  host:     {}",
        g.bindings
            .host
            .as_deref()
            .map_or_else(|| "local only".to_owned(), host_label)
    );
    if !g.bindings.claims.is_empty() {
        println!(
            "  claims:   {}",
            clean(&sesa_core::oidc::constraints_text(&g.bindings.claims))
        );
    }
    if let Some(c) = &g.bindings.container {
        println!("  container: {}", clean(&c.to_line()));
    }
    Ok(EXIT_OK)
}

fn print_grant(g: &Grant) {
    println!("  grant:    {}", g.id);
    println!("  agent:    {}", g.agent_id);
    println!("  item:     {}", clean(&g.item.display_name));
    println!("  mapping:  {}", mapping_names(&g.mapping));
    println!(
        "  expires:  {}",
        if g.once {
            "once".into()
        } else {
            ts_opt(g.expires_at)
        }
    );
    println!("  output:   {}", g.output_mode);
    println!(
        "  command:  {}",
        g.command_pattern
            .as_deref()
            .map_or_else(|| "-".to_owned(), clean)
    );
    if g.confirm_each_use {
        println!("  confirm:  every use");
    }
    if let Some(c) = &g.bindings.container {
        println!("  container: {}", clean(&c.to_line()));
    }
    if !g.bindings.claims.is_empty() {
        println!(
            "  claims:   {}",
            clean(&sesa_core::oidc::constraints_text(&g.bindings.claims))
        );
    }
}

/// `sesa grants add`: a new grant for an agent, validated like an access request.
pub async fn grant_add(ctx: &Ctx, a: GrantAddArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let agent_id = resolve_agent(&c, &a.agent).await?;
    let duration: GrantDuration = a.expires.as_deref().unwrap_or("1h").parse()?;
    let g = c
        .create_grant(sesa_client::CreateGrantParams {
            agent_id,
            item: a.item,
            mapping: a.map,
            reason: a.reason,
            duration,
            output_mode: a
                .output
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(CliError::err)?,
            command_pattern: a.command_pattern,
            cwd_prefix: a.cwd_prefix.map(Into::into),
            host: a.host,
            note: a.note,
            confirm_each_use: a.confirm_each_use.unwrap_or(false),
            claims: sesa_core::oidc::parse_constraints(&a.claims).map_err(CliError::err)?,
            container: a.container.binding(),
        })
        .await?;
    if ctx.json {
        return print_json(&g);
    }
    println!("created grant {}", g.id);
    print_grant(&g);
    Ok(EXIT_OK)
}

/// `sesa grants duplicate <id> [changes]`: a copy of a grant with the given changes.
pub async fn grant_duplicate(ctx: &Ctx, a: GrantDuplicateArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let id: GrantId = a.grant_id.parse()?;
    let g = c
        .list_all_grants()
        .await?
        .into_iter()
        .find(|g| g.id == id)
        .ok_or_else(|| CliError::err(format!("no grant {id}")))?;
    let duration: GrantDuration = match a.expires.as_deref() {
        Some(d) => d.parse()?,
        None if g.once => GrantDuration::Once,
        None => match g.expires_at {
            None => GrantDuration::Unlimited,
            Some(e) => {
                let left = (e - chrono::Utc::now()).num_seconds();
                if left < 60 {
                    return Err(CliError::err("the grant has (almost) expired")
                        .hint("give --expires for the copy"));
                }
                GrantDuration::For(u64::try_from(left).unwrap_or(60))
            }
        },
    };
    let command_pattern = if a.clear_command_pattern {
        None
    } else {
        a.command_pattern.or_else(|| g.command_pattern.clone())
    };
    let cwd_prefix = if a.clear_cwd_prefix {
        None
    } else {
        a.cwd_prefix
            .map(Into::into)
            .or_else(|| g.bindings.cwd_prefix.clone())
    };
    let n = c
        .create_grant(sesa_client::CreateGrantParams {
            agent_id: g.agent_id,
            item: g.item.item_ref.to_string(),
            mapping: a.map.unwrap_or_else(|| g.mapping.to_string()),
            reason: Some(a.reason.unwrap_or_else(|| g.reason.clone())),
            duration,
            output_mode: Some(match a.output.as_deref() {
                Some(m) => m.parse().map_err(CliError::err)?,
                None => g.output_mode,
            }),
            command_pattern,
            cwd_prefix,
            host: a.host.or_else(|| g.bindings.host.clone()),
            note: a.note,
            confirm_each_use: g.confirm_each_use,
            claims: g.bindings.claims.clone(),
            container: if a.clear_container {
                None
            } else {
                a.container
                    .binding()
                    .or_else(|| g.bindings.container.clone())
            },
        })
        .await?;
    if ctx.json {
        return print_json(&n);
    }
    println!("created grant {} as a copy of {id}", n.id);
    print_grant(&n);
    Ok(EXIT_OK)
}

pub async fn revoke(ctx: &Ctx, grant_id: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let id: GrantId = grant_id.parse()?;
    let removed = c.revoke_checked(id).await?;
    if ctx.json {
        return print_json(
            &serde_json::json!({"revoked": id, "unverifiable_row_deleted": removed}),
        );
    }
    match removed {
        Some(g) => println!(
            "{id}: the stored row did not verify ({}); it was never served and has been deleted",
            g.reason
        ),
        None => println!("revoked {id}"),
    }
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
        "AUTH".into(),
        "RENEW".into(),
        "LEASE UNTIL".into(),
        "PAIRED".into(),
        "PROJECT".into(),
        "SCOPE".into(),
        "RELAY TRUST".into(),
        "REMOTE TRUST".into(),
    ]];
    for a in &list {
        rows.push(vec![
            a.id.to_string(),
            a.display_name.clone(),
            match &a.workload {
                Some(w) => format!("oidc {}: {}", clean(&w.issuer), clean(&w.identity)),
                None => a.auth.clone(),
            },
            sesa_core::duration::format_secs(a.renew_interval_secs),
            ts(a.lease_expires_at),
            ts(a.created_at),
            a.project
                .as_ref()
                .map(|p| clean(&p.display().to_string()))
                .unwrap_or_default(),
            if a.scope.is_empty() {
                "-".into()
            } else {
                format!("{} entries", a.scope.len())
            },
            a.relay
                .as_ref()
                .map_or_else(|| "-".into(), |r| crate::fmt::relay_trust_label(r.trust)),
            a.remote_trust
                .map_or_else(|| "-".into(), |t| format!("{t} (override)")),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// `sesa agents scope list|add|remove|clear`.
pub async fn agent_scope(ctx: &Ctx, cmd: crate::cli::ScopeCmd) -> Res<u8> {
    use crate::cli::ScopeCmd;
    let c = ctx.approver().await?;
    let who = match &cmd {
        ScopeCmd::List { agent }
        | ScopeCmd::Add { agent, .. }
        | ScopeCmd::Remove { agent, .. }
        | ScopeCmd::Clear { agent } => agent.clone(),
    };
    let id = resolve_agent(&c, &who).await?;
    let info = c
        .list_agents()
        .await?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| CliError::err("no such agent"))?;
    let mut entries: Vec<sesa_core::scope::ScopeEntry> =
        info.scope.iter().map(|e| e.entry.clone()).collect();
    match cmd {
        ScopeCmd::List { .. } => {
            if ctx.json {
                return print_json(&serde_json::json!({
                    "agent": id,
                    "entries": info.scope,
                    "show_uri_hosts": info.show_uri_hosts,
                    "restrict_requests": info.restrict_requests,
                }));
            }
            if info.scope.is_empty() {
                println!("no search scope (the agent cannot use list_items)");
            }
            for e in &info.scope {
                println!(
                    "{}{}{}",
                    clean(&e.display),
                    if e.entry.this_level_only {
                        "  (this level only)"
                    } else if e.entry.target.is_tree() {
                        "  (recursive)"
                    } else {
                        ""
                    },
                    if e.stale { "  [not found]" } else { "" }
                );
            }
            println!(
                "show_uri_hosts: {}   restrict_requests: {}",
                on_off(info.show_uri_hosts),
                on_off(info.restrict_requests)
            );
            return Ok(EXIT_OK);
        }
        ScopeCmd::Add {
            entry,
            this_level_only,
            ..
        } => {
            let e = c.scope_resolve(&entry, this_level_only).await?;
            if !entries.iter().any(|x| x.target == e.entry.target) {
                entries.push(e.entry);
            } else {
                // Same target: update the level option.
                for x in &mut entries {
                    if x.target == e.entry.target {
                        x.this_level_only = e.entry.this_level_only;
                    }
                }
            }
        }
        ScopeCmd::Remove { entry, .. } => {
            let e = c.scope_resolve(&entry, false).await?;
            let before = entries.len();
            entries.retain(|x| x.target != e.entry.target);
            if entries.len() == before {
                return Err(CliError::err("that entry is not part of the scope"));
            }
        }
        ScopeCmd::Clear { .. } => entries.clear(),
    }
    let n = entries.len();
    c.set_agent_scope(id, Some(entries), None, None).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"agent": id, "entries": n}));
    }
    println!("scope of {id} now has {n} entries");
    Ok(EXIT_OK)
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

/// `sesa agents set <agent> --show-uri-hosts on|off --restrict-requests on|off
/// --relay-trust shared|personal --remote-trust inherit|personal|shared` (alias `edit`).
pub async fn agent_set(ctx: &Ctx, a: crate::cli::AgentSetArgs) -> Res<u8> {
    if a.show_uri_hosts.is_none()
        && a.restrict_requests.is_none()
        && a.relay_trust.is_none()
        && a.remote_trust.is_none()
    {
        return Err(CliError::err(
            "nothing to change (use --show-uri-hosts, --restrict-requests, --relay-trust and/or --remote-trust)",
        ));
    }
    let c = ctx.approver().await?;
    let id = resolve_agent(&c, &a.agent).await?;
    if let Some(t) = a.relay_trust {
        c.set_relay_trust(id, t).await?;
    }
    if let Some(t) = a.remote_trust {
        c.set_remote_trust(id, t.0).await?;
    }
    if a.show_uri_hosts.is_some() || a.restrict_requests.is_some() {
        c.set_agent_scope(id, None, a.show_uri_hosts, a.restrict_requests)
            .await?;
    }
    if ctx.json {
        return print_json(&serde_json::json!({"agent": id}));
    }
    println!("updated {id}");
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
    if let Some(a) = &e.approver {
        s.push_str(&format!("  approver={a}"));
    }
    if let Some(d) = &e.detail {
        s.push_str(&format!("  {d}"));
    }
    s
}

/// True if the event mentions `needle` (case-insensitive) in its caller or detail.
pub fn audit_mentions(e: &AuditEvent, needle: &str) -> bool {
    let n = needle.to_lowercase();
    [&e.caller, &e.detail]
        .into_iter()
        .flatten()
        .any(|t| t.to_lowercase().contains(&n))
}

pub async fn log(ctx: &Ctx, n: usize, follow: bool, container: Option<&str>) -> Res<u8> {
    let c = ctx.approver().await?;
    let mut rx = if follow {
        Some(c.subscribe().await?)
    } else {
        None
    };
    // A filter looks through more entries than it shows: the log is mostly other callers.
    let tail = c
        .audit_tail(if container.is_some() { n.max(1000) } else { n })
        .await?;
    let keep = |e: &AuditEvent| container.is_none_or(|t| audit_mentions(e, t));
    let tail: Vec<AuditEvent> = {
        let mut v: Vec<_> = tail.into_iter().filter(|e| keep(e)).collect();
        if container.is_some() && v.len() > n {
            v.drain(..v.len() - n);
        }
        v
    };
    let print = |e: &AuditEvent| {
        if !keep(e) {
            return;
        }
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

/// `sesa items policy <item> --confirm always|off`.
pub async fn item_policy(ctx: &Ctx, a: crate::cli::ItemPolicyArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let (account, item_id, name) = c.set_item_policy(a.item, a.confirm).await?;
    if ctx.json {
        return print_json(&serde_json::json!({
            "account": account, "item_id": item_id, "item": name, "confirm": a.confirm,
        }));
    }
    match a.confirm {
        sesa_core::item_policy::ConfirmMode::Always => println!(
            "\"{}\" ({account}): every use now needs a fresh confirmation",
            clean(&name)
        ),
        sesa_core::item_policy::ConfirmMode::Off => {
            println!("\"{}\" ({account}): item policy removed", clean(&name));
        }
    }
    Ok(EXIT_OK)
}

/// `sesa grants adopt [--account X]` (ADR 0039): lists the unsigned rows, signs them after the
/// approver confirmed. Needed once on a machine that upgraded after another one created the
/// signing key.
pub async fn grants_adopt(ctx: &Ctx, a: crate::cli::GrantsAdoptArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let account: Option<sesa_core::ids::AccountId> = a.account.as_deref().map(Into::into);
    let list = c.grants_adopt(account.clone(), None).await?;
    if list.rows.is_empty() {
        if ctx.json {
            return print_json(&list);
        }
        println!("no unsigned grants");
        return Ok(EXIT_OK);
    }
    if !ctx.json {
        println!("Unsigned grants of this machine (not served until adopted):");
        for r in &list.rows {
            println!("  {}  account {}", r.id, r.account);
            println!(
                "    agent    {} ({})",
                clean(&r.agent),
                clean(&r.agent_auth)
            );
            println!(
                "    agent id {}  project {}  created {}  (the name above is not signed; id, project and date identify the record)",
                clean(&r.agent_id),
                clean(r.agent_project.as_deref().unwrap_or("-")),
                r.agent_created
                    .map_or_else(|| "-".to_owned(), |d| d.format("%Y-%m-%d").to_string())
            );
            println!("    item     {}  (name from the vault)", clean(&r.item));
            println!(
                "    kind     {}  output {}{}",
                clean(&r.kind),
                clean(&r.output_mode),
                if r.confirm_each_use {
                    "  confirm each use"
                } else {
                    ""
                }
            );
            println!(
                "    fields   {}",
                if r.fields.is_empty() {
                    "-".to_owned()
                } else {
                    r.fields.join(",")
                }
            );
            println!(
                "    command  {}",
                r.command_pattern.as_deref().map_or("any".to_owned(), clean)
            );
            println!(
                "    bindings {}",
                if r.bindings.is_empty() {
                    "none".to_owned()
                } else {
                    clean(&r.bindings)
                }
            );
            println!(
                "    until    {}{}",
                r.expires_at
                    .map_or("unlimited".to_owned(), |t| t.to_rfc3339()),
                if r.once { "  (once)" } else { "" },
            );
            println!("    digest   {}", r.digest);
        }
    }
    if !a.yes {
        if ctx.json || !std::io::stdin().is_terminal() {
            return Err(CliError::err(
                "adopting needs your confirmation: run `sesa grants adopt` on a terminal or pass --yes after reviewing the list",
            ));
        }
        let ok = dialoguer::Confirm::new()
            .with_prompt(
                "Sign these grants so that they are served again? Only do this if they are yours",
            )
            .default(false)
            .interact()?;
        if !ok {
            println!("nothing adopted");
            return Ok(EXIT_OK);
        }
    }
    // The digests come from the listing above (also with `--yes`): the daemon signs a row only
    // if it still has exactly the content that was shown.
    let rows: Vec<sesa_client::proto::AdoptSelection> = list
        .rows
        .iter()
        .map(|r| sesa_client::proto::AdoptSelection {
            id: r.id,
            digest: r.digest.clone(),
        })
        .collect();
    let done = c.grants_adopt(account, Some(rows)).await?;
    if ctx.json {
        return print_json(&done);
    }
    println!("{} grant(s) adopted", done.adopted);
    for id in &done.changed {
        eprintln!("refused: grant {id} changed after it was listed; run the command again");
    }
    for e in &done.errors {
        eprintln!("failed: {e}");
    }
    Ok(if done.errors.is_empty() && done.changed.is_empty() {
        EXIT_OK
    } else {
        1
    })
}

/// `sesa grants purge-invalid [--account X]` (ADR 0039).
pub async fn grants_purge_invalid(ctx: &Ctx, a: crate::cli::GrantsPurgeArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let gone = c
        .grants_purge_invalid(a.account.as_deref().map(Into::into))
        .await?;
    if ctx.json {
        return print_json(&gone);
    }
    if gone.is_empty() {
        println!("no invalid grant rows");
    }
    for g in &gone {
        println!("deleted {} ({}): {}", g.id, g.account, g.reason);
    }
    Ok(EXIT_OK)
}

/// `sesa grants rekey [--account X] [--drop-previous]` (ADR 0039).
pub async fn grants_rekey(ctx: &Ctx, a: crate::cli::GrantsRekeyArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let r = c
        .grants_rekey(a.account.as_deref().map(Into::into), a.drop_previous)
        .await?;
    if ctx.json {
        return print_json(&r);
    }
    for x in &r.accounts {
        if x.previous_dropped {
            println!("{}: previous signing key removed", x.account);
        } else {
            println!(
                "{}: new signing key {} ({} grants signed again, {} skipped because their signature was invalid)",
                x.account, x.key_id, x.resigned, x.skipped
            );
        }
    }
    for e in &r.errors {
        eprintln!("failed: {e}");
    }
    Ok(if r.errors.is_empty() { EXIT_OK } else { 1 })
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_web_urls_reach_the_browser() {
        let oauth = "https://id.example.org/authorize?client_id=a&state=b%20c&x=^|<>";
        assert!(super::is_web_url(oauth));
        assert!(super::is_web_url("http://127.0.0.1:8000/cb"));
        for bad in [
            "",
            "file:///etc/passwd",
            "C:\\Windows\\System32\\calc.exe",
            "javascript:alert(1)",
            "ms-settings:",
            "-https://x",
            "https://x y",
            "https://x\ny",
            "https://x\0",
            "https://x\"y",
        ] {
            assert!(!super::is_web_url(bad), "{bad:?}");
        }
        // the URL is one argument of the opener, unchanged
        for c in super::browser_commands(oauth) {
            assert_eq!(c.get_args().last(), Some(std::ffi::OsStr::new(oauth)));
        }
    }
}

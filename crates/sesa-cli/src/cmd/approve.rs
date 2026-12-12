//! `sesa approve`: interactive approver loop on the terminal.

use std::collections::{HashSet, VecDeque};
use std::io::IsTerminal;
use std::time::{Duration, Instant};

use console::{Key, Term};
use dialoguer::{Confirm, Input, Select};
use sesa_client::proto::{Event, ListedItem, PendingApproval, PendingKind};
use sesa_client::{Client, DecideParams};
use sesa_core::duration::{GrantDuration, format_secs, parse_renew};
use sesa_core::ids::RequestId;
use sesa_core::item_ref::ItemKey;
use sesa_core::mapping::{Mapping, env_slug};
use sesa_core::model::{AccessMode, OutputMode};
use sesa_core::policy::ApprovalReason;
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

use super::approver::{mapping_names, why_text};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::ts;
use crate::picker::{choose_fields, name_targets};

/// Keys are ignored for this long after a request is shown (protects against type-ahead).
pub const DEBOUNCE: Duration = Duration::from_secs(1);
const REPROMPT_NOTE: &str = "reprompt-confirmed";
const DURATIONS: [&str; 8] = ["once", "15m", "1h", "8h", "1d", "7d", "30d", "unlimited"];

#[derive(Clone)]
pub struct State {
    pub duration: GrantDuration,
    pub renew: u64,
    pub mapping: Option<Mapping>,
    pub output: OutputMode,
    pub command_pattern: Option<String>,
}

/// Replaces control characters (terminal escape injection by an agent-supplied string).
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub fn render_request(p: &PendingApproval, st: &State, item: Option<&ListedItem>) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "\n=== Approval request {} (expires {}) ===\n",
        p.id,
        ts(p.expires_at)
    ));
    o.push_str(&format!(
        "Agent:    {} ({})\n",
        clean(&p.agent_name),
        match &p.kind {
            PendingKind::Access { agent_id, .. } => agent_id.to_string(),
            PendingKind::Pairing { .. } => "new, not yet paired".into(),
        }
    ));
    let c = &p.caller;
    let anchor = c
        .anchor_label
        .clone()
        .or_else(|| c.anchor_exe.as_ref().map(|e| e.display().to_string()))
        .unwrap_or_else(|| "unknown".into());
    o.push_str(&format!("Anchor:   {}\n", clean(&anchor)));
    o.push_str(&format!(
        "Caller:   {} (pid {}, uid {})\n",
        clean(
            &c.exe
                .as_ref()
                .map_or_else(|| "unknown".into(), |e| e.display().to_string())
        ),
        c.pid,
        c.uid
    ));
    o.push_str(&format!(
        "Dir:      {}\n",
        clean(
            &c.cwd
                .as_ref()
                .map_or_else(|| "unknown".into(), |e| e.display().to_string())
        )
    ));
    o.push_str(&format!(
        "Host:     {}{}\n",
        clean(c.host.as_deref().unwrap_or("unknown")),
        if c.remote { "  [REMOTE]" } else { "" }
    ));
    match &p.kind {
        PendingKind::Pairing {
            code,
            project,
            agent_type,
        } => {
            if let Some(pr) = project {
                o.push_str(&format!(
                    "Pairing request: {} ({}) for project {}\n",
                    clean(&p.agent_name),
                    clean(agent_type.as_deref().unwrap_or("agent")),
                    clean(&pr.display().to_string())
                ));
            }
            o.push_str(&format!(
                "Request:  pair a new agent, code {code} (must match the agent's output)\n"
            ));
            o.push_str(&format!("Renew interval: {}\n", format_secs(st.renew)));
            o.push_str("\n[a] approve   [d] deny (default)   [r] renew interval   [q] quit\n");
        }
        PendingKind::Access {
            item: iref,
            item_display,
            mapping,
            reason,
            mode,
            why,
            command,
            ..
        } => {
            let name = item_display.clone().unwrap_or_else(|| iref.to_string());
            let acct = item
                .map(|i| format!("  [account {}]", i.account))
                .unwrap_or_default();
            let rep = if item.is_some_and(|i| i.item.reprompt) {
                "  (master password re-prompt item)"
            } else {
                ""
            };
            o.push_str(&format!("Item:     {}{acct}{rep}\n", clean(&name)));
            let m = st.mapping.as_ref().unwrap_or(mapping);
            o.push_str(&format!(
                "Mapping:  {}{}\n",
                mapping_names(m),
                if st.mapping.is_some() {
                    "   (edited)"
                } else {
                    ""
                }
            ));
            if *mode == AccessMode::Reveal {
                o.push_str("Mode:     REVEAL - the agent receives the plain values!\n");
            } else {
                o.push_str("Mode:     exec (values go into a child process)\n");
            }
            o.push_str(&format!("Reason:   {}\n", clean(reason)));
            match command {
                Some(c) => o.push_str(&format!("Command:  {}\n", clean(c))),
                None => o.push_str("Command:  (not given)\n"),
            }
            o.push_str(&format!("Why:      {}\n", why_text(*why)));
            if *why == ApprovalReason::LeaseExpired {
                o.push_str(&format!("Renew interval: {}\n", format_secs(st.renew)));
                o.push_str(
                    "\n[a] renew lease   [d] deny (default)   [r] renew interval   [q] quit\n",
                );
            } else {
                o.push_str(&format!(
                    "Duration: {}   Renew interval: {}\n",
                    st.duration,
                    format_secs(st.renew)
                ));
                o.push_str(&format!(
                    "Output:   {}   Command pattern: {}\n",
                    st.output,
                    st.command_pattern
                        .as_deref()
                        .map_or_else(|| "(any command)".to_owned(), clean)
                ));
                o.push_str("\n[a] approve   [d] deny (default)   [e] edit mapping   [t] duration   [o] output mode   [c] command pattern   [r] renew interval   [q] quit\n");
            }
        }
    }
    o
}

fn find_item<'a>(items: &'a [ListedItem], p: &PendingApproval) -> Option<&'a ListedItem> {
    let PendingKind::Access {
        item, item_display, ..
    } = &p.kind
    else {
        return None;
    };
    items.iter().find(|li| {
        let key = match &item.item {
            ItemKey::Id(u) => li.item.id == *u,
            ItemKey::Name(n) => {
                li.item.name == *n || item_display.as_deref() == Some(li.item.name.as_str())
            }
        };
        key && item.account.as_ref().is_none_or(|a| a == &li.account)
    })
}

fn read_key_debounced(shown: Instant) -> Option<Key> {
    let term = Term::stderr();
    loop {
        match term.read_key() {
            Ok(k) if shown.elapsed() < DEBOUNCE => drop(k),
            Ok(k) => return Some(k),
            Err(_) => return None,
        }
    }
}

enum Flow {
    Next,
    Quit,
}

fn pick_duration() -> Res<GrantDuration> {
    let i = Select::new()
        .with_prompt("Grant duration")
        .items(DURATIONS)
        .default(2)
        .interact()?;
    if DURATIONS[i] == "unlimited" {
        let typed: String = Input::new()
            .with_prompt("Unlimited access. Type \"unlimited\" to confirm")
            .allow_empty(true)
            .interact_text()?;
        if typed.trim() != "unlimited" {
            return Err(CliError::err("not confirmed"));
        }
    }
    Ok(DURATIONS[i].parse()?)
}

fn pick_output() -> Res<OutputMode> {
    const MODES: [(&str, OutputMode); 3] = [
        ("masked (agent sees masked output)", OutputMode::Masked),
        (
            "exit-code-only (agent sees only the exit code)",
            OutputMode::ExitCodeOnly,
        ),
        ("none (agent sees only success/failure)", OutputMode::None),
    ];
    let i = Select::new()
        .with_prompt("Output the agent may see")
        .items(MODES.iter().map(|m| m.0))
        .default(0)
        .interact()?;
    Ok(MODES[i].1)
}

/// Suggested patterns for a command line: exact, or its first word followed by ` *`.
pub fn pattern_suggestions(command: &str) -> Vec<String> {
    let c = command.trim();
    let mut v = vec![c.to_owned()];
    if let Some((first, _)) = c.split_once(' ') {
        v.push(format!("{first} *"));
    }
    v
}

fn pick_pattern(command: Option<&str>, current: Option<&str>) -> Res<Option<String>> {
    let mut items = vec!["any command (no restriction)".to_owned()];
    let sugg = command.map(pattern_suggestions).unwrap_or_default();
    items.extend(sugg.iter().cloned());
    items.push("custom glob...".to_owned());
    let i = Select::new()
        .with_prompt("Allow only commands matching")
        .items(&items)
        .default(0)
        .interact()?;
    if i == 0 {
        Ok(None)
    } else if i == items.len() - 1 {
        let s: String = Input::new()
            .with_prompt("Glob (* any, ? one character) over the whole command line")
            .with_initial_text(current.unwrap_or_default())
            .interact_text()?;
        Ok(Some(s.trim().to_owned()).filter(|s| !s.is_empty()))
    } else {
        Ok(Some(sugg[i - 1].clone()))
    }
}

async fn decide_one(c: &Client, p: PendingApproval) -> Res<Flow> {
    let items = c.list_items(None).await.unwrap_or_default();
    let item = find_item(&items, &p).cloned();
    let renewing = matches!(
        &p.kind,
        PendingKind::Access {
            why: ApprovalReason::LeaseExpired,
            ..
        }
    );
    let renew = match &p.kind {
        PendingKind::Access { agent_id, .. } => c
            .list_agents()
            .await
            .ok()
            .and_then(|a| a.into_iter().find(|x| x.id == *agent_id))
            .map_or(3600, |a| a.renew_interval_secs),
        PendingKind::Pairing { .. } => 3600,
    };
    let mut st = State {
        duration: GrantDuration::For(3600),
        renew,
        mapping: None,
        output: OutputMode::Masked,
        command_pattern: None,
    };
    eprint!("\x07");
    loop {
        print!("{}", render_request(&p, &st, item.as_ref()));
        let shown = Instant::now();
        let Some(key) = read_key_debounced(shown) else {
            return Ok(Flow::Quit);
        };
        let is_access = matches!(p.kind, PendingKind::Access { .. });
        match key {
            Key::Char('q') | Key::CtrlC => return Ok(Flow::Quit),
            Key::Char('d' | 'D') | Key::Enter | Key::Escape => {
                send(c, DecideParams::deny(p.id)).await;
                return Ok(Flow::Next);
            }
            Key::Char('r' | 'R') => {
                let s: String = Input::new()
                    .with_prompt("Renewal interval (e.g. 15m, 1h, 1d)")
                    .with_initial_text(format_secs(st.renew))
                    .interact_text()?;
                match parse_renew(&s) {
                    Ok(v) => st.renew = v,
                    Err(e) => eprintln!("{e}"),
                }
            }
            Key::Char('t' | 'T') if is_access && !renewing => match pick_duration() {
                Ok(d) => st.duration = d,
                Err(e) => eprintln!("{}", e.msg),
            },
            Key::Char('o' | 'O') if is_access && !renewing => match pick_output() {
                Ok(m) => st.output = m,
                Err(e) => eprintln!("{}", e.msg),
            },
            Key::Char('c' | 'C') if is_access && !renewing => {
                let cmd = match &p.kind {
                    PendingKind::Access { command, .. } => command.clone(),
                    PendingKind::Pairing { .. } => None,
                };
                match pick_pattern(cmd.as_deref(), st.command_pattern.as_deref()) {
                    Ok(v) => st.command_pattern = v,
                    Err(e) => eprintln!("{}", e.msg),
                }
            }
            Key::Char('e' | 'E') if is_access && !renewing => {
                if let Err(e) = edit_mapping(&p, item.as_ref(), &mut st) {
                    eprintln!("{}", e.msg);
                }
            }
            Key::Char('a' | 'A') => {
                let mut d = DecideParams::deny(p.id);
                d.approve = true;
                d.renew_secs = Some(st.renew);
                if let PendingKind::Access { mode, .. } = &p.kind {
                    if !renewing {
                        d.duration = st.duration;
                        d.mapping = st.mapping.as_ref().map(ToString::to_string);
                        d.output_mode = Some(st.output);
                        d.command_pattern = st.command_pattern.clone();
                    }
                    if *mode == AccessMode::Reveal
                        && !Confirm::new()
                            .with_prompt("This reveals the plain values to the agent. Approve?")
                            .default(false)
                            .interact()?
                    {
                        continue;
                    }
                    if !renewing && let Some(li) = item.as_ref().filter(|i| i.item.reprompt) {
                        let typed: String = Input::new()
                            .with_prompt(format!(
                                "Re-prompt item: type the item name \"{}\" to approve",
                                li.item.name
                            ))
                            .allow_empty(true)
                            .interact_text()?;
                        if typed != li.item.name {
                            eprintln!("name does not match; not approved");
                            continue;
                        }
                        d.note = Some(REPROMPT_NOTE.into());
                    }
                }
                send(c, d).await;
                return Ok(Flow::Next);
            }
            _ => {}
        }
    }
}

fn edit_mapping(p: &PendingApproval, item: Option<&ListedItem>, st: &mut State) -> Res<()> {
    let PendingKind::Access {
        mapping,
        item_display,
        ..
    } = &p.kind
    else {
        return Ok(());
    };
    let current = st.mapping.as_ref().unwrap_or(mapping);
    let prefix = item_display.clone().unwrap_or_default();
    let new = if let Some(li) = item {
        let pre: Vec<_> = current.selectors().cloned().collect();
        let chosen = choose_fields(&li.item, &pre)?;
        name_targets(&prefix, &chosen, Some(current))?
    } else {
        let s: String = Input::new()
            .with_prompt("Mapping")
            .with_initial_text(current.to_string())
            .interact_text()?;
        Mapping::parse_with_prefix(&s, Some(&env_slug(&prefix)))?
    };
    st.mapping = Some(new);
    Ok(())
}

async fn send(c: &Client, d: DecideParams) {
    let approve = d.approve;
    match c.decide(d).await {
        Ok(()) => println!("{}", if approve { "-> approved" } else { "-> denied" }),
        Err(e) => println!("-> not applied: {e}"),
    }
}

fn drain(
    rx: &mut Receiver<Event>,
    queue: &mut VecDeque<PendingApproval>,
    seen: &mut HashSet<RequestId>,
    done: &mut HashSet<RequestId>,
) -> Res<()> {
    loop {
        match rx.try_recv() {
            Ok(ev) => absorb(ev, queue, seen, done),
            Err(TryRecvError::Empty) => return Ok(()),
            Err(TryRecvError::Lagged(_)) => {}
            Err(TryRecvError::Closed) => {
                return Err(CliError::err("connection to the daemon closed"));
            }
        }
    }
}

fn absorb(
    ev: Event,
    queue: &mut VecDeque<PendingApproval>,
    seen: &mut HashSet<RequestId>,
    done: &mut HashSet<RequestId>,
) {
    match ev {
        Event::NewApprovalRequest { pending } if seen.insert(pending.id) => {
            queue.push_back(*pending)
        }
        Event::ApprovalResolved { request_id, .. } => {
            done.insert(request_id);
        }
        _ => {}
    }
}

pub async fn run(ctx: &Ctx) -> Res<u8> {
    if ctx.json || !std::io::stdin().is_terminal() || !Term::stderr().is_term() {
        return Err(CliError::err("`sesa approve` needs a terminal")
            .hint("headless: `sesa pending` and `sesa decide <id> --approve|--deny`"));
    }
    let c = ctx.approver().await?;
    let mut rx = c.subscribe().await?;
    let mut queue: VecDeque<PendingApproval> = VecDeque::new();
    let mut seen = HashSet::new();
    let mut done = HashSet::new();
    for p in c.list_pending().await? {
        if seen.insert(p.id) {
            queue.push_back(p);
        }
    }
    println!("sesa approver: waiting for requests (Ctrl-C or q to quit)");
    loop {
        drain(&mut rx, &mut queue, &mut seen, &mut done)?;
        let Some(p) = queue.pop_front() else {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(ev) => absorb(ev, &mut queue, &mut seen, &mut done),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Err(CliError::err("connection to the daemon closed")),
                },
                _ = tokio::signal::ctrl_c() => return Ok(EXIT_OK),
            }
            continue;
        };
        if done.contains(&p.id) {
            continue;
        }
        if let Flow::Quit = decide_one(&c, p).await? {
            return Ok(EXIT_OK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sesa_core::ids::AgentId;
    use sesa_core::model::CallerContext;

    fn pending(reason: &str) -> PendingApproval {
        PendingApproval {
            id: RequestId::new(),
            agent_name: "agent\x1b[2J".into(),
            caller: CallerContext {
                pid: 42,
                uid: 1000,
                exe: Some("/usr/bin/sesa".into()),
                cwd: Some("/work/proj".into()),
                anchor_exe: Some("/usr/bin/claude".into()),
                anchor_label: Some("claude-code".into()),
                host: Some("laptop".into()),
                remote: true,
            },
            created_at: Utc::now(),
            expires_at: Utc::now(),
            kind: PendingKind::Access {
                agent_id: AgentId::new(),
                item: "demo-login".parse().unwrap(),
                item_display: Some("demo-login".into()),
                mapping: "DB_PASS=password,U=username".parse().unwrap(),
                reason: reason.into(),
                mode: AccessMode::Reveal,
                why: ApprovalReason::NoGrant,
                command: Some("psql -c 'select 1'".into()),
            },
        }
    }

    #[test]
    fn rendering_shows_context_names_only_and_sanitizes() {
        let st = State {
            duration: GrantDuration::For(3600),
            renew: 3600,
            mapping: None,
            output: OutputMode::ExitCodeOnly,
            command_pattern: Some("psql *".into()),
        };
        let s = render_request(&pending("deploy\nnow"), &st, None);
        for want in [
            "claude-code",
            "/usr/bin/sesa",
            "/work/proj",
            "laptop",
            "[REMOTE]",
            "demo-login",
            "DB_PASS<-password",
            "U<-username",
            "REVEAL",
            "no grant",
            "Duration: 1h",
            "Command:  psql -c 'select 1'",
            "Output:   exit-code-only",
            "Command pattern: psql *",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        assert!(!s.contains('\x1b'), "control characters must be stripped");
        assert!(s.contains("deploy?now"));
    }

    #[test]
    fn pairing_shows_project_and_type() {
        let st = State {
            duration: GrantDuration::Once,
            renew: 3600,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
        };
        let mut p = pending("r");
        p.agent_name = "codex@web".into();
        p.kind = PendingKind::Pairing {
            code: "ABC234".into(),
            project: Some("/work/web".into()),
            agent_type: Some("codex".into()),
        };
        let s = render_request(&p, &st, None);
        assert!(
            s.contains("Pairing request: codex@web (codex) for project /work/web"),
            "{s}"
        );
        assert!(s.contains("Anchor:") && s.contains("ABC234"));
    }

    #[test]
    fn lease_renewal_prompt_has_no_duration() {
        let mut p = pending("r");
        if let PendingKind::Access { why, .. } = &mut p.kind {
            *why = ApprovalReason::LeaseExpired;
        }
        let st = State {
            duration: GrantDuration::Once,
            renew: 900,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
        };
        let s = render_request(&p, &st, None);
        assert!(s.contains("renew lease") && !s.contains("[t] duration"));
        assert!(s.contains("15m"));
    }

    #[test]
    fn pattern_suggestions_exact_and_first_word() {
        assert_eq!(
            pattern_suggestions("npm run build"),
            ["npm run build", "npm *"]
        );
        assert_eq!(pattern_suggestions("ls"), ["ls"]);
    }

    #[test]
    fn events_are_deduplicated() {
        let mut q = VecDeque::new();
        let (mut seen, mut done) = (HashSet::new(), HashSet::new());
        let p = pending("x");
        let ev = || Event::NewApprovalRequest {
            pending: Box::new(p.clone()),
        };
        absorb(ev(), &mut q, &mut seen, &mut done);
        absorb(ev(), &mut q, &mut seen, &mut done);
        assert_eq!(q.len(), 1);
        absorb(
            Event::ApprovalResolved {
                request_id: p.id,
                outcome: sesa_client::proto::ApprovalOutcome::Denied,
            },
            &mut q,
            &mut seen,
            &mut done,
        );
        assert!(done.contains(&p.id));
    }
}

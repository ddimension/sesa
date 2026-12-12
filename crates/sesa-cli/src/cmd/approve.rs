//! `sesa approve`: interactive approver loop on the terminal.

use std::collections::{HashSet, VecDeque};
use std::io::IsTerminal;
use std::time::{Duration, Instant};

use console::{Key, Term};
use dialoguer::{Confirm, Input, Select};
use sesa_client::proto::{
    Event, GrantHandle, ListedItem, PendingApproval, PendingKind, TargetHint,
};
use sesa_client::{Client, DecideParams};
use sesa_core::duration::{GrantDuration, format_secs, parse_renew};
use sesa_core::ids::{GrantId, RequestId};
use sesa_core::item_ref::ItemKey;
use sesa_core::mapping::{Mapping, env_slug};
use sesa_core::model::{AccessMode, OutputMode};
use sesa_core::policy::ApprovalReason;
use sesa_core::selector::FieldSelector;
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

use super::approver::{mapping_names, why_text};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::ts;
use crate::picker::{choose_fields, choose_item, item_reference, name_targets, selectors_of};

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
    /// Extend this existing grant instead of creating a new one.
    pub extend: Option<GrantId>,
    /// Item chosen for an item-less request: `(reference, display name)`.
    pub picked: Option<(String, String)>,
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
            PendingKind::Access { agent_id, .. } | PendingKind::PickItem { agent_id, .. } =>
                agent_id.to_string(),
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
            grant,
            existing_grants,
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
            if let Some(g) = grant {
                o.push_str(&format!("Handle:   the agent used grant {g}\n"));
            }
            if *why != ApprovalReason::LeaseExpired && !existing_grants.is_empty() {
                o.push_str("Existing grants of this agent on the item (an approval creates a new grant unless you extend one):\n");
                for g in existing_grants {
                    o.push_str(&format!("  - {}\n", describe_grant(g)));
                }
                match st.extend {
                    Some(id) => o.push_str(&format!("Will:      EXTEND grant {id}\n")),
                    None => o.push_str("Will:      create a NEW grant\n"),
                }
            }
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
                let extend_key = if existing_grants.is_empty() {
                    ""
                } else {
                    "   [x] extend a grant"
                };
                o.push_str(&format!("\n[a] approve   [d] deny (default)   [e] edit mapping   [t] duration   [o] output mode   [c] command pattern{extend_key}   [r] renew interval   [q] quit\n"));
            }
        }
        PendingKind::PickItem {
            targets,
            hint,
            reason,
            mode,
            command,
            ..
        } => {
            o.push_str("Request:  item-less: the agent does not know the item; you pick it\n");
            o.push_str(&format!(
                "Targets:  {}\n",
                targets
                    .iter()
                    .map(|t| match &t.selector {
                        Some(s) => format!("{} (suggested field: {})", t.target, clean(s)),
                        None => t.target.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if let Some(h) = hint {
                o.push_str(&format!("Hint:     {}\n", clean(h)));
            }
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
            match (&st.picked, &st.mapping) {
                (Some((_, name)), Some(m)) => o.push_str(&format!(
                    "Picked:   {} -> {}\n",
                    clean(name),
                    mapping_names(m)
                )),
                _ => o.push_str("Picked:   (nothing yet: press [p])\n"),
            }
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
            o.push_str("\n[p] pick item and fields   [a] approve   [d] deny (default)   [t] duration   [o] output mode   [c] command pattern   [r] renew interval   [q] quit\n");
        }
    }
    o
}

/// One line about an existing grant for the approver (names and settings only).
pub fn describe_grant(g: &GrantHandle) -> String {
    format!(
        "{}  [{}]  {}  output {}  cmd {}",
        g.grant_id,
        g.mapping.replace('=', "<-"),
        if g.once {
            "once".to_owned()
        } else {
            g.expires_at.map_or_else(|| "unlimited".to_owned(), ts)
        },
        g.output_mode,
        g.command_pattern
            .as_deref()
            .map_or_else(|| "any".to_owned(), clean)
    )
}

/// Index of the selector that fits `target` best: the agent's hint, else the conventional
/// suffix (`*_USER` -> username, `*_PASS` -> password, ...).
pub fn default_selector(
    target: &str,
    hint: Option<&str>,
    available: &[FieldSelector],
) -> Option<usize> {
    if let Some(h) = hint.and_then(|h| h.parse::<FieldSelector>().ok())
        && let Some(i) = available.iter().position(|a| *a == h)
    {
        return Some(i);
    }
    let up = target.to_ascii_uppercase();
    available.iter().position(|sel| {
        sesa_core::mapping::auto_target("", sel).is_ok_and(|suffix| {
            let suffix = suffix.as_str();
            !suffix.is_empty() && (up == suffix || up.ends_with(&format!("_{suffix}")))
        })
    })
}

/// Items matching the hint words first (stable otherwise).
pub fn order_by_hint(items: &[ListedItem], hint: Option<&str>) -> Vec<ListedItem> {
    let words: Vec<String> = hint
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let score = |li: &ListedItem| {
        let n = li.item.name.to_lowercase();
        words.iter().filter(|w| n.contains(w.as_str())).count()
    };
    let mut v = items.to_vec();
    v.sort_by_key(|li| std::cmp::Reverse(score(li)));
    v
}

/// Maps every requested target to a (non-empty) field of the item, with suggestions.
fn map_targets(
    item: &sesa_client::ItemSummary,
    targets: &[TargetHint],
) -> Res<sesa_core::mapping::Mapping> {
    use sesa_core::mapping::{EnvName, MappingEntry};
    let available = selectors_of(item);
    if available.is_empty() {
        return Err(CliError::err(format!(
            "item `{}` has no selectable fields",
            item.name
        )));
    }
    let labels: Vec<String> = available.iter().map(ToString::to_string).collect();
    let mut entries = Vec::new();
    for t in targets {
        let default = default_selector(&t.target, t.selector.as_deref(), &available).unwrap_or(0);
        let i = Select::new()
            .with_prompt(format!("Field for {}", clean(&t.target)))
            .items(&labels)
            .default(default)
            .interact()?;
        entries.push(MappingEntry {
            target: EnvName::new(&t.target)?,
            selector: available[i].clone(),
        });
    }
    Ok(Mapping::new(entries)?)
}

/// Picks the item (fuzzy search, the hint's matches first) and maps the targets.
async fn pick_item(
    c: &Client,
    p: &PendingApproval,
    items: &[ListedItem],
    st: &mut State,
) -> Res<()> {
    let PendingKind::PickItem { targets, hint, .. } = &p.kind else {
        return Ok(());
    };
    let ordered = order_by_hint(items, hint.as_deref());
    let li = &ordered[choose_item(&ordered)?];
    let mapping = map_targets(&li.item, targets)?;
    let instance = c
        .status()
        .await
        .ok()
        .and_then(|a| a.into_iter().find(|s| s.account == li.account))
        .map(|s| s.instance);
    st.picked = Some((item_reference(li, instance.as_ref()), li.item.name.clone()));
    st.mapping = Some(mapping);
    Ok(())
}

/// Choose which existing grant to extend (or none).
fn pick_extend(existing: &[GrantHandle], current: Option<GrantId>) -> Res<Option<GrantId>> {
    let mut labels = vec!["create a NEW grant (default)".to_owned()];
    labels.extend(
        existing
            .iter()
            .map(|g| format!("extend {}", describe_grant(g))),
    );
    let default = current
        .and_then(|c| existing.iter().position(|g| g.grant_id == c))
        .map_or(0, |i| i + 1);
    let i = Select::new()
        .with_prompt("Approve as")
        .items(&labels)
        .default(default)
        .interact()?;
    Ok(if i == 0 {
        None
    } else {
        Some(existing[i - 1].grant_id)
    })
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
        PendingKind::Access { agent_id, .. } | PendingKind::PickItem { agent_id, .. } => c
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
        // A command that the handle's grant does not cover: offer to extend that very grant.
        extend: match &p.kind {
            PendingKind::Access {
                why: ApprovalReason::CommandNotCovered,
                grant: Some(g),
                existing_grants,
                ..
            } if existing_grants.iter().any(|e| e.grant_id == *g) => Some(*g),
            _ => None,
        },
        picked: None,
    };
    eprint!("\x07");
    loop {
        print!("{}", render_request(&p, &st, item.as_ref()));
        let shown = Instant::now();
        let Some(key) = read_key_debounced(shown) else {
            return Ok(Flow::Quit);
        };
        let is_access = matches!(
            p.kind,
            PendingKind::Access { .. } | PendingKind::PickItem { .. }
        );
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
                    PendingKind::Access { command, .. } | PendingKind::PickItem { command, .. } => {
                        command.clone()
                    }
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
            Key::Char('p' | 'P') if matches!(p.kind, PendingKind::PickItem { .. }) => {
                if let Err(e) = pick_item(c, &p, &items, &mut st).await {
                    eprintln!("{}", e.msg);
                }
            }
            Key::Char('x' | 'X') if !renewing => {
                if let PendingKind::Access {
                    existing_grants, ..
                } = &p.kind
                    && !existing_grants.is_empty()
                {
                    match pick_extend(existing_grants, st.extend) {
                        Ok(v) => st.extend = v,
                        Err(e) => eprintln!("{}", e.msg),
                    }
                }
            }
            Key::Char('a' | 'A') => {
                let mut d = DecideParams::deny(p.id);
                d.approve = true;
                d.renew_secs = Some(st.renew);
                if matches!(p.kind, PendingKind::PickItem { .. }) {
                    if st.picked.is_none() {
                        if let Err(e) = pick_item(c, &p, &items, &mut st).await {
                            eprintln!("{}", e.msg);
                        }
                        if st.picked.is_none() {
                            continue;
                        }
                    }
                    d.item = st.picked.as_ref().map(|(r, _)| r.clone());
                    d.mapping = st.mapping.as_ref().map(ToString::to_string);
                    d.duration = st.duration;
                    d.output_mode = Some(st.output);
                    d.command_pattern = st.command_pattern.clone();
                    if let PendingKind::PickItem {
                        mode: AccessMode::Reveal,
                        ..
                    } = &p.kind
                        && !Confirm::new()
                            .with_prompt("This reveals the plain values to the agent. Approve?")
                            .default(false)
                            .interact()?
                    {
                        continue;
                    }
                    let li = items.iter().find(|li| {
                        st.picked.as_ref().is_some_and(|(r, _)| {
                            r.parse::<sesa_core::item_ref::ItemRefInput>()
                                .is_ok_and(|x| {
                                    matches!(&x.item, ItemKey::Id(u) if *u == li.item.id)
                                        && x.account.as_ref().is_none_or(|a| a == &li.account)
                                })
                        })
                    });
                    if let Some(li) = li.filter(|i| i.item.reprompt) {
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
                    send(c, d).await;
                    return Ok(Flow::Next);
                }
                if let PendingKind::Access { mode, .. } = &p.kind {
                    if !renewing {
                        d.duration = st.duration;
                        d.mapping = st.mapping.as_ref().map(ToString::to_string);
                        d.output_mode = Some(st.output);
                        d.command_pattern = st.command_pattern.clone();
                        d.extend_grant = st.extend;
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
                grant: None,
                existing_grants: vec![],
            },
        }
    }

    fn state() -> State {
        State {
            duration: GrantDuration::For(3600),
            renew: 3600,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
            extend: None,
            picked: None,
        }
    }

    fn handle(id: GrantId, map: &str, cmd: Option<&str>) -> GrantHandle {
        GrantHandle {
            grant_id: id,
            item: "demo".into(),
            item_name: "demo-login".into(),
            targets: vec![],
            mapping: map.into(),
            expires_at: None,
            once: false,
            status: sesa_core::model::GrantStatus::Active,
            output_mode: OutputMode::ExitCodeOnly,
            command_pattern: cmd.map(str::to_owned),
            lease_expires_at: None,
        }
    }

    #[test]
    fn existing_grants_and_extend_are_shown() {
        let mut p = pending("r");
        let g = GrantId::new();
        if let PendingKind::Access {
            existing_grants,
            grant,
            why,
            ..
        } = &mut p.kind
        {
            *existing_grants = vec![handle(g, "A=password", Some("npm *"))];
            *grant = Some(g);
            *why = ApprovalReason::CommandNotCovered;
        }
        let mut st = state();
        let s = render_request(&p, &st, None);
        assert!(s.contains(&g.to_string()) && s.contains("cmd npm *"), "{s}");
        assert!(s.contains("create a NEW grant") && s.contains("[x] extend a grant"));
        assert!(s.contains(&format!("the agent used grant {g}")));
        st.extend = Some(g);
        assert!(render_request(&p, &st, None).contains(&format!("EXTEND grant {g}")));
    }

    #[test]
    fn pick_item_request_renders_targets_and_hint() {
        let mut p = pending("migrate\x1b[2J");
        p.kind = PendingKind::PickItem {
            agent_id: sesa_core::ids::AgentId::new(),
            targets: vec![
                TargetHint {
                    target: "NB_USER".into(),
                    selector: None,
                },
                TargetHint {
                    target: "NB_PASS".into(),
                    selector: Some("password".into()),
                },
            ],
            hint: Some("netbox".into()),
            reason: "migrate".into(),
            mode: AccessMode::Exec,
            command: Some("curl x".into()),
            needs_item_pick: true,
        };
        let mut st = state();
        let s = render_request(&p, &st, None);
        for want in [
            "item-less",
            "NB_USER",
            "NB_PASS (suggested field: password)",
            "Hint:     netbox",
            "Command:  curl x",
            "(nothing yet: press [p])",
            "[p] pick item and fields",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        assert!(!s.contains('\x1b'));
        st.picked = Some(("vw://home/alice/x".into(), "Netbox".into()));
        st.mapping = Some("NB_USER=username,NB_PASS=password".parse().unwrap());
        let s = render_request(&p, &st, None);
        assert!(
            s.contains("Picked:   Netbox -> NB_USER<-username, NB_PASS<-password"),
            "{s}"
        );
    }

    #[test]
    fn target_suggestions_follow_hint_then_convention() {
        let avail = vec![
            FieldSelector::Username,
            FieldSelector::Password,
            FieldSelector::Totp,
            FieldSelector::Custom("api key".into()),
        ];
        assert_eq!(default_selector("DB_PASS", None, &avail), Some(1));
        assert_eq!(default_selector("DB_USER", None, &avail), Some(0));
        assert_eq!(default_selector("TOTP", None, &avail), Some(2));
        assert_eq!(default_selector("X", Some("password"), &avail), Some(1));
        // a hint for a field the item does not have falls back to the convention
        assert_eq!(default_selector("DB_USER", Some("notes"), &avail), Some(0));
        assert_eq!(default_selector("SOMETHING", None, &avail), None);
    }

    #[test]
    fn items_matching_the_hint_come_first() {
        use sesa_backend::{ItemKind, ItemSummary};
        let mk = |name: &str| ListedItem {
            account: "a".into(),
            item: ItemSummary {
                id: uuid::Uuid::new_v4(),
                name: name.into(),
                scope: sesa_core::item_ref::VaultScope::Personal,
                kind: ItemKind::Login,
                fields: vec![],
                reprompt: false,
                writable: true,
                revision: Utc::now(),
            },
        };
        let items = vec![
            mk("gitlab"),
            mk("NetBox admin"),
            mk("netbox api"),
            mk("other"),
        ];
        let o = order_by_hint(&items, Some("netbox admin"));
        assert_eq!(o[0].item.name, "NetBox admin");
        assert_eq!(o[1].item.name, "netbox api");
        assert_eq!(o[2].item.name, "gitlab");
        assert_eq!(order_by_hint(&items, None)[0].item.name, "gitlab");
    }

    #[test]
    fn rendering_shows_context_names_only_and_sanitizes() {
        let st = State {
            duration: GrantDuration::For(3600),
            renew: 3600,
            mapping: None,
            output: OutputMode::ExitCodeOnly,
            command_pattern: Some("psql *".into()),
            extend: None,
            picked: None,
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
            extend: None,
            picked: None,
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
            extend: None,
            picked: None,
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

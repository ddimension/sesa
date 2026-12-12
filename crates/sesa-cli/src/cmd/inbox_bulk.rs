//! Bulk review of the inbox: `sesa inbox place|discard --all | --filter ...` (P2.13c).
//!
//! The daemon API stays per entry; the CLI selects entries, resolves one placement per entry,
//! shows a review table (names only, never values) and then places the entries one by one
//! (sequentially, so several updates of the same target item cannot clash).

use std::collections::HashMap;

use dialoguer::Confirm;
use sesa_client::proto::{InboxEntry, ListedItem, Placement};
use sesa_core::ids::SecretId;
use sesa_core::secret::{InboxKind, SecretOrigin};

use super::inbox::selector_label;
use super::print_json;
use crate::cli::InboxPlaceArgs;
use crate::ctx::{CliError, Ctx, EXIT_ERROR, EXIT_OK, Res};
use crate::fmt::table;

/// Selection of entries (`--filter`); every given key must match.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub agent: Option<String>,
    pub project: Option<String>,
    pub origin: Option<SecretOrigin>,
    pub kind: Option<InboxKind>,
}

pub fn parse_origin(s: &str) -> Option<SecretOrigin> {
    match s.trim().to_lowercase().replace('_', "-").as_str() {
        "generated" => Some(SecretOrigin::Generated),
        "captured" => Some(SecretOrigin::Captured),
        "agent-supplied" => Some(SecretOrigin::AgentSupplied),
        "imported-file" | "imported" => Some(SecretOrigin::ImportedFile),
        "stdin" => Some(SecretOrigin::Stdin),
        "docker-login" => Some(SecretOrigin::DockerLogin),
        "git-credential" => Some(SecretOrigin::GitCredential),
        "docker-config-import" => Some(SecretOrigin::DockerConfigImport),
        _ => None,
    }
}

/// Parses `agent=NAME,project=PATH,origin=ORIGIN,kind=new|existing`.
pub fn parse_filter(s: &str) -> Res<Filter> {
    let mut f = Filter::default();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(CliError::err(format!(
                "filter `{part}` must be KEY=VALUE (agent, project, origin, kind)"
            )));
        };
        let v = v.trim();
        if v.is_empty() {
            return Err(CliError::err(format!("filter `{k}` has an empty value")));
        }
        match k.trim() {
            "agent" => f.agent = Some(v.to_owned()),
            "project" => f.project = Some(v.to_owned()),
            "origin" => {
                f.origin = Some(parse_origin(v).ok_or_else(|| {
                    CliError::err(format!(
                        "unknown origin `{v}` (generated, captured, agent-supplied, imported-file, stdin)"
                    ))
                })?)
            }
            "kind" => {
                f.kind = Some(match v.to_lowercase().as_str() {
                    "new" => InboxKind::New,
                    "existing" => InboxKind::Existing,
                    _ => return Err(CliError::err(format!("kind must be `new` or `existing`, got `{v}`"))),
                })
            }
            other => {
                return Err(CliError::err(format!(
                    "unknown filter key `{other}` (agent, project, origin, kind)"
                )));
            }
        }
    }
    Ok(f)
}

impl Filter {
    /// `project_of` returns the project root of the entry's agent.
    pub fn matches(
        &self,
        e: &InboxEntry,
        project_of: &dyn Fn(&InboxEntry) -> Option<String>,
    ) -> bool {
        if let Some(a) = &self.agent {
            let id = e.agent_id.map(|i| i.to_string()).unwrap_or_default();
            if !e.agent_name.eq_ignore_ascii_case(a) && id != *a {
                return false;
            }
        }
        if let Some(p) = &self.project {
            let pr = project_of(e).unwrap_or_default().to_lowercase();
            if !pr.contains(&p.to_lowercase()) {
                return false;
            }
        }
        if self.origin.is_some() && e.secret.origin != self.origin {
            return false;
        }
        if self.kind.is_some_and(|k| k != e.kind) {
            return false;
        }
        true
    }
}

/// `Skip`: proceed without asking; `Ask`: ask once on the terminal.
#[derive(Debug, PartialEq, Eq)]
pub enum Confirmation {
    Skip,
    Ask,
}

/// Confirmation rule of the bulk commands: `--yes` skips it, a terminal is asked once, and
/// without a terminal the command refuses to run. A dry run never asks.
pub fn confirmation(yes: bool, dry_run: bool, interactive: bool) -> Res<Confirmation> {
    if yes || dry_run {
        Ok(Confirmation::Skip)
    } else if interactive {
        Ok(Confirmation::Ask)
    } else {
        Err(CliError::err("bulk inbox commands ask for confirmation")
            .hint("use --yes (or --dry-run to only look)"))
    }
}

// --- review rows ----------------------------------------------------------------------------

#[derive(Debug)]
pub struct Row {
    pub id: SecretId,
    pub agent: String,
    pub origin: Option<SecretOrigin>,
    pub kind: InboxKind,
    /// Item name (new) or target item (existing).
    pub name: String,
    pub target: String,
    pub change: String,
    /// Replaces the current value of an existing field.
    pub overwrite: bool,
    /// The value was in a model context.
    pub agent_supplied: bool,
    /// Placement cannot be resolved; the entry is not placed.
    pub error: Option<String>,
    pub placement: Placement,
}

fn merged_hints(e: &InboxEntry) -> sesa_core::secret::PlacementHints {
    let mut h = e
        .proposal
        .as_ref()
        .map(|p| p.hints.clone())
        .unwrap_or_default();
    let o = &e.hints;
    if o.account.is_some() {
        h.account = o.account.clone();
    }
    if o.org.is_some() {
        h.org = o.org.clone();
    }
    if !o.collections.is_empty() {
        h.collections = o.collections.clone();
    }
    if o.folder.is_some() {
        h.folder = o.folder.clone();
    }
    h
}

/// Placement of one entry: the common placement, with the agent's hints taking precedence for
/// the parts they name when `use_hints` is on. `Err` = nothing resolvable.
pub fn resolve_placement(
    e: &InboxEntry,
    common: Option<&Placement>,
    use_hints: bool,
) -> Result<Placement, String> {
    if e.kind == InboxKind::Existing {
        return Ok(Placement::default());
    }
    let mut explicit = common.is_some();
    let mut p = common.cloned().unwrap_or_default();
    if use_hints {
        let h = merged_hints(e);
        if let Some(a) = &h.account {
            p.account = Some(a.as_str().into());
            explicit = true;
        }
        if let Some(o) = &h.org {
            p.org = Some(o.clone());
            p.collections = h.collections.clone();
            explicit = true;
        }
        if let Some(f) = &h.folder {
            p.folder = Some(f.clone());
            explicit = true;
        }
    }
    if !explicit {
        return Err(
            "no placement (give --personal or --org, or --use-hints for entries with hints)".into(),
        );
    }
    if p.org.is_some() && p.collections.is_empty() && p.new_collections.is_empty() {
        return Err(
            "organization without collection (give --collection or --new-collection)".into(),
        );
    }
    Ok(p)
}

fn target_text(p: &Placement) -> String {
    let acc = p
        .account
        .as_ref()
        .map_or("(inbox account)".to_owned(), ToString::to_string);
    let vault = match &p.org {
        Some(o) => {
            let mut cols: Vec<String> = p.collections.clone();
            cols.extend(p.new_collections.iter().map(|c| format!("{c} (create)")));
            format!("{o} [{}]", cols.join(", "))
        }
        None => "personal".to_owned(),
    };
    let folder = p.folder.as_deref().map_or(String::new(), |f| {
        format!(
            " / folder {f}{}",
            if p.create_folder { " (create)" } else { "" }
        )
    });
    format!("{acc} / {vault}{folder}")
}

/// One review row per entry; `items` is the item list (to tell "replaces" from "adds field").
pub fn build_rows(
    entries: &[&InboxEntry],
    common: Option<&Placement>,
    use_hints: bool,
    items: &[ListedItem],
) -> Vec<Row> {
    entries
        .iter()
        .map(|e| {
            let agent_supplied = e.secret.origin == Some(SecretOrigin::AgentSupplied);
            let base = Row {
                id: e.secret.secret_id,
                agent: e.agent_name.clone(),
                origin: e.secret.origin,
                kind: e.kind,
                name: String::new(),
                target: String::new(),
                change: String::new(),
                overwrite: false,
                agent_supplied,
                error: None,
                placement: Placement::default(),
            };
            match e.kind {
                InboxKind::New => {
                    let name = e
                        .proposal
                        .as_ref()
                        .map_or(e.secret.item_name.clone(), |p| p.name.clone());
                    let change = format!(
                        "new item, secret in `{}`",
                        selector_label(&e.secret.selector)
                    );
                    match resolve_placement(e, common, use_hints) {
                        Ok(p) => Row {
                            name,
                            target: target_text(&p),
                            change,
                            placement: p,
                            ..base
                        },
                        Err(msg) => Row {
                            name,
                            change,
                            error: Some(msg),
                            ..base
                        },
                    }
                }
                InboxKind::Existing => {
                    let field =
                        selector_label(e.target_field.as_deref().unwrap_or(&e.secret.selector));
                    let id = e
                        .target_item
                        .as_deref()
                        .map(|t| t.rsplit('/').next().unwrap_or(t));
                    let li = id.and_then(|id| items.iter().find(|i| i.item.id.to_string() == id));
                    let name = li.map_or_else(
                        || {
                            e.target
                                .clone()
                                .unwrap_or_else(|| e.secret.item_name.clone())
                        },
                        |i| i.item.name.clone(),
                    );
                    let (change, overwrite) = match li {
                        Some(li)
                            if li.item.fields.iter().any(|f| {
                                f.selector
                                    .to_string()
                                    .eq_ignore_ascii_case(e.target_field.as_deref().unwrap_or(""))
                            }) =>
                        {
                            (format!("replaces `{field}`"), true)
                        }
                        Some(_) => (format!("adds field `{field}`"), false),
                        None => (
                            format!("writes field `{field}` (target not readable)"),
                            false,
                        ),
                    };
                    let target =
                        li.map_or_else(|| "(unknown)".to_owned(), |li| li.account.to_string());
                    Row {
                        name,
                        target,
                        change,
                        overwrite,
                        ..base
                    }
                }
            }
        })
        .collect()
}

fn origin_label(o: Option<SecretOrigin>) -> String {
    match o {
        Some(SecretOrigin::AgentSupplied) => "agent-supplied".into(),
        Some(SecretOrigin::ImportedFile) => "imported-file".into(),
        Some(SecretOrigin::Stdin) => "stdin".into(),
        Some(SecretOrigin::Generated) => "generated".into(),
        Some(SecretOrigin::Captured) => "captured".into(),
        Some(SecretOrigin::DockerLogin) => "docker-login".into(),
        Some(SecretOrigin::GitCredential) => "git-credential".into(),
        Some(SecretOrigin::DockerConfigImport) => "docker-config-import".into(),
        None => "unknown".into(),
    }
}

/// The review table as text (no values). `!` marks overwrites and agent-supplied values.
pub fn render_review(rows: &[Row]) -> String {
    let mut t = vec![vec![
        "".into(),
        "SECRET".into(),
        "AGENT".into(),
        "ORIGIN".into(),
        "NAME".into(),
        "CHANGE".into(),
        "TARGET".into(),
    ]];
    for r in rows {
        let mark = if r.error.is_some() {
            "x"
        } else if r.overwrite || r.agent_supplied {
            "!"
        } else {
            ""
        };
        t.push(vec![
            mark.into(),
            r.id.to_string(),
            r.agent.clone(),
            origin_label(r.origin),
            r.name.clone(),
            r.change.clone(),
            r.error
                .as_ref()
                .map_or(r.target.clone(), |e| format!("ERROR: {e}")),
        ]);
    }
    table(&t)
}

/// Lines that must be listed explicitly in the confirmation.
pub fn attention_lines(rows: &[Row]) -> Vec<String> {
    rows.iter()
        .filter(|r| r.overwrite || r.agent_supplied)
        .map(|r| {
            let mut why = Vec::new();
            if r.overwrite {
                why.push(format!("OVERWRITES: {}", r.change));
            }
            if r.agent_supplied {
                why.push("agent-supplied (value was in the model context)".to_owned());
            }
            format!("  {} \"{}\": {}", r.id, r.name, why.join("; "))
        })
        .collect()
}

#[derive(Debug)]
pub struct Outcome {
    pub id: SecretId,
    pub name: String,
    /// `Ok(description)` or `Err(reason)`.
    pub result: Result<String, String>,
}

/// Summary text and exit code (non-zero when any entry failed).
pub fn summarize(o: &[Outcome]) -> (String, u8) {
    let placed = o.iter().filter(|x| x.result.is_ok()).count();
    let failed = o.len() - placed;
    let mut s = format!("{placed} done, {failed} failed\n");
    for x in o.iter().filter(|x| x.result.is_err()) {
        if let Err(e) = &x.result {
            s.push_str(&format!("  FAILED {} \"{}\": {e}\n", x.id, x.name));
        }
    }
    (s, if failed > 0 { EXIT_ERROR } else { EXIT_OK })
}

// --- commands -------------------------------------------------------------------------------

/// Entries selected by `--all` / `--filter`.
async fn select<'a>(
    c: &sesa_client::Client,
    entries: &'a [InboxEntry],
    all: bool,
    filter: Option<&str>,
) -> Res<Vec<&'a InboxEntry>> {
    let f = match (all, filter) {
        (true, _) => Filter::default(),
        (false, Some(s)) => parse_filter(s)?,
        (false, None) => return Err(CliError::err("give --all or --filter")),
    };
    let projects: HashMap<String, String> = if f.project.is_some() {
        c.list_agents()
            .await?
            .into_iter()
            .filter_map(|a| {
                a.project
                    .map(|p| (a.id.to_string(), p.display().to_string()))
            })
            .collect()
    } else {
        HashMap::new()
    };
    let project_of = |e: &InboxEntry| {
        e.agent_id
            .and_then(|i| projects.get(&i.to_string()).cloned())
    };
    Ok(entries
        .iter()
        .filter(|e| f.matches(e, &project_of))
        .collect())
}

fn ask(prompt: &str) -> Res<bool> {
    Ok(Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact_on(&dialoguer::console::Term::stderr())?)
}

pub async fn place(ctx: &Ctx, a: InboxPlaceArgs, common: Option<Placement>) -> Res<u8> {
    if a.name.is_some()
        || a.username.is_some()
        || a.notes.is_some()
        || !a.uri.is_empty()
        || !a.field.is_empty()
    {
        return Err(CliError::err(
            "--name/--username/--notes/--uri/--field apply to one entry; not with --all/--filter",
        ));
    }
    let c = ctx.approver().await?;
    let entries = c.inbox_list().await?;
    let sel = select(&c, &entries, a.all, a.filter.as_deref()).await?;
    if sel.is_empty() {
        println!("no matching inbox entries");
        return Ok(EXIT_OK);
    }
    let items = c.list_items(None).await.unwrap_or_default();
    let mut rows = build_rows(&sel, common.as_ref(), a.use_hints, &items);
    for (r, e) in rows.iter_mut().zip(&sel) {
        let adj = super::inbox::grant_adjust(&a, e)?;
        if let Some(x) = &adj {
            r.change.push_str(&format!(
                "; agent grant: {}",
                if !x.keep {
                    "revoke".to_owned()
                } else {
                    format!(
                        "keep{}{}",
                        x.expires_in
                            .map(|d| format!(", expires {d}"))
                            .unwrap_or_default(),
                        if x.confirm_each_use {
                            ", confirm each use"
                        } else {
                            ""
                        }
                    )
                }
            ));
        }
        r.placement.auto_grant = adj;
    }
    if a.dry_run {
        if ctx.json {
            return print_json(&rows_json(&rows));
        }
        print!("{}", render_review(&rows));
        println!("dry run: {} entries, nothing placed", rows.len());
        return Ok(EXIT_OK);
    }
    let bad: Vec<&Row> = rows.iter().filter(|r| r.error.is_some()).collect();
    if !bad.is_empty() {
        eprint!("{}", render_review(&rows));
        return Err(CliError::err(format!(
            "{} of {} entries have no usable placement; nothing was placed",
            bad.len(),
            rows.len()
        ))
        .hint("adjust the filter or placement flags (see --dry-run)"));
    }
    if confirmation(a.yes, false, ctx.interactive())? == Confirmation::Ask {
        eprint!("{}", render_review(&rows));
        let att = attention_lines(&rows);
        if !att.is_empty() {
            eprintln!("Needs your attention:\n{}", att.join("\n"));
        }
        if !ask(&format!("Place {} entries?", rows.len()))? {
            return Ok(1);
        }
    }
    let mut out = Vec::new();
    for r in &rows {
        let res = c
            .inbox_place(r.id, r.placement.clone())
            .await
            .map(|(acc, _, name)| format!("placed in {acc}: \"{name}\""))
            .map_err(|e| e.to_string());
        if !ctx.json {
            match &res {
                Ok(d) => println!("{} {d}", r.id),
                Err(e) => eprintln!("{} FAILED: {e}", r.id),
            }
        }
        out.push(Outcome {
            id: r.id,
            name: r.name.clone(),
            result: res,
        });
    }
    finish(ctx, &out)
}

pub async fn discard(ctx: &Ctx, all: bool, filter: Option<&str>, yes: bool) -> Res<u8> {
    let c = ctx.approver().await?;
    let entries = c.inbox_list().await?;
    let sel = select(&c, &entries, all, filter).await?;
    if sel.is_empty() {
        println!("no matching inbox entries");
        return Ok(EXIT_OK);
    }
    if confirmation(yes, false, ctx.interactive())? == Confirmation::Ask {
        for e in &sel {
            eprintln!(
                "  {} \"{}\" ({})",
                e.secret.secret_id,
                e.target
                    .clone()
                    .or_else(|| e.proposal.as_ref().map(|p| p.name.clone()))
                    .unwrap_or_else(|| e.secret.item_name.clone()),
                e.agent_name
            );
        }
        if !ask(&format!(
            "Permanently delete these {} entries and revoke their grants?",
            sel.len()
        ))? {
            return Ok(1);
        }
    }
    let mut out = Vec::new();
    for e in sel {
        let name = e
            .target
            .clone()
            .or_else(|| e.proposal.as_ref().map(|p| p.name.clone()))
            .unwrap_or_else(|| e.secret.item_name.clone());
        let res = c
            .inbox_discard(e.secret.secret_id)
            .await
            .map(|()| "discarded".to_owned())
            .map_err(|e| e.to_string());
        if !ctx.json {
            match &res {
                Ok(_) => println!("{} discarded", e.secret.secret_id),
                Err(x) => eprintln!("{} FAILED: {x}", e.secret.secret_id),
            }
        }
        out.push(Outcome {
            id: e.secret.secret_id,
            name,
            result: res,
        });
    }
    finish(ctx, &out)
}

fn finish(ctx: &Ctx, out: &[Outcome]) -> Res<u8> {
    let (text, code) = summarize(out);
    if ctx.json {
        let items: Vec<_> = out
            .iter()
            .map(|o| match &o.result {
                Ok(d) => serde_json::json!({"secret_id": o.id, "ok": true, "detail": d}),
                Err(e) => serde_json::json!({"secret_id": o.id, "ok": false, "error": e}),
            })
            .collect();
        print_json(
            &serde_json::json!({"results": items, "failed": out.iter().filter(|o| o.result.is_err()).count()}),
        )?;
    } else {
        print!("{text}");
    }
    Ok(code)
}

fn rows_json(rows: &[Row]) -> serde_json::Value {
    serde_json::json!(
        rows.iter()
            .map(|r| serde_json::json!({
                "secret_id": r.id, "agent": r.agent, "origin": origin_label(r.origin),
                "kind": r.kind, "name": r.name, "change": r.change, "target": r.target,
                "overwrite": r.overwrite, "agent_supplied": r.agent_supplied, "error": r.error,
            }))
            .collect::<Vec<_>>()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_client::proto::{SecretInfo, SecretStatus};
    use sesa_core::secret::{NewItemSpec, PlacementHints};

    fn entry(name: &str, agent: &str, origin: SecretOrigin) -> InboxEntry {
        InboxEntry {
            secret: SecretInfo {
                secret_id: SecretId::new(),
                selector: "password".into(),
                account: "alice".into(),
                item_id: uuid::Uuid::nil(),
                item_name: name.into(),
                status: SecretStatus::Inbox,
                origin: Some(origin),
                purpose: None,
                created: None,
                grant_id: None,
            },
            kind: InboxKind::New,
            agent_id: None,
            agent_name: agent.into(),
            hints: PlacementHints::default(),
            target: None,
            target_item: None,
            target_field: None,
            proposal: Some(NewItemSpec {
                name: name.into(),
                kind: Default::default(),
                username: None,
                uris: vec![],
                notes: None,
                fields: vec![],
                hints: Default::default(),
            }),
            attachment_size: None,
            auto_grant: None,
            auto_grant_setting: None,
        }
    }

    fn no_project(_: &InboxEntry) -> Option<String> {
        None
    }

    #[test]
    fn filter_parsing() {
        let f = parse_filter("agent=claude, origin=agent_supplied,kind=new,project=infra").unwrap();
        assert_eq!(f.agent.as_deref(), Some("claude"));
        assert_eq!(f.origin, Some(SecretOrigin::AgentSupplied));
        assert_eq!(f.kind, Some(InboxKind::New));
        assert_eq!(f.project.as_deref(), Some("infra"));
        assert!(parse_filter("kind=other").is_err());
        assert!(parse_filter("origin=nope").is_err());
        assert!(parse_filter("color=red").is_err());
        assert!(parse_filter("agent").is_err());
        assert!(parse_filter("agent=").is_err());
        assert_eq!(parse_filter("").unwrap(), Filter::default());
    }

    #[test]
    fn filter_matching() {
        let a = entry("a", "Claude", SecretOrigin::Generated);
        let b = entry("b", "Codex", SecretOrigin::AgentSupplied);
        let f = parse_filter("agent=claude").unwrap();
        assert!(f.matches(&a, &no_project) && !f.matches(&b, &no_project));
        let f = parse_filter("origin=agent-supplied,kind=new").unwrap();
        assert!(!f.matches(&a, &no_project) && f.matches(&b, &no_project));
        let f = parse_filter("project=infra").unwrap();
        let in_infra = |_: &InboxEntry| Some("/home/x/Infra/net".to_owned());
        assert!(f.matches(&a, &in_infra) && !f.matches(&a, &no_project));
    }

    #[test]
    fn confirmation_rules() {
        assert_eq!(
            confirmation(true, false, false).unwrap(),
            Confirmation::Skip
        );
        assert_eq!(confirmation(false, false, true).unwrap(), Confirmation::Ask);
        assert_eq!(
            confirmation(false, true, false).unwrap(),
            Confirmation::Skip
        );
        let e = confirmation(false, false, false).unwrap_err();
        assert!(e.hint.unwrap().contains("--yes"));
    }

    #[test]
    fn placement_resolution_and_hints() {
        let mut e = entry("sw", "Claude", SecretOrigin::Generated);
        assert!(resolve_placement(&e, None, false).is_err());
        assert!(resolve_placement(&e, None, true).is_err());
        let personal = Placement::default();
        assert!(resolve_placement(&e, Some(&personal), false).is_ok());
        e.hints = PlacementHints {
            org: Some("Ops".into()),
            collections: vec!["Net".into()],
            folder: Some("sw".into()),
            ..Default::default()
        };
        let common = Placement {
            org: Some("Dev".into()),
            collections: vec!["C".into()],
            ..Default::default()
        };
        let p = resolve_placement(&e, Some(&common), true).unwrap();
        assert_eq!(
            (p.org.as_deref(), p.collections.clone(), p.folder.as_deref()),
            (Some("Ops"), vec!["Net".to_owned()], Some("sw"))
        );
        let p = resolve_placement(&e, Some(&common), false).unwrap();
        assert_eq!(p.org.as_deref(), Some("Dev"));
        // hints fill nothing when the entry has none: common applies
        let plain = entry("x", "Claude", SecretOrigin::Generated);
        assert_eq!(
            resolve_placement(&plain, Some(&common), true)
                .unwrap()
                .org
                .as_deref(),
            Some("Dev")
        );
        // org without collection
        let bad = Placement {
            org: Some("Dev".into()),
            ..Default::default()
        };
        assert!(resolve_placement(&plain, Some(&bad), true).is_err());
    }

    #[test]
    fn dry_run_table_has_no_values_and_marks_attention() {
        let a = entry("sw1 admin", "Claude", SecretOrigin::AgentSupplied);
        let b = entry("db", "Claude", SecretOrigin::Generated);
        let personal = Placement::default();
        let rows = build_rows(&[&a, &b], Some(&personal), false, &[]);
        let t = render_review(&rows);
        assert!(t.contains("sw1 admin") && t.contains("agent-supplied") && t.contains("personal"));
        assert_eq!(attention_lines(&rows).len(), 1);
        let first = t.lines().nth(1).unwrap();
        assert!(first.starts_with('!'));
        assert!(!t.contains("value"));
        let unresolved = build_rows(&[&a], None, false, &[]);
        assert!(render_review(&unresolved).contains("ERROR: no placement"));
    }

    #[test]
    fn exit_code_on_partial_failure() {
        let ok = Outcome {
            id: SecretId::new(),
            name: "a".into(),
            result: Ok("x".into()),
        };
        let bad = Outcome {
            id: SecretId::new(),
            name: "b".into(),
            result: Err("locked".into()),
        };
        let (t, code) = summarize(&[ok]);
        assert_eq!((t.as_str(), code), ("1 done, 0 failed\n", EXIT_OK));
        let ok = Outcome {
            id: SecretId::new(),
            name: "a".into(),
            result: Ok("x".into()),
        };
        let (t, code) = summarize(&[ok, bad]);
        assert_eq!(code, EXIT_ERROR);
        assert!(t.starts_with("1 done, 1 failed") && t.contains("FAILED") && t.contains("locked"));
    }
}

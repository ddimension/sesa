//! `sesa inbox list|show|place|discard` (approver).

use dialoguer::{Confirm, FuzzySelect, Input, MultiSelect};
use sesa_client::proto::{AccountPlacements, AutoGrantAdjust, InboxEntry, ItemEdits, Placement};
use sesa_core::config::AutoGrant;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, SecretId};
use sesa_core::secret::{CustomFieldKind, CustomFieldSpec, InboxKind};

use super::print_json;
use super::secret::{parse_kv, parse_uri, status_name};
use crate::cli::{GrantChoice, InboxCmd, InboxPlaceArgs};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::table;

pub async fn run(ctx: &Ctx, c: InboxCmd) -> Res<u8> {
    match c {
        InboxCmd::List => list(ctx).await,
        InboxCmd::Show { secret_id } => show(ctx, &secret_id).await,
        InboxCmd::Place(a) => place(ctx, *a).await,
        InboxCmd::Discard {
            secret_id,
            all,
            filter,
            yes,
        } => match secret_id {
            Some(id) => discard(ctx, &id, yes).await,
            None => super::inbox_bulk::discard(ctx, all, filter.as_deref(), yes).await,
        },
    }
}

pub(super) fn parse_id(s: &str) -> Res<SecretId> {
    s.trim()
        .strip_prefix("secret:")
        .unwrap_or(s.trim())
        .parse()
        .map_err(|_| CliError::err("secret id must be a UUID (see `sesa inbox list`)"))
}

/// One-line description of what an entry is about.
pub fn what(e: &InboxEntry) -> String {
    match (&e.kind, &e.target, &e.proposal) {
        (InboxKind::Existing, Some(t), _) => format!("-> {t}"),
        (InboxKind::Existing, None, _) => format!("-> {}", e.secret.item_name),
        (InboxKind::New, _, Some(p)) => format!("new item \"{}\" ({})", p.name, e.secret.selector),
        (InboxKind::New, _, None) => format!("new item \"{}\"", e.secret.item_name),
    }
}

/// Short name of a selector (`field:x` -> `x`).
pub(super) fn selector_label(s: &str) -> &str {
    s.strip_prefix("field:").unwrap_or(s)
}

fn find(entries: &[InboxEntry], id: SecretId) -> Res<&InboxEntry> {
    entries
        .iter()
        .find(|e| e.secret.secret_id == id)
        .ok_or_else(|| CliError::err("no such inbox entry (already placed or discarded?)"))
}

async fn list(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let entries = c.inbox_list().await?;
    if ctx.json {
        return print_json(&entries);
    }
    if entries.is_empty() {
        println!("inbox is empty");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "SECRET".into(),
        "AGENT".into(),
        "WHAT".into(),
        "ORIGIN".into(),
        "PURPOSE".into(),
        "CREATED".into(),
        "AGENT ACCESS".into(),
    ]];
    for e in &entries {
        rows.push(vec![
            e.secret.secret_id.to_string(),
            e.agent_name.clone(),
            what(e),
            e.secret
                .origin
                .map(|o| o.label().to_owned())
                .unwrap_or_default(),
            e.secret.purpose.clone().unwrap_or_default(),
            e.secret.created.clone().unwrap_or_default(),
            grant_column(e),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// Multi-line description (no values).
pub fn render_entry(e: &InboxEntry) -> String {
    let mut o = String::new();
    let mut line = |k: &str, v: String| o.push_str(&format!("{k:<11}{v}\n"));
    line("secret_id:", e.secret.secret_id.to_string());
    line("status:", status_name(e.secret.status).into());
    line("agent:", e.agent_name.clone());
    line("what:", what(e));
    line("field:", e.secret.selector.clone());
    if let Some(n) = e.attachment_size {
        line("size:", crate::picker::human_size(n));
    }
    if let Some(x) = e.secret.origin {
        line("origin:", x.label().into());
    }
    if let Some(x) = &e.secret.purpose {
        line("purpose:", x.clone());
    }
    if let Some(x) = &e.secret.created {
        line("created:", x.clone());
    }
    if let Some(g) = e.secret.grant_id {
        line("grant_id:", g.to_string());
    }
    if e.auto_grant.is_some() {
        line("agent grant:", grant_column(e));
    } else if let Some(s) = e.auto_grant_setting
        && s.mode == AutoGrant::Off
    {
        line("agent grant:", "none (setting auto_grant = off)".to_owned());
    }
    if let Some(p) = &e.proposal {
        line("name:", p.name.clone());
        if let Some(u) = &p.username {
            line("username:", u.clone());
        }
        for u in &p.uris {
            line(
                "uri:",
                match u.match_type {
                    Some(m) => format!("{} ({m:?})", u.uri),
                    None => u.uri.clone(),
                },
            );
        }
        if let Some(n) = &p.notes {
            line("notes:", n.clone());
        }
        for f in &p.fields {
            line("custom:", format!("{} = {}", f.name, f.value));
        }
    }
    let h = &e.hints;
    if h.account.is_some() || h.org.is_some() || !h.collections.is_empty() || h.folder.is_some() {
        line(
            "hints:",
            format!(
                "account={} org={} collections={} folder={}",
                h.account.as_deref().unwrap_or("-"),
                h.org.as_deref().unwrap_or("-"),
                if h.collections.is_empty() {
                    "-".into()
                } else {
                    h.collections.join(",")
                },
                h.folder.as_deref().unwrap_or("-"),
            ),
        );
    }
    o
}

async fn show(ctx: &Ctx, id: &str) -> Res<u8> {
    let id = parse_id(id)?;
    let c = ctx.approver().await?;
    let entries = c.inbox_list().await?;
    let e = find(&entries, id)?;
    if ctx.json {
        return print_json(e);
    }
    print!("{}", render_entry(e));
    Ok(EXIT_OK)
}

/// Placement from flags; `None` if no placement flag was given.
pub fn placement_from_args(a: &InboxPlaceArgs) -> Res<Option<Placement>> {
    let edits = edits_from_args(a)?;
    let any = a.account.is_some()
        || a.org.is_some()
        || !a.collection.is_empty()
        || a.folder.is_some()
        || a.new_folder.is_some()
        || !a.new_collection.is_empty()
        || a.confirm.is_some()
        || a.personal
        || edits != ItemEdits::default();
    if !a.collection.is_empty() && a.org.is_none() {
        return Err(CliError::err("--collection needs --org"));
    }
    if a.create_folder && a.folder.is_none() {
        return Err(CliError::err("--create-folder needs --folder"));
    }
    for n in a.new_folder.iter().chain(&a.new_collection) {
        sesa_core::item_policy::validate_container_name(n)
            .map_err(|m| CliError::err(format!("invalid name \"{n}\": {m}")))?;
    }
    let (folder, create_folder) = match &a.new_folder {
        Some(n) => (Some(n.clone()), true),
        None => (a.folder.clone(), a.create_folder),
    };
    Ok(any.then(|| Placement {
        account: a.account.as_deref().map(AccountId::new),
        org: a.org.clone(),
        collections: a.collection.clone(),
        new_collections: a.new_collection.clone(),
        folder,
        create_folder,
        confirm: a.confirm,
        edits,
        auto_grant: None,
    }))
}

/// The decision about the creating agent's automatic grant (ADR 0032) for `e`, from the flags
/// `--grant`, `--grant-expires`, `--grant-confirm`. Without flags: a proposal against an
/// EXISTING item keeps the grant with `[inbox] existing_item_grant_expiry` (as the place dialog
/// preselects it), everything else is left to `[inbox] auto_grant` (`None`).
pub fn grant_adjust(a: &InboxPlaceArgs, e: &InboxEntry) -> Res<Option<AutoGrantAdjust>> {
    let flags = a.grant.is_some() || a.grant_expires.is_some() || a.grant_confirm;
    if !flags {
        let setting = e.auto_grant_setting;
        return Ok(match (&e.auto_grant, e.kind, setting) {
            (Some(_), InboxKind::Existing, Some(s)) if s.mode != AutoGrant::Off => {
                Some(AutoGrantAdjust {
                    keep: true,
                    expires_in: Some(GrantDuration::For(s.existing_expiry_secs)),
                    confirm_each_use: false,
                })
            }
            _ => None,
        });
    }
    if a.grant == Some(GrantChoice::Revoke) {
        if a.grant_expires.is_some() || a.grant_confirm {
            return Err(CliError::err(
                "--grant-expires and --grant-confirm need --grant keep",
            ));
        }
        return Ok(Some(AutoGrantAdjust {
            keep: false,
            expires_in: None,
            confirm_each_use: false,
        }));
    }
    let expires_in = match a.grant_expires.as_deref().map(str::trim) {
        None => None,
        Some("never") => Some(GrantDuration::Unlimited),
        Some(t) => match t.parse::<GrantDuration>() {
            Ok(GrantDuration::For(n)) => Some(GrantDuration::For(n)),
            _ => {
                return Err(CliError::err(format!(
                    "invalid --grant-expires `{t}` (use <n>[smhd] or never)"
                )));
            }
        },
    };
    Ok(Some(AutoGrantAdjust {
        keep: true,
        expires_in,
        confirm_each_use: a.grant_confirm,
    }))
}

/// Short text of an automatic grant for lists (`-` = none).
pub fn grant_column(e: &InboxEntry) -> String {
    match &e.auto_grant {
        None => "-".to_owned(),
        Some(g) => {
            let mut t = match g.expires_at {
                Some(x) => format!("until {}", x.format("%Y-%m-%d %H:%M")),
                None => "unlimited".to_owned(),
            };
            if g.confirm_each_use {
                t.push_str(", confirm each use");
            }
            if !g.bindings_summary.is_empty() {
                t.push_str(&format!(" [{}]", g.bindings_summary));
            }
            t
        }
    }
}

fn edits_from_args(a: &InboxPlaceArgs) -> Res<ItemEdits> {
    let mut set_fields = Vec::new();
    for f in &a.field {
        let (name, value) = parse_kv(f, "--field")?;
        set_fields.push(CustomFieldSpec {
            name,
            value,
            kind: CustomFieldKind::Text,
        });
    }
    Ok(ItemEdits {
        name: a.name.clone(),
        username: a.username.clone(),
        notes: a.notes.clone(),
        uris: if a.uri.is_empty() {
            None
        } else {
            Some(a.uri.iter().map(|u| parse_uri(u)).collect::<Res<_>>()?)
        },
        set_fields,
    })
}

/// Text of the error of a non-interactive `place` without placement flags.
pub fn needs_flags_error(e: &InboxEntry) -> CliError {
    CliError::err(format!(
        "no placement given and no terminal for the picker\n{}",
        render_entry(e).trim_end()
    ))
    .hint("give --personal or --org ORG [--collection C | --new-collection C]... [--folder F [--create-folder] | --new-folder F] [--account A]")
}

async fn place(ctx: &Ctx, a: InboxPlaceArgs) -> Res<u8> {
    let flags = placement_from_args(&a)?;
    let Some(id_arg) = a.secret_id.clone() else {
        return super::inbox_bulk::place(ctx, a, flags).await;
    };
    if a.use_hints || a.dry_run {
        return Err(CliError::err(
            "--use-hints and --dry-run need --all or --filter",
        ));
    }
    let id = parse_id(&id_arg)?;
    let c = ctx.approver().await?;
    let entries = c.inbox_list().await?;
    let e = find(&entries, id)?;
    let placement = match (e.kind, flags) {
        (InboxKind::Existing, f) => f.unwrap_or_default(),
        (InboxKind::New, Some(p)) => p,
        (InboxKind::New, None) if ctx.interactive() => {
            let opts = c.placement_options(None).await?;
            pick_placement(e, &opts)?
        }
        (InboxKind::New, None) => return Err(needs_flags_error(e)),
    };
    let mut placement = placement;
    placement.auto_grant = grant_adjust(&a, e)?;
    let (account, item_id, name, notes) = c.inbox_place_notes(id, placement).await?;
    if ctx.json {
        return print_json(&serde_json::json!({
            "placed": true, "account": account, "item_id": item_id, "item": name,
            "notes": notes,
        }));
    }
    for n in &notes {
        println!("{n}");
    }
    println!("placed in account {account}: \"{name}\" ({item_id})");
    Ok(EXIT_OK)
}

/// Interactive picker over the placement options.
fn pick_placement(e: &InboxEntry, opts: &[AccountPlacements]) -> Res<Placement> {
    if opts.is_empty() {
        return Err(CliError::err("no unlocked account to place into")
            .hint("unlock one with `sesa login <account>`"));
    }
    eprint!("{}", render_entry(e));
    let hint_org = e.hints.org.as_deref();
    let ai = if opts.len() == 1 {
        0
    } else {
        let names: Vec<String> = opts.iter().map(|o| o.account.to_string()).collect();
        let def = e
            .hints
            .account
            .as_deref()
            .and_then(|h| names.iter().position(|n| n == h))
            .unwrap_or(0);
        FuzzySelect::new()
            .with_prompt("Account")
            .items(&names)
            .default(def)
            .interact()?
    };
    let ap = &opts[ai];
    let mut vaults = vec!["personal vault".to_owned()];
    vaults.extend(ap.orgs.iter().map(|o| format!("organization {}", o.name)));
    let def = hint_org
        .and_then(|h| ap.orgs.iter().position(|o| o.name == h))
        .map_or(0, |i| i + 1);
    let vi = FuzzySelect::new()
        .with_prompt("Vault")
        .items(&vaults)
        .default(def)
        .interact()?;
    let (org, collections) = if vi == 0 {
        (None, vec![])
    } else {
        let o = &ap.orgs[vi - 1];
        let all: Vec<&sesa_client::CollectionInfo> =
            ap.collections.iter().filter(|c| c.org_id == o.id).collect();
        let cols: Vec<&sesa_client::CollectionInfo> =
            all.iter().copied().filter(|c| c.writable).collect();
        if cols.is_empty() {
            let why = all
                .first()
                .and_then(|c| c.reason.clone())
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            return Err(CliError::err(format!(
                "no collections in {} that you can write to{why}",
                o.name
            )));
        }
        let names: Vec<&str> = cols.iter().map(|c| c.name.as_str()).collect();
        let pre: Vec<bool> = names
            .iter()
            .map(|n| e.hints.collections.iter().any(|h| h == n))
            .collect();
        let chosen = MultiSelect::new()
            .with_prompt("Collections (space = toggle)")
            .items(&names)
            .defaults(&pre)
            .interact()?;
        if chosen.is_empty() {
            return Err(CliError::err("choose at least one collection"));
        }
        (
            Some(o.name.clone()),
            chosen.into_iter().map(|i| names[i].to_owned()).collect(),
        )
    };
    let mut fol = vec!["(no folder)".to_owned()];
    fol.extend(ap.folders.iter().map(|f| f.name.clone()));
    fol.push("(create new folder...)".to_owned());
    let fdef = e
        .hints
        .folder
        .as_deref()
        .and_then(|h| ap.folders.iter().position(|f| f.name == h))
        .map_or(0, |i| i + 1);
    let fi = FuzzySelect::new()
        .with_prompt("Folder")
        .items(&fol)
        .default(fdef)
        .interact()?;
    let (folder, create_folder) = if fi == 0 {
        (None, false)
    } else if fi == fol.len() - 1 {
        let n: String = Input::new()
            .with_prompt("New folder name")
            .interact_text()?;
        (Some(n), true)
    } else {
        (Some(ap.folders[fi - 1].name.clone()), false)
    };
    let mut edits = ItemEdits::default();
    if let Some(p) = &e.proposal {
        let n: String = Input::new()
            .with_prompt("Item name")
            .with_initial_text(p.name.clone())
            .interact_text()?;
        if n != p.name {
            edits.name = Some(n);
        }
    }
    Ok(Placement {
        account: Some(ap.account.clone()),
        org,
        collections,
        new_collections: Vec::new(),
        folder,
        create_folder,
        confirm: None,
        edits,
        auto_grant: None,
    })
}

async fn discard(ctx: &Ctx, id: &str, yes: bool) -> Res<u8> {
    let id = parse_id(id)?;
    let c = ctx.approver().await?;
    if !yes {
        let entries = c.inbox_list().await?;
        let e = find(&entries, id)?;
        if !ctx.interactive() {
            return Err(CliError::err("discard asks for confirmation").hint("use --yes"));
        }
        eprint!("{}", render_entry(e));
        if !Confirm::new()
            .with_prompt("Permanently delete this entry and revoke its grants?")
            .default(false)
            .interact()?
        {
            return Ok(1);
        }
    }
    c.inbox_discard(id).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"discarded": true}));
    }
    println!("discarded {id}");
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_client::proto::{SecretInfo, SecretStatus};
    use sesa_core::secret::NewItemSpec;
    use sesa_core::secret::{PlacementHints, SecretOrigin};

    fn args(grant: Option<GrantChoice>, exp: Option<&str>, confirm: bool) -> InboxPlaceArgs {
        InboxPlaceArgs {
            grant,
            grant_expires: exp.map(str::to_owned),
            grant_confirm: confirm,
            ..Default::default()
        }
    }

    fn with_grant(mut e: InboxEntry, kind: InboxKind, mode: AutoGrant) -> InboxEntry {
        e.kind = kind;
        e.auto_grant = Some(sesa_client::proto::AutoGrantInfo {
            grant_id: sesa_core::ids::GrantId::new(),
            status: sesa_core::model::GrantStatus::Active,
            expires_at: None,
            confirm_each_use: false,
            output_mode: sesa_core::model::OutputMode::Masked,
            bindings: Default::default(),
            bindings_summary: String::new(),
        });
        e.auto_grant_setting = Some(sesa_client::proto::AutoGrantSetting {
            mode,
            existing_expiry_secs: 7200,
        });
        e
    }

    #[test]
    fn grant_flags_build_the_adjustment() {
        let e = entry();
        assert_eq!(grant_adjust(&args(None, None, false), &e).unwrap(), None);
        let r = grant_adjust(&args(Some(GrantChoice::Revoke), None, false), &e)
            .unwrap()
            .unwrap();
        assert!(!r.keep);
        let k = grant_adjust(&args(Some(GrantChoice::Keep), Some("1d"), true), &e)
            .unwrap()
            .unwrap();
        assert!(k.keep && k.confirm_each_use);
        assert_eq!(k.expires_in, Some(GrantDuration::For(86_400)));
        let n = grant_adjust(&args(None, Some("never"), false), &e)
            .unwrap()
            .unwrap();
        assert!(n.keep);
        assert_eq!(n.expires_in, Some(GrantDuration::Unlimited));
        // revoke with keep-only options, or a bad duration, is an error
        assert!(grant_adjust(&args(Some(GrantChoice::Revoke), Some("1h"), false), &e).is_err());
        assert!(grant_adjust(&args(Some(GrantChoice::Revoke), None, true), &e).is_err());
        assert!(grant_adjust(&args(Some(GrantChoice::Keep), Some("once"), false), &e).is_err());
        assert!(grant_adjust(&args(Some(GrantChoice::Keep), Some("soon"), false), &e).is_err());
    }

    #[test]
    fn existing_item_proposals_preselect_keep_with_the_configured_expiry() {
        let ex = with_grant(entry(), InboxKind::Existing, AutoGrant::Unlimited);
        let a = grant_adjust(&args(None, None, false), &ex)
            .unwrap()
            .unwrap();
        assert!(a.keep && !a.confirm_each_use);
        assert_eq!(a.expires_in, Some(GrantDuration::For(7200)));
        // a new item is left to the setting; no grant (mode off) = nothing to adjust
        let new = with_grant(entry(), InboxKind::New, AutoGrant::UntilPlaced);
        assert_eq!(grant_adjust(&args(None, None, false), &new).unwrap(), None);
        let mut off = with_grant(entry(), InboxKind::Existing, AutoGrant::Off);
        off.auto_grant = None;
        assert_eq!(grant_adjust(&args(None, None, false), &off).unwrap(), None);
        // explicit flags override the preselection
        let r = grant_adjust(&args(Some(GrantChoice::Revoke), None, false), &ex)
            .unwrap()
            .unwrap();
        assert!(!r.keep);
    }

    fn entry() -> InboxEntry {
        InboxEntry {
            secret: SecretInfo {
                secret_id: SecretId::new(),
                selector: "password".into(),
                account: "alice".into(),
                item_id: uuid::Uuid::nil(),
                item_name: "sw1 admin".into(),
                status: SecretStatus::Inbox,
                origin: Some(SecretOrigin::AgentSupplied),
                purpose: Some("switch".into()),
                created: Some("2026-12-10 14:03+01:00 by claude-code".into()),
                grant_id: None,
            },
            kind: InboxKind::New,
            agent_id: None,
            agent_name: "claude-code".into(),
            hints: PlacementHints {
                org: Some("Ops".into()),
                collections: vec!["Net".into()],
                ..Default::default()
            },
            target: None,
            target_item: None,
            target_field: None,
            proposal: Some(NewItemSpec {
                name: "sw1 admin".into(),
                kind: Default::default(),
                username: Some("admin".into()),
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

    #[test]
    fn rendering_shows_flags_and_hints_but_nothing_secret() {
        let t = render_entry(&entry());
        assert!(t.contains("agent-supplied (seen by model)"));
        assert!(t.contains("org=Ops collections=Net"));
        assert!(t.contains("username:  admin"));
        assert!(what(&entry()).contains("new item \"sw1 admin\""));
    }

    #[test]
    fn placement_flags() {
        let a = InboxPlaceArgs {
            secret_id: Some("x".into()),
            org: Some("Ops".into()),
            collection: vec!["Net".into()],
            name: Some("n".into()),
            field: vec!["site=dc1".into()],
            ..Default::default()
        };
        let p = placement_from_args(&a).unwrap().unwrap();
        assert_eq!(p.org.as_deref(), Some("Ops"));
        assert_eq!(p.edits.name.as_deref(), Some("n"));
        assert_eq!(p.edits.set_fields.len(), 1);
        let none = InboxPlaceArgs {
            secret_id: Some("x".into()),
            ..Default::default()
        };
        assert!(placement_from_args(&none).unwrap().is_none());
        let bad = InboxPlaceArgs {
            secret_id: Some("x".into()),
            collection: vec!["c".into()],
            ..Default::default()
        };
        assert!(placement_from_args(&bad).is_err());
    }

    #[test]
    fn non_tty_error_lists_proposal() {
        let e = needs_flags_error(&entry());
        assert!(e.msg.contains("sw1 admin") && e.msg.contains("org=Ops"));
        assert!(e.hint.unwrap().contains("--personal"));
    }
}

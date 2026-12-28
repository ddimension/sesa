//! `sesa items` and `sesa pick`: browse items as an agent (ADR 0023).
//!
//! Humans browse the vault in the sesa GUI; the CLI never lists vault items over an approver
//! connection. With an agent identity both commands behave like the MCP tool `list_items`:
//! only the items inside the agent's search scope, metadata only, no scope = an error.

use dialoguer::{FuzzySelect, Input, MultiSelect};
use sesa_client::SearchParams;
use sesa_client::proto::SearchHit;
use sesa_core::mapping::{EnvName, Mapping, MappingEntry, auto_target, suggest_mapping};
use sesa_core::selector::FieldSelector;

use super::print_json;
use crate::cli::{PickArgs, PickFormat, TokenArg};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{sh_quote, table};
use crate::picker::kind_label;
use crate::profile::{self, Profile};

/// The `sesa run` command line for an item and mapping.
pub fn run_command(item: &str, map: &str) -> String {
    format!(
        "sesa run --item {} --map {} --reason 'TODO: why' -- <command>",
        sh_quote(item),
        sh_quote(map)
    )
}

/// Error text for item browsing outside the GUI.
const GUI_ONLY: &str = "item browsing is only available in the sesa GUI; agents use `sesa items` with their identity (--agent, --key-file, .sesa/agent.toml)";
/// Pages fetched at most (the daemon's default page size applies).
const MAX_PAGES: usize = 40;

/// Connects as the agent of `token`. Without an agent identity the commands are refused: the
/// approver connection of the CLI must not list the vault.
async fn agent_client(ctx: &Ctx, token: &TokenArg) -> Res<sesa_client::Client> {
    if ctx.creds(token).is_err() {
        return Err(CliError::new(crate::ctx::EXIT_DENIED, GUI_ONLY));
    }
    ctx.agent(token).await
}

/// All hits of a search (pages are followed).
async fn search_all(c: &sesa_client::Client, query: Option<String>) -> Res<Vec<SearchHit>> {
    let mut out = Vec::new();
    let mut cursor = None;
    for _ in 0..MAX_PAGES {
        let page = c
            .search_items(SearchParams {
                query: query.clone(),
                cursor: cursor.take(),
                ..SearchParams::default()
            })
            .await?;
        out.extend(page.items);
        match page.next_cursor {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    Ok(out)
}

/// Account of an item reference `vw://<instance>/<account>/<id>`.
fn account_of(item_ref: &str) -> Option<&str> {
    item_ref.strip_prefix("vw://")?.split('/').nth(1)
}

/// `sesa items`.
pub async fn items(
    ctx: &Ctx,
    token: &TokenArg,
    account: Option<String>,
    search: Option<String>,
) -> Res<u8> {
    let c = agent_client(ctx, token).await?;
    let mut hits = search_all(&c, search).await?;
    if let Some(a) = &account {
        hits.retain(|h| account_of(&h.item_ref) == Some(a.as_str()));
    }
    if ctx.json {
        return print_json(&hits);
    }
    let mut rows =
        vec![vec!["ITEM".into(), "TYPE".into(), "PATH".into(), "FIELDS".into(), "REF".into()]];
    for h in &hits {
        rows.push(vec![
            h.name.clone(),
            kind_label(h.kind).to_owned(),
            h.path.clone(),
            h.fields.join(" "),
            h.item_ref.clone(),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// Selectable fields of a hit, without `all` and agent-owned fields.
fn selectors_of(h: &SearchHit) -> Vec<FieldSelector> {
    h.fields
        .iter()
        .filter_map(|f| f.parse::<FieldSelector>().ok())
        .filter(|s| *s != FieldSelector::All && !s.touches_agent_field())
        .collect()
}

/// Unique hit matching an item reference, id or name.
fn find_hit<'a>(hits: &'a [SearchHit], reference: &str) -> Res<&'a SearchHit> {
    let found: Vec<&SearchHit> = hits
        .iter()
        .filter(|h| h.item_ref == reference || h.secret_id == reference || h.name == reference)
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::err(format!("no item inside the search scope matches `{reference}`"))),
        many => Err(CliError::err(format!(
            "`{reference}` is ambiguous: {}",
            many.iter().map(|h| h.item_ref.as_str()).collect::<Vec<_>>().join(", ")
        ))
        .hint("pass the full item reference")),
    }
}

/// Fuzzy selection of one hit.
fn choose_hit(hits: &[SearchHit]) -> Res<&SearchHit> {
    if hits.is_empty() {
        return Err(CliError::err("no items inside the search scope"));
    }
    let labels: Vec<String> =
        hits.iter().map(|h| format!("{} ({}) [{}]", h.name, kind_label(h.kind), h.path)).collect();
    let i = FuzzySelect::new()
        .with_prompt("Item (type to search)")
        .items(&labels)
        .default(0)
        .interact()?;
    Ok(&hits[i])
}

/// Asks for the fields and their target names.
fn choose_mapping(h: &SearchHit, prefix: &str) -> Res<Mapping> {
    let sels = selectors_of(h);
    if sels.is_empty() {
        return Err(CliError::err(format!("item `{}` has no selectable fields", h.name)));
    }
    let labels: Vec<String> = sels.iter().map(ToString::to_string).collect();
    let defaults: Vec<bool> = sels
        .iter()
        .map(|s| matches!(s, FieldSelector::Username | FieldSelector::Password))
        .collect();
    let chosen = MultiSelect::new()
        .with_prompt("Fields (space selects, enter confirms)")
        .items(&labels)
        .defaults(&defaults)
        .interact()?;
    if chosen.is_empty() {
        return Err(CliError::err("no field chosen"));
    }
    let mut entries: Vec<MappingEntry> = Vec::new();
    for i in chosen {
        let sel = sels[i].clone();
        let initial = auto_target(prefix, &sel).map_or_default(|t| t.to_string());
        loop {
            let name: String = Input::new()
                .with_prompt(format!("Target for {sel}"))
                .with_initial_text(initial.clone())
                .interact_text()?;
            match EnvName::new(name.trim()) {
                Ok(t) if entries.iter().all(|e| e.target != t) => {
                    entries.push(MappingEntry { target: t, selector: sel.clone() });
                    break;
                }
                _ => eprintln!("not a valid or already used target name"),
            }
        }
    }
    Mapping::new(entries).map_err(|e| CliError::err(e.to_string()))
}

/// `sesa pick`.
pub async fn run(ctx: &Ctx, a: PickArgs) -> Res<u8> {
    let c = agent_client(ctx, &a.token).await?;
    let mut hits = search_all(&c, None).await?;
    if let Some(acc) = &a.account {
        hits.retain(|h| account_of(&h.item_ref) == Some(acc.as_str()));
    }
    let h = match &a.item {
        Some(r) => find_hit(&hits, r)?,
        None if ctx.interactive() => choose_hit(&hits)?,
        None => return Err(CliError::err("headless use needs --item (and --auto)")),
    };
    let prefix = a.prefix.clone().unwrap_or_else(|| h.name.clone());
    let mapping = if a.auto {
        suggest_mapping(&prefix, &selectors_of(h))
            .ok_or_else(|| CliError::err(format!("item `{}` has no selectable fields", h.name)))?
    } else if ctx.interactive() {
        choose_mapping(h, &prefix)?
    } else {
        return Err(CliError::err("not on a terminal: use --auto for the conventional mapping"));
    };
    let item_ref = h.item_ref.clone();
    let map = mapping.to_string();
    let prof = Profile { item: item_ref.clone(), map: map.clone(), reason: None };
    if let Some(name) = &a.save {
        let path = profile::save(&ctx.config_dir(), name, &prof)?;
        eprintln!("saved profile `{name}` ({})", path.display());
    }
    if ctx.json {
        return print_json(&serde_json::json!({
            "item": item_ref, "map": map, "run": run_command(&item_ref, &map)
        }));
    }
    match a.format {
        PickFormat::Mapping => println!("{map}"),
        PickFormat::Run => println!("{}", run_command(&item_ref, &map)),
        PickFormat::Profile => print!("{}", prof.to_toml()?),
    }
    Ok(EXIT_OK)
}

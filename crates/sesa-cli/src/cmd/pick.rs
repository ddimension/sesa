//! `sesa pick`: field picker.

use super::print_json;
use crate::cli::{PickArgs, PickFormat};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::sh_quote;
use crate::picker::{
    auto_mapping, choose_fields, choose_item, find_item, item_reference, name_targets,
};
use crate::profile::{self, Profile};

pub fn run_command(item: &str, map: &str) -> String {
    format!(
        "sesa run --item {} --map {} --reason 'TODO: why' -- <command>",
        sh_quote(item),
        sh_quote(map)
    )
}

pub async fn run(ctx: &Ctx, a: PickArgs) -> Res<u8> {
    let c = ctx.approver().await?;
    let items = c.list_items(a.account.as_deref().map(Into::into)).await?;
    let accounts = c.status().await?;
    let li = match &a.item {
        Some(r) => find_item(&items, r, a.account.as_deref())?,
        None if ctx.interactive() => &items[choose_item(&items)?],
        None => return Err(CliError::err("headless use needs --item (and --auto)")),
    };
    let prefix = a.prefix.clone().unwrap_or_else(|| li.item.name.clone());
    let mapping = if a.auto {
        auto_mapping(&li.item, Some(&prefix))?
    } else if ctx.interactive() {
        let chosen = choose_fields(&li.item, &[])?;
        name_targets(&prefix, &chosen, None)?
    } else {
        return Err(CliError::err(
            "not on a terminal: use --auto for the conventional mapping",
        ));
    };
    let instance = accounts
        .iter()
        .find(|s| s.account == li.account)
        .map(|s| &s.instance);
    let item_ref = item_reference(li, instance);
    let map = mapping.to_string();
    let prof = Profile {
        item: item_ref.clone(),
        map: map.clone(),
        reason: None,
    };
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

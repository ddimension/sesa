//! Field picker building blocks (interactive and headless), shared by `pick` and `approve`.

use dialoguer::{FuzzySelect, Input, MultiSelect};
use sesa_client::ItemSummary;
use sesa_client::proto::ListedItem;
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput, VaultScope};
use sesa_core::mapping::{EnvName, Mapping, MappingEntry, auto_target, suggest_mapping};
use sesa_core::selector::FieldSelector;

use crate::ctx::{CliError, Res};

/// Selectable fields of an item (no `*`, no `agent_*`).
pub fn selectors_of(item: &ItemSummary) -> Vec<FieldSelector> {
    item.fields
        .iter()
        .map(|f| f.selector.clone())
        .filter(|s| *s != FieldSelector::All && !s.touches_agent_field())
        .collect()
}

pub fn scope_label(s: &VaultScope) -> String {
    match s {
        VaultScope::Personal => "personal".into(),
        VaultScope::Org {
            org,
            collection: None,
        } => format!("org:{org}"),
        VaultScope::Org {
            org,
            collection: Some(c),
        } => format!("org:{org}/col:{c}"),
    }
}

/// Convention-based mapping (`username` -> `<PREFIX>_USER`, ...).
#[cfg(test)]
pub fn auto_mapping(item: &ItemSummary, prefix: Option<&str>) -> Res<Mapping> {
    suggest_mapping(prefix.unwrap_or(&item.name), &selectors_of(item))
        .ok_or_else(|| CliError::err(format!("item `{}` has no selectable fields", item.name)))
}

/// Short type label of an item kind (`login`, `card`, ...).
/// `1.2 KiB` style size.
pub fn human_size(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn kind_label(k: sesa_client::ItemKind) -> &'static str {
    use sesa_client::ItemKind::*;
    match k {
        Login => "login",
        SecureNote => "note",
        Card => "card",
        Identity => "identity",
        SshKey => "ssh key",
        Other => "other",
    }
}

/// Keeps only the items named by `candidates` (`vw://<instance>/<account>/<uuid>`), the matches
/// of a `uri:` request; an empty list keeps everything.
pub fn restrict_to_candidates(items: &mut Vec<ListedItem>, candidates: &[String]) {
    if candidates.is_empty() {
        return;
    }
    let keep: Vec<(Option<sesa_core::ids::AccountId>, ItemKey)> = candidates
        .iter()
        .filter_map(|c| c.parse::<ItemRefInput>().ok())
        .map(|r| (r.account, r.item))
        .collect();
    items.retain(|li| {
        keep.iter().any(|(a, k)| {
            a.as_ref().is_none_or(|a| *a == li.account)
                && matches!(k, ItemKey::Id(u) if *u == li.item.id)
        })
    });
}

/// Finds an item by name, UUID or `vw://` reference.
#[cfg(test)]
pub fn find_item<'a>(
    items: &'a [ListedItem],
    reference: &str,
    account: Option<&str>,
) -> Res<&'a ListedItem> {
    let r: ItemRefInput = reference.parse()?;
    let hits: Vec<&ListedItem> = items
        .iter()
        .filter(|li| match &r.item {
            ItemKey::Id(u) => li.item.id == *u,
            ItemKey::Name(n) => li.item.name == *n,
        })
        .filter(|li| r.account.as_ref().is_none_or(|a| a == &li.account))
        .filter(|li| account.is_none_or(|a| li.account.as_str() == a))
        .filter(|li| r.scope.as_ref().is_none_or(|s| s == &li.item.scope))
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::err(format!("no item matches `{reference}`"))),
        many => Err(CliError::err(format!(
            "`{reference}` is ambiguous: {}",
            many.iter()
                .map(|li| format!(
                    "{}/{} ({})",
                    li.account,
                    li.item.name,
                    scope_label(&li.item.scope)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .hint("use --account or a full vw:// reference")),
    }
}

/// Full, id-based reference of an item (needs the instance of its account).
pub fn item_reference(li: &ListedItem, instance: Option<&sesa_core::ids::InstanceId>) -> String {
    match instance {
        Some(i) => ItemRef {
            instance: i.clone(),
            account: li.account.clone(),
            scope: li.item.scope.clone(),
            item: ItemKey::Id(li.item.id),
        }
        .to_string(),
        None => li.item.name.clone(),
    }
}

pub fn choose_item(items: &[ListedItem]) -> Res<usize> {
    if items.is_empty() {
        return Err(CliError::err(
            "no items (is an account unlocked? `sesa status`)",
        ));
    }
    let labels: Vec<String> = items
        .iter()
        .map(|li| {
            format!(
                "{} ({}) [{}/{}]{}",
                li.item.name,
                kind_label(li.item.kind),
                li.account,
                scope_label(&li.item.scope),
                if li.outside_scope {
                    "  [OUTSIDE SEARCH SCOPE]"
                } else {
                    ""
                }
            )
        })
        .collect();
    Ok(FuzzySelect::new()
        .with_prompt("Item (type to search)")
        .items(&labels)
        .default(0)
        .interact()?)
}

/// Multi-select of the fields of `item`; `preselect` fields are checked initially.
pub fn choose_fields(item: &ItemSummary, preselect: &[FieldSelector]) -> Res<Vec<FieldSelector>> {
    let sels = selectors_of(item);
    if sels.is_empty() {
        return Err(CliError::err(format!(
            "item `{}` has no selectable fields",
            item.name
        )));
    }
    let labels: Vec<String> = item
        .fields
        .iter()
        .filter(|f| sels.contains(&f.selector))
        .map(|f| {
            format!(
                "{}{}  ({}){}",
                f.label,
                f.size
                    .map(|n| format!(" [{}]", human_size(n)))
                    .unwrap_or_default(),
                f.selector,
                if f.secret { "  [secret]" } else { "" }
            )
        })
        .collect();
    let defaults: Vec<bool> = sels
        .iter()
        .map(|s| {
            if preselect.is_empty() {
                matches!(s, FieldSelector::Username | FieldSelector::Password)
            } else {
                preselect.contains(s)
            }
        })
        .collect();
    let idx = MultiSelect::new()
        .with_prompt("Fields (space = toggle, enter = confirm)")
        .items(&labels)
        .defaults(&defaults)
        .interact()?;
    if idx.is_empty() {
        return Err(CliError::err("no field selected"));
    }
    Ok(idx.into_iter().map(|i| sels[i].clone()).collect())
}

/// Asks for a target name per selected field, prefilled by convention (or from `current`).
pub fn name_targets(
    prefix: &str,
    chosen: &[FieldSelector],
    current: Option<&Mapping>,
) -> Res<Mapping> {
    let suggested = suggest_mapping(prefix, chosen);
    let mut entries: Vec<MappingEntry> = Vec::new();
    for (i, sel) in chosen.iter().enumerate() {
        let initial = current
            .and_then(|m| m.entries().iter().find(|e| &e.selector == sel))
            .map(|e| e.target.to_string())
            .or_else(|| {
                suggested
                    .as_ref()
                    .and_then(|m| m.entries().get(i))
                    .map(|e| e.target.to_string())
            })
            .or_else(|| auto_target(prefix, sel).ok().map(|t| t.to_string()))
            .unwrap_or_default();
        loop {
            let name: String = Input::new()
                .with_prompt(format!("Target for {sel}"))
                .with_initial_text(initial.clone())
                .interact_text()?;
            match EnvName::new(name.trim()) {
                Ok(t) if entries.iter().all(|e| e.target != t) => {
                    entries.push(MappingEntry {
                        target: t,
                        selector: sel.clone(),
                    });
                    break;
                }
                Ok(_) => eprintln!("target already used"),
                Err(e) => eprintln!("{e}"),
            }
        }
    }
    Ok(Mapping::new(entries)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_backend::{FieldDescriptor, ItemKind};
    use sesa_core::ids::AccountId;
    use uuid::Uuid;

    fn li(name: &str, account: &str, id: u128) -> ListedItem {
        let f = |selector, label: &str, secret| FieldDescriptor {
            size: None,
            selector,
            label: label.into(),
            secret,
            linked_to: None,
        };
        ListedItem {
            account: AccountId::new(account),
            item: ItemSummary {
                id: Uuid::from_u128(id),
                name: name.into(),
                scope: VaultScope::Personal,
                kind: ItemKind::Login,
                fields: vec![
                    f(FieldSelector::Username, "Username", false),
                    f(FieldSelector::Password, "Password", true),
                    f(FieldSelector::Custom("api key".into()), "api key", true),
                    f(
                        FieldSelector::Custom("agent_x_1".into()),
                        "agent_x_1",
                        false,
                    ),
                ],
                reprompt: false,
                writable: true,
                revision: chrono::Utc::now(),
            },
            outside_scope: false,
            confirm_always: false,
        }
    }

    #[test]
    fn auto_mapping_by_convention() {
        let i = li("My DB", "a", 1);
        let m = auto_mapping(&i.item, None).unwrap();
        let t: Vec<&str> = m.entries().iter().map(|e| e.target.as_str()).collect();
        assert_eq!(t, ["MY_DB_USER", "MY_DB_PASS", "MY_DB_API_KEY"]);
        let m = auto_mapping(&i.item, Some("db")).unwrap();
        assert_eq!(m.entries()[0].target.as_str(), "DB_USER");
        assert_eq!(m.entries().len(), 3, "agent_* skipped");
    }

    #[test]
    fn find_by_name_id_and_ambiguity() {
        let items = vec![li("db", "a", 1), li("db", "b", 2), li("web", "a", 3)];
        assert_eq!(
            find_item(&items, "web", None).unwrap().item.id,
            Uuid::from_u128(3)
        );
        assert!(find_item(&items, "db", None).is_err());
        assert_eq!(
            find_item(&items, "db", Some("b")).unwrap().item.id,
            Uuid::from_u128(2)
        );
        assert_eq!(
            find_item(&items, &Uuid::from_u128(2).to_string(), None)
                .unwrap()
                .account
                .as_str(),
            "b"
        );
        assert!(find_item(&items, "nope", None).is_err());
    }
}

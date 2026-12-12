//! KV v2 mapping of the Vault API (ADR 0026): paths, field names, response documents.
//!
//! Pure functions, no I/O and no logging of values.
//!
//! Paths below the mount `sesa/`:
//!
//! * `sesa/data/<instance>/<account>/personal/<item>`
//! * `sesa/data/<instance>/<account>/org:<org>[/col:<collection>]/<item>`
//! * `sesa/data/id/<secret id>`: `vw://<instance>/<account>/<uuid>` (percent-encoded or raw),
//!   the `sesa_secret_id` of an agent-created secret, or a bare item UUID of the default account.
//!
//! The item is a UUID or a name; every segment is percent-encoded like in `vw://` references.
//! The query `?fields=username,password` restricts the answer to the named keys.

use std::collections::HashSet;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use sesa_backend::ItemSummary;
use sesa_core::ids::{AccountId, InstanceId, SecretId};
use sesa_core::item_ref::{ItemKey, ItemRefInput, VaultScope, decode_segment};
use sesa_core::mapping::{Mapping, env_slug};
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

/// Mount point of the KV v2 engine (with the trailing slash as Vault shows it).
pub const MOUNT: &str = "sesa/";
/// Version string the server reports (the Vault client libraries gate features on it; KV v2 and
/// everything this API serves exist since 1.x).
pub const VAULT_VERSION: &str = "1.16.0";
/// Keys that are never returned unless asked for explicitly with `?fields=`.
pub const EXPLICIT_ONLY: &[&str] = &["notes"];

/// How the item of a request is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Full or stable item reference.
    Item(ItemRefInput),
    /// `sesa_secret_id` of an agent-created secret.
    Secret(SecretId),
}

/// Splits a raw path remainder into decoded segments (empty segments are kept).
fn decode_all(rest: &str) -> Result<Vec<String>, String> {
    rest.split('/')
        .map(|s| decode_segment(s).map_err(|_| "invalid percent-encoding in the path".to_owned()))
        .collect()
}

const FORMAT_HELP: &str = "expected sesa/data/<instance>/<account>/<personal|org:<org>[/col:<collection>]>/<item> or sesa/data/id/<secret id>";

/// Parses what follows `sesa/data/` (raw, still percent-encoded; no leading slash).
pub fn parse_data_path(rest: &str) -> Result<Target, String> {
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Err(format!("the path names no item ({FORMAT_HELP})"));
    }
    let segs = decode_all(rest)?;
    if segs[0] == "id" {
        return parse_id(&segs[1..].join("/"));
    }
    if segs.iter().any(|s| s.is_empty()) {
        return Err(format!("empty path segment ({FORMAT_HELP})"));
    }
    let (scope, item) = match segs.len() {
        4 if segs[2] == "personal" => (VaultScope::Personal, &segs[3]),
        4 => (
            VaultScope::Org {
                org: org_of(&segs[2])?,
                collection: None,
            },
            &segs[3],
        ),
        5 => (
            VaultScope::Org {
                org: org_of(&segs[2])?,
                collection: Some(
                    segs[3]
                        .strip_prefix("col:")
                        .filter(|c| !c.is_empty())
                        .ok_or_else(|| format!("invalid collection segment ({FORMAT_HELP})"))?
                        .to_owned(),
                ),
            },
            &segs[4],
        ),
        _ => return Err(FORMAT_HELP.to_owned()),
    };
    Ok(Target::Item(ItemRefInput {
        instance: Some(InstanceId::new(segs[0].clone())),
        account: Some(AccountId::new(segs[1].clone())),
        scope: Some(scope),
        item: item_key(item),
    }))
}

fn org_of(seg: &str) -> Result<String, String> {
    seg.strip_prefix("org:")
        .filter(|o| !o.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("invalid scope segment `{seg}` ({FORMAT_HELP})"))
}

fn item_key(s: &str) -> ItemKey {
    Uuid::parse_str(s).map_or_else(|_| ItemKey::Name(s.to_owned()), ItemKey::Id)
}

/// `vw://...` (also with a collapsed `vw:/`), `secret:<uuid>` or a bare UUID.
fn parse_id(text: &str) -> Result<Target, String> {
    let t = text.trim();
    if let Some(r) = t.strip_prefix("vw:") {
        let norm = format!("vw://{}", r.trim_start_matches('/'));
        let input: ItemRefInput = norm
            .parse()
            .map_err(|e| format!("invalid secret id: {e}"))?;
        if input.instance.is_none() || input.account.is_none() {
            return Err("invalid secret id: instance and account are required".into());
        }
        return Ok(Target::Item(input));
    }
    let bare = t.strip_prefix("secret:").unwrap_or(t);
    match Uuid::parse_str(bare) {
        // A UUID is a `sesa_secret_id` when the index knows it, else an item id of the default
        // account; the daemon decides (`Target::Secret` is tried first, see `resolve`).
        Ok(u) => Ok(Target::Secret(SecretId::from_uuid(u))),
        Err(_) => Err(format!("invalid secret id ({FORMAT_HELP})")),
    }
}

/// Splits `sesa/<kind>/<rest>` of a path below `/v1/`; `kind` is `data`, `metadata` or
/// something else.
pub fn split_mount(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("sesa/")?;
    Some(rest.split_once('/').unwrap_or((rest, "")))
}

/// Value of `key` in a raw query string (percent-decoded; `+` is a space).
pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then(|| decode_segment(&v.replace('+', " ")).unwrap_or_default())
    })
}

// ---------------------------------------------------------------------------------------------
// Fields

/// One value of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvField {
    /// Key in the `data` object (`username`, `password`, custom field name, ...).
    pub key: String,
    /// Mapping target of the access request (what the approver sees).
    pub target: String,
    pub selector: FieldSelector,
}

fn reserved(key: &str) -> bool {
    matches!(
        key,
        "username" | "password" | "totp" | "uri" | "uris" | "notes"
    )
}

/// Key of a selector in the `data` object, `None` for selectors that are never returned.
fn key_of(sel: &FieldSelector) -> Option<String> {
    Some(match sel {
        FieldSelector::Username => "username".into(),
        FieldSelector::Password => "password".into(),
        FieldSelector::Totp => "totp".into(),
        FieldSelector::Notes => "notes".into(),
        FieldSelector::Uri(0) => "uri".into(),
        FieldSelector::Uri(n) => format!("uri_{n}"),
        FieldSelector::Custom(n) => {
            if sel.touches_agent_field() {
                return None;
            }
            if reserved(n) {
                format!("field_{n}")
            } else {
                n.clone()
            }
        }
        FieldSelector::All
        | FieldSelector::SshSign
        | FieldSelector::Attachment(_)
        | FieldSelector::AttachmentId(_) => return None,
        other => other.to_string().replace(['.', '-'], "_"),
    })
}

/// True if `selector` survives the textual round trip through the mapping grammar (custom field
/// names with `,` or `=` do not and are skipped).
fn mappable(target: &str, selector: &FieldSelector) -> bool {
    format!("{target}={selector}")
        .parse::<Mapping>()
        .ok()
        .is_some_and(|m| m.entries().len() == 1 && m.entries()[0].selector == *selector)
}

/// The fields to read. Without `only` everything the item offers except `notes`, attachments,
/// the ssh-sign capability and `agent_*` / `sesa_*` fields; with `only` exactly the named keys
/// (`notes` only when named; `uris` names every URI).
pub fn plan_fields(summary: &ItemSummary, only: Option<&[String]>) -> Result<Vec<KvField>, String> {
    let mut all: Vec<(String, FieldSelector)> = Vec::new();
    for d in &summary.fields {
        if let Some(k) = key_of(&d.selector) {
            all.push((k, d.selector.clone()));
        }
    }
    let wanted = |key: &str| -> bool {
        match only {
            None => !EXPLICIT_ONLY.contains(&key),
            Some(list) => {
                list.iter().any(|w| w == key)
                    || (key.starts_with("uri_") || key == "uri") && list.iter().any(|w| w == "uris")
            }
        }
    };
    if let Some(list) = only {
        for w in list {
            let known = all.iter().any(|(k, _)| k == w)
                || (w == "uris" && all.iter().any(|(k, _)| k == "uri"));
            if !known {
                return Err(format!("field \"{w}\" does not exist on this item"));
            }
        }
    }
    let mut used: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (key, selector) in all {
        if !wanted(&key) {
            continue;
        }
        let mut target = env_slug(&key);
        if target.is_empty() {
            target = "FIELD".to_owned();
        }
        let base = target.clone();
        let mut n = 2;
        while !used.insert(target.clone()) {
            target = format!("{base}_{n}");
            n += 1;
        }
        if !mappable(&target, &selector) {
            continue;
        }
        out.push(KvField {
            key,
            target,
            selector,
        });
    }
    if out.is_empty() {
        return Err("the item has no readable fields".to_owned());
    }
    Ok(out)
}

/// `TARGET=selector,...` for the access request.
pub fn mapping_string(fields: &[KvField]) -> String {
    fields
        .iter()
        .map(|f| format!("{}={}", f.target, f.selector))
        .collect::<Vec<_>>()
        .join(",")
}

/// The `data.data` object from the delivered `(target, value)` pairs. `uris` is added when the
/// item has more than one URI and `uris` was not excluded by `only`.
pub fn build_data(
    fields: &[KvField],
    values: &[(String, String)],
    only: Option<&[String]>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let mut uris: Vec<(usize, String)> = Vec::new();
    for f in fields {
        let Some((_, v)) = values.iter().find(|(t, _)| *t == f.target) else {
            continue;
        };
        if let FieldSelector::Uri(n) = &f.selector {
            uris.push((*n, v.clone()));
        }
        out.insert(f.key.clone(), Value::String(v.clone()));
    }
    let want_uris = only.is_none_or(|l| l.iter().any(|w| w == "uris"));
    if want_uris && uris.len() > 1 {
        uris.sort_by_key(|(n, _)| *n);
        out.insert(
            "uris".into(),
            Value::Array(uris.into_iter().map(|(_, u)| Value::String(u)).collect()),
        );
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Documents

fn envelope(data: Value) -> Value {
    json!({
        "request_id": Uuid::new_v4().to_string(),
        "lease_id": "",
        "renewable": false,
        "lease_duration": 0,
        "data": data,
        "wrap_info": null,
        "warnings": null,
        "auth": null,
    })
}

pub fn envelope_json(data: Value) -> Value {
    envelope(data)
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// KV v2 read answer.
pub fn read_document(data: Map<String, Value>, revision: DateTime<Utc>) -> Value {
    let mut v = envelope(json!({
        "data": Value::Object(data),
        "metadata": {
            "created_time": ts(revision),
            "custom_metadata": null,
            "deletion_time": "",
            "destroyed": false,
            "version": 1,
        },
    }));
    v["mount_type"] = json!("kv");
    v
}

/// KV v2 metadata answer (existence only).
pub fn metadata_document(revision: DateTime<Utc>) -> Value {
    let t = ts(revision);
    let mut v = envelope(json!({
        "cas_required": false,
        "created_time": t,
        "current_version": 1,
        "custom_metadata": null,
        "delete_version_after": "0s",
        "max_versions": 1,
        "oldest_version": 1,
        "updated_time": t,
        "versions": {
            "1": {"created_time": t, "deletion_time": "", "destroyed": false}
        },
    }));
    v["mount_type"] = json!("kv");
    v
}

/// The mount description of `sys/mounts` and `sys/internal/ui/mounts/...`.
pub fn mount_entry() -> Value {
    json!({
        "type": "kv",
        "description": "sesa: items of the unlocked Vaultwarden vaults (read only, approval based)",
        "accessor": "kv_sesa",
        "config": {"default_lease_ttl": 0, "max_lease_ttl": 0, "force_no_cache": false},
        "options": {"version": "2"},
        "local": false,
        "seal_wrap": false,
        "external_entropy_access": false,
        "uuid": "5e5a0000-0000-4000-8000-000000000001",
        "running_plugin_version": "",
        "plugin_version": "",
        "running_sha256": "",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_backend::{FieldDescriptor, ItemKind};

    fn desc(selector: FieldSelector) -> FieldDescriptor {
        FieldDescriptor {
            label: selector.to_string(),
            selector,
            secret: true,
            linked_to: None,
            size: None,
        }
    }

    fn item(fields: Vec<FieldSelector>) -> ItemSummary {
        ItemSummary {
            id: Uuid::nil(),
            name: "db".into(),
            scope: VaultScope::Personal,
            kind: ItemKind::Login,
            fields: fields.into_iter().map(desc).collect(),
            reprompt: false,
            writable: true,
            revision: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
        }
    }

    #[test]
    fn name_paths() {
        let t = parse_data_path("home/alice/personal/DB%20prod").unwrap();
        let Target::Item(i) = t else { panic!() };
        assert_eq!(i.instance.unwrap().as_str(), "home");
        assert_eq!(i.account.unwrap().as_str(), "alice");
        assert_eq!(i.scope, Some(VaultScope::Personal));
        assert_eq!(i.item, ItemKey::Name("DB prod".into()));
        let Target::Item(i) = parse_data_path("home/alice/org:Ops/col:Net/sw1/").unwrap() else {
            panic!()
        };
        assert_eq!(
            i.scope,
            Some(VaultScope::Org {
                org: "Ops".into(),
                collection: Some("Net".into())
            })
        );
        let Target::Item(i) = parse_data_path("home/alice/org%3AOps/sw1").unwrap() else {
            panic!()
        };
        assert_eq!(
            i.scope,
            Some(VaultScope::Org {
                org: "Ops".into(),
                collection: None
            })
        );
        let u = "7c1e0000-0000-4000-8000-000000000001";
        let Target::Item(i) = parse_data_path(&format!("home/alice/personal/{u}")).unwrap() else {
            panic!()
        };
        assert_eq!(i.item, ItemKey::Id(Uuid::parse_str(u).unwrap()));
    }

    #[test]
    fn bad_paths() {
        for p in [
            "",
            "/",
            "home",
            "home/alice/personal",
            "home/alice/folder/x",
            "home//personal/x",
            "home/alice/org:Ops/x/y/z",
            "home/alice/org:Ops/sub/x",
            "home/alice/org:/x",
            "home/alice/personal/%zz",
            "id/not-an-id",
            "id/vw://home/x",
            "id/",
        ] {
            assert!(parse_data_path(p).is_err(), "{p}");
        }
    }

    #[test]
    fn id_paths() {
        let u = "7c1e0000-0000-4000-8000-000000000001";
        for p in [
            format!("id/vw%3A%2F%2Fhome%2Falice%2F{u}"),
            format!("id/vw://home/alice/{u}"),
            format!("id/vw:/home/alice/{u}"),
        ] {
            let Target::Item(i) = parse_data_path(&p).unwrap() else {
                panic!("{p}")
            };
            assert_eq!(i.scope, None, "{p}");
            assert_eq!(i.item, ItemKey::Id(Uuid::parse_str(u).unwrap()), "{p}");
            assert_eq!(i.account.unwrap().as_str(), "alice");
        }
        assert!(matches!(
            parse_data_path(&format!("id/{u}")).unwrap(),
            Target::Secret(_)
        ));
        assert!(matches!(
            parse_data_path(&format!("id/secret:{u}")).unwrap(),
            Target::Secret(_)
        ));
    }

    #[test]
    fn mount_split_and_query() {
        assert_eq!(split_mount("sesa/data/a/b"), Some(("data", "a/b")));
        assert_eq!(split_mount("sesa/metadata"), Some(("metadata", "")));
        assert_eq!(split_mount("secret/data/x"), None);
        assert_eq!(
            query_param("fields=a%2Cb&x=1", "fields").as_deref(),
            Some("a,b")
        );
        assert_eq!(query_param("x=1", "fields"), None);
        assert_eq!(query_param("fields=a+b", "fields").as_deref(), Some("a b"));
    }

    #[test]
    fn default_fields_hide_notes_attachments_and_mirror_fields() {
        let s = item(vec![
            FieldSelector::Username,
            FieldSelector::Password,
            FieldSelector::Totp,
            FieldSelector::Notes,
            FieldSelector::Uri(0),
            FieldSelector::Custom("API token".into()),
            FieldSelector::Custom("agent_ci_0194".into()),
            FieldSelector::Custom("sesa_policy".into()),
            FieldSelector::Custom("password".into()),
            FieldSelector::Attachment("a.pem".into()),
            FieldSelector::SshSign,
        ]);
        let f = plan_fields(&s, None).unwrap();
        let keys: Vec<_> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "username",
                "password",
                "totp",
                "uri",
                "API token",
                "field_password"
            ]
        );
        let targets: Vec<_> = f.iter().map(|f| f.target.as_str()).collect();
        assert_eq!(
            targets,
            [
                "USERNAME",
                "PASSWORD",
                "TOTP",
                "URI",
                "API_TOKEN",
                "FIELD_PASSWORD"
            ]
        );
        let m = mapping_string(&f);
        assert!(m.starts_with("USERNAME=username,PASSWORD=password,TOTP=totp,URI=uri,"));
        assert!(m.contains("API_TOKEN=field:\"API token\""));
        assert!(m.parse::<Mapping>().is_ok());
        assert!(!m.contains("notes") && !m.contains("agent_") && !m.contains("sesa_"));
    }

    #[test]
    fn restricting_fields() {
        let s = item(vec![
            FieldSelector::Username,
            FieldSelector::Password,
            FieldSelector::Notes,
            FieldSelector::Uri(0),
            FieldSelector::Uri(1),
        ]);
        let only = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let f = plan_fields(&s, Some(&only(&["password"]))).unwrap();
        assert_eq!(f.len(), 1);
        // notes only when asked for
        let f = plan_fields(&s, Some(&only(&["notes"]))).unwrap();
        assert_eq!(f[0].selector, FieldSelector::Notes);
        assert!(plan_fields(&s, Some(&only(&["nope"]))).is_err());
        let f = plan_fields(&s, Some(&only(&["uris"]))).unwrap();
        assert_eq!(f.len(), 2);
        // agent fields cannot be asked for either
        let s2 = item(vec![
            FieldSelector::Custom("agent_x_1".into()),
            FieldSelector::Password,
        ]);
        assert!(plan_fields(&s2, Some(&only(&["agent_x_1"]))).is_err());
        // nothing readable
        assert!(plan_fields(&item(vec![FieldSelector::Notes]), None).is_err());
    }

    #[test]
    fn odd_custom_names_survive_the_mapping_grammar() {
        let s = item(vec![
            FieldSelector::Password,
            FieldSelector::Custom("a,b".into()),
            FieldSelector::Custom("x=y".into()),
            FieldSelector::Custom("q\"uote".into()),
        ]);
        let f = plan_fields(&s, None).unwrap();
        let keys: Vec<_> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["password", "a,b", "x=y", "q\"uote"]);
        let m = mapping_string(&f).parse::<Mapping>().unwrap();
        assert_eq!(m.entries().len(), 4);
        // targets are unique even when the slugs collide
        let s = item(vec![
            FieldSelector::Custom("a b".into()),
            FieldSelector::Custom("a-b".into()),
        ]);
        let f = plan_fields(&s, None).unwrap();
        assert_eq!(f[0].target, "A_B");
        assert_eq!(f[1].target, "A_B_2");
    }

    #[test]
    fn data_and_documents() {
        let s = item(vec![
            FieldSelector::Username,
            FieldSelector::Password,
            FieldSelector::Uri(0),
            FieldSelector::Uri(1),
        ]);
        let f = plan_fields(&s, None).unwrap();
        let vals: Vec<(String, String)> = f
            .iter()
            .map(|f| (f.target.clone(), format!("v-{}", f.key)))
            .collect();
        let d = build_data(&f, &vals, None);
        assert_eq!(d["username"], "v-username");
        assert_eq!(d["uri"], "v-uri");
        assert_eq!(d["uris"], json!(["v-uri", "v-uri_1"]));
        let only = vec!["password".to_owned()];
        let f2 = plan_fields(&s, Some(&only)).unwrap();
        let d2 = build_data(&f2, &vals, Some(&only));
        assert_eq!(d2.len(), 1);
        let doc = read_document(d, s.revision);
        assert_eq!(doc["data"]["metadata"]["version"], 1);
        assert_eq!(doc["data"]["data"]["password"], "v-password");
        assert_eq!(doc["lease_duration"], 0);
        assert_eq!(
            doc["data"]["metadata"]["created_time"],
            "2023-11-14T22:13:20.000000000Z"
        );
        let m = metadata_document(s.revision);
        assert_eq!(m["data"]["current_version"], 1);
        assert_eq!(mount_entry()["options"]["version"], "2");
    }
}

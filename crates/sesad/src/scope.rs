//! Agent search scope (ADR 0011): catalog, entry resolution, `search_items`, the
//! `restrict_requests_to_scope` check and the approver-side scope editing.
//!
//! Metadata only: names, placement, field names, attachment names/sizes and (optionally) URI
//! hosts. Values and notes never pass through this module.

use sesa_backend::{ItemKind, ItemMeta, VaultBackend};
use sesa_core::ids::{AccountId, AgentId, InstanceId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput, VaultScope};
use sesa_core::model::{Agent, AuditKind, CallerContext};
use sesa_core::scope::{
    CatalogCollection, ItemPlacement, NamedId, ResolvedScope, ScopeEntry, ScopeRef, ScopeTarget,
    SearchScope, VaultCatalog, name_in_tree,
};
use sesa_core::uri_match::UriQuery;
use sesa_ipc::proto::{
    CatalogAccount, CatalogItem, ErrorCode, Response, ScopeEntryInfo, ScopePreviewItem, SearchHit,
};
use uuid::Uuid;

use crate::{Inner, bad, err, internal};

pub const NO_SCOPE_MESSAGE: &str = "no search scope assigned; ask the user to assign one, or \
    request access without an item so the user picks it";
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;
const PREVIEW_LIMIT: usize = 100;

/// Current vault data of one unlocked account.
pub(crate) struct Snapshot {
    pub account: AccountId,
    pub instance: InstanceId,
    pub org_names: Vec<NamedId>,
    pub cat: VaultCatalog,
    pub folders_info: Vec<sesa_backend::FolderInfo>,
    pub orgs_info: Vec<sesa_backend::OrgInfo>,
    pub colls_info: Vec<sesa_backend::CollectionInfo>,
    pub items: Vec<ItemMeta>,
}

impl Snapshot {
    fn org_name(&self, id: Uuid) -> String {
        self.org_names
            .iter()
            .find(|o| o.id == id)
            .map_or_else(|| id.to_string(), |o| o.name.clone())
    }
    fn coll_name(&self, id: Uuid) -> Option<&str> {
        self.cat
            .collections
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.name.as_str())
    }
    fn folder_name(&self, id: Uuid) -> Option<&str> {
        self.cat
            .folders
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.name.as_str())
    }

    /// `instance › account › Personal vault › folder` or `… › org › collection, collection`.
    pub fn item_path(&self, m: &ItemMeta) -> String {
        let mut p = format!("{} › {}", self.instance, self.account);
        match m.org {
            None => {
                p.push_str(" › Personal vault");
                if let Some(f) = m.folder.and_then(|f| self.folder_name(f)) {
                    p.push_str(" › ");
                    p.push_str(f);
                }
            }
            Some(o) => {
                p.push_str(" › ");
                p.push_str(&self.org_name(o));
                let mut cols: Vec<&str> = m
                    .collections
                    .iter()
                    .filter_map(|c| self.coll_name(*c))
                    .collect();
                cols.sort_unstable();
                if !cols.is_empty() {
                    p.push_str(" › ");
                    p.push_str(&cols.join(", "));
                }
            }
        }
        p
    }

    fn item_ref(&self, m: &ItemMeta) -> ItemRef {
        let scope = match m.org {
            None => VaultScope::Personal,
            Some(o) => VaultScope::Org {
                org: self.org_name(o),
                collection: None,
            },
        };
        ItemRef {
            instance: self.instance.clone(),
            account: self.account.clone(),
            scope,
            item: ItemKey::Id(m.id),
        }
    }

    /// Names of the folder/collections of the item for `path` filters.
    fn tree_names(&self, m: &ItemMeta) -> Vec<&str> {
        match m.org {
            None => m
                .folder
                .and_then(|f| self.folder_name(f))
                .into_iter()
                .collect(),
            Some(_) => m
                .collections
                .iter()
                .filter_map(|c| self.coll_name(*c))
                .collect(),
        }
    }
}

fn placement(m: &ItemMeta) -> ItemPlacement {
    ItemPlacement {
        id: m.id,
        folder: m.folder,
        org: m.org,
        collections: m.collections.clone(),
    }
}

/// Host of a URI (`https://user@Host:8443/x` gives `host`), lower case; `None` if there is none.
pub fn uri_host(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?;
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host.split(':').next()?
    };
    let host = host.trim().to_lowercase();
    (!host.is_empty() && !host.contains(char::is_whitespace)).then_some(host)
}

fn hosts_of(m: &ItemMeta) -> Vec<String> {
    let mut v: Vec<String> = m.uris.iter().filter_map(|u| uri_host(&u.uri)).collect();
    v.sort();
    v.dedup();
    v
}

fn subsequence(needle: &str, hay: &str) -> bool {
    let mut it = hay.chars();
    needle.chars().all(|c| it.any(|h| h == c))
}

/// Match rank of `query` against name (+ hosts): 0 all tokens are substrings, 1 fuzzy
/// subsequence, `None` no match.
fn rank(query: &str, name: &str, hosts: &[String]) -> Option<u8> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Some(0);
    }
    let hay = std::iter::once(name.to_lowercase())
        .chain(hosts.iter().cloned())
        .collect::<Vec<_>>();
    let tokens: Vec<&str> = q.split_whitespace().collect();
    if tokens.iter().all(|t| hay.iter().any(|h| h.contains(t))) {
        return Some(0);
    }
    let compact: String = q.split_whitespace().collect();
    hay.iter().any(|h| subsequence(&compact, h)).then_some(1)
}

fn parse_kind(s: &str) -> Option<ItemKind> {
    match s.trim().to_lowercase().replace(['-', ' '], "_").as_str() {
        "login" => Some(ItemKind::Login),
        "secure_note" | "note" => Some(ItemKind::SecureNote),
        "card" => Some(ItemKind::Card),
        "identity" => Some(ItemKind::Identity),
        "ssh_key" | "ssh" => Some(ItemKind::SshKey),
        _ => None,
    }
}

pub(crate) struct SearchArgs {
    pub query: Option<String>,
    pub kind: Option<String>,
    pub path: Option<String>,
    /// URL or host: only items with a matching login URI (ADR 0013).
    pub uri: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

impl Inner {
    /// Names and metadata of all unlocked accounts (`only`: one account). Accounts that fail to
    /// list are skipped with a warning.
    pub(crate) async fn snapshots(&self, only: Option<&AccountId>) -> Vec<Snapshot> {
        let mut out = Vec::new();
        for (id, e) in self.accounts.all() {
            if only.is_some_and(|o| *o != id) {
                continue;
            }
            if e.backend.status().await != sesa_backend::BackendStatus::Unlocked {
                continue;
            }
            match snapshot_of(&id, &e.instance.id, e.backend.as_ref()).await {
                Ok(s) => out.push(s),
                Err(er) => tracing::warn!(account = %id, "scope snapshot failed: {er}"),
            }
        }
        out
    }

    /// Items of the unlocked accounts that `scope` covers.
    pub(crate) fn covered<'a>(
        scope: &SearchScope,
        snaps: &'a [Snapshot],
    ) -> Vec<(&'a Snapshot, &'a ItemMeta)> {
        let mut out = Vec::new();
        for s in snaps {
            let r: ResolvedScope = scope.resolve(&s.cat);
            if r.is_empty() {
                continue;
            }
            out.extend(
                s.items
                    .iter()
                    .filter(|m| r.contains(&placement(m)))
                    .map(|m| (s, m)),
            );
        }
        out
    }

    /// Entry with the names it resolves to now.
    pub(crate) fn entry_info(&self, e: &ScopeEntry, snaps: &[Snapshot]) -> ScopeEntryInfo {
        let known = |a: &AccountId| self.accounts.get(a).is_some();
        let snap = |a: &AccountId| snaps.iter().find(|s| s.account == *a);
        let (display, stale) = match &e.target {
            ScopeTarget::Instance { instance } => (
                format!("instance:{instance}"),
                !self
                    .accounts
                    .all()
                    .iter()
                    .any(|(_, x)| x.instance.id == *instance),
            ),
            ScopeTarget::Account { account } => (format!("account:{account}"), !known(account)),
            ScopeTarget::Vault { account } => {
                (format!("vault:{account}/personal"), !known(account))
            }
            ScopeTarget::Org { account, org } => match snap(account) {
                Some(s) => match s.org_names.iter().find(|o| o.id == *org) {
                    Some(o) => (format!("org:{account}/{}", o.name), false),
                    None => (format!("org:{account}/{org}"), true),
                },
                None => (format!("org:{account}/{org}"), !known(account)),
            },
            ScopeTarget::Collection {
                account,
                org,
                collection,
            } => match snap(account) {
                Some(s) => match s.coll_name(*collection) {
                    Some(n) => (
                        format!("collection:{account}/{}/{n}", s.org_name(*org)),
                        false,
                    ),
                    None => (format!("collection:{account}/{org}/{collection}"), true),
                },
                None => (
                    format!("collection:{account}/{org}/{collection}"),
                    !known(account),
                ),
            },
            ScopeTarget::Folder { account, folder } => match snap(account) {
                Some(s) => match s.folder_name(*folder) {
                    Some(n) => (format!("folder:{account}/{n}"), false),
                    None => (format!("folder:{account}/{folder}"), true),
                },
                None => (format!("folder:{account}/{folder}"), !known(account)),
            },
            ScopeTarget::Item { account, item } => match snap(account) {
                Some(s) => match s.items.iter().find(|m| m.id == *item) {
                    Some(m) => (format!("item:{account}/{item} ({})", m.name), false),
                    None => (format!("item:{account}/{item}"), true),
                },
                None => (format!("item:{account}/{item}"), !known(account)),
            },
        };
        ScopeEntryInfo {
            entry: e.clone(),
            display,
            stale,
        }
    }

    pub(crate) async fn entry_infos(&self, entries: &[ScopeEntry]) -> Vec<ScopeEntryInfo> {
        if entries.is_empty() {
            return Vec::new();
        }
        let snaps = self.snapshots(None).await;
        entries.iter().map(|e| self.entry_info(e, &snaps)).collect()
    }

    /// Resolves entry syntax to ids (names are looked up in the current vault data).
    pub(crate) async fn resolve_scope_ref(
        &self,
        spec: &str,
        this_level_only: bool,
    ) -> Result<ScopeEntry, String> {
        let r = ScopeRef::parse(spec).map_err(|e| e.0)?;
        let account_known = |a: &str| -> Result<AccountId, String> {
            let id = AccountId::new(a);
            self.accounts
                .get(&id)
                .map(|_| id)
                .ok_or_else(|| format!("unknown account `{a}`"))
        };
        let snap = |a: AccountId| async move {
            self.snapshots(Some(&a))
                .await
                .pop()
                .ok_or_else(|| format!("account `{a}` is locked; unlock it to resolve names"))
        };
        let target = match r {
            ScopeRef::Instance(i) => {
                let id = InstanceId::new(&i);
                if !self.accounts.all().iter().any(|(_, x)| x.instance.id == id) {
                    return Err(format!("unknown instance `{i}`"));
                }
                ScopeTarget::Instance { instance: id }
            }
            ScopeRef::Account(a) => ScopeTarget::Account {
                account: account_known(&a)?,
            },
            ScopeRef::Vault(a) => ScopeTarget::Vault {
                account: account_known(&a)?,
            },
            ScopeRef::Org { account, org } => {
                let account = account_known(&account)?;
                let s = snap(account.clone()).await?;
                ScopeTarget::Org {
                    org: find_org(&s, &org)?,
                    account,
                }
            }
            ScopeRef::Collection { account, org, path } => {
                let account = account_known(&account)?;
                let s = snap(account.clone()).await?;
                let org = find_org(&s, &org)?;
                let id = Uuid::parse_str(&path).ok();
                let hit = s
                    .cat
                    .collections
                    .iter()
                    .find(|c| c.org == org && (Some(c.id) == id || c.name == path))
                    .or_else(|| {
                        s.cat
                            .collections
                            .iter()
                            .find(|c| c.org == org && c.name.eq_ignore_ascii_case(&path))
                    })
                    .ok_or_else(|| format!("no collection `{path}` in that organization"))?;
                ScopeTarget::Collection {
                    account,
                    org,
                    collection: hit.id,
                }
            }
            ScopeRef::Folder { account, path } => {
                let account = account_known(&account)?;
                let s = snap(account.clone()).await?;
                let id = Uuid::parse_str(&path).ok();
                let hit = s
                    .cat
                    .folders
                    .iter()
                    .find(|f| Some(f.id) == id || f.name == path)
                    .or_else(|| {
                        s.cat
                            .folders
                            .iter()
                            .find(|f| f.name.eq_ignore_ascii_case(&path))
                    })
                    .ok_or_else(|| format!("no folder `{path}`"))?;
                ScopeTarget::Folder {
                    account,
                    folder: hit.id,
                }
            }
            ScopeRef::Item(i) => {
                let input: ItemRefInput = match i.split_once('/') {
                    Some((a, rest)) if !i.contains("://") && Uuid::parse_str(rest).is_ok() => {
                        ItemRefInput {
                            instance: None,
                            account: Some(AccountId::new(a)),
                            scope: None,
                            item: ItemKey::Id(Uuid::parse_str(rest).unwrap_or_default()),
                        }
                    }
                    _ => i
                        .parse()
                        .map_err(|e| format!("invalid item reference: {e}"))?,
                };
                let (account, _b, summary, _r) =
                    self.resolve_item(input).await.map_err(|r| match r {
                        Response::Error { message, .. } => message,
                        Response::AccessDenied { reason } => reason,
                        _ => "item not found".to_owned(),
                    })?;
                ScopeTarget::Item {
                    account,
                    item: summary.id,
                }
            }
        };
        let entry = ScopeEntry {
            this_level_only: this_level_only && target.is_tree(),
            target,
        };
        Ok(entry)
    }

    // ---- approver requests ----

    pub(crate) async fn scope_resolve(&self, spec: String, level: bool) -> Response {
        match self.resolve_scope_ref(&spec, level).await {
            Ok(e) => {
                let snaps = self.snapshots(None).await;
                Response::ScopeResolved {
                    entry: self.entry_info(&e, &snaps),
                }
            }
            Err(m) => bad(m),
        }
    }

    pub(crate) async fn scope_catalog(&self) -> Response {
        let mut accounts = Vec::new();
        let snaps = self.snapshots(None).await;
        for (id, e) in self.accounts.all() {
            match snaps.iter().find(|s| s.account == id) {
                Some(s) => accounts.push(CatalogAccount {
                    account: id,
                    instance: e.instance.id.clone(),
                    unlocked: true,
                    folders: s.folders_info.clone(),
                    orgs: s.orgs_info.clone(),
                    collections: s.colls_info.clone(),
                    items: s
                        .items
                        .iter()
                        .map(|m| CatalogItem {
                            id: m.id,
                            name: m.name.clone(),
                            kind: m.kind,
                            folder: m.folder,
                            org: m.org,
                            collections: m.collections.clone(),
                        })
                        .collect(),
                }),
                None => accounts.push(CatalogAccount {
                    account: id,
                    instance: e.instance.id.clone(),
                    unlocked: false,
                    folders: Vec::new(),
                    orgs: Vec::new(),
                    collections: Vec::new(),
                    items: Vec::new(),
                }),
            }
        }
        Response::ScopeCatalog { accounts }
    }

    pub(crate) async fn scope_preview(
        &self,
        entries: Vec<ScopeEntry>,
        limit: Option<usize>,
    ) -> Response {
        let snaps = self.snapshots(None).await;
        let scope = SearchScope {
            entries,
            ..Default::default()
        };
        let mut hits = Self::covered(&scope, &snaps);
        hits.sort_by(|a, b| {
            a.1.name
                .to_lowercase()
                .cmp(&b.1.name.to_lowercase())
                .then(a.1.id.cmp(&b.1.id))
        });
        let total = hits.len();
        Response::ScopePreview {
            total,
            items: hits
                .into_iter()
                .take(limit.unwrap_or(PREVIEW_LIMIT).min(1000))
                .map(|(s, m)| ScopePreviewItem {
                    account: s.account.clone(),
                    id: m.id,
                    name: m.name.clone(),
                    path: s.item_path(m),
                })
                .collect(),
        }
    }

    pub(crate) async fn set_agent_scope(
        &self,
        agent_id: AgentId,
        entries: Option<Vec<ScopeEntry>>,
        show_uri_hosts: Option<bool>,
        restrict: Option<bool>,
    ) -> Response {
        let _op = self.op_lock.lock().await;
        let mut a = match self.store.agent(agent_id) {
            Ok(Some(a)) => a,
            Ok(None) => return err(ErrorCode::NotFound, "no such agent"),
            Err(e) => return internal(&e),
        };
        let mut changed = Vec::new();
        if let Some(mut e) = entries {
            // Normalize: `this_level_only` only for folders/collections, no duplicates.
            for x in &mut e {
                x.this_level_only &= x.target.is_tree();
            }
            let mut seen = Vec::new();
            e.retain(|x| {
                let dup = seen.contains(x);
                seen.push(x.clone());
                !dup
            });
            if e != a.scope.entries {
                changed.push(format!("entries={}", e.len()));
                a.scope.entries = e;
            }
        }
        if let Some(v) = show_uri_hosts
            && v != a.scope.show_uri_hosts
        {
            a.scope.show_uri_hosts = v;
            changed.push(format!("show_uri_hosts={v}"));
        }
        if let Some(v) = restrict
            && v != a.scope.restrict_requests_to_scope
        {
            a.scope.restrict_requests_to_scope = v;
            changed.push(format!("restrict_requests={v}"));
        }
        if changed.is_empty() {
            return Response::Ok;
        }
        if let Err(e) = self.store.put_agent(&a) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::ScopeChanged);
        ev.agent_id = Some(agent_id);
        ev.detail = Some(changed.join(" "));
        self.audit.record(ev);
        Response::Ok
    }

    // ---- agent request ----

    pub(crate) async fn search_items(
        &self,
        agent_id: AgentId,
        caller: &CallerContext,
        a: SearchArgs,
    ) -> Response {
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        if agent.scope.is_empty() {
            return err(ErrorCode::Forbidden, NO_SCOPE_MESSAGE);
        }
        let kind = match a.kind.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(k) => match parse_kind(k) {
                Some(k) => Some(k),
                None => {
                    return bad("type must be one of login, secure_note, card, identity, ssh_key");
                }
            },
            None => None,
        };
        let offset = match a.cursor.as_deref() {
            None | Some("") => 0,
            Some(c) => match c.parse::<usize>() {
                Ok(n) => n,
                Err(_) => return bad("invalid cursor"),
            },
        };
        let limit = a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        let snaps = self.snapshots(None).await;
        if snaps.is_empty() {
            return err(ErrorCode::Locked, self.none_unlocked_text().await);
        }
        let query = a
            .query
            .as_deref()
            .map(|q| clean(q, 200))
            .unwrap_or_default();
        let path = a
            .path
            .as_deref()
            .map(|p| clean(p, 300).trim().trim_matches('/').to_lowercase())
            .filter(|p| !p.is_empty());
        let uri_q = match a.uri.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            Some(u) => match UriQuery::parse(u) {
                Ok(q) => Some(q),
                Err(e) => return bad(format!("invalid uri filter: {}", e.0)),
            },
            None => None,
        };
        let show_hosts = agent.scope.show_uri_hosts;
        let mut ranked: Vec<(u8, &Snapshot, &ItemMeta, Vec<String>)> = Vec::new();
        for (s, m) in Self::covered(&agent.scope, &snaps) {
            if kind.is_some_and(|k| m.kind != k) {
                continue;
            }
            if let Some(p) = &path
                && !s
                    .tree_names(m)
                    .iter()
                    .any(|n| name_in_tree(p, &n.to_lowercase(), false))
            {
                continue;
            }
            if let Some(q) = &uri_q
                && !m.uris.iter().any(|u| q.matches(&u.uri, u.match_type))
            {
                continue;
            }
            let hosts = if show_hosts { hosts_of(m) } else { Vec::new() };
            let Some(r) = rank(&query, &m.name, &hosts) else {
                continue;
            };
            ranked.push((r, s, m, hosts));
        }
        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(a.2.name.to_lowercase().cmp(&b.2.name.to_lowercase()))
                .then(a.2.id.cmp(&b.2.id))
        });
        let total = ranked.len();
        let items: Vec<SearchHit> = ranked
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, s, m, hosts)| SearchHit {
                item_ref: s.item_ref(m).to_string(),
                secret_id: stable_ref(&s.instance, &s.account, m.id),
                name: m.name.clone(),
                kind: m.kind,
                path: s.item_path(m),
                fields: m.fields.clone(),
                attachments: m.attachments.clone(),
                uri_hosts: hosts,
            })
            .collect();
        let next = (offset + items.len() < total).then(|| (offset + items.len()).to_string());
        let mut ev = self.ev(AuditKind::ItemsListed);
        ev.agent_id = Some(agent_id);
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "query=\"{}\"{}{}{} count={} total={total}",
            clean(&query, 100),
            a.kind
                .as_deref()
                .map_or(String::new(), |k| format!(" type={}", clean(k, 20))),
            path.as_deref()
                .map_or(String::new(), |p| format!(" path=\"{}\"", clean(p, 100))),
            uri_q.as_ref().map_or(String::new(), |q| format!(
                " uri_host={}",
                sesa_core::uri_match::host_only(q.as_str()).unwrap_or_default()
            )),
            items.len()
        ));
        self.audit.record(ev);
        Response::SearchResults {
            items,
            total,
            next_cursor: next,
        }
    }

    // ---- restrict_requests_to_scope: "warn when outside scope" (ADR 0011 amendment) ----

    /// `Some(reason)` if `agent` has the "warn when outside scope" switch on
    /// (`restrict_requests_to_scope`) and the item is outside its scope (or the item cannot be
    /// verified). It is a warning for the approver, never a denial.
    pub(crate) async fn scope_denial(
        &self,
        agent: &Agent,
        account: &AccountId,
        item: Uuid,
    ) -> Option<String> {
        if !agent.scope.restrict_requests_to_scope {
            return None;
        }
        let outside = || Some("the item is outside this agent's search scope".to_owned());
        if agent.scope.is_empty() {
            return outside();
        }
        let snaps = self.snapshots(Some(account)).await;
        let Some(s) = snaps.first() else {
            return Some(format!("account `{account}` is locked"));
        };
        let r = agent.scope.resolve(&s.cat);
        match s.items.iter().find(|m| m.id == item) {
            Some(m) if r.contains(&placement(m)) => None,
            _ => outside(),
        }
    }

    /// Ids of the items of `account` inside the agent's scope (picker filter).
    pub(crate) async fn scope_allowed_ids(
        &self,
        agent: &Agent,
        account: &AccountId,
    ) -> std::collections::HashSet<Uuid> {
        let snaps = self.snapshots(Some(account)).await;
        let Some(s) = snaps.first() else {
            return Default::default();
        };
        let r = agent.scope.resolve(&s.cat);
        s.items
            .iter()
            .filter(|m| r.contains(&placement(m)))
            .map(|m| m.id)
            .collect()
    }

    /// True if the agent warns about items outside its scope and `item` is outside it.
    pub(crate) async fn outside_scope(
        &self,
        agent_id: AgentId,
        account: &AccountId,
        item: Uuid,
    ) -> bool {
        self.scope_denial_for(agent_id, account, item)
            .await
            .is_some()
    }

    /// Agent-id variant of [`Self::scope_denial`].
    pub(crate) async fn scope_denial_for(
        &self,
        agent_id: AgentId,
        account: &AccountId,
        item: Uuid,
    ) -> Option<String> {
        let agent = self.store.agent(agent_id).ok().flatten()?;
        self.scope_denial(&agent, account, item).await
    }
}

/// Stable reference of an item (`vw://<instance>/<account>/<uuid>`, ADR 0019).
pub(crate) fn stable_ref(instance: &InstanceId, account: &AccountId, id: Uuid) -> String {
    ItemRef {
        instance: instance.clone(),
        account: account.clone(),
        scope: VaultScope::Personal,
        item: ItemKey::Id(id),
    }
    .stable()
    .unwrap_or_default()
}

fn find_org(s: &Snapshot, org: &str) -> Result<Uuid, String> {
    let id = Uuid::parse_str(org).ok();
    s.org_names
        .iter()
        .find(|o| Some(o.id) == id || o.name == org)
        .or_else(|| {
            s.org_names
                .iter()
                .find(|o| o.name.eq_ignore_ascii_case(org))
        })
        .map(|o| o.id)
        .ok_or_else(|| format!("no organization `{org}`"))
}

async fn snapshot_of(
    account: &AccountId,
    instance: &InstanceId,
    b: &dyn VaultBackend,
) -> sesa_backend::Result<Snapshot> {
    use sesa_backend::BackendError::Unsupported;
    fn opt<T: Default>(r: sesa_backend::Result<T>) -> sesa_backend::Result<T> {
        match r {
            Err(Unsupported) => Ok(T::default()),
            other => other,
        }
    }
    let items = b.list_item_meta().await?;
    let folders_info: Vec<sesa_backend::FolderInfo> = opt(b.list_folders().await)?;
    let orgs_info: Vec<sesa_backend::OrgInfo> = opt(b.list_orgs().await)?;
    let colls_info: Vec<sesa_backend::CollectionInfo> = opt(b.list_collections().await)?;
    let org_names: Vec<NamedId> = orgs_info
        .iter()
        .map(|o| NamedId {
            id: o.id,
            name: o.name.clone(),
        })
        .collect();
    let cat = VaultCatalog {
        instance: instance.clone(),
        account: account.clone(),
        folders: folders_info
            .iter()
            .map(|f| NamedId {
                id: f.id,
                name: f.name.clone(),
            })
            .collect(),
        orgs: org_names.clone(),
        collections: colls_info
            .iter()
            .map(|c| CatalogCollection {
                id: c.id,
                org: c.org_id,
                name: c.name.clone(),
            })
            .collect(),
    };
    Ok(Snapshot {
        account: account.clone(),
        instance: instance.clone(),
        org_names,
        cat,
        folders_info,
        orgs_info,
        colls_info,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(
            uri_host("https://User@Example.COM:8443/a?b#c").as_deref(),
            Some("example.com")
        );
        assert_eq!(uri_host("example.org/x").as_deref(), Some("example.org"));
        assert_eq!(uri_host("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(uri_host("https:///x"), None);
    }

    #[test]
    fn ranking() {
        assert_eq!(rank("", "x", &[]), Some(0));
        assert_eq!(rank("net box", "NetBox prod", &[]), Some(0));
        assert_eq!(rank("nbx", "NetBox", &[]), Some(1));
        assert_eq!(rank("zzz", "NetBox", &[]), None);
        assert_eq!(rank("example", "Wiki", &["example.com".into()]), Some(0));
    }
}

//! Agent-created secrets and the inbox (P2.7a, ADR 0009): secret index, `create_secret`,
//! inbox list / place / discard, `secret:<id>` addressing and grant repair.
//!
//! Values exist only inside this module as short-lived `String`/`SecretString` between the
//! generator (or the agent's request) and the backend write. They are never logged, audited or
//! returned to the agent.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::Offset;
use secrecy::SecretString;
use sesa_backend::{
    BackendError, BackendStatus, CreateItem, FolderInfo, ItemSummary, MoveItem, UpdateItem,
    VaultBackend,
};
use sesa_core::config::AutoGrant;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{AccountId, AgentId, GrantId, SecretId};
use sesa_core::item_ref::{ItemKey, ItemRef, ItemRefInput};
use sesa_core::mapping::{EnvName, Mapping, MappingEntry, auto_target};
use sesa_core::model::{AuditKind, CallerContext, Grant, GrantStatus, OutputMode, ResolvedItem};
use sesa_core::policy::GrantRejection;
use sesa_core::secret::{
    self, GenSpec, INBOX_FIELD, INBOX_FOLDER, InboxKind, InboxMeta, NewItemKind, NewItemSpec,
    SECRET_ID_FIELD, STAGED_FIELD, SecretFieldDoc, SecretLine, SecretOrigin, SecretSource,
    SecretTarget,
};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{
    AccountPlacements, AutoGrantAdjust, AutoGrantInfo, AutoGrantSetting, ErrorCode, Event,
    InboxEntry, ItemEdits, Placement, Response, SecretInfo, SecretStatus, SecretValue,
};
use uuid::Uuid;

use crate::access::backend_err;
use crate::{Inner, bad, err, internal};

/// Granted-by text of the automatic grant of an agent-created secret.
pub const GRANTED_BY: &str = "sesa (agent-created secret)";

/// What happens to the automatic grant of an inbox entry when it is placed (ADR 0032).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantPlan {
    /// Leave the grant as it is.
    Leave,
    Revoke,
    /// Keep the grant; `expires_in` `None` = unchanged expiry.
    Keep {
        expires_in: Option<GrantDuration>,
        confirm_each_use: bool,
    },
}

/// The approver's decision, or the behaviour of `[inbox] auto_grant` when there is none.
pub(crate) fn plan_grant(adjust: Option<&AutoGrantAdjust>, mode: AutoGrant) -> GrantPlan {
    match adjust {
        Some(a) if a.keep => GrantPlan::Keep {
            expires_in: a.expires_in,
            confirm_each_use: a.confirm_each_use,
        },
        Some(_) => GrantPlan::Revoke,
        None => match mode {
            AutoGrant::UntilPlaced => GrantPlan::Revoke,
            AutoGrant::Unlimited | AutoGrant::Off => GrantPlan::Leave,
        },
    }
}

/// One secret found in a vault item.
#[derive(Debug, Clone)]
pub struct SecretEntry {
    pub id: SecretId,
    pub account: AccountId,
    pub item_id: Uuid,
    pub item_name: String,
    pub line: SecretLine,
    /// `Some` while the item is an inbox entry (valid `sesa_inbox` field).
    pub inbox: Option<InboxMeta>,
}

impl SecretEntry {
    pub fn status(&self) -> SecretStatus {
        if self.inbox.is_some() {
            SecretStatus::Inbox
        } else {
            SecretStatus::Placed
        }
    }
}

/// `secret_id -> entry`, rebuilt per account from `VaultBackend::meta_items`.
#[derive(Default)]
pub struct SecretIndex(Mutex<HashMap<SecretId, SecretEntry>>);

impl SecretIndex {
    fn m(&self) -> std::sync::MutexGuard<'_, HashMap<SecretId, SecretEntry>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn replace_account(&self, account: &AccountId, entries: Vec<SecretEntry>) {
        let mut m = self.m();
        m.retain(|_, e| &e.account != account);
        for e in entries {
            // A secret id seen twice (e.g. a half-finished place): the placed copy wins.
            match m.get(&e.id) {
                Some(old) if old.inbox.is_none() && e.inbox.is_some() => {}
                _ => {
                    m.insert(e.id, e);
                }
            }
        }
    }
    pub fn get(&self, id: SecretId) -> Option<SecretEntry> {
        self.m().get(&id).cloned()
    }
    pub fn all(&self) -> Vec<SecretEntry> {
        self.m().values().cloned().collect()
    }
    pub fn remove(&self, id: SecretId) {
        self.m().remove(&id);
    }
    /// Open inbox entries of one agent.
    pub fn open_count(&self, agent: AgentId) -> usize {
        self.m()
            .values()
            .filter(|e| e.inbox.as_ref().is_some_and(|i| i.agent_id == Some(agent)))
            .count()
    }
}

/// Generates a value (Bitwarden SDK generator for passwords/passphrases).
pub(crate) fn generate_value(spec: &GenSpec) -> Result<String, String> {
    #[cfg(feature = "sdk")]
    {
        use secrecy::ExposeSecret;
        sesa_backend_sdk::generate(spec)
            .map(|s| s.expose_secret().to_owned())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "sdk"))]
    {
        let _ = spec;
        Err("value generation needs the `sdk` feature".into())
    }
}

/// Names of the writable collections for error messages (`(none)` when empty).
fn writable_names(cols: &[sesa_backend::CollectionInfo]) -> String {
    let v: Vec<&str> = cols
        .iter()
        .filter(|c| c.writable)
        .map(|c| c.name.as_str())
        .collect();
    if v.is_empty() {
        "(none)".to_owned()
    } else {
        v.join(", ")
    }
}

fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Looks a folder/org/collection up by id or name (exact, then case-insensitive).
fn find_named<'a, T>(
    items: &'a [T],
    key: &str,
    id: impl Fn(&T) -> Uuid,
    name: impl Fn(&T) -> &str,
) -> Option<&'a T> {
    let key = key.trim();
    if let Ok(u) = key.parse::<Uuid>()
        && let Some(i) = items.iter().find(|i| id(i) == u)
    {
        return Some(i);
    }
    items
        .iter()
        .find(|i| name(i) == key)
        .or_else(|| items.iter().find(|i| name(i).eq_ignore_ascii_case(key)))
}

fn apply_edits(mut p: NewItemSpec, e: &ItemEdits) -> NewItemSpec {
    if let Some(n) = &e.name {
        p.name = n.clone();
    }
    if let Some(u) = &e.username {
        p.username = Some(u.clone());
    }
    if let Some(n) = &e.notes {
        p.notes = Some(n.clone());
    }
    if let Some(u) = &e.uris {
        p.uris = u.clone();
    }
    for f in &e.set_fields {
        p.fields.retain(|x| x.name != f.name);
        p.fields.push(f.clone());
    }
    p
}

fn edits_empty(e: &ItemEdits) -> bool {
    e == &ItemEdits::default()
}

/// Result of placing one inbox entry: `(account, item id, item name, audit detail, notes)`.
type PlaceOutcome = (AccountId, Uuid, String, String, Vec<String>);

/// Result of resolving a placement against a backend's lists.
struct ResolvedPlacement {
    org: Option<(Uuid, String)>,
    collections: Vec<(Uuid, String)>,
    folder: Option<FolderInfo>,
    create_folder: Option<String>,
    /// Names of collections to create in `org` (validated, not existing yet).
    create_collections: Vec<String>,
    /// Existing containers selected instead of creating duplicates (names only).
    notes: Vec<String>,
}

impl Inner {
    // ----- index -----

    /// Rebuilds the index entries of one account from the backend cache.
    pub(crate) async fn refresh_secrets(&self, account: &AccountId) {
        let Some(entry) = self.accounts.get(account) else {
            self.secrets.replace_account(account, vec![]);
            return;
        };
        if entry.backend.status().await != BackendStatus::Unlocked {
            return;
        }
        let items = match entry.backend.meta_items().await {
            Ok(i) => i,
            Err(BackendError::Unsupported) => return,
            Err(e) => {
                tracing::warn!(account = %account, "cannot index secrets: {e}");
                return;
            }
        };
        let mut out = Vec::new();
        for it in items {
            let doc = SecretFieldDoc::parse(it.secret_ids.as_deref().unwrap_or(""));
            if doc.unsupported {
                tracing::warn!(item = %it.id, "sesa_secret_id has an unknown format version; ignored");
            }
            let meta = it.inbox.as_deref().and_then(InboxMeta::parse);
            for line in doc.lines {
                out.push(SecretEntry {
                    id: line.id,
                    account: account.clone(),
                    item_id: it.id,
                    item_name: it.name.clone(),
                    inbox: meta.clone().filter(|m| m.secret_id == line.id),
                    line,
                });
            }
        }
        self.secrets.replace_account(account, out);
    }

    pub(crate) async fn refresh_all_secrets(&self) {
        for (id, _) in self.accounts.all() {
            self.refresh_secrets(&id).await;
        }
    }

    /// Current location of a secret (refreshes the index first, so moves and deletions made in
    /// Vaultwarden are seen).
    pub(crate) async fn lookup_secret(&self, id: SecretId) -> Option<SecretEntry> {
        self.refresh_all_secrets().await;
        self.secrets.get(id)
    }

    /// The account whose personal vault holds the inbox.
    pub(crate) fn inbox_account(&self) -> Result<AccountId, String> {
        let cfg = self.cfg();
        match &cfg.inbox.account {
            Some(a) => Ok(a.clone()),
            None => self.accounts.default_account(&cfg),
        }
    }

    async fn inbox_backend(&self) -> Result<(AccountId, Arc<dyn VaultBackend>), Response> {
        let account = self.inbox_account().map_err(bad)?;
        let Some(entry) = self.accounts.get(&account) else {
            return Err(bad(format!("inbox account `{account}` is not configured")));
        };
        if entry.backend.status().await != BackendStatus::Unlocked {
            return Err(err(
                ErrorCode::Locked,
                self.locked_text(&account, format!("inbox account `{account}` is locked"))
                    .await,
            ));
        }
        Ok((account, entry.backend))
    }

    async fn ensure_inbox_folder(backend: &Arc<dyn VaultBackend>) -> Result<Uuid, BackendError> {
        let folders = backend.list_folders().await?;
        if let Some(f) = folders.iter().find(|f| f.name == INBOX_FOLDER) {
            return Ok(f.id);
        }
        Ok(backend.create_folder(INBOX_FOLDER).await?.id)
    }

    /// Full item reference and summary of an item by id (any scope).
    async fn item_ref_of(
        &self,
        account: &AccountId,
        backend: &Arc<dyn VaultBackend>,
        id: Uuid,
    ) -> Result<(ItemRef, ItemSummary), BackendError> {
        let inst = self
            .accounts
            .get(account)
            .ok_or(BackendError::NotFound)?
            .instance
            .id;
        let s = backend
            .list_items()
            .await?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or(BackendError::NotFound)?;
        Ok((
            ItemRef {
                instance: inst,
                account: account.clone(),
                scope: s.scope.clone(),
                item: ItemKey::Id(id),
            },
            s,
        ))
    }

    // ----- addressing -----

    /// Resolves `secret:<id>` for an access request: the item reference of its current
    /// location and the mapping with every target bound to the secret's selector.
    pub(crate) async fn resolve_secret_ref(
        &self,
        id: SecretId,
        mapping: &str,
    ) -> Result<(ItemRefInput, String), Response> {
        let Some(e) = self.lookup_secret(id).await else {
            return Err(err(
                ErrorCode::NotFound,
                "unknown secret (it may have been deleted or moved out of reach)",
            ));
        };
        let targets = if mapping.trim().is_empty() {
            let sel: FieldSelector = e
                .line
                .selector
                .parse()
                .map_err(|_| bad("secret has an unreadable field selector"))?;
            vec![
                auto_target(&e.item_name, &sel)
                    .map_err(|er| bad(er.to_string()))?
                    .to_string(),
            ]
        } else {
            match sesa_core::mapping::parse_targets(mapping) {
                Ok(t) => t.into_iter().map(|t| t.target.to_string()).collect(),
                Err(er) => return Err(bad(format!("invalid mapping for a secret: {er}"))),
            }
        };
        let m = targets
            .iter()
            .map(|t| format!("{t}={}", e.line.selector))
            .collect::<Vec<_>>()
            .join(",");
        Ok((
            ItemRefInput {
                instance: None,
                account: Some(e.account),
                scope: None,
                item: ItemKey::Id(e.item_id),
            },
            m,
        ))
    }

    /// For a grant that follows a secret: re-resolves its location and repairs the stored grant
    /// when the item moved or was renamed. `Err` = the secret is gone.
    pub(crate) async fn refresh_secret_grant(&self, g: Grant) -> Result<Grant, GrantRejection> {
        let Some(sid) = g.secret_id else { return Ok(g) };
        let Some(e) = self.lookup_secret(sid).await else {
            return Err(GrantRejection::UnknownSecret);
        };
        let Some(entry) = self.accounts.get(&e.account) else {
            return Ok(g);
        };
        let Ok((item_ref, summary)) = self
            .item_ref_of(&e.account, &entry.backend, e.item_id)
            .await
        else {
            return Ok(g);
        };
        match self.repoint_grant(g.id, &item_ref, &summary.name, &e.line.selector) {
            Some(n) => Ok(n),
            None => Err(GrantRejection::UnknownGrant),
        }
    }

    /// Points a secret grant at `item_ref`/`selector` (no-op if unchanged). Returns the grant.
    fn repoint_grant(
        &self,
        id: GrantId,
        item_ref: &ItemRef,
        item_name: &str,
        selector: &str,
    ) -> Option<Grant> {
        let mut g = self.store.grant(id).ok().flatten()?;
        let sel: FieldSelector = selector.parse().ok()?;
        let new_map = Mapping::new(
            g.mapping
                .entries()
                .iter()
                .map(|e| MappingEntry {
                    target: e.target.clone(),
                    selector: sel.clone(),
                })
                .collect(),
        )
        .ok()?;
        if g.item.item_ref == *item_ref && g.item.display_name == item_name && g.mapping == new_map
        {
            return Some(g);
        }
        g.item = ResolvedItem {
            item_ref: item_ref.clone(),
            display_name: item_name.to_owned(),
        };
        g.mapping = new_map;
        self.store.put_grant(&g).ok()?;
        Some(g)
    }

    // ----- create -----

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create_secret(
        self: &Arc<Self>,
        agent_id: AgentId,
        caller: &CallerContext,
        target: SecretTarget,
        generate: Option<GenSpec>,
        value: Option<SecretValue>,
        captured: bool,
        source: Option<SecretSource>,
        purpose: String,
        binary: bool,
        origin_override: Option<SecretOrigin>,
    ) -> Response {
        let Some(agent) = self.store.agent(agent_id).ok().flatten() else {
            return err(ErrorCode::Unauthorized, "agent no longer registered");
        };
        // --- validation (no side effects) ---
        let purpose = one_line(&purpose);
        if purpose.len() > secret::MAX_FIELD_VALUE_BYTES {
            return bad("purpose is too long");
        }
        let (sel_text, new_spec, existing) = match &target {
            SecretTarget::New { item, field } => {
                if let Err(e) = item.validate() {
                    return bad(e.0);
                }
                (field.clone(), Some(item.clone()), None)
            }
            SecretTarget::Existing { item, field } => {
                (field.clone(), None, Some((item.clone(), field.clone())))
            }
        };
        let sel = match secret::parse_target_selector(&sel_text) {
            Ok(s) => s,
            Err(e) => return bad(e.0),
        };
        let (raw, origin, spec_text) = match (&generate, &value) {
            (Some(spec), None) => {
                if let Err(e) = spec.validate() {
                    return bad(e.0);
                }
                match generate_value(spec) {
                    Ok(v) => (v, SecretOrigin::Generated, Some(spec.describe())),
                    Err(e) => return err(ErrorCode::Internal, e),
                }
            }
            (None, Some(v)) => (
                v.expose().to_owned(),
                match (&source, captured) {
                    _ if origin_override.is_some() => {
                        origin_override.unwrap_or(SecretOrigin::AgentSupplied)
                    }
                    (_, true) => SecretOrigin::Captured,
                    (Some(SecretSource::File { .. }), _) => SecretOrigin::ImportedFile,
                    (Some(SecretSource::Stdin), _) => SecretOrigin::Stdin,
                    (None, _) => SecretOrigin::AgentSupplied,
                },
                None,
            ),
            _ => return bad("give exactly one of `generate` and `value`"),
        };
        // Attachment secrets carry bytes (base64 on the wire for binary content) and are
        // limited by `[limits] attachment_max_bytes` instead of the text value limit.
        let mut raw = raw;
        let att_bytes: Option<sesa_ipc::secmem::LockedBytes> = if sel.is_attachment() {
            let bytes = if binary && origin != SecretOrigin::Generated {
                match sesa_ipc::secmem::LockedBytes::from_base64(raw.trim()) {
                    Ok(b) => b,
                    Err(_) => {
                        zeroize::Zeroize::zeroize(&mut raw);
                        return bad("attachment content is not valid base64");
                    }
                }
            } else {
                sesa_ipc::secmem::LockedBytes::from_vec(raw.clone().into_bytes())
            };
            zeroize::Zeroize::zeroize(&mut raw);
            let max = self.cfg().limits.attachment_max_bytes;
            if bytes.is_empty() {
                return bad("the attachment is empty");
            }
            if bytes.len() as u64 > max {
                return bad(format!(
                    "the attachment is too large ({} bytes, limit {max} bytes; \
                     [limits] attachment_max_bytes)",
                    bytes.len()
                ));
            }
            Some(bytes)
        } else {
            None
        };
        let raw = if att_bytes.is_some() {
            String::new()
        } else if matches!(sel, FieldSelector::Totp) && origin != SecretOrigin::Generated {
            match secret::validate_totp_seed(&raw) {
                Ok(n) => n,
                Err(e) => return bad(e.0),
            }
        } else {
            raw
        };
        if att_bytes.is_none()
            && let Err(e) = secret::validate_value(&sel, &raw)
        {
            return bad(e.0);
        }
        let (account, backend) = match self.inbox_backend().await {
            Ok(x) => x,
            Err(r) => return r,
        };
        let _op = self.op_lock.lock().await;
        self.refresh_all_secrets().await;
        let max = self.cfg().inbox.max_open_per_agent;
        if self.secrets.open_count(agent_id) >= max {
            return err(
                ErrorCode::RateLimited,
                format!(
                    "too many open inbox entries ({max}); ask an approver to place or discard some"
                ),
            );
        }
        // --- target ---
        let id = SecretId::new();
        let now = self.clock.now();
        let offset = chrono::Local::now().offset().fix();
        let mut line = SecretLine::new(id, String::new());
        line.created = Some(secret::created_text(now, offset, &agent.display_name));
        line.purpose = Some(purpose.clone()).filter(|p| !p.is_empty());
        line.origin = Some(origin);
        // Path of an imported file (never its content); control characters removed.
        let source_path = match (&source, captured) {
            (Some(SecretSource::File { path }), false) => {
                let p = one_line(path);
                if p.len() > 512 {
                    return bad("source path is too long");
                }
                line.extra.push(("source".to_owned(), p.clone()));
                Some(p)
            }
            _ => None,
        };
        let mut meta = InboxMeta {
            kind: InboxKind::New,
            secret_id: id,
            agent_id: Some(agent_id),
            agent_name: agent.display_name.clone(),
            hints: Default::default(),
            target_item: None,
            target_field: None,
            target_account: None,
            field: sel.to_string(),
            extra: Vec::new(),
        };
        let folder = match Self::ensure_inbox_folder(&backend).await {
            Ok(f) => f,
            Err(e) => return backend_err(&e),
        };
        let (create, grant_prefix, grant_sel, item_name, detail_kind): (
            CreateItem,
            String,
            FieldSelector,
            String,
            String,
        ) = if let Some(spec) = new_spec {
            line.selector = sel.to_string();
            meta.hints = spec.hints.clone();
            (
                CreateItem {
                    name: spec.name.trim().to_owned(),
                    kind: spec.kind,
                    username: spec.username.clone(),
                    uris: spec.uris.clone(),
                    notes: spec.notes.clone(),
                    fields: spec.fields.clone(),
                    secret_selector: sel.clone(),
                    secret_value: SecretString::from(raw),
                    meta: vec![],
                    folder: Some(folder),
                },
                spec.name.trim().to_owned(),
                sel.clone(),
                spec.name.trim().to_owned(),
                "new".into(),
            )
        } else {
            let (item_str, field) = existing.unwrap_or_default();
            let (t_account, t_backend, t_summary) =
                match self.resolve_existing_target(&item_str).await {
                    Ok(x) => x,
                    Err(r) => return r,
                };
            if !t_summary.writable {
                return bad(format!("item \"{}\" is read-only", t_summary.name));
            }
            if self
                .secrets
                .all()
                .iter()
                .any(|e| e.item_id == t_summary.id && e.inbox.is_some())
            {
                return bad("the target must not be an inbox entry");
            }
            let (t_ref, _) = match self.item_ref_of(&t_account, &t_backend, t_summary.id).await {
                Ok(x) => x,
                Err(e) => return backend_err(&e),
            };
            // An attachment is staged as an attachment of the staging note.
            let staged = if sel.is_attachment() {
                sel.clone()
            } else {
                FieldSelector::Custom(STAGED_FIELD.into())
            };
            line.selector = staged.to_string();
            meta.kind = InboxKind::Existing;
            meta.field = staged.to_string();
            meta.target_item = Some(t_ref.to_string());
            meta.target_field = Some(sel.to_string());
            meta.target_account = Some(t_account.to_string());
            let _ = field;
            (
                CreateItem {
                    name: one_line(&format!("{} / {}", t_summary.name, sel)),
                    kind: NewItemKind::SecureNote,
                    username: None,
                    uris: vec![],
                    notes: None,
                    fields: vec![],
                    secret_selector: staged.clone(),
                    secret_value: SecretString::from(raw),
                    meta: vec![],
                    folder: Some(folder),
                },
                t_summary.name.clone(),
                staged,
                one_line(&format!("{} / {}", t_summary.name, sel)),
                format!("existing target=\"{}\"", t_summary.name),
            )
        };
        let mut create = create;
        let mut doc = SecretFieldDoc::default();
        doc.upsert(line.clone());
        create.meta = vec![
            (SECRET_ID_FIELD.into(), doc.render()),
            (INBOX_FIELD.into(), meta.render()),
        ];
        let item_id = match backend.create_item(create).await {
            Ok(i) => i,
            Err(e) => return backend_err(&e),
        };
        if let Some(bytes) = &att_bytes
            && let FieldSelector::Attachment(att_name) = &sel
            && let Err(e) = backend
                .add_attachment(item_id, att_name, bytes.as_slice())
                .await
        {
            // No half-created inbox entry without its attachment.
            let _ = backend.delete_item_permanent(item_id).await;
            return backend_err(&e);
        }
        self.refresh_secrets(&account).await;
        let (item_ref, summary) = match self.item_ref_of(&account, &backend, item_id).await {
            Ok(x) => x,
            Err(e) => return backend_err(&e),
        };
        // --- automatic grant (ADR 0009, 0032) ---
        let mode = self.cfg().inbox.auto_grant;
        let grant: Option<Grant> = if mode == AutoGrant::Off {
            None
        } else {
            let tsel = if detail_kind == "new" {
                sel.clone()
            } else {
                meta.target_field
                    .as_deref()
                    .and_then(|f| f.parse().ok())
                    .unwrap_or_else(|| sel.clone())
            };
            let target_name =
                match auto_target(&grant_prefix, &tsel).or_else(|_| EnvName::new("SECRET")) {
                    Ok(t) => t,
                    Err(e) => return bad(e.to_string()),
                };
            let mapping = match Mapping::new(vec![MappingEntry {
                target: target_name,
                selector: grant_sel,
            }]) {
                Ok(m) => m,
                Err(e) => return bad(e.to_string()),
            };
            let g = Grant {
                id: GrantId::new(),
                agent_id,
                item: ResolvedItem {
                    item_ref,
                    display_name: summary.name.clone(),
                },
                mapping,
                reason: if purpose.is_empty() {
                    "agent-created secret".into()
                } else {
                    purpose.clone()
                },
                granted_at: now,
                granted_by: GRANTED_BY.into(),
                expires_at: None,
                once: false,
                uses: 0,
                last_access_at: None,
                // The bindings the approval dialog would suggest for this caller.
                bindings: crate::broker::suggested_bindings(
                    caller,
                    agent
                        .project
                        .as_deref()
                        .or(agent.bindings.cwd_prefix.as_deref()),
                ),
                status: GrantStatus::Active,
                output_mode: OutputMode::Masked,
                command_pattern: None,
                secret_id: Some(id),
                kind: sesa_core::model::GrantKind::Secret,
                confirm_each_use: false,
                rev: 0,
            };
            if let Err(e) = self.store.put_grant(&g) {
                return internal(&e);
            }
            Some(g)
        };
        let kind = if origin == SecretOrigin::Captured {
            AuditKind::SecretCaptured
        } else {
            AuditKind::SecretCreated
        };
        let mut ev = self.ev(kind);
        ev.agent_id = Some(agent_id);
        ev.grant_id = grant.as_ref().map(|g| g.id);
        ev.item = Some(item_name.clone());
        ev.caller = Some(caller.summary());
        ev.detail = Some(format!(
            "secret_id={id} selector={sel} origin={origin} kind={detail_kind} auto_grant={mode}{}{}",
            spec_text.map(|s| format!(" spec={s}")).unwrap_or_default(),
            source_path
                .map(|p| format!(" source={p}"))
                .unwrap_or_default()
        ));
        self.audit.record(ev);
        if let Some(g) = &grant {
            let _ = self.events.send(Event::GrantChanged {
                grant_id: g.id,
                status: g.status,
            });
        }
        let _ = self.events.send(Event::InboxChanged);
        Response::SecretCreated {
            secret_id: id,
            grant_id: grant.as_ref().map(|g| g.id),
            selector: sel.to_string(),
            item_name,
            status: SecretStatus::Inbox,
            origin,
            hint: grant.is_none().then(|| {
                format!(
                    "no automatic grant ([inbox] auto_grant = off): request access with the \
                     secret id {id}; every use needs an approval"
                )
            }),
        }
    }

    /// Resolves an existing target item (item reference string or `secret:<id>`).
    async fn resolve_existing_target(
        &self,
        item: &str,
    ) -> Result<(AccountId, Arc<dyn VaultBackend>, ItemSummary), Response> {
        let input: ItemRefInput = match secret::parse_secret_ref(item) {
            Some(Ok(sid)) => {
                let Some(e) = self.lookup_secret(sid).await else {
                    return Err(bad("unknown secret"));
                };
                ItemRefInput {
                    instance: None,
                    account: Some(e.account),
                    scope: None,
                    item: ItemKey::Id(e.item_id),
                }
            }
            Some(Err(e)) => return Err(bad(e.0)),
            None => item
                .parse()
                .map_err(|e| bad(format!("invalid item reference: {e}")))?,
        };
        let (account, backend, summary, _) =
            self.resolve_item(input).await.map_err(|r| match r {
                Response::AccessDenied { reason } => err(ErrorCode::Locked, reason),
                r => r,
            })?;
        Ok((account, backend, summary))
    }

    // ----- listing -----

    fn secret_info(&self, e: &SecretEntry, grant: Option<GrantId>) -> SecretInfo {
        let selector = match &e.inbox {
            Some(m) if m.kind == InboxKind::Existing => m
                .target_field
                .clone()
                .unwrap_or_else(|| e.line.selector.clone()),
            _ => e.line.selector.clone(),
        };
        SecretInfo {
            secret_id: e.id,
            selector,
            account: e.account.clone(),
            item_id: e.item_id,
            item_name: e.item_name.clone(),
            status: e.status(),
            origin: e.line.origin,
            purpose: e.line.purpose.clone(),
            created: e.line.created.clone(),
            grant_id: grant,
        }
    }

    fn secret_grant(&self, id: SecretId) -> Option<Grant> {
        self.store
            .all_grants()
            .ok()?
            .into_iter()
            .filter(|g| g.secret_id == Some(id))
            .max_by_key(|g| g.granted_at)
    }

    pub(crate) async fn list_secrets(&self, agent_id: AgentId) -> Response {
        self.refresh_all_secrets().await;
        let grants = self.store.grants_for_agent(agent_id).unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for g in grants {
            let Some(sid) = g.secret_id else { continue };
            if !seen.insert(sid) {
                continue;
            }
            if let Some(e) = self.secrets.get(sid) {
                out.push(self.secret_info(&e, Some(g.id)));
            }
        }
        Response::Secrets { secrets: out }
    }

    /// The automatic grant of a secret (latest live one made by sesa), if any.
    fn auto_grant_of(&self, id: SecretId) -> Option<Grant> {
        self.store
            .all_grants()
            .ok()?
            .into_iter()
            .filter(|g| g.secret_id == Some(id) && g.granted_by == GRANTED_BY)
            .filter(|g| g.status == GrantStatus::Active)
            .max_by_key(|g| g.granted_at)
    }

    pub(crate) async fn inbox_list(&self) -> Response {
        self.refresh_all_secrets().await;
        let setting = {
            let c = self.cfg();
            AutoGrantSetting {
                mode: c.inbox.auto_grant,
                existing_expiry_secs: c.inbox.existing_expiry_secs().unwrap_or(86_400),
            }
        };
        let mut entries = Vec::new();
        let mut all: Vec<SecretEntry> = self
            .secrets
            .all()
            .into_iter()
            .filter(|e| e.inbox.is_some())
            .collect();
        all.sort_by_key(|a| a.id);
        let mut summaries: HashMap<AccountId, Vec<ItemSummary>> = HashMap::new();
        for e in all {
            let Some(m) = e.inbox.clone() else { continue };
            let Some(acc) = self.accounts.get(&e.account) else {
                continue;
            };
            let proposal = if m.kind == InboxKind::New {
                acc.backend
                    .read_proposal(e.item_id)
                    .await
                    .ok()
                    .map(|mut p| {
                        p.hints = m.hints.clone();
                        p
                    })
            } else {
                None
            };
            let target = match (&m.target_item, &m.target_field) {
                (Some(t), Some(f)) => {
                    let name = match t.parse::<ItemRef>() {
                        Ok(r) => match (&r.item, self.accounts.get(&r.account)) {
                            (ItemKey::Id(id), Some(te)) => te
                                .backend
                                .list_items()
                                .await
                                .ok()
                                .and_then(|l| l.into_iter().find(|i| i.id == *id))
                                .map(|i| i.name),
                            _ => None,
                        },
                        Err(_) => None,
                    };
                    Some(format!("{} / {f}", name.unwrap_or_else(|| t.clone())))
                }
                _ => None,
            };
            let auto = self.auto_grant_of(e.id);
            let grant = self.secret_grant(e.id).map(|g| g.id);
            let attachment_size = match e.line.selector.parse::<FieldSelector>() {
                Ok(sel) if sel.is_attachment() => {
                    if !summaries.contains_key(&e.account) {
                        let l = acc.backend.list_items().await.unwrap_or_default();
                        summaries.insert(e.account.clone(), l);
                    }
                    summaries
                        .get(&e.account)
                        .and_then(|l| l.iter().find(|i| i.id == e.item_id))
                        .and_then(|i| i.fields.iter().find(|d| d.selector == sel))
                        .and_then(|d| d.size)
                }
                _ => None,
            };
            entries.push(InboxEntry {
                secret: self.secret_info(&e, grant),
                kind: m.kind,
                agent_id: m.agent_id,
                agent_name: m.agent_name.clone(),
                hints: m.hints.clone(),
                target,
                target_item: m.target_item.clone(),
                target_field: m.target_field.clone(),
                proposal,
                attachment_size,
                auto_grant: auto.map(|g| AutoGrantInfo {
                    grant_id: g.id,
                    status: g.status,
                    expires_at: g.expires_at,
                    confirm_each_use: g.confirm_each_use,
                    output_mode: g.output_mode,
                    bindings_summary: g.bindings.summary(),
                    bindings: g.bindings,
                }),
                auto_grant_setting: Some(setting),
            });
        }
        Response::Inbox { entries }
    }

    pub(crate) async fn placement_options(&self, account: Option<AccountId>) -> Response {
        let mut accounts = Vec::new();
        for (id, e) in self.accounts.all() {
            if account.as_ref().is_some_and(|a| *a != id) {
                continue;
            }
            if e.backend.status().await != BackendStatus::Unlocked {
                if account.is_some() {
                    return err(
                        ErrorCode::Locked,
                        self.locked_text(&id, "account is locked").await,
                    );
                }
                continue;
            }
            let folders = e.backend.list_folders().await.unwrap_or_default();
            let orgs = e.backend.list_orgs().await.unwrap_or_default();
            // All collections of the organizations; read-only ones carry the reason.
            let collections = e.backend.list_collections().await.unwrap_or_default();
            accounts.push(AccountPlacements {
                account: id,
                folders,
                orgs,
                collections,
            });
        }
        Response::Placements { accounts }
    }

    // ----- place -----

    async fn resolve_placement(
        &self,
        backend: &Arc<dyn VaultBackend>,
        p: &Placement,
    ) -> Result<ResolvedPlacement, Response> {
        let mut out = ResolvedPlacement {
            org: None,
            collections: vec![],
            folder: None,
            create_folder: None,
            create_collections: vec![],
            notes: vec![],
        };
        if let Some(o) = p.org.as_deref().filter(|o| !o.trim().is_empty()) {
            let orgs = backend.list_orgs().await.map_err(|e| backend_err(&e))?;
            let Some(org) = find_named(&orgs, o, |x| x.id, |x| &x.name) else {
                return Err(bad(format!("unknown organization \"{o}\"")));
            };
            let cols = backend
                .list_collections()
                .await
                .map_err(|e| backend_err(&e))?;
            let in_org: Vec<_> = cols.into_iter().filter(|c| c.org_id == org.id).collect();
            if p.collections.is_empty() && p.new_collections.is_empty() {
                return Err(bad(format!(
                    "an organization needs at least one collection; collections of \"{}\" you can write to: {}",
                    org.name,
                    writable_names(&in_org)
                )));
            }
            for c in &p.collections {
                let Some(col) = find_named(&in_org, c, |x| x.id, |x| &x.name) else {
                    return Err(bad(format!(
                        "unknown collection \"{c}\" in organization \"{}\"; collections you can write to: {}",
                        org.name,
                        writable_names(&in_org)
                    )));
                };
                if !col.writable {
                    return Err(bad(format!(
                        "collection \"{}\" is not writable ({}); collections you can write to: {}",
                        col.name,
                        col.reason.as_deref().unwrap_or("read-only"),
                        writable_names(&in_org)
                    )));
                }
                if !out.collections.iter().any(|(i, _)| *i == col.id) {
                    out.collections.push((col.id, col.name.clone()));
                }
            }
            for raw in &p.new_collections {
                let name = sesa_core::item_policy::validate_container_name(raw)
                    .map_err(|m| bad(format!("new collection \"{raw}\": {m}")))?;
                // Same name = the same collection: select it instead of creating a duplicate.
                if let Some(col) = in_org
                    .iter()
                    .find(|c| c.name == name)
                    .or_else(|| in_org.iter().find(|c| c.name.eq_ignore_ascii_case(&name)))
                {
                    if !col.writable {
                        return Err(bad(format!(
                            "collection \"{}\" already exists but is not writable ({})",
                            col.name,
                            col.reason.as_deref().unwrap_or("read-only")
                        )));
                    }
                    if !out.collections.iter().any(|(i, _)| *i == col.id) {
                        out.collections.push((col.id, col.name.clone()));
                    }
                    out.notes.push(format!(
                        "collection \"{}\" already exists in \"{}\"; selected it",
                        col.name, org.name
                    ));
                } else if !out.create_collections.contains(&name) {
                    if !org.can_create_collections {
                        return Err(bad(format!(
                            "cannot create the collection \"{name}\" in \"{}\": {}",
                            org.name,
                            org.create_collections_reason
                                .as_deref()
                                .unwrap_or("not allowed for this account")
                        )));
                    }
                    out.create_collections.push(name);
                }
            }
            out.org = Some((org.id, org.name.clone()));
        } else if !p.collections.is_empty() || !p.new_collections.is_empty() {
            return Err(bad("collections need an organization"));
        }
        if let Some(f) = p.folder.as_deref().filter(|f| !f.trim().is_empty()) {
            let folders = backend.list_folders().await.map_err(|e| backend_err(&e))?;
            match find_named(&folders, f, |x| x.id, |x| &x.name) {
                Some(x) => {
                    if p.create_folder {
                        out.notes
                            .push(format!("folder \"{}\" already exists; selected it", x.name));
                    }
                    out.folder = Some(x.clone());
                }
                None if p.create_folder => {
                    let name = sesa_core::item_policy::validate_container_name(f)
                        .map_err(|m| bad(format!("new folder \"{f}\": {m}")))?;
                    out.create_folder = Some(name);
                }
                None => return Err(bad(format!("unknown folder \"{f}\""))),
            }
        }
        Ok(out)
    }

    pub(crate) async fn inbox_place(
        self: &Arc<Self>,
        secret_id: SecretId,
        placement: Placement,
    ) -> Response {
        if let Some(a) = &placement.auto_grant
            && let Err(m) = self.check_adjust(a)
        {
            return bad(m);
        }
        let _op = self.op_lock.lock().await;
        let Some(e) = self.lookup_secret(secret_id).await else {
            return err(ErrorCode::NotFound, "no such secret");
        };
        let Some(meta) = e.inbox.clone() else {
            return err(ErrorCode::Conflict, "the secret is not in the inbox");
        };
        let Some(src) = self.accounts.get(&e.account) else {
            return err(ErrorCode::NotFound, "inbox account is not configured");
        };
        let backend = src.backend.clone();
        if backend.status().await != BackendStatus::Unlocked {
            return err(
                ErrorCode::Locked,
                self.locked_text(&e.account, "inbox account is locked")
                    .await,
            );
        }
        let res = match meta.kind {
            InboxKind::New => self.place_new(&e, &meta, &placement, &backend).await,
            InboxKind::Existing => self.place_existing(&e, &meta, &backend).await,
        };
        let (account, item_id, item_name, detail, notes) = match res {
            Ok(x) => x,
            Err(r) => return r,
        };
        // grants follow the secret
        self.refresh_all_secrets().await;
        if let Some(entry) = self.accounts.get(&account)
            && let Ok((item_ref, summary)) =
                self.item_ref_of(&account, &entry.backend, item_id).await
        {
            let selector = self
                .secrets
                .get(secret_id)
                .map_or_else(|| e.line.selector.clone(), |n| n.line.selector);
            let gids: Vec<GrantId> = self
                .store
                .all_grants()
                .unwrap_or_default()
                .into_iter()
                .filter(|g| g.secret_id == Some(secret_id))
                .map(|g| g.id)
                .collect();
            for g in gids {
                self.repoint_grant(g, &item_ref, &summary.name, &selector);
            }
        }
        // The automatic grant, only after the placement succeeded.
        let plan = plan_grant(placement.auto_grant.as_ref(), self.cfg().inbox.auto_grant);
        let grant_note = self.apply_grant_plan(secret_id, plan, placement.auto_grant.is_some());
        let mut ev = self.ev(AuditKind::SecretPlaced);
        ev.agent_id = meta.agent_id;
        ev.item = Some(item_name.clone());
        ev.detail = Some(format!("secret_id={secret_id} {detail}{grant_note}"));
        self.audit.record(ev);
        let _ = self.events.send(Event::InboxChanged);
        Response::Placed {
            account,
            item_id,
            item_name,
            notes,
        }
    }

    /// Validation of an adjustment before anything is placed.
    fn check_adjust(&self, a: &AutoGrantAdjust) -> Result<(), String> {
        match a.expires_in {
            Some(GrantDuration::Once) => {
                Err("the automatic grant cannot be limited to one use".into())
            }
            Some(d @ GrantDuration::For(_)) if a.keep => self
                .cfg()
                .policy
                .check_duration(d)
                .map_err(|e| e.to_string()),
            _ => Ok(()),
        }
    }

    /// Applies the plan to the automatic grants of the secret (the ones sesa made; grants an
    /// approver created later are not touched). Returns a text for the placement audit event.
    fn apply_grant_plan(&self, secret_id: SecretId, plan: GrantPlan, explicit: bool) -> String {
        if plan == GrantPlan::Leave {
            return String::new();
        }
        let now = self.clock.now();
        let source = if explicit {
            "adjusted at placement"
        } else {
            "until_placed"
        };
        let grants: Vec<Grant> = self
            .store
            .all_grants()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| {
                g.secret_id == Some(secret_id)
                    && g.granted_by == GRANTED_BY
                    && g.status == GrantStatus::Active
            })
            .collect();
        let mut n = 0;
        for mut g in grants {
            match plan {
                GrantPlan::Leave => {}
                GrantPlan::Revoke => {
                    if self.revoke_grant(g.id, source) {
                        n += 1;
                    }
                }
                GrantPlan::Keep {
                    expires_in,
                    confirm_each_use,
                } => {
                    let mut changed = Vec::new();
                    let before = (g.expires_at, g.once);
                    match expires_in {
                        Some(GrantDuration::For(secs)) => {
                            g.expires_at = Some(
                                now + chrono::Duration::seconds(
                                    i64::try_from(secs).unwrap_or(i64::MAX / 1000),
                                ),
                            );
                            g.once = false;
                            changed.push("expires");
                        }
                        Some(GrantDuration::Unlimited) => {
                            g.expires_at = None;
                            g.once = false;
                            changed.push("expires");
                        }
                        Some(GrantDuration::Once) | None => {}
                    }
                    if g.confirm_each_use != confirm_each_use {
                        g.confirm_each_use = confirm_each_use;
                        changed.push("confirm_each_use");
                    }
                    // An approver-level change: a new generation (ADR 0039).
                    g.rev += 1;
                    if self.store.put_grant(&g).is_err() {
                        continue;
                    }
                    // Queued on every generation bump here (simpler than comparing the fields;
                    // `update_grant` queues only narrowing changes, an extra entry is harmless).
                    self.queue_revocation(&g, before.0);
                    let mut ev = self.ev(AuditKind::GrantUpdated);
                    ev.agent_id = Some(g.agent_id);
                    ev.grant_id = Some(g.id);
                    ev.item = Some(g.item.display_name.clone());
                    ev.detail = Some(format!(
                        "adjusted at placement changed={}",
                        changed.join(",")
                    ));
                    self.audit.record(ev);
                    let _ = self.events.send(Event::GrantChanged {
                        grant_id: g.id,
                        status: g.status,
                    });
                    n += 1;
                }
            }
        }
        if n == 0 {
            return String::new();
        }
        match plan {
            GrantPlan::Revoke => " agent grant revoked".to_owned(),
            _ => " agent grant kept".to_owned(),
        }
    }

    async fn place_new(
        &self,
        e: &SecretEntry,
        meta: &InboxMeta,
        p: &Placement,
        backend: &Arc<dyn VaultBackend>,
    ) -> Result<PlaceOutcome, Response> {
        let target_account = p.account.clone().unwrap_or_else(|| e.account.clone());
        let proposal = backend
            .read_proposal(e.item_id)
            .await
            .map_err(|er| backend_err(&er))?;
        let merged = apply_edits(proposal.clone(), &p.edits);
        merged.validate().map_err(|er| bad(er.0))?;
        let tgt = if target_account == e.account {
            backend.clone()
        } else {
            let Some(t) = self.accounts.get(&target_account) else {
                return Err(bad(format!("unknown account `{target_account}`")));
            };
            if t.backend.status().await != BackendStatus::Unlocked {
                return Err(err(
                    ErrorCode::Locked,
                    self.locked_text(
                        &target_account,
                        format!("account `{target_account}` is locked"),
                    )
                    .await,
                ));
            }
            t.backend
        };
        let rp = self.resolve_placement(&tgt, p).await?;
        let mut notes = rp.notes.clone();
        let folder_id = match (&rp.folder, &rp.create_folder) {
            (Some(f), _) => Some(f.id),
            (None, Some(name)) => {
                let f = tgt
                    .create_folder(name)
                    .await
                    .map_err(|er| backend_err(&er))?;
                let mut ev = self.ev(AuditKind::FolderCreated);
                ev.detail = Some(format!("account={target_account} name={name}"));
                self.audit.record(ev);
                notes.push(format!("created folder \"{name}\""));
                Some(f.id)
            }
            (None, None) => None,
        };
        let mut rp = rp;
        if let Some((org_id, org_name)) = rp.org.clone() {
            for name in std::mem::take(&mut rp.create_collections) {
                let c = tgt
                    .create_collection(org_id, &name)
                    .await
                    .map_err(|er| backend_err(&er))?;
                let mut ev = self.ev(AuditKind::CollectionCreated);
                ev.detail = Some(format!(
                    "account={target_account} org={org_name} name={name}"
                ));
                self.audit.record(ev);
                notes.push(format!("created collection \"{name}\" in \"{org_name}\""));
                rp.collections.push((c.id, c.name));
            }
        }
        let policy_meta =
            (p.confirm == Some(sesa_core::item_policy::ConfirmMode::Always)).then(|| {
                (
                    sesa_core::item_policy::POLICY_FIELD.to_owned(),
                    sesa_core::item_policy::ItemPolicy {
                        confirm: sesa_core::item_policy::ConfirmMode::Always,
                        extra: vec![],
                    }
                    .render(),
                )
            });
        let detail = format!(
            "account={target_account} org={} collections={} folder={}",
            rp.org.as_ref().map_or("-", |o| o.1.as_str()),
            if rp.collections.is_empty() {
                "-".to_owned()
            } else {
                rp.collections
                    .iter()
                    .map(|c| c.1.as_str())
                    .collect::<Vec<_>>()
                    .join("|")
            },
            rp.folder
                .as_ref()
                .map(|f| f.name.clone())
                .or(rp.create_folder.clone())
                .unwrap_or_else(|| "-".into()),
        );
        let mv = MoveItem {
            org: rp.org.as_ref().map(|o| o.0),
            collections: rp.collections.iter().map(|c| c.0).collect(),
            folder: Some(folder_id),
        };
        if target_account == e.account {
            if !edits_empty(&p.edits) {
                backend
                    .update_item(
                        e.item_id,
                        UpdateItem {
                            name: p.edits.name.clone(),
                            username: p.edits.username.clone(),
                            notes: p.edits.notes.clone(),
                            uris: p.edits.uris.clone(),
                            set_fields: p.edits.set_fields.clone(),
                        },
                    )
                    .await
                    .map_err(|er| backend_err(&er))?;
            }
            backend
                .move_item(e.item_id, mv)
                .await
                .map_err(|er| backend_err(&er))?;
            backend
                .set_meta_field(e.item_id, INBOX_FIELD, None)
                .await
                .map_err(|er| backend_err(&er))?;
            if let Some((n, v)) = &policy_meta {
                backend
                    .set_meta_field(e.item_id, n, Some(v))
                    .await
                    .map_err(|er| backend_err(&er))?;
            }
            return Ok((e.account.clone(), e.item_id, merged.name, detail, notes));
        }
        // other account: create there, then delete the inbox cipher
        let sel: FieldSelector = e
            .line
            .selector
            .parse()
            .map_err(|_| bad("secret has an unreadable field selector"))?;
        let max = self.cfg().limits.attachment_max_bytes;
        let (value, att) = if sel.is_attachment() {
            let b = backend
                .read_attachment(e.item_id, &sel, max)
                .await
                .map_err(|er| backend_err(&er))?;
            (SecretString::from(String::new()), Some(b))
        } else {
            let v = backend
                .read_fields(e.item_id, std::slice::from_ref(&sel))
                .await
                .map_err(|er| backend_err(&er))?
                .into_iter()
                .next()
                .map(|(_, v)| v)
                .ok_or_else(|| err(ErrorCode::Internal, "staged value missing"))?;
            (v, None)
        };
        let mut doc = SecretFieldDoc::default();
        doc.upsert(e.line.clone());
        let att_sel = sel.clone();
        let new_id = tgt
            .create_item(CreateItem {
                name: merged.name.trim().to_owned(),
                kind: merged.kind,
                username: merged.username.clone(),
                uris: merged.uris.clone(),
                notes: merged.notes.clone(),
                fields: merged.fields.clone(),
                secret_selector: sel,
                secret_value: value,
                meta: [(SECRET_ID_FIELD.into(), doc.render())]
                    .into_iter()
                    .chain(policy_meta.clone())
                    .collect(),
                folder: if mv.org.is_none() { folder_id } else { None },
            })
            .await
            .map_err(|er| backend_err(&er))?;
        if let (Some(b), FieldSelector::Attachment(n)) = (&att, &att_sel)
            && let Err(er) = tgt.add_attachment(new_id, n, b.as_slice()).await
        {
            let _ = tgt.delete_item_permanent(new_id).await;
            return Err(backend_err(&er));
        }
        if mv.org.is_some() || folder_id.is_some() {
            tgt.move_item(new_id, mv)
                .await
                .map_err(|er| backend_err(&er))?;
        }
        // grants first, so the deletion event does not revoke them
        self.refresh_secrets(&target_account).await;
        if let Some(te) = self.accounts.get(&target_account)
            && let Ok((r, s)) = self.item_ref_of(&target_account, &te.backend, new_id).await
        {
            for g in self
                .store
                .all_grants()
                .unwrap_or_default()
                .into_iter()
                .filter(|g| g.secret_id == Some(e.id))
            {
                self.repoint_grant(g.id, &r, &s.name, &e.line.selector);
            }
        }
        let _ = meta;
        backend
            .delete_item_permanent(e.item_id)
            .await
            .map_err(|er| backend_err(&er))?;
        self.refresh_secrets(&e.account).await;
        Ok((target_account, new_id, merged.name, detail, notes))
    }

    async fn place_existing(
        &self,
        e: &SecretEntry,
        meta: &InboxMeta,
        backend: &Arc<dyn VaultBackend>,
    ) -> Result<PlaceOutcome, Response> {
        let (Some(t_item), Some(t_field)) = (&meta.target_item, &meta.target_field) else {
            return Err(err(ErrorCode::Internal, "inbox entry has no target"));
        };
        let t_ref: ItemRef = t_item
            .parse()
            .map_err(|_| err(ErrorCode::Internal, "inbox entry has an unreadable target"))?;
        let ItemKey::Id(t_id) = t_ref.item else {
            return Err(err(
                ErrorCode::Internal,
                "inbox entry has an unreadable target",
            ));
        };
        let sel: FieldSelector = t_field
            .parse()
            .map_err(|_| err(ErrorCode::Internal, "inbox entry has an unreadable field"))?;
        let Some(te) = self.accounts.get(&t_ref.account) else {
            return Err(bad(format!(
                "target account `{}` is not configured",
                t_ref.account
            )));
        };
        let tb = te.backend;
        if tb.status().await != BackendStatus::Unlocked {
            return Err(err(
                ErrorCode::Locked,
                self.locked_text(
                    &t_ref.account,
                    format!("account `{}` is locked", t_ref.account),
                )
                .await,
            ));
        }
        let (target_ref, summary) =
            self.item_ref_of(&t_ref.account, &tb, t_id)
                .await
                .map_err(|er| match er {
                    BackendError::NotFound => bad("the target item no longer exists"),
                    o => backend_err(&o),
                })?;
        if !summary.writable {
            return Err(bad(format!("item \"{}\" is read-only", summary.name)));
        }
        let staged: FieldSelector = e
            .line
            .selector
            .parse()
            .map_err(|_| bad("secret has an unreadable field selector"))?;
        let max = self.cfg().limits.attachment_max_bytes;
        let value = if staged.is_attachment() {
            None
        } else {
            Some(
                backend
                    .read_fields(e.item_id, std::slice::from_ref(&staged))
                    .await
                    .map_err(|er| backend_err(&er))?
                    .into_iter()
                    .next()
                    .map(|(_, v)| v)
                    .ok_or_else(|| err(ErrorCode::Internal, "staged value missing"))?,
            )
        };
        let att = if staged.is_attachment() {
            Some(
                backend
                    .read_attachment(e.item_id, &staged, max)
                    .await
                    .map_err(|er| backend_err(&er))?,
            )
        } else {
            None
        };
        // existing secret lines of the target
        let mut doc = SecretFieldDoc::default();
        for it in tb.meta_items().await.unwrap_or_default() {
            if it.id == t_id {
                doc = SecretFieldDoc::parse(it.secret_ids.as_deref().unwrap_or(""));
            }
        }
        if doc.unsupported {
            return Err(bad(
                "the target item's sesa_secret_id field has an unknown format version; \
                 not modified",
            ));
        }
        match (value, &att, &sel) {
            (Some(v), _, _) => tb
                .write_secret_field(t_id, &sel, v)
                .await
                .map_err(|er| backend_err(&er))?,
            (None, Some(b), FieldSelector::Attachment(n)) => tb
                .add_attachment(t_id, n, b.as_slice())
                .await
                .map_err(|er| backend_err(&er))?,
            _ => return Err(err(ErrorCode::Internal, "staged value missing")),
        }
        let mut line = e.line.clone();
        line.selector = sel.to_string();
        doc.upsert(line);
        tb.set_meta_field(t_id, SECRET_ID_FIELD, Some(&doc.render()))
            .await
            .map_err(|er| backend_err(&er))?;
        // grants follow before the inbox cipher disappears
        self.refresh_secrets(&t_ref.account).await;
        for g in self
            .store
            .all_grants()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.secret_id == Some(e.id))
        {
            self.repoint_grant(g.id, &target_ref, &summary.name, &sel.to_string());
        }
        backend
            .delete_item_permanent(e.item_id)
            .await
            .map_err(|er| backend_err(&er))?;
        self.refresh_secrets(&e.account).await;
        Ok((
            t_ref.account.clone(),
            t_id,
            summary.name.clone(),
            format!(
                "account={} field={sel} into=\"{}\"",
                t_ref.account, summary.name
            ),
            Vec::new(),
        ))
    }

    /// `SetItemPolicy`: stores or removes the item policy `sesa_policy` (I1). Unknown lines of
    /// an existing field are preserved; an unreadable (newer) format version is not touched.
    pub(crate) async fn set_item_policy(
        &self,
        item: String,
        confirm: sesa_core::item_policy::ConfirmMode,
    ) -> Response {
        let input: ItemRefInput = match item.parse() {
            Ok(i) => i,
            Err(e) => return bad(format!("invalid item reference: {e}")),
        };
        let (account, backend, summary, _resolved) = match self.resolve_item(input).await {
            Ok(r) => r,
            Err(Response::AccessDenied { reason }) => return err(ErrorCode::Locked, reason),
            Err(r) => return r,
        };
        let _op = self.op_lock.lock().await;
        let raw = match backend.item_policy(summary.id).await {
            Ok(r) => r,
            Err(e) => return backend_err(&e),
        };
        let mut policy = match raw.as_deref() {
            None => sesa_core::item_policy::ItemPolicy::default(),
            Some(t) => match sesa_core::item_policy::ItemPolicy::parse(t) {
                Some(p) => p,
                None => {
                    return err(
                        ErrorCode::Conflict,
                        "the sesa_policy field has an unknown format version; not changed",
                    );
                }
            },
        };
        policy.confirm = confirm;
        let value = (!policy.is_default()).then(|| policy.render());
        if value.as_deref() != raw.as_deref()
            && let Err(e) = backend
                .set_meta_field(
                    summary.id,
                    sesa_core::item_policy::POLICY_FIELD,
                    value.as_deref(),
                )
                .await
        {
            return backend_err(&e);
        }
        let mut ev = self.ev(AuditKind::ItemPolicyChanged);
        ev.item = Some(summary.name.clone());
        ev.detail = Some(format!("account={account} confirm={confirm}"));
        self.audit.record(ev);
        Response::ItemPolicy {
            account,
            item_id: summary.id,
            item_name: summary.name,
            confirm,
        }
    }

    // ----- discard -----

    pub(crate) async fn inbox_discard(self: &Arc<Self>, secret_id: SecretId) -> Response {
        let _op = self.op_lock.lock().await;
        let Some(e) = self.lookup_secret(secret_id).await else {
            return err(ErrorCode::NotFound, "no such secret");
        };
        let Some(meta) = e.inbox.clone() else {
            return err(ErrorCode::Conflict, "the secret is not in the inbox");
        };
        let Some(acc) = self.accounts.get(&e.account) else {
            return err(ErrorCode::NotFound, "inbox account is not configured");
        };
        if acc.backend.status().await != BackendStatus::Unlocked {
            return err(
                ErrorCode::Locked,
                self.locked_text(&e.account, "inbox account is locked")
                    .await,
            );
        }
        for g in self.store.all_grants().unwrap_or_default() {
            if g.secret_id == Some(secret_id) {
                self.revoke_grant(g.id, "discarded");
            }
        }
        if let Err(er) = acc.backend.delete_item_permanent(e.item_id).await {
            return backend_err(&er);
        }
        self.secrets.remove(secret_id);
        self.refresh_secrets(&e.account).await;
        let mut ev = self.ev(AuditKind::SecretDiscarded);
        ev.agent_id = meta.agent_id;
        ev.item = Some(e.item_name.clone());
        ev.detail = Some(format!("secret_id={secret_id} account={}", e.account));
        self.audit.record(ev);
        let _ = self.events.send(Event::InboxChanged);
        Response::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adj(keep: bool, expires: Option<GrantDuration>, confirm: bool) -> AutoGrantAdjust {
        AutoGrantAdjust {
            keep,
            expires_in: expires,
            confirm_each_use: confirm,
        }
    }

    #[test]
    fn plan_without_decision_follows_the_setting() {
        assert_eq!(plan_grant(None, AutoGrant::Unlimited), GrantPlan::Leave);
        assert_eq!(plan_grant(None, AutoGrant::Off), GrantPlan::Leave);
        assert_eq!(plan_grant(None, AutoGrant::UntilPlaced), GrantPlan::Revoke);
    }

    #[test]
    fn an_explicit_decision_wins_over_the_setting() {
        for mode in [AutoGrant::Unlimited, AutoGrant::UntilPlaced, AutoGrant::Off] {
            assert_eq!(
                plan_grant(Some(&adj(false, None, false)), mode),
                GrantPlan::Revoke
            );
            assert_eq!(
                plan_grant(Some(&adj(true, Some(GrantDuration::For(3600)), true)), mode),
                GrantPlan::Keep {
                    expires_in: Some(GrantDuration::For(3600)),
                    confirm_each_use: true
                }
            );
        }
    }
}

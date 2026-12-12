//! In-memory mock backend for tests (feature `mock`). Uses dummy data only.

use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use chrono::Utc;
use secrecy::{ExposeSecret, SecretString};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemKey, ItemRef, VaultScope};
use sesa_core::selector::FieldSelector;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    BackendError, BackendEvent, BackendStatus, Capabilities, FieldDescriptor,
    FieldUnavailableReason, ItemKind, ItemSummary, LoginInteractor, Result, VaultBackend,
};

/// A custom field of a mock item.
#[derive(Debug, Clone)]
pub struct MockCustomField {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

/// A stored item with values. `Debug` is intentionally not derived.
#[derive(Clone)]
pub struct MockItem {
    pub id: Uuid,
    pub name: String,
    pub scope: VaultScope,
    pub kind: ItemKind,
    /// Standard fields (username, password, totp, notes, uris, ssh, card).
    pub values: Vec<(FieldSelector, String)>,
    pub custom: Vec<MockCustomField>,
    pub writable: bool,
    pub reprompt: bool,
}

impl MockItem {
    pub fn login(name: &str, username: &str, password: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            scope: VaultScope::Personal,
            kind: ItemKind::Login,
            values: vec![
                (FieldSelector::Username, username.to_owned()),
                (FieldSelector::Password, password.to_owned()),
            ],
            custom: Vec::new(),
            writable: true,
            reprompt: false,
        }
    }
    pub fn in_scope(mut self, scope: VaultScope) -> Self {
        self.scope = scope;
        self
    }
    pub fn with_value(mut self, sel: FieldSelector, v: &str) -> Self {
        self.values.push((sel, v.to_owned()));
        self
    }
    pub fn with_custom(mut self, name: &str, value: &str, hidden: bool) -> Self {
        self.custom.push(MockCustomField {
            name: name.to_owned(),
            value: value.to_owned(),
            hidden,
        });
        self
    }
    pub fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }
}

/// Recorded backend call (values are never recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Login,
    Lock,
    Sync,
    ListItems,
    Resolve(String),
    ReadFields(Uuid, Vec<FieldSelector>),
    AgentFields(Uuid),
    Upsert(Uuid, String),
    Remove(Uuid, String),
}

struct State {
    status: BackendStatus,
    master_password: String,
    totp: Option<String>,
    sso: bool,
    items: Vec<(MockItem, chrono::DateTime<Utc>)>,
    calls: Vec<Call>,
    fail_next: Option<BackendError>,
    stale_agent_fields: Vec<(Uuid, Vec<(String, String)>)>,
}

pub struct MockBackend {
    account: AccountId,
    state: Mutex<State>,
    tx: broadcast::Sender<BackendEvent>,
}

fn secret_selector(s: &FieldSelector) -> bool {
    matches!(
        s,
        FieldSelector::Password
            | FieldSelector::Totp
            | FieldSelector::SshPrivateKey
            | FieldSelector::CardNumber
            | FieldSelector::CardCode
    )
}

fn summarize(item: &MockItem, revision: chrono::DateTime<Utc>) -> ItemSummary {
    let mut fields: Vec<FieldDescriptor> = item
        .values
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(s, _)| FieldDescriptor {
            selector: s.clone(),
            label: s.to_string(),
            secret: secret_selector(s),
        })
        .collect();
    fields.extend(
        item.custom
            .iter()
            .filter(|c| !FieldSelector::is_agent_field(&c.name) && !c.value.is_empty())
            .map(|c| FieldDescriptor {
                selector: FieldSelector::Custom(c.name.clone()),
                label: c.name.clone(),
                secret: c.hidden,
            }),
    );
    ItemSummary {
        id: item.id,
        name: item.name.clone(),
        scope: item.scope.clone(),
        kind: item.kind,
        fields,
        reprompt: item.reprompt,
        writable: item.writable,
        revision,
    }
}

fn scope_matches(want: &VaultScope, have: &VaultScope) -> bool {
    match (want, have) {
        (VaultScope::Personal, VaultScope::Personal) => true,
        (
            VaultScope::Org {
                org: a,
                collection: None,
            },
            VaultScope::Org { org: b, .. },
        ) => a == b,
        (
            VaultScope::Org {
                org: a,
                collection: Some(c),
            },
            VaultScope::Org {
                org: b,
                collection: Some(d),
            },
        ) => a == b && c == d,
        _ => false,
    }
}

impl MockBackend {
    /// New logged-out mock with master password `mock-master-password`.
    pub fn new(account: impl Into<AccountId>) -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            account: account.into(),
            state: Mutex::new(State {
                status: BackendStatus::LoggedOut,
                master_password: "mock-master-password".to_owned(),
                totp: None,
                sso: false,
                items: Vec::new(),
                calls: Vec::new(),
                fail_next: None,
                stale_agent_fields: Vec::new(),
            }),
            tx,
        }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn with_master_password(self, p: &str) -> Self {
        self.st().master_password = p.to_owned();
        self
    }
    /// Requires this TOTP code at login.
    pub fn with_totp(self, code: &str) -> Self {
        self.st().totp = Some(code.to_owned());
        self
    }
    /// Simulates an SSO instance: login opens the browser first.
    pub fn with_sso(self) -> Self {
        self.st().sso = true;
        self
    }
    pub fn with_item(self, item: MockItem) -> Self {
        self.add_item(item);
        self
    }
    pub fn add_item(&self, item: MockItem) {
        self.st().items.push((item, Utc::now()));
    }
    /// Skips login (state `Unlocked`).
    pub fn unlocked(self) -> Self {
        self.st().status = BackendStatus::Unlocked;
        self
    }

    /// The next fallible backend call fails with `e`.
    pub fn fail_next(&self, e: BackendError) {
        self.st().fail_next = Some(e);
    }
    pub fn calls(&self) -> Vec<Call> {
        self.st().calls.clone()
    }
    pub fn clear_calls(&self) {
        self.st().calls.clear();
    }
    pub fn set_writable(&self, id: Uuid, writable: bool) {
        if let Some((i, _)) = self.st().items.iter_mut().find(|(i, _)| i.id == id) {
            i.writable = writable;
        }
    }

    /// Simulates a stale cache: `agent_fields` of the item answers with `snapshot` until the
    /// next `sync` (which refetches the real state).
    pub fn set_stale_agent_fields(&self, id: Uuid, snapshot: Vec<(String, String)>) {
        let mut s = self.st();
        s.stale_agent_fields.retain(|(i, _)| *i != id);
        s.stale_agent_fields.push((id, snapshot));
    }

    /// Simulates a change made in Vaultwarden by someone else: sets (or with `None` removes)
    /// a custom field and emits `ItemChanged`.
    pub fn external_set_field(&self, id: Uuid, name: &str, value: Option<&str>) {
        {
            let mut s = self.st();
            if let Some((i, rev)) = s.items.iter_mut().find(|(i, _)| i.id == id) {
                i.custom.retain(|c| c.name != name);
                if let Some(v) = value {
                    i.custom.push(MockCustomField {
                        name: name.to_owned(),
                        value: v.to_owned(),
                        hidden: false,
                    });
                }
                *rev = Utc::now();
            }
        }
        self.emit(BackendEvent::ItemChanged(id));
    }

    pub fn emit(&self, e: BackendEvent) {
        let _ = self.tx.send(e); // no subscribers is fine
    }

    /// Records the call, applies `fail_next` and checks the unlocked state.
    fn begin(&self, call: Call) -> Result<MutexGuard<'_, State>> {
        let mut s = self.st();
        s.calls.push(call);
        if let Some(e) = s.fail_next.take() {
            return Err(e);
        }
        if s.status != BackendStatus::Unlocked {
            return Err(BackendError::NotUnlocked);
        }
        Ok(s)
    }
}

#[async_trait]
impl VaultBackend for MockBackend {
    fn account(&self) -> &AccountId {
        &self.account
    }

    fn capabilities(&self) -> Capabilities {
        let s = self.st();
        Capabilities {
            sso: s.sso,
            password: true,
            api_key: false,
            totp_2fa: s.totp.is_some(),
            write_fields: true,
            watch: true,
        }
    }

    async fn status(&self) -> BackendStatus {
        self.st().status
    }

    async fn login_and_unlock(&self, ui: &dyn LoginInteractor) -> Result<()> {
        let (sso, master, totp) = {
            let mut s = self.st();
            s.calls.push(Call::Login);
            if let Some(e) = s.fail_next.take() {
                return Err(e);
            }
            (s.sso, s.master_password.clone(), s.totp.clone())
        };
        if sso {
            ui.open_browser("https://mock.invalid/sso").await?;
        }
        let pw: SecretString = ui.master_password(&self.account).await?;
        if pw.expose_secret() != master {
            return Err(BackendError::Auth("invalid master password".into()));
        }
        if let Some(expected) = totp {
            let code = ui.totp_code(&self.account).await?;
            if code != expected {
                return Err(BackendError::Auth("invalid two-factor code".into()));
            }
        }
        self.st().status = BackendStatus::Unlocked;
        Ok(())
    }

    async fn lock(&self) -> Result<()> {
        {
            let mut s = self.st();
            s.calls.push(Call::Lock);
            if let Some(e) = s.fail_next.take() {
                return Err(e);
            }
            if s.status == BackendStatus::Unlocked {
                s.status = BackendStatus::Locked;
            }
        }
        self.emit(BackendEvent::Locked);
        Ok(())
    }

    async fn sync(&self) -> Result<()> {
        let mut s = self.begin(Call::Sync)?;
        // A sync refetches the server state: stale cached answers are gone.
        s.stale_agent_fields.clear();
        Ok(())
    }

    async fn list_items(&self) -> Result<Vec<ItemSummary>> {
        let s = self.begin(Call::ListItems)?;
        Ok(s.items.iter().map(|(i, rev)| summarize(i, *rev)).collect())
    }

    async fn resolve(&self, r: &ItemRef) -> Result<ItemSummary> {
        let s = self.begin(Call::Resolve(r.to_string()))?;
        if r.account != self.account {
            return Err(BackendError::NotFound);
        }
        let mut hits: Vec<ItemSummary> = s
            .items
            .iter()
            .filter(|(i, _)| scope_matches(&r.scope, &i.scope))
            .filter(|(i, _)| match &r.item {
                ItemKey::Id(id) => i.id == *id,
                ItemKey::Name(n) => &i.name == n,
            })
            .map(|(i, rev)| summarize(i, *rev))
            .collect();
        match hits.len() {
            0 => Err(BackendError::NotFound),
            1 => Ok(hits.remove(0)),
            _ => Err(BackendError::Ambiguous(hits)),
        }
    }

    async fn read_fields(
        &self,
        item_id: Uuid,
        sel: &[FieldSelector],
    ) -> Result<Vec<(FieldSelector, SecretString)>> {
        let s = self.begin(Call::ReadFields(item_id, sel.to_vec()))?;
        if sel.iter().any(FieldSelector::touches_agent_field) {
            return Err(BackendError::Forbidden);
        }
        let (item, _) = s
            .items
            .iter()
            .find(|(i, _)| i.id == item_id)
            .ok_or(BackendError::NotFound)?;
        let lookup = |w: &FieldSelector| -> Option<String> {
            match w {
                FieldSelector::Custom(n) => item
                    .custom
                    .iter()
                    .find(|c| &c.name == n)
                    .map(|c| c.value.clone()),
                other => item
                    .values
                    .iter()
                    .find(|(k, _)| k == other)
                    .map(|(_, v)| v.clone()),
            }
        };
        let mut out = Vec::new();
        for w in sel {
            if *w == FieldSelector::All {
                let all = item
                    .values
                    .iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .chain(
                        item.custom
                            .iter()
                            .filter(|c| {
                                !FieldSelector::is_agent_field(&c.name) && !c.value.is_empty()
                            })
                            .map(|c| (FieldSelector::Custom(c.name.clone()), c.value.clone())),
                    );
                out.extend(all.map(|(k, v)| (k, SecretString::from(v))));
            } else {
                let reason = match lookup(w) {
                    Some(v) if !v.is_empty() => {
                        out.push((w.clone(), SecretString::from(v)));
                        continue;
                    }
                    Some(_) => FieldUnavailableReason::Empty,
                    None => FieldUnavailableReason::Missing,
                };
                return Err(BackendError::FieldUnavailable {
                    field: w.to_string(),
                    reason,
                });
            }
        }
        Ok(out)
    }

    async fn agent_fields(&self, item_id: Uuid) -> Result<Vec<(String, String)>> {
        let s = self.begin(Call::AgentFields(item_id))?;
        if let Some((_, snap)) = s.stale_agent_fields.iter().find(|(i, _)| *i == item_id) {
            return Ok(snap.clone());
        }
        let (item, _) = s
            .items
            .iter()
            .find(|(i, _)| i.id == item_id)
            .ok_or(BackendError::NotFound)?;
        Ok(item
            .custom
            .iter()
            .filter(|c| FieldSelector::is_agent_field(&c.name))
            .map(|c| (c.name.clone(), c.value.clone()))
            .collect())
    }

    async fn upsert_text_field(&self, item_id: Uuid, name: &str, value: &str) -> Result<()> {
        {
            let mut s = self.begin(Call::Upsert(item_id, name.to_owned()))?;
            if !FieldSelector::is_agent_field(name) {
                return Err(BackendError::Forbidden);
            }
            let (item, rev) = s
                .items
                .iter_mut()
                .find(|(i, _)| i.id == item_id)
                .ok_or(BackendError::NotFound)?;
            if !item.writable {
                return Err(BackendError::Forbidden);
            }
            match item.custom.iter_mut().find(|c| c.name == name) {
                Some(c) => c.value = value.to_owned(),
                None => item.custom.push(MockCustomField {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    hidden: false,
                }),
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    async fn remove_field(&self, item_id: Uuid, name: &str) -> Result<()> {
        {
            let mut s = self.begin(Call::Remove(item_id, name.to_owned()))?;
            if !FieldSelector::is_agent_field(name) {
                return Err(BackendError::Forbidden);
            }
            let (item, rev) = s
                .items
                .iter_mut()
                .find(|(i, _)| i.id == item_id)
                .ok_or(BackendError::NotFound)?;
            if !item.writable {
                return Err(BackendError::Forbidden);
            }
            let before = item.custom.len();
            item.custom.retain(|c| c.name != name);
            if item.custom.len() == before {
                return Err(BackendError::NotFound);
            }
            *rev = Utc::now();
        }
        self.emit(BackendEvent::ItemChanged(item_id));
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<BackendEvent> {
        self.tx.subscribe()
    }
}

/// Scripted interactor for tests.
pub struct ScriptedInteractor {
    pub master_password: String,
    pub totp: String,
    pub browser_opened: Mutex<Vec<String>>,
}

impl ScriptedInteractor {
    pub fn new(master_password: &str, totp: &str) -> Self {
        Self {
            master_password: master_password.to_owned(),
            totp: totp.to_owned(),
            browser_opened: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl LoginInteractor for ScriptedInteractor {
    async fn master_password(&self, _: &AccountId) -> Result<SecretString> {
        Ok(SecretString::from(self.master_password.clone()))
    }
    async fn totp_code(&self, _: &AccountId) -> Result<String> {
        Ok(self.totp.clone())
    }
    async fn open_browser(&self, url: &str) -> Result<()> {
        self.browser_opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(url.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(item: ItemKey, scope: VaultScope) -> ItemRef {
        ItemRef {
            instance: "i".into(),
            account: "acc".into(),
            scope,
            item,
        }
    }
    fn name(n: &str) -> ItemKey {
        ItemKey::Name(n.into())
    }

    fn backend() -> (MockBackend, Uuid) {
        let item = MockItem::login("db", "root", "s3cret")
            .with_custom("api_key", "k1", true)
            .with_custom("agent_x_1", "grant: g", false);
        let id = item.id;
        (
            MockBackend::new("acc")
                .with_item(item)
                .with_item(MockItem::login("ro", "u", "p").read_only()),
            id,
        )
    }

    #[tokio::test]
    async fn login_flow_and_lock() {
        let (b, _) = backend();
        assert_eq!(b.status().await, BackendStatus::LoggedOut);
        assert!(matches!(
            b.list_items().await,
            Err(BackendError::NotUnlocked)
        ));
        let bad = ScriptedInteractor::new("wrong", "");
        assert!(matches!(
            b.login_and_unlock(&bad).await,
            Err(BackendError::Auth(_))
        ));
        let ok = ScriptedInteractor::new("mock-master-password", "");
        b.login_and_unlock(&ok).await.unwrap();
        assert_eq!(b.status().await, BackendStatus::Unlocked);
        let mut rx = b.subscribe();
        b.lock().await.unwrap();
        assert_eq!(b.status().await, BackendStatus::Locked);
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::Locked);
        assert!(matches!(b.sync().await, Err(BackendError::NotUnlocked)));
    }

    #[tokio::test]
    async fn totp_and_sso() {
        let b = MockBackend::new("acc").with_totp("123456").with_sso();
        assert!(b.capabilities().sso && b.capabilities().totp_2fa);
        let wrong = ScriptedInteractor::new("mock-master-password", "000000");
        assert!(matches!(
            b.login_and_unlock(&wrong).await,
            Err(BackendError::Auth(_))
        ));
        let ok = ScriptedInteractor::new("mock-master-password", "123456");
        b.login_and_unlock(&ok).await.unwrap();
        assert_eq!(ok.browser_opened.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_hides_agent_fields_and_values() {
        let (b, id) = backend();
        let b = b.unlocked();
        let items = b.list_items().await.unwrap();
        let db = items.iter().find(|i| i.id == id).unwrap();
        let labels: Vec<_> = db.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["username", "password", "api_key"]);
        assert!(
            db.fields
                .iter()
                .find(|f| f.label == "api_key")
                .unwrap()
                .secret
        );
        assert!(!format!("{db:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn read_fields_refuses_agent_fields() {
        let (b, id) = backend();
        let b = b.unlocked();
        let got = b.read_fields(id, &[FieldSelector::Password]).await.unwrap();
        assert_eq!(got[0].1.expose_secret(), "s3cret");
        let agent = FieldSelector::Custom("agent_x_1".into());
        assert!(matches!(
            b.read_fields(id, &[agent]).await,
            Err(BackendError::Forbidden)
        ));
        assert!(matches!(
            b.read_fields(id, &[FieldSelector::Totp]).await,
            Err(BackendError::FieldUnavailable {
                reason: FieldUnavailableReason::Missing,
                ..
            })
        ));
        let all = b.read_fields(id, &[FieldSelector::All]).await.unwrap();
        let keys: Vec<_> = all.iter().map(|(k, _)| k.to_string()).collect();
        assert_eq!(keys, ["username", "password", "field:api_key"]);
    }

    #[tokio::test]
    async fn empty_fields_hidden_and_unreadable() {
        let b = MockBackend::new("acc")
            .with_item(MockItem::login("nb", "", "tok"))
            .unlocked();
        let it = b.list_items().await.unwrap().remove(0);
        let labels: Vec<_> = it.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["password"]);
        let e = b
            .read_fields(it.id, &[FieldSelector::Username])
            .await
            .unwrap_err();
        assert!(matches!(
            e,
            BackendError::FieldUnavailable {
                reason: FieldUnavailableReason::Empty,
                ..
            }
        ));
        assert!(!e.to_string().contains("tok"));
        let all = b.read_fields(it.id, &[FieldSelector::All]).await.unwrap();
        assert_eq!(all.len(), 1);
    }

    #[tokio::test]
    async fn resolve_by_id_name_and_ambiguity() {
        let (b, id) = backend();
        let b = b.with_item(MockItem::login("db", "other", "x")).with_item(
            MockItem::login("org-db", "u", "p").in_scope(VaultScope::Org {
                org: "acme".into(),
                collection: Some("ops".into()),
            }),
        );
        let b = b.unlocked();
        assert_eq!(
            b.resolve(&r(ItemKey::Id(id), VaultScope::Personal))
                .await
                .unwrap()
                .id,
            id
        );
        match b.resolve(&r(name("db"), VaultScope::Personal)).await {
            Err(BackendError::Ambiguous(c)) => assert_eq!(c.len(), 2),
            other => panic!("expected ambiguity, got {other:?}"),
        }
        assert_eq!(
            b.resolve(&r(name("ro"), VaultScope::Personal))
                .await
                .unwrap()
                .name,
            "ro"
        );
        assert!(matches!(
            b.resolve(&r(name("nope"), VaultScope::Personal)).await,
            Err(BackendError::NotFound)
        ));
        let org = VaultScope::Org {
            org: "acme".into(),
            collection: None,
        };
        assert_eq!(
            b.resolve(&r(name("org-db"), org)).await.unwrap().name,
            "org-db"
        );
        let wrong_col = VaultScope::Org {
            org: "acme".into(),
            collection: Some("dev".into()),
        };
        assert!(b.resolve(&r(name("org-db"), wrong_col)).await.is_err());
        let mut other_acc = r(name("ro"), VaultScope::Personal);
        other_acc.account = "other".into();
        assert!(matches!(
            b.resolve(&other_acc).await,
            Err(BackendError::NotFound)
        ));
    }

    #[tokio::test]
    async fn writes_emit_events_and_respect_writable() {
        let (b, id) = backend();
        let b = b.unlocked();
        let mut rx = b.subscribe();
        b.upsert_text_field(id, "agent_y_2", "grant: h")
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::ItemChanged(id));
        let names: Vec<_> = b
            .agent_fields(id)
            .await
            .unwrap()
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, ["agent_x_1", "agent_y_2"]);
        b.upsert_text_field(id, "agent_y_2", "grant: i")
            .await
            .unwrap();
        b.remove_field(id, "agent_y_2").await.unwrap();
        assert!(matches!(
            b.remove_field(id, "agent_y_2").await,
            Err(BackendError::NotFound)
        ));
        assert!(matches!(
            b.upsert_text_field(id, "api_key", "x").await,
            Err(BackendError::Forbidden)
        ));

        let ro = b
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.name == "ro")
            .unwrap();
        assert!(!ro.writable);
        assert!(matches!(
            b.upsert_text_field(ro.id, "agent_z_1", "v").await,
            Err(BackendError::Forbidden)
        ));
        b.set_writable(ro.id, true);
        assert!(b.upsert_text_field(ro.id, "agent_z_1", "v").await.is_ok());
    }

    #[tokio::test]
    async fn fail_next_and_call_log() {
        let (b, id) = backend();
        let b = b.unlocked();
        b.fail_next(BackendError::RateLimited { retry_after: None });
        assert!(matches!(
            b.sync().await,
            Err(BackendError::RateLimited { .. })
        ));
        b.sync().await.unwrap();
        b.agent_fields(id).await.unwrap();
        assert_eq!(b.calls(), [Call::Sync, Call::Sync, Call::AgentFields(id)]);
        b.clear_calls();
        assert!(b.calls().is_empty());
    }

    #[tokio::test]
    async fn external_changes_emit() {
        let (b, id) = backend();
        let b = b.unlocked();
        let mut rx = b.subscribe();
        b.external_set_field(id, "agent_x_1", None);
        assert_eq!(rx.recv().await.unwrap(), BackendEvent::ItemChanged(id));
        assert!(b.agent_fields(id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn works_as_trait_object() {
        let (b, _) = backend();
        let boxed: Box<dyn VaultBackend> = Box::new(b.unlocked());
        assert_eq!(boxed.list_items().await.unwrap().len(), 2);
        assert_eq!(boxed.account().as_str(), "acc");
    }
}

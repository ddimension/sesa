//! `AccountManager`: one `VaultBackend` per configured account, built by a [`BackendFactory`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use sesa_backend::{BackendError, VaultBackend};
use sesa_core::config::{AccountConfig, Config, InstanceConfig};
use sesa_core::ids::AccountId;
use tokio::task::JoinHandle;

/// Builds the backend of one account (`SdkFactory` for the real Vaultwarden backend, `MockFactory` for tests).
pub trait BackendFactory: Send + Sync {
    fn create(
        &self,
        instance: &InstanceConfig,
        account: &AccountConfig,
        state_dir: &Path,
    ) -> Result<Arc<dyn VaultBackend>, BackendError>;
}

#[derive(Clone)]
pub struct AccountEntry {
    pub cfg: AccountConfig,
    pub instance: InstanceConfig,
    /// What agents and listings use: the backend without the reserved hub approver item.
    pub backend: Arc<dyn VaultBackend>,
    /// The unwrapped backend, only for the daemon's own key code (ADR 0028).
    pub raw: Arc<dyn VaultBackend>,
}

/// Result of [`AccountManager::reconcile`].
#[derive(Default)]
pub struct Reconciled {
    pub added: Vec<AccountId>,
    pub removed: Vec<(AccountId, Arc<dyn VaultBackend>)>,
    pub failed: Vec<(AccountId, String)>,
}

#[derive(Default)]
pub struct AccountManager {
    map: RwLock<HashMap<AccountId, AccountEntry>>,
    watchers: Mutex<HashMap<AccountId, JoinHandle<()>>>,
    reserved: Arc<crate::reserved::ReservedIds>,
}

impl AccountManager {
    /// Ids of the reserved hub approver item(s), shared with the key code.
    pub fn reserved(&self) -> Arc<crate::reserved::ReservedIds> {
        self.reserved.clone()
    }

    pub fn get(&self, id: &AccountId) -> Option<AccountEntry> {
        self.map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// All accounts, sorted by id.
    pub fn all(&self) -> Vec<(AccountId, AccountEntry)> {
        let mut v: Vec<_> = self
            .map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// Account for a partial reference: the one marked `default`, else the only account.
    pub fn default_account(&self, cfg: &Config) -> Result<AccountId, String> {
        if let Some(d) = cfg.default_account()
            && self.get(&d.id).is_some()
        {
            return Ok(d.id.clone());
        }
        let all = self.all();
        match all.as_slice() {
            [(id, _)] => Ok(id.clone()),
            [] => Err("no account is configured".to_owned()),
            _ => Err(
                "several accounts are configured and none is the default; use a full vw:// reference"
                    .to_owned(),
            ),
        }
    }

    pub fn set_watcher(&self, id: AccountId, h: JoinHandle<()>) {
        if let Some(old) = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, h)
        {
            old.abort();
        }
    }

    pub fn stop_watcher(&self, id: &AccountId) {
        if let Some(h) = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
        {
            h.abort();
        }
    }

    /// Makes the set of backends match `cfg`: new accounts are created (locked / logged out),
    /// removed ones are dropped from the map (the caller locks them), and an account whose
    /// definition or instance (URL, sso) changed counts as remove + add.
    pub fn reconcile(
        &self,
        cfg: &Config,
        factory: &dyn BackendFactory,
        state_dir: &Path,
    ) -> Reconciled {
        let mut out = Reconciled::default();
        let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
        let wanted: HashMap<&AccountId, (&AccountConfig, Option<&InstanceConfig>)> = cfg
            .accounts
            .iter()
            .map(|a| (&a.id, (a, cfg.instance(&a.instance))))
            .collect();
        let stale: Vec<AccountId> = map
            .iter()
            .filter(|(id, e)| match wanted.get(id) {
                None => true,
                Some((a, inst)) => {
                    !same_backend(a, &e.cfg) || inst.is_none_or(|i| *i != e.instance)
                }
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            if let Some(e) = map.remove(&id) {
                out.removed.push((id, e.backend));
            }
        }
        for a in &cfg.accounts {
            if let Some(e) = map.get_mut(&a.id) {
                // kept: settings that do not concern the backend (`default`) take effect in place
                e.cfg = a.clone();
                continue;
            }
            let Some(inst) = cfg.instance(&a.instance) else {
                continue; // validated away by Config::validate
            };
            match factory.create(inst, a, state_dir) {
                Ok(raw) => {
                    let backend: Arc<dyn VaultBackend> = Arc::new(crate::reserved::Guarded::new(
                        raw.clone(),
                        self.reserved.clone(),
                    ));
                    map.insert(
                        a.id.clone(),
                        AccountEntry {
                            cfg: a.clone(),
                            instance: inst.clone(),
                            backend,
                            raw,
                        },
                    );
                    out.added.push(a.id.clone());
                }
                Err(e) => out.failed.push((a.id.clone(), e.to_string())),
            }
        }
        out
    }
}

/// Whether a changed account entry can keep its backend (and stay unlocked): only `default`
/// changed, which decides how bare item references resolve, not how the account connects.
fn same_backend(wanted: &AccountConfig, running: &AccountConfig) -> bool {
    let mut w = wanted.clone();
    w.default = running.default;
    w == *running
}

/// Real Vaultwarden backend (Bitwarden SDK); device state lives in `state_dir/devices/`.
#[cfg(feature = "sdk")]
#[derive(Debug, Clone, Copy)]
pub struct SdkFactory {
    /// `[sync] poll_interval`: how often a backend without live notifications checks the server
    /// revision (read at daemon start, a change needs a restart).
    pub poll_interval: std::time::Duration,
}

#[cfg(feature = "sdk")]
impl Default for SdkFactory {
    fn default() -> Self {
        Self {
            poll_interval: sesa_core::config::SyncConfig::default().poll_interval(),
        }
    }
}

#[cfg(feature = "sdk")]
impl BackendFactory for SdkFactory {
    fn create(
        &self,
        instance: &InstanceConfig,
        account: &AccountConfig,
        state_dir: &Path,
    ) -> Result<Arc<dyn VaultBackend>, BackendError> {
        let backend = sesa_backend_sdk::SdkBackend::new(instance, account, state_dir)?;
        backend.set_poll_interval(self.poll_interval);
        Ok(Arc::new(backend))
    }
}

#[cfg(feature = "mock")]
pub use mock_factory::{MockFactory, secrets};

#[cfg(feature = "mock")]
mod mock_factory {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use sesa_backend::mock::{MockBackend, MockItem};
    use sesa_backend::{BackendError, ItemKind, VaultBackend};
    use sesa_core::config::{AccountConfig, InstanceConfig};
    use sesa_core::ids::AccountId;
    use sesa_core::item_ref::VaultScope;
    use sesa_core::selector::FieldSelector;
    use uuid::Uuid;

    use super::BackendFactory;

    /// Dummy secret values seeded by [`MockFactory`] (tests scan logs for them).
    pub mod secrets {
        pub const MASTER_PASSWORD: &str = "mock-master-password";
        pub const USERNAME: &str = "demo-user";
        pub const PASSWORD: &str = "s3cr3t-demo-pw";
        pub const TOTP: &str = "totp-seed-JBSWY3DP";
        pub const CUSTOM: &str = "demo-api-key-123";
        pub const ORG_PASSWORD: &str = "org-secret-pw-456";
        pub const RO_PASSWORD: &str = "ro-secret-pw-789";
        pub const FILES_PASSWORD: &str = "files-secret-pw-321";
        /// Text attachment of `files-demo` (dummy PEM-like content).
        pub const ATTACH_PEM: &str = "-----BEGIN DUMMY CERTIFICATE-----\nZHVtbXktY2VydC1saW5lLW9uZS0wMDAx\nZHVtbXktY2VydC1saW5lLXR3by0wMDAy\n-----END DUMMY CERTIFICATE-----\n";
        /// Binary attachment of `files-demo`.
        pub const ATTACH_BIN: &[u8] = &[0, 255, 254, 16, 128, 0, 127, 195, 40, 160, 161];
        pub const ALL: &[&str] = &[
            MASTER_PASSWORD,
            USERNAME,
            PASSWORD,
            TOTP,
            CUSTOM,
            ORG_PASSWORD,
            RO_PASSWORD,
        ];
    }

    /// Builds [`MockBackend`]s seeded with demo items.
    #[derive(Default)]
    pub struct MockFactory {
        unlocked: bool,
        totp: Option<String>,
        sso: bool,
        device: Option<(bool, u64)>,
        created: Mutex<HashMap<AccountId, Arc<MockBackend>>>,
        count: AtomicUsize,
    }

    impl MockFactory {
        /// Fixed ids so tests can address the seeded items.
        pub const LOGIN_ID: Uuid = Uuid::from_u128(0x1111);
        pub const ORG_ID: Uuid = Uuid::from_u128(0x2222);
        pub const READONLY_ID: Uuid = Uuid::from_u128(0x3333);

        pub fn new() -> Self {
            Self::default()
        }

        /// Backends start unlocked (skips the login flow).
        pub fn unlocked(mut self) -> Self {
            self.unlocked = true;
            self
        }

        /// Backends require this TOTP code at login.
        pub fn with_totp(mut self, code: &str) -> Self {
            self.totp = Some(code.to_owned());
            self
        }

        /// Backends sign in with SSO first (`OpenBrowser`; a relayed login also waits for the
        /// redirect query `MOCK_SSO_CALLBACK`).
        pub fn with_sso(mut self) -> Self {
            self.sso = true;
            self
        }

        /// Backends offer "login with device": the simulated other device approves (or denies)
        /// after `delay_ms`.
        pub fn with_device_login(mut self, approves: bool, delay_ms: u64) -> Self {
            self.device = Some((approves, delay_ms));
            self
        }

        /// The most recently created backend of an account (for test assertions).
        pub fn backend(&self, id: &AccountId) -> Option<Arc<MockBackend>> {
            self.created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(id)
                .cloned()
        }

        /// How many backends were created so far.
        pub fn created_count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    fn demo_items() -> Vec<MockItem> {
        let mut login = MockItem::login("demo-login", secrets::USERNAME, secrets::PASSWORD)
            .with_value(FieldSelector::Totp, secrets::TOTP)
            .with_custom("api_key", secrets::CUSTOM, true);
        login.id = MockFactory::LOGIN_ID;
        let mut org = MockItem::login("org-item", "org-user", secrets::ORG_PASSWORD).in_scope(
            VaultScope::Org {
                org: "acme".into(),
                collection: None,
            },
        );
        org.id = MockFactory::ORG_ID;
        org.kind = ItemKind::Login;
        let mut ro = MockItem::login("readonly-item", "ro-user", secrets::RO_PASSWORD).read_only();
        ro.id = MockFactory::READONLY_ID;
        let empty_user = MockItem::login("empty-user", "", secrets::RO_PASSWORD);
        let files = MockItem::login("files-demo", "files-user", secrets::FILES_PASSWORD)
            .with_attachment_bytes("dummy.pem", secrets::ATTACH_PEM.as_bytes())
            .with_attachment_bytes("dummy.bin", secrets::ATTACH_BIN);
        vec![login, org, ro, empty_user, files]
    }

    impl BackendFactory for MockFactory {
        fn create(
            &self,
            _instance: &InstanceConfig,
            account: &AccountConfig,
            _state_dir: &Path,
        ) -> Result<Arc<dyn VaultBackend>, BackendError> {
            let mut b = MockBackend::new(account.id.clone());
            if let Some(t) = &self.totp {
                b = b.with_totp(t);
            }
            if self.sso {
                b = b.with_sso();
            }
            for i in demo_items() {
                b = b.with_item(i);
            }
            if let Some((approves, delay)) = self.device {
                b = b.with_device_login(approves, delay);
            }
            if self.unlocked {
                b = b.unlocked();
            }
            let b = Arc::new(b);
            self.created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(account.id.clone(), b.clone());
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(b)
        }
    }
}

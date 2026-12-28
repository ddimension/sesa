//! Integration tests against the local test environment (`testenv/up.sh`, seeded with the
//! spike-a `seed` binary). Ignored by default; run with `scripts/hostnet-test.sh` (sandbox) or
//! `cargo test -p sesa-backend-sdk --test testenv -- --ignored --test-threads=1`.
//!
//! Config: `SESA_ENV_FILE` (default `.testenv/.env`); dummy credentials only.
//! Few logins on purpose: Vaultwarden rate-limits `/identity/connect/token`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::{
    BackendError, BackendEvent, BackendStatus, ItemSummary, LoginInteractor, Result, VaultBackend,
};
use sesa_backend_sdk::SdkBackend;
use sesa_core::config::{AccountConfig, AuthMethod, InstanceConfig, UnlockMethod};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::{ItemKey, ItemRef, VaultScope};
use sesa_core::selector::FieldSelector;
use uuid::Uuid;

struct Env(HashMap<String, String>);

impl Env {
    fn load() -> Self {
        let path = std::env::var("SESA_ENV_FILE")
            .unwrap_or_else(|_| format!("{}/../../.testenv/.env", env!("CARGO_MANIFEST_DIR")));
        let txt = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        Env(txt
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect())
    }
    fn get(&self, k: &str) -> String {
        self.0
            .get(k)
            .cloned()
            .unwrap_or_else(|| panic!("{k} missing in env file"))
    }
}

/// Probe login that waits out the test env's login rate limit (burst 10, ~1/min refill):
/// the e2e script runs many probes, each a separate process with its own login.
async fn probe_login(a: &SdkBackend, ui: &Ui) {
    for attempt in 0..8 {
        match a.login_and_unlock(ui).await {
            Ok(()) => return,
            Err(sesa_backend::BackendError::RateLimited { .. }) if attempt < 7 => {
                eprintln!("probe: rate limited, waiting 20 s");
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
            }
            Err(e) => panic!("probe login failed: {e:?}"),
        }
    }
}

/// Backend with a process-wide in-memory store for the remember token: the tests never touch
/// the real keyring.
fn sdkb(
    inst: &InstanceConfig,
    acct: &AccountConfig,
    dir: &Path,
) -> sesa_backend::Result<SdkBackend> {
    static STORE: std::sync::OnceLock<std::sync::Arc<sesa_backend_sdk::device::MemoryStore>> =
        std::sync::OnceLock::new();
    let st =
        STORE.get_or_init(|| std::sync::Arc::new(sesa_backend_sdk::device::MemoryStore::new()));
    SdkBackend::with_store(inst, acct, dir, st.clone())
}

/// Backend without keyring: the remember token lives in the 0600 device file.
fn sdkb_file(
    inst: &InstanceConfig,
    acct: &AccountConfig,
    dir: &Path,
) -> sesa_backend::Result<SdkBackend> {
    SdkBackend::with_store(
        inst,
        acct,
        dir,
        std::sync::Arc::new(sesa_backend_sdk::device::NoStore),
    )
}

fn alice_url() -> String {
    std::env::var("SESA_VW_URL").unwrap_or_else(|_| "http://localhost:18080".into())
}

fn instance(url: &str, sso: bool) -> InstanceConfig {
    InstanceConfig {
        id: "test".into(),
        url: url.into(),
        sso,
    }
}

fn account(id: &str, email: &str, auth: AuthMethod) -> AccountConfig {
    AccountConfig {
        remember_two_factor: None,
        id: id.into(),
        instance: "test".into(),
        email: email.into(),
        auth: Some(auth),
        default: false,
        unlock: vec![UnlockMethod::Password],
        quick_unlock: None,
    }
}

/// Interactor with canned answers; counts prompts.
#[derive(Default)]
struct Ui {
    password: String,
    totp_secret: Option<String>,
    keycloak_password: Option<String>,
    totp_prompts: AtomicUsize,
    last_totp: Mutex<Option<String>>,
    /// Device login: the "phone" (a normally logged-in backend of the same user) that answers
    /// the request, and what it answers.
    phone: Option<(std::sync::Arc<SdkBackend>, bool)>,
    /// Fingerprint phrases shown to the user.
    shown: Mutex<Vec<String>>,
    /// Fingerprints answered by the phone.
    answered: std::sync::Arc<Mutex<Vec<String>>>,
    password_prompts: AtomicUsize,
    use_device: bool,
}

#[async_trait]
impl LoginInteractor for Ui {
    async fn master_password(&self, _: &AccountId) -> Result<SecretString> {
        self.password_prompts.fetch_add(1, Ordering::SeqCst);
        Ok(self.password.clone().into())
    }
    async fn choose_unlock_method(
        &self,
        _: &AccountId,
        allowed: &[UnlockMethod],
    ) -> Result<UnlockMethod> {
        Ok(
            if self.use_device && allowed.contains(&UnlockMethod::Device) {
                UnlockMethod::Device
            } else {
                allowed[0]
            },
        )
    }
    async fn device_login_started(&self, _: &AccountId, fp: &str) -> Result<()> {
        self.shown.lock().unwrap().push(fp.to_owned());
        if let Some((phone, approve)) = self.phone.clone() {
            let (approve, answered) = (approve, self.answered.clone());
            tokio::spawn(async move {
                // the phone app shows the request once opened/refreshed: poll like a user would
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    match phone.__answer_auth_requests(approve).await {
                        Ok((fps, shape)) if !fps.is_empty() => {
                            eprintln!(
                                "phone: answered {} request(s); list item keys: {shape:?}",
                                fps.len()
                            );
                            answered.lock().unwrap().extend(fps);
                            return;
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!("phone: {e}"),
                    }
                }
            });
        }
        Ok(())
    }
    async fn totp_code(&self, _: &AccountId) -> Result<String> {
        self.totp_prompts.fetch_add(1, Ordering::SeqCst);
        let secret = self
            .totp_secret
            .clone()
            .ok_or(BackendError::TwoFactorRequired)?;
        loop {
            let code = bitwarden_vault::generate_totp(secret.clone(), None)
                .unwrap()
                .code;
            // Vaultwarden rejects a code of an already used 30 s step: like a user, wait for the next one.
            if self.last_totp.lock().unwrap().as_deref() != Some(&code) {
                *self.last_totp.lock().unwrap() = Some(code.clone());
                return Ok(code);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    async fn open_browser(&self, url: &str) -> Result<()> {
        let pw = self
            .keycloak_password
            .clone()
            .ok_or(BackendError::Unsupported)?;
        let url = url.to_owned();
        tokio::spawn(async move {
            if let Err(e) = drive_keycloak(&url, "alice@sesa.test", &pw).await {
                eprintln!("keycloak driver failed: {e}");
            }
        });
        Ok(())
    }
}

/// Plays the browser: follows redirects, submits the Keycloak login form, finally hits the loopback URL.
async fn drive_keycloak(
    authorize: &str,
    user: &str,
    password: &str,
) -> std::result::Result<(), String> {
    let h = reqwest::Client::builder()
        .tls_backend_preconfigured(sesa_core::tls::http_client_config().unwrap())
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let re = regex::Regex::new(r#"<form[^>]*id="kc-form-login"[^>]*action="([^"]+)""#).unwrap();
    let re2 = regex::Regex::new(r#"<form[^>]*action="([^"]+)"[^>]*id="kc-form-login""#).unwrap();
    let mut next = authorize.to_owned();
    let mut posted = false;
    for _ in 0..15 {
        let r = h.get(&next).send().await.map_err(|e| e.to_string())?;
        if r.status().is_redirection() {
            let loc = r.headers()["location"].to_str().unwrap().to_owned();
            let loc = url::Url::parse(&next)
                .unwrap()
                .join(&loc)
                .unwrap()
                .to_string();
            if loc.starts_with("http://localhost:80") {
                h.get(&loc).send().await.map_err(|e| e.to_string())?; // loopback listener of the backend
                return Ok(());
            }
            next = loc;
            continue;
        }
        let html = r.text().await.map_err(|e| e.to_string())?;
        if posted || !html.contains("kc-form-login") {
            return Err(format!("unexpected page at {next}"));
        }
        let action = re
            .captures(&html)
            .or_else(|| re2.captures(&html))
            .ok_or("form action")?[1]
            .replace("&amp;", "&");
        let r = h
            .post(&action)
            .form(&[
                ("username", user),
                ("password", password),
                ("credentialId", ""),
            ])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        posted = true;
        next = r
            .headers()
            .get("location")
            .ok_or("login rejected")?
            .to_str()
            .unwrap()
            .to_owned();
    }
    Err("too many redirects".into())
}

fn name_ref(account: &str, scope: VaultScope, name: &str) -> ItemRef {
    ItemRef {
        instance: "test".into(),
        account: account.into(),
        scope,
        item: ItemKey::Name(name.into()),
    }
}

async fn find(b: &SdkBackend, acct: &str, name: &str) -> ItemSummary {
    b.resolve(&name_ref(acct, VaultScope::Personal, name))
        .await
        .unwrap_or_else(|e| panic!("resolve {name}: {e}"))
}

async fn read(b: &SdkBackend, id: Uuid, s: FieldSelector) -> String {
    b.read_fields(id, &[s])
        .await
        .unwrap()
        .remove(0)
        .1
        .expose_secret()
        .to_owned()
}

async fn expect_event(rx: &mut tokio::sync::broadcast::Receiver<BackendEvent>, want: BackendEvent) {
    let r = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match rx.recv().await {
                Ok(e) if e == want => return,
                Ok(_) => {}
                Err(e) => panic!("event channel: {e}"),
            }
        }
    })
    .await;
    assert!(r.is_ok(), "event {want:?} not received");
}

#[tokio::test]
async fn api_key_is_unsupported() {
    let d = tempfile::tempdir().unwrap();
    let b = sdkb(
        &instance("http://localhost:1", false),
        &account("k", "k@x.test", AuthMethod::ApiKey),
        d.path(),
    )
    .unwrap();
    let ui = Ui::default();
    assert!(matches!(
        b.login_and_unlock(&ui).await,
        Err(BackendError::Unsupported)
    ));
    assert_eq!(b.status().await, BackendStatus::LoggedOut);
}

/// Alice (SSO instance, password login): read, org item, write, conflict, websocket, lock.
#[tokio::test]
#[ignore = "needs the test environment"]
async fn alice_password_read_write_watch() {
    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let inst = instance(&alice_url(), true);
    let acct = account("alice", "alice@sesa.test", AuthMethod::Password);
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };

    // wrong master password: Auth, nothing unlocked
    let bad = Ui {
        password: "definitely-wrong".into(),
        ..Default::default()
    };
    let a = sdkb(&inst, &acct, d.path()).unwrap();
    assert_eq!(a.status().await, BackendStatus::LoggedOut);
    // (one login only: use the correct password first, wrong password afterwards via the refresh token)
    a.login_and_unlock(&ui).await.unwrap();
    assert_eq!(a.status().await, BackendStatus::Unlocked);
    let mut rx = a.subscribe();

    // list / resolve / read
    let items = a.list_items().await.unwrap();
    assert!(items.len() >= 3, "{items:?}");
    assert!(!format!("{items:?}").contains("agent_testagent"));
    let db = find(&a, "alice", "DB prod (test)").await;
    assert!(db.writable);
    let ci = a
        .resolve(&name_ref("alice", VaultScope::Personal, "db PROD (test)"))
        .await
        .unwrap();
    assert_eq!(ci.id, db.id, "case-insensitive fallback");
    assert!(matches!(
        a.resolve(&name_ref("alice", VaultScope::Personal, "nope"))
            .await,
        Err(BackendError::NotFound)
    ));
    assert!(!read(&a, db.id, FieldSelector::Username).await.is_empty());
    let totp = read(&a, db.id, FieldSelector::Totp).await;
    assert!(
        totp.len() >= 6 && totp.chars().all(|c| c.is_ascii_digit()),
        "totp shape"
    );
    assert!(!read(&a, db.id, FieldSelector::Uri(0)).await.is_empty());
    let all = a.read_fields(db.id, &[FieldSelector::All]).await.unwrap();
    assert!(
        all.iter()
            .any(|(s, _)| *s == FieldSelector::Custom("api_secret".into()))
    );
    assert!(all.iter().all(|(s, _)| !s.touches_agent_field()));
    assert!(matches!(
        a.read_fields(db.id, &[FieldSelector::Custom("agent_x".into())])
            .await,
        Err(BackendError::Forbidden)
    ));
    assert!(matches!(
        a.read_fields(db.id, &[FieldSelector::Custom("missing_field".into())])
            .await,
        Err(BackendError::FieldUnavailable { .. })
    ));

    // org item (by org name scope)
    let org_item = items
        .iter()
        .find(|i| i.name == "Org-Login (test)")
        .expect("org item");
    let VaultScope::Org { org, collection } = &org_item.scope else {
        panic!("scope {:?}", org_item.scope)
    };
    assert_eq!(org, "sesa-test-org");
    assert_eq!(collection.as_deref(), Some("agents"));
    let r = a
        .resolve(&name_ref(
            "alice",
            VaultScope::Org {
                org: org.clone(),
                collection: collection.clone(),
            },
            "Org-Login (test)",
        ))
        .await
        .unwrap();
    assert_eq!(r.id, org_item.id);
    assert!(!read(&a, r.id, FieldSelector::Password).await.is_empty());
    assert!(
        a.resolve(&name_ref("alice", VaultScope::Personal, "Org-Login (test)"))
            .await
            .is_err()
    );

    // writes: forbidden names, upsert, remove, password history untouched
    assert!(matches!(
        a.upsert_text_field(db.id, "region", "x").await,
        Err(BackendError::Forbidden)
    ));
    assert!(matches!(
        a.remove_field(db.id, "api_secret").await,
        Err(BackendError::Forbidden)
    ));
    for (n, _) in a.agent_fields(db.id).await.unwrap() {
        if n.starts_with("agent_it_") {
            a.remove_field(db.id, &n).await.unwrap(); // leftovers of aborted runs
        }
    }
    let hist0 = a.__password_history_len(db.id).await.unwrap();
    let f1 = format!("agent_it_{}", Uuid::new_v4().simple());
    a.upsert_text_field(db.id, &f1, "grant: one").await.unwrap();
    a.upsert_text_field(db.id, &f1, "grant: two").await.unwrap();
    assert_eq!(
        a.agent_fields(db.id)
            .await
            .unwrap()
            .iter()
            .find(|(n, _)| *n == f1)
            .unwrap()
            .1,
        "grant: two"
    );
    assert_eq!(
        a.__password_history_len(db.id).await.unwrap(),
        hist0,
        "password history must not change"
    );
    assert!(
        a.list_items()
            .await
            .unwrap()
            .iter()
            .all(|i| i.fields.iter().all(|f| f.label != f1))
    );
    assert!(matches!(
        a.read_fields(db.id, &[FieldSelector::Custom(f1.clone())])
            .await,
        Err(BackendError::Forbidden)
    ));

    // websocket: a second backend (same account and device) writes, the first one gets the event
    let b = sdkb(&inst, &acct, d.path()).unwrap();
    b.login_and_unlock(&ui).await.unwrap();
    let f2 = format!("agent_it_{}", Uuid::new_v4().simple());
    tokio::time::sleep(Duration::from_secs(1)).await; // let the hub connection settle
    while rx.try_recv().is_ok() {}
    b.upsert_text_field(db.id, &f2, "from b").await.unwrap();
    expect_event(&mut rx, BackendEvent::ItemChanged(db.id)).await;
    assert!(
        a.agent_fields(db.id)
            .await
            .unwrap()
            .iter()
            .any(|(n, v)| *n == f2 && v == "from b")
    );

    // stale cache: without watcher a's cached copy is outdated, the write must still keep b's field
    // (Vaultwarden itself only detects staleness beyond ~1 s, hence a fresh copy is fetched before every write)
    a.__stop_watcher();
    // Vaultwarden compares `lastKnownRevisionDate` with second granularity: writes within the
    // same second are not detected as conflicting.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let f3 = format!("agent_it_{}", Uuid::new_v4().simple());
    let r2 = find(&a, "alice", "DB prod (test)").await.revision;
    b.upsert_text_field(db.id, &f3, "b again").await.unwrap();
    let r3 = find(&b, "alice", "DB prod (test)").await.revision;
    eprintln!("revisions: a cached {r2}, after b write {r3}");
    let f4 = format!("agent_it_{}", Uuid::new_v4().simple());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    a.upsert_text_field(db.id, &f4, "from a after conflict")
        .await
        .unwrap();
    let names: Vec<String> = a
        .agent_fields(db.id)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.0)
        .collect();
    for f in [&f1, &f2, &f3, &f4] {
        assert!(
            names.contains(f),
            "{f} missing after conflict retry; f1={f1} f2={f2} f3={f3} f4={f4} names={names:?}"
        );
    }
    assert_eq!(a.__password_history_len(db.id).await.unwrap(), hist0);
    for f in [&f1, &f2, &f3, &f4] {
        a.remove_field(db.id, f).await.unwrap();
    }
    assert!(matches!(
        a.remove_field(db.id, &f1).await,
        Err(BackendError::NotFound)
    ));
    let left: Vec<String> = a
        .agent_fields(db.id)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.0)
        .collect();
    assert!(
        left.iter().all(|n| !n.starts_with("agent_it_")),
        "test fields left behind: {left:?}"
    );
    b.lock().await.unwrap();

    // lock clears everything; wrong master password after lock (refresh token path) -> Auth
    a.lock().await.unwrap();
    assert_eq!(a.status().await, BackendStatus::Locked);
    assert!(matches!(
        a.list_items().await,
        Err(BackendError::NotUnlocked)
    ));
    assert!(matches!(
        a.read_fields(db.id, &[FieldSelector::Password]).await,
        Err(BackendError::NotUnlocked)
    ));
    assert!(matches!(
        a.login_and_unlock(&bad).await,
        Err(BackendError::Auth(_))
    ));
    assert_eq!(a.status().await, BackendStatus::Locked);
    a.login_and_unlock(&ui).await.unwrap();
    assert!(!a.list_items().await.unwrap().is_empty());
    a.lock().await.unwrap();

    // device state: stable id, private permissions
    let dev = d.path().join("devices/alice.json");
    assert!(dev.exists());
    check_private(&dev);
}

fn check_private(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Windows: an owner-only DACL.
    #[cfg(windows)]
    sesa_platform::fs::check_private(p).unwrap();
}

/// Bob (no SSO, TOTP): prompt once, then the remember token skips TOTP; garbage token falls back.
#[tokio::test]
#[ignore = "needs the test environment"]
async fn bob_totp_and_remember_token() {
    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let url = env
        .0
        .get("VW2_URL")
        .cloned()
        .unwrap_or_else(|| "http://localhost:18082".into());
    let inst = instance(&url, false);
    let email = env
        .0
        .get("VW_BOB_EMAIL")
        .cloned()
        .unwrap_or_else(|| "bob@sesa.test".into());
    let acct = account("bob", &email, AuthMethod::Password);
    let pw = env.get("VW_BOB_MASTER_PASSWORD");
    let ui = Ui {
        password: pw.clone(),
        totp_secret: Some(env.get("VW_BOB_TOTP_SECRET")),
        ..Default::default()
    };

    let b1 = sdkb_file(&inst, &acct, d.path()).unwrap();
    b1.login_and_unlock(&ui).await.unwrap();
    assert_eq!(ui.totp_prompts.load(Ordering::SeqCst), 1);
    let svc = find(&b1, "bob", "Service API (test)").await;
    assert!(!read(&b1, svc.id, FieldSelector::Password).await.is_empty());
    let dev = d.path().join("devices/bob.json");
    assert!(
        std::fs::read_to_string(&dev)
            .unwrap()
            .contains("remember_token")
    );
    check_private(&dev);
    // lock + unlock reuses the refresh token: no new login, no TOTP
    b1.lock().await.unwrap();
    b1.login_and_unlock(&ui).await.unwrap();
    assert_eq!(ui.totp_prompts.load(Ordering::SeqCst), 1);
    let dev_id = b1.device_id().await;
    drop(b1);

    // new process-like instance: remember token (provider 5) instead of a prompt
    let ui2 = Ui {
        password: pw.clone(),
        totp_secret: None,
        ..Default::default()
    };
    let b2 = sdkb_file(&inst, &acct, d.path()).unwrap();
    assert_eq!(b2.device_id().await, dev_id, "device id is stable");
    b2.login_and_unlock(&ui2).await.unwrap();
    assert_eq!(
        ui2.totp_prompts.load(Ordering::SeqCst),
        0,
        "remember token must skip TOTP"
    );
    drop(b2);

    // a sign-in with the remember token gets no new one; the stored one must stay valid
    let b2 = sdkb_file(&inst, &acct, d.path()).unwrap();
    b2.login_and_unlock(&ui2).await.unwrap();
    assert_eq!(ui2.totp_prompts.load(Ordering::SeqCst), 0);
    drop(b2);

    // rejected remember token: falls back to the TOTP prompt (and stores a new token)
    let txt = std::fs::read_to_string(&dev).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    v["remember_token"] = "garbage".into();
    std::fs::write(&dev, v.to_string()).unwrap();
    let ui3 = Ui {
        password: pw,
        totp_secret: Some(env.get("VW_BOB_TOTP_SECRET")),
        ..Default::default()
    };
    let b3 = sdkb_file(&inst, &acct, d.path()).unwrap();
    b3.login_and_unlock(&ui3).await.unwrap();
    // (a second prompt happens if the first code was already used in this 30 s step: replay protection)
    assert!(ui3.totp_prompts.load(Ordering::SeqCst) >= 1);
    assert!(
        std::fs::read_to_string(&dev)
            .unwrap()
            .contains("remember_token")
    );
    b3.lock().await.unwrap();
    drop(b3);

    // opted out: the stored token is not sent and none is stored
    let mut opted_out = acct.clone();
    opted_out.remember_two_factor = Some(false);
    std::fs::write(&dev, format!(r#"{{"device_id":"{dev_id}"}}"#)).unwrap();
    let ui4 = Ui {
        password: env.get("VW_BOB_MASTER_PASSWORD"),
        totp_secret: Some(env.get("VW_BOB_TOTP_SECRET")),
        ..Default::default()
    };
    let b4 = sdkb_file(&inst, &opted_out, d.path()).unwrap();
    b4.login_and_unlock(&ui4).await.unwrap();
    assert!(ui4.totp_prompts.load(Ordering::SeqCst) >= 1);
    assert!(
        !std::fs::read_to_string(&dev)
            .unwrap()
            .contains("remember_token")
    );
}

/// Alice via SSO (headless Keycloak), then unlock with the master password.
#[tokio::test]
#[ignore = "needs the test environment"]
async fn alice_sso_login() {
    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let inst = instance(&alice_url(), true);
    let acct = account("alice-sso", "alice@sesa.test", AuthMethod::Sso);
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        keycloak_password: Some(
            env.0
                .get("KC_ALICE_PASSWORD")
                .cloned()
                .unwrap_or_else(|| "sesa-test-only-alice".into()),
        ),
        ..Default::default()
    };
    let b = sdkb(&inst, &acct, d.path()).unwrap();
    b.login_and_unlock(&ui).await.unwrap();
    let db = find(&b, "alice-sso", "DB prod (test)").await;
    assert!(!read(&b, db.id, FieldSelector::Password).await.is_empty());
    b.lock().await.unwrap();
}

/// Used by `scripts/e2e-testenv.sh`: waits until the item `SESA_PROBE_ITEM` of alice carries an
/// per-grant field `agent_<SESA_PROBE_AGENT>_<grant uuid>` whose text starts with
/// `format: sesa/1`, names the agent (`agent: <SESA_PROBE_AGENT_ID>`, when set) and contains
/// `status: <SESA_PROBE_STATUS>`. Prints field names and the status only. Timeout `SESA_PROBE_TIMEOUT` seconds (default 30).
#[tokio::test]
#[ignore = "needs the test environment; driven by scripts/e2e-testenv.sh"]
async fn probe_grant_mirror() {
    let env = Env::load();
    let get = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} not set"));
    let (item, agent, want) = (
        get("SESA_PROBE_ITEM"),
        get("SESA_PROBE_AGENT"),
        get("SESA_PROBE_STATUS"),
    );
    let timeout: u64 = std::env::var("SESA_PROBE_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    probe_login(&a, &ui).await;
    // With SESA_PROBE_AGENT_ID only this agent's fields match (ignores leftovers of earlier
    // runs): the value carries an `agent: <uuid>` line.
    let prefix = format!("agent_{agent}_");
    let agent_line = std::env::var("SESA_PROBE_AGENT_ID")
        .ok()
        .filter(|id| !id.is_empty())
        .map(|id| format!("agent: {id}"));
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    loop {
        a.sync().await.unwrap();
        let id = a
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|i| i.name == item)
            .unwrap_or_else(|| panic!("item {item} not found"))
            .id;
        let hit = a
            .agent_fields(id)
            .await
            .unwrap()
            .into_iter()
            .find(|(n, v)| {
                n.starts_with(&prefix)
                    && v.starts_with("format: sesa/1\n")
                    && agent_line
                        .as_ref()
                        .is_none_or(|l| v.lines().any(|x| x == l))
                    && v.lines().any(|x| x == format!("status: {want}"))
            });
        if let Some((n, _)) = hit {
            println!("PROBE-OK field {n} has status {want}");
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no field {prefix}* with status {want} on `{item}`"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// P2.7a probe for scripts/e2e-testenv.sh: reads back an item created through sesad.
/// `SESA_PROBE_MODE`: `org` (item in org `SESA_PROBE_ORG` / collection `SESA_PROBE_COLLECTION`,
/// carries a secret line, no inbox field), `existing` (password changed from
/// `SESA_PROBE_OLD`-independent check: history grew, secret line `SESA_PROBE_SECRET` present),
/// `gone` (no item named `SESA_PROBE_ITEM`, no inbox entry for `SESA_PROBE_SECRET`).
/// Prints facts without values.
#[tokio::test]
#[ignore = "needs the test environment; driven by scripts/e2e-testenv.sh"]
async fn probe_secret_item() {
    let env = Env::load();
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    let (mode, item) = (get("SESA_PROBE_MODE"), get("SESA_PROBE_ITEM"));
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    probe_login(&a, &ui).await;
    let items = a.list_items().await.unwrap();
    let metas = a.meta_items().await.unwrap();
    let secret = get("SESA_PROBE_SECRET");
    if mode == "gone" {
        assert!(
            items.iter().all(|i| i.name != item),
            "item {item} still exists"
        );
        assert!(
            metas
                .iter()
                .all(|m| m.inbox.is_none() || !m.inbox.as_deref().unwrap_or("").contains(&secret)),
            "inbox entry still exists"
        );
        println!("PROBE-OK gone");
        return;
    }
    let it = items
        .iter()
        .find(|i| i.name == item)
        .unwrap_or_else(|| panic!("item {item} not found"));
    let m = metas
        .iter()
        .find(|m| m.id == it.id)
        .expect("item has no sesa fields");
    assert!(m.inbox.is_none(), "sesa_inbox still present");
    assert!(
        m.secret_ids.as_deref().unwrap_or("").contains(&secret),
        "secret line missing"
    );
    match mode.as_str() {
        "org" => {
            let want = (get("SESA_PROBE_ORG"), get("SESA_PROBE_COLLECTION"));
            match &it.scope {
                VaultScope::Org { org, collection } => {
                    assert_eq!(org, &want.0);
                    assert_eq!(collection.as_deref(), Some(want.1.as_str()));
                }
                other => panic!("not an org item: {other:?}"),
            }
            assert!(m.folder.is_none(), "still in a folder");
            println!("PROBE-OK org item with secret line, inbox field removed");
        }
        "existing" => {
            let h = a.__password_history_len(it.id).await.unwrap();
            assert!(h >= 1, "password history empty");
            println!("PROBE-OK existing item: password history {h}, secret line present");
        }
        other => panic!("unknown SESA_PROBE_MODE {other}"),
    }
}

/// P2.7c: the placement options of alice (organizations and collections as the GUI's place
/// dialog lists them): both seeded collections of `sesa-test-org` are listed and writable.
#[tokio::test]
#[ignore = "needs the test environment"]
async fn alice_placement_options_collections_writable() {
    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    a.login_and_unlock(&ui).await.unwrap();
    let org = a
        .list_orgs()
        .await
        .unwrap()
        .into_iter()
        .find(|o| o.name == "sesa-test-org")
        .expect("seeded org");
    let cols = a.list_collections().await.unwrap();
    for name in ["agents", "lab"] {
        let c = cols
            .iter()
            .find(|c| c.org_id == org.id && c.name == name)
            .unwrap_or_else(|| panic!("collection {name} (run seed)"));
        assert!(c.writable, "collection {name} not writable: {:?}", c.reason);
    }
}

/// P2.10b: card, identity, linked custom fields and URI match types of the seeded items, read
/// through the real SDK types (verifies the numeric `linkedId` / match-type mapping end to end).
/// One login only.
#[tokio::test]
#[ignore = "needs the test environment (seeded P2.10b items)"]
async fn alice_card_identity_linked_uri_items() {
    use sesa_core::secret::UriMatch;
    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    probe_login(&a, &ui).await;
    let sel = |s: &str| s.parse::<FieldSelector>().unwrap();

    // card
    let card = find(&a, "alice", "Visa (test)").await;
    assert_eq!(card.kind, sesa_backend::ItemKind::Card);
    assert_eq!(
        read(&a, card.id, sel("card.number")).await,
        "4111111111111111"
    );
    assert_eq!(
        read(&a, card.id, sel("card.cardholder")).await,
        "Alice Tester"
    );
    assert_eq!(read(&a, card.id, sel("card.holder")).await, "Alice Tester");
    assert_eq!(read(&a, card.id, sel("card.brand")).await, "Visa");
    assert_eq!(read(&a, card.id, sel("card.exp_month")).await, "12");
    assert_eq!(read(&a, card.id, sel("card.exp_year")).await, "2031");
    assert_eq!(read(&a, card.id, sel("card.code")).await, "123");
    assert_eq!(read(&a, card.id, sel("card.expiry")).await, "12/2031");
    let number = card
        .fields
        .iter()
        .find(|f| f.selector == FieldSelector::CardNumber)
        .expect("card.number descriptor");
    assert!(number.secret);

    // identity
    let id = find(&a, "alice", "Identity (test)").await;
    assert_eq!(id.kind, sesa_backend::ItemKind::Identity);
    assert_eq!(read(&a, id.id, sel("identity.first_name")).await, "Alice");
    assert_eq!(read(&a, id.id, sel("identity.middle_name")).await, "Q");
    assert_eq!(read(&a, id.id, sel("identity.last_name")).await, "Tester");
    assert_eq!(read(&a, id.id, sel("identity.title")).await, "Dr");
    assert_eq!(
        read(&a, id.id, sel("identity.email")).await,
        "alice@sesa.test"
    );
    assert_eq!(read(&a, id.id, sel("identity.ssn")).await, "000-00-0000");
    let ssn = id
        .fields
        .iter()
        .find(|f| f.selector == sel("identity.ssn"))
        .expect("identity.ssn descriptor");
    assert!(ssn.secret);

    // linked custom fields (type 3, linkedId 101 = password, 100 = username)
    let login = find(&a, "alice", "uri-domain (test)").await;
    let pw = "uri-domain-pw-Dummy-1";
    assert_eq!(read(&a, login.id, FieldSelector::Password).await, pw);
    assert_eq!(
        read(&a, login.id, FieldSelector::Custom("login password".into())).await,
        pw
    );
    assert_eq!(
        read(&a, login.id, FieldSelector::Custom("login user".into())).await,
        "uri-domain-user"
    );
    let lp = login
        .fields
        .iter()
        .find(|f| f.selector == FieldSelector::Custom("login password".into()))
        .expect("linked field descriptor");
    assert_eq!(lp.linked_to.as_deref(), Some("password"));
    assert!(lp.secret, "secret flag follows the target");
    let lu = login
        .fields
        .iter()
        .find(|f| f.selector == FieldSelector::Custom("login user".into()))
        .expect("linked user descriptor");
    assert_eq!(lu.linked_to.as_deref(), Some("username"));
    let all = a
        .read_fields(login.id, &[FieldSelector::All])
        .await
        .unwrap();
    assert!(
        all.iter()
            .all(|(s, _)| !matches!(s, FieldSelector::Custom(n) if n.starts_with("login "))),
        "linked fields are not part of `*`"
    );

    // URIs with match types
    let metas = a.list_item_meta().await.unwrap();
    let uris = |name: &str| {
        metas
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("meta of {name}"))
            .uris
            .iter()
            .map(|u| (u.uri.clone(), u.match_type))
            .collect::<Vec<_>>()
    };
    let one = |name: &str, uri: &str, mt: Option<UriMatch>| {
        assert_eq!(uris(name), vec![(uri.to_owned(), mt)], "{name}");
    };
    one("uri-domain (test)", "https://app.netbox-uri.test", None);
    one(
        "uri-host (test)",
        "https://host.hostonly-uri.test:8443",
        Some(UriMatch::Host),
    );
    one(
        "uri-never (test)",
        "https://app.never-uri.test",
        Some(UriMatch::Never),
    );
    one(
        "uri-exact (test)",
        "https://exact-uri.test/login",
        Some(UriMatch::Exact),
    );
    one(
        "uri-regex (test)",
        "^https://[a-z]+\\.regex-uri\\.test/",
        Some(UriMatch::Regex),
    );
    one(
        "uri-starts (test)",
        "https://starts-uri.test/admin",
        Some(UriMatch::StartsWith),
    );
    one("uri-multi-a (test)", "https://multi-uri.test/a", None);
    one("uri-multi-b (test)", "https://www.multi-uri.test/b", None);
}

/// I1: creating a folder (nested name) and an organization collection on the real backend: the
/// names are encrypted (personal key / org key), they come back decrypted after a full sync,
/// the creator can write to the new collection and place an item into it right away, and the
/// org reports that the account may create collections (owner of `sesa-test-org`). The test
/// removes what it created. One login only (Vaultwarden rate-limits logins).
#[tokio::test]
#[ignore = "needs the test environment"]
async fn alice_creates_folder_and_collection() {
    use sesa_backend::{CreateItem, MoveItem};
    use sesa_core::secret::{NewItemKind, UriSpec};

    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    a.login_and_unlock(&ui).await.unwrap();
    let suffix = Uuid::new_v4().simple().to_string()[..8].to_owned();

    // folder with a nested name
    let fname = format!("sesa-it-{suffix}/Switches");
    let f = a.create_folder(&fname).await.unwrap();
    assert_eq!(f.name, fname);

    // org rules and collection with a nested name
    let org = a
        .list_orgs()
        .await
        .unwrap()
        .into_iter()
        .find(|o| o.name == "sesa-test-org")
        .expect("seeded org");
    assert!(org.can_create_collections, "{org:?}");
    assert!(org.create_collections_reason.is_none());
    let cname = format!("sesa-it-{suffix}/Switches");
    let c = a.create_collection(org.id, &cname).await.unwrap();
    assert_eq!(
        (c.name.as_str(), c.org_id, c.writable),
        (cname.as_str(), org.id, true)
    );
    // an unknown org is refused
    assert!(matches!(
        a.create_collection(Uuid::new_v4(), "x").await,
        Err(BackendError::NotFound)
    ));
    assert!(a.create_collection(org.id, "a//b").await.is_err());

    // both survive a full sync with decrypted names
    a.sync().await.unwrap();
    assert!(
        a.list_folders()
            .await
            .unwrap()
            .iter()
            .any(|x| x.id == f.id && x.name == fname)
    );
    let col = a
        .list_collections()
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.id == c.id)
        .expect("collection after sync");
    assert_eq!(col.name, cname);
    assert!(
        col.writable,
        "creator can write to the new collection: {col:?}"
    );

    // the creator can place an item into it right away
    let name = format!("sesa-it-{suffix}");
    let id = a
        .create_item(CreateItem {
            name: name.clone(),
            kind: NewItemKind::Login,
            username: Some("admin".into()),
            uris: Vec::<UriSpec>::new(),
            notes: None,
            fields: vec![],
            secret_selector: FieldSelector::Password,
            secret_value: SecretString::from("sesa-it-dummy-pw-1".to_owned()),
            meta: vec![],
            folder: Some(f.id),
        })
        .await
        .unwrap();
    a.move_item(
        id,
        MoveItem {
            org: Some(org.id),
            collections: vec![c.id],
            folder: Some(None),
        },
    )
    .await
    .unwrap();
    let it = a
        .list_item_meta()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.id == id)
        .unwrap();
    assert_eq!((it.org, it.collections), (Some(org.id), vec![c.id]));

    // item policy field round trip on the real server
    a.set_meta_field(id, "sesa_policy", Some("format: sesa/1\nconfirm: always"))
        .await
        .unwrap();
    assert_eq!(
        a.item_policy(id).await.unwrap().as_deref(),
        Some("format: sesa/1\nconfirm: always")
    );
    // hidden from agents: not a field, not readable
    let sum = a
        .list_items()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.id == id)
        .unwrap();
    assert!(
        sum.fields
            .iter()
            .all(|f| !f.selector.to_string().contains("sesa_policy"))
    );
    a.set_meta_field(id, "sesa_policy", None).await.unwrap();
    assert_eq!(a.item_policy(id).await.unwrap(), None);

    // cleanup
    a.delete_item_permanent(id).await.unwrap();
    assert!(
        (200..300).contains(
            &a.__api_delete(&format!("/organizations/{}/collections/{}", org.id, c.id))
                .await
                .unwrap()
        )
    );
    assert!((200..300).contains(&a.__api_delete(&format!("/folders/{}", f.id)).await.unwrap()));
}

/// P2.7a: agent-created secrets on the real backend: generate, create in the "sesa inbox"
/// folder, meta fields, share into the org with two collections, overwrite with password
/// history, folder moves, permanent delete. One login only (Vaultwarden rate-limits logins).
#[tokio::test]
#[ignore = "needs the test environment"]
async fn alice_agent_secrets_create_place_delete() {
    use sesa_backend::{CreateItem, MoveItem, UpdateItem};
    use sesa_core::secret::{
        CustomFieldKind, CustomFieldSpec, GenSpec, INBOX_FIELD, NewItemKind, SECRET_ID_FIELD,
        UriMatch, UriSpec,
    };

    let env = Env::load();
    let d = tempfile::tempdir().unwrap();
    let a = sdkb(
        &instance(&alice_url(), true),
        &account("alice", "alice@sesa.test", AuthMethod::Password),
        d.path(),
    )
    .unwrap();
    let ui = Ui {
        password: env.get("VW_ALICE_MASTER_PASSWORD"),
        ..Default::default()
    };
    a.login_and_unlock(&ui).await.unwrap();
    let mut rx = a.subscribe();
    // leftovers of aborted runs
    for i in a.list_items().await.unwrap() {
        if i.name.starts_with("sesa-it-") {
            a.delete_item_permanent(i.id).await.unwrap();
        }
    }
    let suffix = Uuid::new_v4().simple().to_string()[..8].to_owned();

    // folder "sesa inbox" (created on demand, reused by later runs)
    let folders = a.list_folders().await.unwrap();
    let inbox = match folders.iter().find(|f| f.name == "sesa inbox") {
        Some(f) => f.clone(),
        None => a.create_folder("sesa inbox").await.unwrap(),
    };
    assert!(
        a.list_folders()
            .await
            .unwrap()
            .iter()
            .any(|f| f.id == inbox.id)
    );

    // generate + create a NEW login in the inbox folder
    let pw = sesa_backend_sdk::generate(&GenSpec::default()).unwrap();
    let pw_s = pw.expose_secret().to_owned();
    assert_eq!(pw_s.len(), 32, "default preset length");
    let name = format!("sesa-it-{suffix}");
    let sid = "0198aaaa-0000-7000-8000-000000000001";
    let id = a
        .create_item(CreateItem {
            name: name.clone(),
            kind: NewItemKind::Login,
            username: Some("admin".into()),
            uris: vec![UriSpec {
                uri: "https://sw1.test".into(),
                match_type: Some(UriMatch::Host),
            }],
            notes: Some("proposal note".into()),
            fields: vec![CustomFieldSpec {
                name: "site".into(),
                value: "dc1".into(),
                kind: CustomFieldKind::Text,
            }],
            secret_selector: FieldSelector::Password,
            secret_value: pw.clone(),
            meta: vec![
                (SECRET_ID_FIELD.into(), format!("{sid}: password")),
                (INBOX_FIELD.into(), "kind: new".into()),
            ],
            folder: Some(inbox.id),
        })
        .await
        .unwrap();
    expect_event(&mut rx, BackendEvent::ItemChanged(id)).await;
    assert_eq!(read(&a, id, FieldSelector::Password).await, pw_s);
    let sum = a
        .resolve(&name_ref("alice", VaultScope::Personal, &name))
        .await
        .unwrap();
    assert_eq!(sum.id, id);
    assert!(!format!("{sum:?}").contains("sesa_secret_id"));
    // meta fields never leave the backend
    let all = a.read_fields(id, &[FieldSelector::All]).await.unwrap();
    assert!(all.iter().all(|(s, _)| !s.to_string().contains("sesa_")));
    assert!(
        a.read_fields(id, &[FieldSelector::Custom(SECRET_ID_FIELD.into())])
            .await
            .is_err()
    );
    let metas = a.meta_items().await.unwrap();
    let m = metas.iter().find(|m| m.id == id).expect("meta item");
    assert_eq!(m.folder, Some(inbox.id));
    assert_eq!(
        m.secret_ids.as_deref(),
        Some(format!("{sid}: password").as_str())
    );
    assert_eq!(m.inbox.as_deref(), Some("kind: new"));
    let prop = a.read_proposal(id).await.unwrap();
    assert_eq!(prop.name, name);
    assert_eq!(prop.username.as_deref(), Some("admin"));
    assert_eq!(prop.uris[0].match_type, Some(UriMatch::Host));
    assert!(prop.fields.iter().any(|f| f.name == "site"));
    assert!(prop.fields.iter().all(|f| !f.name.starts_with("sesa_")));

    // org, collections (owner: all writable), share with two collections, folder removed
    let org = a
        .list_orgs()
        .await
        .unwrap()
        .into_iter()
        .find(|o| o.name == "sesa-test-org")
        .expect("seeded org");
    let cols: Vec<_> = a
        .list_collections()
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.org_id == org.id)
        .collect();
    let cid = |n: &str| {
        cols.iter()
            .find(|c| c.name == n)
            .unwrap_or_else(|| panic!("collection {n} (run seed)"))
            .clone()
    };
    let (agents, lab) = (cid("agents"), cid("lab"));
    assert!(agents.writable && lab.writable);
    // Owner: the organization's collections (merged from /api/organizations/{id}/collections
    // as well as /api/sync) are all listed and writable, with names decrypted.
    assert!(cols.len() >= 2 && cols.iter().all(|c| c.writable && !c.name.is_empty()));
    a.move_item(
        id,
        MoveItem {
            org: Some(org.id),
            collections: vec![agents.id, lab.id],
            folder: Some(None),
        },
    )
    .await
    .unwrap();
    a.set_meta_field(id, INBOX_FIELD, None).await.unwrap();
    a.set_meta_field(id, INBOX_FIELD, None).await.unwrap(); // idempotent
    a.sync().await.unwrap(); // fresh state from the server
    let m = a
        .meta_items()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.id == id)
        .unwrap();
    assert_eq!(
        (m.org, m.folder, m.inbox.clone()),
        (Some(org.id), None, None)
    );
    assert!(m.secret_ids.is_some());
    let sum = a
        .resolve(&ItemRef {
            instance: "test".into(),
            account: "alice".into(),
            scope: VaultScope::Org {
                org: "sesa-test-org".into(),
                collection: Some("lab".into()),
            },
            item: ItemKey::Id(id),
        })
        .await
        .unwrap();
    assert!(sum.writable);
    assert_eq!(
        read(&a, id, FieldSelector::Password).await,
        pw_s,
        "readable after re-encryption"
    );
    assert_eq!(read(&a, id, FieldSelector::Username).await, "admin");

    // overwrite: password history grows, hidden custom field is created then overwritten
    let h0 = a.__password_history_len(id).await.unwrap();
    a.write_secret_field(
        id,
        &FieldSelector::Password,
        "new-dummy-pw-1".to_owned().into(),
    )
    .await
    .unwrap();
    assert_eq!(
        read(&a, id, FieldSelector::Password).await,
        "new-dummy-pw-1"
    );
    assert_eq!(a.__password_history_len(id).await.unwrap(), h0 + 1);
    let tok = FieldSelector::Custom("api_token".into());
    a.write_secret_field(id, &tok, "tok-1".to_owned().into())
        .await
        .unwrap();
    assert_eq!(
        a.__password_history_len(id).await.unwrap(),
        h0 + 1,
        "creation: no history"
    );
    a.write_secret_field(id, &tok, "tok-2".to_owned().into())
        .await
        .unwrap();
    assert_eq!(read(&a, id, tok.clone()).await, "tok-2");
    assert_eq!(a.__password_history_len(id).await.unwrap(), h0 + 2);
    // G1: several hidden fields in one update (revocation list chunks of 2500 characters),
    // then a rewrite that keeps one chunk and removes the others.
    let chunk = |c: char| -> String { std::iter::repeat_n(c, 2500).collect() };
    let names = ["sesa_it_chunk_1", "sesa_it_chunk_2", "sesa_it_chunk_3"];
    a.write_secret_fields(
        id,
        names
            .iter()
            .zip(['a', 'b', 'c'])
            .map(|(n, c)| (n.to_string(), Some(chunk(c).into())))
            .collect(),
    )
    .await
    .unwrap();
    a.sync().await.unwrap();
    for (n, c) in names.iter().zip(['a', 'b', 'c']) {
        assert_eq!(
            read(&a, id, FieldSelector::Custom((*n).into())).await,
            chunk(c),
            "chunk {n} round-trips through the server"
        );
    }
    a.write_secret_fields(
        id,
        vec![
            (names[0].to_string(), Some(chunk('d').into())),
            (names[1].to_string(), None),
            (names[2].to_string(), None),
        ],
    )
    .await
    .unwrap();
    a.sync().await.unwrap();
    assert_eq!(
        read(&a, id, FieldSelector::Custom(names[0].into())).await,
        chunk('d')
    );
    for n in &names[1..] {
        assert!(
            a.read_fields(id, &[FieldSelector::Custom((*n).into())])
                .await
                .is_err(),
            "removed chunk {n} is gone"
        );
    }
    assert_eq!(
        read(&a, id, tok.clone()).await,
        "tok-2",
        "other fields kept"
    );
    // merge on the server's current copy: sees chunk 1, appends to it, adds chunk 2
    a.merge_secret_fields(
        id,
        names.iter().map(|n| n.to_string()).collect(),
        Box::new(|cur: &std::collections::HashMap<String, String>| {
            let one = cur.get("sesa_it_chunk_1").cloned().unwrap_or_default();
            vec![
                (
                    "sesa_it_chunk_1".to_string(),
                    Some(format!("{one}e").into()),
                ),
                ("sesa_it_chunk_2".to_string(), Some("f".to_string().into())),
            ]
        }),
    )
    .await
    .unwrap();
    a.sync().await.unwrap();
    assert_eq!(
        read(&a, id, FieldSelector::Custom(names[0].into())).await,
        format!("{}e", chunk('d'))
    );
    assert_eq!(
        read(&a, id, FieldSelector::Custom(names[1].into())).await,
        "f"
    );
    assert_eq!(read(&a, id, tok.clone()).await, "tok-2");
    for bad in ["agent_x", "sesa_secret_id"] {
        assert!(matches!(
            a.write_secret_field(
                id,
                &FieldSelector::Custom(bad.into()),
                "x".to_owned().into()
            )
            .await,
            Err(BackendError::Forbidden)
        ));
    }
    // totp seed, notes, rename + non-secret field
    a.write_secret_field(
        id,
        &FieldSelector::Totp,
        "JBSWY3DPEHPK3PXP".to_owned().into(),
    )
    .await
    .unwrap();
    assert_eq!(read(&a, id, FieldSelector::Totp).await.len(), 6);
    a.update_item(
        id,
        UpdateItem {
            name: Some(format!("{name}-renamed")),
            set_fields: vec![CustomFieldSpec {
                name: "site".into(),
                value: "dc2".into(),
                kind: CustomFieldKind::Text,
            }],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        a.read_proposal(id).await.unwrap().name,
        format!("{name}-renamed")
    );
    assert!(
        a.read_proposal(id)
            .await
            .unwrap()
            .fields
            .iter()
            .any(|f| f.value == "dc2")
    );

    // staged value of an existing-item target: secure note with hidden field, folder moves
    let note = a
        .create_item(CreateItem {
            name: format!("{name}-staged"),
            kind: NewItemKind::SecureNote,
            username: None,
            uris: vec![],
            notes: None,
            fields: vec![],
            secret_selector: FieldSelector::Custom("value".into()),
            secret_value: "staged-dummy".to_owned().into(),
            meta: vec![(
                SECRET_ID_FIELD.into(),
                "0198aaaa-0000-7000-8000-000000000002: field:value".into(),
            )],
            folder: Some(inbox.id),
        })
        .await
        .unwrap();
    assert_eq!(
        read(&a, note, FieldSelector::Custom("value".into())).await,
        "staged-dummy"
    );
    a.move_item(
        note,
        MoveItem {
            org: None,
            collections: vec![],
            folder: Some(None),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        a.meta_items()
            .await
            .unwrap()
            .iter()
            .find(|m| m.id == note)
            .unwrap()
            .folder,
        None
    );
    a.move_item(
        note,
        MoveItem {
            org: None,
            collections: vec![],
            folder: Some(Some(inbox.id)),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        a.meta_items()
            .await
            .unwrap()
            .iter()
            .find(|m| m.id == note)
            .unwrap()
            .folder,
        Some(inbox.id)
    );

    // permanent delete: gone from the server (a trashed cipher would still answer 200; Vaultwarden says 400 for a missing one)
    for x in [id, note] {
        a.delete_item_permanent(x).await.unwrap();
        expect_event(&mut rx, BackendEvent::ItemDeleted(x)).await;
        // Vaultwarden answers 400 ("Cipher doesn't exist"), other servers 404.
        let st = a.__api_status(&format!("/ciphers/{x}")).await.unwrap();
        assert!(st == 400 || st == 404, "status {st}");
    }
    a.sync().await.unwrap();
    assert!(
        a.meta_items()
            .await
            .unwrap()
            .iter()
            .all(|m| m.id != id && m.id != note)
    );
    assert!(matches!(
        a.delete_item_permanent(id).await,
        Err(BackendError::NotFound)
    ));
    a.lock().await.unwrap();
}

fn unlock_account(
    id: &str,
    email: &str,
    auth: AuthMethod,
    unlock: &[UnlockMethod],
) -> AccountConfig {
    AccountConfig {
        unlock: unlock.to_vec(),
        ..account(id, email, auth)
    }
}

/// Spike C: "login with device". Alice (SSO instance, SSO-linked): device B logs in normally and
/// plays the phone, device A (known device id) logs in without master password; an SSO-configured
/// account works as well; a device id unknown to the server is rejected; a denied request fails.
/// Bob (no SSO, TOTP): does the device login skip two-factor?
#[tokio::test]
#[ignore = "needs the test environment (spike C)"]
async fn spike_c_device_login() {
    let env = Env::load();
    let pw = env.get("VW_ALICE_MASTER_PASSWORD");
    let inst = instance(&alice_url(), true);
    let both = [UnlockMethod::Password, UnlockMethod::Device];

    // device B = the "phone": normal password login
    let db = tempfile::tempdir().unwrap();
    let phone = std::sync::Arc::new(
        sdkb(
            &inst,
            &unlock_account("alice-b", "alice@sesa.test", AuthMethod::Password, &both),
            db.path(),
        )
        .unwrap(),
    );
    let ui_b = Ui {
        password: pw.clone(),
        ..Default::default()
    };
    probe_login(&phone, &ui_b).await;

    // device A: register the device id with one normal login, then lock and drop all tokens
    let da = tempfile::tempdir().unwrap();
    let acct_a = unlock_account("alice-a", "alice@sesa.test", AuthMethod::Password, &both);
    let a0 = sdkb(&inst, &acct_a, da.path()).unwrap();
    probe_login(
        &a0,
        &Ui {
            password: pw.clone(),
            ..Default::default()
        },
    )
    .await;
    let dev_id = a0.device_id().await;
    drop(a0);

    // fresh backend object (no tokens), same device id: login with device, no master password
    let answered = std::sync::Arc::new(Mutex::new(Vec::new()));
    let ui_a = Ui {
        password: "must-not-be-asked".into(),
        use_device: true,
        phone: Some((phone.clone(), true)),
        answered: answered.clone(),
        ..Default::default()
    };
    let a1 = sdkb(&inst, &acct_a, da.path()).unwrap();
    assert_eq!(a1.device_id().await, dev_id);
    a1.login_and_unlock(&ui_a).await.expect("device login");
    assert_eq!(a1.status().await, BackendStatus::Unlocked);
    assert_eq!(
        ui_a.password_prompts.load(Ordering::SeqCst),
        0,
        "no master password"
    );
    let shown = ui_a.shown.lock().unwrap().clone();
    assert_eq!(shown.len(), 1);
    assert_eq!(
        answered.lock().unwrap().clone(),
        shown,
        "phone saw the same fingerprint"
    );
    assert_eq!(
        shown[0].split('-').count(),
        5,
        "five-word fingerprint phrase"
    );
    let item = find(&a1, "alice-a", "DB prod (test)").await;
    assert!(!read(&a1, item.id, FieldSelector::Password).await.is_empty());
    assert!(!read(&a1, item.id, FieldSelector::Totp).await.is_empty());
    a1.lock().await.unwrap();
    drop(a1);

    // SSO-configured account (same user, same device): the device login needs no browser
    let acct_sso = unlock_account(
        "alice-a",
        "alice@sesa.test",
        AuthMethod::Sso,
        &[UnlockMethod::Device],
    );
    let ui_sso = Ui {
        password: "must-not-be-asked".into(),
        use_device: true,
        phone: Some((phone.clone(), true)),
        ..Default::default()
    };
    let a2 = sdkb(&inst, &acct_sso, da.path()).unwrap();
    a2.login_and_unlock(&ui_sso)
        .await
        .expect("device login (SSO account)");
    assert_eq!(ui_sso.password_prompts.load(Ordering::SeqCst), 0);
    assert!(!a2.list_items().await.unwrap().is_empty());
    drop(a2);

    // denied on the phone
    let ui_deny = Ui {
        use_device: true,
        phone: Some((phone.clone(), false)),
        ..Default::default()
    };
    let a3 = sdkb(&inst, &acct_a, da.path()).unwrap();
    let r = a3.login_and_unlock(&ui_deny).await;
    if matches!(r, Err(BackendError::RateLimited { .. })) {
        // The earlier logins of this test drained the login bucket (burst 10, 1/min refill).
        eprintln!("SPIKE-C: rate limited, denied / unknown device / timeout not verified here");
        phone.lock().await.unwrap();
        return;
    }
    assert!(
        matches!(r, Err(BackendError::Auth(ref m)) if m.contains("denied")),
        "{r:?}"
    );
    assert_eq!(a3.status().await, BackendStatus::LoggedOut);

    // unknown device id: the server refuses to create the request
    let du = tempfile::tempdir().unwrap();
    let au = sdkb(&inst, &acct_a, du.path()).unwrap();
    let r = au
        .login_and_unlock(&Ui {
            use_device: true,
            ..Default::default()
        })
        .await;
    eprintln!("unknown device: {r:?}");
    assert!(matches!(r, Err(BackendError::Auth(_))));

    // cancelled / timeout without any answering device
    struct Impatient;
    #[async_trait]
    impl LoginInteractor for Impatient {
        async fn master_password(&self, _: &AccountId) -> Result<SecretString> {
            Err(BackendError::Unsupported)
        }
        async fn totp_code(&self, _: &AccountId) -> Result<String> {
            Err(BackendError::Unsupported)
        }
        async fn open_browser(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn choose_unlock_method(
            &self,
            _: &AccountId,
            _: &[UnlockMethod],
        ) -> Result<UnlockMethod> {
            Ok(UnlockMethod::Device)
        }
        fn device_login_timeout(&self) -> Duration {
            Duration::from_secs(3)
        }
    }
    let t0 = std::time::Instant::now();
    let r = a3.login_and_unlock(&Impatient).await;
    assert!(
        matches!(r, Err(BackendError::Auth(ref m)) if m.contains("timed out")),
        "{r:?}"
    );
    assert!(t0.elapsed() < Duration::from_secs(15));
    phone.lock().await.unwrap();
}

/// Spike C, no-SSO instance with TOTP: does the login with device skip two-factor?
#[tokio::test]
#[ignore = "needs the test environment (spike C)"]
async fn spike_c_bob_device_login_2fa() {
    let env = Env::load();
    let url = env
        .0
        .get("VW2_URL")
        .cloned()
        .unwrap_or_else(|| "http://localhost:18082".into());
    let inst = instance(&url, false);
    let email = env
        .0
        .get("VW_BOB_EMAIL")
        .cloned()
        .unwrap_or_else(|| "bob@sesa.test".into());
    let pw = env.get("VW_BOB_MASTER_PASSWORD");
    let totp = env.get("VW_BOB_TOTP_SECRET");
    let both = [UnlockMethod::Password, UnlockMethod::Device];
    let mk_ui = || Ui {
        password: pw.clone(),
        totp_secret: Some(totp.clone()),
        ..Default::default()
    };

    let db = tempfile::tempdir().unwrap();
    let phone = std::sync::Arc::new(
        sdkb_file(
            &inst,
            &unlock_account("bob-b", &email, AuthMethod::Password, &both),
            db.path(),
        )
        .unwrap(),
    );
    probe_login(&phone, &mk_ui()).await;

    // device A: registered by a normal login (with TOTP); then NO remember token
    let da = tempfile::tempdir().unwrap();
    let acct = unlock_account("bob-a", &email, AuthMethod::Password, &both);
    let st1 = std::sync::Arc::new(sesa_backend_sdk::device::MemoryStore::new());
    let a0 = SdkBackend::with_store(&inst, &acct, da.path(), st1).unwrap();
    probe_login(&a0, &mk_ui()).await;
    drop(a0);

    let st2 = std::sync::Arc::new(sesa_backend_sdk::device::MemoryStore::new());
    let a1 = SdkBackend::with_store(&inst, &acct, da.path(), st2).unwrap();
    let ui = Ui {
        password: "must-not-be-asked".into(),
        totp_secret: Some(totp.clone()),
        use_device: true,
        phone: Some((phone.clone(), true)),
        ..Default::default()
    };
    a1.login_and_unlock(&ui).await.expect("bob device login");
    let prompts = ui.totp_prompts.load(Ordering::SeqCst);
    eprintln!("SPIKE-C bob: TOTP prompts during device login = {prompts}");
    assert_eq!(ui.password_prompts.load(Ordering::SeqCst), 0);
    let svc = find(&a1, "bob-a", "Service API (test)").await;
    assert!(!read(&a1, svc.id, FieldSelector::Password).await.is_empty());
}

// ---------------------------------------------------------------------------------------------
// P2.12: anonymous recipient of a Send (driven by scripts/e2e-testenv.sh)

fn probe_pbkdf2(password: &[u8], salt: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    fn hmac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut i = Sha256::new();
        i.update(k.map(|b| b ^ 0x36));
        for d in data {
            i.update(d);
        }
        let ih = i.finalize();
        let mut o = Sha256::new();
        o.update(k.map(|b| b ^ 0x5c));
        o.update(ih);
        o.finalize().into()
    }
    let mut u = hmac(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..100_000 {
        u = hmac(password, &[&u]);
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out
}

/// Opens a Send like a recipient would (no login): `SESA_PROBE_SEND_URL` (`.../#/send/<id>/<key>`),
/// optional `SESA_PROBE_SEND_PW`, `SESA_PROBE_SEND_SHA256` (hex digest of the expected content),
/// `SESA_PROBE_SEND_MODE` = `text` | `file`. With `SESA_PROBE_SEND_EXPECT=fail` the access must
/// be refused (exhausted, revoked or expired). Prints `PROBE-OK` on success; never prints content.
#[tokio::test]
#[ignore = "needs the test environment; driven by scripts/e2e-testenv.sh"]
async fn probe_send_fetch() {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use bitwarden_core::key_management::KeySlotIds;
    use bitwarden_crypto::{Decryptable, EncString, KeyStore};
    use sha2::{Digest, Sha256};
    let get = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} not set"));
    let url = get("SESA_PROBE_SEND_URL");
    let (base, rest) = url.split_once("/#/send/").expect("send url");
    let (access_id, key_b64) = rest.split_once('/').expect("send url key");
    let key = URL_SAFE_NO_PAD.decode(key_b64).expect("key base64");
    assert_eq!(key.len(), 16);
    let expect_fail = std::env::var("SESA_PROBE_SEND_EXPECT").is_ok_and(|v| v == "fail");
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(sesa_core::tls::http_client_config().unwrap())
        .build()
        .unwrap();
    // Vaultwarden 1.37: a `send_access` token (identity endpoint), then `POST /api/sends/access`
    // with the bearer token (the old anonymous `/api/sends/access/<id>` is gone).
    let mut form = vec![
        ("grant_type", "send_access".to_owned()),
        ("client_id", "send".to_owned()),
        ("send_id", access_id.to_owned()),
    ];
    if let Some(p) = std::env::var("SESA_PROBE_SEND_PW")
        .ok()
        .filter(|p| !p.is_empty())
    {
        form.push((
            "password_hash_b64",
            STANDARD.encode(probe_pbkdf2(p.as_bytes(), &key)),
        ));
    }
    let r = http
        .post(format!("{base}/identity/connect/token"))
        .form(&form)
        .send()
        .await
        .expect("token request");
    let mut status = r.status();
    let mut token = None;
    if status.is_success() {
        let j: serde_json::Value = r.json().await.expect("token json");
        token = j["access_token"].as_str().map(str::to_owned);
    } else if !expect_fail {
        let t = r.text().await.unwrap_or_default();
        panic!(
            "send token failed: {status} (access id {access_id}, body {})",
            t.chars().take(200).collect::<String>()
        );
    }
    let bearer = token.clone().unwrap_or_default();
    let r = if token.is_some() {
        Some(
            http.post(format!("{base}/api/sends/access"))
                .bearer_auth(&bearer)
                .json(&serde_json::json!({}))
                .send()
                .await
                .expect("access request"),
        )
    } else {
        None
    };
    if let Some(r) = &r {
        status = r.status();
    }
    if expect_fail {
        assert!(
            r.as_ref().is_none_or(|r| !r.status().is_success()),
            "access must be refused, got {status}"
        );
        println!("PROBE-OK refused {status}");
        return;
    }
    let r = r.expect("access response");
    if !status.is_success() {
        let t = r.text().await.unwrap_or_default();
        panic!(
            "access failed: {status} (access id {access_id}, body {})",
            t.chars().take(200).collect::<String>()
        );
    }
    let v: serde_json::Value = r.json().await.expect("json");
    let pick = |v: &serde_json::Value, k: &[&str]| {
        k.iter()
            .find_map(|k| v.get(*k).filter(|x| !x.is_null()).cloned())
    };
    let store: KeyStore<KeySlotIds> = KeyStore::default();
    let mut ctx = store.context_mut();
    let sk = ctx
        .derive_shareable_key(
            zeroize::Zeroizing::new(key.as_slice().try_into().unwrap()),
            "send",
            Some("send"),
        )
        .expect("derive");
    let plain: Vec<u8> = if get("SESA_PROBE_SEND_MODE") == "text" {
        let t = pick(&v, &["text", "Text"]).expect("text object");
        let enc = pick(&t, &["text", "Text"]).expect("text field");
        let e: EncString = enc.as_str().unwrap().parse().unwrap();
        e.decrypt(&mut ctx, sk).expect("decrypt text")
    } else {
        let f = pick(&v, &["file", "File"]).expect("file object");
        let fid = pick(&f, &["id", "Id"]).expect("file id");
        let r = http
            .post(format!(
                "{base}/api/sends/access/file/{}",
                fid.as_str().unwrap()
            ))
            .bearer_auth(&bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("file access");
        assert!(
            r.status().is_success(),
            "file access refused: {}",
            r.status()
        );
        let j: serde_json::Value = r.json().await.unwrap();
        let u = pick(&j, &["url", "Url"]).expect("download url");
        let u = u.as_str().unwrap();
        let u = if u.starts_with("http") {
            u.to_owned()
        } else {
            format!("{base}{u}")
        };
        let bytes = http.get(u).send().await.unwrap().bytes().await.unwrap();
        let e = EncString::from_buffer(&bytes).expect("enc buffer");
        e.decrypt(&mut ctx, sk).expect("decrypt file")
    };
    let hex: String = Sha256::digest(&plain)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, get("SESA_PROBE_SEND_SHA256"), "content hash differs");
    println!("PROBE-OK sha256 matches");
}

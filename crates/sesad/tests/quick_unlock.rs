//! Quick unlock (PIN, polkit / fingerprint via a fake authenticator, limits) and login with
//! device against the mock backend.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use common::*;
use sesa_backend::BackendStatus;
use sesa_backend::mock::{Call, MOCK_FINGERPRINT};
use sesa_core::config::QuickMethod;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::{MockFactory, secrets};
use sesad::quick::{AuthFail, PeerRef, QuickAuth};
use sesad::session_watch::{ChannelSource, SessionEvent};

const CFG_PIN: &str = "[quick_unlock]\nenabled = true\nmethod = 'pin'\nlifetime_secs = 600\n";

fn cfg(extra: &str) -> String {
    // top-level tables must precede [[instance]]/[[account]] only for readability
    format!("{extra}\n{BASE_CONFIG}")
}

fn alice() -> AccountId {
    "alice".into()
}

async fn status(ap: &mut Client) -> AccountStatus {
    let Response::Status { mut accounts } = ap.call(Request::Status).await else {
        panic!("status")
    };
    accounts.remove(0)
}

async fn set_pin(ap: &mut Client, pin: &str) -> Response {
    ap.call(Request::SetQuickUnlock {
        account: alice(),
        enable: true,
        method: Some(QuickMethod::Pin),
        pin: Some(SecretValue::new(pin)),
        lifetime_secs: None,
    })
    .await
}

async fn quick(ap: &mut Client, pin: Option<&str>) -> QuickUnlockOutcome {
    let Response::QuickUnlock { outcome } = ap
        .call(Request::QuickUnlock {
            account: alice(),
            pin: pin.map(SecretValue::new),
        })
        .await
    else {
        panic!("quick_unlock")
    };
    outcome
}

fn count(h: &H, c: Call) -> usize {
    h.factory
        .backend(&alice())
        .unwrap()
        .calls()
        .iter()
        .filter(|x| **x == c)
        .count()
}

#[tokio::test]
async fn pin_quick_unlock_without_login() {
    let h = H::start(&cfg(CFG_PIN), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    // enabled by config, but no PIN yet
    let st = status(&mut ap).await;
    let q = st.quick_unlock.unwrap();
    assert!(q.needs_pin && !q.available);
    assert_eq!(q.method, QuickMethod::Pin);
    assert!(matches!(
        set_pin(&mut ap, "12").await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    assert_eq!(set_pin(&mut ap, "1234").await, Response::Ok);
    assert!(status(&mut ap).await.quick_unlock.unwrap().available);
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    let st = status(&mut ap).await;
    assert_eq!(st.status, BackendStatus::Locked);
    assert!(
        st.quick_unlock.unwrap().available,
        "locked (quick unlock available)"
    );
    // wrong PIN counts down, nothing unlocks
    assert_eq!(
        quick(&mut ap, Some("0000")).await,
        QuickUnlockOutcome::WrongPin { attempts_left: 4 }
    );
    assert_eq!(status(&mut ap).await.status, BackendStatus::Locked);
    assert!(matches!(
        ap.call(Request::QuickUnlock {
            account: alice(),
            pin: None
        })
        .await,
        Response::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    // right PIN: unlocked without any login
    assert_eq!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unlocked
    );
    assert_eq!(status(&mut ap).await.status, BackendStatus::Unlocked);
    assert_eq!(count(&h, Call::Login), 0, "no login request");
    assert_eq!(count(&h, Call::UnlockWithKey), 1);
    // the counter was reset by the success
    ap.call(Request::Lock { account: None }).await;
    assert_eq!(
        quick(&mut ap, Some("9999")).await,
        QuickUnlockOutcome::WrongPin { attempts_left: 4 }
    );
    // audit has no key material
    let tail = format!("{:?}", h.daemon.audit_tail(50));
    assert!(!tail.contains("mock-user-key") && !tail.contains("1234"));
}

#[tokio::test]
async fn five_wrong_pins_wipe_the_key() {
    let h = H::start(&cfg(CFG_PIN), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    set_pin(&mut ap, "1234").await;
    ap.call(Request::Lock { account: None }).await;
    for left in (1..=4).rev() {
        assert_eq!(
            quick(&mut ap, Some("nope")).await,
            QuickUnlockOutcome::WrongPin {
                attempts_left: left
            }
        );
    }
    assert!(matches!(
        quick(&mut ap, Some("nope")).await,
        QuickUnlockOutcome::Wiped { .. }
    ));
    // even the right PIN does not help any more: full unlock needed
    assert!(matches!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unavailable { .. }
    ));
    let q = status(&mut ap).await.quick_unlock.unwrap();
    assert!(!q.available && q.needs_pin);
    assert_eq!(status(&mut ap).await.status, BackendStatus::Locked);
    assert_eq!(count(&h, Call::UnlockWithKey), 0);
}

#[tokio::test]
async fn lifetime_since_full_unlock_expires() {
    let h = H::start(&cfg(CFG_PIN), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    set_pin(&mut ap, "1234").await;
    ap.call(Request::Lock { account: None }).await;
    h.clock.advance_secs(599);
    assert_eq!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unlocked
    );
    // a quick unlock does not extend the lifetime
    ap.call(Request::Lock { account: None }).await;
    h.clock.advance_secs(2);
    assert!(matches!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Wiped { .. }
    ));
    assert!(matches!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unavailable { .. }
    ));
}

#[tokio::test]
async fn full_login_restarts_lifetime_and_keeps_pin() {
    let h = H::start(&cfg(CFG_PIN), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    set_pin(&mut ap, "1234").await;
    ap.call(Request::Lock { account: None }).await;
    h.clock.advance_secs(500);
    full_login(&mut ap).await;
    ap.call(Request::Lock { account: None }).await;
    h.clock.advance_secs(500); // 1000 s after the first unlock, 500 s after the full login
    assert_eq!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unlocked
    );
}

async fn full_login(ap: &mut Client) {
    let id = ap.send(Request::LoginStart { account: alice() }).await;
    let Response::LoginPrompt { session, kind } = ap.recv(id).await else {
        panic!()
    };
    assert_eq!(kind, LoginPromptKind::MasterPassword);
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new(secrets::MASTER_PASSWORD),
    })
    .await;
    assert!(matches!(
        ap.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Done,
            ..
        }
    ));
}

#[tokio::test]
async fn disable_wipes_and_restart_needs_full_unlock() {
    let h = H::start(&cfg(CFG_PIN), MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    set_pin(&mut ap, "1234").await;
    assert_eq!(
        ap.call(Request::SetQuickUnlock {
            account: alice(),
            enable: false,
            method: None,
            pin: None,
            lifetime_secs: None,
        })
        .await,
        Response::Ok
    );
    assert!(status(&mut ap).await.quick_unlock.is_none());
    ap.call(Request::Lock { account: None }).await;
    assert!(matches!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unavailable { .. }
    ));
    // settings persist, the key does not: a new daemon on the same state has no wrapped key
    set_pin_after_login(&h).await;
    let state = h.daemon.state_dir().to_owned();
    h.daemon.shutdown().await;
    let dir = tempfile::tempdir().unwrap();
    let mut opts = sesad::DaemonOptions::new(
        sesa_core::config::Config::from_toml_str(&cfg(CFG_PIN)).unwrap(),
        state,
        dir.path().join("s.sock"),
        Arc::new(MockFactory::new().unlocked()),
    );
    opts.quick_kdf = sesad::quick::KdfParams::light();
    opts.session_source = None;
    let d2 = sesad::Daemon::start(opts).await.unwrap();
    let (mut c, _) = Client::connect(
        d2.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new(sesad::approver::read(d2.state_dir()).unwrap()),
        },
    )
    .await;
    let q = status(&mut c).await.quick_unlock.unwrap();
    assert!(!q.available && q.needs_pin, "restart loses the wrapped key");
    d2.shutdown().await;
}

async fn set_pin_after_login(h: &H) {
    let mut ap = h.approver().await;
    full_login(&mut ap).await;
    assert_eq!(
        ap.call(Request::SetQuickUnlock {
            account: alice(),
            enable: true,
            method: Some(QuickMethod::Pin),
            pin: Some(SecretValue::new("1234")),
            lifetime_secs: Some(300),
        })
        .await,
        Response::Ok
    );
    assert_eq!(
        status(&mut ap).await.quick_unlock.unwrap().lifetime_secs,
        300
    );
}

struct FakeAuth {
    ok: AtomicBool,
    unavailable: AtomicBool,
    /// The polkit subject of every authentication.
    peers: std::sync::Mutex<Vec<Option<PeerRef>>>,
}

#[async_trait]
impl QuickAuth for FakeAuth {
    fn check_available(&self, _m: QuickMethod) -> Result<(), String> {
        if self.unavailable.load(Ordering::SeqCst) {
            Err("no such mechanism".into())
        } else {
            Ok(())
        }
    }
    async fn authenticate(
        &self,
        _m: QuickMethod,
        _a: &AccountId,
        peer: Option<PeerRef>,
    ) -> Result<(), AuthFail> {
        self.peers.lock().unwrap().push(peer);
        if self.ok.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(AuthFail::Denied("no match".into()))
        }
    }
}

#[tokio::test]
async fn polkit_and_fprint_with_fake_auth_and_auto_lock() {
    let fake = Arc::new(FakeAuth {
        ok: AtomicBool::new(false),
        unavailable: AtomicBool::new(false),
        peers: std::sync::Mutex::default(),
    });
    let (src, tx) = ChannelSource::new();
    let f2 = fake.clone();
    let h = H::start_opts(
        &cfg("[quick_unlock]\nenabled = true\nmethod = 'polkit'\n"),
        MockFactory::new().unlocked(),
        Some(Arc::new(src)),
        move |o| o.quick_auth = f2,
    )
    .await;
    let mut ap = h.approver().await;
    // keyless: armed by the lock itself (screen lock here)
    tx.send(SessionEvent::ScreenSaver(true)).unwrap();
    ap.event_where(|e| matches!(e, Event::LockStateChanged { .. }))
        .await;
    let st = status(&mut ap).await;
    assert_eq!(st.status, BackendStatus::Locked);
    let q = st.quick_unlock.unwrap();
    assert!(q.available && q.method == QuickMethod::Polkit && !q.needs_pin);
    // refused authentication: stays locked, counts attempts
    assert!(matches!(
        quick(&mut ap, None).await,
        QuickUnlockOutcome::Denied { .. }
    ));
    assert_eq!(status(&mut ap).await.status, BackendStatus::Locked);
    fake.ok.store(true, Ordering::SeqCst);
    assert_eq!(quick(&mut ap, None).await, QuickUnlockOutcome::Unlocked);
    // the polkit subject is the connected client (here this test process), never `None`
    {
        let peers = fake.peers.lock().unwrap();
        let p = peers.last().copied().flatten().expect("a local peer");
        assert_eq!(p.pid, std::process::id());
        assert_eq!(p.uid, sesa_platform::user::current_uid());
    }
    assert_eq!(count(&h, Call::Login), 0);
    // switch to fprint (runtime override), unavailable mechanism is refused
    fake.unavailable.store(true, Ordering::SeqCst);
    let r = ap
        .call(Request::SetQuickUnlock {
            account: alice(),
            enable: true,
            method: Some(QuickMethod::Fprint),
            pin: None,
            lifetime_secs: None,
        })
        .await;
    assert!(matches!(
        r,
        Response::Error {
            code: ErrorCode::Unsupported,
            ..
        }
    ));
    fake.unavailable.store(false, Ordering::SeqCst);
    let r = ap
        .call(Request::SetQuickUnlock {
            account: alice(),
            enable: true,
            method: Some(QuickMethod::Fprint),
            pin: None,
            lifetime_secs: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
    ap.call(Request::Lock { account: None }).await;
    assert_eq!(
        status(&mut ap).await.quick_unlock.unwrap().method,
        QuickMethod::Fprint
    );
    assert_eq!(quick(&mut ap, None).await, QuickUnlockOutcome::Unlocked);
    let tail = h.daemon.audit_tail(50);
    assert!(tail.iter().any(|e| {
        e.kind == AuditKind::Unlocked
            && e.detail
                .as_deref()
                .is_some_and(|d| d.contains("quick-fprint"))
    }));
}

#[tokio::test]
async fn not_enabled_is_unavailable() {
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    assert!(status(&mut ap).await.quick_unlock.is_none());
    ap.call(Request::Lock { account: None }).await;
    assert!(matches!(
        quick(&mut ap, Some("1234")).await,
        QuickUnlockOutcome::Unavailable { .. }
    ));
    // per-account override of the global enable
    let h = H::start(
        &cfg(CFG_PIN).replace("default = true", "default = true\nquick_unlock = false"),
        MockFactory::new().unlocked(),
    )
    .await;
    let mut ap = h.approver().await;
    assert!(status(&mut ap).await.quick_unlock.is_none());
}

// ---- login with device (mock) ----

async fn start_login(ap: &mut Client) -> (u64, uuid::Uuid) {
    let id = ap.send(Request::LoginStart { account: alice() }).await;
    let Response::LoginPrompt { session, kind } = ap.recv(id).await else {
        panic!()
    };
    assert!(matches!(kind, LoginPromptKind::ChooseMethod { ref methods } if methods.len() == 2));
    (id, session)
}

#[tokio::test]
async fn device_login_flow() {
    let h = H::start(BASE_CONFIG, MockFactory::new().with_device_login(true, 100)).await;
    let mut ap = h.approver().await;
    let (id, session) = start_login(&mut ap).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("device"),
    })
    .await;
    let Response::LoginPrompt {
        kind:
            LoginPromptKind::DeviceApproval {
                fingerprint,
                timeout_secs,
            },
        ..
    } = ap.recv(id).await
    else {
        panic!("expected the fingerprint prompt")
    };
    assert_eq!(fingerprint, MOCK_FINGERPRINT);
    assert_eq!(timeout_secs, 300);
    assert!(matches!(
        ap.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Done,
            ..
        }
    ));
    assert_eq!(status(&mut ap).await.status, BackendStatus::Unlocked);
    // no master password was ever requested: the mock would have prompted
}

#[tokio::test]
async fn device_login_denied_cancelled_and_timeout() {
    // denied
    let h = H::start(BASE_CONFIG, MockFactory::new().with_device_login(false, 50)).await;
    let mut ap = h.approver().await;
    let (id, session) = start_login(&mut ap).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("device"),
    })
    .await;
    let _ = ap.recv(id).await; // fingerprint
    let Response::LoginPrompt {
        kind: LoginPromptKind::Failed { message },
        ..
    } = ap.recv(id).await
    else {
        panic!()
    };
    assert!(message.contains("denied"), "{message}");
    assert_eq!(status(&mut ap).await.status, BackendStatus::LoggedOut);

    // cancelled while waiting
    let h = H::start(
        BASE_CONFIG,
        MockFactory::new().with_device_login(true, 60_000),
    )
    .await;
    let mut ap = h.approver().await;
    let (id, session) = start_login(&mut ap).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("device"),
    })
    .await;
    let _ = ap.recv(id).await;
    assert_eq!(
        ap.call(Request::LoginCancel { session }).await,
        Response::Ok
    );
    let Response::LoginPrompt {
        kind: LoginPromptKind::Failed { message },
        ..
    } = ap.recv(id).await
    else {
        panic!()
    };
    assert!(message.contains("cancel"), "{message}");

    // timeout (config)
    let h = H::start(
        &format!("device_login_timeout_secs = 1\n{BASE_CONFIG}"),
        MockFactory::new().with_device_login(true, 60_000),
    )
    .await;
    let mut ap = h.approver().await;
    let (id, session) = start_login(&mut ap).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("device"),
    })
    .await;
    let Response::LoginPrompt {
        kind: LoginPromptKind::DeviceApproval { timeout_secs, .. },
        ..
    } = ap.recv(id).await
    else {
        panic!()
    };
    assert_eq!(timeout_secs, 1);
    let Response::LoginPrompt {
        kind: LoginPromptKind::Failed { message },
        ..
    } = ap.recv(id).await
    else {
        panic!()
    };
    assert!(message.contains("timed out"), "{message}");
}

#[tokio::test]
async fn device_login_then_password_choice_still_works() {
    let h = H::start(BASE_CONFIG, MockFactory::new().with_device_login(true, 10)).await;
    let mut ap = h.approver().await;
    let (id, session) = start_login(&mut ap).await;
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new("password"),
    })
    .await;
    let Response::LoginPrompt { session, kind } = ap.recv(id).await else {
        panic!()
    };
    assert_eq!(kind, LoginPromptKind::MasterPassword);
    ap.call(Request::LoginInput {
        session,
        value: SecretValue::new(secrets::MASTER_PASSWORD),
    })
    .await;
    assert!(matches!(
        ap.recv(id).await,
        Response::LoginPrompt {
            kind: LoginPromptKind::Done,
            ..
        }
    ));
}

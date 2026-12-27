//! `[approver] hello_confirm` (ADR 0040 point 12): allowing decisions need a verification by the
//! daemon. The verifier is injected, so the logic runs on every platform. Mock backend, dummy
//! data only.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use sesa_core::config::HelloConfirm;
use sesa_core::duration::GrantDuration;
use sesa_core::item_policy::ConfirmMode;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::consent::{Availability, Consent, ConsentVerifier};

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";

struct Fake {
    answer: Mutex<Consent>,
    asked: Mutex<Vec<String>>,
    availability: Mutex<Availability>,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(Consent::Verified),
            asked: Mutex::default(),
            availability: Mutex::new(Availability::Available),
        })
    }
    fn set(&self, c: Consent) {
        *self.answer.lock().unwrap() = c;
    }
    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    fn last(&self) -> String {
        self.asked
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait]
impl ConsentVerifier for Fake {
    async fn verify(&self, message: &str) -> Consent {
        self.asked.lock().unwrap().push(message.to_owned());
        self.answer.lock().unwrap().clone()
    }
    async fn availability(&self) -> Availability {
        self.availability.lock().unwrap().clone()
    }
}

async fn start(extra: &str) -> (H, Arc<Fake>) {
    let fake = Fake::new();
    let f = fake.clone();
    let h = H::start_opts(
        &format!("{BASE_CONFIG}{extra}"),
        MockFactory::new().unlocked(),
        None,
        move |o| o.consent = Some(f),
    )
    .await;
    (h, fake)
}

/// `[approver]` is the last section of `BASE_CONFIG`.
const ON: &str = "hello_confirm = true\n";

fn refused(r: &Response, needle: &str) {
    match r {
        Response::Error { code, message } => {
            assert_eq!(*code, ErrorCode::Forbidden, "{message}");
            assert!(message.contains(needle), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn pending_ids(ap: &mut Client) -> Vec<sesa_core::ids::RequestId> {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests.iter().map(|p| p.id).collect()
}

async fn grant_count(ap: &mut Client) -> usize {
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    grants.len()
}

#[tokio::test]
async fn allowing_needs_verification_and_denying_does_not() {
    let (h, fake) = start(ON).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    assert_eq!(fake.count(), 1, "the pairing approval was verified");
    assert!(fake.last().contains("Claude") && fake.last().contains("pairing"));

    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("pending")
    };
    // cancelled and unavailable: nothing is applied, the request stays pending
    for (answer, needle) in [
        (Consent::Canceled("dismissed".into()), "stays pending"),
        (Consent::Unavailable("not set up".into()), "not set up"),
    ] {
        fake.set(answer);
        let r = ap
            .decide_raw(
                request_id,
                true,
                GrantDuration::For(3600),
                Some(3600),
                None,
                None,
            )
            .await;
        refused(&r, needle);
        assert_eq!(pending_ids(&mut ap).await, [request_id]);
        assert_eq!(grant_count(&mut ap).await, 0);
    }
    let asked = fake.last();
    assert!(
        asked.contains("Claude") && asked.contains("demo-login") && asked.contains("1h"),
        "{asked}"
    );

    fake.set(Consent::Verified);
    ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    assert_eq!(grant_count(&mut ap).await, 1);

    // a decision that is no longer open is not asked about
    let n = fake.count();
    let r = ap
        .decide_raw(request_id, true, GrantDuration::Once, None, None, None)
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ),
        "{r:?}"
    );
    assert_eq!(fake.count(), n);

    // deny never asks, and works although Hello does not
    fake.set(Consent::Unavailable("gone".into()));
    let r = ap
        .call(Request::SetItemPolicy {
            item: LOGIN.into(),
            confirm: ConfirmMode::Always,
        })
        .await;
    assert!(matches!(r, Response::ItemPolicy { .. }), "{r:?}");
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("pending")
    };
    ap.decide(request_id, false, GrantDuration::Once, None)
        .await;
    assert_eq!(fake.count(), n, "stricter policy and deny ask nothing");

    // removing the confirmation is a widening
    let r = ap
        .call(Request::SetItemPolicy {
            item: LOGIN.into(),
            confirm: ConfirmMode::Off,
        })
        .await;
    refused(&r, "gone");
    assert!(fake.last().contains("demo-login"), "{}", fake.last());

    let details: Vec<String> = h
        .daemon
        .audit_tail(1000)
        .into_iter()
        .filter(|e| e.kind == AuditKind::HelloConfirm)
        .filter_map(|e| e.detail)
        .collect();
    for result in ["result=verified", "result=cancelled", "result=unavailable"] {
        assert!(details.iter().any(|d| d.starts_with(result)), "{details:?}");
    }
}

#[tokio::test]
async fn switching_it_off_is_held_and_accepting_needs_verification() {
    let (h, fake) = start(ON).await;
    let mut ap = h.approver().await;
    let toml = std::fs::read_to_string(&h.config_path)
        .unwrap()
        .replace("hello_confirm = true", "hello_confirm = false");
    std::fs::write(&h.config_path, toml).unwrap();
    h.daemon.reload_config().await.unwrap();
    assert_eq!(
        h.daemon.config().approver.hello_confirm,
        HelloConfirm::On,
        "held"
    );
    let p = h.daemon.config_pending().expect("held change");

    fake.set(Consent::Canceled("dismissed".into()));
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash.clone(),
            accept: true,
        })
        .await;
    refused(&r, "dismissed");
    assert!(
        fake.last().contains("approver.hello_confirm"),
        "{}",
        fake.last()
    );
    assert_eq!(h.daemon.config().approver.hello_confirm, HelloConfirm::On);
    // an unknown hash is answered without a dialog and never passes
    let n = fake.count();
    let r = ap
        .call(Request::ConfigDecide {
            hash: "0".repeat(64),
            accept: true,
        })
        .await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "{r:?}"
    );
    assert_eq!(fake.count(), n);

    fake.set(Consent::Verified);
    let r = ap
        .call(Request::ConfigDecide {
            hash: p.hash,
            accept: true,
        })
        .await;
    assert!(
        matches!(r, Response::ConfigPending { pending: None }),
        "{r:?}"
    );
    assert_eq!(h.daemon.config().approver.hello_confirm, HelloConfirm::Off);
}

async fn hello_warning(ap: &mut Client) -> Option<String> {
    let r = ap.call(Request::StatusReport { window: None }).await;
    let Response::StatusReport { report } = r else {
        panic!("{r:?}")
    };
    report.approver.hello_warning
}

/// `"auto"` (the default): asked when the user can be asked or the state is unclear, not when
/// Windows Hello is not set up.
#[tokio::test]
async fn auto_asks_unless_there_is_no_hello() {
    let (h, fake) = start("").await;
    assert_eq!(h.daemon.config().approver.hello_confirm, HelloConfirm::Auto);
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    assert_eq!(fake.count(), 1);
    assert_eq!(hello_warning(&mut ap).await, None);

    // busy or unknown: fail closed
    *fake.availability.lock().unwrap() = Availability::Unknown("busy".into());
    fake.set(Consent::Unavailable("busy".into()));
    let Response::AccessPending { request_id } = agent.access(LOGIN, MAP, false).await else {
        panic!("pending")
    };
    let r = ap
        .decide_raw(request_id, true, GrantDuration::Once, None, None, None)
        .await;
    refused(&r, "busy");
    assert!(
        hello_warning(&mut ap)
            .await
            .unwrap()
            .contains("nothing can be allowed")
    );

    // not set up: allowed without it, with a warning
    *fake.availability.lock().unwrap() = Availability::Absent("not set up".into());
    let n = fake.count();
    ap.decide(request_id, true, GrantDuration::For(3600), Some(3600))
        .await;
    assert_eq!((fake.count(), grant_count(&mut ap).await), (n, 1));
    let warning = hello_warning(&mut ap).await.unwrap();
    assert!(warning.contains("not protected"), "{warning}");
}

#[tokio::test]
async fn switched_off_never_asks_and_warns() {
    let (h, fake) = start("hello_confirm = false\n").await;
    let mut ap = h.approver().await;
    let _ = h.pair(&mut ap, "Claude").await;
    assert_eq!(fake.count(), 0);
    assert!(
        hello_warning(&mut ap)
            .await
            .unwrap()
            .contains("hello_confirm = false")
    );
}

//! The automatic grant of an agent-created secret (ADR 0032): `[inbox] auto_grant` modes,
//! inherited bindings, adjustment while placing, failed placement, bulk placement and discard.
//! Mock backend, dummy data only.
// Some tests are Unix only (relay side, shell scripts, file modes).
#![cfg_attr(windows, allow(unused_imports, unused_variables, dead_code))]

mod common;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::*;
use sesa_core::config::AutoGrant;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::{GrantId, SecretId};
use sesa_core::model::{AuditKind, Grant, GrantStatus};
use sesa_core::secret::{
    CustomFieldKind, CustomFieldSpec, GenSpec, NewItemKind, NewItemSpec, PlacementHints,
    SecretTarget,
};
use sesa_ipc::proto::*;
use sesad::Clock;
use sesad::accounts::MockFactory;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const CONTAINER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn spec(name: &str) -> NewItemSpec {
    NewItemSpec {
        name: name.into(),
        kind: NewItemKind::Login,
        username: Some("admin".into()),
        uris: vec![],
        notes: None,
        fields: vec![CustomFieldSpec {
            name: "site".into(),
            value: "dc1".into(),
            kind: CustomFieldKind::Text,
        }],
        hints: PlacementHints::default(),
    }
}

async fn create_target(agent: &mut Client, target: SecretTarget) -> Response {
    agent
        .call(Request::CreateSecret {
            target,
            generate: Some(GenSpec::default()),
            value: None,
            captured: false,
            source: None,
            purpose: "integration test".into(),
            binary: false,
        })
        .await
}

async fn create_new(agent: &mut Client, name: &str) -> (SecretId, Option<GrantId>, Response) {
    let r = create_target(
        agent,
        SecretTarget::New {
            item: spec(name),
            field: "password".into(),
        },
    )
    .await;
    match &r {
        Response::SecretCreated {
            secret_id,
            grant_id,
            ..
        } => (*secret_id, *grant_id, r.clone()),
        other => panic!("{other:?}"),
    }
}

async fn create_existing(agent: &mut Client) -> (SecretId, Option<GrantId>) {
    let r = create_target(
        agent,
        SecretTarget::Existing {
            item: LOGIN.into(),
            field: "password".into(),
        },
    )
    .await;
    match r {
        Response::SecretCreated {
            secret_id,
            grant_id,
            ..
        } => (secret_id, grant_id),
        other => panic!("{other:?}"),
    }
}

async fn grants(ap: &mut Client) -> Vec<Grant> {
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    grants
}

async fn grant(ap: &mut Client, id: GrantId) -> Grant {
    grants(ap)
        .await
        .into_iter()
        .find(|g| g.id == id)
        .expect("grant")
}

async fn place(ap: &mut Client, id: SecretId, p: Placement) -> Response {
    ap.call(Request::InboxPlace {
        secret_id: id,
        placement: p,
    })
    .await
}

fn is_placed(r: &Response) -> bool {
    matches!(r, Response::Placed { .. })
}

fn adjust(keep: bool, expires: Option<GrantDuration>, confirm: bool) -> Placement {
    Placement {
        auto_grant: Some(AutoGrantAdjust {
            keep,
            expires_in: expires,
            confirm_each_use: confirm,
        }),
        ..Default::default()
    }
}

fn cfg(mode: &str) -> String {
    format!(
        "{BASE_CONFIG}\n[inbox]\nauto_grant = \"{mode}\"\nexisting_item_grant_expiry = \"2h\"\n"
    )
}

async fn start(mode: &str) -> H {
    H::start(&cfg(mode), MockFactory::new().unlocked()).await
}

fn audit_details(h: &H, kind: AuditKind) -> Vec<String> {
    h.daemon
        .audit_tail(1000)
        .into_iter()
        .filter(|e| e.kind == kind)
        .map(|e| e.detail.unwrap_or_default())
        .collect()
}

async fn inbox(ap: &mut Client) -> Vec<InboxEntry> {
    let Response::Inbox { entries } = ap.call(Request::InboxList).await else {
        panic!()
    };
    entries
}

#[tokio::test]
async fn unlimited_is_the_default_and_survives_placement() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.expect("auto grant");
    let g = grant(&mut ap, gid).await;
    assert_eq!(g.status, GrantStatus::Active);
    assert!(g.expires_at.is_none() && !g.confirm_each_use);
    let e = inbox(&mut ap).await.remove(0);
    let info = e.auto_grant.expect("summary");
    assert_eq!(info.grant_id, gid);
    assert_eq!(e.auto_grant_setting.unwrap().mode, AutoGrant::Unlimited);
    assert!(is_placed(&place(&mut ap, sid, Placement::default()).await));
    assert_eq!(grant(&mut ap, gid).await.status, GrantStatus::Active);
}

#[tokio::test]
async fn until_placed_revokes_at_placement() {
    let h = start("until_placed").await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.unwrap();
    assert_eq!(grant(&mut ap, gid).await.status, GrantStatus::Active);
    assert!(is_placed(&place(&mut ap, sid, Placement::default()).await));
    assert_eq!(grant(&mut ap, gid).await.status, GrantStatus::Revoked);
}

#[tokio::test]
async fn until_placed_keeps_the_grant_when_the_approver_says_keep() {
    let h = start("until_placed").await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.unwrap();
    let p = adjust(true, Some(GrantDuration::For(3600)), false);
    assert!(is_placed(&place(&mut ap, sid, p).await));
    let g = grant(&mut ap, gid).await;
    assert_eq!(g.status, GrantStatus::Active);
    assert!(g.expires_at.is_some());
}

#[tokio::test]
async fn off_creates_no_grant_and_says_so() {
    let h = start("off").await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, r) = create_new(&mut agent, "sw1 admin").await;
    assert!(gid.is_none());
    let Response::SecretCreated { hint, .. } = r else {
        panic!()
    };
    let hint = hint.expect("hint");
    assert!(hint.contains("request access") && hint.contains(&sid.to_string()));
    assert!(grants(&mut ap).await.is_empty());
    let e = inbox(&mut ap).await.remove(0);
    assert!(e.auto_grant.is_none());
    assert_eq!(e.auto_grant_setting.unwrap().mode, AutoGrant::Off);
    // the audit record names the mode
    assert!(
        audit_details(&h, AuditKind::SecretCreated)
            .iter()
            .any(|d| d.contains("auto_grant=off"))
    );
    // placing works and does not invent a grant
    assert!(is_placed(&place(&mut ap, sid, Placement::default()).await));
    assert!(grants(&mut ap).await.is_empty());
}

#[tokio::test]
async fn existing_item_proposal_follows_the_mode_too() {
    for (mode, want_grant) in [("unlimited", true), ("until_placed", true), ("off", false)] {
        let h = start(mode).await;
        let mut ap = h.approver().await;
        let (mut agent, _) = h.pair(&mut ap, "Claude").await;
        let (sid, gid) = create_existing(&mut agent).await;
        assert_eq!(gid.is_some(), want_grant, "{mode}");
        let e = inbox(&mut ap).await.remove(0);
        assert_eq!(e.auto_grant.is_some(), want_grant, "{mode}");
        assert_eq!(
            e.auto_grant_setting.unwrap().existing_expiry_secs,
            7200,
            "{mode}"
        );
        // the grant targets the real field of the real item: the approver limits it
        let p = adjust(true, Some(GrantDuration::For(7200)), true);
        assert!(is_placed(&place(&mut ap, sid, p).await), "{mode}");
        if let Some(gid) = gid {
            let g = grant(&mut ap, gid).await;
            assert!(g.expires_at.is_some() && g.confirm_each_use, "{mode}");
            assert_eq!(g.status, GrantStatus::Active);
        }
    }
}

#[tokio::test]
async fn adjust_keep_with_expiry_and_confirm_is_audited_and_announced() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.unwrap();
    let before = h.clock.now();
    let p = adjust(true, Some(GrantDuration::For(86_400)), true);
    assert!(is_placed(&place(&mut ap, sid, p).await));
    let g = grant(&mut ap, gid).await;
    assert!(g.confirm_each_use);
    let exp = g.expires_at.unwrap();
    assert!(exp >= before + chrono::Duration::seconds(86_390));
    assert!(exp <= before + chrono::Duration::seconds(86_410));
    let det = audit_details(&h, AuditKind::GrantUpdated);
    assert!(
        det.iter().any(|d| d.contains("adjusted at placement")),
        "{det:?}"
    );
    // never: the expiry is cleared again
    let (sid2, gid2, _) = create_new(&mut agent, "sw2 admin").await;
    let p = adjust(true, Some(GrantDuration::Unlimited), false);
    assert!(is_placed(&place(&mut ap, sid2, p).await));
    assert!(grant(&mut ap, gid2.unwrap()).await.expires_at.is_none());
}

#[tokio::test]
async fn adjust_revoke_ends_the_agent_access() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.unwrap();
    assert!(is_placed(
        &place(&mut ap, sid, adjust(false, None, false)).await
    ));
    assert_eq!(grant(&mut ap, gid).await.status, GrantStatus::Revoked);
    let det = audit_details(&h, AuditKind::GrantRevoked);
    assert!(
        det.iter().any(|d| d.contains("adjusted at placement")),
        "{det:?}"
    );
}

#[tokio::test]
async fn invalid_adjustments_are_refused_before_placing() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let r = place(&mut ap, sid, adjust(true, Some(GrantDuration::Once), false)).await;
    assert!(
        matches!(
            r,
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ),
        "{r:?}"
    );
    // still in the inbox, grant untouched
    assert_eq!(inbox(&mut ap).await.len(), 1);
    assert_eq!(
        grant(&mut ap, gid.unwrap()).await.status,
        GrantStatus::Active
    );
}

#[tokio::test]
async fn failed_placement_leaves_the_grant_untouched() {
    let h = start("until_placed").await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let gid = gid.unwrap();
    // an unknown organization: the placement fails
    let mut p = adjust(false, None, false);
    p.org = Some("no-such-org".into());
    let r = place(&mut ap, sid, p).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
    let g = grant(&mut ap, gid).await;
    assert_eq!(g.status, GrantStatus::Active);
    assert!(g.expires_at.is_none());
    assert_eq!(inbox(&mut ap).await.len(), 1);
}

#[tokio::test]
async fn each_entry_of_a_bulk_placement_applies_the_choice() {
    let h = start("until_placed").await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let mut ids = Vec::new();
    for n in ["a", "b", "c"] {
        let (s, g, _) = create_new(&mut agent, &format!("sw {n}")).await;
        ids.push((s, g.unwrap()));
    }
    for (s, _) in &ids {
        let p = adjust(true, Some(GrantDuration::For(3600)), true);
        assert!(is_placed(&place(&mut ap, *s, p).await));
    }
    for (_, g) in ids {
        let g = grant(&mut ap, g).await;
        assert_eq!(g.status, GrantStatus::Active);
        assert!(g.confirm_each_use && g.expires_at.is_some());
    }
}

#[tokio::test]
async fn discard_still_revokes_the_grant() {
    for mode in ["unlimited", "until_placed"] {
        let h = start(mode).await;
        let mut ap = h.approver().await;
        let (mut agent, _) = h.pair(&mut ap, "Claude").await;
        let (sid, gid, _) = create_new(&mut agent, "sw1 admin").await;
        let r = ap.call(Request::InboxDiscard { secret_id: sid }).await;
        assert_eq!(r, Response::Ok);
        assert_eq!(
            grant(&mut ap, gid.unwrap()).await.status,
            GrantStatus::Revoked
        );
    }
}

// ---- inherited bindings ----

#[cfg(unix)]
fn fake_docker(dir: &Path, inside: &Path) -> PathBuf {
    let path = dir.join("fake-docker");
    let body = format!(
        "#!/bin/sh\ncat <<'JSON'\n\
[{{\"Id\":\"{CONTAINER_ID}\",\"Name\":\"/shop-web-1\",\"Image\":\"sha256:{digest}\",\
\"Config\":{{\"Image\":\"ghcr.io/acme/app:1.2\",\"Env\":[\"TOKEN=dummy-not-read\"],\
\"Labels\":{{\"com.docker.compose.project\":\"shop\",\"com.docker.compose.service\":\"web\"}}}},\
\"Mounts\":[{{\"Type\":\"bind\",\"Source\":\"/host/projects/shop\",\"Destination\":\"{inside}\"}}]}}]\n\
JSON\n",
        digest = "ab".repeat(32),
        inside = inside.display()
    );
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[tokio::test]
async fn bindings_of_a_container_caller_are_inherited() {
    let proc = tempfile::tempdir().unwrap();
    let tools = tempfile::tempdir().unwrap();
    let cli = fake_docker(tools.path(), &std::env::current_dir().unwrap());
    let cfg = format!(
        "{BASE_CONFIG}\n[containers]\nruntime_cli = \"{}\"\n",
        cli.display()
    );
    let root = proc.path().to_owned();
    let h = H::start_opts(&cfg, MockFactory::new().unlocked(), None, move |o| {
        o.container_proc_root = root;
    })
    .await;
    let mut ap = h.approver().await;
    // pair and create from inside the (fake) container
    let d = proc.path().join(std::process::id().to_string());
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("cgroup"),
        format!("0::/system.slice/docker-{CONTAINER_ID}.scope\n"),
    )
    .unwrap();
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (_, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let g = grant(&mut ap, gid.unwrap()).await;
    let b = g.bindings.container.expect("container binding");
    assert_eq!(b.compose_service.as_deref(), Some("web"));
    assert_eq!(b.compose_project.as_deref(), Some("shop"));
    // the list shows the bindings read-only
    let e = inbox(&mut ap).await.remove(0);
    assert!(
        e.auto_grant
            .unwrap()
            .bindings_summary
            .contains("compose_service=web")
    );
}

#[tokio::test]
async fn a_host_caller_gets_no_bindings() {
    let h = H::unlocked().await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let (_, gid, _) = create_new(&mut agent, "sw1 admin").await;
    let g = grant(&mut ap, gid.unwrap()).await;
    assert!(g.bindings.is_empty(), "{:?}", g.bindings);
}

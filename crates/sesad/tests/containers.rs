//! Callers in local containers (ADR 0031): detection through a fake `/proc`, details from a fake
//! `docker` CLI (canned JSON, dummy data), path translation, container bindings, and the refusal
//! of the approver role from a container. Mock backend, no real container runtime.
// Unix only: a fake `/proc` and shell scripts as container CLIs.
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::*;
use sesa_core::container::{ContainerBinding, ContainerRuntime};
use sesa_core::duration::GrantDuration;
use sesa_core::ids::RequestId;
use sesa_core::model::{AuditKind, Bindings, CallerContext};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;

const LOGIN: &str = "vw://home/alice/personal/demo-login";
const MAP: &str = "DB_USER=username, DB_PASS=password";
const CONTAINER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn own_pid() -> u32 {
    std::process::id()
}

/// A fake `docker` that prints one canned inspect document (dummy data); its only bind mount
/// maps `inside` (a path inside the container) to `/host/projects/shop`.
fn fake_docker(dir: &Path, inside: &Path, fail: bool) -> PathBuf {
    let path = dir.join("fake-docker");
    let body = if fail {
        "#!/bin/sh\nexit 1\n".to_owned()
    } else {
        format!(
            "#!/bin/sh\ncat <<'JSON'\n\
[{{\"Id\":\"{CONTAINER_ID}\",\"Name\":\"/shop-web-1\",\"Image\":\"sha256:{digest}\",\
\"Config\":{{\"Image\":\"ghcr.io/acme/app:1.2\",\"Env\":[\"TOKEN=dummy-not-read\"],\
\"Labels\":{{\"com.docker.compose.project\":\"shop\",\"com.docker.compose.service\":\"web\"}}}},\
\"Mounts\":[{{\"Type\":\"bind\",\"Source\":\"/host/projects/shop\",\"Destination\":\"{inside}\"}}]}}]\n\
JSON\n",
            digest = "ab".repeat(32),
            inside = inside.display()
        )
    };
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

struct World {
    h: H,
    proc: tempfile::TempDir,
    _tools: tempfile::TempDir,
}

impl World {
    /// `inside`: the path the fake mount maps (the test process runs in the current directory,
    /// so the current directory is covered, or not).
    async fn new(inside: &Path, fail_inspect: bool) -> Self {
        let proc = tempfile::tempdir().unwrap();
        let tools = tempfile::tempdir().unwrap();
        let cli = fake_docker(tools.path(), inside, fail_inspect);
        let cfg = format!(
            "{BASE_CONFIG}\n[containers]\nruntime_cli = \"{}\"\n",
            cli.display()
        );
        let root = proc.path().to_owned();
        let h = H::start_opts(&cfg, MockFactory::new().unlocked(), None, move |o| {
            o.container_proc_root = root;
        })
        .await;
        Self {
            h,
            proc,
            _tools: tools,
        }
    }

    async fn covering() -> Self {
        Self::new(&std::env::current_dir().unwrap(), false).await
    }

    /// From now on the test process looks like a process of a docker container.
    fn enter_container(&self) {
        let d = self.proc.path().join(own_pid().to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("cgroup"),
            format!("0::/system.slice/docker-{CONTAINER_ID}.scope\n"),
        )
        .unwrap();
    }
}

async fn pending_caller(ap: &mut Client, id: RequestId) -> CallerContext {
    let Response::Pending { requests } = ap.call(Request::ListPending).await else {
        panic!()
    };
    requests
        .into_iter()
        .find(|p| p.id == id)
        .expect("pending")
        .caller
}

async fn decide_with(ap: &mut Client, id: RequestId, bindings: Option<Bindings>) -> Response {
    ap.call(Request::Decide {
        request_id: id,
        approve: true,
        duration: GrantDuration::For(3600),
        renew_secs: Some(3600),
        mapping: None,
        bindings,
        note: None,
        output_mode: None,
        command_pattern: None,
        extend_grant: None,
        item: None,
        groups: Default::default(),
        scope: None,
        relay_trust: None,
        confirm_each_use: false,
        remote_trust: None,
    })
    .await
}

fn pending_id(r: &Response) -> Option<RequestId> {
    match r {
        Response::AccessPending { request_id } => Some(*request_id),
        _ => None,
    }
}

fn container_change(b: ContainerBinding) -> GrantChanges {
    GrantChanges {
        container: Some(Some(b)),
        ..Default::default()
    }
}

#[tokio::test]
async fn container_caller_is_enriched_and_translated() {
    let w = World::covering().await;
    let mut ap = w.h.approver().await;
    w.enter_container();
    let (mut agent, _) = w.h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).expect("pending");
    let c = pending_caller(&mut ap, id).await;
    let k = c.container.clone().expect("container detected");
    assert_eq!(k.id, "0123456789ab");
    assert_eq!(k.runtime, ContainerRuntime::Docker);
    assert!(k.inspected);
    assert_eq!(k.name.as_deref(), Some("shop-web-1"));
    assert_eq!(k.image.as_deref(), Some("ghcr.io/acme/app:1.2"));
    assert_eq!(k.compose_project.as_deref(), Some("shop"));
    assert_eq!(k.compose_service.as_deref(), Some("web"));
    // the in-container cwd is kept, the caller's cwd is the host path of the bind mount
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(k.cwd_inside.as_deref(), Some(cwd.as_path()));
    assert_eq!(c.cwd.as_deref(), Some(Path::new("/host/projects/shop")));
    // an in-container executable path never matches a host anchor binding
    assert!(c.anchor_exe.is_none());
    assert!(c.summary().contains("container 0123456789ab (docker)"));

    // approve bound to the compose service (what the approver window proposes)
    let binding = k.suggested_binding();
    assert_eq!(
        binding.as_ref().and_then(|b| b.compose_service.as_deref()),
        Some("web")
    );
    let r = decide_with(
        &mut ap,
        id,
        Some(Bindings {
            container: binding.clone(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r, Response::Ok);
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].bindings.container, binding);
    // the grant covers the next request from the same container
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
    // narrow the grant to another image: this container no longer matches
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: grants[0].id,
            changes: container_change(ContainerBinding {
                image: Some("docker.io/other/*".into()),
                ..Default::default()
            }),
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    assert!(
        pending_id(&agent.access(LOGIN, MAP, false).await).is_some(),
        "a different image must ask again"
    );
    // an image without a tag matches this container (any tag)
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: grants[0].id,
            changes: container_change(ContainerBinding {
                image: Some("ghcr.io/acme/app".into()),
                ..Default::default()
            }),
        })
        .await;
    assert!(matches!(r, Response::GrantUpdated { .. }), "{r:?}");
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
    // clearing the binding works as well
    let r = ap
        .call(Request::UpdateGrant {
            grant_id: grants[0].id,
            changes: GrantChanges {
                container: Some(None),
                ..Default::default()
            },
        })
        .await;
    let Response::GrantUpdated { grant } = r else {
        panic!("{r:?}")
    };
    assert!(grant.bindings.container.is_none());
    // audit lines name the container
    let tail = w.h.daemon.audit_tail(1000);
    assert!(
        tail.iter().any(|e| e
            .caller
            .as_deref()
            .is_some_and(|c| c.contains("container 0123456789ab")
                && c.contains("image=ghcr.io/acme/app:1.2"))),
        "{tail:?}"
    );
}

#[tokio::test]
async fn container_binding_never_matches_a_host_caller() {
    let w = World::covering().await;
    let mut ap = w.h.approver().await;
    // a host caller (no container): the grant is bound to a container
    let (mut agent, _) = w.h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).unwrap();
    assert!(pending_caller(&mut ap, id).await.container.is_none());
    let r = decide_with(
        &mut ap,
        id,
        Some(Bindings {
            container: Some(ContainerBinding {
                compose_service: Some("web".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r, Response::Ok);
    assert!(
        pending_id(&agent.access(LOGIN, MAP, false).await).is_some(),
        "a container binding must not match a caller outside any container"
    );
}

#[tokio::test]
async fn grant_without_container_binding_serves_a_container_caller() {
    let w = World::covering().await;
    let mut ap = w.h.approver().await;
    w.enter_container();
    let (mut agent, _) = w.h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).unwrap();
    assert!(pending_caller(&mut ap, id).await.container.is_some());
    assert_eq!(decide_with(&mut ap, id, None).await, Response::Ok);
    // no container binding: the grant keeps working for a caller in a container (ADR 0031)
    assert!(matches!(
        agent.access(LOGIN, MAP, false).await,
        Response::AccessGranted { .. }
    ));
}

#[tokio::test]
async fn unmapped_cwd_is_container_internal_and_matches_no_host_prefix() {
    // the fake mount covers a path that is not the test process's cwd
    let w = World::new(Path::new("/elsewhere"), false).await;
    let mut ap = w.h.approver().await;
    w.enter_container();
    let (mut agent, _) = w.h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).unwrap();
    let c = pending_caller(&mut ap, id).await;
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(c.cwd, None, "no mount covers the cwd");
    assert_eq!(
        c.container.unwrap().cwd_inside.as_deref(),
        Some(cwd.as_path())
    );
    // a grant bound to that very path (which exists on the host) does not match the caller
    let r = decide_with(
        &mut ap,
        id,
        Some(Bindings {
            cwd_prefix: Some(cwd),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r, Response::Ok);
    assert!(
        pending_id(&agent.access(LOGIN, MAP, false).await).is_some(),
        "an unmapped container path must not match a host cwd_prefix"
    );
}

#[tokio::test]
async fn failing_inspect_leaves_id_and_runtime_only() {
    let w = World::new(Path::new("/x"), true).await;
    let mut ap = w.h.approver().await;
    w.enter_container();
    let (mut agent, _) = w.h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).unwrap();
    let c = pending_caller(&mut ap, id).await;
    assert!(c.summary().contains("details unavailable"));
    let k = c.container.unwrap();
    assert_eq!(k.id, "0123456789ab");
    assert!(!k.inspected);
    assert!(k.image.is_none() && k.mounts.is_empty());
    // unknown attributes never match a binding
    let r = decide_with(
        &mut ap,
        id,
        Some(Bindings {
            container: Some(ContainerBinding {
                image: Some("*".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r, Response::Ok);
    assert!(pending_id(&agent.access(LOGIN, MAP, false).await).is_some());
}

#[tokio::test]
async fn inspect_off_never_runs_the_cli() {
    let proc = tempfile::tempdir().unwrap();
    let tools = tempfile::tempdir().unwrap();
    let marker = tools.path().join("ran");
    let cli = tools.path().join("cli");
    std::fs::write(
        &cli,
        format!("#!/bin/sh\ntouch {}\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = format!(
        "{BASE_CONFIG}\n[containers]\ninspect = \"off\"\nruntime_cli = \"{}\"\n",
        cli.display()
    );
    let root = proc.path().to_owned();
    let h = H::start_opts(&cfg, MockFactory::new().unlocked(), None, move |o| {
        o.container_proc_root = root;
    })
    .await;
    let mut ap = h.approver().await;
    let d = proc.path().join(own_pid().to_string());
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("cgroup"), format!("0::/docker/{CONTAINER_ID}\n")).unwrap();
    let (mut agent, _) = h.pair(&mut ap, "Claude").await;
    let id = pending_id(&agent.access(LOGIN, MAP, false).await).unwrap();
    let k = pending_caller(&mut ap, id).await.container.unwrap();
    assert_eq!(k.runtime, ContainerRuntime::Docker);
    assert!(!k.inspected);
    assert!(!marker.exists());
}

#[tokio::test]
async fn approver_role_is_refused_from_a_container() {
    let w = World::covering().await;
    w.enter_container();
    let (_, reply) = Client::connect(
        w.h.daemon.socket_path(),
        ClientAuth::Approver {
            secret: SecretValue::new(w.h.secret()),
        },
    )
    .await;
    let HelloReply::Rejected { code, message } = reply else {
        panic!("the approver role must not be available from a container: {reply:?}");
    };
    assert_eq!(code, ErrorCode::Forbidden);
    assert!(message.contains("container"), "{message}");
    assert!(
        w.h.daemon
            .audit_tail(100)
            .iter()
            .any(|e| e.kind == AuditKind::ApproverSessionDenied
                && e.detail.as_deref().is_some_and(|d| d.contains("container")))
    );
}

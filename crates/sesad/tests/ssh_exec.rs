//! `ssh_exec` support in the daemon (ADR 0038, X1): announced executions, the approver line,
//! the one-shot ssh-agent socket (lists one key, signs only after the approval of exactly the
//! announced command, ends with the connection) and the audit record. Throwaway keys.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: a shell script stands in for `ssh-keyscan` (Windows uses the System32 program).
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::*;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::sshagent::wire::{self, put_string, put_u32};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use tokio::net::UnixStream;

const CMD: &str = "ssh web1 systemctl status nginx";

struct TestKey {
    private: PrivateKey,
    text: String,
}

impl TestKey {
    fn new() -> Self {
        let private = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let text = private.to_openssh(LineEnding::LF).unwrap().to_string();
        Self { private, text }
    }
    fn blob(&self) -> Vec<u8> {
        self.private.public_key().to_bytes().unwrap()
    }
    fn fingerprint(&self) -> String {
        self.private.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// A stub `ssh-keyscan` first on PATH: the daemon scans the announced destination (X2).
#[expect(
    unsafe_code,
    reason = "`set_var` is the only way to change `PATH`; done once before other threads read it"
)]
fn keyscan_stub() {
    use std::os::unix::fs::PermissionsExt;
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let dir = std::env::temp_dir().join(format!("sesa-keyscan-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("ssh-keyscan");
        std::fs::write(
            &f,
            "#!/bin/sh\nfor last; do :; done\necho \"$last ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut p = std::ffi::OsString::from(&dir);
        p.push(":");
        p.push(path);
        // SAFETY: set once, before the test starts other threads that read PATH.
        unsafe { std::env::set_var("PATH", p) };
    });
}

async fn start(key: &TestKey) -> H {
    keyscan_stub();
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    b.add_item(MockItem::ssh_key(
        "deploy key",
        &key.text,
        &key.private.public_key().to_openssh().unwrap(),
    ));
    h
}

struct Wire(UnixStream);

impl Wire {
    async fn connect(path: &std::path::Path) -> Self {
        Self(UnixStream::connect(path).await.unwrap())
    }
    async fn raw(&mut self, payload: &[u8]) -> Vec<u8> {
        wire::write_frame(&mut self.0, payload).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), wire::read_frame(&mut self.0))
            .await
            .expect("agent reply timeout")
            .unwrap()
            .expect("agent closed")
    }
    async fn identities(&mut self) -> Vec<Vec<u8>> {
        let r = self.raw(&[wire::REQUEST_IDENTITIES]).await;
        let mut rd = wire::Reader::new(&r);
        assert_eq!(rd.u8().unwrap(), wire::IDENTITIES_ANSWER);
        let n = rd.u32().unwrap();
        (0..n)
            .map(|_| {
                let b = rd.string().unwrap().to_vec();
                let _ = rd.utf8().unwrap();
                b
            })
            .collect()
    }
    async fn sign(&mut self, blob: &[u8], data: &[u8]) -> bool {
        let mut p = vec![wire::SIGN_REQUEST];
        put_string(&mut p, blob);
        put_string(&mut p, data);
        put_u32(&mut p, 0);
        self.raw(&p).await[0] != wire::FAILURE
    }
}

async fn open(agent: &mut Client, key: Option<&str>, command: &str) -> Response {
    agent
        .call(Request::SshExecAgentOpen {
            key: key.map(str::to_owned),
            command: command.to_owned(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: command.split(' ').nth(1).map(str::to_owned),
            wait: false,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await
}

/// The command string the daemon wants approved for an announced execution.
fn cmd_of(r: &Response) -> String {
    let Response::SshExecAgent { command, .. } = r else { panic!("{r:?}") };
    command.clone().expect("command")
}

fn socket_of(r: &Response) -> PathBuf {
    let Response::SshExecAgent { socket, .. } = r else { panic!("{r:?}") };
    socket.clone().expect("socket")
}

/// Asks for the approval of `command` (no secret) and returns the pending request.
async fn ask(agent: &mut Client, ap: &mut Client, command: &str) -> PendingApproval {
    let r = agent
        .call(Request::CaptureCommand {
            command: command.to_owned(),
            cwd: None,
            captures: Vec::new(),
            reason: "check the service".into(),
            wait: false,
        })
        .await;
    assert!(matches!(r, Response::AccessPending { .. }), "{r:?}");
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::CaptureCommand { .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

#[tokio::test]
#[expect(clippy::assert_is_empty, reason = "the assertion is clear as written")]
#[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
async fn the_approver_sees_the_key_the_daemon_derived() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-1").await;
    // vault key
    let r = open(&mut agent, Some("deploy key"), CMD).await;
    let Response::SshExecAgent { fingerprint, key_name, public_key, .. } = &r else {
        panic!("{r:?}")
    };
    assert_eq!(fingerprint.as_deref(), Some(k.fingerprint().as_str()));
    assert_eq!(key_name.as_deref(), Some("deploy key"));
    assert!(public_key.as_deref().unwrap().starts_with("ssh-ed25519 "));
    // the key is bound into the approved string
    let kc = cmd_of(&r);
    assert_eq!(kc, format!("ssh -i {} {}", k.fingerprint(), &CMD[4..]));
    let p = ask(&mut agent, &mut ap, &kc).await;
    let PendingKind::CaptureCommand {
        command, captures, context, vault_login, local_agent, ..
    } = &p.kind
    else {
        panic!()
    };
    assert_eq!(vault_login.as_deref(), Some("key: deploy key"));
    assert!(!local_agent);
    assert_eq!(command, &kc);
    assert!(captures.is_empty());
    let c = context.as_deref().expect("context");
    assert!(c.contains("deploy key") && c.contains(&k.fingerprint()), "{c}");
    // local agent: the line says so; the agent cannot choose the text
    let r = open(&mut agent, None, "ssh db1 uptime").await;
    assert_eq!(cmd_of(&r), "ssh db1 uptime");
    assert!(matches!(r, Response::SshExecAgent { socket: None, fingerprint: None, .. }));
    let p = ask(&mut agent, &mut ap, "ssh db1 uptime").await;
    let PendingKind::CaptureCommand { context, vault_login, local_agent, .. } = &p.kind else {
        panic!()
    };
    assert!(vault_login.is_none(), "{vault_login:?}");
    assert!(local_agent);
    assert!(context.as_deref().unwrap().contains("local ssh-agent (not from the vault)"));
    // a command that was never announced has no context line
    let p = ask(&mut agent, &mut ap, "ssh other uptime").await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else { panic!() };
    assert!(context.is_none());
}

#[tokio::test]
#[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
async fn one_shot_agent_signs_only_after_the_approval_of_its_command() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-2").await;
    let r = open(&mut agent, Some("deploy key"), CMD).await;
    let kc = cmd_of(&r);
    let sock = socket_of(&r);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let mut w = Wire::connect(&sock).await;
    // exactly one identity; the private key is not listed anywhere
    assert_eq!(w.identities().await, vec![k.blob()]);
    // not approved yet: no signature
    assert!(!w.sign(&k.blob(), b"data to sign").await);
    // an approval of ANOTHER command does not arm it
    let p = ask(&mut agent, &mut ap, "ssh web1 reboot").await;
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    assert!(!w.sign(&k.blob(), b"data to sign").await);
    // an approval of the same command WITHOUT the key (local ssh-agent) does not arm it
    let p = ask(&mut agent, &mut ap, CMD).await;
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    assert!(!w.sign(&k.blob(), b"data to sign").await);
    // approval of the announced command with its key
    let p = ask(&mut agent, &mut ap, &kc).await;
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    let r = agent.call(Request::WaitDecision { request_id: p.id }).await;
    assert_eq!(r, Response::Ok, "{r:?}");
    assert!(w.sign(&k.blob(), b"data to sign").await);
    // another key blob is not served
    assert!(!w.sign(b"not the key", b"data to sign").await);
    // audit: the signature, key fingerprint, never the data or the private key
    let events = h.daemon.audit_tail(1000);
    let sign = events
        .iter()
        .find(|e| {
            e.kind == AuditKind::SshExec && e.detail.as_deref().unwrap().contains("outcome=signed")
        })
        .expect("audit");
    let d = sign.detail.as_deref().unwrap();
    assert!(d.contains(&k.fingerprint()) && d.contains("hostname=web1.example.org"), "{d}");
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains("data to sign") && !all.contains("OPENSSH PRIVATE KEY"));
    // close: the socket is gone
    let Response::SshExecAgent { id, .. } = r_id(&mut agent, &h, &k).await else { panic!() };
    drop(id);
}

/// Opens a second execution just to check that `close` removes the socket.
async fn r_id(agent: &mut Client, _h: &H, _k: &TestKey) -> Response {
    let r = open(agent, Some("deploy key"), "ssh web2 id").await;
    let Response::SshExecAgent { id, socket, .. } = &r else { panic!("{r:?}") };
    let sock = socket.clone().unwrap();
    assert!(sock.exists());
    assert_eq!(agent.call(Request::SshExecAgentClose { id: id.clone() }).await, Response::Ok);
    assert!(!sock.exists());
    r
}

#[tokio::test]
async fn the_socket_ends_with_the_connection_and_audit_records_the_run() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, token) = h.pair(&mut ap, "ssh-agent-3").await;
    let r = open(&mut agent, Some("deploy key"), CMD).await;
    let sock = socket_of(&r);
    assert!(sock.exists());
    assert_eq!(
        agent
            .call(Request::SshExecDone {
                id: None,
                command: CMD.into(),
                hostname: Some("web1.example.org".into()),
                port: Some(22),
                user: Some("root".into()),
                key: k.fingerprint(),
                exit_code: 3,
                bytes: None,
                note: None,
                su_steps: Vec::new(),
                duration_ms: 42,
            })
            .await,
        Response::Ok
    );
    let events = h.daemon.audit_tail(1000);
    assert!(events.iter().any(|e| {
        e.kind == AuditKind::SshExec
            && e.detail.as_deref().is_some_and(|d| {
                d.contains("event=done") && d.contains("exit=3") && d.contains("duration_ms=42")
            })
    }));
    // another agent cannot close it; dropping the connection does
    let (mut other, _) = h.pair(&mut ap, "ssh-agent-4").await;
    let id = match &r {
        Response::SshExecAgent { id, .. } => id.clone(),
        _ => unreachable!(),
    };
    other.call(Request::SshExecAgentClose { id }).await;
    assert!(sock.exists());
    drop(agent);
    drop(token);
    eventually(|| !sock.exists()).await;
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-5").await;
    for (key, cmd) in [
        (Some("no such key"), CMD),
        (Some("deploy key"), "scp a b:c"),
        (Some("deploy key"), "sshx"),
        // the key marker is the daemon's: an agent cannot claim it
        (None, "ssh -i SHA256:x web1 uptime"),
        (Some("deploy key"), "ssh -i SHA256:x web1 uptime"),
    ] {
        let r = open(&mut agent, key, cmd).await;
        assert!(matches!(r, Response::Error { .. }), "{key:?} {cmd}: {r:?}");
    }
    // control and invisible characters in the announced name never reach an approver
    for bad_name in ["web1\n", "web1\x1b[2J", "we\tb1", "web1\u{202E}", "web\u{200B}1"] {
        let r = agent
            .call(Request::SshExecAgentOpen {
                key: None,
                command: CMD.into(),
                hostname: Some("web1.example.org".into()),
                port: Some(22),
                user: Some("root".into()),
                name: Some(bad_name.into()),
                wait: false,
                local_agent: true,
                delivery: None,
                route: Vec::new(),
                via_proxy_command: false,
                forward_agent: false,
                shell: None,
                wraps_secrets: false,
                session_template: None,
            })
            .await;
        assert!(matches!(r, Response::Error { .. }), "{bad_name:?}: {r:?}");
    }
    // approvers cannot announce executions
    let r = ap
        .call(Request::SshExecAgentOpen {
            key: None,
            command: CMD.into(),
            hostname: None,
            port: None,
            user: None,
            name: None,
            wait: false,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: false,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

// ---------------------------------------------------------------- agent forwarding (F1)

async fn open_fwd(agent: &mut Client, key: Option<&str>, command: &str, forward: bool) -> Response {
    agent
        .call(Request::SshExecAgentOpen {
            key: key.map(str::to_owned),
            command: command.to_owned(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: command.split(' ').nth(1).map(str::to_owned),
            wait: false,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: forward,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await
}

fn forward_socket_of(r: &Response) -> Option<PathBuf> {
    let Response::SshExecAgent { forward_socket, .. } = r else { panic!("{r:?}") };
    forward_socket.clone()
}

/// Gives the agent the whole account as its search scope (the forward socket lists in-scope keys).
async fn scope_all(ap: &mut Client) {
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else { panic!() };
    let r = ap
        .call(Request::SetAgentScope {
            agent_id: agents[0].id,
            entries: Some(vec![sesa_core::scope::ScopeEntry::new(
                sesa_core::scope::ScopeTarget::Account { account: AccountId::new("alice") },
            )]),
            show_uri_hosts: None,
            restrict_requests: None,
        })
        .await;
    assert_eq!(r, Response::Ok);
}

async fn next_sign_pending(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(&pending.kind, PendingKind::Access { ssh: Some(_), .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

fn sign_info(p: &PendingApproval) -> SshSignInfo {
    let PendingKind::Access { ssh, .. } = &p.kind else { panic!() };
    *ssh.clone().unwrap()
}

#[tokio::test]
#[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
async fn forwarding_marks_the_approved_string_and_every_signature_is_its_own_approval() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-fwd1").await;
    scope_all(&mut ap).await;
    let r = open_fwd(&mut agent, Some("deploy key"), CMD, true).await;
    let kc = cmd_of(&r);
    assert_eq!(kc, format!("ssh -A -i {} {}", k.fingerprint(), &CMD[4..]));
    let fsock = forward_socket_of(&r).expect("forward socket");
    let osock = socket_of(&r);
    assert_ne!(fsock, osock);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&fsock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // not approved yet: the forwarded agent lists and signs nothing
    let mut w = Wire::connect(&fsock).await;
    assert_eq!(w.raw(&[wire::REQUEST_IDENTITIES]).await, [wire::FAILURE]);
    assert!(!w.sign(&k.blob(), b"data to sign").await);
    // the approver sees the forwarding line
    let p = ask(&mut agent, &mut ap, &kc).await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else { panic!() };
    let c = context.as_deref().expect("context");
    assert!(c.contains("agent forwarding: sesa agent (each signature needs approval)"), "{c}");
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    assert_eq!(agent.call(Request::WaitDecision { request_id: p.id }).await, Response::Ok);
    // the approved command does NOT sign on the forward socket: the in-scope key is listed,
    // and a signature needs its own approval, marked as forwarded
    assert_eq!(w.identities().await, vec![k.blob()]);
    let blob = k.blob();
    let t = tokio::spawn(async move {
        let ok = w.sign(&blob, b"data to sign").await;
        (w, ok)
    });
    let p = next_sign_pending(&mut ap).await;
    let info = sign_info(&p);
    assert_eq!(info.forwarded, Some(true));
    assert_eq!(info.forwarded_via.as_deref(), Some("web1.example.org"));
    assert_eq!(info.command, "ssh-sign-fwd web1.example.org - -");
    assert_eq!(info.key_name, "deploy key");
    // without an onward host key (no session-bind) a forwarded signature can only be approved
    // once: a remembered approval would only be bound to the client-reported destination name
    let resp = ap.decide_raw(p.id, true, GrantDuration::For(3600), Some(3600), None, None).await;
    assert!(
        matches!(&resp, Response::Error { message, .. } if message.contains("only be approved once")),
        "{resp:?}"
    );
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    let (mut w, ok) = t.await.unwrap();
    assert!(ok);
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else { panic!() };
    assert!(
        !grants.iter().any(|g| g.mapping.to_string() == "SSH_SIGN=ssh.sign" && !g.once),
        "{grants:?}"
    );
    // the next forwarded signature asks again
    let blob = k.blob();
    let t = tokio::spawn(async move {
        let ok = w.sign(&blob, b"more data").await;
        (w, ok)
    });
    let p2 = next_sign_pending(&mut ap).await;
    assert!(!sign_info(&p2).forwarded_via_verified);
    ap.decide(p2.id, true, GrantDuration::Once, Some(3600)).await;
    let (_w, ok) = t.await.unwrap();
    assert!(ok);
    // audit: the forwarded signature carries the forwarded detail
    let events = h.daemon.audit_tail(1000);
    assert!(events.iter().any(|e| {
        e.kind == AuditKind::SshSign
            && e.detail.as_deref().is_some_and(|d| {
                d.contains("outcome=signed") && d.contains("forwarded=true via=web1.example.org")
            })
    }));
    assert!(events.iter().any(|e| {
        e.kind == AuditKind::SshExec
            && e.detail.as_deref().is_some_and(|d| d.starts_with("event=forward_open"))
    }));
    // close: both sockets are gone and the end is audited
    let Response::SshExecAgent { id, .. } = &r else { panic!() };
    assert_eq!(agent.call(Request::SshExecAgentClose { id: id.clone() }).await, Response::Ok);
    assert!(!fsock.exists() && !osock.exists());
    let events = h.daemon.audit_tail(1000);
    assert!(events.iter().any(|e| {
        e.kind == AuditKind::SshExec
            && e.detail
                .as_deref()
                .is_some_and(|d| d.starts_with("event=forward_close") && d.contains("signatures=2"))
    }));
    // the closed socket serves nothing
    assert!(tokio::net::UnixStream::connect(&fsock).await.is_err());
}

#[tokio::test]
#[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
async fn a_remembered_ssh_exec_grant_never_covers_forwarded_signatures() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-fwd2").await;
    scope_all(&mut ap).await;
    // a plain execution and a forwarding one are different strings: a grant of the one does not
    // cover the other
    let plain = open_fwd(&mut agent, Some("deploy key"), CMD, false).await;
    assert!(forward_socket_of(&plain).is_none());
    let pc = cmd_of(&plain);
    assert!(!pc.contains(" -A "), "{pc}");
    let r = open_fwd(&mut agent, Some("deploy key"), CMD, true).await;
    let kc = cmd_of(&r);
    assert!(kc.starts_with("ssh -A -i "), "{kc}");
    let pat = sesa_core::model::ssh_host_pattern(&kc).unwrap();
    assert!(sesa_core::model::command_pattern_match(&pat, &kc));
    assert!(!sesa_core::model::command_pattern_match(&pat, &pc));
    // approve the forwarding command with a remembered grant for the host
    let p = ask(&mut agent, &mut ap, &kc).await;
    let resp = ap
        .call(Request::Decide {
            request_id: p.id,
            approve: true,
            duration: GrantDuration::For(3600),
            renew_secs: Some(3600),
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: Some(pat),
            extend_grant: None,
            item: None,
            groups: Vec::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await;
    assert_eq!(resp, Response::Ok, "{resp:?}");
    assert_eq!(agent.call(Request::WaitDecision { request_id: p.id }).await, Response::Ok);
    // the plain string is not covered by that grant (a new approval is pending)
    let p2 = ask(&mut agent, &mut ap, &pc).await;
    drop(p2);
    // a signature on the forward socket still asks: the grant covers the command only
    let mut w = Wire::connect(&forward_socket_of(&r).unwrap()).await;
    let blob = k.blob();
    let t = tokio::spawn(async move { w.sign(&blob, b"git fetch").await });
    let p = next_sign_pending(&mut ap).await;
    assert!(sign_info(&p).forwarded_via.is_some());
    // denied: no signature
    let resp = ap.decide_raw(p.id, false, GrantDuration::Once, None, None, None).await;
    assert_eq!(resp, Response::Ok);
    assert!(!t.await.unwrap());
}

#[tokio::test]
async fn forwarding_is_refused_outside_the_allowlist_and_cannot_be_claimed() {
    let k = TestKey::new();
    let cfg = format!(
        "{BASE_CONFIG}\n[ssh_exec]\nforward_agent_hosts = [\"db*.example.org\", \"WEB1.example.org\"]\n"
    );
    keyscan_stub();
    let h = H::start(&cfg, MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    b.add_item(MockItem::ssh_key(
        "deploy key",
        &k.text,
        &k.private.public_key().to_openssh().unwrap(),
    ));
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-fwd3").await;
    // matched against the resolved host name, case-insensitively
    let r = open_fwd(&mut agent, Some("deploy key"), CMD, true).await;
    assert!(forward_socket_of(&r).is_some(), "{r:?}");
    // another destination: refused before anything is announced
    let r = agent
        .call(Request::SshExecAgentOpen {
            key: None,
            command: "ssh app1 uptime".into(),
            hostname: Some("app1.example.org".into()),
            port: Some(22),
            user: None,
            name: Some("app1".into()),
            wait: false,
            local_agent: true,
            delivery: None,
            route: Vec::new(),
            via_proxy_command: false,
            forward_agent: true,
            shell: None,
            wraps_secrets: false,
            session_template: None,
        })
        .await;
    let Response::Error { code, message } = &r else { panic!("{r:?}") };
    assert_eq!(*code, ErrorCode::Forbidden);
    assert!(message.contains("forward_agent_hosts"), "{message}");
    // the marker is the daemon's: an announced `-A` is refused, with or without the flag
    for fwd in [false, true] {
        let r = open_fwd(&mut agent, Some("deploy key"), "ssh -A web1 uptime", fwd).await;
        assert!(matches!(r, Response::Error { .. }), "{fwd}: {r:?}");
    }
    // transfers never forward
    let r = open_fwd(&mut agent, None, "scp-up web1:/a ./b", true).await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

#[tokio::test]
async fn a_host_key_discovery_is_approved_once_and_never_remembered() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-disc").await;
    let cmd = format!("ssh -J bastion web1 {}", sesa_core::model::DISCOVER_COMMAND);
    let p = ask(&mut agent, &mut ap, &cmd).await;
    let resp = ap.decide_raw(p.id, true, GrantDuration::For(3600), Some(3600), None, None).await;
    assert!(
        matches!(&resp, Response::Error { message, .. } if message.contains("only be approved once")),
        "{resp:?}"
    );
    // once works, and no grant was made
    ap.decide(p.id, true, GrantDuration::Once, Some(3600)).await;
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else { panic!() };
    assert!(grants.iter().all(|g| g.once), "{grants:?}");
}

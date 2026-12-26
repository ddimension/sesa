//! `ssh_exec` support in the daemon (ADR 0038, X1): announced executions, the approver line,
//! the one-shot ssh-agent socket (lists one key, signs only after the approval of exactly the
//! announced command, ends with the connection) and the audit record. Throwaway keys.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::*;
use sesa_backend::mock::MockItem;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;
use sesad::sshagent::wire::{self, put_string, put_u32};
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use tokio::net::UnixStream;

const CMD: &str = "ssh web1 systemctl status nginx";

struct TestKey {
    private: PrivateKey,
    text: String,
}

impl TestKey {
    fn new() -> Self {
        let private = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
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
        })
        .await
}

/// The command string the daemon wants approved for an announced execution.
fn cmd_of(r: &Response) -> String {
    let Response::SshExecAgent { command, .. } = r else {
        panic!("{r:?}")
    };
    command.clone().expect("command")
}

fn socket_of(r: &Response) -> PathBuf {
    let Response::SshExecAgent { socket, .. } = r else {
        panic!("{r:?}")
    };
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
async fn the_approver_sees_the_key_the_daemon_derived() {
    let k = TestKey::new();
    let h = start(&k).await;
    let mut ap = h.approver().await;
    let (mut agent, _) = h.pair(&mut ap, "ssh-agent-1").await;
    // vault key
    let r = open(&mut agent, Some("deploy key"), CMD).await;
    let Response::SshExecAgent {
        fingerprint,
        key_name,
        public_key,
        ..
    } = &r
    else {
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
        command,
        captures,
        context,
        ..
    } = &p.kind
    else {
        panic!()
    };
    assert_eq!(command, &kc);
    assert!(captures.is_empty());
    let c = context.as_deref().expect("context");
    assert!(
        c.contains("deploy key") && c.contains(&k.fingerprint()),
        "{c}"
    );
    // local agent: the line says so; the agent cannot choose the text
    let r = open(&mut agent, None, "ssh db1 uptime").await;
    assert_eq!(cmd_of(&r), "ssh db1 uptime");
    assert!(matches!(
        r,
        Response::SshExecAgent {
            socket: None,
            fingerprint: None,
            ..
        }
    ));
    let p = ask(&mut agent, &mut ap, "ssh db1 uptime").await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else {
        panic!()
    };
    assert!(
        context
            .as_deref()
            .unwrap()
            .contains("local ssh-agent (not from the vault)")
    );
    // a command that was never announced has no context line
    let p = ask(&mut agent, &mut ap, "ssh other uptime").await;
    let PendingKind::CaptureCommand { context, .. } = &p.kind else {
        panic!()
    };
    assert!(context.is_none());
}

#[tokio::test]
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
    assert!(
        d.contains(&k.fingerprint()) && d.contains("hostname=web1.example.org"),
        "{d}"
    );
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains("data to sign") && !all.contains("OPENSSH PRIVATE KEY"));
    // close: the socket is gone
    let Response::SshExecAgent { id, .. } = r_id(&mut agent, &h, &k).await else {
        panic!()
    };
    drop(id);
}

/// Opens a second execution just to check that `close` removes the socket.
async fn r_id(agent: &mut Client, _h: &H, _k: &TestKey) -> Response {
    let r = open(agent, Some("deploy key"), "ssh web2 id").await;
    let Response::SshExecAgent { id, socket, .. } = &r else {
        panic!("{r:?}")
    };
    let sock = socket.clone().unwrap();
    assert!(sock.exists());
    assert_eq!(
        agent
            .call(Request::SshExecAgentClose { id: id.clone() })
            .await,
        Response::Ok
    );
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
    for bad_name in [
        "web1\n",
        "web1\x1b[2J",
        "we\tb1",
        "web1\u{202E}",
        "web\u{200B}1",
    ] {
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
        })
        .await;
    assert!(matches!(r, Response::Error { .. }), "{r:?}");
}

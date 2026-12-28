//! ssh-agent (ADR 0012): identities per expose mode, signing with approval, host binding,
//! locked accounts, read-only behaviour and audit. Throwaway keys are generated at test time.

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
use sesa_ipc::transport::LocalStream;
use sesad::accounts::MockFactory;
use sesad::sshagent::wire::{self, put_string, put_u32};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

const CFG_LIST: &str = r#"
[ssh_agent]
enabled = true
expose = "list"
keys = ["deploy key"]
"#;

struct TestKey {
    private: PrivateKey,
    text: String,
}

impl TestKey {
    fn new(alg: Algorithm) -> Self {
        let private = match alg {
            Algorithm::Rsa { .. } => PrivateKey::from(
                ssh_key::private::RsaKeypair::random(&mut UnwrapErr(SysRng), 2048).unwrap(),
            ),
            alg => PrivateKey::random(&mut UnwrapErr(SysRng), alg).unwrap(),
        };
        let text = private.to_openssh(LineEnding::LF).unwrap().to_string();
        Self { private, text }
    }
    fn public_line(&self) -> String {
        self.private.public_key().to_openssh().unwrap()
    }
    fn blob(&self) -> Vec<u8> {
        self.private.public_key().to_bytes().unwrap()
    }
    fn fingerprint(&self) -> String {
        self.private.fingerprint(HashAlg::Sha256).to_string()
    }
    fn item(&self, name: &str) -> MockItem {
        MockItem::ssh_key(name, &self.text, &self.public_line())
    }
}

struct SshClient(LocalStream);

impl SshClient {
    async fn connect(h: &H) -> Self {
        let path = ssh_socket(h);
        for _ in 0..50 {
            if let Ok(s) = LocalStream::connect(&path).await {
                return Self(s);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("ssh-agent socket {} not reachable", path.display());
    }
    async fn raw(&mut self, payload: &[u8]) -> Vec<u8> {
        wire::write_frame(&mut self.0, payload).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), wire::read_frame(&mut self.0))
            .await
            .expect("agent reply timeout")
            .unwrap()
            .expect("agent closed")
    }
    async fn list(&mut self) -> Vec<(Vec<u8>, String)> {
        let r = self.raw(&[wire::REQUEST_IDENTITIES]).await;
        let mut rd = wire::Reader::new(&r);
        assert_eq!(rd.u8().unwrap(), wire::IDENTITIES_ANSWER);
        let n = rd.u32().unwrap();
        (0..n)
            .map(|_| {
                let b = rd.string().unwrap().to_vec();
                (b, rd.utf8().unwrap().to_owned())
            })
            .collect()
    }
    async fn sign(&mut self, blob: &[u8], data: &[u8], flags: u32) -> Option<Vec<u8>> {
        let mut p = vec![wire::SIGN_REQUEST];
        put_string(&mut p, blob);
        put_string(&mut p, data);
        put_u32(&mut p, flags);
        let r = self.raw(&p).await;
        if r[0] == wire::FAILURE {
            return None;
        }
        let mut rd = wire::Reader::new(&r);
        assert_eq!(rd.u8().unwrap(), wire::SIGN_RESPONSE);
        Some(rd.string().unwrap().to_vec())
    }
    async fn bind(&mut self, host: &TestKey, session_id: &[u8], forwarding: bool) -> u8 {
        let sig = {
            use ssh_encoding::Encode;
            let s: ssh_key::Signature =
                signature::Signer::try_sign(&host.private, session_id).unwrap();
            let mut v = Vec::new();
            s.encode(&mut v).unwrap();
            v
        };
        let mut p = vec![wire::EXTENSION];
        put_string(&mut p, wire::SESSION_BIND.as_bytes());
        put_string(&mut p, &host.blob());
        put_string(&mut p, session_id);
        put_string(&mut p, &sig);
        p.push(u8::from(forwarding));
        self.raw(&p).await[0]
    }
}

fn ssh_socket(h: &H) -> PathBuf {
    h.daemon.socket_path().with_file_name("ssh-agent.sock")
}

fn userauth_data(session_id: &[u8], user: &str) -> Vec<u8> {
    let mut d = Vec::new();
    put_string(&mut d, session_id);
    d.push(50);
    put_string(&mut d, user.as_bytes());
    put_string(&mut d, b"ssh-connection");
    put_string(&mut d, b"publickey");
    d.push(1);
    d
}

fn verify(key: &TestKey, data: &[u8], blob: &[u8]) -> bool {
    use ssh_encoding::{Decode, Decoder};
    let mut r = Decoder::new(blob).unwrap();
    let sig = ssh_key::Signature::decode(&mut r).unwrap();
    signature::Verifier::verify(key.private.public_key().key_data(), data, &sig).is_ok()
}

fn config(extra: &str) -> String {
    format!("{BASE_CONFIG}{extra}")
}

async fn start(extra: &str, keys: &[(&str, &TestKey)]) -> H {
    let h = H::start(&config(extra), MockFactory::new().unlocked()).await;
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    for (name, k) in keys {
        b.add_item(k.item(name));
    }
    h
}

async fn next_ssh_pending(ap: &mut Client) -> PendingApproval {
    match ap
        .event_where(|e| matches!(e, Event::NewApprovalRequest { pending } if matches!(pending.kind, PendingKind::Access { .. })))
        .await
    {
        Event::NewApprovalRequest { pending } => *pending,
        _ => unreachable!(),
    }
}

fn ssh_info(p: &PendingApproval) -> SshSignInfo {
    let PendingKind::Access { ssh, mapping, .. } = &p.kind else {
        panic!("not an access request");
    };
    assert_eq!(mapping.to_string(), "SSH_SIGN=ssh.sign");
    *ssh.clone().expect("ssh info")
}

async fn decide(
    ap: &mut Client,
    id: sesa_core::ids::RequestId,
    approve: bool,
    duration: GrantDuration,
    pattern: Option<&str>,
) -> Response {
    ap.call(Request::Decide {
        request_id: id,
        approve,
        duration,
        renew_secs: Some(3600),
        mapping: None,
        bindings: None,
        note: None,
        output_mode: None,
        command_pattern: pattern.map(str::to_owned),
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

/// Signs through a spawned task while the approver decides.
#[allow(clippy::too_many_arguments)]
async fn sign_with_decision(
    h: &H,
    ap: &mut Client,
    blob: &[u8],
    data: &[u8],
    flags: u32,
    approve: bool,
    duration: GrantDuration,
    pattern: Option<&str>,
) -> (Option<Vec<u8>>, SshSignInfo) {
    let mut c = SshClient::connect(h).await;
    let (blob, data) = (blob.to_vec(), data.to_vec());
    let t = tokio::spawn(async move { c.sign(&blob, &data, flags).await });
    let p = next_ssh_pending(ap).await;
    let info = ssh_info(&p);
    assert_eq!(
        decide(ap, p.id, approve, duration, pattern).await,
        Response::Ok
    );
    (t.await.unwrap(), info)
}

#[tokio::test]
async fn disabled_by_default_and_read_only_when_enabled() {
    let h = H::unlocked().await;
    assert!(!ssh_socket(&h).exists());
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    // Unix only: file modes and socket files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ssh_socket(&h))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let mut c = SshClient::connect(&h).await;
    // Adding, removing, locking: refused.
    for t in [17u8, 18, 19, 22, 23, 25, 20, 99] {
        assert_eq!(c.raw(&[t, 0, 0, 0, 0]).await, [wire::FAILURE], "type {t}");
    }
    // Garbage does not kill the daemon, only the answer is FAILURE.
    assert_eq!(c.raw(&[wire::SIGN_REQUEST, 1]).await, [wire::FAILURE]);
    // The `query` extension lists session-bind.
    let mut q = vec![wire::EXTENSION];
    put_string(&mut q, b"query");
    let r = c.raw(&q).await;
    assert_eq!(r[0], wire::SUCCESS);
    assert!(String::from_utf8_lossy(&r).contains(wire::SESSION_BIND));
    // Unknown extensions fail without breaking the connection.
    let mut u = vec![wire::EXTENSION];
    put_string(&mut u, b"unknown@example.org");
    assert_eq!(c.raw(&u).await, [wire::FAILURE]);
    assert_eq!(c.list().await.len(), 1);
}

#[tokio::test]
async fn expose_modes() {
    let k1 = TestKey::new(Algorithm::Ed25519);
    let k2 = TestKey::new(Algorithm::Ed25519);
    let keys = [("deploy key", &k1), ("other key", &k2)];
    // list: exactly the configured key
    let h = start(CFG_LIST, &keys).await;
    let ids = SshClient::connect(&h).await.list().await;
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].0, k1.blob());
    assert_eq!(ids[0].1, "deploy key");
    // all_in_scope: both SSH-key items, but not the login items
    let h2 = start(
        "[ssh_agent]\nenabled = true\nexpose = \"all_in_scope\"\n",
        &keys,
    )
    .await;
    let mut ids: Vec<_> = SshClient::connect(&h2).await.list().await;
    ids.sort();
    assert_eq!(ids.len(), 2);
    // granted (default): nothing until a signing grant exists
    let h3 = start("[ssh_agent]\nenabled = true\n", &keys).await;
    assert!(SshClient::connect(&h3).await.list().await.is_empty());
    // status view lists every identity with its flags
    let mut ap = h3.approver().await;
    let Response::SshAgentInfo {
        enabled,
        running,
        expose,
        identities,
        ..
    } = ap.call(Request::SshAgentInfo).await
    else {
        panic!("ssh_agent_info");
    };
    assert!(enabled && running);
    assert_eq!(expose, "granted");
    assert_eq!(identities.len(), 2);
    assert!(identities.iter().all(|i| !i.exposed && !i.granted));
    assert!(identities.iter().any(|i| i.fingerprint == k1.fingerprint()));
}

#[tokio::test]
async fn sign_needs_approval_deny_approve_once_and_remember() {
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let mut ap = h.approver().await;
    let data = b"data to sign";

    // Denied: the client gets FAILURE.
    let (sig, info) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        data,
        0,
        false,
        GrantDuration::Once,
        None,
    )
    .await;
    assert!(sig.is_none());
    assert_eq!(info.fingerprint, k.fingerprint());
    assert_eq!(info.key_name, "deploy key");
    assert_eq!(info.key_type, "ssh-ed25519");
    assert_eq!(info.data_kind, "unknown");
    assert!(!info.process_chain.is_empty());

    // Approved once: valid signature, the next request asks again.
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        data,
        0,
        true,
        GrantDuration::Once,
        None,
    )
    .await;
    assert!(verify(&k, data, &sig.expect("signature")));
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        data,
        0,
        true,
        GrantDuration::Once,
        None,
    )
    .await;
    assert!(sig.is_some());

    // Remembered for an hour: signs without a new approval.
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        b"first",
        0,
        true,
        GrantDuration::For(3600),
        None,
    )
    .await;
    assert!(sig.is_some());
    let mut c = SshClient::connect(&h).await;
    let sig = c
        .sign(&k.blob(), b"second", 0)
        .await
        .expect("remembered grant");
    assert!(verify(&k, b"second", &sig));
    // A different key blob is not an identity of this agent.
    let other = TestKey::new(Algorithm::Ed25519);
    assert!(c.sign(&other.blob(), b"x", 0).await.is_none());

    // The grant is visible: fields line shows ssh.sign, and the key is now "granted".
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!("grants");
    };
    let g = grants
        .iter()
        .find(|g| g.mapping.to_string().contains("ssh.sign"))
        .expect("ssh grant");
    assert_eq!(g.mapping.to_string(), "SSH_SIGN=ssh.sign");
    assert!(g.uses >= 1);

    // Audit: signed / denied outcomes, never the data or the key.
    let events = h.daemon.audit_tail(1000);
    let ssh: Vec<_> = events
        .iter()
        .filter(|e| e.kind == AuditKind::SshSign)
        .collect();
    assert!(
        ssh.iter()
            .any(|e| e.detail.as_deref().unwrap().contains("outcome=denied"))
    );
    assert!(ssh.iter().any(|e| {
        let d = e.detail.as_deref().unwrap();
        d.contains("outcome=signed") && d.contains(&k.fingerprint())
    }));
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains("data to sign") && !all.contains("OPENSSH PRIVATE KEY"));
    let key_b64: String = k.text.lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(!all.contains(&key_b64));
}

#[tokio::test]
async fn rsa_flags_and_ecdsa_through_the_socket() {
    let rsa = TestKey::new(Algorithm::Rsa { hash: None });
    let ec = TestKey::new(Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP256,
    });
    let h = start(
        "[ssh_agent]\nenabled = true\nexpose = \"all_in_scope\"\n",
        &[("rsa key", &rsa), ("ec key", &ec)],
    )
    .await;
    let mut ap = h.approver().await;
    // Drive explicitly: approve remembered once per key, then sign without prompts.
    for k in [&rsa, &ec] {
        let (sig, _) = sign_with_decision(
            &h,
            &mut ap,
            &k.blob(),
            b"prime",
            if matches!(k.private.algorithm(), Algorithm::Rsa { .. }) {
                wire::FLAG_RSA_SHA2_256
            } else {
                0
            },
            true,
            GrantDuration::For(3600),
            None,
        )
        .await;
        assert!(sig.is_some());
    }
    let mut c = SshClient::connect(&h).await;
    for flags in [wire::FLAG_RSA_SHA2_256, wire::FLAG_RSA_SHA2_512] {
        let sig = c.sign(&rsa.blob(), b"payload", flags).await.unwrap();
        assert!(verify(&rsa, b"payload", &sig), "flags {flags}");
    }
    // The legacy ssh-rsa (SHA-1) signature is refused.
    assert!(c.sign(&rsa.blob(), b"payload", 0).await.is_none());
    let sig = c.sign(&ec.blob(), b"payload", 0).await.unwrap();
    assert!(verify(&ec, b"payload", &sig));
}

#[tokio::test]
async fn session_bind_host_and_host_bound_grants() {
    let k = TestKey::new(Algorithm::Ed25519);
    let host_a = TestKey::new(Algorithm::Ed25519);
    let host_b = TestKey::new(Algorithm::Ed25519);
    let dir = tempfile::tempdir().unwrap();
    let kh = dir.path().join("known_hosts");
    std::fs::write(&kh, format!("a.example.org {}\n", host_a.public_line())).unwrap();
    let h = start(
        &format!(
            "[ssh_agent]\nenabled = true\nexpose = \"list\"\nkeys = [\"deploy key\"]\nknown_hosts = ['{}']\n",
            kh.display()
        ),
        &[("deploy key", &k)],
    )
    .await;
    let mut ap = h.approver().await;

    // Login to host A: the approval shows the verified host key and the name from known_hosts.
    let sid_a = [1u8; 32];
    let mut c = SshClient::connect(&h).await;
    assert_eq!(c.bind(&host_a, &sid_a, false).await, wire::SUCCESS);
    let blob = k.blob();
    let data = userauth_data(&sid_a, "sesa");
    let d2 = data.clone();
    let t = tokio::spawn(async move { c.sign(&blob, &d2, 0).await });
    let p = next_ssh_pending(&mut ap).await;
    let info = ssh_info(&p);
    assert_eq!(info.data_kind, "ssh_userauth");
    assert_eq!(info.user.as_deref(), Some("sesa"));
    assert_eq!(info.host.as_deref(), Some("a.example.org"));
    assert_eq!(
        info.host_key.as_deref(),
        Some(host_a.fingerprint().as_str())
    );
    assert_eq!(info.forwarded, Some(false));
    assert_eq!(
        info.command,
        format!("ssh-sign a.example.org {}", host_a.fingerprint())
    );
    // A pattern for another host is refused, the right one remembers the grant for host A only.
    assert!(matches!(
        decide(
            &mut ap,
            p.id,
            true,
            GrantDuration::For(3600),
            Some("ssh-sign b.example.org *")
        )
        .await,
        Response::Error { .. }
    ));
    assert_eq!(
        decide(
            &mut ap,
            p.id,
            true,
            GrantDuration::For(3600),
            Some("ssh-sign a.example.org *")
        )
        .await,
        Response::Ok
    );
    assert!(t.await.unwrap().is_some());

    // Same host again: no prompt.
    let mut c = SshClient::connect(&h).await;
    let sid2 = [2u8; 32];
    assert_eq!(c.bind(&host_a, &sid2, false).await, wire::SUCCESS);
    assert!(
        c.sign(&k.blob(), &userauth_data(&sid2, "sesa"), 0)
            .await
            .is_some()
    );

    // Host B (forwarded): not covered, asks again and shows the forwarding flag.
    let mut c = SshClient::connect(&h).await;
    let sid3 = [3u8; 32];
    assert_eq!(c.bind(&host_b, &sid3, true).await, wire::SUCCESS);
    let (blob, data) = (k.blob(), userauth_data(&sid3, "root"));
    let t = tokio::spawn(async move { c.sign(&blob, &data, 0).await });
    let p = next_ssh_pending(&mut ap).await;
    let info = ssh_info(&p);
    assert_eq!(info.host, None);
    assert_eq!(
        info.host_key.as_deref(),
        Some(host_b.fingerprint().as_str())
    );
    assert_eq!(info.forwarded, Some(true));
    decide(&mut ap, p.id, false, GrantDuration::Once, None).await;
    assert!(t.await.unwrap().is_none());

    // A bind with a wrong signature is ignored (no host shown) but never an error.
    let mut c = SshClient::connect(&h).await;
    let mut bad = vec![wire::EXTENSION];
    put_string(&mut bad, wire::SESSION_BIND.as_bytes());
    put_string(&mut bad, &host_b.blob());
    put_string(&mut bad, &[4u8; 32]);
    put_string(&mut bad, b"not a signature");
    bad.push(0);
    assert_eq!(c.raw(&bad).await[0], wire::SUCCESS);
}

#[tokio::test]
async fn sshsig_namespace_is_shown() {
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let mut ap = h.approver().await;
    let mut data = b"SSHSIG".to_vec();
    put_string(&mut data, b"git");
    put_string(&mut data, b"");
    put_string(&mut data, b"sha512");
    put_string(&mut data, &[0u8; 64]);
    let (sig, info) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        &data,
        0,
        true,
        GrantDuration::Once,
        None,
    )
    .await;
    assert!(sig.is_some());
    assert_eq!(info.data_kind, "sshsig");
    assert_eq!(info.namespace.as_deref(), Some("git"));
    assert_eq!(info.host, None);
}

#[tokio::test]
async fn locked_account_lists_nothing_and_notifies_once() {
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let mut ap = h.approver().await;
    let mut c = SshClient::connect(&h).await;
    assert_eq!(c.list().await.len(), 1);
    assert_eq!(ap.call(Request::Lock { account: None }).await, Response::Ok);
    // No identities from the locked account; SIGN fails.
    assert!(c.list().await.is_empty());
    assert!(c.sign(&k.blob(), b"x", 0).await.is_none());
    let ev = ap
        .event_where(|e| matches!(e, Event::UnlockNeeded { .. }))
        .await;
    let Event::UnlockNeeded { account, .. } = ev else {
        unreachable!()
    };
    assert_eq!(account, AccountId::new("alice"));
    // One notice per minute: further requests stay quiet.
    for _ in 0..3 {
        assert!(c.list().await.is_empty());
        assert!(c.sign(&k.blob(), b"x", 0).await.is_none());
    }
    ap.call(Request::Subscribe).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut extra = 0;
    while let Ok(e) = tokio::time::timeout(Duration::from_millis(100), ap.event()).await {
        if matches!(e, Event::UnlockNeeded { .. }) {
            extra += 1;
        }
    }
    assert_eq!(extra, 0, "no prompt storm");
}

#[tokio::test]
async fn config_reload_starts_and_stops_the_socket() {
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start("", &[("deploy key", &k)]).await;
    assert!(!ssh_socket(&h).exists());
    std::fs::write(&h.config_path, config(CFG_LIST)).unwrap();
    h.reload_accepting().await;
    assert_eq!(SshClient::connect(&h).await.list().await.len(), 1);
    std::fs::write(&h.config_path, config("")).unwrap();
    h.reload_accepting().await;
    assert!(!ssh_socket(&h).exists());
    // Granted mode picks up an existing grant after a reload (remembered approval).
    std::fs::write(&h.config_path, config(CFG_LIST)).unwrap();
    h.reload_accepting().await;
    let mut ap = h.approver().await;
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        b"x",
        0,
        true,
        GrantDuration::For(3600),
        None,
    )
    .await;
    assert!(sig.is_some());
    std::fs::write(&h.config_path, config("[ssh_agent]\nenabled = true\n")).unwrap();
    h.reload_accepting().await;
    let ids = SshClient::connect(&h).await.list().await;
    assert_eq!(ids.len(), 1, "granted mode lists the key with a grant");
}

fn have(tool: &str) -> bool {
    std::process::Command::new(tool).arg("-V").output().is_ok()
        || std::process::Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .is_ok_and(|o| o.status.success())
}

/// Approves every pending request as "remembered for an hour" until dropped.
fn auto_approve(mut ap: Client) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Event::NewApprovalRequest { pending } = ap
                .event_where(|e| matches!(e, Event::NewApprovalRequest { .. }))
                .await
            else {
                continue;
            };
            let _ = decide(&mut ap, pending.id, true, GrantDuration::For(3600), None).await;
        }
    })
}

/// An OpenSSH program with a clean environment in `dir`.
fn openssh(cmd: &str, dir: &std::path::Path) -> std::process::Command {
    // Windows: the OpenSSH that ships with Windows, as sesa uses it; not the one of Git, whose
    // agent protocol differs. Without `SystemRoot` it fails silently.
    #[cfg(windows)]
    let (mut c, keep) = {
        let shipped = sesa_platform::windows::system_directory()
            .unwrap()
            .join("OpenSSH")
            .join(format!("{cmd}.exe"));
        let program = if shipped.is_file() {
            shipped.into_os_string()
        } else {
            cmd.into()
        };
        (
            std::process::Command::new(program),
            // Win32-OpenSSH reads its profile, ProgramData config and temp dirs from these
            &[
                "PATH",
                "SystemRoot",
                "SystemDrive",
                "windir",
                "USERPROFILE",
                "USERNAME",
                "LOCALAPPDATA",
                "APPDATA",
                "ProgramData",
                "TEMP",
                "TMP",
            ][..],
        )
    };
    #[cfg(not(windows))]
    let (mut c, keep) = (std::process::Command::new(cmd), &["PATH"][..]);
    c.current_dir(dir).env_clear().env("HOME", dir);
    for name in keep {
        c.env(name, std::env::var_os(name).unwrap_or_default());
    }
    c
}

/// The value of `SSH_AUTH_SOCK` for the socket of the daemon (Windows: the pipe name, as
/// `sesa ssh-agent env` prints it).
fn agent_name(sock: &std::path::Path) -> std::ffi::OsString {
    #[cfg(windows)]
    return sesa_ipc::transport::pipe_name(sock).unwrap().into();
    #[cfg(not(windows))]
    sock.into()
}

fn run(
    dir: &std::path::Path,
    sock: &std::path::Path,
    cmd: &str,
    args: &[&str],
) -> std::process::Output {
    openssh(cmd, dir)
        .args(args)
        .env("SSH_AUTH_SOCK", agent_name(sock))
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn real_openssh_tools_list_and_sign() {
    if !(have("ssh-keygen") && have("ssh-add")) {
        eprintln!("skipped: ssh-keygen / ssh-add not installed");
        return;
    }
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let approver = auto_approve(h.approver().await);
    let dir = tempfile::tempdir().unwrap();
    let sock = ssh_socket(&h);
    let d = dir.path().to_owned();
    let pubfile = d.join("deploy.pub");
    std::fs::write(&pubfile, format!("{} deploy key\n", k.public_line())).unwrap();
    std::fs::write(d.join("message.txt"), b"signed by the sesa agent\n").unwrap();
    std::fs::write(
        d.join("allowed_signers"),
        format!("tester {}\n", k.public_line()),
    )
    .unwrap();
    let fp = k.fingerprint();
    let out = tokio::task::spawn_blocking({
        let (d, sock) = (d.clone(), sock.clone());
        move || {
            let l = run(&d, &sock, "ssh-add", &["-L"]);
            let ll = run(&d, &sock, "ssh-add", &["-l"]);
            let s = run(
                &d,
                &sock,
                "ssh-keygen",
                &[
                    "-Y",
                    "sign",
                    "-U",
                    "-f",
                    "deploy.pub",
                    "-n",
                    "git",
                    "message.txt",
                ],
            );
            let v = openssh("ssh-keygen", &d)
                .args([
                    "-Y",
                    "verify",
                    "-f",
                    "allowed_signers",
                    "-I",
                    "tester",
                    "-n",
                    "git",
                    "-s",
                    "message.txt.sig",
                ])
                .stdin(std::fs::File::open(d.join("message.txt")).unwrap())
                .output()
                .unwrap();
            (l, ll, s, v)
        }
    })
    .await
    .unwrap();
    let (l, ll, s, v) = out;
    let shown = |o: &std::process::Output| {
        format!(
            "{}\nstdout: {}\nstderr: {}",
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };
    if !l.status.success() {
        // one verbose rerun, so that the log says why
        let dbg = tokio::task::spawn_blocking({
            let (d, sock) = (d.clone(), sock.clone());
            move || run(&d, &sock, "ssh-add", &["-vvv", "-L"])
        })
        .await
        .unwrap();
        panic!(
            "ssh-add -L: {}\nSSH_AUTH_SOCK={:?}\nverbose rerun: {}",
            shown(&l),
            agent_name(&sock),
            shown(&dbg)
        );
    }
    assert!(
        String::from_utf8_lossy(&l.stdout).contains(k.public_line().split(' ').nth(1).unwrap())
    );
    assert!(String::from_utf8_lossy(&ll.stdout).contains(&fp));
    assert!(s.status.success(), "sign: {}", shown(&s));
    assert!(v.status.success(), "verify: {}", shown(&v));
    // The approval carried the SSHSIG namespace.
    let events = h.daemon.audit_tail(1000);
    assert!(events.iter().any(|e| {
        e.kind == AuditKind::SshSign
            && e.detail.as_deref().is_some_and(|d| {
                d.contains("kind=sshsig")
                    && d.contains("namespace=git")
                    && d.contains("outcome=signed")
            })
    }));
    approver.abort();
}

#[tokio::test]
async fn registered_agent_is_attributed_by_project() {
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let mut ap = h.approver().await;
    // An agent paired for the project this test runs in (its cwd is below it).
    let cwd = std::env::current_dir().unwrap();
    let (mut p, _) = Client::connect(
        h.daemon.socket_path(),
        ClientAuth::Pairing {
            display_name: "Claude".into(),
        },
    )
    .await;
    let Response::PairPending { request_id, .. } = p
        .call(Request::PairStart {
            display_name: "Claude".into(),
            public_key: None,
            project: Some(cwd),
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        })
        .await
    else {
        panic!("pair_start");
    };
    ap.decide(request_id, true, GrantDuration::Once, Some(3600))
        .await;
    let Response::Paired { agent_id, .. } = p.call(Request::PairWait { request_id }).await else {
        panic!("pair_wait");
    };
    let mut c = SshClient::connect(&h).await;
    let blob = k.blob();
    let t = tokio::spawn(async move { c.sign(&blob, b"x", 0).await });
    let pending = next_ssh_pending(&mut ap).await;
    assert_eq!(pending.agent_name, "Claude");
    let PendingKind::Access { agent_id: a, .. } = &pending.kind else {
        panic!()
    };
    assert_eq!(*a, agent_id);
    decide(&mut ap, pending.id, true, GrantDuration::Once, None).await;
    assert!(t.await.unwrap().is_some());
    // Without a matching agent a client is the "ssh client" pseudo identity: the unbound agent
    // above is not used for another caller (here: the same process, so it still matches).
    let Response::Agents { agents } = ap.call(Request::ListAgents).await else {
        panic!("agents");
    };
    assert!(agents.iter().all(|a| a.display_name != "ssh client"));
}

/// "Always confirm" (I1): a remembered grant covers the signature, but the item policy or the
/// grant flag asks for a fresh confirmation of every signature; denying refuses this one only.
#[tokio::test]
async fn sign_honours_always_confirm() {
    use sesa_backend::VaultBackend;
    let k = TestKey::new(Algorithm::Ed25519);
    let h = start(CFG_LIST, &[("deploy key", &k)]).await;
    let mut ap = h.approver().await;
    let data = b"data to sign";
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        data,
        0,
        true,
        GrantDuration::For(3600),
        None,
    )
    .await;
    assert!(sig.is_some());
    let mut c = SshClient::connect(&h).await;
    assert!(c.sign(&k.blob(), b"covered", 0).await.is_some());

    // item policy: every signature needs a confirmation
    let b = h.factory.backend(&AccountId::new("alice")).unwrap();
    let item = b
        .resolve(&"vw://home/alice/personal/deploy key".parse().unwrap())
        .await
        .unwrap()
        .id;
    b.external_set_field(item, "sesa_policy", Some("format: sesa/1\nconfirm: always"));
    let confirm_of = |p: &PendingApproval| match &p.kind {
        PendingKind::Access {
            why, confirm_use, ..
        } => (*why, confirm_use.clone()),
        _ => panic!("not an access request"),
    };
    let mut c = SshClient::connect(&h).await;
    let (blob, d) = (k.blob(), data.to_vec());
    let t = tokio::spawn(async move { c.sign(&blob, &d, 0).await });
    let p = next_ssh_pending(&mut ap).await;
    let (why, ci) = confirm_of(&p);
    assert_eq!(why, sesa_core::policy::ApprovalReason::ConfirmUse);
    assert_eq!(
        ci.unwrap().reason,
        sesa_core::item_policy::ConfirmReason::ItemPolicy
    );
    assert_eq!(
        decide(&mut ap, p.id, true, GrantDuration::Once, None).await,
        Response::Ok
    );
    assert!(verify(&k, data, &t.await.unwrap().expect("signature")));

    // denied: this signature only, the grant stays
    let (sig, _) = sign_with_decision(
        &h,
        &mut ap,
        &k.blob(),
        data,
        0,
        false,
        GrantDuration::Once,
        None,
    )
    .await;
    assert!(sig.is_none());
    let Response::AllGrants { grants } = ap.call(Request::ListAllGrants).await else {
        panic!()
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].status, sesa_core::model::GrantStatus::Active);

    // policy off: signs without a question again
    b.external_set_field(item, "sesa_policy", None);
    let mut c = SshClient::connect(&h).await;
    assert!(c.sign(&k.blob(), b"free", 0).await.is_some());
}

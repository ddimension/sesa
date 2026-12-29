//! Integration tests against an in-process `sesad` with the mock backend.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
// Unix only: needs a running `sesad`, Unix sockets and `/bin` programs.
#![cfg(unix)]
#![expect(clippy::many_single_char_names, reason = "short names for test fixtures")]

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sesa_client::exec::{ExecCommand, ExecResult, ExecSpec, run_with_secrets};
use sesa_client::proto::{ClientKind, LoginPromptKind};
use sesa_client::{
    AccessOutcome, AccessParams, Client, CreateGrantParams, DecideParams, Event, PairOutcome,
    SecretValue,
};
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::model::{AccessMode, OutputMode};
use sesad::accounts::{MockFactory, secrets};
use sesad::{Daemon, DaemonOptions, TestClock};

const CONFIG: &str = r#"
[[instance]]
id = "home"
url = "https://vault.home.example"

[[account]]
id = "alice"
instance = "home"
email = "alice@home.example"
auth = "password"
default = true

[policy]
allow_unlimited = true
require_reason = true
allow_reveal = true

[approver]
# the default is off on Windows
cli = true
cli_presence = "off"
"#;

struct H {
    daemon: Daemon,
    dir: tempfile::TempDir,
}

impl H {
    async fn start(factory: impl Into<Arc<MockFactory>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, CONFIG).unwrap();
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(CONFIG).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            factory.into(),
        );
        opts.clock = Arc::new(TestClock::new(Utc::now()));
        opts.config_path = Some(cfg_path);
        opts.pairing_min_interval = Duration::ZERO;
        opts.login_timeout = Duration::from_secs(5);
        opts.session_source = None;
        Self { daemon: Daemon::start(opts).await.unwrap(), dir }
    }

    async fn approver(&self) -> Client {
        Client::connect_approver(
            self.daemon.socket_path(),
            self.daemon.state_dir(),
            ClientKind::Cli,
        )
        .await
        .unwrap()
    }

    async fn pair(&self, approver: &Client, name: &str) -> (Client, String) {
        let p = Client::connect_pairing(self.daemon.socket_path(), name, ClientKind::Cli)
            .await
            .unwrap();
        let (rid, code) = p.pair_start(name).await.unwrap();
        assert_eq!(code.len(), 6);
        let mut d = DecideParams::deny(rid);
        d.approve = true;
        d.renew_secs = Some(3600);
        approver.decide(d).await.unwrap();
        let PairOutcome::Paired { token, .. } = p.pair_wait(rid).await.unwrap() else {
            panic!("not paired")
        };
        let token = token.unwrap().expose().to_owned();
        let agent = Client::connect_agent(
            self.daemon.socket_path(),
            &token.clone().into(),
            ClientKind::Cli,
        )
        .await
        .unwrap();
        (agent, token)
    }
}

#[tokio::test]
async fn ed25519_pairing_key_file_and_connect() {
    use sesa_client::{AgentCreds, AgentKey, CredSources, load_creds};
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let key = AgentKey::generate();
    let p =
        Client::connect_pairing(h.daemon.socket_path(), "keyed", ClientKind::Cli).await.unwrap();
    let (rid, _) = p.pair_start_with_key("keyed", Some(key.public_key_b64())).await.unwrap();
    let mut d = DecideParams::deny(rid);
    d.approve = true;
    d.renew_secs = Some(3600);
    approver.decide(d).await.unwrap();
    let PairOutcome::Paired { agent_id, token } = p.pair_wait(rid).await.unwrap() else {
        panic!("not paired")
    };
    assert!(token.is_none());
    // Persist and reload via the agents directory, as `sesa pair` / `--agent` do.
    let cfg = h.dir.path().join("config.toml");
    let path = sesa_client::agent_key::key_path(h.dir.path(), "keyed").unwrap();
    key.with_agent_id(agent_id).save(&path).unwrap();
    let creds = load_creds(
        &CredSources { agent: Some("keyed".into()), ..Default::default() },
        &cfg,
        |_| None,
    )
    .unwrap();
    assert!(matches!(creds, AgentCreds::Key(_)));
    let agent =
        Client::connect_creds(h.daemon.socket_path(), &creds, ClientKind::Cli).await.unwrap();
    assert_eq!(agent.role(), &sesa_client::Role::Agent { agent_id });
    assert_eq!(agent.list_grants().await.unwrap(), [] as [sesa_client::proto::GrantHandle; 0]);
    // A different key under the same agent id is rejected.
    let other = AgentKey::generate().with_agent_id(agent_id);
    assert!(
        Client::connect_agent_key(h.daemon.socket_path(), &other, ClientKind::Cli).await.is_err()
    );
}

fn params(mapping: &str, wait: bool) -> AccessParams {
    AccessParams {
        item: Some("demo-login".into()),
        mapping: mapping.into(),
        grant: None,
        hint: None,
        reason: "client test".into(),
        mode: AccessMode::Exec,
        wait,
        command: None,
        dry_run: false,
        parts: Vec::new(),
        renders: Vec::new(),
    }
}

#[tokio::test]
async fn approver_agent_flow_with_events() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let (agent, _) = h.pair(&approver, "test-agent").await;

    // Agent blocks (wait=true) while the approver decides on the pushed event.
    let a2 = agent.clone();
    let waiter = tokio::spawn(async move {
        a2.access_blocking(params("DB_PASS=password,U=username", true)).await
    });
    let pending = loop {
        let ev =
            tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        if let Event::NewApprovalRequest { pending } = ev
            && matches!(pending.kind, sesa_client::proto::PendingKind::Access { .. })
        {
            break pending;
        }
    };
    assert_eq!(pending.agent_name, "test-agent");
    assert_eq!(approver.list_pending().await.unwrap().len(), 1);
    let mut d = DecideParams::deny(pending.id);
    d.approve = true;
    d.duration = GrantDuration::For(3600);
    approver.decide(d).await.unwrap();

    let AccessOutcome::Granted { values, .. } = waiter.await.unwrap().unwrap() else {
        panic!("not granted")
    };
    assert_eq!(values.len(), 2);
    assert_eq!(values[0].0, "DB_PASS");
    assert_eq!(values[0].1.expose(), secrets::PASSWORD);

    // Second access is covered by the grant.
    assert!(matches!(
        agent.access(params("DB_PASS=password", false)).await.unwrap(),
        AccessOutcome::Granted { .. }
    ));
    assert_eq!(agent.list_grants().await.unwrap().len(), 1);
    assert_eq!(approver.list_all_grants().await.unwrap().len(), 1);
    agent.renew().await.unwrap();
    assert_eq!(approver.list_agents().await.unwrap().len(), 1);
    assert_ne!(approver.audit_tail(10).await.unwrap(), [] as [sesa_core::model::AuditEvent; 0]);
    let items = approver.list_items(None).await.unwrap();
    assert!(items.iter().any(|i| i.item.name == "demo-login"));
    assert_eq!(approver.status().await.unwrap().len(), 1);
}

#[tokio::test]
async fn role_errors_and_denial() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "a").await;
    let err = agent.status().await.unwrap_err();
    assert_eq!(err.code(), Some(sesa_client::proto::ErrorCode::Forbidden));
    let bad = Client::connect_agent(
        h.daemon.socket_path(),
        &"sesa_wrong".to_owned().into(),
        ClientKind::Cli,
    )
    .await;
    assert!(matches!(bad, Err(sesa_client::Error::Rejected { .. })));
    // Denied by the approver.
    let AccessOutcome::Pending { request_id } =
        agent.access(params("P=password", false)).await.unwrap()
    else {
        panic!()
    };
    approver.decide(DecideParams::deny(request_id)).await.unwrap();
    assert!(matches!(agent.wait_decision(request_id).await.unwrap(), AccessOutcome::Denied { .. }));
}

#[tokio::test]
async fn login_prompt_stream() {
    let h = H::start(MockFactory::new().with_totp("123456")).await;
    let approver = h.approver().await;
    let mut login = approver.login_start("alice".into()).await.unwrap();
    let mut seen = Vec::new();
    loop {
        let (session, kind) = login.next().await.unwrap();
        match kind {
            LoginPromptKind::MasterPassword => {
                seen.push("pw");
                login.input(session, SecretValue::new(secrets::MASTER_PASSWORD)).await.unwrap();
            }
            LoginPromptKind::Totp => {
                seen.push("totp");
                login.input(session, SecretValue::new("123456")).await.unwrap();
            }
            LoginPromptKind::Done => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(seen, ["pw", "totp"]);
    let st = approver.status().await.unwrap();
    assert_eq!(st[0].status, sesa_client::BackendStatus::Unlocked);
    approver.lock(None).await.unwrap();
    assert_eq!(approver.status().await.unwrap()[0].status, sesa_client::BackendStatus::Locked);
}

#[tokio::test]
async fn daemon_pid_and_reload_request() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    assert_eq!(approver.daemon_pid(), Some(std::process::id()));
    // The daemon answers the request; no signal is sent.
    let r = approver.reload_daemon().await.unwrap();
    assert_eq!(r, sesa_client::Reload::Done);
    drop(h.dir);
}

#[tokio::test]
async fn closed_connection_is_reported() {
    use sesa_client::proto::{
        ClientHello, HelloReply, PROTOCOL_VERSION, Role, ServerHello, read_frame, write_frame,
    };
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _: ClientHello = read_frame(&mut s).await.unwrap();
        let reply = HelloReply::Accepted(ServerHello {
            version: PROTOCOL_VERSION,
            role: Role::Approver,
            daemon_version: None,
            relay_trust: None,
            relay_trust_legacy: false,
            mcp_exec: None,
            ssh_exec: None,
            exec_shell: None,
        });
        write_frame(&mut s, &reply).await.unwrap();
        // dropped: connection closes
    });
    let hello = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Cli,
        auth: sesa_client::proto::ClientAuth::Pairing { display_name: "x".into() },
        hints: None,
    };
    let c = Client::connect(&sock, hello).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(c.status().await.is_err());
    let missing = Client::connect(
        &dir.path().join("none"),
        ClientHello {
            features: Vec::new(),
            version: PROTOCOL_VERSION,
            client: ClientKind::Cli,
            auth: sesa_client::proto::ClientAuth::Pairing { display_name: "x".into() },
            hints: None,
        },
    )
    .await;
    assert!(missing.err().unwrap().is_connect());
}

fn shell_spec(cmd: &str) -> ExecSpec {
    let mut s = ExecSpec::new(
        "demo-login".into(),
        "DB_PASS=password".into(),
        "exec test".into(),
        ExecCommand::Shell(cmd.into()),
    );
    s.capture = true;
    s
}

/// Runs `spec` while an approver task approves it with `mode`/`pattern`.
async fn exec_approved(
    h: &H,
    approver: &Client,
    agent: &Client,
    spec: ExecSpec,
    mode: OutputMode,
    pattern: Option<&str>,
) -> ExecResult {
    let mut events = approver.subscribe().await.unwrap();
    let a = agent.clone();
    let task = tokio::spawn(async move { run_with_secrets(&a, spec).await.unwrap() });
    // Only prompts if the grant does not cover it yet.
    let _ = h;
    let ev = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && matches!(pending.kind, sesa_client::proto::PendingKind::Access { .. })
            {
                break pending;
            }
        }
    })
    .await;
    if let Ok(pending) = ev {
        let mut d = DecideParams::deny(pending.id);
        d.approve = true;
        d.duration = GrantDuration::For(3600);
        d.output_mode = Some(mode);
        d.command_pattern = pattern.map(str::to_owned);
        approver.decide(d).await.unwrap();
    }
    task.await.unwrap()
}

#[tokio::test]
async fn exec_capture_masks_all_encodings_and_enforces_output_modes() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "exec-agent").await;
    let b64 = {
        use std::io::Write;
        let mut c = std::process::Command::new("base64")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(secrets::PASSWORD.as_bytes()).unwrap();
        String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap()
    };
    let cmd =
        "echo $DB_PASS; echo $DB_PASS | base64; echo err >&2; echo $SESA_TOKEN_FILE-x; exit 3";
    // Masked (clears SESA_TOKEN* as well).
    let r = exec_approved(&h, &approver, &agent, shell_spec(cmd), OutputMode::Masked, None).await;
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert_eq!(o.exit_code, 3);
    assert_eq!(o.output_mode, OutputMode::Masked);
    assert!(o.stdout.contains("<concealed by sesa>"), "{}", o.stdout);
    assert!(!o.stdout.contains(secrets::PASSWORD));
    assert!(!o.stdout.contains(b64.trim()));
    assert_eq!(o.stderr.trim(), "err");
    assert!(!o.truncated && !o.timed_out);
    // Truncation (after masking).
    let mut s = shell_spec("head -c 5000 /dev/zero | tr '\\0' a");
    s.max_output = 100;
    let ExecResult::Ran(o) = run_with_secrets(&agent, s).await.unwrap() else { panic!() };
    assert!(o.truncated);
    assert_eq!(o.stdout.len(), 100);
}

#[tokio::test]
async fn exec_output_modes_drop_output() {
    for (mode, want_code) in [(OutputMode::ExitCodeOnly, 3), (OutputMode::None, 1)] {
        let h = H::start(MockFactory::new().unlocked()).await;
        let approver = h.approver().await;
        let (agent, _) = h.pair(&approver, "exec-agent").await;
        let r = exec_approved(
            &h,
            &approver,
            &agent,
            shell_spec("echo $DB_PASS; echo e >&2; exit 3"),
            mode,
            None,
        )
        .await;
        let ExecResult::Ran(o) = r else { panic!("{r:?}") };
        assert_eq!(o.output_mode, mode);
        assert_eq!(o.exit_code, want_code, "{mode}");
        assert!(o.stdout.is_empty() && o.stderr.is_empty(), "{mode}");
    }
}

#[tokio::test]
async fn exec_timeout_kills_process_group() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "exec-agent").await;
    let mut s = shell_spec("sleep 30 & sleep 30; echo done");
    s.timeout = Some(Duration::from_millis(500));
    let t = std::time::Instant::now();
    let r = exec_approved(&h, &approver, &agent, s, OutputMode::Masked, None).await;
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert!(o.timed_out);
    assert!(t.elapsed() < Duration::from_secs(10));
    assert_ne!(o.exit_code, 0);
}

#[tokio::test]
async fn exec_command_binding_requires_matching_command() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "exec-agent").await;
    let r = exec_approved(
        &h,
        &approver,
        &agent,
        shell_spec("echo ok-one"),
        OutputMode::Masked,
        Some("echo *"),
    )
    .await;
    assert!(matches!(r, ExecResult::Ran(_)));
    // Matching command: runs without a prompt.
    let r = run_with_secrets(&agent, shell_spec("echo ok-two")).await.unwrap();
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert_eq!(o.stdout.trim(), "ok-two");
    // Not matching: pending when not waiting.
    let mut s = shell_spec("cat /etc/hostname");
    s.wait = false;
    let r = run_with_secrets(&agent, s).await.unwrap();
    assert!(matches!(r, ExecResult::Pending { .. }), "{r:?}");
}

/// Waits for the next access-like approval request and approves it.
async fn approve_next(
    approver: &Client,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    item: Option<&str>,
    mapping: Option<&str>,
) {
    let pending = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Event::NewApprovalRequest { pending } = events.recv().await.unwrap()
                && !matches!(pending.kind, sesa_client::proto::PendingKind::Pairing { .. })
            {
                break pending;
            }
        }
    })
    .await
    .expect("approval request");
    let mut d = DecideParams::deny(pending.id);
    d.approve = true;
    d.duration = GrantDuration::For(3600);
    d.item = item.map(str::to_owned);
    d.mapping = mapping.map(str::to_owned);
    approver.decide(d).await.unwrap();
}

#[tokio::test]
async fn grant_id_is_returned_and_reusable_by_handle() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let (agent, _) = h.pair(&approver, "handle-agent").await;
    // first call: approval, response carries the grant id and the item name
    let a = agent.clone();
    let first = tokio::spawn(async move {
        run_with_secrets(&a, shell_spec("test -n \"$DB_PASS\"")).await.unwrap()
    });
    approve_next(&approver, &mut events, None, None).await;
    let ExecResult::Ran(o) = first.await.unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(o.item_name.as_deref(), Some("demo-login"));
    let gid = o.grant_id;
    // second call by handle only: no item, no mapping, no approval
    let mut spec = ExecSpec::for_grant(
        gid,
        "second call".into(),
        ExecCommand::Shell("test -n \"$DB_PASS\"".into()),
    );
    spec.capture = true;
    let ExecResult::Ran(o2) = run_with_secrets(&agent, spec).await.unwrap() else { panic!() };
    assert_eq!(o2.grant_id, gid);
    assert_eq!(o2.exit_code, 0);
    // a revoked handle is rejected with a machine-readable code
    approver.revoke(gid).await.unwrap();
    let mut spec = ExecSpec::for_grant(gid, "third".into(), ExecCommand::Shell("true".into()));
    spec.capture = true;
    let r = run_with_secrets(&agent, spec).await.unwrap();
    assert!(
        matches!(
            r,
            ExecResult::GrantRejected { code: sesa_core::policy::GrantRejection::Revoked, .. }
        ),
        "{r:?}"
    );
}

#[tokio::test]
async fn itemless_exec_gets_grant_id_after_the_approver_picked() {
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let mut events = approver.subscribe().await.unwrap();
    let (agent, _) = h.pair(&approver, "pick-agent").await;
    let mut spec = ExecSpec::itemless(
        "DB_USER,DB_PASS=password".into(),
        Some("demo".into()),
        "pick test".into(),
        ExecCommand::Shell("test -n \"$DB_USER\" && test -n \"$DB_PASS\"".into()),
    );
    spec.capture = true;
    let a = agent.clone();
    let run = tokio::spawn(async move { run_with_secrets(&a, spec).await.unwrap() });
    approve_next(
        &approver,
        &mut events,
        Some("vw://home/alice/personal/demo-login"),
        Some("DB_USER=username,DB_PASS=password"),
    )
    .await;
    let ExecResult::Ran(o) = run.await.unwrap() else { panic!() };
    assert_eq!(o.exit_code, 0);
    assert_eq!(o.item_name.as_deref(), Some("demo-login"));
    // the grant shows up in the agent's own list with its mapping
    let g = agent.list_grants().await.unwrap();
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].grant_id, o.grant_id);
    assert_eq!(g[0].targets, ["DB_USER", "DB_PASS"]);
}

#[allow(unsafe_code, reason = "std::env::set_var is unsafe; only this test sets the variable")]
#[tokio::test]
async fn exec_render_is_removed_on_timeout_and_values_stay_out_of_errors() {
    let _env = RUNTIME_DIR_LOCK.lock().await;
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "render-agent").await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    // SAFETY-free: only this test sets the variable, tests of this file do not render.
    unsafe { std::env::set_var("XDG_RUNTIME_DIR", &runtime) };
    let tpl = dir.path().join("t.conf");
    std::fs::write(&tpl, "p={{ DB_PASS }}\n").unwrap();
    let spec = |cmd: &str| {
        let mut s = shell_spec(cmd);
        s.render = vec![sesa_render::RenderSpec { template: tpl.clone(), target: None }];
        s.cwd = Some(dir.path().to_path_buf());
        s
    };
    // timeout: the command is killed, the rendered files are removed
    let mut s = spec("test -f {{file:t.conf}} && sleep 30");
    s.timeout = Some(Duration::from_millis(500));
    let r = exec_approved(&h, &approver, &agent, s, OutputMode::Masked, None).await;
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert!(o.timed_out);
    let left = std::fs::read_dir(runtime.join("sesa/render")).map_or(0, std::iter::Iterator::count);
    assert_eq!(left, 0, "render dir removed after the timeout");
    // unknown placeholder: usage error without values
    std::fs::write(&tpl, "p={{ NOPE }}\n").unwrap();
    let a = agent.clone();
    let e = run_with_secrets(&a, spec("true")).await.unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("NOPE") && !msg.contains(secrets::PASSWORD), "{msg}");
}

/// Tests that set `XDG_RUNTIME_DIR` (process-wide) run one at a time.
static RUNTIME_DIR_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn files_spec(cmd: &str, mapping: &str, targets: &[&str]) -> ExecSpec {
    let mut s = ExecSpec::new(
        "files-demo".into(),
        mapping.into(),
        "file delivery test".into(),
        ExecCommand::Shell(cmd.into()),
    );
    s.capture = true;
    s.file_targets = targets.iter().map(|t| (*t).to_owned()).collect();
    s
}

#[expect(clippy::format_collect, reason = "hex of one test hash")]
fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

#[allow(unsafe_code, reason = "only tests behind RUNTIME_DIR_LOCK set the variable")]
#[tokio::test]
async fn exec_delivers_attachments_as_files_in_all_modes() {
    use sesa_render::files::FileMode;
    let _env = RUNTIME_DIR_LOCK.lock().await;
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "files-agent").await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .unwrap();
    // only this test sets the variable among the tests of this file that deliver files
    unsafe { std::env::set_var("XDG_RUNTIME_DIR", &runtime) };
    let pem_hash = sha256_hex(secrets::ATTACH_PEM.as_bytes());
    let bin_hash = sha256_hex(secrets::ATTACH_BIN);
    for mode in [FileMode::Memfd, FileMode::Tmpfs, FileMode::Fifo] {
        let mut s = files_spec(
            "sha256sum < \"$CERT\"; sha256sum < {{file:BLOB}}; echo user=$U",
            "CERT=attachment:dummy.pem,BLOB=attachment:dummy.bin,U=username",
            &["CERT", "BLOB"],
        );
        s.file_mode = Some(mode);
        s.file_max_reads = 1;
        if mode == FileMode::Fifo {
            // a fifo is read once: only one of the two reads per file here
            s.command = ExecCommand::Shell("sha256sum < \"$CERT\"; sha256sum < \"$BLOB\"".into());
        }
        let r = exec_approved(&h, &approver, &agent, s, OutputMode::Masked, None).await;
        let ExecResult::Ran(o) = r else { panic!("{r:?}") };
        let out = o.stdout.clone();
        assert_eq!(o.exit_code, 0, "{mode:?}: {out} {}", o.stderr);
        assert!(out.contains(&pem_hash), "{mode:?}: {out}");
        assert!(out.contains(&bin_hash), "{mode:?}: {out}");
        assert!(!out.contains("DUMMY CERTIFICATE"));
    }
    // nothing is left in the private render dir
    let left = std::fs::read_dir(runtime.join("sesa/render")).map_or(0, std::iter::Iterator::count);
    assert_eq!(left, 0, "file dirs removed after the commands ended");
}

#[allow(unsafe_code, reason = "only tests behind RUNTIME_DIR_LOCK set the variable")]
#[tokio::test]
async fn exec_attachment_lines_are_masked_and_tmpfs_is_removed_after_timeout() {
    use sesa_render::files::FileMode;
    let _env = RUNTIME_DIR_LOCK.lock().await;
    let h = H::start(MockFactory::new().unlocked()).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "files-agent-2").await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .unwrap();
    unsafe { std::env::set_var("XDG_RUNTIME_DIR", &runtime) };
    // text attachment: printing the file is masked line-wise
    let mut s = files_spec("cat \"$CERT\"", "CERT=attachment:dummy.pem", &["CERT"]);
    s.file_mode = Some(FileMode::Tmpfs);
    let r = exec_approved(&h, &approver, &agent, s, OutputMode::Masked, None).await;
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    let out = o.stdout.clone();
    assert!(out.contains("concealed by sesa"), "{out}");
    assert!(!out.contains("ZHVtbXktY2VydC1saW5l"), "{out}");
    // timeout kills the command; the tmpfs file is removed
    let mut s = files_spec("test -f \"$CERT\" && sleep 30", "CERT=attachment:dummy.pem", &["CERT"]);
    s.file_mode = Some(FileMode::Tmpfs);
    s.timeout = Some(Duration::from_millis(500));
    let r = exec_approved(&h, &approver, &agent, s, OutputMode::Masked, None).await;
    let ExecResult::Ran(o) = r else { panic!("{r:?}") };
    assert!(o.timed_out);
    let left = std::fs::read_dir(runtime.join("sesa/render")).map_or(0, std::iter::Iterator::count);
    assert_eq!(left, 0, "tmpfs dir removed after the timeout");
    // an attachment target without --file is refused, `*` never delivers attachments
    let mut s = files_spec("true", "CERT=attachment:dummy.pem", &[]);
    s.file_mode = None;
    let e = run_with_secrets(&agent, s).await.unwrap_err().to_string();
    assert!(e.contains("--file"), "{e}");
}

#[tokio::test]
async fn reprompt_items_need_no_note_from_the_approver() {
    let factory = Arc::new(MockFactory::new().unlocked());
    let h = H::start(Arc::clone(&factory)).await;
    let approver = h.approver().await;
    let (agent, _) = h.pair(&approver, "strict-agent").await;
    let mut item = sesa_backend::mock::MockItem::login("strict", "u", "strict-pw");
    item.reprompt = true;
    factory.backend(&sesa_core::ids::AccountId::new("alice")).unwrap().add_item(item);
    let agent_id = approver.list_agents().await.unwrap()[0].id;

    let grant = CreateGrantParams {
        agent_id,
        item: "strict".into(),
        mapping: "P=password".into(),
        reason: Some("test".into()),
        duration: GrantDuration::Once,
        output_mode: None,
        command_pattern: None,
        cwd_prefix: None,
        container: None,
        host: None,
        note: None,
        confirm_each_use: false,
        claims: Vec::new(),
    };
    assert!(approver.create_grant(grant.clone()).await.is_err());
    // An explicit note is sent as given, without a second attempt.
    let wrong = CreateGrantParams { note: Some("other".into()), ..grant.clone() };
    assert!(approver.create_grant_confirming(wrong).await.is_err());
    approver.create_grant_confirming(grant).await.unwrap();

    // The same for the decision on a request (here: for more than the grant above).
    let request = AccessParams { item: Some("strict".into()), ..params("U=username", false) };
    let AccessOutcome::Pending { request_id } = agent.access(request).await.unwrap() else {
        panic!("expected a pending request")
    };
    let mut d = DecideParams::deny(request_id);
    d.approve = true;
    assert!(approver.decide(d.clone()).await.is_err());
    approver.decide_confirming(d).await.unwrap();
}

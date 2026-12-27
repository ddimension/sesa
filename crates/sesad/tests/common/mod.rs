#![allow(dead_code)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sesa_core::config::Config;
use sesa_core::duration::GrantDuration;
use sesa_core::ids::RequestId;
use sesa_core::model::AccessMode;
use sesa_ipc::proto::*;
use sesa_ipc::transport::{LocalStream, LocalWriteHalf};
use sesad::accounts::MockFactory;
use sesad::{Daemon, DaemonOptions, TestClock};
use tokio::sync::mpsc;

pub const BASE_CONFIG: &str = r#"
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
default_renew_secs = 3600
approval_timeout_secs = 120

# Tests drive approvals through the CLI-class approver connection of the test process.
[approver]
cli = true
cli_presence = "off"
"#;

pub struct H {
    pub daemon: Daemon,
    pub clock: Arc<TestClock>,
    pub factory: Arc<MockFactory>,
    pub dir: tempfile::TempDir,
    pub config_path: PathBuf,
}

impl H {
    pub async fn start(config_toml: &str, factory: MockFactory) -> Self {
        Self::start_src(config_toml, factory, None).await
    }

    pub async fn start_src(
        config_toml: &str,
        factory: MockFactory,
        source: Option<Arc<dyn sesad::session_watch::EventSource>>,
    ) -> Self {
        Self::start_opts(config_toml, factory, source, |_| {}).await
    }

    /// Like `start_src`; `tweak` may change the daemon options (quick unlock auth, ...).
    pub async fn start_opts(
        config_toml: &str,
        factory: MockFactory,
        source: Option<Arc<dyn sesad::session_watch::EventSource>>,
        tweak: impl FnOnce(&mut DaemonOptions),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        // Test processes are CLI-class approvers: no presence check unless the config says so.
        let config_toml = &if config_toml.contains("[approver]") {
            config_toml.to_owned()
        } else {
            format!("{config_toml}\n[approver]\ncli = true\ncli_presence = \"off\"\n")
        };
        std::fs::write(&config_path, config_toml).unwrap();
        let factory = Arc::new(factory);
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut opts = DaemonOptions::new(
            Config::from_toml_str(config_toml).unwrap(),
            dir.path().join("state"),
            dir.path().join("run/sesad.sock"),
            factory.clone(),
        );
        opts.clock = clock.clone();
        opts.config_path = Some(config_path.clone());
        opts.pairing_min_interval = Duration::ZERO;
        opts.login_timeout = Duration::from_secs(5);
        opts.session_source = source;
        opts.quick_kdf = sesad::quick::KdfParams::light();
        tweak(&mut opts);
        let daemon = Daemon::start(opts).await.unwrap();
        Self {
            daemon,
            clock,
            factory,
            dir,
            config_path,
        }
    }

    pub async fn unlocked() -> Self {
        Self::start(BASE_CONFIG, MockFactory::new().unlocked()).await
    }

    /// Reloads the configuration file and confirms a held weakening change (what an approver
    /// does in the GUI), ADR 0024.
    pub async fn reload_accepting(&self) {
        self.daemon.reload_config().await.unwrap();
        if let Some(p) = self.daemon.config_pending() {
            self.daemon.config_decide(&p.hash, true).await.unwrap();
        }
    }

    pub fn secret(&self) -> String {
        sesad::approver::read(self.daemon.state_dir()).unwrap()
    }

    /// An approver that announces no optional features (a 0.2.4 client).
    pub async fn approver_legacy(&self) -> Client {
        let (mut c, reply) = Client::connect_features(
            self.daemon.socket_path(),
            PROTOCOL_VERSION,
            ClientKind::Cli,
            ClientAuth::Approver {
                secret: SecretValue::new(self.secret()),
            },
            None,
            None,
            Vec::new(),
        )
        .await;
        assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
        c.call(Request::Subscribe).await;
        c
    }

    pub async fn approver(&self) -> Client {
        let (mut c, reply) = Client::connect(
            self.daemon.socket_path(),
            ClientAuth::Approver {
                secret: SecretValue::new(self.secret()),
            },
        )
        .await;
        assert!(matches!(reply, HelloReply::Accepted(_)), "{reply:?}");
        c.call(Request::Subscribe).await;
        c
    }

    pub async fn connect_agent(&self, token: &str) -> (Client, HelloReply) {
        Client::connect(
            self.daemon.socket_path(),
            ClientAuth::AgentToken {
                token: SecretValue::new(token),
            },
        )
        .await
    }

    /// Pairs a new agent (approved by `approver`) and returns an authenticated client + token.
    pub async fn pair(&self, approver: &mut Client, name: &str) -> (Client, String) {
        let (mut p, reply) = Client::connect(
            self.daemon.socket_path(),
            ClientAuth::Pairing {
                display_name: name.into(),
            },
        )
        .await;
        assert!(matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Pairing,
                ..
            })
        ));
        let Response::PairPending { request_id, .. } = p
            .call(Request::PairStart {
                display_name: name.into(),
                public_key: None,
                project: None,
                agent_type: None,
                scope: Vec::new(),
                relay: None,
            })
            .await
        else {
            panic!("pair_start")
        };
        approver
            .decide(request_id, true, GrantDuration::Once, Some(3600))
            .await;
        let Response::Paired { token, .. } = p.call(Request::PairWait { request_id }).await else {
            panic!("pair_wait")
        };
        let token = token.unwrap().expose().to_owned();
        let (c, reply) = self.connect_agent(&token).await;
        assert!(matches!(
            reply,
            HelloReply::Accepted(ServerHello {
                role: Role::Agent { .. },
                ..
            })
        ));
        (c, token)
    }
}

/// Answers an Ed25519 challenge: challenge bytes -> base64 signature.
pub type Prover<'a> = &'a dyn Fn(&[u8]) -> String;

pub struct Client {
    wr: LocalWriteHalf,
    resp: mpsc::UnboundedReceiver<ResponseEnvelope>,
    ev: mpsc::UnboundedReceiver<Event>,
    stash: VecDeque<ResponseEnvelope>,
    next: u64,
}

impl Client {
    pub async fn connect(sock: &std::path::Path, auth: ClientAuth) -> (Self, HelloReply) {
        Self::connect_with(sock, PROTOCOL_VERSION, auth, None).await
    }

    /// Connects with an explicit protocol version; `proof` answers an Ed25519 challenge
    /// (challenge bytes -> base64 signature).
    pub async fn connect_with(
        sock: &std::path::Path,
        version: u32,
        auth: ClientAuth,
        proof: Option<Prover<'_>>,
    ) -> (Self, HelloReply) {
        Self::connect_full(sock, version, auth, proof, None).await
    }

    /// Connects with hints (`SESA_UPSTREAM`, `SSH_CONNECTION`) in the hello.
    pub async fn connect_hinted(
        sock: &std::path::Path,
        auth: ClientAuth,
        hints: ClientHints,
    ) -> (Self, HelloReply) {
        Self::connect_full(sock, PROTOCOL_VERSION, auth, None, Some(hints)).await
    }

    /// Connects as the given client kind (`Cli` is the default of every other constructor).
    pub async fn connect_kind(
        sock: &std::path::Path,
        kind: ClientKind,
        auth: ClientAuth,
    ) -> (Self, HelloReply) {
        Self::connect_full_kind(sock, PROTOCOL_VERSION, kind, auth, None, None).await
    }

    pub async fn connect_full(
        sock: &std::path::Path,
        version: u32,
        auth: ClientAuth,
        proof: Option<Prover<'_>>,
        hints: Option<ClientHints>,
    ) -> (Self, HelloReply) {
        Self::connect_full_kind(sock, version, ClientKind::Cli, auth, proof, hints).await
    }

    pub async fn connect_full_kind(
        sock: &std::path::Path,
        version: u32,
        kind: ClientKind,
        auth: ClientAuth,
        proof: Option<Prover<'_>>,
        hints: Option<ClientHints>,
    ) -> (Self, HelloReply) {
        Self::connect_features(sock, version, kind, auth, proof, hints, client_features()).await
    }

    /// Like `connect_full_kind` with an explicit feature list (empty = a 0.2.4 client).
    pub async fn connect_features(
        sock: &std::path::Path,
        version: u32,
        kind: ClientKind,
        auth: ClientAuth,
        proof: Option<Prover<'_>>,
        hints: Option<ClientHints>,
        features: Vec<String>,
    ) -> (Self, HelloReply) {
        let s = LocalStream::connect(sock).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        write_frame(
            &mut wr,
            &ClientHello {
                features,
                version,
                client: kind,
                auth,
                hints,
            },
        )
        .await
        .unwrap();
        let mut reply: HelloReply = read_frame(&mut rd).await.unwrap();
        if let HelloReply::Challenge { challenge, .. } = &reply {
            use base64::Engine as _;
            let ch = base64::engine::general_purpose::STANDARD
                .decode(challenge)
                .unwrap();
            let signature = proof.expect("challenge but no proof")(&ch);
            write_frame(&mut wr, &ClientProof { signature })
                .await
                .unwrap();
            reply = read_frame(&mut rd).await.unwrap();
        }
        let (rtx, resp) = mpsc::unbounded_channel();
        let (etx, ev) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok(m) = read_frame::<_, ServerMessage>(&mut rd).await {
                match m {
                    ServerMessage::Response(r) => drop(rtx.send(r)),
                    ServerMessage::Event(e) => drop(etx.send(e)),
                }
            }
        });
        (
            Self {
                wr,
                resp,
                ev,
                stash: VecDeque::new(),
                next: 1,
            },
            reply,
        )
    }

    pub async fn send(&mut self, body: Request) -> u64 {
        let id = self.next;
        self.next += 1;
        write_frame(&mut self.wr, &RequestEnvelope { id, body })
            .await
            .unwrap();
        id
    }

    /// Sends an arbitrary JSON frame (a request of a newer client, a malformed one).
    pub async fn send_json(&mut self, v: serde_json::Value) {
        write_frame(&mut self.wr, &v).await.unwrap();
    }

    pub async fn recv(&mut self, id: u64) -> Response {
        if let Some(i) = self.stash.iter().position(|r| r.id == id) {
            return self.stash.remove(i).unwrap().body;
        }
        loop {
            let r = tokio::time::timeout(Duration::from_secs(10), self.resp.recv())
                .await
                .expect("timeout waiting for response")
                .expect("connection closed");
            if r.id == id {
                return r.body;
            }
            self.stash.push_back(r);
        }
    }

    pub async fn call(&mut self, body: Request) -> Response {
        let id = self.send(body).await;
        self.recv(id).await
    }

    pub async fn event(&mut self) -> Event {
        tokio::time::timeout(Duration::from_secs(10), self.ev.recv())
            .await
            .expect("timeout waiting for event")
            .expect("connection closed")
    }

    /// Next event of the given type (skips others).
    pub async fn event_where(&mut self, f: impl Fn(&Event) -> bool) -> Event {
        loop {
            let e = self.event().await;
            if f(&e) {
                return e;
            }
        }
    }

    pub async fn decide(
        &mut self,
        id: RequestId,
        approve: bool,
        d: GrantDuration,
        renew: Option<u64>,
    ) {
        let r = self.decide_raw(id, approve, d, renew, None, None).await;
        assert_eq!(r, Response::Ok);
    }

    pub async fn decide_raw(
        &mut self,
        id: RequestId,
        approve: bool,
        duration: GrantDuration,
        renew_secs: Option<u64>,
        mapping: Option<&str>,
        note: Option<&str>,
    ) -> Response {
        self.call(Request::Decide {
            request_id: id,
            approve,
            duration,
            renew_secs,
            mapping: mapping.map(str::to_owned),
            bindings: None,
            note: note.map(str::to_owned),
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

    /// Approves with an output mode and a command pattern.
    pub async fn decide_restricted(
        &mut self,
        id: RequestId,
        output_mode: sesa_core::model::OutputMode,
        command_pattern: Option<&str>,
    ) {
        let r = self
            .call(Request::Decide {
                request_id: id,
                approve: true,
                duration: GrantDuration::For(24 * 3600),
                renew_secs: Some(3600),
                mapping: None,
                bindings: None,
                note: None,
                output_mode: Some(output_mode),
                command_pattern: command_pattern.map(str::to_owned),
                extend_grant: None,
                item: None,
                groups: Default::default(),
                scope: None,
                relay_trust: None,
                confirm_each_use: false,
                remote_trust: None,
            })
            .await;
        assert_eq!(r, Response::Ok);
    }

    pub async fn access(&mut self, item: &str, mapping: &str, wait: bool) -> Response {
        self.call(Request::Access {
            item: Some(item.into()),
            mapping: mapping.into(),
            reason: "integration test".into(),
            mode: AccessMode::Exec,
            wait,
            command: None,
            dry_run: false,
            grant: None,
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    }

    pub async fn access_dry(&mut self, item: &str, mapping: &str, wait: bool) -> Response {
        self.call(Request::Access {
            item: Some(item.into()),
            mapping: mapping.into(),
            reason: "integration test".into(),
            mode: AccessMode::Exec,
            wait,
            command: None,
            dry_run: true,
            grant: None,
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    }

    pub async fn access_cmd(&mut self, item: &str, mapping: &str, command: &str) -> Response {
        self.call(Request::Access {
            item: Some(item.into()),
            mapping: mapping.into(),
            reason: "integration test".into(),
            mode: AccessMode::Exec,
            wait: false,
            command: Some(command.into()),
            dry_run: false,
            grant: None,
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    }

    /// Access by grant handle (optionally with the command line).
    pub async fn access_grant(
        &mut self,
        grant: sesa_core::ids::GrantId,
        command: Option<&str>,
        wait: bool,
    ) -> Response {
        self.call(Request::Access {
            item: None,
            mapping: String::new(),
            reason: "integration test".into(),
            mode: AccessMode::Exec,
            wait,
            command: command.map(str::to_owned),
            dry_run: false,
            grant: Some(grant),
            hint: None,
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    }

    /// Item-less access request (`targets` like `DB_USER,DB_PASS=password`).
    pub async fn access_itemless(
        &mut self,
        targets: &str,
        hint: Option<&str>,
        wait: bool,
    ) -> Response {
        self.call(Request::Access {
            item: None,
            mapping: targets.into(),
            reason: "integration test".into(),
            mode: AccessMode::Exec,
            wait,
            command: None,
            dry_run: false,
            grant: None,
            hint: hint.map(str::to_owned),
            parts: Default::default(),
            renders: Default::default(),
        })
        .await
    }

    /// Like `decide_raw`, with an approver-chosen item and an extend target.
    pub async fn decide_full(
        &mut self,
        id: RequestId,
        item: Option<&str>,
        mapping: Option<&str>,
        extend: Option<sesa_core::ids::GrantId>,
    ) -> Response {
        self.call(Request::Decide {
            request_id: id,
            approve: true,
            duration: GrantDuration::For(3600),
            renew_secs: Some(3600),
            mapping: mapping.map(str::to_owned),
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: None,
            extend_grant: extend,
            item: item.map(str::to_owned),
            groups: Default::default(),
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        })
        .await
    }

    /// Access without grant: expects `AccessPending`, approves it, collects the values.
    pub async fn access_approved(
        &mut self,
        approver: &mut Client,
        item: &str,
        mapping: &str,
        d: GrantDuration,
    ) -> Response {
        let Response::AccessPending { request_id } = self.access(item, mapping, false).await else {
            panic!("expected pending")
        };
        approver.decide(request_id, true, d, Some(3600)).await;
        self.call(Request::WaitDecision { request_id }).await
    }
}

pub async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("condition not reached in time");
}

use chrono::TimeZone;
use sesa_backend::{FieldDescriptor, ItemKind};
use sesa_core::item_ref::VaultScope;
use sesa_core::model::{AgentAuthKind, AuditKind, GrantKind, OutputMode, RelayInfo, ResolvedItem};
use sesa_core::selector::FieldSelector;
use sesa_core::token::TokenHash;
use tokio::io::duplex;

use super::*;

fn ts() -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000, 0).unwrap()
}

fn caller() -> CallerContext {
    CallerContext {
        pid: 7,
        uid: 1000,
        exe: Some("/bin/sesa".into()),
        cwd: Some("/tmp".into()),
        anchor_exe: None,
        anchor_label: Some("claude-code".into()),
        host: Some("laptop".into()),
        remote: true,
        relay: None,
        oidc: None,
        container: None,
    }
}

fn pending(kind: PendingKind) -> PendingApproval {
    PendingApproval {
        id: RequestId::new(),
        agent_name: "a".into(),
        caller: caller(),
        created_at: ts(),
        expires_at: ts(),
        kind,
        findings: Vec::new(),
        review_state: ReviewState::default(),
        review: None,
        deep_available: false,
        deep_state: ReviewState::default(),
        deep: None,
        repick: Vec::new(),
    }
}

fn access_pending() -> PendingApproval {
    pending(PendingKind::Access {
        agent_id: AgentId::new(),
        item: "vw://home/alice/github".parse().unwrap(),
        item_display: Some("GitHub".into()),
        mapping: "GH_PASS=password".parse().unwrap(),
        reason: "deploy".into(),
        mode: AccessMode::Exec,
        why: ApprovalReason::NoGrant,
        command: Some("npm test".into()),
        grant: Some(GrantId::new()),
        existing_grants: vec![],
        renders: vec!["app.conf".into()],
        ssh: None,
        helper: None,
        outside_scope: true,
        verify: None,
        confirm_use: None,
        context: None,
        passkey: None,
    })
}

fn ssh_pending() -> PendingApproval {
    pending(PendingKind::Access {
        agent_id: AgentId::new(),
        item: "vw://home/alice/deploy-key".parse().unwrap(),
        item_display: Some("deploy key".into()),
        mapping: "SSH_SIGN=ssh.sign".parse().unwrap(),
        reason: "ssh sign".into(),
        mode: AccessMode::Exec,
        why: ApprovalReason::NoGrant,
        command: Some("ssh-sign host.example SHA256:abc".into()),
        grant: None,
        existing_grants: vec![],
        renders: vec![],
        ssh: Some(Box::new(SshSignInfo {
            forwarded_via: None,
            forwarded_via_verified: false,
            forwarded_route: None,
            key_name: "deploy key".into(),
            fingerprint: "SHA256:xyz".into(),
            key_type: "ssh-ed25519".into(),
            host: Some("host.example".into()),
            host_key: Some("SHA256:abc".into()),
            forwarded: Some(false),
            remote: Some("build-1".into()),
            host_reported: true,
            data_kind: "ssh_userauth".into(),
            user: Some("sesa".into()),
            namespace: None,
            process_chain: vec!["/usr/bin/ssh".into()],
            command: "ssh-sign host.example SHA256:abc".into(),
        })),
        helper: None,
        outside_scope: false,
        verify: None,
        confirm_use: None,
        context: None,
        passkey: None,
    })
}

#[test]
fn ssh_pending_roundtrips_and_old_form_still_parses() {
    let p = ssh_pending();
    let j = serde_json::to_string(&p).unwrap();
    assert_eq!(serde_json::from_str::<PendingApproval>(&j).unwrap(), p);
    // An approver that predates the field sees `ssh` absent and the daemon omits it when unset.
    let plain = serde_json::to_string(&access_pending()).unwrap();
    assert!(!plain.contains("\"ssh\""));
    assert_eq!(
        serde_json::to_string(&Request::SshAgentInfo).unwrap(),
        r#"{"type":"ssh_agent_info"}"#
    );
}

#[test]
fn the_manual_choice_has_a_stable_wire_form_and_is_absent_when_empty() {
    let mut p = ssh_pending();
    // a daemon that offers nothing omits the field; an old approver ignores it
    assert!(!serde_json::to_string(&p).unwrap().contains("\"repick\""));
    p.repick = vec![
        Repick { what: RepickWhat::Key, hop: None },
        Repick { what: RepickWhat::Password, hop: Some(1) },
        Repick { what: RepickWhat::LocalAgent, hop: None },
        Repick { what: RepickWhat::SuPassword, hop: None },
        Repick { what: RepickWhat::EnablePassword, hop: None },
    ];
    let j = serde_json::to_string(&p).unwrap();
    assert!(
        j.contains(
            r#""repick":[{"what":"key"},{"what":"password","hop":1},{"what":"local_agent"},{"what":"su_password"},{"what":"enable_password"}]"#
        ),
        "{j}"
    );
    assert_eq!(serde_json::from_str::<PendingApproval>(&j).unwrap(), p);
    let id = RequestId::new();
    let r = Request::DecideRepick {
        request_id: id,
        repick: Repick { what: RepickWhat::Password, hop: None },
    };
    assert_eq!(
        serde_json::to_string(&r).unwrap(),
        format!(r#"{{"type":"decide_repick","request_id":"{id}","repick":{{"what":"password"}}}}"#)
    );
    assert!(r.is_approver_only());
    assert!(!Request::SshExecRepick { id: "x".into() }.is_approver_only());
    for w in [
        RepickWhat::Key,
        RepickWhat::Password,
        RepickWhat::LocalAgent,
        RepickWhat::SuPassword,
        RepickWhat::EnablePassword,
    ] {
        assert_eq!(serde_json::to_string(&w).unwrap(), format!("\"{}\"", w.as_str()));
    }
}

fn pick_pending() -> PendingApproval {
    pending(PendingKind::PickItem {
        agent_id: AgentId::new(),
        targets: vec![
            TargetHint { target: "DB_USER".into(), selector: None },
            TargetHint { target: "DB_PASS".into(), selector: Some("password".into()) },
        ],
        hint: Some("netbox".into()),
        uri: Some("https://netbox.example.org".into()),
        candidates: vec!["vw://home/alice/7c1e0000-0000-4000-8000-000000000001".into()],
        reason: "migrate".into(),
        mode: AccessMode::Exec,
        command: None,
        needs_item_pick: true,
        renders: vec![],
        helper: None,
        not_found: Some("netbox".into()),
        stale_id: false,
        login: false,
        context: None,
        candidates_kind: Some(CandidatesKind::UriMatches),
    })
}

fn summary() -> ItemSummary {
    ItemSummary {
        id: Uuid::new_v4(),
        name: "GitHub".into(),
        scope: VaultScope::Personal,
        kind: ItemKind::Login,
        fields: vec![
            FieldDescriptor {
                selector: FieldSelector::Password,
                label: "password".into(),
                secret: true,
                linked_to: None,
                size: None,
            },
            FieldDescriptor {
                selector: FieldSelector::Custom("pw".into()),
                label: "pw".into(),
                secret: true,
                linked_to: Some("password".into()),
                size: None,
            },
            FieldDescriptor {
                selector: FieldSelector::Attachment("client.pem".into()),
                label: "Attachment: client.pem".into(),
                secret: true,
                linked_to: None,
                size: Some(1234),
            },
        ],
        reprompt: false,
        writable: true,
        revision: ts(),
    }
}

fn grant() -> Grant {
    Grant {
        id: GrantId::new(),
        agent_id: AgentId::new(),
        item: ResolvedItem {
            item_ref: "vw://home/alice/personal/7c1e0000-0000-4000-8000-000000000001"
                .parse()
                .unwrap(),
            display_name: "GitHub".into(),
        },
        mapping: "A=password".parse().unwrap(),
        reason: "r".into(),
        granted_at: ts(),
        granted_by: "me".into(),
        expires_at: None,
        once: false,
        uses: 0,
        last_access_at: None,
        bindings: Bindings::default(),
        status: GrantStatus::Active,
        output_mode: OutputMode::ExitCodeOnly,
        command_pattern: Some("npm *".into()),
        command_exact: None,
        secret_id: None,
        kind: sesa_core::model::GrantKind::Secret,
        confirm_each_use: false,
        rev: 0,
    }
}

fn requests() -> Vec<Request> {
    vec![
        Request::Access {
            item: Some("github".into()),
            mapping: "GH=password".into(),
            reason: "x".into(),
            mode: AccessMode::Exec,
            wait: true,
            command: Some("npm test".into()),
            dry_run: false,
            grant: None,
            hint: None,
            parts: vec![],
            renders: vec![],
        },
        Request::Access {
            item: None,
            mapping: "DB_USER,DB_PASS=password".into(),
            reason: "x".into(),
            mode: AccessMode::Exec,
            wait: true,
            command: None,
            dry_run: true,
            grant: Some(GrantId::new()),
            hint: Some("netbox".into()),
            parts: vec![
                AccessPart {
                    item: Some("github".into()),
                    mapping: "GH=password".into(),
                    ..Default::default()
                },
                AccessPart { grant: Some(GrantId::new()), ..Default::default() },
            ],
            renders: vec!["a.conf".into()],
        },
        Request::WaitDecision { request_id: RequestId::new() },
        Request::Renew,
        Request::ListGrants,
        Request::PairStart {
            display_name: "codex".into(),
            public_key: Some("AAAA".into()),
            project: None,
            agent_type: None,
            scope: Vec::new(),
            relay: None,
        },
        Request::PairStart {
            display_name: "codex".into(),
            public_key: None,
            project: None,
            agent_type: None,
            scope: vec!["collection:alice/Org/Infra".into()],
            relay: Some(RelayInfo {
                host: "build-1".into(),
                user: "ci".into(),
                machine_id: "abc".into(),
                trust: None,
            }),
        },
        Request::PairWait { request_id: RequestId::new() },
        Request::Status,
        Request::StatusReport { window: None },
        Request::StatusReport { window: Some(StatusWindow::Week) },
        Request::LoginStart { account: "alice".into() },
        Request::LoginInput { session: Uuid::new_v4(), value: SecretValue::new("hunter2") },
        Request::LoginCancel { session: Uuid::new_v4() },
        Request::SetQuickUnlock {
            account: "alice".into(),
            enable: true,
            method: Some(QuickMethod::Pin),
            pin: Some(SecretValue::new("1234")),
            lifetime_secs: Some(3600),
        },
        Request::QuickUnlock { account: "alice".into(), pin: None },
        Request::Lock { account: None },
        Request::Reconnect { account: Some("alice".into()) },
        Request::Lock { account: Some("alice".into()) },
        Request::ListPending,
        Request::Decide {
            request_id: RequestId::new(),
            approve: true,
            duration: GrantDuration::For(3600),
            renew_secs: Some(900),
            mapping: Some("A=password".into()),
            bindings: Some(Bindings {
                cwd_prefix: Some("/x".into()),
                anchor_exe: None,
                host: Some("h".into()),
                claims: vec![sesa_core::oidc::ClaimConstraint {
                    claim: "ref_protected".into(),
                    pattern: "true".into(),
                }],
                container: Some(sesa_core::container::ContainerBinding {
                    image: Some("ghcr.io/acme/*".into()),
                    compose_service: Some("web".into()),
                    ..Default::default()
                }),
            }),
            note: Some("ok".into()),
            output_mode: Some(OutputMode::None),
            command_pattern: Some("npm *".into()),
            extend_grant: Some(GrantId::new()),
            item: Some("vw://home/alice/github".into()),
            groups: vec![PickGroup {
                item: "vw://home/alice/other".into(),
                mapping: "X=password".into(),
            }],
            scope: Some(vec![sesa_core::scope::ScopeEntry::new(
                sesa_core::scope::ScopeTarget::Account { account: "alice".into() },
            )]),
            relay_trust: None,
            confirm_each_use: true,
            remote_trust: None,
        },
        Request::Decide {
            request_id: RequestId::new(),
            approve: false,
            duration: GrantDuration::Once,
            renew_secs: None,
            mapping: None,
            bindings: None,
            note: None,
            output_mode: None,
            command_pattern: None,
            extend_grant: None,
            item: None,
            groups: vec![],
            scope: None,
            relay_trust: None,
            confirm_each_use: false,
            remote_trust: None,
        },
        Request::ListAgents,
        Request::RemoveAgent { agent_id: AgentId::new() },
        Request::SetRenewInterval { agent_id: AgentId::new(), renew_secs: 600 },
        Request::ListAllGrants,
        Request::Revoke { grant_id: GrantId::new() },
        Request::UpdateGrant {
            grant_id: GrantId::new(),
            changes: GrantChanges {
                expires: Some(GrantDuration::Unlimited),
                mapping: Some("A=password".into()),
                reason: Some("r".into()),
                output_mode: Some(OutputMode::None),
                command_pattern: Some(None),
                cwd_prefix: Some(Some("/tmp".into())),
                container: Some(Some(sesa_core::container::ContainerBinding {
                    devcontainer_folder: Some("/home/u/p".into()),
                    ..Default::default()
                })),
                host: Some(Some("build-1".into())),
                confirm_each_use: Some(true),
                claims: Some(vec![sesa_core::oidc::ClaimConstraint {
                    claim: "environment".into(),
                    pattern: "prod".into(),
                }]),
            },
        },
        Request::CreateGrant {
            agent_id: AgentId::new(),
            item: "github".into(),
            mapping: "GH=password".into(),
            reason: Some("why".into()),
            duration: GrantDuration::For(60),
            output_mode: Some(OutputMode::ExitCodeOnly),
            command_pattern: Some("npm *".into()),
            cwd_prefix: Some("/x".into()),
            container: None,
            host: Some("*".into()),
            note: None,
            confirm_each_use: true,
            claims: Vec::new(),
        },
        Request::OidcIssuers,
        Request::OidcTest { issuer: Some("gitlab".into()), jwt: SecretValue::new("a.b.c") },
        Request::VerifySecret {
            item: Some("vw://home/alice/7c1e0000-0000-4000-8000-000000000001".into()),
            grant: None,
            field: "attachment:ca.pem".into(),
            candidate: SecretValue::new("c2VjcmV0"),
            binary: true,
            source: VerifySource::File { path: "deploy/ca.pem".into() },
            reason: "check drift".into(),
            wait: true,
        },
        Request::ListItems { account: None, scope_of: Some(AgentId::new()) },
        Request::SearchItems {
            query: Some("net".into()),
            kind: Some("login".into()),
            path: Some("Infra/Switches".into()),
            uri: Some("https://sw1.example.org".into()),
            limit: Some(10),
            cursor: None,
        },
        Request::ScopeCatalog,
        Request::ScopePreview { entries: Vec::new(), limit: Some(100) },
        Request::ScopeResolve { spec: "folder:alice/Infra".into(), this_level_only: true },
        Request::SetAgentScope {
            agent_id: AgentId::new(),
            entries: Some(Vec::new()),
            show_uri_hosts: Some(true),
            restrict_requests: None,
        },
        Request::AuditTail { n: 50 },
        Request::Subscribe,
        Request::CreateSecret {
            target: sesa_core::secret::SecretTarget::New {
                item: sesa_core::secret::NewItemSpec {
                    name: "sw1 admin".into(),
                    kind: sesa_core::secret::NewItemKind::default(),
                    username: Some("admin".into()),
                    uris: vec![],
                    notes: None,
                    fields: vec![],
                    hints: PlacementHints::default(),
                },
                field: "password".into(),
            },
            generate: Some(sesa_core::secret::GenSpec::default()),
            value: None,
            captured: false,
            source: Some(sesa_core::secret::SecretSource::File { path: "secrets/x".into() }),
            purpose: "switch admin".into(),
            binary: false,
        },
        Request::CreateSecret {
            target: sesa_core::secret::SecretTarget::Existing {
                item: "tls".into(),
                field: "attachment:client.pem".into(),
            },
            generate: None,
            value: Some(SecretValue::new("AAEC")),
            captured: false,
            source: None,
            purpose: "client cert".into(),
            binary: true,
        },
        Request::CaptureCommand {
            command: "tr -d x < f".into(),
            cwd: Some("/p".into()),
            captures: vec!["tok".into()],
            reason: "import".into(),
            wait: true,
        },
        Request::SshExecAgentOpen {
            key: Some("deploy key".into()),
            command: "ssh web1 uptime".into(),
            hostname: Some("web1.example.org".into()),
            port: Some(22),
            user: Some("root".into()),
            name: Some("web1".into()),
            wait: true,
            local_agent: false,
            delivery: Some(PasswordDelivery::Askpass),
            route: vec![RouteHop {
                name: "ops@bastion:2200".into(),
                hostname: "bastion.example.org".into(),
                port: 2200,
                user: Some("ops".into()),
            }],
            via_proxy_command: false,
            forward_agent: true,
            shell: Some(RemoteShell::Cmd),
            wraps_secrets: true,
            session_template: None,
        },
        Request::SshExecLearn { id: "x".into(), keys: vec!["[host]:22 ssh-ed25519 AAAA".into()] },
        Request::SshExecPassword { id: "x".into(), su: false, step: 0 },
        Request::SshExecPassword { id: "x".into(), su: true, step: 1 },
        Request::SshExecRepick { id: "x".into() },
        Request::PasskeyGet {
            rp_id: "sso.example.org".into(),
            origin: "https://sso.example.org".into(),
            challenge: "Y2hhbGxlbmdl".into(),
            allow_credentials: vec!["aWQ".into()],
            item: None,
            reason: "sign in".into(),
        },
        Request::PasskeyCreate {
            rp_id: "sso.example.org".into(),
            rp_name: None,
            origin: "https://sso.example.org".into(),
            challenge: "Y2hhbGxlbmdl".into(),
            user_id: "dXNlcg".into(),
            user_name: "alice".into(),
            user_display_name: None,
            exclude_credentials: Vec::new(),
            item: Some("login".into()),
            name: None,
            placement: sesa_core::secret::PlacementHints::default(),
            reason: "register".into(),
        },
        Request::DecideRepick {
            request_id: RequestId::new(),
            repick: Repick { what: RepickWhat::Password, hop: Some(1) },
        },
        Request::SshExecAgentClose { id: "x".into() },
        Request::HostFacts { id: "x".into(), output: Some("Linux 6.1 x86_64".into()), error: None },
        Request::ListHosts { query: Some("web".into()) },
        Request::HostsList { query: None },
        Request::HostForget { host: "web1".into() },
        Request::HostRekey { host: "web1".into(), confirm: Some(vec!["SHA256:abc".into()]) },
        Request::HostProbeOpen { host: "web1".into() },
        Request::HostProbeFacts { id: "x".into(), output: None, error: Some("timeout".into()) },
        Request::HostProbeClose { id: "x".into() },
        Request::SshExecDone {
            id: Some("x".into()),
            command: "ssh web1 uptime".into(),
            hostname: None,
            port: None,
            user: None,
            key: "local-agent".into(),
            exit_code: 0,
            duration_ms: 12,
            bytes: Some(10),
            note: Some("su_secrets=staged cleanup=ok".into()),
            su_steps: vec![crate::proto::SuStepResult::Accepted],
        },
        Request::ShareViaSend {
            item: "vw://home/alice/db".into(),
            fields: vec!["password".into(), "field:token".into()],
            attachment: None,
            recipient_hint: "vendor support".into(),
            reason: "ticket 42".into(),
            max_access_count: Some(1),
            expires_in_secs: Some(3600),
            password_protect: true,
            hide_email: Some(true),
            deliver: Some(SendDeliver::Approver),
            wait: true,
        },
        Request::ShareViaSend {
            item: "db".into(),
            fields: vec![],
            attachment: Some("kubeconfig".into()),
            recipient_hint: String::new(),
            reason: "r".into(),
            max_access_count: None,
            expires_in_secs: None,
            password_protect: false,
            hide_email: None,
            deliver: None,
            wait: false,
        },
        Request::DecideSend {
            request_id: RequestId::new(),
            decision: SendDecision {
                max_access_count: Some(2),
                expires_in_secs: Some(7200),
                password_protect: Some(true),
                hide_email: Some(false),
                deliver: Some(SendDeliver::Approver),
            },
        },
        Request::ListSends,
        Request::RevokeSend { id: "abc".into() },
        Request::ListSecrets,
        Request::InboxList,
        Request::InboxPlace {
            secret_id: sesa_core::ids::SecretId::new(),
            placement: Placement {
                org: Some("Ops".into()),
                collections: vec!["Net".into()],
                ..Default::default()
            },
        },
        Request::InboxDiscard { secret_id: sesa_core::ids::SecretId::new() },
        Request::PlacementOptions { account: None },
    ]
}

#[expect(clippy::too_many_lines, reason = "one sample per variant")]
fn responses() -> Vec<Response> {
    vec![
        Response::Ok,
        Response::Error { code: ErrorCode::Locked, message: "locked".into() },
        Response::AccessGranted {
            grant_id: GrantId::new(),
            values: vec![("GH".into(), SecretValue::new("tok"))],
            lease_expires_at: ts(),
            output_mode: OutputMode::ExitCodeOnly,
            item_name: Some("GitHub".into()),
            parts: vec![GrantedPart {
                grant_id: GrantId::new(),
                item_name: Some("GitHub".into()),
                targets: vec!["GH".into()],
                secret_id: Some("vw://home/alice/7c1e0000-0000-4000-8000-000000000001".into()),
            }],
            binary: vec!["CERT".into()],
            secret_id: Some("vw://home/alice/7c1e0000-0000-4000-8000-000000000001".into()),
        },
        Response::Verified {
            result: VerifyResult::NoMatch,
            grant_id: Some(GrantId::new()),
            item_name: Some("GitHub".into()),
            secret_id: None,
        },
        Response::GrantRejected {
            code: sesa_core::policy::GrantRejection::Revoked,
            reason: "the grant was revoked".into(),
        },
        Response::GrantCreated { grant: Box::new(grant()) },
        Response::AccessPending { request_id: RequestId::new() },
        Response::AccessDenied { reason: "denied".into() },
        Response::Renewed { lease_expires_at: ts() },
        Response::Grants {
            grants: vec![GrantHandle {
                grant_id: GrantId::new(),
                item: "GitHub".into(),
                item_name: "GitHub".into(),
                targets: vec!["GH".into()],
                mapping: "GH=password".into(),
                expires_at: Some(ts()),
                once: false,
                status: GrantStatus::Active,
                output_mode: OutputMode::None,
                command_pattern: Some("npm *".into()),
                command_exact: None,
                lease_expires_at: Some(ts()),
                kind: GrantKind::Secret,
                secret_id: Some("vw://home/alice/x".into()),
            }],
        },
        Response::PairPending { request_id: RequestId::new(), code: "K7M2QX".into() },
        Response::Paired { agent_id: AgentId::new(), token: Some(SecretValue::new("sesa_x")) },
        Response::Paired { agent_id: AgentId::new(), token: None },
        Response::Status {
            accounts: vec![AccountStatus {
                session_expired: false,
                live_updates: None,
                account: "alice".into(),
                instance: "home".into(),
                status: BackendStatus::Locked,
                quick_unlock: Some(QuickUnlockInfo {
                    method: QuickMethod::Polkit,
                    available: true,
                    needs_pin: false,
                    lifetime_secs: 86_400,
                    expires_at: None,
                    attempts_left: 5,
                }),
                unlock_methods: vec![UnlockMethod::Password, UnlockMethod::Device],
            }],
        },
        Response::QuickUnlock { outcome: QuickUnlockOutcome::WrongPin { attempts_left: 4 } },
        Response::QuickUnlock {
            outcome: QuickUnlockOutcome::Wiped { reason: "too many attempts".into() },
        },
        Response::LoginPrompt {
            session: Uuid::new_v4(),
            kind: LoginPromptKind::ChooseMethod {
                methods: vec![UnlockMethod::Password, UnlockMethod::Device],
            },
        },
        Response::LoginPrompt {
            session: Uuid::new_v4(),
            kind: LoginPromptKind::DeviceApproval {
                fingerprint: "a-b-c-d-e".into(),
                timeout_secs: 300,
            },
        },
        Response::LoginPrompt { session: Uuid::new_v4(), kind: LoginPromptKind::MasterPassword },
        Response::LoginPrompt { session: Uuid::new_v4(), kind: LoginPromptKind::Totp },
        Response::LoginPrompt {
            session: Uuid::new_v4(),
            kind: LoginPromptKind::OpenBrowser { url: "https://x".into(), relay: true },
        },
        Response::LoginPrompt { session: Uuid::new_v4(), kind: LoginPromptKind::Done },
        Response::LoginPrompt {
            session: Uuid::new_v4(),
            kind: LoginPromptKind::Failed { message: "bad".into() },
        },
        Response::Pending {
            requests: vec![
                access_pending(),
                pick_pending(),
                pending(PendingKind::Send {
                    agent_id: AgentId::new(),
                    item: "db".parse().unwrap(),
                    item_display: "db".into(),
                    fields: vec!["Password".into()],
                    attachment: Some(SendAttachmentInfo {
                        name: "kubeconfig".into(),
                        size: Some(3072),
                    }),
                    recipient_hint: "vendor".into(),
                    reason: "r".into(),
                    max_access_count: 1,
                    expires_in_secs: 86_400,
                    password_protect: false,
                    hide_email: true,
                    deliver: SendDeliver::Approver,
                    max_expiry_secs: 604_800,
                    max_access_cap: 10,
                    url_to_agent: false,
                    outside_scope: false,
                }),
                pending(PendingKind::Pairing {
                    code: "ABC234".into(),
                    project: Some("/p".into()),
                    agent_type: Some("codex".into()),
                    proposed_scope: Vec::new(),
                    proposed_unresolved: vec!["folder:alice/x".into()],
                    relay: Some(RelayInfo {
                        host: "build-1".into(),
                        user: "ci".into(),
                        machine_id: "abc".into(),
                        trust: None,
                    }),
                    fingerprint: Some("SHA256:abc".into()),
                    workload: Some(WorkloadInfo {
                        issuer: "gitlab".into(),
                        identity: "infra/switches".into(),
                    }),
                }),
            ],
        },
        Response::Agents {
            agents: vec![AgentInfo {
                id: AgentId::new(),
                display_name: "a".into(),
                project: None,
                agent_type: None,
                renew_interval_secs: 3600,
                lease_expires_at: ts(),
                created_at: ts(),
                bindings: Bindings::default(),
                auth: "bearer".into(),
                scope: Vec::new(),
                show_uri_hosts: false,
                restrict_requests: false,
                relay: None,
                workload: None,
                remote_trust: None,
            }],
        },
        Response::GrantUpdated { grant: Box::new(grant()) },
        Response::AllGrants { grants: vec![grant()] },
        Response::Items {
            items: vec![ListedItem {
                account: "alice".into(),
                item: summary(),
                confirm_always: true,
                outside_scope: true,
            }],
        },
        Response::Audit { events: vec![AuditEvent::new(ts(), AuditKind::AccessAllowed)] },
        Response::SendShared {
            send_id: "s1".into(),
            url: Some(SecretValue::new("https://v.example.invalid/#/send/a/k")),
            expires_at: ts(),
            max_access_count: 1,
            password_protected: true,
            deliver: SendDeliver::Agent,
        },
        Response::SendCreated {
            send: send_info(),
            url: SecretValue::new("https://v.example.invalid/#/send/a/k"),
            password: Some(SecretValue::new("dummy-pass-phrase")),
        },
        Response::Sends { sends: vec![send_info()] },
    ]
}

fn send_info() -> SendInfo {
    SendInfo {
        id: "s1".into(),
        agent_id: AgentId::new(),
        agent_name: "a".into(),
        account: "alice".into(),
        item: "db".into(),
        fields: vec!["Password".into()],
        kind: SendKind::Text,
        recipient_hint: "vendor".into(),
        reason: "r".into(),
        created_at: ts(),
        expires_at: ts(),
        max_access_count: 1,
        access_count: Some(0),
        password_protected: false,
        deliver: SendDeliver::Approver,
        state: SendState::Active,
    }
}

fn events() -> Vec<Event> {
    vec![
        Event::NewApprovalRequest { pending: Box::new(access_pending()) },
        Event::ApprovalResolved {
            request_id: RequestId::new(),
            outcome: ApprovalOutcome::TimedOut,
        },
        Event::ApprovalUpdated { pending: Box::new(access_pending()) },
        Event::GrantChanged { grant_id: GrantId::new(), status: GrantStatus::Revoked },
        Event::LockStateChanged { account: "alice".into(), status: BackendStatus::Unlocked },
        Event::Audit { event: AuditEvent::new(ts(), AuditKind::Locked) },
    ]
}

fn roundtrip<T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug>(
    v: &T,
) -> serde_json::Value {
    let j = serde_json::to_value(v).unwrap();
    let back: T = serde_json::from_value(j.clone()).unwrap();
    assert_eq!(&back, v);
    j
}

#[test]
fn every_request_roundtrips_with_matching_tag() {
    let all = requests();
    for r in &all {
        let j = roundtrip(&RequestEnvelope { id: 9, body: r.clone() });
        assert_eq!(j["body"]["type"], r.type_name());
    }
    let mut names: Vec<_> = all.iter().map(Request::type_name).collect();
    names.dedup();
    assert!(names.len() >= 20, "all 20 request variants covered");
}

#[test]
fn every_response_roundtrips_with_matching_tag() {
    let all = responses();
    for r in &all {
        let j = roundtrip(&ResponseEnvelope { id: 3, body: r.clone() });
        assert_eq!(j["body"]["type"], r.type_name());
        roundtrip(&ServerMessage::Response(ResponseEnvelope { id: 3, body: r.clone() }));
    }
    let mut names: Vec<_> = all.iter().map(Response::type_name).collect();
    names.dedup();
    assert!(names.len() >= 16, "all 16 response variants covered");
}

#[test]
fn every_event_roundtrips_in_server_message() {
    for e in events() {
        let j = roundtrip(&ServerMessage::Event(e.clone()));
        assert_eq!(j["kind"], "event");
        assert_eq!(j["type"], e.type_name());
        roundtrip(&e);
    }
}

#[test]
fn handshake_roundtrips() {
    for auth in [
        ClientAuth::AgentToken { token: SecretValue::new("sesa_t") },
        ClientAuth::Approver { secret: SecretValue::new("s") },
        ClientAuth::Pairing { display_name: "codex".into() },
        ClientAuth::Ed25519 { agent_id: AgentId::new() },
    ] {
        for client in
            [ClientKind::Cli, ClientKind::Mcp, ClientKind::Gui, ClientKind::Web, ClientKind::Relay]
        {
            roundtrip(&ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client,
                auth: auth.clone(),
                hints: None,
            });
        }
    }
    for role in [
        Role::Agent { agent_id: AgentId::new() },
        Role::Approver,
        Role::Pairing,
        Role::Relay { relay_id: AgentId::new() },
    ] {
        roundtrip(&HelloReply::Accepted(ServerHello {
            version: PROTOCOL_VERSION,
            role,
            daemon_version: Some("0.0.1+abc".into()),
            relay_trust: None,
            relay_trust_legacy: false,
            mcp_exec: None,
            ssh_exec: None,
            exec_shell: None,
        }));
    }
    roundtrip(&HelloReply::Rejected { code: ErrorCode::VersionMismatch, message: "v2".into() });
    roundtrip(&HelloReply::Challenge { challenge: "AAAA".into(), hub_id: None });
    roundtrip(&HelloReply::Challenge { challenge: "AAAA".into(), hub_id: Some("hub-1".into()) });
    // an old server's challenge has no hub id
    let old: HelloReply = serde_json::from_str(r#"{"Challenge":{"challenge":"AAAA"}}"#)
        .or_else(|_| serde_json::from_str(r#"{"type":"challenge","challenge":"AAAA"}"#))
        .unwrap();
    assert_eq!(old, HelloReply::Challenge { challenge: "AAAA".into(), hub_id: None });
    roundtrip(&ClientProof { signature: "AAAA".into() });
    assert_eq!(PROTOCOL_VERSION, 2);
    assert_eq!(MIN_PROTOCOL_VERSION, 1);
}

#[test]
fn auth_message_layout() {
    let m = auth_message(&[7u8; CHALLENGE_LEN], 0x0102);
    assert!(m.starts_with(b"sesa-auth-v1"));
    assert_eq!(m.len(), 12 + CHALLENGE_LEN + 8);
    assert_eq!(&m[m.len() - 8..], &[0, 0, 0, 0, 0, 0, 1, 2]);
}

#[test]
fn v1_pair_start_without_key_parses() {
    let r: Request = serde_json::from_str(r#"{"type":"pair_start","display_name":"x"}"#).unwrap();
    assert!(matches!(r, Request::PairStart { public_key: None, .. }));
}

#[test]
fn wire_shape_is_stable() {
    let j = serde_json::to_value(RequestEnvelope { id: 1, body: Request::Renew }).unwrap();
    assert_eq!(j, serde_json::json!({"id": 1, "body": {"type": "renew"}}));
    let j = serde_json::to_value(Request::Access {
        item: Some("a".into()),
        mapping: "X=password".into(),
        reason: "r".into(),
        mode: AccessMode::Reveal,
        wait: false,
        command: None,
        dry_run: false,
        grant: None,
        hint: None,
        parts: vec![],
        renders: vec![],
    })
    .unwrap();
    assert_eq!(j["mode"], "reveal");
    // single-part requests keep their exact wire shape
    assert!(j.get("parts").is_none() && j.get("renders").is_none());
}

#[test]
fn secrets_are_redacted_in_debug_but_serialized_on_wire() {
    let r = Request::LoginInput { session: Uuid::nil(), value: SecretValue::new("hunter2") };
    assert!(!format!("{r:?}").contains("hunter2"));
    let resp = Response::AccessGranted {
        grant_id: GrantId::new(),
        values: vec![("A".into(), SecretValue::new("v4lue"))],
        lease_expires_at: ts(),
        output_mode: OutputMode::Masked,
        item_name: None,
        parts: vec![],
        binary: vec![],
        secret_id: None,
    };
    assert!(!format!("{resp:?}").contains("v4lue"));
    assert!(serde_json::to_string(&resp).unwrap().contains("v4lue"));
    let hello = ClientHello {
        features: Vec::new(),
        version: 1,
        client: ClientKind::Cli,
        auth: ClientAuth::AgentToken { token: SecretValue::new("sesa_tok") },
        hints: None,
    };
    assert!(!format!("{hello:?}").contains("sesa_tok"));
}

#[test]
fn approver_only_classification() {
    for r in requests() {
        let agent_side = matches!(
            r.type_name(),
            "access"
                | "wait_decision"
                | "renew"
                | "list_grants"
                | "pair_start"
                | "pair_wait"
                | "create_secret"
                | "capture_command"
                | "ssh_exec_agent_open"
                | "ssh_exec_agent_close"
                | "ssh_exec_learn"
                | "ssh_exec_done"
                | "ssh_exec_password"
                | "ssh_exec_repick"
                | "host_facts"
                | "list_hosts"
                | "share_via_send"
                | "verify_secret"
                | "list_secrets"
                | "search_items"
                | "passkey_get"
                | "passkey_create"
        );
        assert_eq!(r.is_approver_only(), !agent_side, "{}", r.type_name());
    }
}

#[test]
fn agent_info_has_no_token_hash() {
    let a = sesa_core::model::Agent {
        id: AgentId::new(),
        display_name: "a".into(),
        renew_interval_secs: 60,
        token_hash: Some(TokenHash::of("x")),
        lease_expires_at: ts(),
        created_at: ts(),
        bindings: Bindings::default(),
        auth: AgentAuthKind::BearerToken,
        project: None,
        agent_type: None,
        scope: sesa_core::scope::SearchScope::default(),
        relay: None,
        remote_trust: None,
    };
    let info = AgentInfo {
        id: a.id,
        display_name: a.display_name.clone(),
        renew_interval_secs: a.renew_interval_secs,
        lease_expires_at: a.lease_expires_at,
        created_at: a.created_at,
        bindings: a.bindings.clone(),
        auth: a.auth.label().to_owned(),
        project: a.project.clone(),
        agent_type: a.agent_type.clone(),
        scope: Vec::new(),
        show_uri_hosts: false,
        restrict_requests: false,
        relay: None,
        workload: None,
        remote_trust: None,
    };
    assert!(
        !serde_json::to_string(&info).unwrap().contains(a.token_hash.as_ref().unwrap().as_hex())
    );
}

#[tokio::test]
async fn frames_carry_protocol_messages() {
    let (mut c, mut s) = duplex(1 << 16);
    let hello = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Mcp,
        auth: ClientAuth::AgentToken { token: SecretValue::new("sesa_t") },
        hints: None,
    };
    write_frame(&mut c, &hello).await.unwrap();
    assert_eq!(read_frame::<_, ClientHello>(&mut s).await.unwrap(), hello);
    for r in requests() {
        write_frame(&mut c, &RequestEnvelope { id: 1, body: r.clone() }).await.unwrap();
        assert_eq!(read_frame::<_, RequestEnvelope>(&mut s).await.unwrap().body, r);
    }
    drop(c);
    assert!(matches!(read_frame::<_, RequestEnvelope>(&mut s).await, Err(FrameError::Closed)));
}

#[test]
fn old_wire_forms_still_parse() {
    // Messages from before output modes / command binding (fields absent).
    let r: Request = serde_json::from_value(serde_json::json!({
        "type": "access", "item": "a", "mapping": "X=password", "reason": "r",
        "mode": "exec", "wait": true
    }))
    .unwrap();
    assert!(matches!(
        r,
        Request::Access { command: None, grant: None, hint: None, item: Some(_), .. }
    ));
    // a handle request may omit item and mapping
    let r: Request = serde_json::from_value(serde_json::json!({
        "type": "access", "grant": GrantId::new(), "reason": "r", "mode": "exec", "wait": true
    }))
    .unwrap();
    assert!(matches!(r, Request::Access { item: None, grant: Some(_), .. }));
    let r: Request = serde_json::from_value(serde_json::json!({
        "type": "decide", "request_id": RequestId::new(), "approve": true,
        "duration": "1h", "renew_secs": null, "mapping": null, "bindings": null, "note": null
    }))
    .unwrap();
    assert!(matches!(
        r,
        Request::Decide {
            output_mode: None,
            command_pattern: None,
            extend_grant: None,
            item: None,
            ..
        }
    ));
    let r: Response = serde_json::from_value(serde_json::json!({
        "type": "access_granted", "grant_id": GrantId::new(), "values": [],
        "lease_expires_at": ts()
    }))
    .unwrap();
    assert!(matches!(r, Response::AccessGranted { output_mode: OutputMode::Masked, .. }));
}

#[test]
fn grant_changes_null_clears_and_absent_keeps() {
    let c: GrantChanges =
        serde_json::from_str(r#"{"command_pattern":null,"cwd_prefix":"/x"}"#).unwrap();
    assert_eq!(c.command_pattern, Some(None));
    assert_eq!(c.cwd_prefix, Some(Some("/x".into())));
    let c: GrantChanges = serde_json::from_str("{}").unwrap();
    assert!(c.is_empty());
    let c = GrantChanges { command_pattern: Some(None), ..Default::default() };
    let j = serde_json::to_string(&c).unwrap();
    assert_eq!(j, r#"{"command_pattern":null}"#);
    assert_eq!(serde_json::from_str::<GrantChanges>(&j).unwrap(), c);
}

#[test]
fn multi_part_wire_shape_and_defaults() {
    let r: Request = serde_json::from_value(serde_json::json!({
        "type": "access", "reason": "r", "mode": "exec", "wait": true,
        "parts": [
            {"item": "a", "mapping": "X=password"},
            {"grant": GrantId::new()},
            {"mapping": "T", "hint": "netbox"}
        ],
        "renders": ["app.conf"]
    }))
    .unwrap();
    let Request::Access { parts, renders, .. } = r else { panic!() };
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[1].mapping, "");
    assert_eq!(renders, ["app.conf"]);
    // old clients: no `parts` in a granted response
    let r: Response = serde_json::from_value(serde_json::json!({
        "type": "access_granted", "grant_id": GrantId::new(), "values": [],
        "lease_expires_at": ts()
    }))
    .unwrap();
    assert!(matches!(r, Response::AccessGranted { parts, .. } if parts.is_empty()));
}

fn relay_hello() -> RelayHello {
    RelayHello {
        relay_host: "build-1".into(),
        relay_user: "ci".into(),
        relay_machine_id: "m1".into(),
        relay_socket_inode: 42,
        peer: RelayPeer {
            pid: 7,
            uid: 1000,
            exe: Some("/usr/bin/sesa".into()),
            cmdline: vec!["sesa".into(), "run".into()],
            cwd: Some("/srv/app".into()),
            chain: vec![RelayProc {
                pid: 7,
                exe: Some("/usr/bin/sesa".into()),
                cmdline: vec!["sesa".into()],
            }],
            project: Some("/srv/app".into()),
        },
        route: None,
    }
}

#[test]
fn relay_hello_roundtrip_and_canonical_is_stable() {
    let h = relay_hello();
    roundtrip(&h);
    roundtrip(&ClientAuth::Relay { relay_id: AgentId::new(), hello: h.clone() });
    let again: RelayHello = serde_json::from_slice(&h.canonical()).unwrap();
    assert_eq!(again.canonical(), h.canonical());
}

#[test]
fn relay_message_covers_challenge_and_every_hello_field() {
    let h = relay_hello();
    let base = relay_message(b"chal", &h);
    assert!(base.starts_with(RELAY_DOMAIN));
    assert_ne!(base, relay_message(b"chaL", &h));
    let mut h2 = h.clone();
    h2.relay_host = "evil".into();
    assert_ne!(base, relay_message(b"chal", &h2));
    let mut h3 = h.clone();
    h3.peer.cwd = Some("/other".into());
    assert_ne!(base, relay_message(b"chal", &h3));
    let mut h4 = h.clone();
    h4.relay_socket_inode = 43;
    assert_ne!(base, relay_message(b"chal", &h4));
}

#[test]
fn relay_hello_validation_and_fingerprint() {
    let mut h = relay_hello();
    assert!(h.validate().is_ok());
    h.relay_host = "a\nb".into();
    assert!(h.validate().is_err());
    let mut h = relay_hello();
    h.peer.chain = vec![h.peer.chain[0].clone(); MAX_RELAY_CHAIN + 1];
    assert!(h.validate().is_err());
    let fp = key_fingerprint("AAAA");
    assert!(fp.starts_with("SHA256:") && !fp.ends_with('='));
    let rc = relay_hello().remote_caller(AgentId::new());
    assert_eq!(rc.relay_host, "build-1");
    assert_eq!(rc.chain.len(), 1);
}

#[test]
fn helper_messages_roundtrip_and_stay_additive() {
    let req = Request::HelperCredential {
        helper: HelperKind::Docker,
        op: HelperOp::Get,
        target: "registry.example.org".into(),
        protocol: None,
        path: None,
        username: None,
        secret: None,
        import: false,
    };
    let j = serde_json::to_string(&req).unwrap();
    assert_eq!(
        j,
        r#"{"type":"helper_credential","helper":"docker","op":"get","target":"registry.example.org"}"#
    );
    assert_eq!(serde_json::from_str::<Request>(&j).unwrap(), req);
    let hello = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Cli,
        auth: ClientAuth::Helper { helper: HelperKind::Git },
        hints: None,
    };
    let j = serde_json::to_string(&hello).unwrap();
    assert_eq!(serde_json::from_str::<ClientHello>(&j).unwrap(), hello);
    let r = Response::Helper {
        outcome: HelperOutcome::Found,
        server: "r".into(),
        username: Some("u".into()),
        secret: Some(SecretValue::new("dummy-secret")),
        item_name: None,
        list: vec![],
    };
    // Debug output never shows the secret
    assert!(!format!("{r:?}").contains("dummy-secret"));
    let j = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<Response>(&j).unwrap(), r);
    assert!(
        !Request::HelperCredential {
            helper: HelperKind::Git,
            op: HelperOp::Erase,
            target: String::new(),
            protocol: None,
            path: None,
            username: None,
            secret: None,
            import: false
        }
        .is_approver_only()
    );
    // the plain access pending form omits the helper block
    assert!(!serde_json::to_string(&access_pending()).unwrap().contains("helper"));
}

#[test]
fn relay_trust_and_route_additions_roundtrip_and_stay_compatible() {
    use sesa_core::model::{RelayTrust, ReportedRoute};
    roundtrip(&Request::DesktopInfo);
    roundtrip(&Request::SetRelayTrust { agent_id: AgentId::new(), trust: RelayTrust::Personal });
    roundtrip(&Response::Desktop {
        desktop_id: "desk-0123456789abcdef".into(),
        name: "laptop".into(),
        hub: true,
    });
    // An answer of an older daemon has no `hub` field.
    let old: Response =
        serde_json::from_str(r#"{"type":"desktop","desktop_id":"d","name":"n"}"#).unwrap();
    assert!(matches!(old, Response::Desktop { hub: false, .. }));
    roundtrip(&ClientHints {
        upstream: Some("/tmp/sesa-ci/upstream-a.sock".into()),
        ssh_connection: Some("203.0.113.7 5000 10.0.0.1 22".into()),
    });
    // the route is part of the signed hello only when present
    let plain = relay_hello();
    let mut routed = plain.clone();
    routed.route = Some(ReportedRoute {
        forward: Some("/tmp/sesa-ci/upstream-a.sock".into()),
        desktop_id: Some("desk-1".into()),
        mapping: Some("session".into()),
        sshd_pid: Some(11),
        client_addr: Some("203.0.113.7".into()),
        container: Some("0123456789ab".into()),
        listener: Some("jobs".into()),
    });
    roundtrip(&routed);
    assert!(routed.validate().is_ok());
    let mut bad = routed.clone();
    bad.route.as_mut().unwrap().container = Some("not hex".into());
    assert!(bad.validate().is_err());
    assert_ne!(plain.canonical(), routed.canonical());
    assert!(!String::from_utf8(plain.canonical()).unwrap().contains("route"));
    let rc = routed.remote_caller(AgentId::new());
    assert_eq!(rc.route, routed.route);
    assert_eq!(rc.trust, None, "a relay cannot claim a trust level");
    // an old hello without `route` still parses
    let old: RelayHello = serde_json::from_slice(&plain.canonical()).unwrap();
    assert!(old.route.is_none());
}

#[test]
fn verify_wire_forms_and_redaction() {
    let r = Request::VerifySecret {
        item: Some("x".into()),
        grant: None,
        field: "password".into(),
        candidate: SecretValue::new("c4ndidate-v4lue"),
        binary: false,
        source: VerifySource::Literal,
        reason: "r".into(),
        wait: false,
    };
    assert!(!format!("{r:?}").contains("c4ndidate-v4lue"));
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(j["type"], "verify_secret");
    assert_eq!(j["source"]["kind"], "literal");
    // `binary` is omitted when false.
    assert!(j.get("binary").is_none());
    assert!(!r.is_approver_only());
    // The answer carries nothing but the result and references.
    let v = serde_json::to_value(Response::Verified {
        result: VerifyResult::Match,
        grant_id: None,
        item_name: None,
        secret_id: None,
    })
    .unwrap();
    assert_eq!(v["type"], "verified");
    assert_eq!(v["result"], "match");
    assert_eq!(VerifyResult::NoMatch.as_str(), "no_match");
    // Old peers: new optional fields are absent and default.
    let old: PendingApproval = serde_json::from_str(
        &serde_json::to_string(&pick_pending()).unwrap().replace(",\"not_found\":\"netbox\"", ""),
    )
    .unwrap();
    assert!(matches!(
        old.kind,
        PendingKind::PickItem { not_found: None, stale_id: false, login: false, .. }
    ));
}

#[test]
fn ssh_agent_relay_variants_roundtrip() {
    let h = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Relay,
        auth: ClientAuth::SshAgent,
        hints: None,
    };
    let j = serde_json::to_string(&h).unwrap();
    assert!(j.contains("\"type\":\"ssh_agent\""));
    assert_eq!(serde_json::from_str::<ClientHello>(&j).unwrap(), h);
    let r = serde_json::to_string(&Role::SshAgent).unwrap();
    assert_eq!(r, "{\"type\":\"ssh_agent\"}");
}

#[test]
fn vault_api_variants_roundtrip() {
    let h = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Relay,
        auth: ClientAuth::VaultApi,
        hints: None,
    };
    let j = serde_json::to_string(&h).unwrap();
    assert!(j.contains("\"type\":\"vault_api\""));
    assert_eq!(serde_json::from_str::<ClientHello>(&j).unwrap(), h);
    assert_eq!(serde_json::to_string(&Role::VaultApi).unwrap(), "{\"type\":\"vault_api\"}");
    roundtrip(&Request::VaultToken { ttl_secs: Some(60) });
    roundtrip(&Request::VaultToken { ttl_secs: None });
    roundtrip(&Request::VaultTokenRevoke { token: SecretValue::new("sesa_dummy".to_owned()) });
    assert_eq!(Request::VaultToken { ttl_secs: None }.type_name(), "vault_token");
}

#[test]
fn remote_approver_wire_forms() {
    roundtrip(&ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Cli,
        auth: ClientAuth::RemoteApprover { name: "anna".into(), desktop_id: "d-1".into() },
        hints: None,
    });
    roundtrip(&Request::Hub { hub: "hub1".into(), request: Box::new(Request::ListPending) });
    roundtrip(&Request::HubTargets);
    roundtrip(&Request::SelfCheck);
    roundtrip(&Response::SelfCheck {
        info: Box::new(SelfCheckInfo {
            hello_warning: None,
            grant_problems: Vec::new(),
            version: "0.2.8".into(),
            pid: 4,
            peer_pid: 5,
            proc_inspect_ok: false,
            proc_error: Some("denied".into()),
            hub_versions: vec![("hub1".into(), "0.2.7".into())],
            ..Default::default()
        }),
    });
    // additive: an answer of an older field set still parses
    let old: SelfCheckInfo =
        serde_json::from_str(r#"{"version":"1","pid":1,"peer_pid":2,"proc_inspect_ok":true}"#)
            .unwrap();
    assert!(old.hub_targets.is_empty() && !old.exe_deleted);
    roundtrip(&Request::HubAttach {
        name: "hub1".into(),
        ssh: Some("admin@hub.example.org".into()),
        approver_name: Some("anna".into()),
        remote_socket: None,
    });
    roundtrip(&Request::HubDetach { name: "hub1".into() });
    let target = HubTargetInfo {
        name: "hub1".into(),
        state: "attached".into(),
        locked: Some(true),
        can_unlock: true,
        pending: 2,
        hub_id: Some("h".into()),
        ssh: None,
        approver_name: "anna".into(),
        socket: "/run/u/sesa/hubs/hub1.sock".into(),
        remote_socket: "/run/sesa-approvers/approver.sock".into(),
        last_error: None,
        since: None,
    };
    roundtrip(&Response::HubTargets {
        public_key: Some("ssh-ed25519 AAAA".into()),
        targets: vec![target.clone()],
    });
    roundtrip(&Response::HubAttached {
        target: target.clone(),
        public_key: "ssh-ed25519 AAAA".into(),
    });
    roundtrip(&Event::HubState { target });
    roundtrip(&Event::Hub { hub: "hub1".into(), event: Box::new(Event::InboxChanged) });
    roundtrip(&Event::ApprovalDecidedBy {
        request_id: RequestId::new(),
        by: "anna".into(),
        outcome: ApprovalOutcome::Approved,
    });
}

#[test]
fn approver_message_binds_everything() {
    let m = approver_message(b"chal", "hub", "desk", "anna");
    assert!(m.starts_with(APPROVER_DOMAIN));
    for other in [
        approver_message(b"chat", "hub", "desk", "anna"),
        approver_message(b"chal", "hub2", "desk", "anna"),
        approver_message(b"chal", "hub", "desk2", "anna"),
        approver_message(b"chal", "hub", "desk", "ben"),
        // lengths keep the fields apart
        approver_message(b"chal", "hubd", "esk", "anna"),
    ] {
        assert_ne!(m, other);
    }
    // the agent proof message is a different domain
    assert_ne!(&auth_message(b"chal", 1)[..12], &m[..12]);
}

#[test]
fn remote_approver_allow_list() {
    assert!(Request::ListPending.remote_approver_allowed());
    assert!(Request::ConfigPending.remote_approver_allowed());
    assert!(Request::Subscribe.remote_approver_allowed());
    // settings are readable remotely (read-only, no unlock right), there is no write request
    assert!(Request::SettingsGet.remote_approver_allowed());
    assert!(!Request::SettingsGet.needs_unlock_right());
    assert!(Request::SettingsGet.is_approver_only());
    assert!(!Request::ApproverPresence.remote_approver_allowed());
    // the inbox is allowed, with the unlock right (ADR 0036); the item policy stays closed
    for r in [
        Request::InboxList,
        Request::InboxDiscard { secret_id: SecretId::default() },
        Request::PlacementOptions { account: None },
    ] {
        assert!(r.remote_approver_allowed() && r.needs_unlock_right(), "{r:?}");
    }
    assert!(
        !Request::Hub { hub: "x".into(), request: Box::new(Request::ListPending) }
            .remote_approver_allowed()
    );
    // agent requests are not approver requests at all
    assert!(!Request::Renew.remote_approver_allowed());
    assert!(Request::LoginCancel { session: uuid::Uuid::nil() }.needs_unlock_right());
    assert!(!Request::ListPending.needs_unlock_right());
}

#[test]
fn grant_store_requests_are_approver_only_and_need_the_unlock_right() {
    for r in [
        Request::GrantsRekey { account: None, drop_previous: false },
        Request::GrantsAdopt { account: None, rows: None },
        Request::GrantsPurgeInvalid { account: None },
    ] {
        assert!(r.is_approver_only(), "{r:?}");
        assert!(r.remote_approver_allowed(), "{r:?}");
        assert!(r.needs_unlock_right(), "{r:?}");
        let j = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&j).unwrap(), r);
    }
}

#[test]
fn oidc_hello_roundtrips_and_hides_the_token() {
    let hello = ClientHello {
        features: Vec::new(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Cli,
        auth: ClientAuth::Oidc { jwt: SecretValue::new("aaa.bbb.ccc") },
        hints: None,
    };
    let j = serde_json::to_string(&hello).unwrap();
    assert!(j.contains(r#""type":"oidc""#), "{j}");
    assert_eq!(serde_json::from_str::<ClientHello>(&j).unwrap(), hello);
    assert!(!format!("{hello:?}").contains("aaa.bbb"), "Debug must redact the token");
    let r = Response::OidcIssuers {
        issuers: vec![OidcIssuerInfo {
            name: "gitlab".into(),
            issuer: "https://gitlab.example".into(),
            audiences: vec!["sesa".into()],
            jwks_url: None,
            allowed_algs: vec!["RS256".into()],
            max_token_age_secs: 3600,
            clock_skew_secs: 60,
            claims_display: vec!["project_path".into()],
            identity: None,
            agents: 1,
        }],
        max_grant_secs: 30 * 86400,
    };
    let j = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<Response>(&j).unwrap(), r);
}

#[test]
fn review_findings_are_additive() {
    // No findings: the field is not serialized, and an old peer's message reads as empty.
    let p = access_pending();
    let j = serde_json::to_string(&p).unwrap();
    assert!(!j.contains("findings"), "{j}");
    let old: PendingApproval = serde_json::from_str(&j).unwrap();
    assert_eq!(old.findings, Vec::<ReviewFinding>::new());

    // With findings: stable snake_case wire names, roundtrip.
    let mut p = access_pending();
    p.findings = vec![
        ReviewFinding {
            source: ReviewSource::Rules,
            severity: ReviewSeverity::High,
            code: "network_exfil".into(),
            message: "m".into(),
            evidence: None,
        },
        ReviewFinding {
            source: ReviewSource::Llm,
            severity: ReviewSeverity::Info,
            code: "x".into(),
            message: "n".into(),
            evidence: Some("curl -d x".into()),
        },
    ];
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v["findings"][0]["source"], "rules");
    assert_eq!(v["findings"][0]["severity"], "high");
    assert_eq!(v["findings"][1]["source"], "llm");
    assert_eq!(v["findings"][1]["severity"], "info");
    assert_eq!(serde_json::from_value::<PendingApproval>(v).unwrap(), p);
    assert!(
        ReviewSeverity::High > ReviewSeverity::Warn && ReviewSeverity::Warn > ReviewSeverity::Info
    );
}

#[test]
fn review_state_is_additive() {
    let p = access_pending();
    assert_eq!(p.review_state, ReviewState::None);
    let j = serde_json::to_string(&p).unwrap();
    assert!(!j.contains("review_state"), "{j}");
    let mut p = access_pending();
    p.review_state = ReviewState::Running;
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v["review_state"], "running");
    assert_eq!(serde_json::from_value::<PendingApproval>(v).unwrap(), p);
    for (s, w) in [(ReviewState::Done, "done"), (ReviewState::Failed, "failed")] {
        assert_eq!(serde_json::to_value(s).unwrap(), w);
    }
}

#[test]
fn deep_review_fields_are_additive_and_the_request_is_approver_only() {
    let p = access_pending();
    let j = serde_json::to_string(&p).unwrap();
    for k in ["\"review\"", "deep_available", "deep_state", "\"deep\""] {
        assert!(!j.contains(k), "{k} in {j}");
    }
    let mut p = access_pending();
    p.review = Some(ReviewDetail {
        summary: Some("s".into()),
        fit: Some(ReviewFit::Partial),
        ..Default::default()
    });
    p.deep_available = true;
    p.deep_state = ReviewState::Done;
    p.deep = Some(ReviewDetail { model: Some("big".into()), ..Default::default() });
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v["review"]["fit"], "partial");
    assert_eq!(v["deep_available"], true);
    assert_eq!(serde_json::from_value::<PendingApproval>(v).unwrap(), p);
    let r = Request::ReviewDeep { request_id: RequestId::new() };
    assert_eq!(r.type_name(), "review_deep");
    assert!(r.is_approver_only() && r.remote_approver_allowed());
    let back: Request = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
    assert_eq!(back, r);
}

#[test]
fn unknown_event_types_decode_to_unknown() {
    let e: Event = serde_json::from_str(r#"{"type":"some_future_event","x":1}"#).unwrap();
    assert_eq!(e, Event::Unknown);
    let m: ServerMessage =
        serde_json::from_str(r#"{"kind":"event","type":"some_future_event"}"#).unwrap();
    assert_eq!(m, ServerMessage::Event(Event::Unknown));
}

#[test]
fn hello_features_are_additive_and_gate_approval_updated() {
    // a 0.2.4 hello has no features
    let j = r#"{"version":2,"client":"cli","auth":{"type":"vault_api"}}"#;
    let h: ClientHello = serde_json::from_str(j).unwrap();
    assert_eq!(h.features, Vec::<String>::new());
    assert!(!serde_json::to_string(&h).unwrap().contains("features"));
    let mut h2 = h.clone();
    h2.features = client_features();
    let v = serde_json::to_value(&h2).unwrap();
    assert_eq!(v["features"][0], "approval_updated");
    assert_eq!(serde_json::from_value::<ClientHello>(v).unwrap(), h2);
    // only clients that announced the feature may get the event (also wrapped in `hub`)
    let upd = Event::ApprovalUpdated { pending: Box::new(access_pending()) };
    let hub = Event::Hub { hub: "h".into(), event: Box::new(upd.clone()) };
    assert!(upd.wanted_by(&client_features()) && hub.wanted_by(&client_features()));
    assert!(!upd.wanted_by(&[]) && !hub.wanted_by(&[]));
    assert!(Event::InboxChanged.wanted_by(&[]));
}

#[test]
fn reload_and_shutdown_are_owner_control_only() {
    for r in [Request::ReloadConfig, Request::Shutdown] {
        roundtrip(&r);
        assert!(r.is_approver_only(), "no agent may send it");
        assert!(r.is_local_control());
        assert!(!r.remote_approver_allowed(), "local to the daemon's host");
        assert!(!r.needs_unlock_right());
    }
    assert!(!Request::SelfCheck.is_local_control());
}

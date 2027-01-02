//! Request dispatch per role.

use std::sync::Arc;

use base64::Engine as _;
use std::time::Instant;

use sesa_backend::BackendStatus;
use sesa_core::model::{AuditKind, Grant};
use sesa_ipc::proto::{
    AccountStatus, AgentInfo, ErrorCode, GrantHandle, ListedItem, Request, Response, Role,
};
use tokio::sync::broadcast::error::RecvError;

use crate::access::{AccessArgs, backend_err};
use crate::broker::ApproverGrantOpts;
use crate::transport::Conn;
use crate::{Inner, bad, err, internal};

/// Limit of open pairing requests.
pub(crate) const MAX_PENDING_PAIRINGS: usize = 5;

/// Grant summary given to agents.
pub(crate) fn handle_of(g: &Grant) -> GrantHandle {
    GrantHandle {
        grant_id: g.id,
        item: g.item.item_ref.to_string(),
        item_name: g.item.display_name.clone(),
        targets: g.mapping.entries().iter().map(|e| e.target.as_str().to_owned()).collect(),
        expires_at: g.expires_at,
        once: g.once,
        status: g.status,
        mapping: g.mapping.to_string(),
        output_mode: g.output_mode,
        command_pattern: g.command_pattern.clone(),
        command_exact: g.command_exact.clone(),
        lease_expires_at: None,
        kind: g.kind,
        secret_id: Some(crate::access::secret_id_of(g)).filter(|s| !s.is_empty()),
    }
}

/// Handles one request of a connection according to its role.
#[expect(clippy::too_many_lines, reason = "flat dispatch over all requests")]
pub async fn handle(inner: &Arc<Inner>, conn: &Arc<Conn>, id: u64, req: Request) -> Response {
    tracing::debug!(request = req.type_name(), "request");
    if matches!(
        req,
        Request::Access { .. }
            | Request::WaitDecision { .. }
            | Request::CaptureCommand { .. }
            | Request::PasskeyGet { .. }
            | Request::PasskeyCreate { .. }
            | Request::ShareViaSend { .. }
            | Request::VerifySecret { .. }
    ) {
        inner.touch_activity();
    }
    // Allowing decisions wait for the user's verification (ADR 0040 point 12).
    if let Err(refusal) = inner.consent_gate(&req).await {
        return refusal;
    }
    match req {
        // ---- agent ----
        Request::Access {
            item,
            mapping,
            reason,
            mode,
            wait,
            command,
            dry_run,
            grant,
            hint,
            parts,
            renders,
        } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            // one value for policy matching, the broker check and the ssh bookkeeping
            let command = command.map(|c| c.trim().to_owned());
            let ssh_cmd = if dry_run { None } else { command.clone() };
            let r = inner
                .access(
                    agent_id,
                    &conn.caller,
                    AccessArgs {
                        helper: None,
                        item,
                        mapping,
                        reason,
                        mode,
                        wait,
                        command,
                        dry_run,
                        grant,
                        hint,
                        parts,
                        renders,
                    },
                )
                .await;
            let created = inner.ssh.note_approval(agent_id, ssh_cmd.as_deref(), &r);
            inner.ssh_exec_created(created).await;
            r
        }
        Request::VaultToken { ttl_secs } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.vault_issue_token(agent_id, &conn.caller, ttl_secs)
        }
        Request::VaultTokenRevoke { token } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.vault_revoke_token(agent_id, token.expose())
        }
        Request::VerifySecret { item, grant, field, candidate, binary, source, reason, wait } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner
                .verify_secret(
                    agent_id,
                    &conn.caller,
                    crate::verify::VerifyArgs {
                        item,
                        grant,
                        field,
                        candidate,
                        binary,
                        source,
                        reason,
                        wait,
                    },
                )
                .await
        }
        Request::PasskeyGet { rp_id, origin, challenge, allow_credentials, item, reason } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let args = crate::passkey::GetArgs {
                rp_id,
                origin,
                challenge,
                allow_credentials,
                item,
                reason,
            };
            inner.passkey_get(agent_id, &conn.caller, args).await
        }
        Request::PasskeyCreate {
            rp_id,
            rp_name,
            origin,
            challenge,
            user_id,
            user_name,
            user_display_name,
            exclude_credentials,
            item,
            name,
            placement,
            reason,
        } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let args = crate::passkey::CreateArgs {
                rp_id,
                rp_name,
                origin,
                challenge,
                user_id,
                user_name,
                user_display_name,
                exclude_credentials,
                item,
                name,
                placement,
                reason,
            };
            inner.passkey_create(agent_id, &conn.caller, args).await
        }
        Request::CaptureCommand { command, cwd, captures, reason, wait } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let command = command.trim().to_owned();
            let cmd = command.clone();
            let r = inner
                .capture_command(
                    agent_id,
                    &conn.caller,
                    crate::access::CaptureArgs { command, cwd, captures, reason, wait },
                )
                .await;
            let created = inner.ssh.note_approval(agent_id, Some(&cmd), &r);
            inner.ssh_exec_created(created).await;
            r
        }
        Request::SshExecAgentOpen {
            key,
            command,
            hostname,
            port,
            user,
            name,
            wait,
            local_agent,
            delivery,
            route,
            via_proxy_command,
            forward_agent,
            shell,
            wraps_secrets,
            session_template,
        } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let command = command.trim().to_owned();
            inner
                .ssh_exec_open(
                    conn,
                    agent_id,
                    crate::sshagent::OpenArgs {
                        key,
                        command,
                        hostname,
                        port,
                        user,
                        name,
                        wait,
                        local_agent,
                        delivery,
                        route,
                        via_proxy_command,
                        forward_agent,
                        shell,
                        wraps_secrets,
                        session_template,
                    },
                )
                .await
        }
        Request::SshExecLearn { id, keys } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.ssh_exec_learn(agent_id, &id, &keys)
        }
        Request::SshExecPassword { id, su, step } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            if su {
                inner.ssh_exec_su_password(agent_id, &conn.caller, &id, step).await
            } else {
                inner.ssh_exec_password(agent_id, &id).await
            }
        }
        Request::SshExecRepick { id } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            Response::SshExecRepick { asked: inner.ssh.repick_asked(agent_id, &id) }
        }
        Request::HostFacts { id, output, error } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.ssh_exec_facts(Some(agent_id), &id, output, error).await
        }
        Request::ListHosts { query } => {
            let Role::Agent { .. } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.hosts_list(query.as_deref(), false).await
        }
        Request::SshExecAgentClose { id } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.ssh_exec_close(agent_id, &id)
        }
        Request::SshExecDone {
            id,
            command,
            hostname,
            port,
            user,
            key,
            exit_code,
            duration_ms,
            bytes,
            note,
            su_steps,
        } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let command = command.trim().to_owned();
            inner
                .ssh_exec_done(
                    agent_id,
                    &conn.caller,
                    id.as_deref(),
                    &command,
                    hostname.as_deref(),
                    port,
                    user.as_deref(),
                    &key,
                    exit_code,
                    duration_ms,
                    bytes,
                    note.as_deref(),
                    &su_steps,
                )
                .await
        }
        Request::ShareViaSend {
            item,
            fields,
            attachment,
            recipient_hint,
            reason,
            max_access_count,
            expires_in_secs,
            password_protect,
            hide_email,
            deliver,
            wait,
        } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner
                .share_via_send(
                    agent_id,
                    &conn.caller,
                    crate::send::SendArgs {
                        item,
                        fields,
                        attachment,
                        recipient_hint,
                        reason,
                        max_access_count,
                        expires_in_secs,
                        password_protect,
                        hide_email,
                        deliver,
                        wait,
                    },
                )
                .await
        }
        Request::WaitDecision { request_id } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            let r = inner.finish_access(agent_id, request_id).await;
            let created = inner.ssh.note_decided(agent_id, request_id, &r);
            inner.ssh_exec_created(created).await;
            r
        }
        Request::Renew => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.renew_lease(agent_id)
        }
        Request::ListGrants => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            match inner.store.grants_for_agent(agent_id) {
                Ok(g) => {
                    let lease =
                        inner.store.agent(agent_id).ok().flatten().map(|a| a.lease_expires_at);
                    Response::Grants {
                        grants: g
                            .iter()
                            .map(|x| GrantHandle { lease_expires_at: lease, ..handle_of(x) })
                            .collect(),
                    }
                }
                Err(e) => internal(&e),
            }
        }
        Request::HelperCredential {
            helper,
            op,
            target,
            protocol,
            path,
            username,
            secret,
            import,
        } => {
            if !matches!(conn.role, Role::Agent { .. } | Role::Helper) {
                return err(ErrorCode::Forbidden, "helpers and agents only");
            }
            inner
                .helper_credential(
                    &conn.role,
                    &conn.caller,
                    crate::helper::HelperRequest {
                        helper,
                        op,
                        target,
                        protocol,
                        path,
                        username,
                        secret,
                        import,
                    },
                )
                .await
        }
        // ---- pairing ----
        Request::PairStart { display_name, public_key, project, agent_type, scope, relay } => {
            if scope.len() > 50 || scope.iter().any(|s| s.len() > 400) {
                return bad("too many or too long scope entries");
            }
            for s in &scope {
                if let Err(e) = sesa_core::scope::ScopeRef::parse(s) {
                    return bad(e.0);
                }
            }
            if let Some(p) = &project
                && (!p.is_absolute() || p.to_string_lossy().chars().any(char::is_control))
            {
                return bad("project must be an absolute path");
            }
            let agent_type = agent_type
                .map(|t| t.chars().filter(|c| !c.is_control()).take(32).collect::<String>())
                .filter(|t| !t.is_empty());
            let name = display_name.trim().chars().take(64).collect::<String>();
            if name.is_empty() {
                return bad("display name must not be empty");
            }
            let relay = match relay {
                Some(r) => {
                    if public_key.is_none() {
                        return bad("a relay pairs with a public key");
                    }
                    let clean = |s: &str| {
                        s.chars().filter(|c| !c.is_control()).take(128).collect::<String>()
                    };
                    let r = sesa_core::model::RelayInfo {
                        host: clean(&r.host),
                        user: clean(&r.user),
                        machine_id: clean(&r.machine_id),
                        // The trust level is the approver's choice, never the relay's.
                        trust: None,
                    };
                    if r.host.is_empty() || r.user.is_empty() {
                        return bad("relay host and user must not be empty");
                    }
                    Some(r)
                }
                None => None,
            };
            if let Some(k) = &public_key {
                let ok = base64::engine::general_purpose::STANDARD
                    .decode(k)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok());
                if ok.is_none() {
                    return bad("public_key must be a base64 Ed25519 public key (32 bytes)");
                }
            }
            if inner.broker.pending_pairings() >= MAX_PENDING_PAIRINGS {
                return err(ErrorCode::RateLimited, "too many pending pairing requests");
            }
            {
                let mut lim =
                    inner.pair_limiter.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let min = inner.opts.pairing_min_interval;
                if lim.get(&conn.caller.uid).is_some_and(|t| t.elapsed() < min) {
                    return err(ErrorCode::RateLimited, "pairing requests are rate limited");
                }
                lim.insert(conn.caller.uid, Instant::now());
            }
            let mut resolved = Vec::new();
            let mut unresolved = Vec::new();
            for s in scope {
                match inner.resolve_scope_ref(&s, false).await {
                    Ok(e) => resolved.push(e),
                    Err(_) => unresolved.push(s),
                }
            }
            let infos = inner.entry_infos(&resolved).await;
            // A project root found inside a container is a container path: use the host path of
            // the bind mount if there is one (ADR 0031).
            let project = match (&project, &conn.caller.container) {
                (Some(p), Some(c)) => c.translate(p).or(project),
                _ => project,
            };
            let (request_id, code) = inner.submit_pairing(
                name,
                public_key,
                project,
                agent_type,
                (infos, unresolved),
                relay,
                None,
                conn.caller.clone(),
            );
            Response::PairPending { request_id, code }
        }
        Request::PairWait { request_id } => inner.pair_wait(request_id).await,
        // ---- approver ----
        Request::Status => {
            let mut accounts = Vec::new();
            for (account, e) in inner.accounts.all() {
                let info = e.backend.sync_info().await;
                let status = e.backend.status().await;
                accounts.push(AccountStatus {
                    session_expired: info.session_expired,
                    live_updates: Some(crate::status::live_updates(&info, status)),
                    quick_unlock: inner.quick_info(&account).await,
                    unlock_methods: e.cfg.unlock.clone(),
                    account,
                    instance: e.instance.id.clone(),
                    status,
                });
            }
            Response::Status { accounts }
        }
        Request::StatusReport { window } => inner.status_report(window.unwrap_or_default()).await,
        Request::LoginStart { account } => {
            // A login on a terminal that asked for the master password proves presence: it
            // opens the CLI approver session of that terminal (ADR 0023).
            let term = inner.login_terminal(conn);
            let (resp, password_given) =
                inner.login_start(account, id, conn.out.clone(), conn.remote.is_some()).await;
            if let (Some(t), true) = (term, password_given) {
                inner.session_after_login(conn, t);
            }
            resp
        }
        Request::ApproverPresence => inner.approver_presence(conn).await,
        Request::ApproverUnlock { method, secret, account } => {
            inner.approver_unlock(conn, method, secret, account).await
        }
        Request::ApproverLock => inner.approver_lock(conn).await,
        Request::ConfigPending => Response::ConfigPending { pending: inner.guard.pending_info() },
        Request::SettingsGet => {
            let cfg = inner.cfg();
            Response::Settings {
                view: sesa_ipc::proto::SettingsView {
                    values: sesa_core::config_schema::public_values(&cfg),
                    relay_mode: cfg.is_relay(),
                },
            }
        }
        Request::GrantsRekey { account, drop_previous } => {
            match inner.grants_rekey(account, drop_previous).await {
                Ok(result) => Response::GrantsRekeyed { result },
                Err(m) => err(ErrorCode::Conflict, m),
            }
        }
        Request::GrantsAdopt { account, rows } => match inner.grants_adopt(account, rows).await {
            Ok(report) => Response::GrantsAdopted { report },
            Err(m) => err(ErrorCode::Conflict, m),
        },
        Request::GrantsPurgeInvalid { account } => {
            match inner.grants_purge_invalid(account.as_ref()) {
                Ok(purged) => Response::GrantsPurged { purged },
                Err(m) => err(ErrorCode::Internal, m),
            }
        }
        Request::ConfigDecide { hash, accept } => {
            let actor = match conn.approver.map(|a| a.class) {
                Some(crate::presence::Class::Gui { .. }) => crate::config_guard::Actor::Gui,
                _ => crate::config_guard::Actor::Cli,
            };
            match inner.config_decide(&hash, accept, actor).await {
                Ok(_) => Response::ConfigPending { pending: inner.guard.pending_info() },
                Err(r) => r,
            }
        }
        Request::Hub { hub, request } => inner.hub_proxy(conn, id, hub, *request).await,
        Request::HubTargets => inner.hub_targets(),
        Request::SelfCheck => inner.self_check(conn).await,
        Request::ReloadConfig => inner.reload_request(conn).await,
        Request::Shutdown => inner.shutdown_request(conn),
        Request::HubAttach { name, ssh, approver_name, remote_socket } => {
            inner.hub_attach(name, ssh, approver_name, remote_socket).await
        }
        Request::HubDetach { name } => inner.hub_detach(name).await,
        Request::RemoteLinkSet { name, host, ssh_config, bin_dir, forward_dir } => {
            inner.remote_link_set(conn, name, host, ssh_config, bin_dir, forward_dir).await
        }
        Request::RemoteLinkRemove { name } => inner.remote_link_remove(name).await,
        Request::RemoteLinks => inner.remote_links(),
        // the effective configuration: a shell the guard holds is not in it (ADR 0024)
        Request::ExecShell => Response::ExecShell {
            shell: if conn.caller.relay.is_none() {
                inner.cfg().exec.shell.clone()
            } else {
                "auto".to_owned()
            },
        },
        Request::HubTunnelRestart { name } => {
            if inner.hub.restart(&name) {
                Response::Ok
            } else {
                err(ErrorCode::NotFound, format!("no hub gateway `{name}`"))
            }
        }
        Request::LoginInput { session, value } => {
            inner.login_input(session, value.expose().to_owned()).await
        }
        Request::Lock { account } => inner.lock_accounts(account).await,
        Request::Reconnect { account } => inner.reconnect_accounts(account).await,
        Request::LoginCancel { session } => inner.login_cancel(session),
        Request::SetQuickUnlock { account, enable, method, pin, lifetime_secs } => {
            inner
                .set_quick_unlock(
                    account,
                    enable,
                    method,
                    pin.map(|p| secrecy::SecretString::from(p.expose().to_owned())),
                    lifetime_secs,
                )
                .await
        }
        Request::QuickUnlock { account, pin } => {
            inner
                .quick_unlock(
                    account,
                    pin.map(|p| secrecy::SecretString::from(p.expose().to_owned())),
                    conn.local_peer(),
                )
                .await
        }
        Request::ListPending => {
            let mut requests = inner.broker.list();
            // The trust of a request through a relay can change while it waits (relay level or
            // agent override): show the current one.
            for r in &mut requests {
                if r.caller.relay.is_some() {
                    let agent = pending_agent(&r.kind);
                    inner.refresh_relay_trust(&mut r.caller, agent);
                }
            }
            Response::Pending { requests }
        }
        Request::ReviewDeep { request_id } => inner.review_deep(request_id),
        Request::DesktopInfo => Response::Desktop {
            desktop_id: inner.desktop_id.clone(),
            name: inner.hostname.clone().unwrap_or_else(|| "unknown-host".to_owned()),
            hub: inner.hub_report().is_some(),
        },
        Request::OidcIssuers => inner.oidc_issuers(),
        Request::OidcTest { issuer, jwt } => inner.oidc_test(issuer.as_deref(), jwt.expose()).await,
        Request::SetRelayTrust { agent_id, trust } => set_relay_trust(inner, agent_id, trust).await,
        Request::SetRemoteTrust { agent_id, trust } => {
            let _op = inner.op_lock.lock().await;
            match inner.store_remote_trust(agent_id, trust) {
                Ok(()) => Response::Ok,
                Err((code, m)) => err(code, m),
            }
        }
        Request::Decide {
            request_id,
            approve,
            duration,
            renew_secs,
            mapping,
            bindings,
            note,
            output_mode,
            command_pattern,
            extend_grant,
            item,
            groups,
            scope,
            relay_trust,
            confirm_each_use,
            remote_trust,
        } => {
            inner
                .decide(
                    request_id,
                    approve,
                    duration,
                    renew_secs,
                    mapping,
                    bindings,
                    note,
                    ApproverGrantOpts {
                        output_mode: output_mode.unwrap_or_default(),
                        command_pattern,
                        extend_grant,
                        item,
                        groups,
                        scope,
                        remote_host: None,
                        relay_trust,
                        confirm_each_use,
                        remote_trust,
                    },
                )
                .await
        }
        Request::DecideRepick { request_id, repick } => inner.decide_repick(request_id, repick),
        Request::DecideSend { request_id, decision } => {
            inner.decide_send(request_id, decision).await
        }
        Request::ListSends => inner.list_sends().await,
        Request::RevokeSend { id } => inner.revoke_send(&id).await,
        Request::ListAgents => match inner.store.agents() {
            Ok(a) => {
                let mut agents = Vec::new();
                for a in a {
                    let scope = inner.entry_infos(&a.scope.entries).await;
                    let workload = crate::oidc::workload_of(&a);
                    agents.push(AgentInfo {
                        id: a.id,
                        display_name: a.display_name,
                        renew_interval_secs: a.renew_interval_secs,
                        lease_expires_at: a.lease_expires_at,
                        created_at: a.created_at,
                        bindings: a.bindings,
                        auth: a.auth.label().to_owned(),
                        project: a.project,
                        agent_type: a.agent_type,
                        scope,
                        show_uri_hosts: a.scope.show_uri_hosts,
                        restrict_requests: a.scope.restrict_requests_to_scope,
                        relay: a.relay,
                        workload,
                        remote_trust: a.remote_trust,
                    });
                }
                Response::Agents { agents }
            }
            Err(e) => internal(&e),
        },
        Request::SearchItems { query, kind, path, uri, limit, cursor } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner
                .search_items(
                    agent_id,
                    &conn.caller,
                    crate::scope::SearchArgs { query, kind, path, uri, limit, cursor },
                )
                .await
        }
        Request::SshAgentInfo => inner.ssh_agent_info().await,
        Request::ScopeCatalog => inner.scope_catalog().await,
        Request::ScopePreview { entries, limit } => inner.scope_preview(entries, limit).await,
        Request::ScopeResolve { spec, this_level_only } => {
            inner.scope_resolve(spec, this_level_only).await
        }
        Request::SetAgentScope { agent_id, entries, show_uri_hosts, restrict_requests } => {
            inner.set_agent_scope(agent_id, entries, show_uri_hosts, restrict_requests).await
        }
        Request::RemoveAgent { agent_id } => remove_agent(inner, agent_id).await,
        Request::SetRenewInterval { agent_id, renew_secs } => {
            if let Err(e) = inner.cfg().policy.check_renew(renew_secs) {
                return bad(e.to_string());
            }
            let _op = inner.op_lock.lock().await;
            match inner.store.agent(agent_id) {
                Ok(Some(mut a)) => {
                    a.renew_interval_secs = renew_secs;
                    match inner.store.put_agent(&a) {
                        Ok(()) => Response::Ok,
                        Err(e) => internal(&e),
                    }
                }
                Ok(None) => err(ErrorCode::NotFound, "no such agent"),
                Err(e) => internal(&e),
            }
        }
        Request::ListAllGrants => match inner.store.all_grants() {
            Ok(grants) => Response::AllGrants { grants },
            Err(e) => internal(&e),
        },
        Request::Revoke { grant_id } => {
            let _op = inner.op_lock.lock().await;
            if inner.revoke_grant(grant_id, "approver") {
                Response::Ok
            } else {
                inner.revoke_unverifiable(grant_id)
            }
        }
        Request::UpdateGrant { grant_id, changes } => inner.update_grant(grant_id, changes).await,
        Request::SetItemPolicy { item, confirm } => inner.set_item_policy(item, confirm).await,
        Request::CreateGrant {
            agent_id,
            item,
            mapping,
            reason,
            duration,
            output_mode,
            command_pattern,
            cwd_prefix,
            container,
            host,
            note,
            confirm_each_use,
            claims,
        } => {
            inner
                .create_grant(crate::access::NewGrant {
                    agent_id,
                    item,
                    mapping,
                    reason,
                    duration,
                    output_mode,
                    command_pattern,
                    cwd_prefix,
                    container,
                    host,
                    note,
                    confirm_each_use,
                    claims,
                })
                .await
        }
        Request::ListItems { account, scope_of } => {
            let mut items = Vec::new();
            let scoped = match scope_of {
                Some(a) => match inner.store.agent(a) {
                    Ok(Some(a)) => Some(a),
                    Ok(None) => return err(ErrorCode::NotFound, "no such agent"),
                    Err(e) => return internal(&e),
                },
                None => None,
            };
            for (id, e) in inner.accounts.all() {
                if account.as_ref().is_some_and(|a| *a != id) {
                    continue;
                }
                if e.backend.status().await != BackendStatus::Unlocked {
                    if account.is_some() {
                        return err(
                            ErrorCode::Locked,
                            inner.locked_text(&id, "account is locked").await,
                        );
                    }
                    continue;
                }
                // Items outside the scope stay in the list but are flagged (ADR 0011 amendment).
                let allowed = match &scoped {
                    Some(a) if a.scope.restrict_requests_to_scope => {
                        Some(inner.scope_allowed_ids(a, &id).await)
                    }
                    _ => None,
                };
                match e.backend.list_items().await {
                    Ok(v) => {
                        for item in v {
                            let raw = e.backend.item_policy(item.id).await.ok().flatten();
                            items.push(ListedItem {
                                account: id.clone(),
                                outside_scope: allowed
                                    .as_ref()
                                    .is_some_and(|s| !s.contains(&item.id)),
                                confirm_always: crate::confirm::policy_confirms(raw.as_deref()),
                                item,
                            });
                        }
                    }
                    Err(er) => return backend_err(&er),
                }
            }
            Response::Items { items }
        }
        Request::AuditTail { n } => Response::Audit { events: inner.audit.tail(n.min(10_000)) },
        Request::CreateSecret { target, generate, value, captured, source, purpose, binary } => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner
                .create_secret(
                    agent_id,
                    &conn.caller,
                    target,
                    generate,
                    value,
                    captured,
                    source,
                    purpose,
                    binary,
                    None,
                )
                .await
        }
        Request::ListSecrets => {
            let Role::Agent { agent_id } = conn.role else {
                return err(ErrorCode::Forbidden, "agents only");
            };
            inner.list_secrets(agent_id).await
        }
        Request::HostsList { query } => inner.hosts_list(query.as_deref(), true).await,
        Request::HostForget { host } => inner.hosts_forget(&host).await,
        Request::HostRekey { host, confirm } => inner.hosts_rekey(&host, confirm).await,
        Request::HostProbeOpen { host } => inner.host_probe_open(conn, &host).await,
        Request::HostProbeFacts { id, output, error } => {
            inner.ssh_exec_facts(None, &id, output, error).await
        }
        Request::HostProbeClose { id } => inner.host_probe_close(&id),
        Request::InboxList => inner.inbox_list().await,
        Request::InboxPlace { secret_id, placement } => {
            inner.inbox_place(secret_id, placement).await
        }
        Request::InboxDiscard { secret_id } => inner.inbox_discard(secret_id).await,
        Request::PlacementOptions { account } => inner.placement_options(account).await,
        Request::Subscribe => {
            let mut rx = inner.events.subscribe();
            let out = conn.out.clone();
            let features = conn.features.clone();
            // An approver that listens for events counts as "an approver client is connected"
            // (GUI autostart on approval).
            let watcher = (conn.role == Role::Approver).then(|| inner.gui.watcher());
            tokio::spawn(async move {
                let _watcher = watcher;
                loop {
                    tokio::select! {
                        ev = rx.recv() => match ev {
                            // events that older clients cannot decode go only to clients that announced them
                            Ok(ev) if !ev.wanted_by(&features) => {}
                            Ok(ev) => {
                                if out.send(sesa_ipc::proto::ServerMessage::Event(ev)).is_err() { break }
                            }
                            Err(RecvError::Lagged(_)) => {}
                            Err(RecvError::Closed) => break,
                        },
                        () = out.closed() => break,
                    }
                }
            });
            Response::Ok
        }
    }
}

/// The agent a pending request belongs to (`None` for pairings: there is no agent yet).
const fn pending_agent(kind: &sesa_ipc::proto::PendingKind) -> Option<sesa_core::ids::AgentId> {
    use sesa_ipc::proto::PendingKind as K;
    match kind {
        K::Access { agent_id, .. }
        | K::PickItem { agent_id, .. }
        | K::Multi { agent_id, .. }
        | K::CaptureCommand { agent_id, .. }
        | K::Send { agent_id, .. } => Some(*agent_id),
        K::Pairing { .. } => None,
    }
}

/// Changes the trust level of a paired relay (audited).
async fn set_relay_trust(
    inner: &Arc<Inner>,
    agent_id: sesa_core::ids::AgentId,
    trust: sesa_core::model::RelayTrust,
) -> Response {
    let _op = inner.op_lock.lock().await;
    let Some(mut agent) = inner.relay_record(agent_id) else {
        return err(ErrorCode::NotFound, "no such relay");
    };
    let Some(info) = agent.relay.as_mut() else {
        return err(ErrorCode::NotFound, "no such relay");
    };
    let old = info.trust;
    info.trust = Some(trust);
    let host = info.host.clone();
    if let Err(e) = inner.store.put_agent(&agent) {
        return internal(&e);
    }
    let mut ev = inner.ev(AuditKind::RelayTrustChanged);
    ev.agent_id = Some(agent_id);
    ev.detail = Some(format!(
        "relay {host}: {} -> {trust}",
        old.map_or("personal(legacy)", sesa_core::model::RelayTrust::as_str)
    ));
    inner.audit.record(ev);
    Response::Ok
}

/// Removes an agent and revokes its grants.
async fn remove_agent(inner: &Arc<Inner>, agent_id: sesa_core::ids::AgentId) -> Response {
    let _op = inner.op_lock.lock().await;
    let grants = match inner.store.grants_for_agent(agent_id) {
        Ok(g) => g,
        Err(e) => return internal(&e),
    };
    for g in grants {
        inner.revoke_grant(g.id, "agent_removed");
    }
    match inner.store.delete_agent(agent_id) {
        Ok(true) => {
            let _ = inner.store.delete_grants_of_agent(agent_id);
            let mut ev = inner.ev(AuditKind::AgentRemoved);
            ev.agent_id = Some(agent_id);
            inner.audit.record(ev);
            Response::Ok
        }
        Ok(false) => err(ErrorCode::NotFound, "no such agent"),
        Err(e) => internal(&e),
    }
}

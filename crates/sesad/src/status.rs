//! Status report for the status page and `sesa status --verbose/--json` (approver only).
//!
//! Everything is read from in-memory state or the SQLite store; the counters come from the
//! incremental [`crate::stats::Stats`] (no audit scan). Sync and notification state is asked
//! from the backends and never contains secrets.

use chrono::Duration;
use sesa_backend::{BackendStatus, NotificationsReason, NotificationsState, SyncInfo, SyncMode};
use sesa_core::config::AuthMethod;
use sesa_core::model::HOST_ANY;
use sesa_ipc::proto::{
    AccountReport, AgentReport, CountersReport, DaemonReport, EndpointsReport, LiveUpdates,
    PROTOCOL_VERSION, RelayReport, Response, SshEndpointReport, StatusReport, StatusWindow,
    VaultEndpointReport,
};

use crate::{Inner, internal};

/// An agent counts as active when it has an open connection or a delivery this recently.
pub const ACTIVE_AGENT_MINUTES: i64 = 15;

impl Inner {
    pub(crate) async fn status_report(
        self: &std::sync::Arc<Self>,
        window: StatusWindow,
    ) -> Response {
        let now = self.clock.now();
        let cfg = self.cfg();

        let mut accounts = Vec::new();
        for (account, e) in self.accounts.all() {
            let info = e.backend.sync_info().await;
            let auth = match e.cfg.auth {
                Some(AuthMethod::Sso) => "sso",
                Some(AuthMethod::Password) => "password",
                Some(AuthMethod::ApiKey) => "api_key",
                None if e.instance.sso => "sso",
                None => "password",
            };
            let status = e.backend.status().await;
            let live = live_updates(&info, status);
            let mode = match live.state {
                NotificationsState::Off => SyncMode::Off,
                _ => info.mode,
            };
            accounts.push(AccountReport {
                grant_store: self
                    .grant_store_report(&account, status == sesa_backend::BackendStatus::Unlocked),
                quick_unlock: self.quick_info(&account).await,
                account,
                instance: e.instance.id.clone(),
                instance_url: e.instance.url.clone(),
                auth: auth.to_owned(),
                status,
                last_sync: info.last_sync,
                notifications: live.state,
                notifications_reason: live.reason,
                next_retry_at: live.next_retry_at,
                last_error: info.last_error,
                unlock_methods: e.cfg.unlock.clone(),
                last_revision_check: info.last_revision_check,
                sync_mode: mode,
                full_syncs: info.full_syncs,
                item_refreshes: info.item_refreshes,
                server_errors: info.server_errors,
                hub_failures: info.hub_failures,
                hub_error: info.hub_error,
                poll_interval_secs: info.poll_interval_secs,
                recovered_error: info.recovered_error,
                recovered_at: info.recovered_at,
                session_expired: info.session_expired,
            });
        }

        let records = match self.store.agents() {
            Ok(a) => a,
            Err(e) => return internal(&e),
        };
        let grants = match self.store.active_grants() {
            Ok(g) => g,
            Err(e) => return internal(&e),
        };
        let mut relays = Vec::new();
        let mut agents = Vec::new();
        let recent = now - Duration::minutes(ACTIVE_AGENT_MINUTES);
        for a in records {
            if let Some(r) = &a.relay {
                let act = self.activity.relay(a.id);
                relays.push(RelayReport {
                    id: a.id,
                    host: r.host.clone(),
                    user: r.user.clone(),
                    machine_id: r.machine_id.clone(),
                    trust: r.trust.map_or("legacy", |t| t.as_str()).to_owned(),
                    connected: act.open > 0,
                    open_connections: act.open,
                    last_seen: act.last_seen,
                    reported_desktop_id: act.reported_desktop,
                });
                continue;
            }
            let act = self.activity.agent(a.id);
            let last_access = self.audit.stats.last_access(a.id);
            if act.open == 0 && !last_access.is_some_and(|t| t >= recent) {
                continue;
            }
            agents.push(AgentReport {
                id: a.id,
                name: a.display_name.clone(),
                open_connections: act.open,
                last_access,
                lease_expires_at: a.lease_expires_at,
                lease_active: a.lease_expires_at > now,
                active_grants: u32::try_from(grants.iter().filter(|g| g.agent_id == a.id).count())
                    .unwrap_or(u32::MAX),
                relay_host: a.bindings.host.clone().filter(|h| h != HOST_ANY),
                container: act.container,
            });
        }
        relays.sort_by(|a, b| a.host.cmp(&b.host).then(a.user.cmp(&b.user)));
        agents.sort_by(|a, b| b.last_access.cmp(&a.last_access).then(a.name.cmp(&b.name)));

        let identities = self.ssh_identity_count().await;
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let endpoints = EndpointsReport {
            ssh_agent: SshEndpointReport {
                enabled: cfg.ssh_agent.enabled,
                running: self.ssh.socket().is_some(),
                socket: crate::os::endpoint_name(
                    &self
                        .ssh
                        .socket()
                        .unwrap_or_else(|| cfg.ssh_socket(&self.daemon_socket)),
                )
                .display()
                .to_string(),
                identities: count(identities),
            },
            vault_api: VaultEndpointReport {
                enabled: cfg.vault_api.enabled,
                running: self.vault.socket().is_some(),
                socket: crate::os::endpoint_name(
                    &self
                        .vault
                        .socket()
                        .unwrap_or_else(|| cfg.vault_socket(&self.daemon_socket)),
                )
                .display()
                .to_string(),
                tcp: self.vault.tcp().map(|a| a.to_string()),
                active_tokens: count(self.vault_active_tokens()),
            },
            docker_entries: count(cfg.credential_helpers.docker.len()),
            git_entries: count(cfg.credential_helpers.git.len()),
            pending_approvals: count(self.broker.list().len()),
            inbox: count(
                self.secrets
                    .all()
                    .iter()
                    .filter(|e| e.inbox.is_some())
                    .count(),
            ),
        };

        let mut approver = self.approver_report();
        approver.hello_warning = self.hello_warning().await;

        let uptime = (now - self.started_at).num_seconds().max(0);
        let counters: CountersReport = self.audit.stats.counters(window, now);
        Response::StatusReport {
            report: Box::new(StatusReport {
                generated_at: now,
                daemon: DaemonReport {
                    version: self.version.clone(),
                    protocol_version: PROTOCOL_VERSION,
                    pid: std::process::id(),
                    started_at: self.started_at,
                    uptime_secs: uptime.unsigned_abs(),
                    socket: crate::os::endpoint_name(&self.daemon_socket)
                        .display()
                        .to_string(),
                    config_path: self.config_path.as_ref().map(|p| p.display().to_string()),
                    desktop_id: self.desktop_id.clone(),
                    hostname: self.hostname.clone(),
                },
                accounts,
                relays,
                agents,
                counters,
                endpoints,
                approver,
                config: self.guard.report(),
                hub: self.hub_report(),
            }),
        }
    }
}

/// The live update state shown to approvers: the reason for "off" follows from the account, an
/// expired session stops the retries even while the keys are still loaded.
pub(crate) fn live_updates(info: &SyncInfo, status: BackendStatus) -> LiveUpdates {
    use NotificationsReason as Reason;
    // An open connection stays one, whatever happened to the tokens since.
    if info.notifications == NotificationsState::Connected {
        return LiveUpdates {
            state: info.notifications,
            reason: None,
            next_retry_at: None,
        };
    }
    let reason = if info.session_expired {
        Some(Reason::SessionExpired)
    } else {
        match status {
            BackendStatus::Locked => Some(Reason::Locked),
            BackendStatus::LoggedOut => Some(Reason::SignedOut),
            BackendStatus::Unlocked => info.notifications_reason,
        }
    };
    let off = info.session_expired || status != BackendStatus::Unlocked;
    LiveUpdates {
        state: if off {
            NotificationsState::Off
        } else {
            info.notifications
        },
        reason,
        next_retry_at: info.next_retry.filter(|_| !off),
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    #[test]
    fn the_reason_follows_the_account_state() {
        use NotificationsReason as Reason;
        use NotificationsState as State;
        let due = chrono::Utc::now();
        let info = |state, expired, reason| SyncInfo {
            notifications: state,
            session_expired: expired,
            notifications_reason: reason,
            next_retry: Some(due),
            ..Default::default()
        };
        let of = |i: SyncInfo, s| {
            let l = live_updates(&i, s);
            (l.state, l.reason, l.next_retry_at)
        };
        let unlocked = BackendStatus::Unlocked;
        assert_eq!(
            of(info(State::Connected, false, None), unlocked),
            (State::Connected, None, None)
        );
        assert_eq!(
            of(
                info(State::Reconnecting, false, Some(Reason::NoHub)),
                unlocked
            ),
            (State::Reconnecting, Some(Reason::NoHub), Some(due))
        );
        assert_eq!(
            of(info(State::Reconnecting, true, None), unlocked),
            (State::Off, Some(Reason::SessionExpired), None)
        );
        assert_eq!(
            of(info(State::Off, false, None), BackendStatus::Locked),
            (State::Off, Some(Reason::Locked), None)
        );
        assert_eq!(
            of(info(State::Off, false, None), BackendStatus::LoggedOut),
            (State::Off, Some(Reason::SignedOut), None)
        );
    }
}

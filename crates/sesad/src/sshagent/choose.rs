//! Which login `ssh_exec` uses when the agent names none (ADR 0038, package X3).
//!
//! Key: 1. the remembered one of the inventory, 2. SSH-key items whose custom field `ssh_hosts`
//! matches the destination (and `ssh_user` the remote user), 3. several matches: the approver
//! picks. Password (only when the client can hand one to ssh): 1. a remembered pick, 2. the
//! login item the inventory links, 3. login items with an `ssh://host[:port]` URI for the
//! destination, 4. several: the approver picks. Without any vault login the caller's own
//! ssh-agent is used when `[ssh_exec] local_agent` allows it and the client has one; otherwise
//! the approver picks one of the vault's SSH keys.

use std::sync::Arc;

use sesa_backend::ItemKind;
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::item_ref::{ItemKey, ItemRefInput};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{ErrorCode, PasswordDelivery, Response};
use uuid::Uuid;

use super::login::{self, Announced, LoginKind};
use super::oneshot::{PwLogin, VaultKey};
use crate::hosts::model::HostRecord;
use crate::{Inner, err};

/// What the daemon decided.
pub(super) struct Choice {
    /// SSH key to sign with.
    pub key: Option<Arc<VaultKey>>,
    /// Login item whose password ssh gets.
    pub password: Option<Arc<PwLogin>>,
    /// The caller's own ssh-agent is part of the login.
    pub local_agent: bool,
    /// Why nothing matched although the typed label would have (ssh-config alias): shown to the
    /// approver.
    pub hint: Option<String>,
}

/// A choice the approver has to make.
pub(super) struct PickRequest {
    /// Key or password.
    pub kind: LoginKind,
    /// Items to choose from, as (account, item id).
    pub candidates: Vec<(AccountId, Uuid)>,
    /// Why the daemon cannot decide (shown to the approver).
    pub why: String,
}

/// Result of the choice.
pub(super) enum Chosen {
    /// Decided without the approver.
    Done(Choice),
    /// The approver has to pick.
    Pick(PickRequest),
}

/// The destination and the caller's abilities.
pub(super) struct Dest<'a> {
    /// The announced command.
    pub announced: &'a Announced,
    /// The resolved destination's names (`login::dest_names`).
    pub names: Vec<String>,
    /// Resolved host name.
    pub hostname: &'a str,
    /// Resolved port.
    pub port: u16,
    /// The remote user ssh will use (agent's, `ssh -G`'s).
    pub user: Option<String>,
    /// Inventory record of the host.
    pub record: Option<HostRecord>,
    /// How the client can hand a password to ssh, if at all.
    pub delivery: Option<PasswordDelivery>,
    /// `[ssh_exec] local_agent` and the caller has an agent.
    pub local_ok: bool,
}

impl Inner {
    /// Decides the login of an `ssh_exec` execution or asks for a pick.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear flow; splitting would scatter its checks"
    )]
    pub(super) async fn ssh_exec_choose(
        &self,
        agent_id: AgentId,
        d: &Dest<'_>,
    ) -> Result<Chosen, Response> {
        let (idents, locked) = self.ssh_identities(None, true).await;
        let key_ids: Vec<(AccountId, Uuid)> =
            idents.iter().map(|(i, _)| (i.account.clone(), i.summary.id)).collect();
        let vault_key = |account: &AccountId, id: Uuid| -> Option<Arc<VaultKey>> {
            idents
                .iter()
                .map(|(i, _)| i)
                .find(|i| i.account == *account && i.summary.id == id)
                .map(|i| Arc::new(VaultKey::of(i)))
        };

        // ---- key
        let mut key: Option<Arc<VaultKey>> = None;
        let mut local = false;
        if let Some((a, i)) = self.ssh.take_pick(agent_id, d.hostname, d.port, LoginKind::Key) {
            key = vault_key(&a, i);
        }
        if key.is_none()
            && let Some(rec) = &d.record
        {
            if rec.key.local_agent && d.local_ok {
                local = true;
            } else if let Some(r) = rec.key.item_ref.as_deref()
                && let Ok(want) = r.parse::<ItemRefInput>()
            {
                key = idents
                    .iter()
                    .map(|(i, _)| i)
                    .find(|i| {
                        want.account.as_ref().is_none_or(|a| *a == i.account)
                            && matches!(&want.item, ItemKey::Id(u) if *u == i.summary.id)
                    })
                    .map(|i| Arc::new(VaultKey::of(i)));
            }
        }
        if key.is_none() && !local {
            let mut matches: Vec<(AccountId, Uuid)> = Vec::new();
            for (i, _) in &idents {
                let Some(hosts) = custom_field(i, "ssh_hosts").await else {
                    continue;
                };
                if !login::ssh_hosts_match(&hosts, &d.names) {
                    continue;
                }
                let user = custom_field(i, "ssh_user").await;
                if login::ssh_user_match(user.as_deref(), d.user.as_deref()) {
                    matches.push((i.account.clone(), i.summary.id));
                }
            }
            match matches.len() {
                0 => {}
                1 => key = vault_key(&matches[0].0, matches[0].1),
                n => {
                    return Ok(Chosen::Pick(PickRequest {
                        kind: LoginKind::Key,
                        candidates: matches,
                        why: format!(
                            "{n} SSH keys have an `ssh_hosts` entry that matches this host; pick the one to use"
                        ),
                    }));
                }
            }
        }

        // ---- password
        let mut password: Option<Arc<PwLogin>> = None;
        if d.delivery.is_some() {
            if let Some((a, i)) =
                self.ssh.take_pick(agent_id, d.hostname, d.port, LoginKind::Password)
            {
                password = self.pw_login(&a, i).await;
            }
            if password.is_none()
                && let Some(r) = d.record.as_ref().and_then(|r| r.password.item_ref.as_deref())
                && let Ok(want) = r.parse::<ItemRefInput>()
                && let Ok((account, _, summary, _)) = self.resolve_item(want).await
                && summary.kind == ItemKind::Login
            {
                // a remembered login does not override the user the agent asked for
                password = self.pw_login(&account, summary.id).await.filter(|p| {
                    d.announced.user.as_deref().is_none_or(|u| p.username.as_deref() == Some(u))
                });
            }
            if password.is_none() {
                let hits = self.login_candidates(d).await;
                match hits.len() {
                    0 => {}
                    1 => password = self.pw_login(&hits[0].0, hits[0].1).await,
                    n => {
                        return Ok(Chosen::Pick(PickRequest {
                            kind: LoginKind::Password,
                            candidates: hits,
                            why: format!(
                                "{n} login items have an ssh:// URI for this host; pick the one whose password to use"
                            ),
                        }));
                    }
                }
            }
        }

        // A password login exists but this client cannot hand a password to ssh: say so instead
        // of silently falling back to whatever the user's ssh-agent offers.
        if key.is_none()
            && !local
            && password.is_none()
            && d.delivery.is_none()
            && !self.login_candidates(d).await.is_empty()
        {
            return Err(err(
                ErrorCode::Unavailable,
                format!(
                    "no login for {}: a login item with an ssh:// URI for this host exists, but this client cannot hand a password to ssh",
                    d.announced.host
                ),
            ));
        }

        // ---- nothing from the vault
        if key.is_none() && !local && password.is_none() {
            if d.local_ok {
                local = true;
            } else if !key_ids.is_empty() {
                return Ok(Chosen::Pick(PickRequest {
                    kind: LoginKind::Key,
                    candidates: key_ids,
                    why: {
                        let mut w = "no SSH key is assigned to this host (custom field `ssh_hosts`) and no ssh-agent of the caller is available; pick the key to use".to_owned();
                        if let Some(h) = self.alias_hint(d, &idents).await {
                            w.push_str("; ");
                            w.push_str(&h);
                        }
                        w
                    },
                }));
            } else {
                let mut msg = format!(
                    "no login for {}: no SSH key item with a matching `ssh_hosts` field, no login item with an `ssh://{}` URI{}",
                    d.announced.host,
                    d.hostname,
                    if d.delivery.is_some() {
                        ""
                    } else {
                        " (this client cannot hand a password to ssh)"
                    }
                );
                if let Some(h) = self.alias_hint(d, &idents).await {
                    msg.push_str("; ");
                    msg.push_str(&h);
                }
                if !locked.is_empty() {
                    msg.push_str("; an account is locked: unlock it and retry");
                }
                return Err(err(ErrorCode::NotFound, msg));
            }
        }
        // A password login does not also offer the caller's own agent keys: ssh would try them
        // all first and the approval would name keys the user did not mean.
        if password.is_some() && key.is_none() {
            local = false;
        }
        let hint = if key.is_none() && password.is_none() {
            self.alias_hint(d, &idents).await
        } else {
            None
        };
        Ok(Chosen::Done(Choice { key, password, local_agent: local, hint }))
    }

    /// A hint when no login matched the resolved destination but a key (`ssh_hosts`) or a login
    /// item (`ssh://` URI) would match the label the agent typed (an ssh-config alias): logins
    /// are keyed on the resolved host name, never on the label.
    async fn alias_hint(&self, d: &Dest<'_>, idents: &[(super::Identity, bool)]) -> Option<String> {
        // a login item of another user than the one asked for (its name is not disclosed)
        if d.delivery.is_some()
            && d.announced.user.is_some()
            && !self.login_candidates_for(&d.names, d.port, None, None).await.is_empty()
            && self.login_candidates(d).await.is_empty()
        {
            return Some(
                "a login item for this host exists for another user; omit `user` to use it"
                    .to_owned(),
            );
        }
        let label = d.announced.host.to_ascii_lowercase();
        if label == d.hostname.to_ascii_lowercase() {
            return None;
        }
        let by_label = vec![label.clone()];
        let mut found = None;
        for (i, _) in idents {
            if let Some(hosts) = custom_field(i, "ssh_hosts").await
                && login::ssh_hosts_match(&hosts, &by_label)
            {
                found = Some("an SSH key");
                break;
            }
        }
        if found.is_none() {
            let probe = Dest {
                announced: d.announced,
                names: by_label,
                hostname: d.hostname,
                port: d.port,
                user: d.user.clone(),
                record: None,
                delivery: d.delivery,
                local_ok: d.local_ok,
            };
            if !self.login_candidates(&probe).await.is_empty() {
                found = Some("a login");
            }
        }
        let label = crate::hosts::one_line(&label);
        found.map(|what| {
            format!(
                "{what} exists for `{label}`, but it does not name the resolved host; its `ssh_hosts` field or ssh:// URI must name `{}` (logins are matched on the resolved host name only)",
                d.hostname
            )
        })
    }

    /// The login item of the su user of an `ssh-su` execution: a login with an `ssh://host`
    /// URI for the resolved destination whose user name is the su user. No match: `None` (su
    /// then works only without a password); several: an error (nothing to pick from yet).
    pub(super) async fn su_login(
        &self,
        ann: &Announced,
        hostname: Option<&str>,
        port: u16,
    ) -> Result<Option<Arc<PwLogin>>, Response> {
        let Some(su) = ann.su_user.as_deref() else {
            return Ok(None);
        };
        let Some(h) = hostname else {
            return Err(crate::bad("the resolved host name is missing"));
        };
        let hits =
            self.login_candidates_for(&login::dest_names(h, port), port, Some(su), None).await;
        match hits.len() {
            0 => Ok(None),
            1 => Ok(self.pw_login(&hits[0].0, hits[0].1).await),
            n => Err(err(
                ErrorCode::Conflict,
                format!(
                    "{n} login items with an ssh:// URI for this host have the user name `{su}`; keep one so that sesa knows which password su needs"
                ),
            )),
        }
    }

    /// Login items with an `ssh://host[:port]` URI for the destination whose user name fits.
    async fn login_candidates(&self, d: &Dest<'_>) -> Vec<(AccountId, Uuid)> {
        // For `ssh-su` the su user's own login is not an ssh login (unless the agent named that
        // user as the ssh user): it must never turn the ssh login into that user.
        self.login_candidates_for(
            &d.names,
            d.port,
            d.announced.user.as_deref(),
            d.announced.su_user.as_deref().filter(|_| d.announced.user.is_none()),
        )
        .await
    }

    /// Login items with an `ssh://` URI for `names`/`port`; `want` (when given) must be the
    /// login's user name, `not` (when given) must not be.
    async fn login_candidates_for(
        &self,
        names: &[String],
        port: u16,
        want: Option<&str>,
        not: Option<&str>,
    ) -> Vec<(AccountId, Uuid)> {
        let mut hits: Vec<(AccountId, Uuid)> = Vec::new();
        for s in self.snapshots(None).await {
            for m in s.items.iter().filter(|m| m.kind == ItemKind::Login) {
                if !m.uris.iter().any(|u| login::login_uri_matches(&u.uri, names, port)) {
                    continue;
                }
                // The user the agent named must be the login's user.
                if want.is_some() || not.is_some() {
                    let Some(entry) = self.accounts.get(&s.account) else {
                        continue;
                    };
                    let name = entry
                        .backend
                        .read_fields(m.id, &[FieldSelector::Username])
                        .await
                        .ok()
                        .and_then(|v| v.into_iter().next())
                        .map(|(_, v)| secrecy::ExposeSecret::expose_secret(&v).trim().to_owned());
                    if let Some(want) = want
                        && name.as_deref() != Some(want)
                    {
                        continue;
                    }
                    if let Some(not) = not
                        && name.as_deref() == Some(not)
                    {
                        continue;
                    }
                }
                hits.push((s.account.clone(), m.id));
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }

    /// The login item with its user name.
    pub(super) async fn pw_login(&self, account: &AccountId, id: Uuid) -> Option<Arc<PwLogin>> {
        let entry = self.accounts.get(account)?;
        let items = entry.backend.list_items().await.ok()?;
        let it = items.into_iter().find(|i| i.id == id && i.kind == ItemKind::Login)?;
        let username = entry
            .backend
            .read_fields(id, &[FieldSelector::Username])
            .await
            .ok()
            .and_then(|v| v.into_iter().next())
            .map(|(_, v)| secrecy::ExposeSecret::expose_secret(&v).trim().to_owned())
            .filter(|u| !u.is_empty());
        let resolved = sesa_core::item_ref::ItemRef {
            instance: entry.instance.id.clone(),
            account: account.clone(),
            scope: it.scope.clone(),
            item: ItemKey::Id(id),
        };
        Some(Arc::new(PwLogin {
            backend: entry.backend.clone(),
            account: account.clone(),
            item_id: id,
            item_ref: resolved.to_string(),
            name: it.name,
            username,
        }))
    }
}

/// Value of the custom field `name` (case-insensitive name) of an SSH-key item.
async fn custom_field(i: &super::Identity, name: &str) -> Option<String> {
    let sel = i.summary.fields.iter().find_map(|f| match &f.selector {
        FieldSelector::Custom(c) if c.eq_ignore_ascii_case(name) => Some(f.selector.clone()),
        _ => None,
    })?;
    let v = i.backend.read_fields(i.summary.id, &[sel]).await.ok()?;
    let (_, v) = v.into_iter().next()?;
    let v = secrecy::ExposeSecret::expose_secret(&v).trim().to_owned();
    (!v.is_empty()).then_some(v)
}

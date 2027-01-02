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
    /// The approver chose this login by hand (`decide_repick`): it is used alone and replaces
    /// the remembered login of the host once it works.
    pub manual: bool,
}

/// A choice the approver has to make.
pub(super) struct PickRequest {
    /// Key or password.
    pub kind: LoginKind,
    /// Items to choose from, as (account, item id).
    pub candidates: Vec<(AccountId, Uuid)>,
    /// Why the daemon cannot decide (shown to the approver).
    pub why: String,
    /// The approver asked for this pick (`decide_repick`): the picked item is used alone.
    pub manual: bool,
}

/// Result of the su password choice of an `ssh-su` execution.
pub(super) enum SuChoice {
    /// Decided: the login item, or `None` for a run without su user.
    Login(Option<Arc<PwLogin>>),
    /// The approver has to pick.
    Pick(PickRequest),
}

/// Result of the enable password choice of an `ssh-session` execution (ADR 0045).
pub(super) enum EnableChoice {
    /// Decided: the login item and the field that holds the enable password, or `None` when
    /// the vault has no login for the host.
    Login(Option<(Arc<PwLogin>, FieldSelector)>),
    /// The approver has to pick.
    Pick(PickRequest),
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

        // ---- the approver's own choice (`decide_repick`) comes before everything sesa
        // remembers or finds, and is used alone
        if let Some(c) = self.manual_choice(agent_id, d, &vault_key).await? {
            return Ok(c);
        }

        // ---- key
        let mut key: Option<Arc<VaultKey>> = None;
        let mut local = false;
        if let Some((a, i, _)) = self.ssh.take_pick(agent_id, d.hostname, d.port, LoginKind::Key) {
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
                        manual: false,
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
            if let Some((a, i, _)) =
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
                // a remembered login does not override the user the agent asked for, unless it
                // is the login that worked for exactly this ssh user before (the approver
                // chose an item of another user for it, `decide_repick`)
                let worked_for = d.record.as_ref().and_then(|r| r.user.as_deref());
                password = self.pw_login(&account, summary.id).await.filter(|p| {
                    d.announced
                        .user
                        .as_deref()
                        .is_none_or(|u| p.username.as_deref() == Some(u) || worked_for == Some(u))
                });
            }
            if password.is_none() {
                let hits = self.login_candidates(d).await;
                match hits.len() {
                    0 => {}
                    1 => password = self.pw_login(&hits[0].0, hits[0].1).await,
                    n => {
                        return Ok(Chosen::Pick(PickRequest {
                            manual: false,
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
                    manual: false,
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
        Ok(Chosen::Done(Choice { key, password, local_agent: local, hint, manual: false }))
    }

    /// The login the approver chose by hand for this agent and destination (`decide_repick`):
    /// a pick to ask for, the picked key or password login, or the caller's ssh-agent. `None`
    /// when nothing was asked for. A manual choice is used alone: nothing sesa remembers or
    /// finds is added to it.
    async fn manual_choice(
        &self,
        agent_id: AgentId,
        d: &Dest<'_>,
        vault_key: &impl Fn(&AccountId, Uuid) -> Option<Arc<VaultKey>>,
    ) -> Result<Option<Chosen>, Response> {
        use sesa_ipc::proto::RepickWhat;
        let done = |key, password, local_agent| {
            Some(Chosen::Done(Choice { key, password, local_agent, hint: None, manual: true }))
        };
        let forced = self.ssh.take_force(
            agent_id,
            d.hostname,
            d.port,
            &[RepickWhat::Key, RepickWhat::Password, RepickWhat::LocalAgent],
        );
        match forced {
            Some(RepickWhat::LocalAgent) if d.local_ok => return Ok(done(None, None, true)),
            Some(RepickWhat::LocalAgent) => {
                return Err(err(
                    ErrorCode::Unavailable,
                    "the approver chose the caller's ssh-agent, but none is available (no SSH_AUTH_SOCK, or `[ssh_exec] local_agent` is off)",
                ));
            }
            Some(RepickWhat::Password) if d.delivery.is_none() => {
                return Err(err(
                    ErrorCode::Unavailable,
                    "the approver chose a password login, but this client cannot hand a password to ssh",
                ));
            }
            Some(what @ (RepickWhat::Key | RepickWhat::Password)) => {
                let key = what == RepickWhat::Key;
                let named = d.announced.user.as_deref().map_or_else(String::new, |u| {
                    format!(
                        " The agent named the ssh user `{u}`: it stays the ssh user, the picked item only supplies the {}.",
                        if key { "key" } else { "password" }
                    )
                });
                return Ok(Some(Chosen::Pick(PickRequest {
                    manual: true,
                    kind: if key { LoginKind::Key } else { LoginKind::Password },
                    // any item can be picked; the matching logins are only listed first
                    candidates: if key {
                        Vec::new()
                    } else {
                        self.login_candidates_for(&d.names, d.port, None, &[]).await
                    },
                    why: format!(
                        "you asked to choose the {} for this host yourself; pick any item, it is used instead of what sesa chose.{named}",
                        if key { "SSH key" } else { "password login" }
                    ),
                })));
            }
            _ => {}
        }
        if let Some((a, i)) =
            self.ssh.take_manual_pick(agent_id, d.hostname, d.port, LoginKind::Key)
        {
            let Some(k) = vault_key(&a, i) else {
                return Err(err(
                    ErrorCode::NotFound,
                    "the picked item is not an SSH key of an unlocked account; choose again",
                ));
            };
            return Ok(done(Some(k), None, false));
        }
        if let Some((a, i)) =
            self.ssh.take_manual_pick(agent_id, d.hostname, d.port, LoginKind::Password)
        {
            let Some(p) = self.pw_login(&a, i).await else {
                return Err(err(
                    ErrorCode::NotFound,
                    "the picked item is not a login item with a password; choose again",
                ));
            };
            return Ok(done(None, Some(p), false));
        }
        Ok(None)
    }

    /// A hint when no login matched the resolved destination but a key (`ssh_hosts`) or a login
    /// item (`ssh://` URI) would match the label the agent typed (an ssh-config alias): logins
    /// are keyed on the resolved host name, never on the label.
    async fn alias_hint(&self, d: &Dest<'_>, idents: &[(super::Identity, bool)]) -> Option<String> {
        // a login item of another user than the one asked for (its name is not disclosed)
        if d.delivery.is_some()
            && d.announced.user.is_some()
            && !self.login_candidates_for(&d.names, d.port, None, &[]).await.is_empty()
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

    /// The login item of the su user of an `ssh-su` execution: the approver's pick of this
    /// agent and destination, else the item the inventory remembers for this su user (su
    /// accepted its password before), else the one login with an `ssh://host` URI for the resolved
    /// destination whose user name is the su user. Several, or none: the approver picks the
    /// item. Only a run whose ssh login is `root` goes on without a password when no login
    /// item lists the host (su from root asks for none).
    ///
    /// The pick stays until [`super::oneshot::SshState::drop_su_picks`]: a chain asks for its
    /// steps one after the other.
    pub(super) async fn su_login(
        &self,
        agent_id: AgentId,
        ann: &Announced,
        hostname: Option<&str>,
        port: u16,
        login_user: Option<&str>,
    ) -> Result<SuChoice, Response> {
        let Some(su) = ann.su_user.as_deref() else {
            return Ok(SuChoice::Login(None));
        };
        let Some(h) = hostname else {
            return Err(crate::bad("the resolved host name is missing"));
        };
        if self
            .ssh
            .take_force(agent_id, h, port, &[sesa_ipc::proto::RepickWhat::SuPassword])
            .is_some()
        {
            // an earlier answer must not stand for the new one
            self.ssh.drop_su_picks(agent_id, h, port);
            return Ok(SuChoice::Pick(PickRequest {
                manual: true,
                kind: LoginKind::SuPassword,
                candidates: self
                    .login_candidates_for(&login::dest_names(h, port), port, None, &[])
                    .await,
                why: format!(
                    "you asked to choose the su password for `{su}` yourself; pick any login item, its password is typed into su's prompt"
                ),
            }));
        }
        Ok(self.su_step_login(agent_id, LoginKind::SuPassword, su, h, port, login_user).await)
    }

    /// The choice for one su step; `before` is the user that runs this `su`.
    async fn su_step_login(
        &self,
        agent_id: AgentId,
        kind: LoginKind,
        su: &str,
        h: &str,
        port: u16,
        before: Option<&str>,
    ) -> SuChoice {
        if let Some((a, i)) = self.ssh.peek_pick(agent_id, h, port, kind, su)
            && let Some(p) = self.pw_login(&a, i).await
        {
            return SuChoice::Login(Some(p));
        }
        // su from root never asks, so a remembered password is not handed out there. `before`
        // is the resolved ssh user: the one in the approved command, else the one `ssh -G`
        // resolved on the client (the `user` of the announcement). Only a client that sends
        // neither leaves it unknown; then the remembered password is used.
        if before != Some("root")
            && let Some(p) = self.remembered_su(su, h, port).await
        {
            return SuChoice::Login(Some(p));
        }
        let names = login::dest_names(h, port);
        let hits = self.login_candidates_for(&names, port, Some(su), &[]).await;
        let (candidates, why) = match hits.len() {
            1 => return SuChoice::Login(self.pw_login(&hits[0].0, hits[0].1).await),
            0 => {
                let any = self.login_candidates_for(&names, port, None, &[]).await;
                let why = if any.is_empty() {
                    // su from root asks for nothing
                    if before == Some("root") {
                        return SuChoice::Login(None);
                    }
                    format!(
                        "no login item lists ssh://{h}; pick the item whose password su needs for `{su}` (to skip this question next time, give that item the user name `{su}` and the URI `ssh://{h}`)"
                    )
                } else {
                    format!(
                        "no login item with an `ssh://{h}` URI has the user name `{su}`; pick the item whose password su needs (to skip this question next time, give that item the user name `{su}` and the URI `ssh://{h}`)"
                    )
                };
                (any, why)
            }
            n => {
                let why = format!(
                    "{n} login items with an `ssh://{h}` URI have the user name `{su}`; pick the one whose password su needs"
                );
                (hits, why)
            }
        };
        SuChoice::Pick(PickRequest { manual: false, kind, candidates, why })
    }

    /// The login item the inventory remembers for the su user `su` of this destination, if
    /// it still is a login item.
    async fn remembered_su(&self, su: &str, h: &str, port: u16) -> Option<Arc<PwLogin>> {
        let all = self.hosts_load().await.ok()?;
        let link = Self::find_dest(&all, h, port)?.su.iter().find(|l| l.user == su)?;
        let want = link.item_ref.parse::<ItemRefInput>().ok()?;
        let (account, _, summary, _) = self.resolve_item(want).await.ok()?;
        if summary.kind != ItemKind::Login {
            return None;
        }
        self.pw_login(&account, summary.id).await
    }

    /// The su step `step` (from 1) of a chain (`--su root --su postgres`): like the first
    /// step, except that a step that follows `root` never gets a password (su from root never
    /// asks) and that there is no manual choice for it.
    pub(super) async fn su_tail_login(
        &self,
        agent_id: AgentId,
        step: u8,
        user: &str,
        before: &str,
        hostname: Option<&str>,
        port: u16,
    ) -> SuChoice {
        match hostname {
            Some(h) if before != "root" => {
                self.su_step_login(agent_id, LoginKind::SuStep(step), user, h, port, Some(before))
                    .await
            }
            _ => SuChoice::Login(None),
        }
    }

    /// The item that holds the enable password of a device (ADR 0045): the approver's pick of
    /// this agent and destination, else the one login item with an `ssh://host` URI for the
    /// resolved destination that has a custom field `enable_password` (also `enable`,
    /// `enable_secret`), else the one such login item with the user name `enable` (its
    /// password). Several, or none of them although login items list the host: the approver
    /// picks the item. No login item lists the host: `None`.
    pub(super) async fn enable_login(
        &self,
        agent_id: AgentId,
        hostname: Option<&str>,
        port: u16,
    ) -> Result<EnableChoice, Response> {
        let Some(h) = hostname else {
            return Err(crate::bad("the resolved host name is missing"));
        };
        if self
            .ssh
            .take_force(agent_id, h, port, &[sesa_ipc::proto::RepickWhat::EnablePassword])
            .is_some()
        {
            return Ok(EnableChoice::Pick(PickRequest {
                manual: true,
                kind: LoginKind::EnablePassword,
                candidates: self
                    .login_candidates_for(&login::dest_names(h, port), port, None, &[])
                    .await,
                why: "you asked to choose the enable password yourself; pick any login item (its field `enable_password` when it has one, otherwise its password)".to_owned(),
            }));
        }
        if let Some((a, i, _)) = self.ssh.take_pick(agent_id, h, port, LoginKind::EnablePassword)
            && let Some(p) = self.pw_login(&a, i).await
        {
            let field = self.enable_field(&a, i).await.unwrap_or(FieldSelector::Password);
            return Ok(EnableChoice::Login(Some((p, field))));
        }
        let names = login::dest_names(h, port);
        let all = self.login_candidates_for(&names, port, None, &[]).await;
        let mut with_field: Vec<((AccountId, Uuid), FieldSelector)> = Vec::new();
        for (a, i) in &all {
            if let Some(f) = self.enable_field(a, *i).await {
                with_field.push(((a.clone(), *i), f));
            }
        }
        let fields = sesa_core::device::ENABLE_FIELDS.join("`, `");
        if with_field.len() == 1 {
            let ((a, i), f) = with_field.remove(0);
            return Ok(EnableChoice::Login(self.pw_login(&a, i).await.map(|p| (p, f))));
        }
        if with_field.len() > 1 {
            return Ok(EnableChoice::Pick(PickRequest {
                manual: false,
                kind: LoginKind::EnablePassword,
                why: format!(
                    "{} login items with an `ssh://{h}` URI have an enable password field (`{fields}`); pick the one for this device",
                    with_field.len()
                ),
                candidates: with_field.into_iter().map(|(c, _)| c).collect(),
            }));
        }
        let by_user = self
            .login_candidates_for(&names, port, Some(sesa_core::device::ENABLE_USER), &[])
            .await;
        match by_user.len() {
            1 => Ok(EnableChoice::Login(
                self.pw_login(&by_user[0].0, by_user[0].1)
                    .await
                    .map(|p| (p, FieldSelector::Password)),
            )),
            0 if all.is_empty() => Ok(EnableChoice::Login(None)),
            0 => Ok(EnableChoice::Pick(PickRequest {
                manual: false,
                kind: LoginKind::EnablePassword,
                candidates: all,
                why: format!(
                    "no login item with an `ssh://{h}` URI has a custom field `enable_password` and none has the user name `enable`; pick the item that holds the enable password (its field `enable_password` when it has one, otherwise its password). To skip this question next time, add the custom field `enable_password` to the login item of the device"
                ),
            })),
            n => Ok(EnableChoice::Pick(PickRequest {
                manual: false,
                kind: LoginKind::EnablePassword,
                candidates: by_user,
                why: format!(
                    "{n} login items with an `ssh://{h}` URI have the user name `enable`; pick the one for this device"
                ),
            })),
        }
    }

    /// The custom field of a login item that holds an enable password (`enable_password`,
    /// `enable`, `enable_secret`; case-insensitive, in this order).
    async fn enable_field(&self, account: &AccountId, id: Uuid) -> Option<FieldSelector> {
        let entry = self.accounts.get(account)?;
        let items = entry.backend.list_items().await.ok()?;
        let it = items.into_iter().find(|i| i.id == id && i.kind == ItemKind::Login)?;
        sesa_core::device::ENABLE_FIELDS.iter().find_map(|want| {
            it.fields.iter().find_map(|f| match &f.selector {
                FieldSelector::Custom(c) if c.eq_ignore_ascii_case(want) => {
                    Some(f.selector.clone())
                }
                _ => None,
            })
        })
    }

    /// Login items with an `ssh://host[:port]` URI for the destination whose user name fits.
    async fn login_candidates(&self, d: &Dest<'_>) -> Vec<(AccountId, Uuid)> {
        // For `ssh-su` the logins of the su users (every step of a chain) are not ssh logins
        // (unless the agent named that user as the ssh user): they must never turn the ssh
        // login into that user.
        let mut not: Vec<&str> = Vec::new();
        if d.announced.user.is_none() {
            not.extend(d.announced.su_user.as_deref());
            not.extend(d.announced.su_tail.iter().map(|(u, _)| u.as_str()));
            // likewise the `enable` item of a device session (ADR 0045) is not an ssh login
            if d.announced.session.is_some() {
                not.push(sesa_core::device::ENABLE_USER);
            }
        }
        self.login_candidates_for(&d.names, d.port, d.announced.user.as_deref(), &not).await
    }

    /// Login items with an `ssh://` URI for `names`/`port`; `want` (when given) must be the
    /// login's user name, and none of `not`.
    async fn login_candidates_for(
        &self,
        names: &[String],
        port: u16,
        want: Option<&str>,
        not: &[&str],
    ) -> Vec<(AccountId, Uuid)> {
        let mut hits: Vec<(AccountId, Uuid)> = Vec::new();
        for s in self.snapshots(None).await {
            for m in s.items.iter().filter(|m| m.kind == ItemKind::Login) {
                if !m.uris.iter().any(|u| login::login_uri_matches(&u.uri, names, port)) {
                    continue;
                }
                // The user the agent named must be the login's user.
                if want.is_some() || !not.is_empty() {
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
                    if name.as_deref().is_some_and(|n| not.contains(&n)) {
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

    /// The URIs of one item (empty when its account cannot be listed).
    pub(crate) async fn item_uris(&self, account: &AccountId, id: Uuid) -> Vec<String> {
        self.snapshots(Some(account))
            .await
            .iter()
            .flat_map(|s| s.items.iter())
            .find(|m| m.id == id)
            .map_or_default(|m| m.uris.iter().map(|u| u.uri.clone()).collect())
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
        let uris = self.item_uris(account, id).await;
        Some(Arc::new(PwLogin {
            uris,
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

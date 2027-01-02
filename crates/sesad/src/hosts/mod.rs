//! Host inventory of `ssh_exec` (ADR 0038, package X2).
//!
//! One secure note per host in the vault folder `sesa hosts` of the inventory account
//! (`[ssh_exec] inventory_account`, default: the default account), shared by desktops, hubs
//! and relays. The daemon owns the writes; clients use the `hosts_list`, `list_hosts`,
//! `host_*` requests. The inventory is cached in memory and dropped when the vault changes
//! (sync, item events), the note layout is described in [`model`].

pub mod facts;
pub mod model;
pub mod scan;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use sesa_backend::{BackendStatus, CreateItem, UpdateItem, VaultBackend};
use sesa_core::ids::{AccountId, AgentId};
use sesa_core::model::AuditKind;
use sesa_core::secret::NewItemKind;
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{ErrorCode, Event, HostSeen, RekeyPreview, Response};
use uuid::Uuid;

use self::model::{HostKey, HostRecord, KeyLink, MAX_SU_LINKS, PwLink, SuLink};
use self::scan::ScanError;
use crate::access::backend_err;
use crate::sshagent::known_hosts;
use crate::{Inner, bad, err};

/// Vault folder of the inventory.
pub const HOSTS_FOLDER: &str = "sesa hosts";
/// A host's `last_seen` is written at most this often (the vault is not a log).
const TOUCH_INTERVAL: Duration = Duration::from_secs(3600);
/// Text of the managed note.
const NOTE_TEXT: &str = "Managed by sesa (ssh_exec host inventory, ADR 0038). The host keys in the custom fields are the ones sesa trusts for this destination; change them with `sesa hosts rekey`, not by hand.";

/// Who learned which host (agent, hostname, port) through a route (J1).
type LearnedKey = (AgentId, String, u16);

/// A rekey preview: hostname (lower case), port and the sorted fingerprints it showed.
type PreviewKey = (String, u16, Vec<String>);

/// How long a rekey preview can be confirmed.
const PREVIEW_TTL: Duration = Duration::from_secs(600);

/// The map key of a preview.
fn preview_key(hostname: &str, port: u16, mut fingerprints: Vec<String>) -> PreviewKey {
    fingerprints.sort();
    (hostname.to_ascii_lowercase(), port, fingerprints)
}

/// Inventory state of the daemon.
#[derive(Default)]
pub struct HostsState {
    /// Cached records of one account.
    cache: Mutex<Option<(AccountId, Vec<HostRecord>)>>,
    /// Serializes writes to the inventory.
    write: tokio::sync::Mutex<()>,
    /// Last `last_seen` write per host.
    touched: Mutex<HashMap<(AccountId, Uuid), Instant>>,
    /// Last change notification per host.
    notices: Mutex<HashMap<String, Instant>>,
    /// Host keys a discovery through a route saw (J1), per agent and destination.
    learned: Mutex<HashMap<LearnedKey, (Vec<HostKey>, Instant)>>,
    /// The keys the last rekey previews showed, for their confirmation.
    previews: Mutex<HashMap<PreviewKey, (Vec<HostKey>, Instant)>>,
}

impl std::fmt::Debug for HostsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostsState").finish_non_exhaustive()
    }
}

/// How long learned keys wait for the next announcement.
const LEARNED_TTL: Duration = Duration::from_secs(600);
/// Learned destinations remembered at a time.
const MAX_LEARNED: usize = 32;
/// Learned destinations remembered per agent.
const MAX_LEARNED_PER_AGENT: usize = 8;

impl HostsState {
    /// Drops the cached inventory (vault changed).
    pub fn invalidate(&self) {
        *self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Cached inventory of `account`.
    fn cached(&self, account: &AccountId) -> Option<Vec<HostRecord>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(a, _)| a == account)
            .map(|(_, v)| v.clone())
    }

    /// Remembers the keys a rekey preview showed.
    fn remember_preview(&self, hostname: &str, port: u16, keys: &[HostKey], now: Instant) {
        let key = preview_key(hostname, port, keys.iter().map(HostKey::fingerprint).collect());
        let mut p = self.previews.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        p.retain(|_, (_, t)| now.saturating_duration_since(*t) < PREVIEW_TTL);
        p.insert(key, (keys.to_vec(), now));
    }

    /// The keys of the unexpired preview that showed exactly `fingerprints`.
    fn preview(
        &self,
        hostname: &str,
        port: u16,
        fingerprints: Vec<String>,
        now: Instant,
    ) -> Option<Vec<HostKey>> {
        let p = self.previews.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        p.get(&preview_key(hostname, port, fingerprints))
            .filter(|(_, t)| now.saturating_duration_since(*t) < PREVIEW_TTL)
            .map(|(k, _)| k.clone())
    }

    /// Drops the previews of a destination (its keys were replaced).
    fn forget_previews(&self, hostname: &str, port: u16) {
        self.previews
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(h, p, _), _| *p != port || !h.eq_ignore_ascii_case(hostname));
    }

    /// Remembers the keys a discovery saw (J1). An existing entry of the same destination is
    /// replaced; a new one needs room: at most [`MAX_LEARNED_PER_AGENT`] per agent and
    /// [`MAX_LEARNED`] in total.
    pub(crate) fn learn(
        &self,
        agent: AgentId,
        hostname: &str,
        port: u16,
        keys: Vec<HostKey>,
    ) -> Result<(), String> {
        let mut l = self.learned.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        l.retain(|_, (_, t)| now.saturating_duration_since(*t) < LEARNED_TTL);
        let key = (agent, hostname.to_ascii_lowercase(), port);
        if !l.contains_key(&key) {
            if l.keys().filter(|(a, _, _)| *a == agent).count() >= MAX_LEARNED_PER_AGENT {
                return Err(format!(
                    "this agent already has {MAX_LEARNED_PER_AGENT} learned host keys waiting; run the commands for them first"
                ));
            }
            if l.len() >= MAX_LEARNED {
                return Err(
                    "too many learned host keys are waiting; try again in a few minutes".to_owned()
                );
            }
        }
        l.insert(key, (keys, now));
        Ok(())
    }

    /// Unexpired learned keys of a destination.
    fn learned(&self, agent: AgentId, hostname: &str, port: u16) -> Option<Vec<HostKey>> {
        let l = self.learned.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        l.get(&(agent, hostname.to_ascii_lowercase(), port))
            .filter(|(_, t)| Instant::now().saturating_duration_since(*t) < LEARNED_TTL)
            .map(|(k, _)| k.clone())
    }

    /// Replaces the cache.
    fn store(&self, account: AccountId, v: Vec<HostRecord>) {
        *self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((account, v));
    }
}

/// What a successful run teaches the inventory about the login: `Some` replaces the
/// remembered link, `None` leaves it as it is (X3).
#[derive(Debug, Clone, Default)]
pub(crate) struct LoginUpdate {
    /// Key used.
    pub key: Option<KeyLink>,
    /// Password login used.
    pub password: Option<PwLink>,
    /// The run forwarded the agent (F1): `forward_agent_used` is stamped.
    pub forward: bool,
    /// The approver chose this login by hand (`decide_repick`): the other remembered link
    /// (key or password) is dropped, so the choice is used alone next time too.
    pub replace: bool,
}

/// What the daemon knows about the destination of an announced `ssh_exec` execution.
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "independent properties of one destination")]
pub(crate) struct HostCtx {
    /// Inventory name.
    pub name: String,
    /// Host name or address.
    pub hostname: String,
    /// SSH port.
    pub port: u16,
    /// Remote user.
    pub user: Option<String>,
    /// The keys ssh may accept for this destination: the inventory's, or for a first contact
    /// the scanned ones (valid once the approval is given).
    pub keys: Vec<HostKey>,
    /// Not in the inventory yet.
    pub first_contact: bool,
    /// The inventory entry was written (first contact only).
    pub created: bool,
    /// Host facts should be collected.
    pub facts_wanted: bool,
    /// Managed `known_hosts` file.
    pub known_hosts: PathBuf,
    /// Line for the approver of a first contact.
    pub line: Option<String>,
    /// The jump hosts this host is reached through (`-J` list), J1.
    pub via: Option<String>,
    /// The host is behind a route, unknown and unscannable: its key has to be discovered
    /// through the route first (J1). Nothing else of this context is valid then.
    pub discover: bool,
}

/// The route a host is reached through (J1): its host key cannot be scanned from the daemon.
pub(crate) struct Behind {
    /// Agent that uses the route.
    pub agent: AgentId,
    /// The hops before the host (`-J` list, outermost first); `None`: only a proxy (ADR 0047).
    pub via: Option<String>,
}

/// Single line of at most 200 characters, hidden characters replaced.
pub(crate) fn one_line(s: &str) -> String {
    s.chars().map(|c| if is_hidden(c) { ' ' } else { c }).take(200).collect()
}

/// Control characters (newline, tab, ESC, ...) and invisible / direction-changing format
/// characters (zero-width, bidi overrides, BOM, soft hyphen) that must not reach an approver.
pub(crate) const fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}')
}

impl Inner {
    // ------------------------------------------------------------------ vault access

    /// Account that holds the host inventory: the configured one, else the default account.
    pub(crate) fn hosts_account(&self) -> Result<AccountId, String> {
        let cfg = self.cfg();
        match &cfg.ssh_exec.inventory_account {
            Some(a) => Ok(a.clone()),
            None => self.accounts.default_account(&cfg),
        }
    }

    /// Unlocked backend of the inventory account.
    async fn hosts_backend(&self) -> Result<(AccountId, Arc<dyn VaultBackend>), Response> {
        let account = self.hosts_account().map_err(bad)?;
        let Some(entry) = self.accounts.get(&account) else {
            return Err(bad(format!("inventory account `{account}` is not configured")));
        };
        if entry.backend.status().await != BackendStatus::Unlocked {
            return Err(err(
                ErrorCode::Locked,
                format!(
                    "the host inventory lives in account `{account}`, which is locked: unlock it and retry"
                ),
            ));
        }
        Ok((account, entry.backend))
    }

    /// The whole inventory (cached).
    pub(crate) async fn hosts_load(&self) -> Result<Vec<HostRecord>, Response> {
        let (account, backend) = self.hosts_backend().await?;
        if let Some(c) = self.hosts.cached(&account) {
            return Ok(c);
        }
        let folders = backend.list_folders().await.map_err(|e| backend_err(&e))?;
        let mut out = Vec::new();
        if let Some(f) = folders.iter().find(|f| f.name == HOSTS_FOLDER) {
            let metas = backend.list_item_meta().await.map_err(|e| backend_err(&e))?;
            for m in metas.into_iter().filter(|m| {
                m.folder == Some(f.id)
                    && m.org.is_none()
                    && m.kind == sesa_backend::ItemKind::SecureNote
            }) {
                let Ok(vals) = backend.read_fields(m.id, &[FieldSelector::All]).await else {
                    continue;
                };
                let vals: Vec<(FieldSelector, String)> =
                    vals.into_iter().map(|(k, v)| (k, v.expose_secret().to_owned())).collect();
                if let Some(r) = HostRecord::from_fields(account.clone(), m.id, &vals) {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.hostname.cmp(&b.hostname)));
        self.hosts.store(account, out.clone());
        Ok(out)
    }

    /// Writes a record to its item.
    async fn hosts_write(&self, rec: &HostRecord) -> Result<(), Response> {
        let (_, backend) = self.hosts_backend().await?;
        backend
            .update_item(
                rec.item_id,
                UpdateItem { set_fields: rec.to_fields(), ..Default::default() },
            )
            .await
            .map_err(|e| backend_err(&e))?;
        self.hosts.invalidate();
        Ok(())
    }

    /// Creates the item of a record, and the folder if missing.
    async fn hosts_create(&self, mut rec: HostRecord) -> Result<HostRecord, Response> {
        let (account, backend) = self.hosts_backend().await?;
        let folders = backend.list_folders().await.map_err(|e| backend_err(&e))?;
        let folder = match folders.iter().find(|f| f.name == HOSTS_FOLDER) {
            Some(f) => f.id,
            None => backend.create_folder(HOSTS_FOLDER).await.map_err(|e| backend_err(&e))?.id,
        };
        let id = backend
            .create_item(CreateItem {
                name: one_line(&rec.name),
                kind: NewItemKind::SecureNote,
                username: None,
                uris: vec![],
                notes: None,
                fields: rec.to_fields(),
                secret_selector: FieldSelector::Notes,
                secret_value: SecretString::from(NOTE_TEXT.to_owned()),
                meta: vec![],
                folder: Some(folder),
            })
            .await
            .map_err(|e| backend_err(&e))?;
        rec.account = account;
        rec.item_id = id;
        self.hosts.invalidate();
        Ok(rec)
    }

    /// Record of a destination; the host name ignores case.
    pub(crate) fn find_dest<'a>(
        all: &'a [HostRecord],
        hostname: &str,
        port: u16,
    ) -> Option<&'a HostRecord> {
        all.iter().find(|r| r.port == port && r.hostname.eq_ignore_ascii_case(hostname))
    }

    /// Resolves the host argument of `hosts show|forget|...`: name, hostname or `hostname:port`.
    pub(crate) async fn hosts_resolve(&self, arg: &str) -> Result<HostRecord, Response> {
        let all = self.hosts_load().await?;
        let arg = arg.trim();
        let hits: Vec<&HostRecord> = all
            .iter()
            .filter(|r| {
                r.name == arg
                    || r.hostname.eq_ignore_ascii_case(arg)
                    || format!("{}:{}", r.hostname, r.port).eq_ignore_ascii_case(arg)
            })
            .collect();
        match hits.as_slice() {
            [] => Err(err(
                ErrorCode::NotFound,
                format!("no host `{arg}` in the inventory (see `sesa hosts list`)"),
            )),
            [one] => Ok((*one).clone()),
            many => Err(err(
                ErrorCode::Ambiguous,
                format!(
                    "several hosts match `{arg}`: {}; use `hostname:port`",
                    many.iter()
                        .map(|r| format!("{} ({}:{})", r.name, r.hostname, r.port))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    // ------------------------------------------------------------------ listing

    /// `list_hosts` (agents, `full` = false) and `hosts_list` (approvers).
    pub(crate) async fn hosts_list(&self, query: Option<&str>, full: bool) -> Response {
        match self.hosts_load().await {
            Ok(all) => Response::Hosts {
                hosts: all
                    .iter()
                    .filter(|r| query.is_none_or(|q| r.matches(q)))
                    .map(|r| r.info(full))
                    .collect(),
            },
            Err(r) => r,
        }
    }

    // ------------------------------------------------------------------ exec flow

    /// Looks the destination up, scans its host keys and writes the managed `known_hosts` file
    /// to `known_hosts_path`. A new host is a first contact; a changed key fails.
    #[expect(clippy::too_many_lines, reason = "one linear flow over a single destination")]
    pub(crate) async fn hosts_prepare(
        &self,
        name: &str,
        hostname: &str,
        port: u16,
        user: Option<String>,
        known_hosts_path: PathBuf,
        behind: Option<&Behind>,
    ) -> Result<HostCtx, Response> {
        if !scan::valid_hostname(hostname) {
            return Err(bad("the resolved host name is not valid"));
        }
        let all = self.hosts_load().await?;
        let existing = Self::find_dest(&all, hostname, port).cloned();
        // A host behind a route is never scanned from here: the address may name another
        // machine on the daemon's network than the one behind the jump host. Its keys come from
        // the inventory or from a discovery through the route (J1).
        let configured = self.cfg().ssh_agent.known_hosts.clone();
        let files = if configured.is_empty() { known_hosts::default_files() } else { configured };
        let scanned = match (behind, &existing) {
            (Some(b), _) => self.hosts.learned(b.agent, hostname, port).ok_or_else(|| {
                ScanError::Failed("behind a route: not scanned from the daemon".to_owned())
            }),
            // a known host: only the stored key type, with one connection
            (None, Some(rec)) => scan::scan_known(hostname, port, user.as_deref(), &rec.keys).await,
            // a new host: the type the user already trusts, if any
            (None, None) => {
                let entries = known_hosts::entries_for(&files, hostname, port);
                let known = scan::preferred_type(entries.iter().map(|(t, _)| t.as_str()));
                scan::scan(hostname, port, user.as_deref(), known).await.map_err(ScanError::Failed)
            }
        };
        let (keys, first_contact, line, facts_wanted) = match (&existing, scanned) {
            (Some(rec), Ok(new)) => {
                self.hosts_check_keys(rec, &new)?;
                (rec.keys.clone(), false, None, rec.facts.is_none() && rec.facts_error.is_none())
            }
            // The host cannot be scanned from here (ProxyJump, firewall): ssh itself still
            // verifies the stored keys (StrictHostKeyChecking=yes).
            // No key of the stored type is no verdict either: a connection dropped during the
            // key exchange (rate limit, `MaxStartups`) looks the same.
            (Some(rec), Err(e)) => {
                if behind.is_none() {
                    let why = match e {
                        ScanError::Failed(why) => why,
                        ScanError::NotOffered => format!(
                            "the host answered without a key of the stored type ({})",
                            scan::limit_hint(port)
                        ),
                    };
                    tracing::warn!(
                        "host key scan of {hostname}:{port} failed, using the inventory: {why}"
                    );
                }
                (rec.keys.clone(), false, None, false)
            }
            (None, Ok(new)) => {
                let state = scan::user_known_hosts(&files, hostname, port, &new);
                let shown = new
                    .iter()
                    .map(|k| format!("{} {}", k.key_type, k.fingerprint()))
                    .collect::<Vec<_>>()
                    .join(", ");
                let line = format!(
                    "new host {} ({hostname}:{port}), host keys {shown}; known_hosts of the user says: {}",
                    one_line(name),
                    state.text()
                );
                let new = scan::keys_to_store(&files, hostname, port, &new);
                let line = match behind {
                    Some(b) => format!(
                        "{line}; the host keys were reported by the client through the {}, not scanned by sesad",
                        if b.via.is_some() { "route" } else { "proxy" }
                    ),
                    None => line,
                };
                (new, true, Some(line), true)
            }
            (None, Err(_)) if behind.is_some() => {
                return Ok(HostCtx {
                    name: name.to_owned(),
                    hostname: hostname.to_owned(),
                    port,
                    user,
                    keys: Vec::new(),
                    first_contact: true,
                    created: false,
                    facts_wanted: false,
                    known_hosts: known_hosts_path,
                    line: None,
                    via: behind.and_then(|b| b.via.clone()),
                    discover: true,
                });
            }
            (None, Err(e)) => {
                let why = match e {
                    ScanError::Failed(why) => why,
                    ScanError::NotOffered => "no host key returned".to_owned(),
                };
                return Err(err(
                    ErrorCode::Unavailable,
                    format!(
                        "cannot learn the host key of {hostname}:{port} ({why}). The first contact needs a host that sesad reaches directly (with `ssh-keyscan`, or `ssh` itself), or a route that sesa builds: `jump` or `proxy`."
                    ),
                ));
            }
        };
        // A known label that now resolves to another destination than every inventory record of
        // that name needs a fresh approval, like a first contact (S3). A record of that name that
        // matches the current destination exactly (`-p 2201 x` and `-p 2202 x`) is no conflict.
        let conflict = label_conflict(&all, name, hostname, port);
        let mut first_contact = first_contact;
        let mut line = line;
        if let Some(r) = conflict {
            first_contact = true;
            let w = format!(
                "WARNING: `{}` is the inventory host {}:{} but now resolves to {hostname}:{port}; run `sesa hosts forget {}` if the move is intended",
                one_line(name),
                r.hostname,
                r.port,
                one_line(&r.name)
            );
            line = Some(line.map_or(w.clone(), |l| format!("{w}; {l}")));
        } else if !name.eq_ignore_ascii_case(hostname) {
            // The typed label is not the destination (ssh-config alias): always say so.
            let w = format!("host `{}` resolves to {hostname}:{port}", one_line(name));
            line = Some(line.map_or(w.clone(), |l| format!("{l}; {w}")));
        }
        // The route is part of what the inventory remembers about a host (J1): another route
        // than the remembered one is said so.
        if let Some(rec) = &existing {
            let now = behind.and_then(|b| b.via.as_deref());
            if rec.via.as_deref() != now {
                let w = format!(
                    "the inventory remembers this host {} but it is now reached {}",
                    rec.via.as_deref().map_or("as directly reachable".to_owned(), |v| format!(
                        "via {}",
                        one_line(v)
                    )),
                    now.map_or("directly".to_owned(), |v| format!("via {}", one_line(v)))
                );
                line = Some(line.map_or(w.clone(), |l| format!("{l}; {w}")));
            }
        }
        let extra =
            (first_contact && existing.is_none()).then_some((hostname, port, keys.as_slice()));
        let text = scan::known_hosts_text(&all, extra);
        scan::write_private(&known_hosts_path, &text).map_err(|e| crate::internal(&e))?;
        Ok(HostCtx {
            name: name.to_owned(),
            hostname: hostname.to_owned(),
            port,
            user,
            keys,
            first_contact,
            created: false,
            facts_wanted,
            known_hosts: known_hosts_path,
            line,
            via: behind.and_then(|b| b.via.clone()),
            discover: false,
        })
    }

    /// Compares the scanned keys of a known host with the inventory: another key fails.
    fn hosts_check_keys(&self, rec: &HostRecord, new: &[HostKey]) -> Result<(), Response> {
        if scan::compare(&rec.keys, new) == scan::KeyCheck::Same {
            return Ok(());
        }
        self.hosts_key_changed(rec, new);
        Err(err(
            ErrorCode::Conflict,
            format!(
                "HOST KEY CHANGED for {} ({}:{}): the inventory has {}, the host now offers {}. Nothing was run. If the host was reinstalled on purpose, an approver runs `sesa hosts rekey {}`; otherwise treat this as a possible attack.",
                rec.name,
                rec.hostname,
                rec.port,
                fp_list(&rec.keys),
                fp_list(new),
                rec.name
            ),
        ))
    }

    /// Audits and notifies a changed host key.
    fn hosts_key_changed(&self, rec: &HostRecord, new: &[HostKey]) {
        let detail = format!(
            "host={} hostname={} port={} old={} new={}",
            one_line(&rec.name),
            rec.hostname,
            rec.port,
            fp_list(&rec.keys),
            fp_list(new)
        );
        let mut ev = self.ev(AuditKind::SshHostkeyChanged);
        ev.detail = Some(detail);
        self.audit.record(ev);
        // one desktop notification per host and minute
        let mut n = self.hosts.notices.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if n.get(&rec.name)
            .is_some_and(|t| now.saturating_duration_since(*t) < Duration::from_secs(60))
        {
            return;
        }
        n.insert(rec.name.clone(), now);
        drop(n);
        let _ = self.events.send(Event::SecurityNotice {
            title: "sesa: ssh host key changed".into(),
            message: format!(
                "{} ({}:{}) has another key than the inventory; ssh_exec refused to connect.",
                one_line(&rec.name),
                rec.hostname,
                rec.port
            ),
        });
    }

    /// Who saw a host and when.
    fn seen(&self, agent: Option<AgentId>) -> HostSeen {
        let name = agent
            .and_then(|a| self.store.agent(a).ok().flatten())
            .map_or_else(|| "approver".to_owned(), |a| a.display_name);
        HostSeen {
            at: self.clock.now(),
            agent: name,
            machine: self.hostname.clone().unwrap_or_else(|| "unknown-host".to_owned()),
        }
    }

    /// Creates the inventory entry of an approved first contact. It names no login yet: that is
    /// learned from the first run whose login succeeded ([`Self::hosts_touch`]).
    pub(crate) async fn hosts_add_approved(&self, ctx: &HostCtx, agent: AgentId) {
        let _w = self.hosts.write.lock().await;
        // Another approved execution may have created it meanwhile.
        if let Ok(all) = self.hosts_load().await
            && Self::find_dest(&all, &ctx.hostname, ctx.port).is_some()
        {
            return;
        }
        let seen = self.seen(Some(agent));
        // One name, one destination: a label that an inventory record already uses for another
        // destination (a renumbered host) is not reused; the new record is named by its
        // destination and the stale one stays until the approver forgets it.
        let name = match self.hosts_load().await {
            Ok(all) => new_record_name(&all, &ctx.name, &ctx.hostname, ctx.port),
            _ => ctx.name.clone(),
        };
        let rec = HostRecord {
            name,
            hostname: ctx.hostname.clone(),
            port: ctx.port,
            user: ctx.user.clone(),
            keys: ctx.keys.clone(),
            via: ctx.via.clone(),
            key: KeyLink::default(),
            password: PwLink::default(),
            su: Vec::new(),
            first_seen: Some(seen.clone()),
            last_seen: Some(seen),
            forward_agent_used: None,
            facts: None,
            facts_error: None,
            account: AccountId::new(""),
            item_id: Uuid::nil(),
        };
        let mut ev = self.ev(AuditKind::SshHostAdded);
        ev.agent_id = Some(agent);
        match self.hosts_create(rec).await {
            Ok(r) => {
                // the first use is recorded with the entry: no second write for an hour
                self.hosts
                    .touched
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert((r.account.clone(), r.item_id), Instant::now());
                ev.detail = Some(format!(
                    "host={} hostname={} port={} keys={}",
                    one_line(&r.name),
                    r.hostname,
                    r.port,
                    fp_list(&r.keys)
                ));
            }
            Err(e) => {
                ev.detail = Some(format!(
                    "failed host={} hostname={} port={}: {}",
                    one_line(&ctx.name),
                    ctx.hostname,
                    ctx.port,
                    response_text(&e)
                ));
            }
        }
        self.audit.record(ev);
    }

    /// After a successful run: remembers the key used and refreshes `last_seen` (rate limited).
    pub(crate) async fn hosts_touch(&self, ctx: &HostCtx, agent: AgentId, upd: LoginUpdate) {
        let _w = self.hosts.write.lock().await;
        let Ok(all) = self.hosts_load().await else {
            return;
        };
        let Some(mut rec) = Self::find_dest(&all, &ctx.hostname, ctx.port).cloned() else {
            return;
        };
        let dropped = upd.replace
            && ((upd.key.is_some() && rec.password != PwLink::default())
                || (upd.password.is_some() && rec.key != KeyLink::default()));
        let key_changed = dropped
            || upd.key.as_ref().is_some_and(|k| rec.key != *k)
            || upd.password.as_ref().is_some_and(|p| rec.password != *p)
            || (upd.forward && rec.forward_agent_used.is_none());
        let due = {
            let mut t =
                self.hosts.touched.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let k = (rec.account.clone(), rec.item_id);
            let now = Instant::now();
            let due = t.get(&k).is_none_or(|x| now.saturating_duration_since(*x) >= TOUCH_INTERVAL);
            if due || key_changed {
                t.insert(k, now);
            }
            due
        };
        if !due && !key_changed {
            return;
        }
        if upd.replace && (upd.key.is_some() || upd.password.is_some()) {
            // a login chosen by hand stands alone
            if upd.key.is_none() {
                rec.key = KeyLink::default();
            }
            if upd.password.is_none() {
                rec.password = PwLink::default();
            }
        }
        if let Some(k) = upd.key {
            rec.key = k;
        }
        if let Some(p) = upd.password {
            rec.password = p;
        }
        if ctx.user.is_some() && rec.user != ctx.user {
            rec.user.clone_from(&ctx.user);
        }
        rec.last_seen = Some(self.seen(Some(agent)));
        if upd.forward {
            rec.forward_agent_used = Some(self.clock.now());
        }
        let _ = self.hosts_write(&rec).await;
    }

    /// Stores the su items `su` accepted and drops the remembered ones it rejected. A link is
    /// dropped only when the rejected item is the remembered one. Returns the audit detail
    /// (`" su_remembered=root:ITEM su_forgotten=..."`, empty when nothing changed).
    pub(crate) async fn hosts_su_links(
        &self,
        ctx: &HostCtx,
        accepted: Vec<SuLink>,
        rejected: &[SuLink],
    ) -> String {
        if accepted.is_empty() && rejected.is_empty() {
            return String::new();
        }
        let _w = self.hosts.write.lock().await;
        let Ok(all) = self.hosts_load().await else {
            return String::new();
        };
        let Some(mut rec) = Self::find_dest(&all, &ctx.hostname, ctx.port).cloned() else {
            return String::new();
        };
        let mut notes = Vec::new();
        for r in rejected {
            let before = rec.su.len();
            rec.su.retain(|l| l.user != r.user || l.item_ref != r.item_ref);
            if rec.su.len() != before {
                notes.push(format!("su_forgotten={}:{}", r.user, one_line(&r.item_name)));
            }
        }
        for a in accepted {
            if rec.su.contains(&a) {
                continue;
            }
            notes.push(format!("su_remembered={}:{}", a.user, one_line(&a.item_name)));
            rec.su.retain(|l| l.user != a.user);
            rec.su.push(a);
            if rec.su.len() > MAX_SU_LINKS {
                rec.su.remove(0);
            }
        }
        if notes.is_empty() {
            return String::new();
        }
        if self.hosts_write(&rec).await.is_err() {
            return " su_items=write_failed".to_owned();
        }
        format!(" {}", notes.join(" "))
    }

    /// Stores collected facts (or the reason they failed) of a host.
    pub(crate) async fn hosts_set_facts(
        &self,
        hostname: &str,
        port: u16,
        output: Option<&str>,
        error: Option<&str>,
    ) -> Response {
        let _w = self.hosts.write.lock().await;
        let all = match self.hosts_load().await {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(mut rec) = Self::find_dest(&all, hostname, port).cloned() else {
            return err(ErrorCode::NotFound, "the host is not in the inventory");
        };
        let mut ev = self.ev(AuditKind::SshFactsCollected);
        let result = match (output, error) {
            (Some(o), _) if o.len() <= sesa_ipc::proto::hosts::MAX_FACTS_OUTPUT => {
                facts::parse(o, self.clock.now())
            }
            (Some(_), _) => Err("the probe output is too large".to_owned()),
            // a failed probe whose message names a Windows shell still tells the shell (R1)
            (None, Some(e))
                if sesa_ipc::proto::hosts::classify_shell(e)
                    .is_some_and(sesa_ipc::proto::RemoteShell::is_windows) =>
            {
                Ok(sesa_ipc::proto::HostFacts {
                    shell: sesa_ipc::proto::hosts::classify_shell(e),
                    collected_at: Some(self.clock.now()),
                    ..Default::default()
                })
            }
            (None, e) => Err(e.map_or_else(|| "no output".to_owned(), one_line)),
        };
        match result {
            Ok(f) => {
                ev.detail = Some(format!(
                    "host={} os={} uname={}",
                    one_line(&rec.name),
                    f.os_id.as_deref().unwrap_or("-"),
                    f.uname.as_deref().unwrap_or("-")
                ));
                rec.facts = Some(f);
                rec.facts_error = None;
            }
            Err(why) => {
                ev.detail =
                    Some(format!("host={} failed: {}", one_line(&rec.name), one_line(&why)));
                rec.facts_error = Some(one_line(&why));
            }
        }
        self.audit.record(ev);
        match self.hosts_write(&rec).await {
            Ok(()) => Response::Ok,
            Err(r) => r,
        }
    }

    // ------------------------------------------------------------------ approver actions

    /// Removes a host from the inventory.
    pub(crate) async fn hosts_forget(&self, host: &str) -> Response {
        let _w = self.hosts.write.lock().await;
        let rec = match self.hosts_resolve(host).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        let (_, backend) = match self.hosts_backend().await {
            Ok(b) => b,
            Err(r) => return r,
        };
        if let Err(e) = backend.delete_item_permanent(rec.item_id).await {
            return backend_err(&e);
        }
        self.hosts.invalidate();
        let mut ev = self.ev(AuditKind::SshHostForgotten);
        ev.detail = Some(format!(
            "host={} hostname={} port={}",
            one_line(&rec.name),
            rec.hostname,
            rec.port
        ));
        self.audit.record(ev);
        Response::Ok
    }

    /// `host_rekey`: without `confirm` a preview (a scan); with `confirm` (the fingerprints of
    /// a preview of the last [`PREVIEW_TTL`]) the keys of that preview replace the stored ones.
    /// The confirmation does not scan again: exactly what the approver saw is stored, and a
    /// host that limits connections is not asked twice.
    pub(crate) async fn hosts_rekey(&self, host: &str, confirm: Option<Vec<String>>) -> Response {
        let _w = self.hosts.write.lock().await;
        let mut rec = match self.hosts_resolve(host).await {
            Ok(r) => r,
            Err(r) => return r,
        };
        let Some(confirmed) = confirm else {
            let user = rec.user.as_deref();
            // the stored type: a host with only an rsa key pinned may offer ed25519 as well
            let known = scan::preferred_type(rec.keys.iter().map(|k| k.key_type.as_str()));
            let scanned = match scan::scan(&rec.hostname, rec.port, user, known).await {
                Ok(k) => k,
                Err(why) => return err(ErrorCode::Unavailable, why),
            };
            // A scan returns one key type: when that key is already stored, nothing changed and
            // the preview keeps all stored keys (a confirmation then stores them unchanged).
            let scanned = if unchanged(&rec.keys, &scanned) { rec.keys.clone() } else { scanned };
            self.hosts.remember_preview(&rec.hostname, rec.port, &scanned, Instant::now());
            return Response::HostRekey {
                preview: RekeyPreview {
                    old: rec.keys.iter().map(HostKey::info).collect(),
                    new: scanned.iter().map(HostKey::info).collect(),
                },
            };
        };
        let previewed = self.hosts.preview(&rec.hostname, rec.port, confirmed, Instant::now());
        let Some(new) = previewed else {
            return err(
                ErrorCode::Conflict,
                "the preview expired (or showed other keys); run the rekey again",
            );
        };
        let old = rec.keys.clone();
        rec.keys = new;
        rec.facts_error = None;
        if let Err(r) = self.hosts_write(&rec).await {
            return r;
        }
        let mut ev = self.ev(AuditKind::SshHostRekeyed);
        ev.detail = Some(format!(
            "host={} hostname={} port={} old={} new={}",
            one_line(&rec.name),
            rec.hostname,
            rec.port,
            fp_list(&old),
            fp_list(&rec.keys)
        ));
        self.audit.record(ev);
        self.hosts.forget_previews(&rec.hostname, rec.port);
        Response::Ok
    }
}

/// The inventory record that makes `name` conflict with the destination `hostname:port`: a
/// record of that name exists, none of the records of that name is this destination, and the
/// destination is not a record named after itself that the label spells out (`ssh -p 2202
/// localhost` after `-p 2201 localhost` was approved).
fn label_conflict<'a>(
    all: &'a [HostRecord],
    name: &str,
    hostname: &str,
    port: u16,
) -> Option<&'a HostRecord> {
    let same_name = |r: &&HostRecord| r.name.eq_ignore_ascii_case(name);
    if all
        .iter()
        .filter(same_name)
        .any(|r| r.port == port && r.hostname.eq_ignore_ascii_case(hostname))
    {
        return None;
    }
    let by_destination = format!("{hostname}:{port}");
    if name.eq_ignore_ascii_case(hostname)
        && Inner::find_dest(all, hostname, port)
            .is_some_and(|r| r.name.eq_ignore_ascii_case(&by_destination))
    {
        return None;
    }
    all.iter().find(same_name)
}

/// The name of the record of an approved first contact: the label, or `hostname:port` when an
/// inventory record already uses the label for another destination (a renumbered host); the
/// stale record stays until an approver forgets it.
fn new_record_name(all: &[HostRecord], label: &str, hostname: &str, port: u16) -> String {
    if all.iter().any(|r| r.name.eq_ignore_ascii_case(label)) {
        format!("{hostname}:{port}")
    } else {
        label.to_owned()
    }
}

/// True when every scanned key is one of the stored keys (same blob): a scan returns one key
/// type, so a host with several stored keys is unchanged when that one matches.
fn unchanged(stored: &[HostKey], scanned: &[HostKey]) -> bool {
    !scanned.is_empty() && scanned.iter().all(|k| stored.iter().any(|o| o.blob() == k.blob()))
}

/// `type:fingerprint` list for the audit.
fn fp_list(keys: &[HostKey]) -> String {
    keys.iter().map(|k| format!("{}:{}", k.key_type, k.fingerprint())).collect::<Vec<_>>().join(",")
}

/// One-line text of an error response; the type name of any other response.
fn response_text(r: &Response) -> String {
    match r {
        Response::Error { message, .. } => one_line(message),
        other => other.type_name().to_owned(),
    }
}

#[cfg(test)]
mod label_tests {
    use super::model::tests::record;
    use super::*;

    fn rec(name: &str, hostname: &str, port: u16) -> HostRecord {
        let mut r = record();
        r.name = name.into();
        r.hostname = hostname.into();
        r.port = port;
        r
    }

    #[test]
    fn one_matching_stored_key_is_unchanged() {
        let (a, b, c) =
            (super::model::tests::key(1), super::model::tests::key(2), super::model::tests::key(3));
        assert!(unchanged(&[a.clone(), b.clone()], std::slice::from_ref(&b)));
        assert!(!unchanged(&[a.clone(), b], std::slice::from_ref(&c)));
        assert!(!unchanged(std::slice::from_ref(&a), &[a.clone(), c]));
        assert!(!unchanged(&[super::model::tests::key(1)], &[]));
    }

    #[test]
    fn rekey_previews_expire_and_match_the_exact_fingerprints() {
        let st = HostsState::default();
        let keys = vec![super::model::tests::key(1), super::model::tests::key(2)];
        let mut fps: Vec<String> = keys.iter().map(HostKey::fingerprint).collect();
        let now = Instant::now();
        assert!(st.preview("web1", 22, fps.clone(), now).is_none());
        st.remember_preview("Web1", 22, &keys, now);
        fps.reverse();
        assert_eq!(st.preview("web1", 22, fps.clone(), now), Some(keys));
        assert!(st.preview("web1", 22, fps[..1].to_vec(), now).is_none());
        assert!(st.preview("web1", 23, fps.clone(), now).is_none());
        assert!(st.preview("web1", 22, fps.clone(), now + PREVIEW_TTL).is_none());
        st.forget_previews("web1", 22);
        assert!(st.preview("web1", 22, fps, now).is_none());
    }

    #[test]
    fn two_destinations_with_one_label_are_no_conflict() {
        let all = vec![rec("localhost", "localhost", 2201), rec("localhost", "localhost", 2202)];
        assert!(label_conflict(&all, "localhost", "localhost", 2201).is_none());
        assert!(label_conflict(&all, "localhost", "localhost", 2202).is_none());
        assert!(label_conflict(&all, "localhost", "localhost", 2203).is_some());
    }

    #[test]
    fn renumbered_host_conflicts_once_and_is_named_by_destination() {
        let mut all = vec![rec("web1", "10.0.0.5", 22)];
        assert!(label_conflict(&all, "web1", "10.0.0.9", 22).is_some());
        let n = new_record_name(&all, "web1", "10.0.0.9", 22);
        assert_eq!(n, "10.0.0.9:22");
        all.push(rec(&n, "10.0.0.9", 22));
        // the old destination is still fine, an alias onto the new one still needs approval
        assert!(label_conflict(&all, "web1", "10.0.0.5", 22).is_none());
        assert!(label_conflict(&all, "web1", "10.0.0.9", 22).is_some());
        // a label that is the host itself is excused once the host has its own record
        let mut all = vec![rec("localhost", "localhost", 2201)];
        let n = new_record_name(&all, "localhost", "localhost", 2202);
        all.push(rec(&n, "localhost", 2202));
        assert!(label_conflict(&all, "localhost", "localhost", 2202).is_none());
        assert_eq!(new_record_name(&[], "web1", "10.0.0.9", 22), "web1");
    }

    #[test]
    fn hidden_characters_are_neutralised_for_the_approver() {
        for c in ['\n', '\t', '\x1b', '\u{200B}', '\u{202E}', '\u{FEFF}'] {
            assert!(is_hidden(c), "{c:?}");
        }
        assert!(!is_hidden('a') && !is_hidden('-') && !is_hidden('ä'));
        assert_eq!(one_line("web\n1\u{202E}x"), "web 1 x");
    }

    #[test]
    #[expect(clippy::many_single_char_names, reason = "short names in a compact test")]
    fn learned_keys_replace_in_place_and_are_capped_per_agent() {
        let st = HostsState::default();
        let key = || {
            vec![
                HostKey::parse(
                    "ssh-ed25519",
                    "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                )
                .unwrap(),
            ]
        };
        let a = AgentId::new();
        for i in 0..MAX_LEARNED_PER_AGENT {
            st.learn(a, &format!("h{i}"), 22, key()).unwrap();
        }
        // the agent is full: a new destination is refused with a message ...
        let e = st.learn(a, "extra", 22, key()).unwrap_err();
        assert!(e.contains("already has"), "{e}");
        // ... but an existing one is replaced (also in another case)
        st.learn(a, "H0", 22, key()).unwrap();
        assert!(st.learned(a, "h0", 22).is_some());
        // another agent still has room, up to the total
        let b = AgentId::new();
        for i in 0..MAX_LEARNED_PER_AGENT {
            st.learn(b, &format!("h{i}"), 22, key()).unwrap();
        }
        let c = AgentId::new();
        for i in 0..MAX_LEARNED_PER_AGENT {
            st.learn(c, &format!("h{i}"), 22, key()).unwrap();
        }
        let d = AgentId::new();
        for i in 0..MAX_LEARNED_PER_AGENT {
            st.learn(d, &format!("h{i}"), 22, key()).unwrap();
        }
        let e = AgentId::new();
        let r = st.learn(e, "h", 22, key()).unwrap_err();
        assert!(r.contains("too many"), "{r}");
        // replacing still works when the total is full
        st.learn(d, "h1", 22, key()).unwrap();
    }
}

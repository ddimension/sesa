//! The desktop side of remote approval (ADR 0028): attached hubs, the approver key and the
//! proxy through which the GUI and the CLI talk to a hub.
//!
//! The desktop daemon (not the GUI, not the CLI) holds the Ed25519 approver key and keeps one
//! authenticated connection per attached hub. A client sends [`Request::Hub`] to the local
//! daemon; the daemon applies its own approver rules to it (GUI classification of ADR 0023, or a
//! CLI presence session), and only then signs and forwards. An agent on the desktop that cannot
//! pass the local presence rules cannot use the hub through the daemon either. The events of the
//! hub come back as [`Event::Hub`]; the state of a link as [`Event::HubState`].
//!
//! The connection goes to a local Unix socket that an `ssh -L` (managed by the daemon from the
//! `sesa-hub-<name>` block of `~/.ssh/config.d/sesa`) forwards to the hub's approver socket.
//! With `[ssh_forward] link = "stdio"` (always on Windows, ADR 0040 point 9) the daemon instead
//! runs `sesa link-stdio` on the hub and the connection is a channel of that link
//! ([`crate::stdiolink`]).

use sesa_platform::stdio::{self, Streams};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sesa_backend::BackendStatus;
use sesa_core::config::LinkMode;
use sesa_core::hub as core_hub;
use sesa_core::model::AuditKind;
use sesa_ipc::mux::Role as LinkRole;
use sesa_ipc::proto::{
    ClientAuth, ClientHello, ClientKind, ClientProof, ErrorCode, Event, HelloReply, HubTargetInfo,
    LoginPromptKind, PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope,
    ServerMessage, approver_message, read_frame, write_frame,
};
use sesa_ipc::transport::{LocalStream, LocalWriteHalf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::stdiolink::{RemoteLink, StdioSsh};
use crate::transport::Conn;

use crate::{Inner, bad, err, internal};

/// File of the attach records in the state directory.
pub const RECORDS_FILE: &str = "hubs.json";
/// File of the approver key (32 random bytes, base64, 0600).
pub const KEY_FILE: &str = "hub-approver.key";
/// Longest wait between two connection attempts of a link.
const RETRY_MAX: Duration = Duration::from_secs(30);

/// One attached hub (the record on disk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attach {
    /// Local name of the hub.
    pub name: String,
    /// ssh destination; `None` = the user keeps the forward up himself.
    #[serde(default)]
    pub ssh: Option<String>,
    /// The name this desktop claims on the hub.
    pub approver_name: String,
    /// Approver socket on the hub.
    pub remote_socket: String,
    /// Id of the hub, pinned at the first successful handshake.
    #[serde(default)]
    pub hub_id: Option<String>,
}

/// Content of the records file.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Records {
    /// Attached hubs.
    #[serde(default)]
    hubs: Vec<Attach>,
}

/// Replaces `path` through a temporary file that is private to the user.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = crate::os::private_options().create(true).write(true).truncate(true).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

// ---------------------------------------------------------------------------------------------
// The approver key lives in the vault (ADR 0028)

/// Reference to the vault item that holds the approver key. Never the key itself.
pub const REF_FILE: &str = "hub-approver.ref";

/// Where the approver key lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyRef {
    /// Account holding the item.
    account: String,
    /// Vault item id.
    item_id: uuid::Uuid,
    /// Public key line (not secret): shown while the vault is locked.
    public_key: String,
}

/// Why the approver key is not available.
#[derive(Debug)]
pub enum KeyErr {
    /// The account that holds the key is locked (name).
    Locked(String),
    /// No key exists yet and none was asked for.
    NoKey,
    /// Any other failure.
    Other(String),
}

impl KeyErr {
    /// Message for the user.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Locked(a) => format!(
                "the approver key lives in the vault of account `{a}`, which is locked: unlock it on this computer"
            ),
            Self::NoKey => "no approver key yet (attach a hub first)".to_owned(),
            Self::Other(m) => m.clone(),
        }
    }
}

/// Ed25519 seed of an OpenSSH private key.
fn seed_of(pem: &str) -> Result<[u8; 32], String> {
    let k = ssh_key::PrivateKey::from_openssh(pem.trim())
        .map_err(|_| "the approver key item is not an OpenSSH private key".to_owned())?;
    let kp = k.key_data().ed25519().ok_or("the approver key item is not an Ed25519 key")?;
    Ok(kp.private.to_bytes())
}

/// The vault item for a key: the private key in OpenSSH format, public key and fingerprint.
fn item_for(key: &SigningKey, desktop_id: &str) -> Result<sesa_backend::CreateItem, String> {
    use ssh_key::{LineEnding, PrivateKey, private::Ed25519Keypair};
    let kp = Ed25519Keypair::from_seed(&key.to_bytes());
    let pk = PrivateKey::from(kp);
    let pem = pk.to_openssh(LineEnding::LF).map_err(|e| format!("cannot encode the key: {e}"))?;
    let public =
        pk.public_key().to_openssh().map_err(|e| format!("cannot encode the public key: {e}"))?;
    Ok(sesa_backend::CreateItem {
        name: format!("{}{desktop_id})", crate::reserved::APPROVER_ITEM_PREFIX),
        kind: sesa_core::secret::NewItemKind::SshKey,
        username: Some(public),
        uris: Vec::new(),
        notes: Some(pk.fingerprint(ssh_key::HashAlg::Sha256).to_string()),
        fields: Vec::new(),
        secret_selector: sesa_core::selector::FieldSelector::SshPrivateKey,
        secret_value: secrecy::SecretString::from(pem.to_string()),
        meta: Vec::new(),
        folder: None,
    })
}

/// `ssh-ed25519 AAAA... sesa-approver@<comment>` of the key.
#[must_use]
pub fn public_line(key: &SigningKey, comment: &str) -> String {
    core_hub::ed25519_line(key.verifying_key().as_bytes(), comment)
}

// ---------------------------------------------------------------------------------------------
// State of the links

/// Connection state of one hub link, as reported in the status.
#[derive(Debug, Clone)]
struct LinkState {
    /// `connecting`, `attached` and so on.
    state: &'static str,
    /// When the state began.
    since: DateTime<Utc>,
    /// Last failure.
    last_error: Option<String>,
    /// This desktop may unlock the hub.
    can_unlock: bool,
    /// Whether the hub is locked, if known.
    locked: Option<bool>,
    /// Pending approvals on the hub.
    pending: u32,
    /// Id the hub reported.
    hub_id: Option<String>,
    /// Build version the hub reported in its handshake (`sesa doctor`).
    hub_version: Option<String>,
}

impl LinkState {
    /// Initial connecting state.
    fn new() -> Self {
        Self {
            state: "connecting",
            since: Utc::now(),
            last_error: None,
            can_unlock: false,
            locked: None,
            pending: 0,
            hub_id: None,
            hub_version: None,
        }
    }
}

/// Requests awaiting responses, by id.
type PendingMap = Mutex<BTreeMap<u64, mpsc::UnboundedSender<Response>>>;

/// The live connection to a hub.
pub(crate) struct HubConn {
    /// Write half of the connection; the lock keeps frames whole.
    wr: tokio::sync::Mutex<LocalWriteHalf>,
    /// Id of the next request.
    next: AtomicU64,
    /// Calls in flight.
    pending: PendingMap,
    /// Set when the connection is gone.
    closed: AtomicBool,
}

/// Responses of one request to the hub.
pub(crate) struct HubStream {
    /// Request id.
    id: u64,
    /// Its responses.
    rx: mpsc::UnboundedReceiver<Response>,
    /// Connection it runs on.
    conn: Arc<HubConn>,
}

impl HubStream {
    /// Next response; `None` when closed.
    pub(crate) async fn next(&mut self) -> Option<Response> {
        self.rx.recv().await
    }
}

impl Drop for HubStream {
    fn drop(&mut self) {
        self.conn
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl HubConn {
    /// Sends a request and returns its response stream.
    async fn call_stream(self: &Arc<Self>, body: Request) -> Result<HubStream, String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("the connection to the hub is closed".into());
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id, tx);
        let stream = HubStream { id, rx, conn: self.clone() };
        let mut wr = self.wr.lock().await;
        write_frame(&mut *wr, &RequestEnvelope { id, body })
            .await
            .map_err(|e| format!("cannot write to the hub: {e}"))?;
        Ok(stream)
    }

    /// Sends a request and awaits the first response.
    async fn call(self: &Arc<Self>, body: Request) -> Result<Response, String> {
        let mut s = self.call_stream(body).await?;
        s.next().await.ok_or_else(|| "the hub closed the connection".to_owned())
    }
}

/// One attached hub: its record, state and supervisor task.
pub(crate) struct Link {
    /// Attach record.
    pub rec: Attach,
    /// Local end of the forward.
    socket: PathBuf,
    /// Carried over `sesa link-stdio` (else the ssh forward, or one the user manages).
    stdio: bool,
    /// State reported in the status.
    state: Mutex<LinkState>,
    /// Current connection.
    conn: Mutex<Option<Arc<HubConn>>>,
    /// Id of the hub, pinned at the first accepted handshake (this process lifetime and file).
    pinned: Mutex<Option<String>>,
    /// Wakes the supervisor (retry now).
    retry: Notify,
    /// Supervision task.
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Link {
    /// Locks the state despite poisoning.
    fn st(&self) -> std::sync::MutexGuard<'_, LinkState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// View for clients.
    fn info(&self) -> HubTargetInfo {
        let s = self.st().clone();
        HubTargetInfo {
            name: self.rec.name.clone(),
            state: s.state.to_owned(),
            locked: s.locked,
            can_unlock: s.can_unlock,
            pending: s.pending,
            hub_id: s.hub_id.or_else(|| self.rec.hub_id.clone()),
            ssh: self.rec.ssh.clone(),
            approver_name: self.rec.approver_name.clone(),
            socket: self.socket.display().to_string(),
            remote_socket: self.rec.remote_socket.clone(),
            last_error: s.last_error,
            since: Some(s.since),
        }
    }

    /// Current connection.
    fn live(&self) -> Option<Arc<HubConn>> {
        self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

/// All links of the daemon.
#[derive(Default)]
pub struct HubLinks {
    /// Links by name.
    links: Mutex<BTreeMap<String, Arc<Link>>>,
    /// The approver key, only while the account that holds it is unlocked (dropped on lock).
    key: Mutex<Option<SigningKey>>,
    /// Serializes loading/creating/migrating the key.
    key_lock: tokio::sync::Mutex<()>,
    /// Task following vault events.
    watch: Mutex<Option<JoinHandle<()>>>,
    /// The stdio links to `sesa remote` hosts ([`crate::stdiolink`]).
    remote: Mutex<BTreeMap<String, Arc<RemoteLink>>>,
}

impl std::fmt::Debug for HubLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubLinks").finish_non_exhaustive()
    }
}

impl HubLinks {
    /// Locks the links despite poisoning.
    fn m(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<Link>>> {
        self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The `sesa remote` links; a poisoned lock is still used.
    fn rm(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<RemoteLink>>> {
        self.remote.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stores a remote link and returns the one it replaces.
    pub(crate) fn remote_insert(
        &self,
        name: &str,
        link: Arc<RemoteLink>,
    ) -> Option<Arc<RemoteLink>> {
        self.rm().insert(name.to_owned(), link)
    }

    /// Removes and returns the remote link of that name.
    pub(crate) fn remote_remove(&self, name: &str) -> Option<Arc<RemoteLink>> {
        self.rm().remove(name)
    }

    /// All remote links.
    pub(crate) fn remote_all(&self) -> Vec<Arc<RemoteLink>> {
        self.rm().values().cloned().collect()
    }

    /// Marks an item as reserved by the daemon.
    #[expect(clippy::unused_self, reason = "kept as a method of the links")]
    fn reserved_add(&self, id: uuid::Uuid, accounts: &crate::AccountManager) {
        accounts.reserved().add(id);
    }

    /// Whether the key is in memory.
    pub(crate) fn has_key(&self) -> bool {
        self.key.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
    }

    /// Drops the key.
    fn clear_key(&self) {
        *self.key.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// One link.
    fn get(&self, name: &str) -> Option<Arc<Link>> {
        self.m().get(name).cloned()
    }

    /// Stops every link (daemon shutdown).
    pub fn stop(&self) {
        self.clear_key();
        if let Some(t) = self.watch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            t.abort();
        }
        for (_, l) in std::mem::take(&mut *self.rm()) {
            l.stop();
        }
        for (_, l) in std::mem::take(&mut *self.m()) {
            if let Some(t) = l.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
            {
                t.abort();
            }
        }
    }
}

/// No control characters, at most `max`.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Host name claimed toward hubs.
fn local_hostname(inner: &Inner) -> String {
    let h: String = inner
        .hostname
        .clone()
        .unwrap_or_else(|| "desktop".to_owned())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(32)
        .collect();
    if core_hub::valid_name(&h) { h } else { "desktop".into() }
}

impl Inner {
    /// Path of the records file.
    fn hub_records_path(&self) -> PathBuf {
        self.state_dir.join(RECORDS_FILE)
    }

    /// Attach records; empty if unreadable.
    fn read_records(&self) -> Vec<Attach> {
        std::fs::read_to_string(self.hub_records_path())
            .ok()
            .and_then(|t| serde_json::from_str::<Records>(&t).ok())
            .map_or_default(|r| r.hubs)
    }

    /// Saves the records.
    fn write_records(&self, hubs: Vec<Attach>) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(&Records { hubs }).unwrap_or_default();
        write_private(&self.hub_records_path(), text.as_bytes())
    }

    /// Local socket of the ssh forward to hub `name`.
    pub(crate) fn hub_local_socket(&self, name: &str) -> PathBuf {
        self.daemon_socket
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("hubs")
            .join(format!("{name}.sock"))
    }

    /// Stored reference to the key item.
    fn key_ref(&self) -> Option<KeyRef> {
        std::fs::read_to_string(self.state_dir.join(REF_FILE))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
    }

    /// The approver key: from memory, else from the vault item while its account is unlocked.
    /// `create` makes a new key (and the item) when there is none; a legacy `hub-approver.key`
    /// file is imported into the vault and deleted (ADR 0028).
    #[expect(
        clippy::too_many_lines,
        reason = "load, create and migrate share one lock and one flow"
    )]
    pub(crate) async fn approver_key(&self, create: bool) -> Result<SigningKey, KeyErr> {
        let _g = self.hublinks.key_lock.lock().await;
        if let Some(k) =
            self.hublinks.key.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        {
            return Ok(k);
        }
        let rf = self.key_ref();
        let legacy = self.state_dir.join(KEY_FILE);
        if rf.is_none() && !create && !legacy.exists() {
            return Err(KeyErr::NoKey);
        }
        let acct = match &rf {
            Some(r) => sesa_core::ids::AccountId::new(r.account.clone()),
            None => self.accounts.default_account(&self.cfg()).map_err(KeyErr::Other)?,
        };
        let entry = self
            .accounts
            .get(&acct)
            .ok_or_else(|| KeyErr::Other(format!("account `{acct}` is not configured")))?;
        if entry.raw.status().await != BackendStatus::Unlocked {
            return Err(KeyErr::Locked(acct.to_string()));
        }
        let mut key = None;
        if let Some(r) = &rf {
            match entry
                .raw
                .read_fields(r.item_id, &[sesa_core::selector::FieldSelector::SshPrivateKey])
                .await
            {
                Ok(v) => {
                    let pem =
                        v.into_iter().next().map(|(_, s)| s).ok_or_else(|| {
                            KeyErr::Other("the approver key item has no key".into())
                        })?;
                    let seed = zeroize::Zeroizing::new(
                        seed_of(secrecy::ExposeSecret::expose_secret(&pem))
                            .map_err(KeyErr::Other)?,
                    );
                    key = Some(SigningKey::from_bytes(&seed));
                    self.hublinks.reserved_add(r.item_id, &self.accounts);
                }
                Err(sesa_backend::BackendError::NotFound) if create => {}
                Err(sesa_backend::BackendError::NotFound) => {
                    return Err(KeyErr::Other(
                        "the approver key item is gone from the vault; attach a hub again to create a new key (it must be enrolled again)".into(),
                    ));
                }
                Err(e) => return Err(KeyErr::Other(format!("cannot read the approver key: {e}"))),
            }
        }
        if key.is_none() {
            // Migration of the old file, else a fresh key.
            let (k, migrated) = match std::fs::read_to_string(&legacy) {
                Ok(t) => {
                    let b = zeroize::Zeroizing::new(
                        B64.decode(t.trim())
                            .map_err(|_| KeyErr::Other("hub-approver.key is not base64".into()))?,
                    );
                    let seed: zeroize::Zeroizing<[u8; 32]> =
                        zeroize::Zeroizing::new(b.as_slice().try_into().map_err(|_| {
                            KeyErr::Other("hub-approver.key has the wrong length".into())
                        })?);
                    (SigningKey::from_bytes(&seed), true)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Err(KeyErr::NoKey);
                    }
                    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
                    rand::rng().fill_bytes(&mut *seed);
                    (SigningKey::from_bytes(&seed), false)
                }
                Err(e) => return Err(KeyErr::Other(e.to_string())),
            };
            let item = item_for(&k, &self.desktop_id).map_err(KeyErr::Other)?;
            let id = entry.raw.create_item(item).await.map_err(|e| {
                KeyErr::Other(format!("cannot store the approver key in the vault: {e}"))
            })?;
            let public_key = public_line(&k, &format!("sesa-approver@{}", local_hostname(self)));
            let kr = KeyRef { account: acct.to_string(), item_id: id, public_key };
            write_private(
                &self.state_dir.join(REF_FILE),
                serde_json::to_string_pretty(&kr).unwrap_or_default().as_bytes(),
            )
            .map_err(|e| KeyErr::Other(e.to_string()))?;
            self.hublinks.reserved_add(id, &self.accounts);
            let mut ev = self.ev(if migrated {
                AuditKind::HubApproverKeyMigrated
            } else {
                AuditKind::HubApproverKeyStored
            });
            ev.detail = Some(format!("account={acct}"));
            if migrated {
                // The plain file is gone from here on.
                let _ = std::fs::remove_file(&legacy);
            }
            self.audit.record(ev);
            key = Some(k);
        }
        let k = key.ok_or(KeyErr::NoKey)?;
        *self.hublinks.key.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(k.clone());
        Ok(k)
    }

    /// Sends the link state to approvers.
    fn emit_hub_state(&self, link: &Link) {
        let _ = self.events.send(Event::HubState { target: link.info() });
    }

    /// Starts the links of the records at daemon start.
    pub(crate) fn hub_links_start(self: &Arc<Self>) {
        for rec in self.read_records() {
            self.hub_link_spawn(rec);
        }
        // The key follows the vault: dropped on lock, loaded (and a legacy file imported) on
        // unlock, and the links that waited for it retry.
        let me = self.clone();
        let mut rx = self.events.subscribe();
        let task = tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                let Event::LockStateChanged { account, status } = ev else {
                    continue;
                };
                let holds = me.key_ref().is_none_or(|r| r.account == account.to_string());
                if !holds {
                    continue;
                }
                if status == BackendStatus::Unlocked {
                    let wanted = me.key_ref().is_some() || me.state_dir.join(KEY_FILE).exists();
                    if wanted {
                        let _ = me.approver_key(false).await;
                    }
                    let links: Vec<_> = me.hublinks.m().values().cloned().collect();
                    for l in links {
                        l.retry.notify_one();
                    }
                } else {
                    me.hublinks.clear_key();
                }
            }
        });
        self.hublinks.watch.lock().unwrap_or_else(std::sync::PoisonError::into_inner).replace(task);
    }

    /// Starts the supervisor of a link.
    fn hub_link_spawn(self: &Arc<Self>, rec: Attach) {
        let stdio = self.stdio_links() && rec.ssh.is_some();
        if cfg!(windows) && !stdio {
            tracing::warn!(hub = %rec.name, "a forward managed by the user is not available on Windows");
            return;
        }
        let socket = self.hub_local_socket(&rec.name);
        let link = Arc::new(Link {
            pinned: Mutex::new(rec.hub_id.clone()),
            rec,
            socket,
            stdio,
            state: Mutex::new(LinkState::new()),
            conn: Mutex::new(None),
            retry: Notify::new(),
            task: Mutex::new(None),
        });
        let task = tokio::spawn(supervise(self.clone(), link.clone()));
        *link.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
        if let Some(old) = self.hublinks.m().insert(link.rec.name.clone(), link)
            && let Some(t) =
                old.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            t.abort();
        }
    }

    /// Whether links are carried over `sesa link-stdio` instead of an ssh forward.
    fn stdio_links(&self) -> bool {
        self.cfg().ssh_forward.link.effective() == LinkMode::Stdio
    }

    /// After a configuration reload: links whose carrier changed start again.
    pub(crate) fn hub_links_reconcile(self: &Arc<Self>) {
        let stdio = self.stdio_links();
        let changed: Vec<Attach> = self
            .hublinks
            .m()
            .values()
            .filter(|l| l.rec.ssh.is_some() && l.stdio != stdio)
            .map(|l| l.rec.clone())
            .collect();
        for rec in changed {
            self.hub_link_spawn(rec);
        }
    }

    // ---- requests ----

    /// Targets and the versions the hubs reported (`sesa doctor`).
    pub(crate) fn doctor_targets(&self) -> (Vec<HubTargetInfo>, Vec<(String, String)>) {
        let links = self.hublinks.m();
        let targets = links.values().map(|l| l.info()).collect();
        let versions = links
            .values()
            .filter_map(|l| {
                let v = l.st().hub_version.clone()?;
                Some((l.rec.name.clone(), v))
            })
            .collect();
        (targets, versions)
    }

    /// Lists attached hubs.
    pub(crate) fn hub_targets(&self) -> Response {
        // Public part only: known while the vault is locked, from the reference record.
        let public_key = self.key_ref().map(|r| r.public_key);
        let targets = self.hublinks.m().values().map(|l| l.info()).collect();
        Response::HubTargets { public_key, targets }
    }

    /// Attaches a hub.
    pub(crate) async fn hub_attach(
        self: &Arc<Self>,
        name: String,
        ssh: Option<String>,
        approver_name: Option<String>,
        remote_socket: Option<String>,
    ) -> Response {
        if cfg!(windows) && ssh.is_none() {
            return err(
                ErrorCode::Unsupported,
                "a forward managed by the user is not available on Windows: give an ssh destination",
            );
        }
        if !core_hub::valid_name(&name) {
            return bad("invalid hub name (1 to 32 letters, digits, `-`, `_`)");
        }
        if let Some(d) = &ssh
            && let Err(m) = core_hub::valid_destination(d)
        {
            return bad(format!("ssh destination: {m}"));
        }
        let approver_name = approver_name.unwrap_or_else(|| local_hostname(self));
        if !core_hub::valid_name(&approver_name) {
            return bad("invalid approver name (1 to 32 letters, digits, `-`, `_`)");
        }
        let remote_socket =
            remote_socket.unwrap_or_else(|| core_hub::DEFAULT_REMOTE_APPROVER_SOCKET.to_owned());
        if !remote_socket.starts_with('/')
            || remote_socket.len() > 200
            || remote_socket.chars().any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return bad("the hub's approver socket must be an absolute path without blanks or `:`");
        }
        let stdio = self.stdio_links() && ssh.is_some();
        if stdio && !crate::stdiolink::safe_remote_arg(&remote_socket) {
            return bad(
                "the hub's approver socket may only contain letters, digits and / . _ - + @ %",
            );
        }
        if !stdio && self.hub_local_socket(&name).as_os_str().len() > 100 {
            return bad("the local socket path would be too long for a Unix socket");
        }
        // The key lives in the vault: the vault must be unlocked to create or read it.
        let key = match self.approver_key(true).await {
            Ok(k) => k,
            Err(e @ KeyErr::Locked(_)) => return err(ErrorCode::Locked, e.text()),
            Err(e) => return err(ErrorCode::Internal, e.text()),
        };
        let _g = self.op_lock.lock().await;
        let mut recs = self.read_records();
        let hub_id =
            recs.iter().find(|r| r.name == name).and_then(|r| r.hub_id.clone()).filter(|_| {
                recs.iter()
                    .any(|r| r.name == name && r.remote_socket == remote_socket && r.ssh == ssh)
            });
        let rec = Attach { name: name.clone(), ssh, approver_name, remote_socket, hub_id };
        recs.retain(|r| r.name != name);
        recs.push(rec.clone());
        if let Err(e) = self.write_records(recs) {
            return internal(&e);
        }
        let mut ev = self.ev(AuditKind::HubAttached);
        ev.detail = Some(format!(
            "hub={name} ssh={} approver_name={}",
            rec.ssh.as_deref().unwrap_or("(manual forward)"),
            rec.approver_name
        ));
        self.audit.record(ev);
        self.hub_link_spawn(rec);
        let target = self.hublinks.get(&name).map(|l| l.info());
        match target {
            Some(target) => Response::HubAttached {
                target,
                public_key: public_line(&key, &format!("sesa-approver@{}", local_hostname(self))),
            },
            None => err(ErrorCode::Internal, "the hub link did not start"),
        }
    }

    /// Detaches a hub.
    pub(crate) async fn hub_detach(self: &Arc<Self>, name: String) -> Response {
        let _g = self.op_lock.lock().await;
        let mut recs = self.read_records();
        let before = recs.len();
        recs.retain(|r| r.name != name);
        if recs.len() == before {
            return err(ErrorCode::NotFound, format!("no attached hub `{name}`"));
        }
        if let Err(e) = self.write_records(recs) {
            return internal(&e);
        }
        if let Some(l) = self.hublinks.m().remove(&name)
            && let Some(t) = l.task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
        {
            t.abort();
        }
        let mut ev = self.ev(AuditKind::HubDetached);
        ev.detail = Some(format!("hub={name}"));
        self.audit.record(ev);
        Response::Ok
    }

    /// The pending requests of an attached hub (to name one in a verification dialog).
    pub(crate) async fn hub_pending(
        self: &Arc<Self>,
        hub: &str,
    ) -> Result<Vec<sesa_ipc::proto::PendingApproval>, Response> {
        let unavailable = || err(ErrorCode::Unavailable, format!("hub `{hub}` is not connected"));
        let hc = self.hublinks.get(hub).and_then(|l| l.live()).ok_or_else(unavailable)?;
        let mut stream = hc
            .call_stream(Request::ListPending)
            .await
            .map_err(|m| err(ErrorCode::Unavailable, m))?;
        match stream.next().await {
            Some(Response::Pending { requests }) => Ok(requests),
            _ => Err(unavailable()),
        }
    }

    /// `Request::Hub`: runs `request` on the hub with this desktop's key. Responses of a
    /// streaming request (`login_start`) are passed on as they arrive.
    pub(crate) async fn hub_proxy(
        self: &Arc<Self>,
        conn: &Arc<Conn>,
        id: u64,
        hub: String,
        request: Request,
    ) -> Response {
        if matches!(
            request,
            Request::Hub { .. }
                | Request::HubTargets
                | Request::HubAttach { .. }
                | Request::HubDetach { .. }
                | Request::RemoteLinkSet { .. }
                | Request::RemoteLinkRemove { .. }
                | Request::RemoteLinks
                | Request::Subscribe
                | Request::ApproverPresence
                | Request::ApproverUnlock { .. }
                | Request::ApproverLock
        ) {
            return bad(format!("`{}` cannot be sent to a hub", request.type_name()));
        }
        if !request.is_approver_only() {
            return bad("only approver requests can be sent to a hub");
        }
        let Some(link) = self.hublinks.get(&hub) else {
            return err(
                ErrorCode::NotFound,
                format!("no attached hub `{hub}` (`sesa hub targets`)"),
            );
        };
        // A hub that predates the request would drop the connection (older than 0.2.15) or
        // answer an error: do not send it, tell what to do.
        if let Some(need) = request_min_version(&request)
            && let Some(have) = link.st().hub_version.clone()
            && version_triple(&have).is_some_and(|h| h < need.1)
        {
            return err(
                ErrorCode::Unsupported,
                format!(
                    "the hub `{hub}` runs sesad {have}; `{}` needs {} or newer: update the hub",
                    request.type_name(),
                    need.0
                ),
            );
        }
        let Some(hc) = link.live() else {
            let s = link.st().clone();
            return err(
                ErrorCode::Unavailable,
                format!(
                    "hub `{hub}` is not connected ({}{})",
                    s.state,
                    s.last_error.map_or_default(|e| format!(": {e}"))
                ),
            );
        };
        let streaming = matches!(request, Request::LoginStart { .. });
        let mut stream = match hc.call_stream(request).await {
            Ok(s) => s,
            Err(m) => return err(ErrorCode::Unavailable, m),
        };
        loop {
            let Some(r) = stream.next().await else {
                return err(ErrorCode::Unavailable, "the hub closed the connection");
            };
            let last = !streaming
                || !matches!(
                    &r,
                    Response::LoginPrompt { kind, .. }
                        if !matches!(kind, LoginPromptKind::Done | LoginPromptKind::Failed { .. })
                );
            if last {
                return r;
            }
            let _ = conn.out.send(ServerMessage::Response(ResponseEnvelope { id, body: r }));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hub versions

/// `major.minor.patch` of a build version (`0.2.14`, `0.2.14-3-gabc`).
fn version_triple(v: &str) -> Option<(u32, u32, u32)> {
    let mut it = v.trim().trim_start_matches('v').splitn(3, '.');
    let num = |s: Option<&str>| {
        let s = s?;
        let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        s[..end].parse::<u32>().ok()
    };
    Some((num(it.next())?, num(it.next())?, num(it.next())?))
}

/// The first sesad version that knows `req` (the proxy does not send it to an older hub).
const fn request_min_version(req: &Request) -> Option<(&'static str, (u32, u32, u32))> {
    // Only approver requests get here (`hub_proxy` rejects agent requests such as ssh_exec
    // before this check), so those are the only ones listed.
    match req {
        Request::HostsList { .. }
        | Request::HostForget { .. }
        | Request::HostRekey { .. }
        | Request::HostProbeOpen { .. }
        | Request::HostProbeFacts { .. }
        | Request::HostProbeClose { .. } => Some(("0.2.14", (0, 2, 14))),
        Request::ReviewDeep { .. } => Some(("0.2.15", (0, 2, 15))),
        Request::Reconnect { .. } => Some(("0.4.1", (0, 4, 1))),
        _ => None,
    }
}

/// A link whose attached session ended within this time did not really work: keep backing off.
const MIN_HEALTHY_SESSION: Duration = Duration::from_secs(5);

/// Failure counter after a session: reset only when it was attached for a healthy while.
fn next_failures(failures: u32, ended_after_attach: bool, attached_for: Duration) -> u32 {
    if ended_after_attach && attached_for >= MIN_HEALTHY_SESSION {
        0
    } else {
        failures.saturating_add(1)
    }
}

// ---------------------------------------------------------------------------------------------
// Supervision of one link

/// The ssh program that keeps the forward up.
fn ssh_command(program: &OsString, alias: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(program);
    c.args([
        "-N",
        "-T",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "RequestTTY=no",
        // The supervised process IS the connection, never a client of a shared master: with
        // `ControlMaster auto` + `ControlPersist` (the managed block, for interactive
        // `ssh <alias>`) ssh would fork a master and the foreground process would exit with
        // status 0 right after the login; and when ANY master for the same ControlPath (`%C`
        // hashes the real host, so an interactive `ssh sesa-hub-x` or another block for the
        // same host counts) is running, ssh would only act as its mux client and exit 0 at once.
        // So no multiplexing at all: the link authenticates non-interactively (BatchMode).
        "-o",
        "ControlPath=none",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPersist=no",
        "--",
        alias,
    ]);
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).kill_on_drop(true);
    c
}

/// Name of the managed ssh host block of hub `name`.
#[must_use]
pub fn ssh_alias(name: &str) -> String {
    format!("sesa-hub-{name}")
}

/// Most bytes of ssh stderr kept per process, and most characters of the reported error.
const STDERR_KEEP: usize = 2048;
/// Longest reported error.
const ERROR_MAX: usize = 2000;

/// The last lines of an ssh error output (printable, at most [`ERROR_MAX`] characters, oldest
/// first, joined by ` | `). ssh does not print secrets; control characters are dropped.
fn tail_lines(text: &str) -> Option<String> {
    let mut lines: Vec<String> = text
        .lines()
        .rev()
        .map(|l| clean(l, 300).trim().to_owned())
        .filter(|l| !l.is_empty())
        .take(8)
        .collect();
    if lines.is_empty() {
        return None;
    }
    lines.reverse();
    Some(lines.join(" | ").chars().take(ERROR_MAX).collect())
}

/// Text of a failed ssh process: its exit status and the last stderr lines.
fn failure_text(status: Option<std::process::ExitStatus>, stderr: &str) -> String {
    let st = status.map_or_else(|| "unknown status".to_owned(), |s| s.to_string());
    match tail_lines(stderr) {
        Some(t) => format!("ssh exited ({st}): {t}"),
        None => format!("ssh exited ({st}) without output"),
    }
}

/// A clean exit of the supervised ssh without any output right after the start: usually a
/// mux client of a master, or a `Match exec`/`ProxyCommand` that ended, not a real connection.
pub(crate) fn quick_exit_text(
    status: Option<std::process::ExitStatus>,
    stderr: &str,
    lived: Duration,
) -> String {
    let base = failure_text(status, stderr);
    if status.is_some_and(|s| s.success()) && tail_lines(stderr).is_none() && lived < QUICK_EXIT {
        format!(
            "{base}: ssh ended immediately without an error (check `ssh -v sesa-hub-<name>`; the link needs non-interactive authentication: a key in an ssh-agent, no passphrase prompt, no 2FA)"
        )
    } else {
        base
    }
}

/// An ssh that ends cleanly within this time never held a connection.
const QUICK_EXIT: Duration = Duration::from_secs(5);

/// Keeps the last part of what an ssh process writes to stderr in `buf`.
pub(crate) fn collect_stderr(
    mut pipe: sesa_platform::stdio::ChildErr,
    buf: Arc<Mutex<String>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut b = [0u8; 1024];
        while let Ok(n) = pipe.read(&mut b).await {
            if n == 0 {
                break;
            }
            let mut g = buf.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.push_str(&String::from_utf8_lossy(&b[..n]));
            if g.len() > 2 * STDERR_KEEP {
                let cut = g.len() - STDERR_KEEP;
                let at = (cut..g.len()).find(|i| g.is_char_boundary(*i)).unwrap_or(g.len());
                g.drain(..at);
            }
        }
    })
}

/// Hint for a forward whose hub socket does not exist: ssh only reports it per connection.
fn forward_hint(stderr: &str) -> Option<&'static str> {
    (stderr.contains("open failed") || stderr.contains("connect failed"))
        .then_some("the hub's approver socket was refused or is missing (check `--socket-path` of `sesa hub attach`: headless hub /run/sesa-approvers/approver.sock, desktop hub $XDG_RUNTIME_DIR/sesa/approver.sock)")
}

/// Rounds (each up to 10 s of waiting) without an answer from the forward socket after which a
/// running ssh is replaced.
const DEAF_ROUNDS: u32 = 2;

/// Whether the ssh of a link is to be replaced: it runs, but its forward socket did not accept a
/// connection for [`DEAF_ROUNDS`] rounds in a row (e.g. the socket file was replaced under it).
const fn forward_is_deaf(ssh_running: bool, unanswered: u32) -> bool {
    ssh_running && unanswered >= DEAF_ROUNDS
}

/// `msg` with the [`forward_hint`] of `stderr`, once: a retry can hand in a message that already
/// carries it.
fn with_forward_hint(msg: String, stderr: &str) -> String {
    match forward_hint(stderr) {
        Some(h) if !msg.contains(h) => format!("{msg} ({h})"),
        _ => msg,
    }
}

/// The supervised ssh process and what it printed.
struct SshProc {
    /// ssh process.
    child: tokio::process::Child,
    /// Stderr tail.
    err: Arc<Mutex<String>>,
    /// Task reading stderr.
    reader: Option<JoinHandle<()>>,
    /// Start time.
    started: std::time::Instant,
}

impl SshProc {
    /// The process ended (or is killed here): its status and complete stderr tail.
    async fn reap(mut self) -> String {
        let status = if let Ok(Some(s)) = self.child.try_wait() {
            Some(s)
        } else {
            let _ = self.child.kill().await;
            self.child.wait().await.ok()
        };
        if let Some(r) = self.reader.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), r).await;
        }
        let text = self.err.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        quick_exit_text(status, &text, self.started.elapsed())
    }
}

impl Inner {
    /// The ssh of a link ended: remember why (state, CLI, GUI) and audit it.
    fn link_failed(&self, link: &Link, msg: &str) {
        link.st().last_error = Some(msg.to_owned());
        let mut ev = self.ev(AuditKind::HubLinkFailed);
        ev.detail = Some(format!("hub={} error={msg}", link.rec.name));
        self.audit.record(ev);
    }
}

/// Keeps one hub link connected until its task is aborted, waiting longer after each failure.
async fn supervise(inner: Arc<Inner>, link: Arc<Link>) {
    if link.stdio {
        return supervise_stdio(inner, link).await;
    }
    let mut ssh: Option<SshProc> = None;
    let mut failures = 0u32;
    // Rounds in a row in which the forward socket of the running ssh did not answer.
    let mut unanswered = 0u32;
    let t = inner.hub.tunables.clone();
    if let Some(dir) = link.socket.parent() {
        let _ = std::fs::create_dir_all(dir);
        let _ = sesa_platform::fs::set_private(dir);
    }
    loop {
        // Keep the forward up (when sesa manages it).
        if link.rec.ssh.is_some() {
            let running = match ssh.as_mut() {
                Some(p) => p.child.try_wait().ok().flatten().is_none(),
                None => false,
            };
            if !running {
                if let Some(p) = ssh.take() {
                    let msg = p.reap().await;
                    inner.link_failed(&link, &msg);
                }
                unanswered = 0;
                let _ = std::fs::remove_file(&link.socket);
                let mut cmd = ssh_command(&t.ssh_program, &ssh_alias(&link.rec.name));
                // stderr is piped (Windows: overlapped, as ssh needs it)
                let errors = Streams { stdin: false, stdout: false, stderr: true };
                let spawned = match stdio::prepare(&mut cmd, errors, true).await {
                    Ok(prepared) => {
                        sesa_platform::process::spawning(|| cmd.spawn()).map(|mut child| {
                            let pipes = prepared.attach(&mut cmd, &mut child);
                            (child, pipes.stderr)
                        })
                    }
                    Err(e) => Err(e),
                };
                match spawned {
                    Ok((child, stderr)) => {
                        let err = Arc::new(Mutex::new(String::new()));
                        let reader = stderr.map(|e| collect_stderr(e, err.clone()));
                        ssh = Some(SshProc {
                            child,
                            err,
                            reader,
                            started: std::time::Instant::now(),
                        });
                    }
                    Err(e) => {
                        inner.link_failed(&link, &format!("cannot start ssh: {e}"));
                    }
                }
            }
        }
        // Wait for the forward socket (ssh creates it when the connection is up).
        let mut stream = None;
        for _ in 0..40 {
            if let Ok(s) = LocalStream::connect(&link.socket).await {
                stream = Some(s);
                break;
            }
            if let Some(p) = ssh.as_mut()
                && p.child.try_wait().ok().flatten().is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // Only a socket file that exists and does not answer counts: while ssh still connects
        // (slow network, a passphrase or an approval) the file is not there yet.
        let deaf_round = stream.is_none() && link.socket.exists();
        unanswered = if deaf_round { unanswered + 1 } else { 0 };
        restart_if_deaf(&inner, &link, &mut ssh, unanswered).await;
        let session_started = std::time::Instant::now();
        let outcome = if let Some(s) = stream {
            session(&inner, &link, s).await
        } else {
            // ssh ended before the forward came up: report its status and last lines.
            if let Some(p) = ssh.take_if(|p| p.child.try_wait().ok().flatten().is_some()) {
                let msg = p.reap().await;
                inner.link_failed(&link, &msg);
            }
            Err(("ssh_down", {
                link.st()
                    .last_error
                    .clone()
                    .unwrap_or_else(|| format!("no connection to {}", link.socket.display()))
            }))
        };
        let printed = ssh
            .as_ref()
            .map(|p| p.err.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone());
        let delay = after_session(
            &inner,
            &link,
            outcome,
            printed.as_deref(),
            session_started.elapsed(),
            &mut failures,
        );
        wait_retry(&link, delay, &mut failures).await;
    }
}

/// Ends the ssh of a link whose forward is deaf ([`forward_is_deaf`]); the next round removes the
/// socket and starts a fresh one. Links without an ssh of ours are left alone.
async fn restart_if_deaf(inner: &Inner, link: &Link, ssh: &mut Option<SshProc>, unanswered: u32) {
    let running = ssh.as_mut().is_some_and(|p| p.child.try_wait().ok().flatten().is_none());
    if forward_is_deaf(running, unanswered)
        && let Some(p) = ssh.take()
    {
        p.reap().await;
        inner.link_failed(link, "the forward socket stopped answering; ssh restarted");
    }
}

/// Records how a session ended and returns how long to wait before the next one.
fn after_session(
    inner: &Arc<Inner>,
    link: &Arc<Link>,
    outcome: Result<(), (&'static str, String)>,
    ssh_printed: Option<&str>,
    lasted: Duration,
    failures: &mut u32,
) -> Duration {
    let t = &inner.hub.tunables;
    *link.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let ended_after_attach = match outcome {
        Ok(()) => {
            // Attached for a while and the connection ended.
            let mut s = link.st();
            s.state = "ssh_down";
            s.since = Utc::now();
            s.locked = None;
            true
        }
        Err((state, mut msg)) => {
            if let Some(printed) = ssh_printed {
                msg = with_forward_hint(msg, printed);
            }
            let mut s = link.st();
            s.state = state;
            s.since = Utc::now();
            s.last_error = Some(msg);
            s.locked = None;
            false
        }
    };
    inner.emit_hub_state(link);
    *failures = next_failures(*failures, ended_after_attach, lasted);
    let state = link.st().state;
    let mut delay = core_hub::backoff_delay((*failures).min(10), t.backoff_min, t.backoff_max, 0.0)
        .min(RETRY_MAX);
    if state == "not_enrolled" || state == "refused" {
        delay = delay.max(Duration::from_secs(5)).min(RETRY_MAX);
        delay = delay.min(t.backoff_max.max(Duration::from_millis(200)));
    }
    delay
}

/// Waits for the delay; an explicit retry ends the wait and resets the failure count.
async fn wait_retry(link: &Link, delay: Duration, failures: &mut u32) {
    tokio::select! {
        () = tokio::time::sleep(delay) => {}
        () = link.retry.notified() => { *failures = 0; }
    }
}

/// The supervision of a link over `sesa link-stdio`: one ssh process, one channel per session.
async fn supervise_stdio(inner: Arc<Inner>, link: Arc<Link>) {
    let t = inner.hub.tunables.clone();
    let remote = vec![
        "sesa".to_owned(),
        "link-stdio".to_owned(),
        "--mode".to_owned(),
        "connect".to_owned(),
        link.rec.remote_socket.clone(),
    ];
    let mut ssh: Option<StdioSsh> = None;
    let mut failures = 0u32;
    loop {
        if ssh.as_ref().is_some_and(|p| !p.link.is_alive())
            && let Some(p) = ssh.take()
        {
            let msg = p.reap().await;
            inner.link_failed(&link, &msg);
        }
        let mut problem = None;
        if ssh.is_none() {
            let alias = ssh_alias(&link.rec.name);
            match crate::stdiolink::start(
                &t.ssh_program,
                None,
                &alias,
                &remote,
                LinkRole::Connect,
                |_| None,
            )
            .await
            {
                Ok(p) => ssh = Some(p),
                Err(e) => {
                    inner.link_failed(&link, &e.message);
                    problem = Some(e.message);
                }
            }
        }
        let session_started = std::time::Instant::now();
        let outcome = match &ssh {
            Some(p) => match sesa_ipc::transport::pair().await {
                Ok((near, far)) => {
                    if p.link.open(far).await {
                        session(&inner, &link, near).await
                    } else {
                        Err(("ssh_down", "the link to the hub is gone".to_owned()))
                    }
                }
                Err(e) => Err(("ssh_down", format!("cannot open a local stream: {e}"))),
            },
            None => Err(("ssh_down", problem.unwrap_or_default())),
        };
        // the reason `sesa link-stdio` printed may arrive just after its channel closed
        if outcome.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let printed = ssh.as_ref().map(StdioSsh::stderr);
        let delay = after_session(
            &inner,
            &link,
            outcome,
            printed.as_deref(),
            session_started.elapsed(),
            &mut failures,
        );
        wait_retry(&link, delay, &mut failures).await;
    }
}

/// One authenticated connection until it ends. `Err((state, message))`: it never got attached.
#[expect(clippy::too_many_lines, reason = "one connection from handshake to end, in order")]
#[expect(clippy::assigning_clones, reason = "a plain assignment is clearer, once per connection")]
async fn session(
    inner: &Arc<Inner>,
    link: &Arc<Link>,
    stream: LocalStream,
) -> Result<(), (&'static str, String)> {
    let key = inner.approver_key(false).await.map_err(|e| match e {
        KeyErr::Locked(_) => ("vault_locked", e.text()),
        e => ("refused", e.text()),
    })?;
    let (mut rd, mut wr) = stream.into_split();
    let hello = ClientHello {
        features: sesa_ipc::proto::client_features(),
        version: PROTOCOL_VERSION,
        client: ClientKind::Cli,
        auth: ClientAuth::RemoteApprover {
            name: link.rec.approver_name.clone(),
            desktop_id: inner.desktop_id.clone(),
        },
        hints: None,
    };
    #[expect(
        clippy::items_after_statements,
        reason = "the helper is only used by the lines below it"
    )]
    fn io(e: impl std::fmt::Display) -> (&'static str, String) {
        ("ssh_down", format!("connection to the hub failed: {e}"))
    }
    write_frame(&mut wr, &hello).await.map_err(io)?;
    let reply: HelloReply = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut rd))
        .await
        .map_err(|_| ("ssh_down", "the hub did not answer".to_owned()))?
        .map_err(io)?;
    let reply = match reply {
        HelloReply::Challenge { challenge, hub_id } => {
            let hub_id =
                hub_id.ok_or(("refused", "the hub sent no id (not a sesa hub?)".to_owned()))?;
            let pinned =
                link.pinned.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            if let Some(p) = &pinned
                && *p != hub_id
            {
                return Err((
                    "refused",
                    "the hub's id changed since the first connection (another hub behind this forward?); detach and attach again if that is intended".into(),
                ));
            }
            let raw =
                B64.decode(&challenge).map_err(|_| ("refused", "bad challenge".to_owned()))?;
            let sig = key.sign(&approver_message(
                &raw,
                &hub_id,
                &inner.desktop_id,
                &link.rec.approver_name,
            ));
            write_frame(&mut wr, &ClientProof { signature: B64.encode(sig.to_bytes()) })
                .await
                .map_err(io)?;
            let r: HelloReply = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut rd))
                .await
                .map_err(|_| ("ssh_down", "the hub did not answer".to_owned()))?
                .map_err(io)?;
            if matches!(r, HelloReply::Accepted(_)) {
                link.st().hub_id = Some(hub_id.clone());
                if pinned.is_none() {
                    *link.pinned.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(hub_id.clone());
                    inner.pin_hub_id(&link.rec.name, &hub_id);
                }
            }
            r
        }
        other => other,
    };
    match reply {
        HelloReply::Accepted(sh) => {
            link.st().hub_version = sh.daemon_version.clone();
        }
        HelloReply::Rejected { code: ErrorCode::Unauthorized, .. } => {
            return Err((
                "not_enrolled",
                format!(
                    "the hub does not know this key as `{}` (enroll it with `sesa hub approver add` on the hub)",
                    link.rec.approver_name
                ),
            ));
        }
        HelloReply::Rejected { message, .. } => return Err(("refused", clean(&message, 200))),
        HelloReply::Challenge { .. } => {
            return Err(("refused", "unexpected second challenge".into()));
        }
    }
    let hc = Arc::new(HubConn {
        wr: tokio::sync::Mutex::new(wr),
        next: AtomicU64::new(1),
        pending: Mutex::new(BTreeMap::new()),
        closed: AtomicBool::new(false),
    });
    // Reader: responses to the waiting calls, events to the local subscribers.
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let reader = {
        let (hc, inner, link) = (hc.clone(), inner.clone(), link.clone());
        tokio::spawn(async move {
            while let Ok(m) = read_frame::<_, ServerMessage>(&mut rd).await {
                match m {
                    ServerMessage::Response(r) => {
                        let mut p =
                            hc.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(tx) = p.get(&r.id)
                            && tx.send(r.body).is_err()
                        {
                            p.remove(&r.id);
                        }
                    }
                    ServerMessage::Event(e) => {
                        let refresh = matches!(
                            e,
                            Event::NewApprovalRequest { .. }
                                | Event::ApprovalResolved { .. }
                                | Event::LockStateChanged { .. }
                        );
                        let _ = inner
                            .events
                            .send(Event::Hub { hub: link.rec.name.clone(), event: Box::new(e) });
                        if refresh {
                            let (hc, inner, link) = (hc.clone(), inner.clone(), link.clone());
                            tokio::spawn(async move { refresh_state(&inner, &link, &hc).await });
                        }
                    }
                }
            }
            hc.closed.store(true, Ordering::SeqCst);
            hc.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
            let _ = done_tx.send(());
        })
    };
    *link.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hc.clone());
    // Subscribe first, then read the state: no event is lost in between. The link counts as
    // attached once its facts (lock state, pending approvals, unlock right) are known.
    let _ = hc.call(Request::Subscribe).await;
    {
        let mut s = link.st();
        s.last_error = None;
    }
    refresh_state(inner, link, &hc).await;
    {
        let mut s = link.st();
        s.state = "attached";
        s.since = Utc::now();
    }
    inner.emit_hub_state(link);
    let _ = (&mut done_rx).await;
    reader.abort();
    Ok(())
}

/// Re-reads the lock state, the number of pending approvals and the unlock right.
async fn refresh_state(inner: &Arc<Inner>, link: &Arc<Link>, hc: &Arc<HubConn>) {
    let status = hc.call(Request::Status).await;
    let pending = hc.call(Request::ListPending).await;
    let report = hc.call(Request::StatusReport { window: None }).await;
    {
        let mut s = link.st();
        if let Ok(Response::Status { accounts }) = &status {
            s.locked = Some(
                !accounts.is_empty()
                    && accounts.iter().all(|a| a.status != BackendStatus::Unlocked),
            );
        }
        if let Ok(Response::Pending { requests }) = &pending {
            s.pending = u32::try_from(requests.len()).unwrap_or(u32::MAX);
        }
        if let Ok(Response::StatusReport { report: r }) = &report
            && let Some(h) = &r.hub
        {
            s.can_unlock = h
                .approvers
                .iter()
                .find(|a| a.name == link.rec.approver_name)
                .is_some_and(|a| a.can_unlock);
        }
    }
    inner.emit_hub_state(link);
}

impl Inner {
    /// Remembers the id of the hub behind the forward (first successful handshake).
    fn pin_hub_id(&self, name: &str, hub_id: &str) {
        let mut recs = self.read_records();
        if let Some(r) = recs.iter_mut().find(|r| r.name == name)
            && r.hub_id.is_none()
        {
            r.hub_id = Some(hub_id.to_owned());
            let _ = self.write_records(recs);
        }
    }

    /// Wakes the link of `name` (retry now); used after `hub_attach` and by tests.
    pub fn hub_retry(&self, name: &str) {
        if let Some(l) = self.hublinks.get(name) {
            l.retry.notify_one();
        }
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;

    #[test]
    fn the_supervised_ssh_never_uses_a_mux_master() {
        let c = ssh_command(&OsString::from("ssh"), "sesa-hub-x");
        let args: Vec<String> =
            c.as_std().get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.windows(2).any(|w| w == ["-o", "ControlPath=none"]));
        assert!(args.windows(2).any(|w| w == ["-o", "ControlMaster=no"]));
    }

    // Unix only: builds exit statuses from raw wait status words.
    #[cfg(unix)]
    #[test]
    fn a_silent_immediate_clean_exit_gets_an_explanation() {
        use std::os::unix::process::ExitStatusExt;
        let ok = std::process::ExitStatus::from_raw(0);
        let t = quick_exit_text(Some(ok), "", Duration::from_millis(100));
        assert!(t.contains("ended immediately without an error"), "{t}");
        // with output, a failure status or a long run the plain text stays
        assert!(!quick_exit_text(Some(ok), "boom\n", Duration::ZERO).contains("immediately"));
        let bad = std::process::ExitStatus::from_raw(255 << 8);
        assert!(!quick_exit_text(Some(bad), "", Duration::ZERO).contains("immediately"));
        assert!(!quick_exit_text(Some(ok), "", Duration::from_secs(60)).contains("immediately"));
    }

    #[test]
    fn versions_compare_and_gate_requests() {
        assert_eq!(version_triple("0.2.12"), Some((0, 2, 12)));
        assert_eq!(version_triple("v0.2.14-3-gabc"), Some((0, 2, 14)));
        assert_eq!(version_triple("garbage"), None);
        let (name, min) = request_min_version(&Request::HostsList { query: None }).unwrap();
        assert_eq!(name, "0.2.14");
        assert!(version_triple("0.2.12").unwrap() < min);
        assert!(version_triple("0.2.14").unwrap() >= min);
        assert!(version_triple("0.10.0").unwrap() >= min);
        assert!(request_min_version(&Request::Status).is_none());
        let (name, min) = request_min_version(&Request::ReviewDeep {
            request_id: sesa_core::ids::RequestId::default(),
        })
        .unwrap();
        assert_eq!(name, "0.2.15");
        assert!(version_triple("0.2.14").unwrap() < min);
    }

    #[test]
    fn a_session_that_ends_quickly_keeps_backing_off() {
        let s = Duration::from_secs;
        assert_eq!(next_failures(3, true, s(1)), 4);
        assert_eq!(next_failures(3, true, s(60)), 0);
        assert_eq!(next_failures(3, false, s(60)), 4);
    }

    #[test]
    fn a_refused_forward_points_to_the_socket_path() {
        let h = forward_hint("channel 2: open failed: connect failed: No such file or directory");
        assert!(h.unwrap().contains("--socket-path"));
        assert!(forward_hint("something else").is_none());
    }

    #[test]
    fn a_running_ssh_with_a_deaf_forward_is_restarted() {
        assert!(!forward_is_deaf(true, 0));
        assert!(!forward_is_deaf(true, DEAF_ROUNDS - 1));
        assert!(forward_is_deaf(true, DEAF_ROUNDS));
        // an ssh that ended is handled by the loop itself
        assert!(!forward_is_deaf(false, DEAF_ROUNDS + 3));
    }

    #[test]
    fn the_forward_hint_is_added_once() {
        let printed = "channel 2: open failed: connect failed: No such file or directory";
        let mut msg = "connection to the hub failed: reset".to_owned();
        for _ in 0..3 {
            msg = with_forward_hint(msg, printed);
        }
        assert_eq!(msg.matches("approver socket was refused").count(), 1);
        assert_eq!(with_forward_hint("x".into(), "other"), "x");
    }

    #[test]
    fn approver_key_known_answers() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs";
        assert_eq!(public_line(&key, ""), public);
        let hex = |b: &[u8]| {
            b.iter().fold(String::new(), |mut s, b| {
                let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
                s
            })
        };
        assert_eq!(
            hex(&key.sign(&approver_message(b"chal", "hub", "desk", "anna")).to_bytes()),
            "ba0c1c60e0207962b85913eb25becab7dfb6c259443a1f3fea35d2587109cfb6ab12bec541bdbf3c18276aacd15f4ca6eb03f8aca2e99695174026823f7e5d0c"
        );
        let item = item_for(&key, "desk").unwrap();
        assert_eq!(item.username.as_deref(), Some(public));
        assert_eq!(
            item.notes.as_deref(),
            Some("SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE")
        );
        let pem = secrecy::ExposeSecret::expose_secret(&item.secret_value);
        assert_eq!(seed_of(pem).unwrap(), [7; 32]);
    }
}

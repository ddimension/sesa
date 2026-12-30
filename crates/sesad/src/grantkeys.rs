//! Grant signing keys in the vault, the migration of the old grant mirror and key rotation
//! (ADR 0039).
//!
//! The signing key of an account lives in a secure note `sesa grant signing key` in the personal
//! vault of that account (folder `sesa`). Hidden custom fields hold one key per slot, each as
//! `<key id>:<base64 key>` so that id and key can never get out of step:
//!
//! | field                | meaning                                                          |
//! |----------------------|------------------------------------------------------------------|
//! | `grant_key`          | the current key                                                  |
//! | `grant_next_key`     | a key of an unfinished rotation (empty otherwise)                |
//! | `grant_prev_key`     | the key before the last rotation, so that other machines of the  |
//! |                      | same user can follow (dropped by the next rotation)              |
//! | `grant_store_<desk>` | text: migration state of the machine `<desk>` (`signed:` / `done:`) |
//! | `grant_revoked_1..N` | minimum generations, compact `<id hex>:<rev b36>:<prune day b36>`, comma separated, at most 2500 characters per field, N <= 20 (an older single `grant_revoked` field is still read) |
//!
//! Only one item is trusted: a personal secure note with the exact name in the folder `sesa`,
//! the oldest by creation date if there are several. Any other item that carries the reserved
//! name is ignored and reported as "unexpected signing key item".
//!
//! The daemon loads the keys into the store when an account is unlocked and drops them when it
//! is locked. The item is reserved (hidden from agents, see `reserved.rs`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use secrecy::{ExposeSecret, SecretString};
use sesa_backend::{BackendError, BackendStatus, CreateItem, ItemKind, UpdateItem, VaultBackend};
use sesa_core::grant_field::{
    FieldClass, MirrorCheck, check_mirror, classify_field, parse_field_suffix,
};
use sesa_core::ids::AccountId;
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{AuditKind, Grant, GrantStatus};
use sesa_core::secret::{
    APPROVER_ITEM_PREFIX, CustomFieldKind, CustomFieldSpec, GRANT_KEY_ITEM_NAME, NewItemKind,
    is_reserved_item_name,
};
use sesa_core::selector::FieldSelector;
use sesa_ipc::proto::{GrantStoreReport, GrantsRekeyed, RekeyedAccount};
use uuid::Uuid;

use crate::Inner;
use crate::grantsig::{AccountKeys, Invalid, KEY_LEN, SigningKey};

/// Name of the key item (reserved for the daemon).
pub const KEY_ITEM_NAME: &str = GRANT_KEY_ITEM_NAME;
/// Folder of the key item.
pub const KEY_FOLDER: &str = "sesa";
/// Custom field of the current key.
const F_KEY: &str = "grant_key";
/// Custom field of a pending rotation key.
const F_NEXT: &str = "grant_next_key";
/// Custom field of the previous key.
const F_PREV: &str = "grant_prev_key";
/// The older single-field form of the revocation list (still read, removed at the next write).
const F_REVOKED: &str = "grant_revoked";
/// Chunk fields `grant_revoked_1` ... `grant_revoked_N` of the revocation list.
const F_REVOKED_CHUNK: &str = "grant_revoked_";
/// Plain text per chunk (the encrypted value must stay below the vault's 5000 character limit).
const CHUNK_CHARS: usize = 2500;
/// At most this many chunk fields.
const MAX_CHUNKS: usize = 20;
/// At most this many cleanup attempts in total (the first one writes the backup).
const MAX_CLEANUP_ATTEMPTS: u32 = 3;
/// The vault marker is retried at later unlocks this many times, then given up.
const MAX_MARKER_TRIES: u32 = 5;
/// Entries of the revocation list. Expired entries are pruned first; beyond the cap the entries
/// closest to their end are dropped and `grant_revoked_overflow` is audited.
const MAX_REVOKED_ENTRIES: usize = 1000;
/// How long the entry of an unlimited grant stays on the revocation list.
const REVOKED_KEEP_UNLIMITED_DAYS: i64 = 365;
/// First pause after a failed vault write (flush of the revocation list, key setup); doubled
/// after each further failure up to `BACKOFF_MAX`.
const BACKOFF_BASE: Duration = Duration::from_secs(30);
/// Longest pause between retries.
const BACKOFF_MAX: Duration = Duration::from_secs(3600);
/// Notes field of the key item.
const NOTE_TEXT: &str = "Managed by sesa (ADR 0039). The hidden fields hold the key that signs the grants of this account in the local sesa database. Do not edit or delete: grants signed with a lost key stop working and have to be approved again.";
/// Pause between two vault items during the migration cleanup.
const CLEANUP_THROTTLE: Duration = Duration::from_millis(250);

/// Pause before the next attempt after `failures` consecutive failures: 30 s, 1 min, 2 min, ...,
/// at most one hour.
fn backoff(failures: u32) -> Duration {
    let n = failures.saturating_sub(1).min(7);
    (BACKOFF_BASE * 2u32.pow(n)).min(BACKOFF_MAX)
}

/// Local meta key: migration done.
fn migrated_flag(account: &AccountId) -> String {
    format!("grant_store_v2:{account}")
}

/// Local meta key: items already cleaned.
fn cleaned_key(account: &AccountId) -> String {
    format!("grant_store_v2_cleaned:{account}")
}

/// Vault field with this machine's migration state.
fn marker_field(desktop: &str) -> String {
    format!("grant_store_{desktop}")
}

/// Local meta key: marker still to be written.
fn pending_marker_key(account: &AccountId) -> String {
    format!("grant_store_v2_marker_pending:{account}")
}

/// Local meta key: failed marker writes.
fn marker_tries_key(account: &AccountId) -> String {
    format!("grant_store_v2_marker_tries:{account}")
}

/// Local meta key: cleanup still wanted.
fn cleanup_wanted_key(account: &AccountId) -> String {
    format!("grant_store_v2_cleanup_wanted:{account}")
}

/// Local meta key: cleanup attempts.
fn cleanup_tries_key(account: &AccountId) -> String {
    format!("grant_store_v2_cleanup_tries:{account}")
}

/// Local meta key: grants backup written.
fn backup_done_key(account: &AccountId) -> String {
    format!("grant_store_v2_backup:{account}")
}

/// Local meta key: revocation entries not yet in the vault.
fn revoked_pending_key(account: &AccountId) -> String {
    format!("grant_revoked_pending:{account}")
}

/// Formats a key as `<key id>:<base64>`.
fn encode_slot(k: &SigningKey) -> Zeroizing<String> {
    let b = Zeroizing::new(B64.encode(k.bytes()));
    Zeroizing::new(format!("{}:{}", k.id, b.as_str()))
}

/// Parses a slot; `None` unless the key has [`KEY_LEN`] bytes.
fn decode_slot(s: &str) -> Option<SigningKey> {
    let (id, b) = s.trim().split_once(':')?;
    let bytes = Zeroizing::new(B64.decode(b).ok()?);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if bytes.len() != KEY_LEN {
        return None;
    }
    key.copy_from_slice(&bytes);
    (id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit())).then(|| SigningKey::new(id, *key))
}

/// What the daemon knows about the key state of an account.
#[derive(Debug, Clone)]
pub enum KeyState {
    /// Keys are installed.
    Ready {
        /// Id of the current key.
        key_id: String,
        /// The mirror migration is finished.
        migrated: bool,
    },
    /// No usable key, with the reason.
    Unavailable(String),
}

/// Per-account state of the grant keys; holds no key material.
#[derive(Debug, Default)]
pub struct GrantKeys {
    /// State and when it was set.
    state: Mutex<HashMap<AccountId, (KeyState, Instant)>>,
    /// Serialize key setup and vault writes per account.
    locks: Mutex<HashMap<AccountId, Arc<tokio::sync::Mutex<()>>>>,
    /// Id of the trusted key item per account (events about it reload the keys).
    items: Mutex<HashMap<AccountId, Vec<Uuid>>>,
    /// Number of other items with the reserved name per account (ignored, reported).
    unexpected: Mutex<HashMap<AccountId, u32>>,
    /// Accounts whose migration cleanup runs in a background task right now.
    cleanup_running: Mutex<HashSet<AccountId>>,
    /// Consecutive failed key setups per account (exponential backoff of the sweeper).
    failures: Mutex<HashMap<AccountId, u32>>,
    /// Accounts whose key setup failed for a permanent reason (`Forbidden`/`Unsupported` on
    /// creating the folder or item): no retry until the next unlock.
    no_retry: Mutex<HashSet<AccountId>>,
    /// Consecutive failed flushes of the revocation list and the earliest next attempt.
    flush_backoff: Mutex<HashMap<AccountId, (u32, Instant)>>,
    /// Serializes changes of the local pending list (queueing and removing flushed entries).
    pending_lock: Mutex<()>,
    /// Wakes the flush task after a revocation or narrowing was queued.
    pub(crate) flush_wake: tokio::sync::Notify,
}

impl GrantKeys {
    /// The lock of one account.
    fn lock_of(&self, a: &AccountId) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(a.clone())
            .or_default()
            .clone()
    }

    /// Records the state with the current time.
    fn set(&self, a: &AccountId, s: KeyState) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(a.clone(), (s, Instant::now()));
    }

    /// State of an account.
    pub fn get(&self, a: &AccountId) -> Option<KeyState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .map(|(s, _)| s.clone())
    }

    /// Drops the key state, item ids and setup failures of an account.
    fn forget(&self, a: &AccountId) {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
        self.items.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
        self.unexpected.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
        self.failures.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
        self.no_retry.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
    }

    /// True if `id` is the key item of `a`.
    pub fn is_key_item(&self, a: &AccountId, id: Uuid) -> bool {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .is_some_and(|v| v.contains(&id))
    }

    /// Id of the trusted key item.
    fn key_item_of(&self, a: &AccountId) -> Option<Uuid> {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .and_then(|v| v.first().copied())
    }

    /// Number of ignored items with the reserved name.
    fn unexpected_of(&self, a: &AccountId) -> u32 {
        self.unexpected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .copied()
            .unwrap_or(0)
    }

    /// A sweep retries a failed key setup after an exponential pause (30 s, 1 min, ... 1 h);
    /// a permanent failure (no right to create the item) waits for the next unlock.
    fn retry_due(&self, a: &AccountId) -> bool {
        if self.no_retry.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(a) {
            return false;
        }
        let failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .copied()
            .unwrap_or(1);
        match self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(a) {
            None => true,
            Some((KeyState::Unavailable(_), at)) => at.elapsed() >= backoff(failures),
            Some(_) => false,
        }
    }

    /// Whether the backoff allows another flush.
    fn flush_due(&self, a: &AccountId) -> bool {
        self.flush_backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(a)
            .is_none_or(|(_, at)| Instant::now() >= *at)
    }

    /// Registers a failed flush; returns the number of consecutive failures.
    fn flush_failed(&self, a: &AccountId) -> u32 {
        let mut m = self.flush_backoff.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = m.get(a).map_or(0, |(n, _)| *n) + 1;
        m.insert(a.clone(), (n, Instant::now() + backoff(n)));
        n
    }

    /// Resets the flush backoff.
    fn flush_ok(&self, a: &AccountId) {
        self.flush_backoff.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(a);
    }

    /// True while a cleanup task of any account runs.
    pub fn cleanup_active(&self) -> bool {
        !self.cleanup_running.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
    }
}

/// One key item as read from the vault.
#[derive(Debug, Clone)]
struct KeyItem {
    /// Vault item id.
    id: Uuid,
    /// Current key.
    current: Option<SigningKey>,
    /// Key of an unfinished rotation.
    next: Option<SigningKey>,
    /// Key before the last rotation.
    prev: Option<SigningKey>,
    /// Migration marker of this machine.
    marker: Option<String>,
    /// Revocation list of the older single field (`<grant id>:<min rev>:<unix prune>,...`).
    revoked_legacy: String,
    /// Texts of the chunk fields `grant_revoked_1..` (contiguous from 1).
    revoked_chunks: Vec<String>,
}

/// Result of looking for the key item: the one trusted item (if any) and the count of the
/// others that carry the reserved name.
struct KeyScan {
    /// The trusted item.
    items: Vec<KeyItem>,
    /// Ids of ignored items.
    unexpected: Vec<Uuid>,
}

/// Reads a field; a missing one is `None`.
async fn read_opt(
    b: &Arc<dyn VaultBackend>,
    id: Uuid,
    sel: FieldSelector,
) -> Result<Option<Zeroizing<String>>, BackendError> {
    match b.read_fields(id, &[sel]).await {
        Ok(v) => {
            Ok(v.into_iter().next().map(|(_, s)| Zeroizing::new(s.expose_secret().to_owned())))
        }
        Err(BackendError::FieldUnavailable { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Finds the key item. Trusted: a personal secure note with the exact name in the folder
/// `sesa`; with several candidates the oldest by creation date (then by id) is the only one
/// used. Everything else with the reserved name is `unexpected` (planted or duplicated).
async fn read_key_items(
    raw: &Arc<dyn VaultBackend>,
    desktop: &str,
) -> Result<KeyScan, BackendError> {
    let metas = raw.list_item_meta().await?;
    let folders: HashSet<Uuid> = raw
        .list_folders()
        .await?
        .into_iter()
        .filter(|f| f.name == KEY_FOLDER)
        .map(|f| f.id)
        .collect();
    let (mut cands, mut unexpected): (Vec<_>, Vec<_>) = metas
        .into_iter()
        .filter(|m| is_reserved_item_name(&m.name) && !m.name.starts_with(APPROVER_ITEM_PREFIX))
        .partition(|m| {
            m.name == KEY_ITEM_NAME
                && m.kind == ItemKind::SecureNote
                && m.org.is_none()
                && m.folder.is_some_and(|f| folders.contains(&f))
        });
    // Oldest first; an item without a date sorts after every dated one.
    cands.sort_by_key(|m| (m.created.is_none(), m.created, m.id));
    let mut out = Vec::new();
    if let Some(m) = cands.first() {
        let slot = |n: &'static str| {
            let raw = raw.clone();
            let id = m.id;
            async move {
                Ok::<_, BackendError>(
                    read_opt(&raw, id, FieldSelector::Custom(n.to_owned()))
                        .await?
                        .and_then(|s| decode_slot(&s)),
                )
            }
        };
        out.push(KeyItem {
            id: m.id,
            current: slot(F_KEY).await?,
            next: slot(F_NEXT).await?,
            prev: slot(F_PREV).await?,
            marker: read_opt(raw, m.id, FieldSelector::Custom(marker_field(desktop)))
                .await?
                .map(|s| s.to_string()),
            revoked_legacy: read_opt(raw, m.id, FieldSelector::Custom(F_REVOKED.to_owned()))
                .await?
                .map_or_default(|s| s.to_string()),
            revoked_chunks: read_revoked_chunks(raw, m.id).await?,
        });
    }
    unexpected.extend(cands.into_iter().skip(1));
    Ok(KeyScan { items: out, unexpected: unexpected.into_iter().map(|m| m.id).collect() })
}

/// The chunk fields of the revocation list, in order (they are contiguous from 1).
async fn read_revoked_chunks(
    raw: &Arc<dyn VaultBackend>,
    item: Uuid,
) -> Result<Vec<String>, BackendError> {
    let mut out = Vec::new();
    for n in 1..=MAX_CHUNKS {
        match read_opt(raw, item, FieldSelector::Custom(chunk_name(n))).await? {
            Some(v) => out.push(v.to_string()),
            None => break,
        }
    }
    Ok(out)
}

/// Name of the `n`th chunk field.
fn chunk_name(n: usize) -> String {
    format!("{F_REVOKED_CHUNK}{n}")
}

/// Writes or clears a key slot.
async fn write_slot(
    raw: &Arc<dyn VaultBackend>,
    item: Uuid,
    field: &str,
    key: Option<&SigningKey>,
) -> Result<(), BackendError> {
    let v = key.map_or_default(encode_slot);
    raw.write_secret_field(
        item,
        &FieldSelector::Custom(field.to_owned()),
        SecretString::from(v.to_string()),
    )
    .await
}

/// Writes this machine's migration state.
async fn write_marker(
    raw: &Arc<dyn VaultBackend>,
    item: Uuid,
    desktop: &str,
    value: &str,
) -> Result<(), BackendError> {
    raw.update_item(
        item,
        UpdateItem {
            set_fields: vec![CustomFieldSpec {
                name: marker_field(desktop),
                value: value.to_owned(),
                kind: CustomFieldKind::Text,
            }],
            ..Default::default()
        },
    )
    .await
}

/// The item whose key signs: the trusted item (there is at most one).
fn primary_of(items: &[KeyItem]) -> Option<&KeyItem> {
    items.iter().find(|i| i.current.is_some())
}

/// The keys the store needs for the item found: the current key signs; the pending (`next`)
/// and previous keys verify.
fn ring_of(items: &[KeyItem]) -> AccountKeys {
    let current = items.iter().find_map(|i| i.current.clone());
    let mut others: Vec<SigningKey> = Vec::new();
    for i in items {
        for k in [&i.current, &i.next, &i.prev].into_iter().flatten() {
            if current.as_ref().is_none_or(|c| c.id != k.id) && !others.iter().any(|o| o.id == k.id)
            {
                others.push(k.clone());
            }
        }
    }
    AccountKeys { current, others }
}

/// `<prefix>:<RFC 3339 time>`.
fn stamp(prefix: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    format!("{prefix}:{}", now.to_rfc3339())
}

/// One entry of the revocation list: a row of grant `id` with a generation below `min_rev`
/// must not come back; the entry is dropped from the list at `prune` (unix seconds, the widest
/// expiry the grant ever had: later no copy of it can be live).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedEntry {
    /// Grant id.
    pub id: String,
    /// Lowest generation still valid.
    pub min_rev: u64,
    /// Unix time when the entry is dropped.
    pub prune: i64,
}

/// Entries of the revocation list; expired and malformed ones are dropped, entries for the
/// same grant merged (highest minimum generation, latest prune time).
fn parse_revoked(list: &str, now: chrono::DateTime<chrono::Utc>) -> Vec<RevokedEntry> {
    merge_revoked(
        list.split(',')
            .filter_map(|e| {
                let mut p = e.trim().splitn(3, ':');
                let (id, rev, t) = (p.next()?, p.next()?, p.next()?);
                let id = id.parse::<Uuid>().ok()?.to_string();
                let (min_rev, prune): (u64, i64) = (rev.parse().ok()?, t.parse().ok()?);
                (prune > now.timestamp()).then_some(RevokedEntry { id, min_rev, prune })
            })
            .collect(),
    )
}

/// Merges entries of the same grant.
fn merge_revoked(entries: Vec<RevokedEntry>) -> Vec<RevokedEntry> {
    let mut out: Vec<RevokedEntry> = Vec::new();
    for e in entries {
        match out.iter_mut().find(|o| o.id == e.id) {
            Some(o) => {
                o.min_rev = o.min_rev.max(e.min_rev);
                o.prune = o.prune.max(e.prune);
            }
            None => out.push(e),
        }
    }
    out
}

/// Keeps what fits in the vault: at most `MAX_REVOKED_ENTRIES` entries and `MAX_CHUNKS` chunks
/// of `CHUNK_CHARS`, the ones that stay relevant the longest. Returns the kept entries and how
/// many were dropped.
fn cap_revoked(mut entries: Vec<RevokedEntry>) -> (Vec<RevokedEntry>, usize) {
    let total = entries.len();
    entries.sort_by_key(|e| std::cmp::Reverse(e.prune));
    entries.truncate(MAX_REVOKED_ENTRIES);
    while render_chunks(&entries).len() > MAX_CHUNKS {
        let keep = entries.len() - entries.len().div_ceil(20).max(1);
        entries.truncate(keep);
    }
    let dropped = total - entries.len();
    (entries, dropped)
}

/// Format of the local pending list: `id:min_rev:prune,...`.
fn render_revoked(entries: &[RevokedEntry]) -> String {
    entries
        .iter()
        .map(|e| format!("{}:{}:{}", e.id, e.min_rev, e.prune))
        .collect::<Vec<_>>()
        .join(",")
}

/// Seconds per day.
const DAY: i64 = 86_400;

/// `n` written in base 36.
fn b36(mut n: u64) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut d = Vec::new();
    while n > 0 {
        d.push(char::from_digit((n % 36) as u32, 36).unwrap_or('0'));
        n /= 36;
    }
    d.iter().rev().collect()
}

/// Compact form of one entry in the vault: 32 hex digits of the id, the minimum generation and
/// the prune time in days (rounded up), both base 36.
fn compact_entry(e: &RevokedEntry) -> Option<String> {
    let id = e.id.parse::<Uuid>().ok()?.simple().to_string();
    let days = u64::try_from((e.prune + DAY - 1) / DAY).unwrap_or(0);
    Some(format!("{id}:{}:{}", b36(e.min_rev), b36(days)))
}

/// Entries of the chunk fields; expired and malformed ones dropped, merged per grant.
fn parse_compact(chunks: &[String], now: chrono::DateTime<chrono::Utc>) -> Vec<RevokedEntry> {
    merge_revoked(
        chunks
            .iter()
            .flat_map(|c| c.split(','))
            .filter_map(|e| {
                let mut p = e.trim().splitn(3, ':');
                let (id, rev, days) = (p.next()?, p.next()?, p.next()?);
                if id.len() != 32 {
                    return None;
                }
                let id = id.parse::<Uuid>().ok()?.to_string();
                let min_rev = u64::from_str_radix(rev, 36).ok()?;
                let prune =
                    i64::try_from(u64::from_str_radix(days, 36).ok()?).ok()?.checked_mul(DAY)?;
                (prune > now.timestamp()).then_some(RevokedEntry { id, min_rev, prune })
            })
            .collect(),
    )
}

/// Packs the entries into chunk texts of at most `CHUNK_CHARS` characters, whole entries only.
fn render_chunks(entries: &[RevokedEntry]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in entries.iter().filter_map(compact_entry) {
        match out.last_mut() {
            Some(c) if c.len() + 1 + t.len() <= CHUNK_CHARS => {
                c.push(',');
                c.push_str(&t);
            }
            _ => out.push(t),
        }
    }
    out
}

/// The change set of one revocation flush, computed from the current vault values of the
/// legacy field and the chunk fields: merged with the pending entries, capped, rendered; stale
/// chunks and the legacy field removed.
fn merge_flush(
    cur: &std::collections::HashMap<String, String>,
    pending: &[RevokedEntry],
    now: chrono::DateTime<chrono::Utc>,
    dropped: &std::sync::atomic::AtomicUsize,
) -> Vec<(String, Option<SecretString>)> {
    let legacy = cur.get(F_REVOKED).cloned().unwrap_or_default();
    let mut chunks = Vec::new();
    for n in 1..=MAX_CHUNKS {
        match cur.get(&chunk_name(n)) {
            Some(v) => chunks.push(v.clone()),
            None => break,
        }
    }
    let mut all = parse_revoked(&legacy, now);
    all.extend(parse_compact(&chunks, now));
    all.extend(pending.iter().cloned());
    let (all, n) = cap_revoked(merge_revoked(all));
    dropped.store(n, std::sync::atomic::Ordering::Relaxed);
    let texts = render_chunks(&all);
    let mut fields: Vec<(String, Option<SecretString>)> = texts
        .iter()
        .enumerate()
        .map(|(i, t)| (chunk_name(i + 1), Some(SecretString::from(t.clone()))))
        .collect();
    fields.extend(
        (texts.len() + 1..=MAX_CHUNKS)
            .filter(|n| cur.contains_key(&chunk_name(*n)))
            .map(|n| (chunk_name(n), None)),
    );
    if cur.contains_key(F_REVOKED) {
        fields.push((F_REVOKED.to_owned(), None));
    }
    fields
}

/// Result counters of the migration of the vault mirror.
#[derive(Debug, Default, Clone, Copy)]
pub struct MirrorCleanup {
    /// Rows signed.
    pub signed: usize,
    /// Own mirror fields found.
    pub own_fields: usize,
    /// Fields of other machines, left alone.
    pub foreign_fields: usize,
    /// Revocations applied from the mirror.
    pub revoked_applied: usize,
    /// Fields removed.
    pub removed: usize,
    /// Items that could not be changed.
    pub skipped_items: usize,
}

impl Inner {
    /// Loads the signing keys of all unlocked accounts that have none (a failed setup is
    /// retried after a while), flushes pending revocation entries and reports invalid rows.
    /// Called by the sweeper and on config changes. It never runs the migration cleanup: that
    /// is started by an unlock only.
    pub(crate) async fn grant_keys_sync(self: &Arc<Self>) {
        for (id, entry) in self.accounts.all() {
            if entry.raw.status().await == BackendStatus::Unlocked {
                if self.store.has_keys(id.as_str()) {
                    self.flush_revocations(&id).await;
                } else if self.grantkeys.retry_due(&id) {
                    self.grant_keys_open_mode(&id, false).await;
                }
            } else {
                self.grant_keys_drop(&id);
            }
        }
        self.report_invalid_grants();
    }

    /// Re-reads the key item after it changed in the vault (another machine rotated the key):
    /// the verification keys follow, the grants are signed again with the current key.
    pub(crate) async fn grant_keys_refresh(&self, account: &AccountId) {
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        if !self.store.has_keys(account.as_str()) {
            return;
        }
        let Some(entry) = self.accounts.get(account) else {
            return;
        };
        let Ok(scan) = read_key_items(&entry.raw, &self.desktop_id).await else {
            return;
        };
        let items = scan.items;
        // A rotation of this daemon is in progress when `next` is set; leave it alone then.
        if primary_of(&items).is_none() || items.iter().any(|i| i.next.is_some()) {
            return;
        }
        self.store.set_keys(account.as_str(), ring_of(&items));
        self.load_revoked(account, &items);
        self.follow_rotation(account);
    }

    /// Forgets the keys of an account (lock, logout, removal).
    pub(crate) fn grant_keys_drop(&self, account: &AccountId) {
        self.store.clear_keys(account.as_str());
        self.grantkeys.forget(account);
    }

    /// Audits each grant that does not verify, once.
    fn report_invalid_grants(&self) {
        for g in self.store.unreported_invalid().unwrap_or_default() {
            let mut ev = self.ev(AuditKind::GrantSignatureInvalid);
            ev.grant_id = g.id.parse().ok();
            let hint = match g.reason {
                Invalid::Unsigned => {
                    "review it and run `sesa grants adopt`, or purge it with `sesa grants purge-invalid`"
                }
                Invalid::SignerRemoved => "purge it with `sesa grants purge-invalid`",
                _ => {
                    "the grant is not served, approve a new one (`sesa grants purge-invalid` removes the row)"
                }
            };
            ev.detail = Some(format!("account={} reason={}; {hint}", g.account, g.reason.text()));
            self.audit.record(ev);
            tracing::warn!(grant = %g.id, account = %g.account, "grant signature invalid: {}", g.reason.text());
        }
    }

    /// Reads (or creates) the key item, finishes an interrupted rotation, installs the keys in
    /// the store and runs the migration. Never panics, never fails the unlock: on error the
    /// account's grants stay unserved and the state says why. Called after an unlock: the
    /// migration cleanup may start (in a background task).
    pub(crate) async fn grant_keys_open(self: &Arc<Self>, account: &AccountId) {
        // An unlock is a new chance: forget permanent failures and the backoff.
        self.grantkeys
            .no_retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(account);
        self.grantkeys
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(account);
        self.grant_keys_open_mode(account, true).await;
    }

    /// `unlock`: the call follows an unlock (marker retries and the migration cleanup are
    /// allowed). The sweeper passes `false`.
    async fn grant_keys_open_mode(self: &Arc<Self>, account: &AccountId, unlock: bool) {
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        let had_keys = self.store.has_keys(account.as_str());
        if had_keys {
            // The sweeper may have loaded the keys between the backend unlock and this unlock
            // hook; it never runs the migration step. So an unlock still opens again (one read
            // of the key item, no new key, no signing: the item exists now) while the durable
            // migration flag is not set.
            let migrated = self.store.meta_get(&migrated_flag(account)).ok().flatten().as_deref()
                == Some("done");
            if !unlock || migrated {
                return;
            }
        }
        match self.grant_keys_open_inner(account, unlock).await {
            Ok(()) => {}
            Err(msg) if had_keys && self.store.has_keys(account.as_str()) => {
                // The re-open of an unlock failed (e.g. a transient read error) while working
                // keys were loaded: keep serving, the next unlock runs the migration step.
                tracing::warn!(%account, "grant keys: re-open after unlock failed, keeping the loaded keys: {msg}");
            }
            Err(msg) => {
                self.store.clear_keys(account.as_str());
                tracing::warn!(%account, "grant signing key unavailable: {msg}");
                if !matches!(
                    self.grantkeys.get(account),
                    Some(KeyState::Unavailable(m)) if m == msg
                ) {
                    let mut ev = self.ev(AuditKind::GrantKeyUnavailable);
                    ev.detail = Some(format!("account={account}: {msg}"));
                    self.audit.record(ev);
                }
                *self
                    .grantkeys
                    .failures
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(account.clone())
                    .or_default() += 1;
                self.grantkeys.set(account, KeyState::Unavailable(msg));
            }
        }
    }

    /// Body of `grant_keys_open_mode`; the error is the reason shown in the state.
    #[expect(clippy::too_many_lines, reason = "ordered key setup steps")]
    async fn grant_keys_open_inner(
        self: &Arc<Self>,
        account: &AccountId,
        unlock: bool,
    ) -> Result<(), String> {
        let entry =
            self.accounts.get(account).ok_or_else(|| "account is not configured".to_owned())?;
        let raw = entry.raw.clone();
        if raw.status().await != BackendStatus::Unlocked {
            return Err("account is locked".into());
        }
        let read = |e: BackendError| format!("cannot read the key item: {e}");
        let mut scan = read_key_items(&raw, &self.desktop_id).await.map_err(read)?;
        // The trusted item without a readable key is damaged: do not create another one.
        let mut created = false;
        if scan.items.is_empty() {
            let id = self.create_key_item(&raw).await.map_err(|(msg, permanent)| {
                if permanent {
                    // No right to create the folder or item: asking again changes nothing
                    // until the next unlock.
                    self.grantkeys
                        .no_retry
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(account.clone());
                }
                msg
            })?;
            tracing::info!(%account, "created the grant signing key item");
            created = true;
            scan = read_key_items(&raw, &self.desktop_id)
                .await
                .map_err(|e| format!("cannot read the new key item: {e}"))?;
            if !scan.items.iter().any(|i| i.id == id) {
                // An older candidate won (two machines created at the same time).
                created = false;
            }
        } else if !scan.items.iter().any(|i| i.current.is_some()) {
            return Err("the key item has no readable key; restore it from the vault (trash or history). If it is lost for good, delete it: a new key is created, grants signed with the lost key must be approved again and unsigned grants are adopted with `sesa grants adopt`".into());
        }
        let mut items = scan.items;
        for i in &items {
            self.accounts.reserved().add(i.id);
        }
        for u in &scan.unexpected {
            self.accounts.reserved().add(*u);
        }
        self.record_unexpected(account, scan.unexpected.len());
        self.grantkeys
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.clone(), items.iter().map(|i| i.id).collect());
        // Install the keys first: recovery and migration need to verify and sign.
        self.store.set_keys(account.as_str(), ring_of(&items));
        self.load_revoked(account, &items);
        // Trust on upgrade (ADR 0039): the run that creates the key item signs the rows that
        // exist, and nobody else ever does. Everything else needs `sesa grants adopt`.
        // Not on a fresh install: such a database never held rows of an older version, so
        // whatever is unsigned there was written from outside (residual risk: on an upgraded
        // install the first machine still trusts the rows it finds, see ADR 0039).
        // Only when nothing indicates that a key item existed before: a row that carries a key
        // id, or the local migration flag, means the item was deleted or moved (or the folder
        // renamed): then the unsigned rows need `sesa grants adopt` like on a second machine.
        let trust_unsigned = created
            && !self.store.is_fresh_install()
            && !self.store.has_signed_rows(account.as_str()).unwrap_or(true)
            && self.store.meta_get(&migrated_flag(account)).ok().flatten().as_deref()
                != Some("done");
        if created && !trust_unsigned && !self.store.is_fresh_install() {
            tracing::warn!(%account, "a new grant signing key was created although this machine knew an earlier one: unsigned grants are not signed automatically (review them with `sesa grants adopt`)");
        }
        let created = trust_unsigned;
        let mut signed = 0;
        if created {
            match self.store.sign_unsigned(account.as_str(), None) {
                Ok(g) => signed = g.signed.len(),
                Err(e) => {
                    self.store.clear_keys(account.as_str());
                    return Err(format!("cannot sign the stored grants: {e}"));
                }
            }
            if signed > 0 {
                let _ = self.store.meta_set(&cleanup_wanted_key(account), "1");
            }
        }
        let primary_id =
            primary_of(&items).map(|i| i.id).ok_or("the key item has no readable key")?;
        if let Err(e) = self
            .finish_rotation(
                account,
                &raw,
                items.iter().find(|i| i.id == primary_id).unwrap_or(&items[0]),
            )
            .await
        {
            // Do not serve with a half-rotated state.
            self.store.clear_keys(account.as_str());
            return Err(format!("cannot finish the interrupted key rotation: {e}"));
        }
        items = read_key_items(&raw, &self.desktop_id).await.map_err(read)?.items;
        self.store.set_keys(account.as_str(), ring_of(&items));
        let primary = primary_of(&items).cloned().ok_or("the key item has no readable key")?;
        if unlock {
            self.migration_step(account, &raw, &primary, created, signed).await;
        }
        // Follow a rotation by another machine: rows signed with a previous key.
        self.follow_rotation(account);
        let key_id = ring_of(&items).current.map_or_default(|k| k.id);
        self.grantkeys.set(account, KeyState::Ready { key_id, migrated: true });
        if unlock {
            self.grantkeys.flush_ok(account);
            self.flush_revocations_locked(account, &raw, primary.id).await;
        }
        self.grantkeys
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(account);
        Ok(())
    }

    /// Remembers and audits ignored key items.
    fn record_unexpected(&self, account: &AccountId, n: usize) {
        let prev = self.grantkeys.unexpected_of(account);
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.grantkeys
            .unexpected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.clone(), n);
        if n > 0 && n != prev {
            let mut ev = self.ev(AuditKind::GrantKeyUnavailable);
            ev.detail = Some(format!(
                "account={account}: {n} unexpected item(s) with the name of the grant signing key are ignored (only the oldest personal secure note in the folder `{KEY_FOLDER}` is trusted)"
            ));
            self.audit.record(ev);
            tracing::warn!(%account, "unexpected signing key items: {n}");
        }
    }

    /// Loads the revocation list of the key item (plus the entries not written yet) into the
    /// store: grant id -> minimum generation.
    fn load_revoked(&self, account: &AccountId, items: &[KeyItem]) {
        let now = self.clock.now();
        let mut all: Vec<RevokedEntry> = items
            .iter()
            .flat_map(|i| {
                let mut v = parse_revoked(&i.revoked_legacy, now);
                v.extend(parse_compact(&i.revoked_chunks, now));
                v
            })
            .collect();
        // Under the pending lock: a concurrent `queue_revocation_entry` raises the minimum
        // inside the same lock, so this replace cannot drop it.
        let _l =
            self.grantkeys.pending_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        all.extend(self.pending_revoked(account));
        self.store.set_revoked_min(
            account.as_str(),
            merge_revoked(all).into_iter().map(|e| (e.id, e.min_rev)).collect(),
        );
    }

    /// Entries waiting to be written.
    fn pending_revoked(&self, account: &AccountId) -> Vec<RevokedEntry> {
        self.store
            .meta_get(&revoked_pending_key(account))
            .ok()
            .flatten()
            .map_or_default(|s| parse_revoked(&s, self.clock.now()))
    }

    /// Caps a revocation list; audits `grant_revoked_overflow` if entries had to be dropped.
    fn cap_revoked_audited(
        &self,
        account: &AccountId,
        entries: Vec<RevokedEntry>,
    ) -> Vec<RevokedEntry> {
        let (kept, dropped) = cap_revoked(entries);
        if dropped > 0 {
            self.audit_revoked_overflow(account, dropped);
        }
        kept
    }

    /// Audit entry for dropped revocation entries.
    fn audit_revoked_overflow(&self, account: &AccountId, dropped: usize) {
        let mut ev = self.ev(AuditKind::GrantRevokedOverflow);
        ev.detail = Some(format!(
            "account={account} the revocation list exceeds {MAX_REVOKED_ENTRIES} entries: {dropped} entries closest to their end were dropped (their grants may be replayed after a restart)"
        ));
        self.audit.record(ev);
        tracing::warn!(%account, dropped, "revocation list overflow");
    }

    /// A grant was revoked or narrowed by the approver: rows of this grant below generation
    /// `g.rev` (the grant's new generation) must not come back. Effective at once in memory,
    /// kept locally until written to the key item in the vault. `widest`: the widest expiry
    /// the grant had before (`None` = unlimited); the entry stays on the list until then.
    /// The write to the vault is started right away in the background (one write).
    pub(crate) fn queue_revocation(
        &self,
        g: &Grant,
        widest: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        self.queue_revocation_entry(
            g.item.item_ref.account.as_str(),
            &g.id.to_string(),
            g.rev,
            widest,
        );
    }

    /// Queues an entry for grant `id` of `account` (see `queue_revocation`). `min_rev`
    /// `u64::MAX` bans every row of the id: an explicit revoke of a row that could not be
    /// verified (its generation is unknown).
    pub(crate) fn queue_revocation_entry(
        &self,
        account: &str,
        id: &str,
        min_rev: u64,
        widest: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        let signer = self.store.signer_of_grant(account, id);
        self.queue_revocation_for(&signer, id, min_rev, widest);
    }

    /// Like `queue_revocation_entry` for a known signer account (the row may be gone).
    pub(crate) fn queue_revocation_for(
        &self,
        signer: &str,
        id: &str,
        min_rev: u64,
        widest: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        let signer = signer.to_owned();
        let prune = widest
            .unwrap_or_else(|| {
                self.clock.now() + chrono::Duration::days(REVOKED_KEEP_UNLIMITED_DAYS)
            })
            .timestamp();
        let signer_id = AccountId::from(signer.as_str());
        {
            let _l = self
                .grantkeys
                .pending_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.store.raise_revoked_min(&signer, id, min_rev);
            let mut v = self.pending_revoked(&signer_id);
            v.push(RevokedEntry { id: id.to_owned(), min_rev, prune });
            let v = self.cap_revoked_audited(&signer_id, merge_revoked(v));
            let _ = self.store.meta_set(&revoked_pending_key(&signer_id), &render_revoked(&v));
        }
        self.grantkeys.flush_wake.notify_one();
    }

    /// Flushes the pending entries of every unlocked account (the background task that
    /// `queue_revocation` wakes).
    pub(crate) async fn flush_all_revocations(&self) {
        for (id, entry) in self.accounts.all() {
            if self.store.has_keys(id.as_str())
                && entry.raw.status().await == BackendStatus::Unlocked
            {
                self.flush_revocations(&id).await;
            }
        }
    }

    /// Flushes one account if due, under its lock.
    async fn flush_revocations(&self, account: &AccountId) {
        if self.pending_revoked(account).is_empty() || !self.grantkeys.flush_due(account) {
            return;
        }
        let (Some(entry), Some(item)) =
            (self.accounts.get(account), self.grantkeys.key_item_of(account))
        else {
            return;
        };
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        self.flush_revocations_locked(account, &entry.raw, item).await;
    }

    /// Merges the pending entries into the `grant_revoked_N` fields of the key item, drops
    /// expired ones. One vault write (and one read), only when something is pending. A failure
    /// is retried after an exponential pause (30 s ... 1 h); the local pending list keeps the
    /// entries effective meanwhile. Only the entries that were written are removed from the
    /// pending list: entries queued during the write stay.
    async fn flush_revocations_locked(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        item: Uuid,
    ) {
        let pending = self.pending_revoked(account);
        if pending.is_empty() {
            return;
        }
        let now = self.clock.now();
        // The merge runs inside the backend's read-modify-write on the freshest copy of the key
        // item, so entries another machine wrote since our last read are never lost.
        let mut names = vec![F_REVOKED.to_owned()];
        names.extend((1..=MAX_CHUNKS).map(chunk_name));
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let merge: sesa_backend::SecretMerge = {
            let pending = pending.clone();
            let dropped = dropped.clone();
            Box::new(move |cur| merge_flush(cur, &pending, now, &dropped))
        };
        match raw.merge_secret_fields(item, names, merge).await {
            Ok(()) => {
                let n = dropped.load(std::sync::atomic::Ordering::Relaxed);
                if n > 0 {
                    self.audit_revoked_overflow(account, n);
                }
                self.grantkeys.flush_ok(account);
                let _l = self
                    .grantkeys
                    .pending_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let rest: Vec<RevokedEntry> = self
                    .pending_revoked(account)
                    .into_iter()
                    .filter(|e| {
                        !pending
                            .iter()
                            .any(|p| p.id == e.id && p.min_rev >= e.min_rev && p.prune >= e.prune)
                    })
                    .collect();
                let _ = self.store.meta_set(&revoked_pending_key(account), &render_revoked(&rest));
            }
            Err(e) => {
                tracing::warn!(%account, "cannot write the revocation list (retried later): {e}");
                let n = self.grantkeys.flush_failed(account);
                // One event per attempt; attempts are spaced by the backoff (no retry storm).
                let mut ev = self.ev(AuditKind::GrantRevokedFlushFailed);
                ev.detail = Some(format!(
                    "account={account} {} revocation entries are not written to the vault yet (attempt {n}, next try in {} s): until then they are kept only in the unauthenticated local store",
                    pending.len(),
                    backoff(n).as_secs()
                ));
                self.audit.record(ev);
            }
        }
    }

    /// Number of revocation entries of an account not yet written to the vault.
    pub(crate) fn pending_revocations(&self, account: &AccountId) -> u32 {
        let signer = self.store.signer_account(account.as_str());
        u32::try_from(self.pending_revoked(&AccountId::from(signer.as_str())).len())
            .unwrap_or(u32::MAX)
    }

    // ---- migration ----

    /// Commits a marker value to the vault; the local flag follows only after the marker was
    /// written. A failure is remembered and retried at later unlocks (bounded, no scans).
    async fn commit_marker(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        item: Uuid,
        value: &str,
    ) -> bool {
        let done = value.starts_with("done");
        match write_marker(raw, item, &self.desktop_id, value).await {
            Ok(()) => {
                let _ = self.store.meta_set(&pending_marker_key(account), "");
                let _ = self.store.meta_set(&marker_tries_key(account), "0");
                if done {
                    let _ = self.store.meta_set(&migrated_flag(account), "done");
                }
                true
            }
            Err(e) => {
                tracing::warn!(%account, "cannot store the migration marker (retried at the next unlock): {e}");
                let _ = self.store.meta_set(&pending_marker_key(account), value);
                false
            }
        }
    }

    /// Retries a marker write that failed earlier. After `MAX_MARKER_TRIES` it is given up.
    async fn retry_pending_marker(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        item: Uuid,
    ) {
        let Some(v) = self
            .store
            .meta_get(&pending_marker_key(account))
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
        else {
            return;
        };
        let tries: u32 = self
            .store
            .meta_get(&marker_tries_key(account))
            .ok()
            .flatten()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0)
            + 1;
        let _ = self.store.meta_set(&marker_tries_key(account), &tries.to_string());
        if self.commit_marker(account, raw, item, &v).await {
            return;
        }
        if tries >= MAX_MARKER_TRIES {
            tracing::warn!(%account, "giving up writing the migration marker");
            let _ = self.store.meta_set(&pending_marker_key(account), "");
            if v.starts_with("done") {
                let _ = self.store.meta_set(&migrated_flag(account), "done");
            }
        }
    }

    /// The migration of the old vault mirror (ADR 0039). Never scans the vault itself: the
    /// cleanup of the machine's own mirror fields runs in a background task, at most three
    /// attempts in total, one attempt per unlock.
    async fn migration_step(
        self: &Arc<Self>,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        primary: &KeyItem,
        created: bool,
        signed: usize,
    ) {
        let flag = migrated_flag(account);
        // Durable local flag: once set, the migration never touches the vault again.
        if self.store.meta_get(&flag).ok().flatten().as_deref() == Some("done") {
            return;
        }
        self.retry_pending_marker(account, raw, primary.id).await;
        if self.store.meta_get(&flag).ok().flatten().as_deref() == Some("done") {
            return;
        }
        // The cleanup finished or ran out of attempts: never scan again. Only the marker write
        // may be outstanding (retried above, bounded).
        if self.store.meta_get(&cleanup_wanted_key(account)).ok().flatten().as_deref() == Some("0")
        {
            // No marker write outstanding either (a crash between the two steps): the
            // migration is over, record it so nothing ever looks at it again.
            if self
                .store
                .meta_get(&pending_marker_key(account))
                .ok()
                .flatten()
                .unwrap_or_default()
                .is_empty()
            {
                let _ = self.store.meta_set(&flag, "done");
            }
            return;
        }
        let marker = primary.marker.clone().unwrap_or_default();
        let wanted = self.store.meta_get(&cleanup_wanted_key(account)).ok().flatten().as_deref()
            == Some("1");
        if marker.starts_with("done") {
            let _ = self.store.meta_set(&flag, "done");
            return;
        }
        let has_grants = self.store.grant_count(account.as_str()).unwrap_or(0) > 0;
        if !wanted && !marker.starts_with("signed") {
            if self.store.is_fresh_install() || !has_grants {
                // Fresh install or nothing to migrate: never scan the vault.
                self.commit_marker(account, raw, primary.id, &stamp("done", self.clock.now()))
                    .await;
                return;
            }
            if !created {
                // The key item existed already: this machine's unsigned rows (an upgrade on a
                // second machine) stay unsigned until the approver adopts them.
                self.commit_marker(account, raw, primary.id, &stamp("done", self.clock.now()))
                    .await;
                return;
            }
        }
        if created && marker.is_empty() {
            self.commit_marker(account, raw, primary.id, &stamp("signed", self.clock.now())).await;
        }
        let _ = signed;
        self.spawn_cleanup(account, primary.id, true);
    }

    /// Starts the cleanup of this machine's own mirror fields in a background task (the unlock
    /// does not wait for it). `persist`: part of the migration (bounded attempts, marker and
    /// flag); otherwise a single best-effort pass (after an adoption).
    pub(crate) fn spawn_cleanup(self: &Arc<Self>, account: &AccountId, item: Uuid, persist: bool) {
        if !self
            .grantkeys
            .cleanup_running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.clone())
        {
            return;
        }
        let me = self.clone();
        let account = account.clone();
        tokio::spawn(async move {
            me.cleanup_run(&account, item, persist).await;
            me.grantkeys
                .cleanup_running
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&account);
        });
    }

    /// Waits until no cleanup task runs (tests, shutdown).
    pub async fn wait_for_cleanup(&self) {
        for _ in 0..1500 {
            if !self.grantkeys.cleanup_active() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One cleanup attempt.
    async fn cleanup_run(&self, account: &AccountId, item: Uuid, persist: bool) {
        let Some(entry) = self.accounts.get(account) else {
            return;
        };
        let (raw, backend) = (entry.raw.clone(), entry.backend.clone());
        let tries: u32 = if persist {
            let t = self
                .store
                .meta_get(&cleanup_tries_key(account))
                .ok()
                .flatten()
                .and_then(|t| t.parse().ok())
                .unwrap_or(0)
                + 1;
            let _ = self.store.meta_set(&cleanup_tries_key(account), &t.to_string());
            t
        } else {
            1
        };
        let mut c = MirrorCleanup::default();
        let result = self.mirror_cleanup(account, &backend, &mut c, tries == 1 || !persist).await;
        if !persist {
            if let Err(e) = result {
                tracing::warn!(%account, "grant mirror cleanup failed: {e}");
            }
            return;
        }
        let leftover = match &result {
            Ok(()) => 0,
            Err(e) => {
                tracing::warn!(%account, attempt = tries, "grant mirror cleanup failed: {e}");
                c.own_fields.saturating_sub(c.removed)
            }
        };
        if result.is_err() && tries < MAX_CLEANUP_ATTEMPTS {
            return; // retried at the next unlock
        }
        // Done (or out of attempts): the migration is never tried again.
        let _ = self.store.meta_set(&cleanup_wanted_key(account), "0");
        let _ = self.store.meta_set(&cleaned_key(account), "[]");
        self.commit_marker(account, &raw, item, &stamp("done", self.clock.now())).await;
        let mut ev = self.ev(AuditKind::GrantStoreMigrated);
        ev.detail = Some(format!(
            "account={account} mirror_fields_own={} removed={} foreign_left={} revoked_from_vault={} items_skipped={} leftover_own_fields={leftover} attempts={tries}{}",
            c.own_fields,
            c.removed,
            c.foreign_fields,
            c.revoked_applied,
            c.skipped_items,
            if result.is_err() { " gave_up=1" } else { "" }
        ));
        self.audit.record(ev);
    }

    /// Creates the key item. The error says whether it is permanent (no right to create the
    /// folder or item): then nothing retries until the next unlock.
    async fn create_key_item(&self, raw: &Arc<dyn VaultBackend>) -> Result<Uuid, (String, bool)> {
        let forb = |what: &str, e: BackendError| match e {
            BackendError::Forbidden | BackendError::Unsupported => (
                format!(
                    "this account cannot create the grant signing key item ({what}): its grants cannot be signed and are not served. Give the account the right to create personal items"
                ),
                true,
            ),
            e => (format!("cannot create the grant signing key item ({what}): {e}"), false),
        };
        let folders = raw.list_folders().await.map_err(|e| forb("folders", e))?;
        let folder = match folders.iter().find(|f| f.name == KEY_FOLDER) {
            Some(f) => f.id,
            None => raw.create_folder(KEY_FOLDER).await.map_err(|e| forb("folder", e))?.id,
        };
        let key = SigningKey::generate();
        raw.create_item(CreateItem {
            name: KEY_ITEM_NAME.to_owned(),
            kind: NewItemKind::SecureNote,
            username: None,
            uris: vec![],
            notes: Some(NOTE_TEXT.to_owned()),
            fields: vec![],
            secret_selector: FieldSelector::Custom(F_KEY.to_owned()),
            secret_value: SecretString::from(encode_slot(&key).to_string()),
            meta: vec![],
            folder: Some(folder),
        })
        .await
        .map_err(|e| forb("item", e))
    }

    /// Completes a rotation that was interrupted (crash, lost connection): see ADR 0039.
    async fn finish_rotation(
        &self,
        account: &AccountId,
        raw: &Arc<dyn VaultBackend>,
        item: &KeyItem,
    ) -> Result<(), String> {
        let (Some(cur), Some(next)) = (&item.current, &item.next) else {
            return Ok(());
        };
        if cur.id != next.id {
            // The rows are signed with the old key, the new one, or a mix; all verify (both
            // keys are in the ring). Signing everything with the new key is idempotent.
            self.store.resign_account(account.as_str(), next).map_err(|e| e.to_string())?;
            write_slot(raw, item.id, F_PREV, Some(cur)).await.map_err(|e| e.to_string())?;
            write_slot(raw, item.id, F_KEY, Some(next)).await.map_err(|e| e.to_string())?;
        }
        write_slot(raw, item.id, F_NEXT, None).await.map_err(|e| e.to_string())?;
        let mut ev = self.ev(AuditKind::GrantKeyRotated);
        ev.detail = Some(format!("account={account} recovered an interrupted rotation"));
        self.audit.record(ev);
        Ok(())
    }

    /// Rows that verify but are signed with a key that is not the current one (another machine
    /// rotated): sign them again with the current key. Rows that do not verify are ignored
    /// (no action, no audit entry).
    fn follow_rotation(&self, account: &AccountId) {
        let ids = self.store.key_ids_in_use(account.as_str()).unwrap_or_default();
        let Some(key) = self.store.current_key_of(account.as_str()) else {
            return;
        };
        if ids.iter().all(|k| *k == key.id) {
            return;
        }
        if let Ok(r) = self.store.resign_account(account.as_str(), &key) {
            let mut ev = self.ev(AuditKind::GrantKeyRotated);
            ev.detail = Some(format!(
                "account={account} followed a key change: re-signed {} grants",
                r.signed
            ));
            self.audit.record(ev);
        }
    }

    /// Steps (c) to (e) of the migration: apply revocations from the mirror fields, back the
    /// grants up (once), remove the own mirror fields from the vault. Only rows that verify
    /// count as own (unsigned rows are not ours until the approver adopts them). Best effort:
    /// the keys stay installed and the grants are served whatever happens here.
    #[expect(clippy::too_many_lines, reason = "ordered migration steps")]
    async fn mirror_cleanup(
        &self,
        account: &AccountId,
        backend: &Arc<dyn VaultBackend>,
        c: &mut MirrorCleanup,
        write_backup: bool,
    ) -> Result<(), String> {
        let grants: Vec<Grant> = self
            .store
            .all_grants()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.item.item_ref.account == *account)
            .collect();
        let local_grants: HashSet<_> = grants.iter().map(|g| g.id.as_uuid()).collect();
        let agents = self.store.agents().unwrap_or_default();
        let local_agents: HashSet<_> = agents.iter().map(|a| a.id.as_uuid()).collect();
        let mut items: Vec<Uuid> = grants
            .iter()
            .filter(|g| g.kind.is_secret())
            .filter_map(|g| match g.item.item_ref.item {
                ItemKey::Id(u) => Some(u),
                ItemKey::Name(_) => None,
            })
            .collect();
        items.sort();
        items.dedup();
        // Items already cleaned by an interrupted run are not read again.
        let mut cleaned: HashSet<Uuid> = self
            .store
            .meta_get(&cleaned_key(account))
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default();
        items.retain(|i| !cleaned.contains(i));
        // (c) read the mirror fields
        let mut removals: Vec<(Uuid, Vec<String>)> = Vec::new();
        let mut untouched: Vec<Uuid> = Vec::new();
        for item in &items {
            let Ok(fields) = backend.agent_fields(*item).await else {
                c.skipped_items += 1;
                continue;
            };
            let mut names = Vec::new();
            for (n, v) in &fields {
                let Some((_, suffix)) = parse_field_suffix(n) else {
                    continue;
                };
                let own = local_grants.contains(&suffix)
                    || matches!(classify_field(n, v), FieldClass::Legacy { agent } if local_agents.contains(&agent.as_uuid()));
                if !own {
                    c.foreign_fields += 1;
                    continue;
                }
                c.own_fields += 1;
                names.push(n.clone());
                if let Some(g) = grants.iter().find(|g| g.id.as_uuid() == suffix)
                    && g.status == GrantStatus::Active
                    && let Some(a) = agents.iter().find(|a| a.id == g.agent_id)
                    && check_mirror(g, a, &fields) == MirrorCheck::StatusRevoked
                    && self.revoke_grant(g.id, "vault")
                {
                    c.revoked_applied += 1;
                }
            }
            if names.is_empty() {
                untouched.push(*item);
            } else {
                removals.push((*item, names));
            }
        }
        // (e) backup before anything is removed from the vault (written once)
        let backup_done =
            self.store.meta_get(&backup_done_key(account)).ok().flatten().as_deref() == Some("1");
        if !removals.is_empty() && write_backup && !backup_done {
            self.write_grants_backup(account).map_err(|e| {
                format!("cannot write the grant backup (nothing was removed from the vault): {e}")
            })?;
            let _ = self.store.meta_set(&backup_done_key(account), "1");
        }
        cleaned.extend(untouched);
        let save = |c: &HashSet<Uuid>| {
            if let Ok(j) = serde_json::to_string(c) {
                let _ = self.store.meta_set(&cleaned_key(account), &j);
            }
        };
        save(&cleaned);
        // (d) remove only the own fields; foreign ones belong to other machines
        for (item, names) in &removals {
            let mut tries = 0;
            loop {
                match backend.write_agent_fields(*item, &[], names).await {
                    Ok(()) => {
                        c.removed += names.len();
                        cleaned.insert(*item);
                        save(&cleaned);
                        break;
                    }
                    Err(BackendError::Conflict) if tries < 3 => {
                        tries += 1;
                        let _ = backend.refresh_item(*item).await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(BackendError::Forbidden | BackendError::NotFound) => {
                        // read-only or gone: leave it (the item is not ours to change)
                        c.skipped_items += 1;
                        cleaned.insert(*item);
                        save(&cleaned);
                        break;
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot remove the old grant fields from the vault: {e}"
                        ));
                    }
                }
            }
            tokio::time::sleep(CLEANUP_THROTTLE).await;
        }
        Ok(())
    }

    /// `grants-backup-<date>.json` in the state directory (0600). Grants hold no secret values:
    /// item references, mappings (field names), bindings, approval metadata.
    fn write_grants_backup(&self, account: &AccountId) -> std::io::Result<()> {
        use std::io::Write;
        let records = self
            .store
            .grant_records(account.as_str())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let now = self.clock.now();
        let doc = serde_json::json!({
            "account": account.as_str(),
            "created_at": now.to_rfc3339(),
            "note": "Backup of the grant table before the vault mirror fields were removed (ADR 0039). Contains no secret values.",
            "grants": records,
        });
        let path =
            self.state_dir.join(format!("grants-backup-{}.json", now.format("%Y%m%d-%H%M%S")));
        let mut f =
            crate::os::private_options().write(true).create(true).truncate(true).open(&path)?;
        f.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())?;
        f.sync_all()
    }

    // ---- adoption and purge ----

    /// `sesa grants adopt`: lists (`rows = None`) or signs (`rows = Some`) the unsigned rows of
    /// the accounts. The approver confirms; the daemon never adopts by itself. The listing
    /// shows what the daemon knows itself (item name from the vault via the row's item
    /// reference, agent and its authentication from the agents table, the grant's attributes)
    /// and a digest per row; signing compares the digest inside the signing transaction and
    /// refuses a row that changed after the listing.
    #[expect(clippy::too_many_lines, reason = "listing and signing share the same checks")]
    pub(crate) async fn grants_adopt(
        self: &Arc<Self>,
        account: Option<AccountId>,
        selection: Option<Vec<sesa_ipc::proto::AdoptSelection>>,
    ) -> Result<sesa_ipc::proto::GrantsAdoptReport, String> {
        let targets: Vec<AccountId> = match account {
            Some(a) => {
                if self.accounts.get(&a).is_none() {
                    return Err(format!("account `{a}` is not configured"));
                }
                vec![a]
            }
            None => self.accounts.all().into_iter().map(|(a, _)| a).collect(),
        };
        let mut report = sesa_ipc::proto::GrantsAdoptReport::default();
        let agents = self.store.agents().unwrap_or_default();
        for a in targets {
            if !self.store.has_keys(a.as_str()) {
                continue;
            }
            let rows = self.store.unsigned_rows(a.as_str()).map_err(|e| e.to_string())?;
            let want: Option<Vec<(String, String)>> = selection
                .as_ref()
                .map(|v| v.iter().map(|s| (s.id.to_string(), s.digest.clone())).collect());
            let rows: Vec<_> = rows
                .into_iter()
                .filter(|r| {
                    want.as_ref()
                        .is_none_or(|w| w.iter().any(|(id, _)| *id == r.grant.id.to_string()))
                })
                .collect();
            let backend = self.accounts.get(&a).map(|e| e.backend);
            let describe = |r: &crate::store::UnsignedRow, resolved: Option<String>| {
                let g = &r.grant;
                let agent = agents.iter().find(|x| x.id == g.agent_id);
                sesa_ipc::proto::UnsignedGrant {
                    id: g.id,
                    account: a.clone(),
                    agent: agent.map_or_else(|| g.agent_id.to_string(), |x| x.display_name.clone()),
                    agent_auth: agent.map_or("unknown agent", |x| x.auth.label()).to_owned(),
                    agent_id: g.agent_id.to_string(),
                    agent_project: agent
                        .and_then(|x| x.project.as_ref())
                        .map(|p| p.display().to_string()),
                    agent_created: agent.map(|x| x.created_at),
                    item: resolved.unwrap_or_else(|| g.item.display_name.clone()),
                    fields: g.mapping.entries().iter().map(|e| e.selector.to_string()).collect(),
                    // display only: the digest covers the row itself
                    command_pattern: g.command_scope(),
                    expires_at: g.expires_at,
                    once: g.once,
                    kind: g.kind.as_str().to_owned(),
                    output_mode: serde_json::to_value(g.output_mode)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    bindings: g.bindings.summary(),
                    confirm_each_use: g.confirm_each_use,
                    digest: r.digest.clone(),
                }
            };
            let Some(want) = want else {
                // Listing: the item name comes from the vault, not from the row.
                for r in &rows {
                    let name = if r.grant.kind == sesa_core::model::GrantKind::Exec {
                        "(no item: command only)".to_owned()
                    } else if let Some(b) = &backend {
                        match b.resolve(&r.grant.item.item_ref).await {
                            Ok(sm) => sm.name,
                            Err(_) => "(not resolvable in the vault)".to_owned(),
                        }
                    } else {
                        "(not resolvable in the vault)".to_owned()
                    };
                    report.rows.push(describe(r, Some(name)));
                }
                continue;
            };
            if rows.is_empty() {
                report.changed.extend(
                    want.iter().filter_map(|(id, _)| id.parse::<sesa_core::ids::GrantId>().ok()),
                );
                continue;
            }
            let _op = self.op_lock.lock().await;
            match self.store.sign_unsigned(a.as_str(), Some(&want)) {
                Ok(done) => {
                    report.adopted += done.signed.len() as u64;
                    report.changed.extend(
                        done.changed
                            .iter()
                            .filter_map(|id| id.parse::<sesa_core::ids::GrantId>().ok()),
                    );
                    report.rows.extend(
                        rows.iter()
                            .filter(|r| done.signed.iter().any(|g| g.id == r.grant.id))
                            .map(|r| describe(r, None)),
                    );
                    let mut ev = self.ev(AuditKind::GrantStoreMigrated);
                    ev.detail = Some(format!(
                        "account={a} adopted={} unsigned grants (approver confirmed), refused_changed={}",
                        done.signed.len(),
                        done.changed.len()
                    ));
                    self.audit.record(ev);
                    // best effort: remove the mirror fields of the adopted grants once
                    if !done.signed.is_empty()
                        && let Some(item) = self.grantkeys.key_item_of(&a)
                    {
                        self.spawn_cleanup(&a, item, false);
                    }
                }
                Err(e) => report.errors.push(format!("{a}: {e}")),
            }
        }
        Ok(report)
    }

    /// `sesa grants purge-invalid`: deletes the rows that do not verify.
    pub(crate) fn grants_purge_invalid(
        &self,
        account: Option<&AccountId>,
    ) -> Result<Vec<sesa_ipc::proto::PurgedGrant>, String> {
        let gone =
            self.store.purge_invalid(account.map(AccountId::as_str)).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for g in gone {
            let mut ev = self.ev(AuditKind::GrantSignatureInvalid);
            ev.grant_id = g.id.parse().ok();
            ev.detail = Some(format!(
                "account={} reason={}; row purged by the approver",
                g.account,
                g.reason.text()
            ));
            self.audit.record(ev);
            out.push(sesa_ipc::proto::PurgedGrant {
                id: g.id,
                account: g.account,
                reason: g.reason.text().to_owned(),
            });
        }
        Ok(out)
    }

    // ---- rotation ----

    /// `sesa grants rekey`: new key, all grants of the accounts signed again, key item updated.
    pub(crate) async fn grants_rekey(
        self: &Arc<Self>,
        account: Option<AccountId>,
        drop_previous: bool,
    ) -> Result<GrantsRekeyed, String> {
        let targets: Vec<AccountId> = match account {
            Some(a) => {
                if self.accounts.get(&a).is_none() {
                    return Err(format!("account `{a}` is not configured"));
                }
                vec![a]
            }
            None => self.accounts.all().into_iter().map(|(a, _)| a).collect(),
        };
        let mut out = Vec::new();
        let mut errors = Vec::new();
        for a in targets {
            match self.grants_rekey_one(&a, drop_previous).await {
                Ok(r) => out.push(r),
                Err(e) => errors.push(format!("{a}: {e}")),
            }
        }
        if out.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(GrantsRekeyed { accounts: out, errors })
    }

    /// Rotates the key of one account.
    async fn grants_rekey_one(
        self: &Arc<Self>,
        account: &AccountId,
        drop_previous: bool,
    ) -> Result<RekeyedAccount, String> {
        let entry =
            self.accounts.get(account).ok_or_else(|| "account is not configured".to_owned())?;
        let raw = entry.raw;
        if raw.status().await != BackendStatus::Unlocked {
            return Err("account is locked; unlock it first".into());
        }
        if !self.store.has_keys(account.as_str()) {
            self.grant_keys_open(account).await;
        }
        let lock = self.grantkeys.lock_of(account);
        let _g = lock.lock().await;
        if !self.store.has_keys(account.as_str()) {
            return Err(match self.grantkeys.get(account) {
                Some(KeyState::Unavailable(m)) => m,
                _ => "no signing key is available".into(),
            });
        }
        let _op = self.op_lock.lock().await;
        let items = read_key_items(&raw, &self.desktop_id)
            .await
            .map_err(|e| format!("cannot read the key item: {e}"))?
            .items;
        let primary = primary_of(&items).ok_or("the key item is gone")?.clone();
        let old = primary.current.clone().ok_or("the key item has no key")?;
        if drop_previous {
            write_slot(&raw, primary.id, F_PREV, None).await.map_err(|e| e.to_string())?;
            let items =
                read_key_items(&raw, &self.desktop_id).await.map_err(|e| e.to_string())?.items;
            self.store.set_keys(account.as_str(), ring_of(&items));
            return Ok(RekeyedAccount {
                account: account.clone(),
                key_id: old.id,
                resigned: 0,
                skipped: 0,
                previous_dropped: true,
            });
        }
        let new = SigningKey::generate();
        // (1) the new key goes into the vault first: a crash after (2) can always be finished
        write_slot(&raw, primary.id, F_NEXT, Some(&new))
            .await
            .map_err(|e| format!("cannot store the new key in the vault: {e}"))?;
        let mut keys = self.store.keys_of(account.as_str()).ok_or("signing keys are not loaded")?;
        keys.others.push(new.clone());
        self.store.set_keys(account.as_str(), keys);
        // (2) all grants of the account signed again, in one transaction
        let r = self
            .store
            .resign_account(account.as_str(), &new)
            .map_err(|e| format!("cannot sign the grants with the new key: {e}"))?;
        // (3) promote in the vault: previous := current, current := new, next := empty
        write_slot(&raw, primary.id, F_PREV, Some(&old)).await.map_err(|e| e.to_string())?;
        write_slot(&raw, primary.id, F_KEY, Some(&new)).await.map_err(|e| e.to_string())?;
        write_slot(&raw, primary.id, F_NEXT, None).await.map_err(|e| e.to_string())?;
        let items = read_key_items(&raw, &self.desktop_id).await.map_err(|e| e.to_string())?.items;
        self.store.set_keys(account.as_str(), ring_of(&items));
        self.grantkeys.set(account, KeyState::Ready { key_id: new.id.clone(), migrated: true });
        let mut ev = self.ev(AuditKind::GrantKeyRotated);
        ev.detail = Some(format!(
            "account={account} key_id={} resigned={} skipped_invalid={}",
            new.id, r.signed, r.skipped
        ));
        self.audit.record(ev);
        Ok(RekeyedAccount {
            account: account.clone(),
            key_id: new.id,
            resigned: r.signed as u64,
            skipped: r.skipped as u64,
            previous_dropped: false,
        })
    }

    // ---- status ----

    /// The grant store state of an account for the status report and `sesa doctor`.
    pub(crate) fn grant_store_report(
        &self,
        account: &AccountId,
        unlocked: bool,
    ) -> GrantStoreReport {
        let rows: Vec<_> = self
            .store
            .invalid_grants()
            .map_or_default(|v| v.into_iter().filter(|g| g.account == account.as_str()).collect());
        let count = |f: &dyn Fn(&Invalid) -> bool| {
            u32::try_from(rows.iter().filter(|g| f(&g.reason)).count()).unwrap_or(u32::MAX)
        };
        let invalid = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        let unsigned = count(&|r| *r == Invalid::Unsigned);
        let signer_removed = count(&|r| *r == Invalid::SignerRemoved);
        let unexpected_key_items = self.grantkeys.unexpected_of(account);
        let base = |state: &str, key_id: Option<String>, detail: Option<String>| GrantStoreReport {
            state: state.into(),
            key_id,
            invalid,
            detail,
            unsigned,
            unexpected_key_items,
            signer_removed,
            pending_revocations: self.pending_revocations(account),
        };
        match self.grantkeys.get(account) {
            Some(KeyState::Ready { key_id, .. }) if unlocked => base("ready", Some(key_id), None),
            Some(KeyState::Unavailable(m)) if unlocked => base("unavailable", None, Some(m)),
            _ => base("locked", None, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const ID1: &str = "3d0a6f0e-0000-4000-8000-000000000001";
    const ID2: &str = "3d0a6f0e-0000-4000-8000-000000000002";

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc.timestamp_opt(1_000, 0).unwrap()
    }

    #[test]
    fn revocation_entries_parse_merge_and_drop_the_expired() {
        let list = format!("{ID1}:1:5000, {ID1}:3:4000,{ID2}:2:500,bad,{ID2}:x:9000,{ID2}:1");
        let v = parse_revoked(&list, now());
        // ID2's only well-formed entry has ended; ID1's entries are merged (max of both)
        assert_eq!(v, vec![RevokedEntry { id: ID1.into(), min_rev: 3, prune: 5000 }]);
        assert_eq!(render_revoked(&v), format!("{ID1}:3:5000"));
    }

    #[expect(clippy::cast_possible_wrap, reason = "small test counts")]
    fn many(n: usize) -> Vec<RevokedEntry> {
        (0..n)
            .map(|i| RevokedEntry {
                id: Uuid::from_u128(i as u128 + 1).to_string(),
                min_rev: i as u64 % 40,
                prune: (20_000 + i as i64) * DAY,
            })
            .collect()
    }

    #[test]
    fn overflow_keeps_the_longest_lasting_entries() {
        let (kept, dropped) = cap_revoked(many(MAX_REVOKED_ENTRIES + 7));
        assert_eq!((kept.len(), dropped), (MAX_REVOKED_ENTRIES, 7));
        assert!(kept.iter().all(|e| e.prune >= (20_000 + 7) * DAY));
        assert_eq!(cap_revoked(kept).1, 0);
    }

    #[test]
    fn a_long_list_is_split_into_chunks_that_round_trip() {
        let entries = many(150);
        let chunks = render_chunks(&entries);
        assert_eq!(chunks.len(), 3, "150 entries need three chunks");
        assert!(chunks.len() <= MAX_CHUNKS);
        assert!(chunks.iter().all(|c| c.len() <= CHUNK_CHARS));
        // whole entries only
        assert!(chunks.iter().all(|c| c.split(',').all(|e| e.len() >= 36)));
        let back = parse_compact(&chunks, now());
        assert_eq!(back.len(), 150);
        for e in &entries {
            let b = back.iter().find(|b| b.id == e.id).unwrap();
            assert_eq!((b.min_rev, b.prune), (e.min_rev, e.prune));
        }
        // the prune time rounds up to a whole day, never down
        let odd = RevokedEntry { id: ID1.into(), min_rev: 36, prune: 20_000 * DAY + 1 };
        let b = parse_compact(&render_chunks(std::slice::from_ref(&odd)), now());
        assert_eq!(b[0].prune, 20_001 * DAY);
        assert_eq!(b[0].min_rev, 36);
    }

    #[test]
    fn the_total_never_exceeds_the_chunk_budget() {
        let (kept, _) = cap_revoked(many(5000));
        assert!(kept.len() <= MAX_REVOKED_ENTRIES);
        assert!(render_chunks(&kept).len() <= MAX_CHUNKS);
    }

    #[test]
    fn the_ban_of_every_generation_round_trips_in_both_forms() {
        let e = RevokedEntry { id: ID1.into(), min_rev: u64::MAX, prune: 20_000 * DAY };
        let back = parse_compact(&render_chunks(std::slice::from_ref(&e)), now());
        assert_eq!(back[0].min_rev, u64::MAX);
        let back = parse_revoked(&render_revoked(std::slice::from_ref(&e)), now());
        assert_eq!(back[0].min_rev, u64::MAX);
        let merged = merge_revoked(vec![e.clone(), RevokedEntry { min_rev: 4, ..e }]);
        assert_eq!(merged[0].min_rev, u64::MAX);
    }

    #[test]
    fn backoff_doubles_from_30_seconds_to_an_hour() {
        let s: Vec<u64> = (1..=10).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(s, vec![30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
    }
}

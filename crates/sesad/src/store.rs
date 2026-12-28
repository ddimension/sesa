//! SQLite store (`sesa.db`): agents (token hashes), grants and metadata. Never secret values.
//!
//! Calls are short synchronous queries under a `std` mutex; the guard is never held across an
//! `.await`. Agents and grants keep indexed scalar columns plus the full record as JSON
//! (`data`), so the schema stays stable while the model evolves.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, RwLock};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use sesa_core::ids::{AgentId, GrantId};
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{Agent, Grant, GrantStatus};
use sesa_ipc::proto::SendInfo;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::grantsig::{self, AccountKeys, Invalid, KeyRing, RowFields, SigningKey};

/// Schema migrations; entry `i` is version `i + 1`, so only append.
const MIGRATIONS: &[&str] = &[
    // 1
    "CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL,
        data TEXT NOT NULL
     );
     CREATE TABLE grants (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        account TEXT NOT NULL,
        item_id TEXT NOT NULL,
        status TEXT NOT NULL,
        mirror_state TEXT NOT NULL DEFAULT 'pending',
        mirror_written_at TEXT,
        data TEXT NOT NULL
     );
     CREATE INDEX grants_agent ON grants(agent_id);
     CREATE INDEX grants_item ON grants(account, item_id);
     CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    // 2: Sends created through `share_via_send` (P2.12). Metadata only: never the URL, the
    // key, the password or the shared values.
    "CREATE TABLE sends (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        account TEXT NOT NULL,
        item_id TEXT NOT NULL,
        state TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        data TEXT NOT NULL
     );
     CREATE INDEX sends_account ON sends(account);",
    // 3: signed grants (ADR 0039). `mac` / `key_id` of the HMAC over the row; the mirror
    // columns of version 1 stay (unused) so that an older daemon can still open the file.
    "ALTER TABLE grants ADD COLUMN mac TEXT;
     ALTER TABLE grants ADD COLUMN key_id TEXT;",
    // 4: MAC format version: `mac_ver` (2 = current; anything else is invalid) and the account
    // whose key signed the row (`sig_account`, covered by the MAC).
    "ALTER TABLE grants ADD COLUMN mac_ver INTEGER;
     ALTER TABLE grants ADD COLUMN sig_account TEXT;",
];

/// SQLite store with signed grants.
pub struct Store {
    /// The database connection.
    conn: Mutex<Connection>,
    /// Signing keys of the unlocked accounts (ADR 0039). Grants of an account without a key are
    /// neither served nor written.
    keys: RwLock<KeyRing>,
    /// Invalid grants already reported (audit once per grant).
    reported: Mutex<HashSet<String>>,
    /// Account whose key signs the item-less (`exec`) grants: the first configured account.
    exec_account: Mutex<String>,
    /// Preferred signer of new item-less grants; empty = none.
    default_account: Mutex<String>,
    /// Configured accounts (empty = not known yet): a row signed by another account reports
    /// "signer account removed".
    known_accounts: Mutex<HashSet<String>>,
    /// Replay protection while the daemon runs: grant id -> MAC of the last verified or written
    /// state. A different MAC for a known id is a replay of an older row.
    seen: Mutex<HashMap<String, String>>,
    /// Ids of deleted grants: a row that reappears under such an id is a replay.
    tombstones: Mutex<HashSet<String>>,
    /// Minimum generation (`rev`) per grant id and signing account, from the revocation list in
    /// the vault and the entries not written there yet: a row below it is a replay.
    revoked_min: Mutex<HashMap<String, HashMap<String, u64>>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// Account column of item-less grants (`Grant::exec_placeholder`).
const EXEC_ACCOUNT: &str = "exec";
/// Rows signed by the key of account `?1` (`?2` = the account that signs `exec` grants). Rows
/// without `sig_account` (never signed, or written by a development build) belong to the
/// account of their column.
const OWN_ROWS: &str = "(sig_account = ?1 OR (sig_account IS NULL AND (account = ?1 OR (account = 'exec' AND ?1 = ?2))))";
/// Rows that are not valid in the current format: no MAC or another format version.
const UNSIGNED_ROWS: &str = "(mac IS NULL OR mac_ver IS NOT 2)";
/// Upper bound of the in-memory tombstone set.
const MAX_TOMBSTONES: usize = 10_000;

/// A grant row that does not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidGrant {
    /// Grant id.
    pub id: String,
    /// Account column of the row.
    pub account: String,
    /// Why it does not verify.
    pub reason: Invalid,
}

/// Result of re-signing an account's grants with a new key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resigned {
    /// Rows signed with the new key.
    pub signed: usize,
    /// Rows that did not verify and were left alone.
    pub skipped: usize,
}

/// What `sesa revoke` finds for a grant id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowState {
    /// No such row.
    Missing,
    /// Row verifies.
    Verified,
    /// The account's key is not loaded (locked): cannot tell.
    Locked,
    /// Row does not verify.
    Invalid(Invalid),
}

/// An unsigned grant row as shown to the approver for adoption.
#[derive(Debug, Clone)]
pub struct UnsignedRow {
    /// Account column of the row.
    pub account: String,
    /// The stored grant.
    pub grant: Grant,
    /// Digest of exactly this content (grant record and agent record); see [`adopt_digest`].
    pub digest: String,
}

/// Outcome of signing unsigned rows.
#[derive(Debug, Default)]
pub struct Signed {
    /// The grants that were signed.
    pub signed: Vec<Grant>,
    /// Selected rows that were refused: they changed since they were listed (digest mismatch)
    /// or are no longer unsigned.
    pub changed: Vec<String>,
}

/// Digest of what the approver reviews when adopting a row: the canonical grant record and the
/// digest of the agent record. A row that changes in between has another digest.
#[must_use]
pub fn adopt_digest(data_json: &str, agent_digest: &str) -> String {
    use sha2::Digest;
    let canon = serde_json::from_str::<serde_json::Value>(data_json)
        .map_or_default(|v| grantsig::canonical_json(&v));
    let mut h = sha2::Sha256::new();
    for part in ["sesa-adopt-v1", canon.as_str(), agent_digest] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Columns read into [`RawRow`].
const ROW_COLS: &str =
    "id, account, agent_id, item_id, status, data, mac, key_id, mac_ver, sig_account";

/// A grant row as stored.
struct RawRow {
    /// Grant id.
    id: String,
    /// Account column.
    account: String,
    /// Agent id.
    agent_id: String,
    /// Item id or name.
    item_id: String,
    /// Status.
    status: String,
    /// Full record as JSON.
    data: String,
    /// HMAC of the row.
    mac: Option<String>,
    /// Id of the signing key.
    key_id: Option<String>,
    /// MAC format version.
    mac_ver: Option<i64>,
    /// Account whose key signed.
    sig_account: Option<String>,
}

impl RawRow {
    /// Maps the [`ROW_COLS`] columns.
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            account: r.get(1)?,
            agent_id: r.get(2)?,
            item_id: r.get(3)?,
            status: r.get(4)?,
            data: r.get(5)?,
            mac: r.get(6)?,
            key_id: r.get(7)?,
            mac_ver: r.get(8)?,
            sig_account: r.get(9)?,
        })
    }
}

/// Outcome of verifying a row: `Err(None)` = the signer's keys are not loaded (locked).
type Verdict = std::result::Result<(), Option<Invalid>>;

/// Digest of the authorization material of every agent (`agent id -> digest`).
type Digests = HashMap<String, String>;

/// Digests of all agents.
fn read_digests(conn: &Connection) -> Result<Digests> {
    let mut st = conn.prepare("SELECT id, token_hash, data FROM agents")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
    })?;
    let mut out = HashMap::new();
    for r in rows {
        let (id, th, data) = r?;
        out.insert(id, grantsig::agent_digest(&th, Some(&data)));
    }
    Ok(out)
}

/// `no-agent` when unknown.
fn digest_of<'a>(d: &'a Digests, agent_id: &str) -> &'a str {
    d.get(agent_id).map_or("no-agent", String::as_str)
}

/// Rows matching `clause`, unverified.
fn raw_rows_on(
    conn: &Connection,
    clause: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<RawRow>> {
    let mut st = conn.prepare(&format!("SELECT {ROW_COLS} FROM grants {clause} ORDER BY rowid"))?;
    let rows = st.query_map(args, RawRow::read)?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// Value of the `item_id` column.
fn item_column(g: &Grant) -> String {
    match &g.item.item_ref.item {
        ItemKey::Id(u) => u.to_string(),
        ItemKey::Name(n) => n.clone(),
    }
}

impl Store {
    /// Opens the database, running migrations.
    ///
    /// # Errors
    /// If the file cannot be created or SQLite fails.
    pub fn open(path: &Path) -> Result<Self> {
        // Create the file with 0600 before SQLite does.
        crate::os::private_options().create(true).append(true).open(path)?;
        Self::init(Connection::open(path)?)
    }

    /// In-memory store.
    ///
    /// # Errors
    /// If SQLite or a migration fails.
    pub fn open_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Applies pending migrations; marks a new database as `fresh_install`.
    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);",
        )?;
        let current: i64 =
            conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| {
                r.get(0)
            })?;
        for (i, sql) in MIGRATIONS.iter().enumerate() {
            let v = i64::try_from(i + 1).unwrap_or(i64::MAX);
            if v > current {
                conn.execute_batch(sql)?;
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    params![v, Utc::now().to_rfc3339()],
                )?;
            }
        }
        let store = Self {
            conn: Mutex::new(conn),
            keys: RwLock::new(KeyRing::default()),
            reported: Mutex::new(HashSet::default()),
            exec_account: Mutex::new(String::new()),
            default_account: Mutex::new(String::new()),
            known_accounts: Mutex::new(HashSet::default()),
            seen: Mutex::new(HashMap::default()),
            tombstones: Mutex::new(HashSet::default()),
            revoked_min: Mutex::new(HashMap::default()),
        };
        // A database created by this start never held grants of an older version: nothing to
        // migrate, ever (ADR 0039).
        if current == 0 {
            store.meta_set("fresh_install", "1")?;
        }
        Ok(store)
    }

    /// Sets the account whose signing key covers the item-less grants (called on config load).
    #[expect(
        clippy::assigning_clones,
        reason = "a plain assignment is clearer and this runs on config load only"
    )]
    pub fn set_exec_account(&self, account: &str) {
        *self.exec_account.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            account.to_owned();
    }

    /// Sets the configured default account (called on config load, empty = none): the
    /// preferred signer of new item-less grants.
    #[expect(
        clippy::assigning_clones,
        reason = "a plain assignment is clearer and this runs on config load only"
    )]
    pub fn set_default_account(&self, account: &str) {
        *self.default_account.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            account.to_owned();
    }

    /// Sets the configured accounts (called on config load): rows signed by another account
    /// are reported as "signer account removed".
    pub fn set_known_accounts<'a>(&self, accounts: impl IntoIterator<Item = &'a str>) {
        *self.known_accounts.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            accounts.into_iter().map(str::to_owned).collect();
    }

    /// The account whose key signs rows of `account` (public form of `key_account`). For
    /// item-less grants this is only the legacy signer; see `signer_of_grant`.
    pub fn signer_account(&self, account: &str) -> String {
        self.key_account(account)
    }

    /// The account whose key signed the stored row of grant `id` (`account` is the row's
    /// account column). Item-less rows are signed by whichever account was unlocked when
    /// they were written; a missing row falls back to `signer_account`.
    pub fn signer_of_grant(&self, account: &str, id: &str) -> String {
        if account != EXEC_ACCOUNT {
            return account.to_owned();
        }
        let sig: Option<Option<String>> = self
            .c()
            .query_row(
                "SELECT sig_account FROM grants WHERE id = ?1 AND account = 'exec'",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        sig.flatten().unwrap_or_else(|| self.exec_acct())
    }

    /// The signer of a row by id alone (any account column), see `signer_of_grant`.
    pub fn signer_of_row(&self, id: &str) -> Option<String> {
        let (account, sig): (String, Option<String>) = self
            .c()
            .query_row("SELECT account, sig_account FROM grants WHERE id = ?1", params![id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .ok()
            .flatten()?;
        Some(sig.unwrap_or_else(|| self.key_account(&account)))
    }

    /// Picks the signer of an item-less grant at write time among the accounts whose keys are
    /// loaded: the row's current signer (rows do not hop between accounts), the configured
    /// default account, the smallest account id.
    fn exec_signer(&self, current: Option<String>) -> Result<String> {
        if let Some(c) = current
            && self.has_keys(&c)
        {
            return Ok(c);
        }
        let default =
            self.default_account.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if !default.is_empty() && self.has_keys(&default) {
            return Ok(default);
        }
        let mut known: Vec<String> = self
            .known_accounts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        known.sort();
        known
            .into_iter()
            .find(|a| self.has_keys(a))
            .ok_or_else(|| {
                Error::Locked(
                    "no unlocked account can sign this item-less grant: unlock an account, or approve once without remembering"
                        .into(),
                )
            })
    }

    /// Account that signs `exec` rows without `sig_account`: the first configured one.
    fn exec_acct(&self) -> String {
        self.exec_account.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// The account whose key signs rows of `account`.
    fn key_account(&self, account: &str) -> String {
        if account == EXEC_ACCOUNT { self.exec_acct() } else { account.to_owned() }
    }

    /// True if this database was created by a version with signed grants.
    pub fn is_fresh_install(&self) -> bool {
        self.meta_get("fresh_install").ok().flatten().as_deref() == Some("1")
    }

    /// The connection; a poisoned lock is still used.
    fn c(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // --- meta ---

    /// Value of a key in the `meta` table.
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Writes a metadata value.
    ///
    /// # Errors
    /// If the query fails.
    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    // --- agents ---

    /// Inserts or replaces an agent. If its authorization material (token hash, bindings,
    /// project, remote trust) changes, the grants of the agent that verify under the old state
    /// are signed again under the new one in the same transaction; grants that do not verify
    /// (tampered, or the account is locked) are left alone and stay invalid.
    ///
    /// # Errors
    ///
    /// If the database or serialization fails; the change is then rolled back.
    pub fn put_agent(&self, a: &Agent) -> Result<()> {
        let id = a.id.to_string();
        let th = a.token_hash.as_ref().map_or("", |h| h.as_hex()).to_owned();
        let data = serde_json::to_string(a)?;
        let mut c = self.c();
        let tx = c.transaction()?;
        let old = read_digests(&tx)?;
        let good: Vec<RawRow> = raw_rows_on(&tx, "WHERE agent_id = ?1", &[&id])?
            .into_iter()
            .filter(|r| self.verify_row(r, &old).is_ok())
            .collect();
        tx.execute(
            "INSERT INTO agents (id, token_hash, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET token_hash = ?2, data = ?3",
            params![id, th, data],
        )?;
        let new = grantsig::agent_digest(&th, Some(&data));
        let mut macs = Vec::new();
        if digest_of(&old, &id) != new {
            for r in &good {
                let sig = self.row_signer(r);
                let Some(key) = self.current_key_of(&sig) else {
                    continue;
                };
                let mac = Self::sign_row(&key, r, &sig, &new)?;
                tx.execute(
                    "UPDATE grants SET mac = ?2, key_id = ?3, mac_ver = 2, sig_account = ?4 WHERE id = ?1",
                    params![r.id, mac, key.id, sig],
                )?;
                macs.push((r.id.clone(), mac));
            }
        }
        tx.commit()?;
        for (id, mac) in macs {
            self.note_mac(&id, &mac);
        }
        Ok(())
    }

    /// All agents.
    ///
    /// # Errors
    /// If a query or record decoding fails.
    pub fn agents(&self) -> Result<Vec<Agent>> {
        let c = self.c();
        let mut st = c.prepare("SELECT data FROM agents ORDER BY id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// One agent.
    ///
    /// # Errors
    /// If the query or record decoding fails.
    pub fn agent(&self, id: AgentId) -> Result<Option<Agent>> {
        let s: Option<String> = self
            .c()
            .query_row("SELECT data FROM agents WHERE id = ?1", [id.to_string()], |r| r.get(0))
            .optional()?;
        s.map(|s| serde_json::from_str(&s).map_err(Error::from)).transpose()
    }

    /// Deletes an agent; `false` if unknown.
    ///
    /// # Errors
    /// If the query fails.
    pub fn delete_agent(&self, id: AgentId) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM agents WHERE id = ?1", [id.to_string()])? > 0)
    }

    // --- signing keys (ADR 0039) ---

    /// Installs the keys of an account (it is unlocked and its key item was read).
    pub fn set_keys(&self, account: &str, keys: AccountKeys) {
        self.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner).set(account, keys);
    }

    /// Drops the keys of an account (lock, logout); its grants are neither served nor written.
    pub fn clear_keys(&self, account: &str) {
        self.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner).clear(account);
    }

    /// Drops all keys.
    pub fn clear_all_keys(&self) {
        self.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner).clear_all();
    }

    /// Whether the account's keys are loaded.
    pub fn has_keys(&self, account: &str) -> bool {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(account)
            .is_some_and(|k| k.current.is_some())
    }

    /// The signing key of an account, if its keys are loaded.
    pub fn current_key_of(&self, account: &str) -> Option<SigningKey> {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(account)
            .and_then(|k| k.current.clone())
    }

    /// All keys of an account (a copy), if loaded.
    pub fn keys_of(&self, account: &str) -> Option<AccountKeys> {
        self.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(account).cloned()
    }

    /// The signing key, or an error while locked.
    fn current_key(&self, account: &str) -> Result<SigningKey> {
        self.current_key_of(account).ok_or_else(|| {
            Error::Other(format!(
                "the grant signing key of account `{account}` is not available (locked)"
            ))
        })
    }

    // --- replay protection ---

    /// Remembers the current signature of a row and clears its tombstone (replay protection).
    fn note_mac(&self, id: &str, mac: &str) {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.to_owned(), mac.to_owned());
        self.tombstones.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(id);
    }

    /// Remembers a deleted id.
    fn tombstone(&self, id: &str) {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(id);
        let mut t = self.tombstones.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if t.len() >= MAX_TOMBSTONES {
            t.clear();
        }
        t.insert(id.to_owned());
    }

    /// Replaces the minimum generations of grants that must not come back for a signing
    /// account (the revocation list read from the vault, plus the entries not written there
    /// yet): grant id -> minimum `rev`.
    pub fn set_revoked_min(&self, account: &str, min: HashMap<String, u64>) {
        self.revoked_min
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(account.to_owned(), min);
    }

    /// Raises the minimum generation of one grant in the in-memory revocation set.
    pub fn raise_revoked_min(&self, account: &str, grant_id: &str, min_rev: u64) {
        let mut m = self.revoked_min.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let e = m.entry(account.to_owned()).or_default().entry(grant_id.to_owned()).or_default();
        *e = (*e).max(min_rev);
    }

    /// Forgets the in-memory replay state (what a restart does). Tests only.
    pub fn forget_replay_state(&self) {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
        self.tombstones.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
        self.revoked_min.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    // --- grants ---

    /// Signs the columns of a row with an account key.
    fn sign_row(
        key: &SigningKey,
        r: &RawRow,
        sig_account: &str,
        agent_digest: &str,
    ) -> Result<String> {
        grantsig::sign(
            key,
            &RowFields {
                id: &r.id,
                account: &r.account,
                agent_id: &r.agent_id,
                item_id: &r.item_id,
                status: &r.status,
                sig_account,
                agent_digest,
            },
            &r.data,
        )
        .ok_or_else(|| Error::Other("a stored grant is unreadable".into()))
    }

    /// The account whose key signed (or signs) a row.
    fn row_signer(&self, r: &RawRow) -> String {
        r.sig_account.clone().unwrap_or_else(|| self.key_account(&r.account))
    }

    /// Inserts or replaces a grant and signs it with the current key of its account.
    ///
    /// # Errors
    ///
    /// If no signing key is available (locked), or the database or serialization fails.
    pub fn put_grant(&self, g: &Grant) -> Result<()> {
        let account = g.item.item_ref.account.as_str();
        let (id, agent) = (g.id.to_string(), g.agent_id.to_string());
        let (item_id, status) = (item_column(g), g.status.to_string());
        let data = serde_json::to_string(g)?;
        let c = self.c();
        let sig = if account == EXEC_ACCOUNT {
            // Item-less grants belong to no account: the signer is chosen among the unlocked
            // ones (ADR 0039). A legacy row without `sig_account` counts as signed by the
            // smallest account id.
            let current: Option<Option<String>> = c
                .query_row(
                    "SELECT sig_account FROM grants WHERE id = ?1 AND account = 'exec'",
                    params![id],
                    |r| r.get(0),
                )
                .optional()?;
            self.exec_signer(current.map(|s| s.unwrap_or_else(|| self.exec_acct())))?
        } else {
            account.to_owned()
        };
        let key = self.current_key(&sig)?;
        let digests = read_digests(&c)?;
        let mac = grantsig::sign(
            &key,
            &RowFields {
                id: &id,
                account,
                agent_id: &agent,
                item_id: &item_id,
                status: &status,
                sig_account: &sig,
                agent_digest: digest_of(&digests, &agent),
            },
            &data,
        )
        .ok_or_else(|| Error::Other("cannot sign the grant".into()))?;
        c.execute(
            "INSERT INTO grants (id, agent_id, account, item_id, status, data, mac, key_id, mac_ver, sig_account)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2, ?9)
             ON CONFLICT(id) DO UPDATE SET agent_id = ?2, account = ?3, item_id = ?4, status = ?5,
                 data = ?6, mac = ?7, key_id = ?8, mac_ver = 2, sig_account = ?9",
            params![id, agent, account, item_id, status, data, mac, key.id, sig],
        )?;
        self.note_mac(&id, &mac);
        Ok(())
    }

    /// Verifies one row: format version, signature, signer account, replay checks.
    /// `Err(None)`: the signer's keys are not loaded (locked), not an attack.
    fn verify_row(
        &self,
        row: &RawRow,
        digests: &Digests,
    ) -> std::result::Result<(), Option<Invalid>> {
        let sig = self.row_signer(row);
        {
            let known =
                self.known_accounts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !known.is_empty() && !known.contains(&sig) {
                return Err(Some(Invalid::SignerRemoved));
            }
        }
        {
            let ring = self.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys = ring.get(&sig).ok_or(None)?;
            if row.mac_ver != Some(grantsig::MAC_VERSION) {
                return Err(Some(Invalid::Unsigned));
            }
            grantsig::verify(
                keys,
                &RowFields {
                    id: &row.id,
                    account: &row.account,
                    agent_id: &row.agent_id,
                    item_id: &row.item_id,
                    status: &row.status,
                    sig_account: &sig,
                    agent_digest: digest_of(digests, &row.agent_id),
                },
                &row.data,
                row.mac.as_deref(),
                row.key_id.as_deref(),
            )
            .map_err(Some)?;
        }
        let mac = row.mac.as_deref().unwrap_or_default();
        if self
            .tombstones
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&row.id)
        {
            return Err(Some(Invalid::Replayed));
        }
        {
            let min = self.revoked_min.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            // `queue_revocation` writes under the current signer, the row may carry an older
            // one: the strictest minimum of any signer list counts.
            let strictest = min.values().filter_map(|m| m.get(&row.id)).max();
            if let Some(m) = strictest
                && grantsig::rev_of(&row.data) < *m
            {
                return Err(Some(Invalid::Replayed));
            }
        }
        {
            let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match seen.get(&row.id) {
                Some(m) if m != mac => return Err(Some(Invalid::Replayed)),
                Some(_) => {}
                None => {
                    seen.insert(row.id.clone(), mac.to_owned());
                }
            }
        }
        Ok(())
    }

    /// Reads rows and verifies them under one hold of the connection (a concurrent re-signing
    /// cannot make a row look replayed).
    fn read_verified(
        &self,
        clause: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<(RawRow, Verdict)>> {
        let c = self.c();
        let digests = read_digests(&c)?;
        Ok(raw_rows_on(&c, clause, args)?
            .into_iter()
            .map(|r| {
                let v = self.verify_row(&r, &digests);
                (r, v)
            })
            .collect())
    }

    /// Verified grants only: rows of a locked account and rows that do not verify are left out.
    fn grants_where(&self, clause: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Grant>> {
        let mut out = Vec::new();
        for (row, v) in self.read_verified(clause, args)? {
            if v.is_ok() {
                out.push(serde_json::from_str(&row.data)?);
            }
        }
        Ok(out)
    }

    /// One verified grant.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn grant(&self, id: GrantId) -> Result<Option<Grant>> {
        Ok(self.grants_where("WHERE id = ?1", &[&id.to_string()])?.into_iter().next())
    }

    /// All verified grants.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn all_grants(&self) -> Result<Vec<Grant>> {
        self.grants_where("", &[])
    }

    /// Verified grants of an agent.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn grants_for_agent(&self, id: AgentId) -> Result<Vec<Grant>> {
        self.grants_where("WHERE agent_id = ?1", &[&id.to_string()])
    }

    /// Verified active grants.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn active_grants(&self) -> Result<Vec<Grant>> {
        self.grants_where("WHERE status = 'active'", &[])
    }

    /// Verified active grants of an item.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn active_grants_for_item(&self, account: &str, item: Uuid) -> Result<Vec<Grant>> {
        self.grants_where(
            "WHERE status = 'active' AND account = ?1 AND item_id = ?2",
            &[&account, &item.to_string()],
        )
    }

    /// Rows of accounts with loaded keys that do not verify (ADR 0039).
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn invalid_grants(&self) -> Result<Vec<InvalidGrant>> {
        Ok(self
            .read_verified("", &[])?
            .into_iter()
            .filter_map(|(row, v)| match v {
                Err(Some(reason)) => {
                    Some(InvalidGrant { id: row.id, account: row.account, reason })
                }
                _ => None,
            })
            .collect())
    }

    /// Invalid grants not reported yet (each is returned once).
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn unreported_invalid(&self) -> Result<Vec<InvalidGrant>> {
        let mut seen = self.reported.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.invalid_grants()?.into_iter().filter(|g| seen.insert(g.id.clone())).collect())
    }

    /// What verification says about one grant id.
    ///
    /// # Errors
    /// If a query fails.
    pub fn row_state(&self, id: GrantId) -> Result<RowState> {
        Ok(match self.read_verified("WHERE id = ?1", &[&id.to_string()])?.into_iter().next() {
            None => RowState::Missing,
            Some((_, Ok(()))) => RowState::Verified,
            Some((_, Err(None))) => RowState::Locked,
            Some((_, Err(Some(r)))) => RowState::Invalid(r),
        })
    }

    /// Deletes a row that does not verify (needs no signature) and remembers its id. Returns
    /// the row's account and reason, or `None` if the row is missing or verifies.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn delete_if_invalid(&self, id: GrantId) -> Result<Option<InvalidGrant>> {
        let sid = id.to_string();
        let c = self.c();
        let digests = read_digests(&c)?;
        let rows = raw_rows_on(&c, "WHERE id = ?1", &[&sid])?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let Err(Some(reason)) = self.verify_row(&row, &digests) else {
            return Ok(None);
        };
        c.execute("DELETE FROM grants WHERE id = ?1", [&sid])?;
        self.tombstone(&sid);
        Ok(Some(InvalidGrant { id: sid, account: row.account, reason }))
    }

    /// Deletes all rows that do not verify (`account`: only the rows of that account). Rows of
    /// accounts whose keys are not loaded are left alone (cannot tell).
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn purge_invalid(&self, account: Option<&str>) -> Result<Vec<InvalidGrant>> {
        let c = self.c();
        let digests = read_digests(&c)?;
        let mut out = Vec::new();
        for row in raw_rows_on(&c, "", &[])? {
            if account.is_some_and(|a| row.account != a && self.row_signer(&row) != a) {
                continue;
            }
            if let Err(Some(reason)) = self.verify_row(&row, &digests) {
                c.execute("DELETE FROM grants WHERE id = ?1", [&row.id])?;
                self.tombstone(&row.id);
                out.push(InvalidGrant { id: row.id, account: row.account, reason });
            }
        }
        Ok(out)
    }

    /// Number of grant rows of an account (verified or not).
    /// True if any row of `account` carries a signing key id (it was signed once: the account
    /// had a key item before).
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn has_signed_rows(&self, account: &str) -> Result<bool> {
        let ex = self.exec_acct();
        let n: i64 = self.c().query_row(
            &format!("SELECT COUNT(*) FROM grants WHERE key_id IS NOT NULL AND {OWN_ROWS}"),
            params![account, ex],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Number of grant rows of an account, verified or not.
    ///
    /// # Errors
    /// If the query fails.
    pub fn grant_count(&self, account: &str) -> Result<usize> {
        let ex = self.exec_acct();
        let n: i64 = self.c().query_row(
            &format!("SELECT COUNT(*) FROM grants WHERE {OWN_ROWS}"),
            params![account, ex],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Signs the unsigned rows of `account` with its current key. `only`: just those ids, each
    /// with the digest the approver reviewed; a row whose digest differs inside the signing
    /// transaction is refused (`Signed::changed`). `None` signs every unsigned row (only the
    /// run that created the key item does this, ADR 0039). Used by that run and by the
    /// approver's adoption only.
    ///
    /// # Errors
    ///
    /// If the account key is not available (locked) or the database fails.
    pub fn sign_unsigned(
        &self,
        account: &str,
        only: Option<&[(String, String)]>,
    ) -> Result<Signed> {
        let key = self.current_key(account)?;
        let ex = self.exec_acct();
        let mut c = self.c();
        let tx = c.transaction()?;
        let digests = read_digests(&tx)?;
        let rows: Vec<RawRow> = {
            let mut st = tx.prepare(&format!(
                "SELECT {ROW_COLS} FROM grants WHERE {OWN_ROWS} AND {UNSIGNED_ROWS}"
            ))?;
            st.query_map(params![account, ex], RawRow::read)?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut out = Signed::default();
        let mut macs = Vec::new();
        let mut seen_ids = HashSet::new();
        for r in rows {
            let agent_digest = digest_of(&digests, &r.agent_id);
            if let Some(sel) = only {
                let Some((_, want)) = sel.iter().find(|(id, _)| *id == r.id) else {
                    continue;
                };
                seen_ids.insert(r.id.clone());
                if adopt_digest(&r.data, agent_digest) != *want {
                    out.changed.push(r.id);
                    continue;
                }
            }
            let mac = Self::sign_row(&key, &r, account, agent_digest)?;
            tx.execute(
                "UPDATE grants SET mac = ?2, key_id = ?3, mac_ver = 2, sig_account = ?4 WHERE id = ?1",
                params![r.id, mac, key.id, account],
            )?;
            if let Ok(g) = serde_json::from_str::<Grant>(&r.data) {
                out.signed.push(g);
            }
            macs.push((r.id, mac));
        }
        if let Some(sel) = only {
            // Selected rows that are not unsigned any more (or vanished) are reported as changed.
            for (id, _) in sel {
                if !seen_ids.contains(id) {
                    out.changed.push(id.clone());
                }
            }
        }
        tx.commit()?;
        for (id, mac) in macs {
            self.note_mac(&id, &mac);
        }
        Ok(out)
    }

    /// The unsigned rows of `account` (for the approver's adoption), each with its digest.
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn unsigned_rows(&self, account: &str) -> Result<Vec<UnsignedRow>> {
        let ex = self.exec_acct();
        let c = self.c();
        let digests = read_digests(&c)?;
        let mut st = c.prepare(&format!(
            "SELECT {ROW_COLS} FROM grants WHERE {OWN_ROWS} AND {UNSIGNED_ROWS} ORDER BY rowid"
        ))?;
        let rows = st
            .query_map(params![account, ex], RawRow::read)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                Some(UnsignedRow {
                    account: r.account.clone(),
                    digest: adopt_digest(&r.data, digest_of(&digests, &r.agent_id)),
                    grant: serde_json::from_str(&r.data).ok()?,
                })
            })
            .collect())
    }

    /// Re-signs all rows of `account` that verify under the loaded keys with `new`, in one
    /// transaction (rotation, key follow). Rows that do not verify stay as they are: a rotation
    /// does not launder a tampered row.
    ///
    /// # Errors
    ///
    /// If signing or the database fails.
    pub fn resign_account(&self, account: &str, new: &SigningKey) -> Result<Resigned> {
        let ex = self.exec_acct();
        let mut c = self.c();
        let tx = c.transaction()?;
        let digests = read_digests(&tx)?;
        let rows: Vec<RawRow> = {
            let mut st = tx.prepare(&format!("SELECT {ROW_COLS} FROM grants WHERE {OWN_ROWS}"))?;
            st.query_map(params![account, ex], RawRow::read)?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut out = Resigned::default();
        let mut macs = Vec::new();
        for r in &rows {
            if self.verify_row(r, &digests).is_err() {
                out.skipped += 1;
                continue;
            }
            let mac = Self::sign_row(new, r, account, digest_of(&digests, &r.agent_id))?;
            tx.execute(
                "UPDATE grants SET mac = ?2, key_id = ?3, mac_ver = 2, sig_account = ?4 WHERE id = ?1",
                params![r.id, mac, new.id, account],
            )?;
            macs.push((r.id.clone(), mac));
            out.signed += 1;
        }
        tx.commit()?;
        for (id, mac) in macs {
            self.note_mac(&id, &mac);
        }
        Ok(out)
    }

    /// Key ids used by the rows of `account` that verify (rotation recovery, key follow):
    /// rows that do not verify are ignored.
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn key_ids_in_use(&self, account: &str) -> Result<Vec<String>> {
        let ex = self.exec_acct();
        let c = self.c();
        let digests = read_digests(&c)?;
        let mut ids: Vec<String> = Vec::new();
        for r in raw_rows_on(&c, &format!("WHERE {OWN_ROWS}"), &[&account, &ex])? {
            if self.verify_row(&r, &digests).is_ok()
                && let Some(k) = r.key_id
                && !ids.contains(&k)
            {
                ids.push(k);
            }
        }
        Ok(ids)
    }

    /// The raw JSON records of an account's grants (migration backup; grants hold no values).
    ///
    /// # Errors
    ///
    /// If the database query fails or a record is not valid JSON.
    pub fn grant_records(&self, account: &str) -> Result<Vec<serde_json::Value>> {
        let ex = self.exec_acct();
        let c = self.c();
        raw_rows_on(&c, &format!("WHERE {OWN_ROWS}"), &[&account, &ex])?
            .into_iter()
            .map(|r| Ok(serde_json::from_str(&r.data)?))
            .collect()
    }

    /// Every row of an account as a record, signed or not (migration cleanup: ids of the
    /// grants this machine's mirror fields belong to).
    ///
    /// # Errors
    ///
    /// If the database query fails.
    pub fn grants_of_account_unchecked(&self, account: &str) -> Result<Vec<Grant>> {
        let ex = self.exec_acct();
        let c = self.c();
        Ok(raw_rows_on(&c, &format!("WHERE {OWN_ROWS}"), &[&account, &ex])?
            .into_iter()
            .filter_map(|r| serde_json::from_str(&r.data).ok())
            .collect())
    }

    /// Deletes a grant and remembers its id.
    ///
    /// # Errors
    /// If the query fails.
    pub fn delete_grant(&self, id: GrantId) -> Result<()> {
        let sid = id.to_string();
        self.c().execute("DELETE FROM grants WHERE id = ?1", [&sid])?;
        self.tombstone(&sid);
        Ok(())
    }

    /// Deletes all grants of an agent.
    ///
    /// # Errors
    /// If a query fails.
    pub fn delete_grants_of_agent(&self, id: AgentId) -> Result<()> {
        let sid = id.to_string();
        let c = self.c();
        let ids: Vec<String> = {
            let mut st = c.prepare("SELECT id FROM grants WHERE agent_id = ?1")?;
            st.query_map([&sid], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        c.execute("DELETE FROM grants WHERE agent_id = ?1", [&sid])?;
        for i in ids {
            self.tombstone(&i);
        }
        Ok(())
    }
}

/// A stored Send: the public record plus the item it was made from.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredSend {
    /// Public record.
    info: SendInfo,
    /// Source item.
    item_id: Uuid,
}

impl Store {
    // --- sends ---

    /// Inserts or replaces the record of a Send.
    ///
    /// # Errors
    ///
    /// If the database or serialization fails.
    pub fn put_send(&self, info: &SendInfo, item_id: Uuid) -> Result<()> {
        let data = serde_json::to_string(&StoredSend { info: info.clone(), item_id })?;
        let state = serde_json::to_value(info.state)?.as_str().unwrap_or_default().to_owned();
        self.c().execute(
            "INSERT INTO sends (id, agent_id, account, item_id, state, created_at, expires_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET state = ?5, expires_at = ?7, data = ?8",
            params![
                info.id,
                info.agent_id.to_string(),
                info.account.as_str(),
                item_id.to_string(),
                state,
                info.created_at.to_rfc3339(),
                info.expires_at.to_rfc3339(),
                data
            ],
        )?;
        Ok(())
    }

    /// Writes a changed record (state, access count) of a known Send.
    ///
    /// # Errors
    ///
    /// If the database or serialization fails.
    pub fn update_send(&self, info: &SendInfo) -> Result<()> {
        let item_id = self.stored_send(&info.id)?.map(|s| s.item_id);
        match item_id {
            Some(i) => self.put_send(info, i),
            None => Ok(()),
        }
    }

    /// Stored record of a Send.
    fn stored_send(&self, id: &str) -> Result<Option<StoredSend>> {
        let s: Option<String> = self
            .c()
            .query_row("SELECT data FROM sends WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        s.map(|s| serde_json::from_str(&s).map_err(Error::from)).transpose()
    }

    /// One Send.
    ///
    /// # Errors
    /// If the query or decoding fails.
    pub fn send(&self, id: &str) -> Result<Option<SendInfo>> {
        Ok(self.stored_send(id)?.map(|s| s.info))
    }

    /// All Sends, newest first.
    ///
    /// # Errors
    ///
    /// If the database query fails or a record cannot be parsed.
    pub fn sends(&self) -> Result<Vec<SendInfo>> {
        let c = self.c();
        let mut st = c.prepare("SELECT data FROM sends ORDER BY created_at DESC, rowid DESC")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str::<StoredSend>(&r?)?.info);
        }
        Ok(out)
    }
}

/// True if the grant can still be used (not revoked/expired/consumed).
#[must_use]
pub fn is_live(g: &Grant, now: DateTime<Utc>) -> bool {
    g.status == GrantStatus::Active && !g.is_time_expired(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_idempotent_and_meta_works() {
        let s = Store::open_memory().unwrap();
        s.meta_set("k", "v").unwrap();
        assert_eq!(s.meta_get("k").unwrap().as_deref(), Some("v"));
        assert_eq!(s.meta_get("none").unwrap(), None);
    }
}

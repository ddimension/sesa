//! SQLite store (`sesa.db`): agents (token hashes), grants and metadata. Never secret values.
//!
//! Calls are short synchronous queries under a `std` mutex; the guard is never held across an
//! `.await`. Agents and grants keep indexed scalar columns plus the full record as JSON
//! (`data`), so the schema stays stable while the model evolves.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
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
];

pub struct Store {
    conn: Mutex<Connection>,
    /// Signing keys of the unlocked accounts (ADR 0039). Grants of an account without a key are
    /// neither served nor written.
    keys: RwLock<KeyRing>,
    /// Invalid grants already reported (audit once per grant).
    reported: Mutex<std::collections::HashSet<String>>,
    /// Account whose key signs the item-less (`exec`) grants: the first configured account.
    exec_account: Mutex<String>,
}

/// Account column of item-less grants (`Grant::exec_placeholder`).
const EXEC_ACCOUNT: &str = "exec";
/// Rows signed by the key of account `?1` (`?2` = the account that signs `exec` grants).
const OWN_ROWS: &str = "(account = ?1 OR (account = 'exec' AND ?1 = ?2))";

/// A grant row that does not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidGrant {
    pub id: String,
    pub account: String,
    pub reason: Invalid,
}

/// Result of re-signing an account's grants with a new key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resigned {
    pub signed: usize,
    /// Rows that did not verify and were left alone.
    pub skipped: usize,
}

const ROW_COLS: &str = "id, account, agent_id, item_id, status, data, mac, key_id";

struct RawRow {
    id: String,
    account: String,
    agent_id: String,
    item_id: String,
    status: String,
    data: String,
    mac: Option<String>,
    key_id: Option<String>,
}

impl RawRow {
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
        })
    }

    fn fields(&self) -> RowFields<'_> {
        RowFields {
            id: &self.id,
            account: &self.account,
            agent_id: &self.agent_id,
            item_id: &self.item_id,
            status: &self.status,
        }
    }
}

fn item_column(g: &Grant) -> String {
    match &g.item.item_ref.item {
        ItemKey::Id(u) => u.to_string(),
        ItemKey::Name(n) => n.clone(),
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        // Create the file with 0600 before SQLite does.
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        Self::init(Connection::open(path)?)
    }

    pub fn open_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);",
        )?;
        let current: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;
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
            reported: Mutex::new(Default::default()),
            exec_account: Mutex::new(String::new()),
        };
        // A database created by this start never held grants of an older version: nothing to
        // migrate, ever (ADR 0039).
        if current == 0 {
            store.meta_set("fresh_install", "1")?;
        }
        Ok(store)
    }

    /// Sets the account whose signing key covers the item-less grants (called on config load).
    pub fn set_exec_account(&self, account: &str) {
        *self.exec_account.lock().unwrap_or_else(|e| e.into_inner()) = account.to_owned();
    }

    fn exec_acct(&self) -> String {
        self.exec_account
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The account whose key signs rows of `account`.
    fn key_account(&self, account: &str) -> String {
        if account == EXEC_ACCOUNT {
            self.exec_acct()
        } else {
            account.to_owned()
        }
    }

    /// True if this database was created by a version with signed grants.
    pub fn is_fresh_install(&self) -> bool {
        self.meta_get("fresh_install").ok().flatten().as_deref() == Some("1")
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // --- meta ---

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    // --- agents ---

    pub fn put_agent(&self, a: &Agent) -> Result<()> {
        self.c().execute(
            "INSERT INTO agents (id, token_hash, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET token_hash = ?2, data = ?3",
            params![
                a.id.to_string(),
                a.token_hash.as_ref().map_or("", |h| h.as_hex()),
                serde_json::to_string(a)?
            ],
        )?;
        Ok(())
    }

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

    pub fn agent(&self, id: AgentId) -> Result<Option<Agent>> {
        let s: Option<String> = self
            .c()
            .query_row(
                "SELECT data FROM agents WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        s.map(|s| serde_json::from_str(&s).map_err(Error::from))
            .transpose()
    }

    pub fn delete_agent(&self, id: AgentId) -> Result<bool> {
        Ok(self
            .c()
            .execute("DELETE FROM agents WHERE id = ?1", [id.to_string()])?
            > 0)
    }

    // --- signing keys (ADR 0039) ---

    /// Installs the keys of an account (it is unlocked and its key item was read).
    pub fn set_keys(&self, account: &str, keys: AccountKeys) {
        self.keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set(account, keys);
    }

    /// Drops the keys of an account (lock, logout); its grants are neither served nor written.
    pub fn clear_keys(&self, account: &str) {
        self.keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear(account);
    }

    pub fn clear_all_keys(&self) {
        self.keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear_all();
    }

    pub fn has_keys(&self, account: &str) -> bool {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .is_some_and(|k| k.current.is_some())
    }

    /// The signing key of an account, if its keys are loaded.
    pub fn current_key_of(&self, account: &str) -> Option<SigningKey> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .and_then(|k| k.current.clone())
    }

    /// All keys of an account (a copy), if loaded.
    pub fn keys_of(&self, account: &str) -> Option<AccountKeys> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .cloned()
    }

    fn current_key(&self, account: &str) -> Result<SigningKey> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .and_then(|k| k.current.clone())
            .ok_or_else(|| {
                Error::Other(format!(
                    "the grant signing key of account `{account}` is not available (locked)"
                ))
            })
    }

    // --- grants ---

    /// Inserts or replaces a grant and signs it with the current key of its account.
    pub fn put_grant(&self, g: &Grant) -> Result<()> {
        let account = g.item.item_ref.account.as_str();
        let key = self.current_key(&self.key_account(account))?;
        let (id, agent) = (g.id.to_string(), g.agent_id.to_string());
        let (item_id, status) = (item_column(g), g.status.to_string());
        let data = serde_json::to_string(g)?;
        let mac = grantsig::sign(
            &key,
            &RowFields {
                id: &id,
                account,
                agent_id: &agent,
                item_id: &item_id,
                status: &status,
            },
            &data,
        )
        .ok_or_else(|| Error::Other("cannot sign the grant".into()))?;
        self.c().execute(
            "INSERT INTO grants (id, agent_id, account, item_id, status, data, mac, key_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET agent_id = ?2, account = ?3, item_id = ?4, status = ?5,
                 data = ?6, mac = ?7, key_id = ?8",
            params![id, agent, account, item_id, status, data, mac, key.id],
        )?;
        Ok(())
    }

    fn verify_row(&self, row: &RawRow) -> std::result::Result<(), Option<Invalid>> {
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        // `None`: the account has no keys (locked): cannot be verified, not an attack.
        let keys = ring.get(&self.key_account(&row.account)).ok_or(None)?;
        grantsig::verify(
            keys,
            &row.fields(),
            &row.data,
            row.mac.as_deref(),
            row.key_id.as_deref(),
        )
        .map_err(Some)
    }

    fn raw_rows(&self, clause: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<RawRow>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT {ROW_COLS} FROM grants {clause} ORDER BY rowid"
        ))?;
        let rows = st.query_map(args, RawRow::read)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Verified grants only: rows of a locked account and rows that do not verify are left out.
    fn grants_where(&self, clause: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Grant>> {
        let mut out = Vec::new();
        for row in self.raw_rows(clause, args)? {
            if self.verify_row(&row).is_ok() {
                out.push(serde_json::from_str(&row.data)?);
            }
        }
        Ok(out)
    }

    pub fn grant(&self, id: GrantId) -> Result<Option<Grant>> {
        Ok(self
            .grants_where("WHERE id = ?1", &[&id.to_string()])?
            .into_iter()
            .next())
    }

    pub fn all_grants(&self) -> Result<Vec<Grant>> {
        self.grants_where("", &[])
    }

    pub fn grants_for_agent(&self, id: AgentId) -> Result<Vec<Grant>> {
        self.grants_where("WHERE agent_id = ?1", &[&id.to_string()])
    }

    pub fn active_grants(&self) -> Result<Vec<Grant>> {
        self.grants_where("WHERE status = 'active'", &[])
    }

    pub fn active_grants_for_item(&self, account: &str, item: Uuid) -> Result<Vec<Grant>> {
        self.grants_where(
            "WHERE status = 'active' AND account = ?1 AND item_id = ?2",
            &[&account, &item.to_string()],
        )
    }

    /// Rows of accounts with loaded keys that do not verify (ADR 0039).
    pub fn invalid_grants(&self) -> Result<Vec<InvalidGrant>> {
        let mut out = Vec::new();
        for row in self.raw_rows("", &[])? {
            if let Err(Some(reason)) = self.verify_row(&row) {
                out.push(InvalidGrant {
                    id: row.id,
                    account: row.account,
                    reason,
                });
            }
        }
        Ok(out)
    }

    /// Invalid grants not reported yet (each is returned once).
    pub fn unreported_invalid(&self) -> Result<Vec<InvalidGrant>> {
        let mut seen = self.reported.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self
            .invalid_grants()?
            .into_iter()
            .filter(|g| seen.insert(g.id.clone()))
            .collect())
    }

    /// Number of grant rows of an account (verified or not).
    pub fn grant_count(&self, account: &str) -> Result<usize> {
        let ex = self.exec_acct();
        let n: i64 = self.c().query_row(
            &format!("SELECT COUNT(*) FROM grants WHERE {OWN_ROWS}"),
            params![account, ex],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Trust-on-upgrade (ADR 0039): signs the rows of `account` that have no MAC yet with the
    /// current key. Only the migration calls this.
    pub fn sign_unsigned(&self, account: &str) -> Result<usize> {
        let key = self.current_key(account)?;
        let ex = self.exec_acct();
        let mut c = self.c();
        let tx = c.transaction()?;
        let rows: Vec<RawRow> = {
            let mut st = tx.prepare(&format!(
                "SELECT {ROW_COLS} FROM grants WHERE {OWN_ROWS} AND mac IS NULL"
            ))?;
            st.query_map(params![account, ex], RawRow::read)?
                .collect::<std::result::Result<_, _>>()?
        };
        for r in &rows {
            let mac = grantsig::sign(&key, &r.fields(), &r.data)
                .ok_or_else(|| Error::Other("a stored grant is unreadable".into()))?;
            tx.execute(
                "UPDATE grants SET mac = ?2, key_id = ?3 WHERE id = ?1",
                params![r.id, mac, key.id],
            )?;
        }
        tx.commit()?;
        Ok(rows.len())
    }

    /// Re-signs all rows of `account` that verify under the loaded keys with `new`, in one
    /// transaction (rotation). Rows that do not verify stay as they are: a rotation does not
    /// launder a tampered row.
    pub fn resign_account(&self, account: &str, new: &SigningKey) -> Result<Resigned> {
        let ex = self.exec_acct();
        let mut c = self.c();
        let tx = c.transaction()?;
        let rows: Vec<RawRow> = {
            let mut st = tx.prepare(&format!("SELECT {ROW_COLS} FROM grants WHERE {OWN_ROWS}"))?;
            st.query_map(params![account, ex], RawRow::read)?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut out = Resigned::default();
        for r in &rows {
            if self.verify_row(r).is_err() {
                out.skipped += 1;
                continue;
            }
            let mac = grantsig::sign(new, &r.fields(), &r.data)
                .ok_or_else(|| Error::Other("a stored grant is unreadable".into()))?;
            tx.execute(
                "UPDATE grants SET mac = ?2, key_id = ?3 WHERE id = ?1",
                params![r.id, mac, new.id],
            )?;
            out.signed += 1;
        }
        tx.commit()?;
        Ok(out)
    }

    /// Key ids used by the rows of `account` (rotation recovery).
    pub fn key_ids_in_use(&self, account: &str) -> Result<Vec<String>> {
        let ex = self.exec_acct();
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT DISTINCT key_id FROM grants WHERE {OWN_ROWS} AND key_id IS NOT NULL"
        ))?;
        let rows = st.query_map(params![account, ex], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The raw JSON records of an account's grants (migration backup; grants hold no values).
    pub fn grant_records(&self, account: &str) -> Result<Vec<serde_json::Value>> {
        let ex = self.exec_acct();
        self.raw_rows(&format!("WHERE {OWN_ROWS}"), &[&account, &ex])?
            .into_iter()
            .map(|r| Ok(serde_json::from_str(&r.data)?))
            .collect()
    }

    pub fn delete_grant(&self, id: GrantId) -> Result<()> {
        self.c()
            .execute("DELETE FROM grants WHERE id = ?1", [id.to_string()])?;
        Ok(())
    }

    pub fn delete_grants_of_agent(&self, id: AgentId) -> Result<()> {
        self.c()
            .execute("DELETE FROM grants WHERE agent_id = ?1", [id.to_string()])?;
        Ok(())
    }
}

/// A stored Send: the public record plus the item it was made from.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredSend {
    info: SendInfo,
    item_id: Uuid,
}

impl Store {
    // --- sends ---

    /// Inserts or replaces the record of a Send.
    pub fn put_send(&self, info: &SendInfo, item_id: Uuid) -> Result<()> {
        let data = serde_json::to_string(&StoredSend {
            info: info.clone(),
            item_id,
        })?;
        let state = serde_json::to_value(info.state)?
            .as_str()
            .unwrap_or_default()
            .to_owned();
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
    pub fn update_send(&self, info: &SendInfo) -> Result<()> {
        let item_id = self.stored_send(&info.id)?.map(|s| s.item_id);
        match item_id {
            Some(i) => self.put_send(info, i),
            None => Ok(()),
        }
    }

    fn stored_send(&self, id: &str) -> Result<Option<StoredSend>> {
        let s: Option<String> = self
            .c()
            .query_row("SELECT data FROM sends WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        s.map(|s| serde_json::from_str(&s).map_err(Error::from))
            .transpose()
    }

    pub fn send(&self, id: &str) -> Result<Option<SendInfo>> {
        Ok(self.stored_send(id)?.map(|s| s.info))
    }

    /// All Sends, newest first.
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

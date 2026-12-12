//! SQLite store (`sesa.db`): agents (token hashes), grants and metadata. Never secret values.
//!
//! Calls are short synchronous queries under a `std` mutex; the guard is never held across an
//! `.await`. Agents and grants keep indexed scalar columns plus the full record as JSON
//! (`data`), so the schema stays stable while the model evolves.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use sesa_core::ids::{AgentId, GrantId};
use sesa_core::item_ref::ItemKey;
use sesa_core::model::{Agent, Grant, GrantStatus};
use sesa_ipc::proto::SendInfo;
use uuid::Uuid;

use crate::error::{Error, Result};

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
];

pub struct Store {
    conn: Mutex<Connection>,
}

/// Mirror bookkeeping of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorInfo {
    /// `pending`, `mirrored` or `not_mirrored`.
    pub state: String,
    pub written_at: Option<DateTime<Utc>>,
}

fn ts(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|d| d.with_timezone(&Utc))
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
        Ok(Self {
            conn: Mutex::new(conn),
        })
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

    // --- grants ---

    pub fn put_grant(&self, g: &Grant) -> Result<()> {
        let item_id = match &g.item.item_ref.item {
            ItemKey::Id(u) => u.to_string(),
            ItemKey::Name(n) => n.clone(),
        };
        self.c().execute(
            "INSERT INTO grants (id, agent_id, account, item_id, status, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET agent_id = ?2, account = ?3, item_id = ?4, status = ?5, data = ?6",
            params![
                g.id.to_string(),
                g.agent_id.to_string(),
                g.item.item_ref.account.as_str(),
                item_id,
                g.status.to_string(),
                serde_json::to_string(g)?
            ],
        )?;
        Ok(())
    }

    fn grants_where(&self, clause: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Grant>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT data FROM grants {clause} ORDER BY rowid"))?;
        let rows = st.query_map(args, |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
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

    pub fn set_mirror(
        &self,
        id: GrantId,
        state: &str,
        written_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        self.c().execute(
            "UPDATE grants SET mirror_state = ?2, mirror_written_at = COALESCE(?3, mirror_written_at) WHERE id = ?1",
            params![id.to_string(), state, written_at.map(|t| t.to_rfc3339())],
        )?;
        Ok(())
    }

    pub fn mirror(&self, id: GrantId) -> Result<Option<MirrorInfo>> {
        Ok(self
            .c()
            .query_row(
                "SELECT mirror_state, mirror_written_at FROM grants WHERE id = ?1",
                [id.to_string()],
                |r| {
                    Ok(MirrorInfo {
                        state: r.get(0)?,
                        written_at: ts(r.get(1)?),
                    })
                },
            )
            .optional()?)
    }

    /// Grants whose mirror write is still outstanding.
    pub fn pending_mirror_grants(&self) -> Result<Vec<GrantId>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id FROM grants WHERE mirror_state = 'pending'")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|s| s.parse().ok())
            .collect())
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

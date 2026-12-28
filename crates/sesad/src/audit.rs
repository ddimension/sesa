//! Append-only audit log (JSON lines, 0600) with live broadcast to subscribed approvers.
//! Entries never contain secret values.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sesa_core::model::AuditEvent;
use sesa_ipc::proto::Event;

use crate::stats::Stats;
use tokio::sync::broadcast;

/// Audit log writer and broadcaster.
pub struct Audit {
    /// Log file, opened for append.
    file: Mutex<File>,
    /// Path of the log, for reading it back.
    path: PathBuf,
    /// Events for subscribed approvers.
    events: broadcast::Sender<Event>,
    /// Incremental counters for the status report.
    pub(crate) stats: Stats,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit").field("path", &self.path).finish_non_exhaustive()
    }
}

impl Audit {
    /// Opens or creates the log with mode 0600.
    ///
    /// # Errors
    /// The log file cannot be opened.
    pub fn open(path: &Path, events: broadcast::Sender<Event>) -> std::io::Result<Self> {
        let file = crate::os::private_options().create(true).append(true).open(path)?;
        let stats = Stats::load(path, chrono::Utc::now());
        Ok(Self { stats, file: Mutex::new(file), path: path.to_owned(), events })
    }

    /// Appends and broadcasts an event; write errors are only logged.
    pub fn record(&self, ev: AuditEvent) {
        match serde_json::to_string(&ev) {
            Ok(line) => {
                let mut f = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Err(e) = writeln!(f, "{line}").and_then(|()| f.flush()) {
                    tracing::error!("audit write failed: {e}");
                }
            }
            Err(e) => tracing::error!("audit serialization failed: {e}"),
        }
        self.stats.record(&ev);
        tracing::info!(kind = ?ev.kind, "audit");
        let _ = self.events.send(Event::Audit { event: ev }); // no subscribers is fine
    }

    /// Last `n` events (oldest first).
    pub fn tail(&self, n: usize) -> Vec<AuditEvent> {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let all: Vec<AuditEvent> =
            text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let start = all.len().saturating_sub(n);
        all[start..].to_vec()
    }
}

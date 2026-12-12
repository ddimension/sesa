//! Append-only audit log (JSON lines, 0600) with live broadcast to subscribed approvers.
//! Entries never contain secret values.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sesa_core::model::AuditEvent;
use sesa_ipc::proto::Event;

use crate::stats::Stats;
use tokio::sync::broadcast;

pub struct Audit {
    file: Mutex<File>,
    path: PathBuf,
    events: broadcast::Sender<Event>,
    /// Incremental counters for the status report.
    pub(crate) stats: Stats,
}

impl Audit {
    pub fn open(path: &Path, events: broadcast::Sender<Event>) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let stats = Stats::load(path, chrono::Utc::now());
        Ok(Self {
            stats,
            file: Mutex::new(file),
            path: path.to_owned(),
            events,
        })
    }

    pub fn record(&self, ev: AuditEvent) {
        match serde_json::to_string(&ev) {
            Ok(line) => {
                let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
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
        let all: Vec<AuditEvent> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        let start = all.len().saturating_sub(n);
        all[start..].to_vec()
    }
}

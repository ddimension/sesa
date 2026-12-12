//! Connection to `sesad` as approver: reconnect with backoff, pending queue and event fan-out.
//! Independent of Tauri (the UI side is behind [`UiSink`]), so it is tested in-process.

use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::Serialize;
use sesa_client::proto::{ApprovalOutcome, ClientKind, Event, PendingApproval};
use sesa_client::{Client, Resolved};
use sesa_core::ids::RequestId;
use tokio::sync::broadcast::error::RecvError;

use crate::logic::{PendingQueue, backoff};

/// State of the daemon connection as shown in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnState {
    Connecting,
    Connected,
    /// The daemon cannot be reached; a retry follows after `retry_in_secs`.
    Disconnected {
        error: String,
        retry_in_secs: u64,
    },
}

/// Receiver of everything the UI layer reacts to. Called from the connection task; must not
/// block.
pub trait UiSink: Send + Sync + 'static {
    fn connection(&self, state: &ConnState);
    /// The pending queue changed (also called with an empty list on disconnect).
    fn queue(&self, pending: &[PendingApproval]);
    /// A request that was not known before (live event or found while syncing).
    fn new_request(&self, p: &PendingApproval);
    /// Every daemon event, forwarded to the frontend.
    fn event(&self, ev: &Event);
}

pub struct Core {
    pub paths: Resolved,
    sink: Arc<dyn UiSink>,
    client: RwLock<Option<Client>>,
    queue: Mutex<PendingQueue>,
    conn: Mutex<ConnState>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Core {
    pub fn new(paths: Resolved, sink: Arc<dyn UiSink>) -> Arc<Self> {
        Arc::new(Self {
            paths,
            sink,
            client: RwLock::new(None),
            queue: Mutex::new(PendingQueue::default()),
            conn: Mutex::new(ConnState::Connecting),
        })
    }

    pub fn conn_state(&self) -> ConnState {
        lock(&self.conn).clone()
    }

    pub fn pending(&self) -> Vec<PendingApproval> {
        lock(&self.queue).to_vec()
    }

    pub fn pending_by_id(&self, id: RequestId) -> Option<PendingApproval> {
        lock(&self.queue).to_vec().into_iter().find(|p| p.id == id)
    }

    /// The live connection, or an error message for the UI.
    pub fn client(&self) -> Result<Client, String> {
        self.client
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|c| !c.is_closed())
            .ok_or_else(|| "sesad is not running or not reachable".to_owned())
    }

    fn set_conn(&self, st: ConnState) {
        *lock(&self.conn) = st.clone();
        self.sink.connection(&st);
    }

    fn queue_changed(&self) {
        let v = self.pending();
        self.sink.queue(&v);
    }

    /// Connection loop: runs until the task is dropped.
    pub async fn run(self: Arc<Self>) {
        let mut attempt = 0u32;
        loop {
            let (err, was_connected) = self.session().await;
            *self.client.write().unwrap_or_else(PoisonError::into_inner) = None;
            lock(&self.queue).clear();
            self.queue_changed();
            attempt = if was_connected { 0 } else { attempt + 1 };
            let wait = backoff(attempt);
            self.set_conn(ConnState::Disconnected {
                error: err,
                retry_in_secs: wait.as_secs(),
            });
            tokio::time::sleep(wait).await;
            self.set_conn(ConnState::Connecting);
        }
    }

    /// One connection; returns the reason it ended and whether it was ever established.
    async fn session(&self) -> (String, bool) {
        let client = match Client::connect_approver(
            &self.paths.socket,
            &self.paths.state_dir,
            ClientKind::Gui,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return (e.to_string(), false),
        };
        let mut rx = match client.subscribe().await {
            Ok(rx) => rx,
            Err(e) => return (e.to_string(), false),
        };
        *self.client.write().unwrap_or_else(PoisonError::into_inner) = Some(client.clone());
        self.set_conn(ConnState::Connected);
        if let Err(e) = self.sync(&client).await {
            return (e, true);
        }
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(ev) => self.handle(ev),
                    Err(RecvError::Lagged(_)) => {
                        if let Err(e) = self.sync(&client).await { return (e, true); }
                    }
                    Err(RecvError::Closed) => return ("connection closed by the daemon".into(), true),
                },
                _ = tick.tick() => if client.is_closed() {
                    return ("connection closed by the daemon".into(), true);
                },
            }
        }
    }

    async fn sync(&self, client: &Client) -> Result<(), String> {
        let list = client.list_pending().await.map_err(|e| e.to_string())?;
        let new = lock(&self.queue).replace(list);
        for p in &new {
            self.sink.new_request(p);
        }
        self.queue_changed();
        Ok(())
    }

    fn handle(&self, ev: Event) {
        match &ev {
            Event::NewApprovalRequest { pending } => {
                if lock(&self.queue).push((**pending).clone()) {
                    self.sink.new_request(pending);
                    self.queue_changed();
                }
            }
            Event::ApprovalResolved { request_id, .. } if lock(&self.queue).remove(*request_id) => {
                self.queue_changed();
            }
            _ => {}
        }
        self.sink.event(&ev);
    }
}

/// Short text for logs.
pub fn outcome_text(o: ApprovalOutcome) -> &'static str {
    match o {
        ApprovalOutcome::Approved => "approved",
        ApprovalOutcome::Denied => "denied",
        ApprovalOutcome::TimedOut => "timed out",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Utc;
    use sesa_client::DecideParams;
    use sesa_core::config::Config;
    use sesad::accounts::MockFactory;
    use sesad::{Daemon, DaemonOptions, TestClock};

    #[derive(Default)]
    struct Rec {
        conns: Mutex<Vec<ConnState>>,
        new: AtomicUsize,
        queue_len: AtomicUsize,
        events: Mutex<Vec<&'static str>>,
    }
    impl UiSink for Rec {
        fn connection(&self, s: &ConnState) {
            lock(&self.conns).push(s.clone());
        }
        fn queue(&self, p: &[PendingApproval]) {
            self.queue_len.store(p.len(), Ordering::SeqCst);
        }
        fn new_request(&self, _: &PendingApproval) {
            self.new.fetch_add(1, Ordering::SeqCst);
        }
        fn event(&self, ev: &Event) {
            lock(&self.events).push(ev.type_name());
        }
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        for _ in 0..100 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timeout waiting for {what}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connects_tracks_pending_and_reconnects() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = "[[instance]]\nid = \"home\"\nurl = \"https://vault.home.example\"\n\
                   [[account]]\nid = \"alice\"\ninstance = \"home\"\nemail = \"a@h.example\"\nauth = \"password\"\ndefault = true\n\
                   [approver]\ncli_presence = \"off\"\n";
        let mk = || {
            let mut o = DaemonOptions::new(
                Config::from_toml_str(cfg).unwrap(),
                dir.path().join("state"),
                dir.path().join("run/sesad.sock"),
                Arc::new(MockFactory::default()),
            );
            o.clock = Arc::new(TestClock::new(Utc::now()));
            o.pairing_min_interval = Duration::ZERO;
            o
        };

        // Daemon not running: the GUI shows the disconnected state and keeps retrying.
        let paths = Resolved {
            config_file: dir.path().join("config.toml"),
            socket: dir.path().join("run/sesad.sock"),
            state_dir: dir.path().join("state"),
            config: None,
            autostart: false,
        };
        let rec = Arc::new(Rec::default());
        let core = Core::new(paths, rec.clone());
        let task = tokio::spawn(core.clone().run());
        until("disconnected", || {
            lock(&rec.conns)
                .iter()
                .any(|c| matches!(c, ConnState::Disconnected { .. }))
        })
        .await;
        assert!(core.client().is_err());

        // Daemon appears: connected, a pairing request shows up in the queue.
        // The daemon runs on its own runtime so that dropping it closes all connections.
        let drt = tokio::runtime::Runtime::new().unwrap();
        let opts = mk();
        let daemon = drt
            .spawn(async move { Daemon::start(opts).await.unwrap() })
            .await
            .unwrap();
        until("connected", || core.conn_state() == ConnState::Connected).await;
        let agent = Client::connect_pairing(daemon.socket_path(), "agent-x", ClientKind::Cli)
            .await
            .unwrap();
        let (rid, _code) = agent.pair_start("agent-x").await.unwrap();
        until("pending", || core.pending().len() == 1).await;
        assert_eq!(rec.new.load(Ordering::SeqCst), 1);
        assert_eq!(rec.queue_len.load(Ordering::SeqCst), 1);

        // Decide through the live client: the queue empties via ApprovalResolved.
        core.client()
            .unwrap()
            .decide(DecideParams::deny(core.pending()[0].id))
            .await
            .unwrap();
        until("resolved", || core.pending().is_empty()).await;
        assert!(lock(&rec.events).contains(&"approval_resolved"));
        let _ = rid;

        // Daemon goes away: a new disconnected state is reported.
        let count = || {
            lock(&rec.conns)
                .iter()
                .filter(|c| matches!(c, ConnState::Disconnected { .. }))
                .count()
        };
        let before = count();
        drop(agent);
        drt.shutdown_background();
        drop(daemon);
        until("disconnected again", || count() > before).await;
        task.abort();
    }
}

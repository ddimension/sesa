//! Connection to `sesad` as approver: reconnect with backoff, pending queue and event fan-out.
//! Independent of Tauri (the UI side is behind [`UiSink`]), so it is tested in-process.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::Serialize;
use sesa_client::proto::{ApprovalOutcome, ClientKind, Event, PendingApproval};
use sesa_client::{Client, Resolved};
use sesa_core::ids::RequestId;
use tokio::sync::broadcast::error::RecvError;

use crate::logic::{PendingQueue, backoff};
use crate::source::{Source, check_attached};

/// State of the daemon connection as shown in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnState {
    /// A connection attempt is running.
    Connecting,
    /// Approver connection is up.
    Connected,
    /// The daemon cannot be reached; a retry follows after `retry_in_secs`.
    Disconnected {
        /// Why the last attempt or connection ended.
        error: String,
        /// Seconds until the next attempt.
        retry_in_secs: u64,
    },
}

/// Receiver of everything the UI layer reacts to. Called from the connection task; must not
/// block.
pub trait UiSink: Send + Sync + 'static {
    /// The daemon connection changed its state.
    fn connection(&self, state: &ConnState);
    /// The pending queue changed (also called with an empty list on disconnect).
    fn queue(&self, pending: &[PendingApproval]);
    /// A request that was not known before (live event or found while syncing).
    fn new_request(&self, p: &PendingApproval);
    /// Every daemon event, forwarded to the frontend.
    fn event(&self, ev: &Event);
    /// The approvals waiting on attached hubs changed (hub name to pending list; ADR 0028).
    fn hub_queue(&self, _pending: &BTreeMap<String, Vec<PendingApproval>>) {}
    /// A new approval request on the attached hub `hub`.
    fn hub_request(&self, _hub: &str, _p: &PendingApproval) {}
}

/// Daemon connection state shared by the connection task and the commands.
pub struct Core {
    /// Socket, state directory and configuration in use.
    pub paths: Resolved,
    /// UI side that is told about changes.
    sink: Arc<dyn UiSink>,
    /// Live approver connection to the local daemon.
    client: RwLock<Option<Client>>,
    /// Approvals waiting on this computer.
    queue: Mutex<PendingQueue>,
    /// Last reported connection state.
    conn: Mutex<ConnState>,
    /// One connection per attached hub that talks to it through the local daemon (ADR 0028).
    hub_clients: Mutex<HashMap<String, Client>>,
    /// Approvals waiting on the attached hubs. Kept apart from `queue`: a decision on them goes
    /// to the hub (`hub_decide`), never to this computer's daemon.
    hub_pending: Mutex<BTreeMap<String, Vec<PendingApproval>>>,
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core").field("socket", &self.paths.socket).finish_non_exhaustive()
    }
}

/// Locks `m`, ignoring poisoning.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Core {
    /// Core that is not connected until [`Core::run`] is spawned.
    pub fn new(paths: Resolved, sink: Arc<dyn UiSink>) -> Arc<Self> {
        Arc::new(Self {
            paths,
            sink,
            client: RwLock::new(None),
            queue: Mutex::new(PendingQueue::default()),
            conn: Mutex::new(ConnState::Connecting),
            hub_clients: Mutex::new(HashMap::new()),
            hub_pending: Mutex::new(BTreeMap::new()),
        })
    }

    /// Snapshot of the approvals waiting on the attached hubs, by hub name.
    pub fn hub_pending_all(&self) -> BTreeMap<String, Vec<PendingApproval>> {
        lock(&self.hub_pending).clone()
    }

    /// Connection that talks to the attached hub `hub` through the local daemon.
    ///
    /// # Errors
    /// The local daemon cannot be reached.
    pub async fn hub_client(&self, hub: &str) -> Result<Client, String> {
        if let Some(c) = lock(&self.hub_clients).get(hub).filter(|c| !c.is_closed()) {
            return Ok(c.clone());
        }
        let c =
            Client::connect_approver(&self.paths.socket, &self.paths.state_dir, ClientKind::Gui)
                .await
                .map_err(|e| e.to_string())?;
        c.set_target(hub);
        lock(&self.hub_clients).insert(hub.to_owned(), c.clone());
        Ok(c)
    }

    /// Passes the current hub lists to the UI.
    fn hub_queue_changed(&self) {
        let m = self.hub_pending_all();
        self.sink.hub_queue(&m);
    }

    /// Reads the pending approvals of `hub` (empty when it cannot be reached).
    pub async fn sync_hub(&self, hub: &str) {
        let list = match self.hub_client(hub).await {
            Ok(c) => c.list_pending().await.unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        self.set_hub_list(hub, list);
    }

    /// Stores a hub's pending list and announces the requests that are new.
    fn set_hub_list(&self, hub: &str, list: Vec<PendingApproval>) {
        let new: Vec<PendingApproval> = {
            let mut m = lock(&self.hub_pending);
            let old = m.get(hub).cloned().unwrap_or_default();
            let new = list.iter().filter(|p| !old.iter().any(|o| o.id == p.id)).cloned().collect();
            if list.is_empty() {
                m.remove(hub);
            } else {
                m.insert(hub.to_owned(), list);
            }
            new
        };
        for p in &new {
            self.sink.hub_request(hub, p);
        }
        self.hub_queue_changed();
    }

    /// Connection to the daemon that owns `source` (`None` / `local`: this computer; otherwise
    /// an attached hub, through the local daemon). Unknown or unreachable hubs give a clear
    /// error (package A1b).
    ///
    /// # Errors
    /// The name is invalid, the hub is not attached or the local daemon cannot be reached.
    pub async fn client_for(&self, source: Option<&str>) -> Result<Client, String> {
        match Source::parse(source)? {
            Source::Local => self.client(),
            Source::Hub(h) => {
                let (_, targets) = self.client()?.hub_targets().await.map_err(|e| e.to_string())?;
                check_attached(&targets, &h)?;
                self.hub_client(&h).await
            }
        }
    }

    /// Approvals waiting at `source`.
    pub fn pending_of(&self, source: &Source) -> Vec<PendingApproval> {
        match source {
            Source::Local => self.pending(),
            Source::Hub(h) => lock(&self.hub_pending).get(h).cloned().unwrap_or_default(),
        }
    }

    /// A pending request of `source` by id (`None` for an unknown source or request).
    pub fn pending_in(&self, source: Option<&str>, id: RequestId) -> Option<PendingApproval> {
        let src = Source::parse(source).ok()?;
        self.pending_of(&src).into_iter().find(|p| p.id == id)
    }

    /// Current connection state.
    pub fn conn_state(&self) -> ConnState {
        lock(&self.conn).clone()
    }

    /// Approvals waiting on this computer.
    pub fn pending(&self) -> Vec<PendingApproval> {
        lock(&self.queue).to_vec()
    }

    /// A request of this computer by id.
    pub fn pending_by_id(&self, id: RequestId) -> Option<PendingApproval> {
        lock(&self.queue).to_vec().into_iter().find(|p| p.id == id)
    }

    /// The live connection, or an error message for the UI.
    ///
    /// # Errors
    /// `sesad` is not running or the connection is closed.
    pub fn client(&self) -> Result<Client, String> {
        let client = self
            .client
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|c| !c.is_closed())
            .ok_or_else(|| "sesad is not running or not reachable".to_owned())?;
        // A request may make the daemon ask for Windows Hello (`[approver] hello_confirm`);
        // let that dialog come to the front.
        #[cfg(windows)]
        if let Some(pid) = client.daemon_pid() {
            crate::os::allow_foreground(pid);
        }
        Ok(client)
    }

    /// Records and announces a connection state.
    fn set_conn(&self, st: &ConnState) {
        lock(&self.conn).clone_from(st);
        self.sink.connection(st);
    }

    /// Passes the current local queue to the UI.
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
            lock(&self.hub_clients).clear();
            lock(&self.hub_pending).clear();
            self.queue_changed();
            self.hub_queue_changed();
            attempt = if was_connected { 0 } else { attempt + 1 };
            let wait = backoff(attempt);
            self.set_conn(&ConnState::Disconnected { error: err, retry_in_secs: wait.as_secs() });
            tokio::time::sleep(wait).await;
            self.set_conn(&ConnState::Connecting);
        }
    }

    /// One connection; returns the reason it ended and whether it was ever established.
    async fn session(self: &Arc<Self>) -> (String, bool) {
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
        self.set_conn(&ConnState::Connected);
        if let Err(e) = self.sync(&client).await {
            return (e, true);
        }
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(ev) => self.handle(&ev),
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

    /// Re-reads the pending approvals of this computer and the attached hubs.
    async fn sync(&self, client: &Client) -> Result<(), String> {
        let list = client.list_pending().await.map_err(|e| e.to_string())?;
        let new = lock(&self.queue).replace(list);
        for p in &new {
            self.sink.new_request(p);
        }
        self.queue_changed();
        // Attached hubs: read their pending approvals now.
        if let Ok((_, targets)) = client.hub_targets().await {
            for t in targets.iter().filter(|t| t.state == "attached") {
                self.sync_hub(&t.name).await;
            }
        }
        Ok(())
    }

    /// Hub events: approvals of attached hubs are tracked per hub; the link state triggers a
    /// refresh of the hub's list.
    fn handle_hub(self: &Arc<Self>, ev: &Event) {
        match ev {
            Event::Hub { hub, event } => match &**event {
                Event::NewApprovalRequest { pending } => {
                    let mut list = lock(&self.hub_pending).get(hub).cloned().unwrap_or_default();
                    if !list.iter().any(|p| p.id == pending.id) {
                        list.push((**pending).clone());
                        self.set_hub_list(hub, list);
                    }
                }
                // the local model review of a request on the hub finished: swap in the new version
                Event::ApprovalUpdated { pending } => {
                    let mut list = lock(&self.hub_pending).get(hub).cloned().unwrap_or_default();
                    if let Some(x) = list.iter_mut().find(|p| p.id == pending.id) {
                        *x = (**pending).clone();
                        self.set_hub_list(hub, list);
                    }
                }
                Event::ApprovalResolved { request_id, .. }
                | Event::ApprovalDecidedBy { request_id, .. } => {
                    let mut list = lock(&self.hub_pending).get(hub).cloned().unwrap_or_default();
                    let before = list.len();
                    list.retain(|p| p.id != *request_id);
                    if list.len() != before {
                        self.set_hub_list(hub, list);
                    }
                }
                _ => {}
            },
            Event::HubState { target } => {
                let (core, name, attached) =
                    (self.clone(), target.name.clone(), target.state == "attached");
                tokio::spawn(async move {
                    if attached {
                        core.sync_hub(&name).await;
                    } else {
                        core.set_hub_list(&name, Vec::new());
                    }
                });
            }
            _ => {}
        }
    }

    /// Applies a daemon event to the queues and forwards it to the UI.
    fn handle(self: &Arc<Self>, ev: &Event) {
        self.handle_hub(ev);
        match ev {
            Event::NewApprovalRequest { pending } => {
                if lock(&self.queue).push((**pending).clone()) {
                    self.sink.new_request(pending);
                    self.queue_changed();
                }
            }
            Event::ApprovalUpdated { pending } if lock(&self.queue).update((**pending).clone()) => {
                self.queue_changed();
            }
            Event::ApprovalResolved { request_id, .. } if lock(&self.queue).remove(*request_id) => {
                self.queue_changed();
            }
            _ => {}
        }
        self.sink.event(ev);
    }
}

/// Short text for logs.
#[must_use]
pub const fn outcome_text(o: ApprovalOutcome) -> &'static str {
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
            lock(&rec.conns).iter().any(|c| matches!(c, ConnState::Disconnected { .. }))
        })
        .await;
        assert!(core.client().is_err());

        // Daemon appears: connected, a pairing request shows up in the queue.
        // The daemon runs on its own runtime so that dropping it closes all connections.
        let drt = tokio::runtime::Runtime::new().unwrap();
        let opts = mk();
        let daemon = drt.spawn(async move { Daemon::start(opts).await.unwrap() }).await.unwrap();
        until("connected", || core.conn_state() == ConnState::Connected).await;
        let agent = Client::connect_pairing(daemon.socket_path(), "agent-x", ClientKind::Cli)
            .await
            .unwrap();
        let (rid, _code) = agent.pair_start("agent-x").await.unwrap();
        until("pending", || core.pending().len() == 1).await;
        assert_eq!(rec.new.load(Ordering::SeqCst), 1);
        assert_eq!(rec.queue_len.load(Ordering::SeqCst), 1);

        // Decide through the live client: the queue empties via ApprovalResolved.
        core.client().unwrap().decide(DecideParams::deny(core.pending()[0].id)).await.unwrap();
        until("resolved", || core.pending().is_empty()).await;
        // the queue may empty through a resync before the event is recorded
        until("approval_resolved event", || lock(&rec.events).contains(&"approval_resolved")).await;
        let _ = rid;

        // Daemon goes away: a new disconnected state is reported.
        let count = || {
            lock(&rec.conns).iter().filter(|c| matches!(c, ConnState::Disconnected { .. })).count()
        };
        let before = count();
        drop(agent);
        drt.shutdown_background();
        drop(daemon);
        until("disconnected again", || count() > before).await;
        task.abort();
    }
}

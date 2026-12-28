//! Sync control: keeps the vault cache fresh without hammering the server.
//!
//! * [`Gate`]: at most one full sync per account at a time; callers that arrive while one runs
//!   share its result. Automatic requests are additionally spaced by [`MIN_FULL_SYNC_INTERVAL`]
//!   and coalesced into one run at the end of the window. An explicit request (`force`) runs
//!   immediately (but still single-flight).
//! * [`RefreshQueue`]: `Changed` notifications are collected for [`DEBOUNCE`], then refreshed one
//!   by one (more than [`MAX_BATCH`] ids: one full sync). A refresh that fails with a server or
//!   network error stays queued and is retried with backoff; it never turns into a full sync.
//! * Revision check: `GET /api/accounts/revision-date` tells whether anything changed since the
//!   last full sync; a poll loop uses it while the notification hub is not connected.
//!
//! Everything talks to the server through [`SyncOps`], so the logic is tested with a fake.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use sesa_backend::{BackendError, Result};
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;
use uuid::Uuid;

/// Automatic full syncs of one account are at least this far apart.
pub const MIN_FULL_SYNC_INTERVAL: Duration = Duration::from_secs(60);
/// `Changed` notifications are collected this long before the items are refreshed.
pub const DEBOUNCE: Duration = Duration::from_secs(2);
/// More pending ids than this are replaced by one full sync.
pub const MAX_BATCH: usize = 50;
/// First retry delay of a failed item refresh (doubles up to [`RETRY_MAX`]).
pub const RETRY_BASE: Duration = Duration::from_secs(30);
/// Upper bound of the retry backoff.
pub const RETRY_MAX: Duration = Duration::from_secs(300);
/// Longest wait between notification hub handshakes.
pub const HUB_RETRY_MAX: Duration = Duration::from_secs(300);

/// What the sync control needs from the backend.
#[async_trait]
pub trait SyncOps: Send + Sync + 'static {
    /// `GET /api/accounts/revision-date` (epoch milliseconds).
    async fn revision(&self) -> Result<i64>;
    /// Fetches everything and rebuilds the cache (also records the revision it started from
    /// through [`SyncCtl::note_synced`]).
    async fn full_sync(&self) -> Result<()>;
    /// Re-reads one item (a vanished item is removed from the cache and counts as success).
    async fn refresh_one(&self, id: Uuid) -> Result<()>;
    /// The notification hub is connected (no polling needed).
    fn hub_connected(&self) -> bool;
    /// Tells the subscribers that the cache was rebuilt.
    fn announce_full_sync(&self);
}

/// Delay before the next notification hub handshake after `failures` consecutive failures
/// (1 s, 2 s, 4 s, ... up to five minutes).
pub fn hub_retry_delay(failures: u32) -> Duration {
    let n = failures.saturating_sub(1).min(16);
    Duration::from_secs(1u64 << n).min(HUB_RETRY_MAX)
}

/// Delay before retry number `attempts` (0 = first retry) of a failed item refresh.
pub fn refresh_retry_delay(attempts: u32) -> Duration {
    RETRY_BASE.saturating_mul(1u32 << attempts.min(10)).min(RETRY_MAX)
}

/// Counters shared by waiting callers.
#[derive(Default)]
struct GateState {
    /// Full syncs started so far.
    starts: u64,
    /// Full syncs finished so far.
    done: u64,
    /// End of the last run; starts the minimum-interval window.
    last_end: Option<Instant>,
    /// Error text of the last finished run (`None` = success).
    last_err: Option<String>,
}

/// Single-flight full sync with a minimum interval.
#[derive(Default)]
pub struct Gate {
    /// Held while a full sync runs.
    run_lock: Mutex<()>,
    /// Counters, never locked across an await.
    st: StdMutex<GateState>,
}

impl Gate {
    /// Locks the counters, ignoring poisoning.
    fn st(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.st.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records a sync that happened outside the gate (unlock) so the window starts there.
    pub fn mark(&self) {
        self.st().last_end = Some(Instant::now());
    }

    /// Result of the run a caller waited for.
    fn shared(&self) -> Result<()> {
        match self.st().last_err.clone() {
            None => Ok(()),
            Some(m) => Err(BackendError::Internal(m)),
        }
    }

    /// Runs `f` and records its result.
    async fn execute<F, Fut>(&self, f: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        self.st().starts += 1;
        let r = f().await;
        let mut st = self.st();
        st.done += 1;
        st.last_end = Some(Instant::now());
        st.last_err = r.as_ref().err().map(std::string::ToString::to_string);
        r
    }

    /// Runs `f` as the full sync.
    ///
    /// `force`: no waiting for the window; a caller that arrives while a run is in progress
    /// awaits that run and shares its result. Otherwise the call waits until
    /// [`MIN_FULL_SYNC_INTERVAL`] after the previous run; callers that waited while another run
    /// started after their arrival share that run (so a burst of requests is one run).
    pub async fn run<F, Fut>(&self, force: bool, f: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let (arrival_starts, arrival_done) = {
            let st = self.st();
            (st.starts, st.done)
        };
        if force {
            let was_running = self.run_lock.try_lock().is_err();
            let _g = self.run_lock.lock().await;
            if was_running && self.st().done != arrival_done {
                return self.shared();
            }
            return self.execute(f).await;
        }
        loop {
            let wait = self
                .st()
                .last_end
                .map(|e| e + MIN_FULL_SYNC_INTERVAL)
                .filter(|d| *d > Instant::now());
            if let Some(d) = wait {
                tokio::time::sleep_until(d).await;
            }
            let _g = self.run_lock.lock().await;
            {
                let st = self.st();
                if st.starts > arrival_starts {
                    drop(st);
                    return self.shared();
                }
                if st.last_end.is_some_and(|e| e + MIN_FULL_SYNC_INTERVAL > Instant::now()) {
                    continue;
                }
            }
            return self.execute(f).await;
        }
    }
}

/// A queued refresh.
struct Entry {
    /// Not refreshed before this time.
    due: Instant,
    /// Failed tries so far.
    attempts: u32,
    /// When queued, to drop entries a later full sync covered.
    added: Instant,
}

/// Ids waiting for a refresh (debounce window or retry).
#[derive(Default)]
pub struct RefreshQueue {
    /// Pending ids.
    map: StdMutex<HashMap<Uuid, Entry>>,
    /// Wakes the worker.
    notify: Notify,
}

impl RefreshQueue {
    /// Locks the queue, ignoring poisoning.
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Entry>> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A `Changed` notification: refresh `id` at the end of the current debounce window.
    pub fn add(&self, id: Uuid) {
        let now = Instant::now();
        {
            let mut m = self.map();
            let due = m
                .values()
                .filter(|e| e.attempts == 0 && e.due > now)
                .map(|e| e.due)
                .min()
                .unwrap_or(now + DEBOUNCE);
            m.insert(id, Entry { due, attempts: 0, added: now });
        }
        self.notify.notify_one();
    }

    /// Drops a queued refresh.
    pub fn remove(&self, id: Uuid) {
        self.map().remove(&id);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map().len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Earliest due time.
    fn next_due(&self) -> Option<Instant> {
        self.map().values().map(|e| e.due).min()
    }

    /// Removes and returns the ids that are due (with their retry count).
    fn take_due(&self, now: Instant) -> Vec<(Uuid, u32)> {
        let mut m = self.map();
        let ids: Vec<Uuid> = m.iter().filter(|(_, e)| e.due <= now).map(|(k, _)| *k).collect();
        let mut out: Vec<(Uuid, u32)> =
            ids.into_iter().filter_map(|id| m.remove(&id).map(|e| (id, e.attempts))).collect();
        out.sort();
        out
    }

    /// Puts a failed id back, unless a newer notification for it arrived meanwhile.
    fn requeue(&self, id: Uuid, attempts: u32, due: Instant) {
        let mut m = self.map();
        m.entry(id).or_insert(Entry { due, attempts, added: Instant::now() });
        drop(m);
        self.notify.notify_one();
    }

    /// A full sync that started at `t` covers every notification received before it.
    fn clear_before(&self, t: Instant) {
        self.map().retain(|_, e| e.added > t);
    }
}

/// How a failed item refresh is handled.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// Server or network trouble: keep the id and retry later (not before `after`).
    Retry {
        /// Earliest retry, if the server named one.
        after: Option<Duration>,
    },
    /// Nothing to do (locked, logged out).
    Drop,
    /// Something local failed (decryption, malformed answer): ask for a coalesced full sync.
    FullSync,
}

/// Decides how a failed item refresh is handled.
const fn classify(e: &BackendError) -> Failure {
    match e {
        BackendError::Network(_) => Failure::Retry { after: None },
        BackendError::RateLimited { retry_after } => Failure::Retry { after: *retry_after },
        BackendError::NotUnlocked
        | BackendError::Auth(_)
        | BackendError::SessionExpired(_)
        | BackendError::NotFound => Failure::Drop,
        _ => Failure::FullSync,
    }
}

/// State of the sync control of one account.
#[derive(Default)]
pub struct SyncCtl {
    /// Single-flight full sync.
    pub gate: Gate,
    /// Pending item refreshes.
    pub queue: RefreshQueue,
    /// Server revision at the start of the last successful full sync.
    revision: StdMutex<Option<i64>>,
    /// An automatic full sync is waiting for its window (further requests join it).
    full_pending: AtomicBool,
}

impl SyncCtl {
    /// Revision of the last full sync.
    pub fn revision(&self) -> Option<i64> {
        *self.revision.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A full sync (or the unlock) succeeded; `rev` is the revision read before it started.
    pub fn note_synced(&self, rev: Option<i64>) {
        *self.revision.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = rev;
        self.gate.mark();
    }

    /// Forgets the state (lock, logout).
    pub fn reset(&self) {
        *self.revision.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.queue.map().clear();
        self.full_pending.store(false, Ordering::SeqCst);
    }

    /// One full sync; drops queued refreshes it covers.
    async fn do_full<O: SyncOps>(&self, ops: &O) -> Result<()> {
        let started = Instant::now();
        ops.full_sync().await?;
        self.queue.clear_before(started);
        Ok(())
    }

    /// Explicit full sync (`sesa sync`, GUI Refresh): immediate, but single-flight.
    pub async fn sync_now<O: SyncOps>(&self, ops: &O) -> Result<()> {
        self.gate.run(true, || self.do_full(ops)).await
    }

    /// Asks for an automatic full sync without waiting: runs once the window allows, further
    /// requests meanwhile join it. `on_fail` ids are queued again when the sync fails.
    pub fn request_full_sync<O: SyncOps>(self: &Arc<Self>, ops: &Arc<O>, on_fail: Vec<Uuid>) {
        if self.full_pending.swap(true, Ordering::SeqCst) {
            // Joins the waiting run; ids of a failed run are the poll loop's / next change's job.
            return;
        }
        let (ctl, ops) = (self.clone(), ops.clone());
        tokio::spawn(async move {
            let r = ctl
                .gate
                .run(false, || async {
                    // From here on a new request starts its own run.
                    ctl.full_pending.store(false, Ordering::SeqCst);
                    ctl.do_full(ops.as_ref()).await
                })
                .await;
            ctl.full_pending.store(false, Ordering::SeqCst);
            match r {
                Ok(()) => ops.announce_full_sync(),
                Err(e) => {
                    tracing::warn!(error = %e, "full sync failed");
                    let due = Instant::now() + RETRY_BASE;
                    for id in on_fail {
                        ctl.queue.requeue(id, 1, due);
                    }
                }
            }
        });
    }

    /// Cheap change check: full sync (coalesced) only when the server revision differs from the
    /// one of the last full sync. Returns whether a sync ran or was joined.
    pub async fn check_and_sync<O: SyncOps>(&self, ops: &O) -> Result<bool> {
        let rev = ops.revision().await?;
        if self.revision() == Some(rev) {
            return Ok(false);
        }
        self.gate.run(false, || self.do_full(ops)).await?;
        Ok(true)
    }

    /// Like [`Self::check_and_sync`] in the background (after a hub reconnect).
    pub fn spawn_check<O: SyncOps>(self: &Arc<Self>, ops: &Arc<O>) {
        let (ctl, ops) = (self.clone(), ops.clone());
        tokio::spawn(async move {
            match ctl.check_and_sync(ops.as_ref()).await {
                Ok(true) => ops.announce_full_sync(),
                Ok(false) => tracing::debug!("vault unchanged since the last sync"),
                Err(e) => tracing::debug!(error = %e, "revision check failed"),
            }
        });
    }

    /// Refreshes the due ids, or one full sync for a large batch.
    async fn process_due<O: SyncOps>(self: &Arc<Self>, ops: &Arc<O>) {
        let due = self.queue.take_due(Instant::now());
        if due.is_empty() {
            return;
        }
        if due.len() > MAX_BATCH {
            tracing::debug!(count = due.len(), "many changes, one full sync instead");
            self.request_full_sync(ops, due.into_iter().map(|(id, _)| id).collect());
            return;
        }
        let mut want_full = false;
        for (id, attempts) in due {
            let Err(e) = ops.refresh_one(id).await else {
                continue;
            };
            match classify(&e) {
                Failure::Retry { after } => {
                    let wait = refresh_retry_delay(attempts).max(after.unwrap_or_default());
                    tracing::debug!(%id, error = %e, ?wait, "item refresh failed, retrying later");
                    self.queue.requeue(id, attempts + 1, Instant::now() + wait);
                }
                Failure::Drop => {}
                Failure::FullSync => {
                    tracing::warn!(%id, error = %e, "item refresh failed, requesting a full sync");
                    want_full = true;
                }
            }
        }
        if want_full {
            self.request_full_sync(ops, Vec::new());
        }
    }

    /// Worker: refreshes queued ids when they are due. Never returns.
    pub async fn refresh_worker<O: SyncOps>(self: Arc<Self>, ops: Arc<O>) {
        loop {
            match self.queue.next_due() {
                None => self.queue.notify.notified().await,
                Some(t) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(t) => {}
                        () = self.queue.notify.notified() => continue,
                    }
                }
            }
            self.process_due(&ops).await;
        }
    }

    /// Polling fallback: while the hub is not connected, checks the revision every `interval`.
    /// Never returns.
    pub async fn poll_loop<O: SyncOps>(self: Arc<Self>, ops: Arc<O>, interval: Duration) {
        loop {
            tokio::time::sleep(interval).await;
            if ops.hub_connected() {
                continue;
            }
            match self.check_and_sync(ops.as_ref()).await {
                Ok(true) => ops.announce_full_sync(),
                Ok(false) => tracing::debug!("polled: vault unchanged"),
                Err(e) => tracing::debug!(error = %e, "poll failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize};

    use super::*;

    #[derive(Default)]
    struct Fake {
        ctl: StdMutex<Option<Arc<SyncCtl>>>,
        revision: AtomicI64,
        revision_calls: AtomicUsize,
        full_syncs: AtomicUsize,
        full_delay_ms: AtomicUsize,
        refreshes: StdMutex<Vec<Uuid>>,
        /// Number of upcoming refreshes that fail with a network error.
        fail_refresh: AtomicUsize,
        local_fail: AtomicBool,
        connected: AtomicBool,
        announced: AtomicUsize,
    }

    #[async_trait]
    impl SyncOps for Fake {
        async fn revision(&self) -> Result<i64> {
            self.revision_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.revision.load(Ordering::SeqCst))
        }
        async fn full_sync(&self) -> Result<()> {
            let rev = self.revision.load(Ordering::SeqCst);
            let d = self.full_delay_ms.load(Ordering::SeqCst) as u64;
            if d > 0 {
                tokio::time::sleep(Duration::from_millis(d)).await;
            }
            self.full_syncs.fetch_add(1, Ordering::SeqCst);
            if let Some(c) = self.ctl.lock().unwrap().as_ref() {
                c.note_synced(Some(rev));
            }
            Ok(())
        }
        async fn refresh_one(&self, id: Uuid) -> Result<()> {
            if self.local_fail.load(Ordering::SeqCst) {
                return Err(BackendError::Internal("decrypt".into()));
            }
            if self
                .fail_refresh
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(BackendError::Network("server error 503".into()));
            }
            self.refreshes.lock().unwrap().push(id);
            Ok(())
        }
        fn hub_connected(&self) -> bool {
            self.connected.load(Ordering::SeqCst)
        }
        fn announce_full_sync(&self) {
            self.announced.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn setup() -> (Arc<SyncCtl>, Arc<Fake>) {
        let ctl = Arc::new(SyncCtl::default());
        let ops = Arc::new(Fake::default());
        *ops.ctl.lock().unwrap() = Some(ctl.clone());
        ops.revision.store(100, Ordering::SeqCst);
        // the unlock sync
        ctl.note_synced(Some(100));
        (ctl, ops)
    }

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    async fn advance(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    #[test]
    fn delays() {
        assert_eq!(hub_retry_delay(1), Duration::from_secs(1));
        assert_eq!(hub_retry_delay(3), Duration::from_secs(4));
        assert_eq!(hub_retry_delay(9), Duration::from_secs(256));
        assert_eq!(hub_retry_delay(10), Duration::from_secs(300));
        assert_eq!(hub_retry_delay(1000), Duration::from_secs(300));
        assert_eq!(refresh_retry_delay(0), Duration::from_secs(30));
        assert_eq!(refresh_retry_delay(1), Duration::from_secs(60));
        assert_eq!(refresh_retry_delay(2), Duration::from_secs(120));
        assert_eq!(refresh_retry_delay(3), Duration::from_secs(240));
        assert_eq!(refresh_retry_delay(4), Duration::from_secs(300));
    }

    #[test]
    fn failures_are_classified() {
        assert_eq!(classify(&BackendError::Network("x".into())), Failure::Retry { after: None });
        assert_eq!(
            classify(&BackendError::RateLimited { retry_after: Some(Duration::from_secs(90)) }),
            Failure::Retry { after: Some(Duration::from_secs(90)) }
        );
        assert_eq!(classify(&BackendError::NotUnlocked), Failure::Drop);
        assert_eq!(classify(&BackendError::Internal("decrypt".into())), Failure::FullSync);
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_revision_means_no_full_sync() {
        let (ctl, ops) = setup();
        assert!(!ctl.check_and_sync(ops.as_ref()).await.unwrap());
        assert_eq!(ops.revision_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn changed_revision_means_one_full_sync() {
        let (ctl, ops) = setup();
        ops.revision.store(200, Ordering::SeqCst);
        // the unlock sync just happened: the run waits for the end of the 60 s window
        assert!(ctl.check_and_sync(ops.as_ref()).await.unwrap());
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        assert_eq!(ctl.revision(), Some(200));
        // now unchanged again
        assert!(!ctl.check_and_sync(ops.as_ref()).await.unwrap());
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_forced_syncs_share_one_fetch() {
        let (ctl, ops) = setup();
        ops.full_delay_ms.store(500, Ordering::SeqCst);
        let (a, b, c) = tokio::join!(
            ctl.sync_now(ops.as_ref()),
            ctl.sync_now(ops.as_ref()),
            ctl.sync_now(ops.as_ref())
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        // a later explicit sync is immediate (no window for forced requests)
        ctl.sync_now(ops.as_ref()).await.unwrap();
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_requests_are_coalesced_at_the_end_of_the_window() {
        let (ctl, ops) = setup();
        for _ in 0..5 {
            ctl.request_full_sync(&ops, Vec::new());
        }
        advance(30_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0, "inside the window");
        advance(31_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        assert_eq!(ops.announced.load(Ordering::SeqCst), 1);
        // a new request right after runs after the next window, once
        ctl.request_full_sync(&ops, Vec::new());
        ctl.request_full_sync(&ops, Vec::new());
        advance(10_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        advance(60_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn forced_sync_does_not_wait_for_the_window() {
        let (ctl, ops) = setup();
        ctl.request_full_sync(&ops, Vec::new());
        ctl.sync_now(ops.as_ref()).await.unwrap();
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        // the waiting automatic request was not covered by the forced run: it still runs
        advance(61_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn changed_notifications_are_debounced() {
        let (ctl, ops) = setup();
        let worker = tokio::spawn(ctl.clone().refresh_worker(ops.clone()));
        ctl.queue.add(id(1));
        advance(1_000).await;
        ctl.queue.add(id(2));
        ctl.queue.add(id(1));
        advance(900).await;
        assert!(ops.refreshes.lock().unwrap().is_empty(), "window still open");
        advance(200).await;
        assert_eq!(*ops.refreshes.lock().unwrap(), vec![id(1), id(2)]);
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0);
        worker.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn many_changes_become_one_full_sync() {
        let (ctl, ops) = setup();
        let worker = tokio::spawn(ctl.clone().refresh_worker(ops.clone()));
        for n in 0..=MAX_BATCH as u128 {
            ctl.queue.add(id(n));
        }
        advance(2_100).await;
        assert!(ops.refreshes.lock().unwrap().is_empty());
        advance(61_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        assert!(ctl.queue.is_empty());
        worker.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn server_error_keeps_the_id_and_never_triggers_a_full_sync() {
        let (ctl, ops) = setup();
        ops.fail_refresh.store(2, Ordering::SeqCst);
        let worker = tokio::spawn(ctl.clone().refresh_worker(ops.clone()));
        ctl.queue.add(id(7));
        advance(2_100).await;
        assert!(ops.refreshes.lock().unwrap().is_empty());
        assert_eq!(ctl.queue.len(), 1, "kept for a retry");
        advance(29_000).await;
        assert!(ops.refreshes.lock().unwrap().is_empty(), "first retry after 30 s");
        advance(2_000).await; // 30 s after the failure: second failure
        assert_eq!(ctl.queue.len(), 1);
        advance(58_000).await;
        assert!(ops.refreshes.lock().unwrap().is_empty(), "second retry after 60 s");
        advance(2_000).await;
        assert_eq!(*ops.refreshes.lock().unwrap(), vec![id(7)]);
        assert!(ctl.queue.is_empty());
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0);
        worker.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn local_failure_requests_a_coalesced_full_sync() {
        let (ctl, ops) = setup();
        ops.local_fail.store(true, Ordering::SeqCst);
        let worker = tokio::spawn(ctl.clone().refresh_worker(ops.clone()));
        ctl.queue.add(id(1));
        ctl.queue.add(id(2));
        advance(2_100).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0, "inside the window");
        advance(61_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        worker.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn poll_loop_syncs_only_while_the_hub_is_down_and_the_revision_changed() {
        let (ctl, ops) = setup();
        let poll = tokio::spawn(ctl.clone().poll_loop(ops.clone(), Duration::from_secs(300)));
        // connected: no check at all
        ops.connected.store(true, Ordering::SeqCst);
        ops.revision.store(150, Ordering::SeqCst);
        advance(301_000).await;
        assert_eq!(ops.revision_calls.load(Ordering::SeqCst), 0);
        // hub down: check, change found -> one full sync
        ops.connected.store(false, Ordering::SeqCst);
        advance(300_000).await;
        assert_eq!(ops.revision_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        // next poll: unchanged
        advance(300_000).await;
        assert_eq!(ops.revision_calls.load(Ordering::SeqCst), 2);
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        poll.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_check_syncs_only_when_changed() {
        let (ctl, ops) = setup();
        ctl.spawn_check(&ops);
        advance(10).await;
        assert_eq!(ops.revision_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 0);
        assert_eq!(ops.announced.load(Ordering::SeqCst), 0);
        ops.revision.store(101, Ordering::SeqCst);
        ctl.spawn_check(&ops);
        advance(61_000).await;
        assert_eq!(ops.full_syncs.load(Ordering::SeqCst), 1);
        assert_eq!(ops.announced.load(Ordering::SeqCst), 1);
    }
}

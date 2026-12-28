//! Windows session events (ADR 0040 point 6): a hidden window in a thread of its own receives
//! `WM_WTSSESSION_CHANGE` (lock, unlock, logoff of this session) and `WM_POWERBROADCAST`
//! (suspend, resume) and feeds the events of the logind path.
//!
//! The window is a hidden top-level window, not a message-only one: the latter does not get
//! broadcasts such as the power events. Any process of the user can post messages to it, so
//! `WM_CLOSE` and `WM_DESTROY` only count when the daemon asked for the close itself; a watch
//! that ends anyway (a posted `WM_QUIT`) locks the accounts and is started again.

#![expect(unsafe_code, reason = "std has no window, message loop or session notification API")]

use std::io;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, PostMessageW, PostQuitMessage,
    RegisterClassW, SetWindowLongPtrW, WM_CLOSE, WM_DESTROY, WM_POWERBROADCAST,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};

use super::{EventSource, SessionEvent};

/// Session notifications of Windows.
#[derive(Debug)]
pub struct WtsSource;

/// The event a window message stands for, like the logind signals.
fn translate(msg: u32, wparam: WPARAM) -> Option<SessionEvent> {
    let code = u32::try_from(wparam).ok()?;
    match msg {
        WM_WTSSESSION_CHANGE => match code {
            // A logoff ends the session: lock like a screen lock.
            WTS_SESSION_LOCK | WTS_SESSION_LOGOFF => Some(SessionEvent::SessionLock),
            WTS_SESSION_UNLOCK => Some(SessionEvent::LockedHint(false)),
            _ => None,
        },
        WM_POWERBROADCAST => match code {
            PBT_APMSUSPEND => Some(SessionEvent::PrepareForSleep(true)),
            PBT_APMRESUMEAUTOMATIC => Some(SessionEvent::PrepareForSleep(false)),
            _ => None,
        },
        _ => None,
    }
}

/// Channel the session events go to.
type Sender = mpsc::UnboundedSender<SessionEvent>;

/// What the window procedure knows about its window.
struct State {
    /// Receiver of the translated events.
    events: Sender,
    /// Set by [`Window::close`]; no message can set it.
    closing: Arc<AtomicBool>,
}

/// Time before a watch that ended on its own is started again.
const RESTART_DELAY: Duration = Duration::from_secs(1);

/// Window procedure: forwards session and power messages as events.
unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: the pointer is null or the boxed state stored by `message_loop`, which outlives
    // the window.
    let state = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const State;
    // SAFETY: as above.
    let state = unsafe { state.as_ref() };
    let closing = state.is_some_and(|s| s.closing.load(Ordering::SeqCst));
    if let (Some(ev), Some(s)) = (translate(msg, wparam), state) {
        let _ = s.events.send(ev);
    }
    if msg == WM_CLOSE && state.is_some() && !closing {
        tracing::warn!("auto-lock: ignored a request of another process to close the watch");
        return 0;
    }
    if msg == WM_DESTROY {
        if closing {
            // SAFETY: plain call.
            unsafe { PostQuitMessage(0) };
        }
        return 0;
    }
    // SAFETY: the arguments of this very call.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Creates the window, reports its handle, and runs until the message loop ends.
#[expect(clippy::borrow_as_ptr, reason = "plain pointers to local Win32 structs")]
fn message_loop(state: State, ready: oneshot::Sender<io::Result<usize>>) {
    let class: Vec<u16> = "sesad-session-watch\0".encode_utf16().collect();
    // SAFETY: the handle of this executable.
    let instance = unsafe { GetModuleHandleW(null()) };
    // SAFETY: zero is valid for this plain struct.
    let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
    wc.lpfnWndProc = Some(window_proc);
    wc.hInstance = instance;
    wc.lpszClassName = class.as_ptr();
    // SAFETY: a valid class description; fails harmlessly if it is registered already.
    unsafe { RegisterClassW(&wc) };
    // SAFETY: the class exists; NUL-terminated strings.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        )
    };
    if hwnd.is_null() {
        let _ = ready.send(Err(io::Error::last_os_error()));
        return;
    }
    let state = Box::into_raw(Box::new(state));
    // SAFETY: our own window.
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize) };
    // SAFETY: a valid window.
    let registered = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
    if !registered {
        tracing::warn!(
            "auto-lock: no session notifications ({}); continuing without them",
            io::Error::last_os_error()
        );
    }
    let _ = ready.send(Ok(hwnd as usize));
    // SAFETY: zero is valid for this plain struct.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    // SAFETY: valid out pointer; the loop ends at WM_QUIT (0) or an error (-1).
    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
        // SAFETY: a message just received.
        unsafe { DispatchMessageW(&msg) };
    }
    if registered {
        // SAFETY: registered above; a destroyed window is tolerated.
        unsafe { WTSUnRegisterSessionNotification(hwnd) };
    }
    // SAFETY: our own window; harmless if it is destroyed already. Then nothing reads the
    // pointer any more.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
        drop(Box::from_raw(state));
    }
}

/// A running watch.
struct Window {
    /// Window handle.
    handle: usize,
    /// Marks the close as intended.
    closing: Arc<AtomicBool>,
    /// Completes when the window thread has ended.
    ended: oneshot::Receiver<()>,
}

impl Window {
    /// Destroys the window (from any thread), which ends its thread.
    fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        // SAFETY: a stale handle only makes the call fail.
        unsafe { PostMessageW(self.handle as HWND, WM_CLOSE, 0, 0) };
    }
}

/// Starts the window thread.
async fn start(events: Sender) -> io::Result<Window> {
    let (ready, window) = oneshot::channel();
    let (done, ended) = oneshot::channel();
    let closing = Arc::new(AtomicBool::new(false));
    let state = State { events, closing: closing.clone() };
    std::thread::Builder::new().name("session-watch".into()).spawn(move || {
        crate::hardening::protect_thread();
        message_loop(state, ready);
        let _ = done.send(());
    })?;
    let handle = window.await.map_err(|_| io::Error::other("the session watch thread ended"))??;
    Ok(Window { handle, closing, ended })
}

#[async_trait]
impl EventSource for WtsSource {
    async fn run(&self, tx: Sender) -> Result<(), String> {
        loop {
            let mut window = start(tx.clone()).await.map_err(|e| {
                tracing::warn!(
                    "auto-lock: session events unavailable ({e}); continuing without them"
                );
                e.to_string()
            })?;
            tokio::select! {
                () = tx.closed() => {
                    window.close();
                    return Ok(());
                }
                _ = &mut window.ended => {}
            }
            // A lock may have been missed, and nothing legitimate ends this watch: lock (the
            // lock is audited) and watch again.
            tracing::error!(
                "auto-lock: the session watch ended unexpectedly; locking and starting it again"
            );
            if tx.send(SessionEvent::SessionLock).is_err() {
                return Ok(());
            }
            tokio::time::sleep(RESTART_DELAY).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageTimeoutW, WM_QUIT};

    #[test]
    fn messages_translate_like_logind_signals() {
        let w = |c: u32| c as WPARAM;
        assert_eq!(
            translate(WM_WTSSESSION_CHANGE, w(WTS_SESSION_LOCK)),
            Some(SessionEvent::SessionLock)
        );
        assert_eq!(
            translate(WM_WTSSESSION_CHANGE, w(WTS_SESSION_LOGOFF)),
            Some(SessionEvent::SessionLock)
        );
        assert_eq!(
            translate(WM_WTSSESSION_CHANGE, w(WTS_SESSION_UNLOCK)),
            Some(SessionEvent::LockedHint(false))
        );
        assert_eq!(
            translate(WM_POWERBROADCAST, w(PBT_APMSUSPEND)),
            Some(SessionEvent::PrepareForSleep(true))
        );
        assert_eq!(translate(WM_CLOSE, 0), None);
    }

    #[tokio::test]
    #[expect(clippy::borrow_as_ptr, reason = "plain out-parameter of the Win32 call")]
    async fn the_window_delivers_events_and_closes() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let window = start(tx).await.unwrap();
        let handle = window.handle;
        tokio::task::spawn_blocking(move || {
            let mut result = 0usize;
            // SAFETY: a window of this process; synchronous send with a timeout.
            unsafe {
                SendMessageTimeoutW(
                    handle as HWND,
                    WM_WTSSESSION_CHANGE,
                    WTS_SESSION_LOCK as WPARAM,
                    0,
                    0,
                    5000,
                    &mut result,
                )
            };
        })
        .await
        .unwrap();
        assert_eq!(rx.recv().await, Some(SessionEvent::SessionLock));
        // a close of another process is ignored: the window goes on delivering
        for msg in [WM_CLOSE, WM_DESTROY] {
            // SAFETY: a window of this process.
            unsafe { PostMessageW(handle as HWND, msg, 0, 0) };
        }
        // SAFETY: as above.
        unsafe {
            PostMessageW(handle as HWND, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as WPARAM, 0)
        };
        assert_eq!(rx.recv().await, Some(SessionEvent::LockedHint(false)));
        window.close();
        // the thread drops its sender when the window is gone
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn a_posted_quit_ends_the_watch_thread() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let window = start(tx).await.unwrap();
        // SAFETY: a window of this process.
        unsafe { PostMessageW(window.handle as HWND, WM_QUIT, 0, 0) };
        window.ended.await.unwrap();
        assert_eq!(rx.recv().await, None);
    }
}

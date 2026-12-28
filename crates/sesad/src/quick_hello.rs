//! Windows Hello for the quick unlock and the confirmation of approvals (ADR 0040 points 11 and
//! 12): the daemon itself asks
//! `UserConsentVerifier` and reads the result from the system, so no client takes part in the
//! verification and none can claim it happened.
//!
//! The dialog needs an owner window of the calling process
//! (`IUserConsentVerifierInterop::RequestVerificationForWindowAsync`). A thread of its own
//! creates a tiny window, asks, and pumps its messages until the answer is there.

#![expect(unsafe_code, reason = "std has no window, message loop or WinRT interop API")]

use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sesa_core::ids::AccountId;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::core::{HSTRING, factory};
use windows_future::IAsyncOperation;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetSystemMetrics, MSG, PM_REMOVE,
    PeekMessageW, SM_CXSCREEN, SM_CYSCREEN, SetForegroundWindow, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_POPUP, WS_VISIBLE,
};

use crate::consent::{Availability, Consent, ConsentVerifier};
use crate::quick::{AuthFail, map_hello_result};

/// Same limit as for the polkit / fingerprint helpers.
const TIMEOUT: Duration = Duration::from_secs(60);

/// Wraps a failure as "Windows Hello cannot be used".
fn unavailable(e: impl std::fmt::Display) -> AuthFail {
    AuthFail::Unavailable(format!("Windows Hello cannot be used: {e}"))
}

/// Runs `f` in a new thread of the daemon (restricted like all its threads).
fn thread<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<T>> {
    std::thread::Builder::new().name("sesad-hello".into()).spawn(move || {
        crate::hardening::protect_thread();
        f()
    })
}

/// Whether the user can be asked (Hello configured, not disabled by policy).
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) fn check_available() -> Result<(), String> {
    match availability() {
        Availability::Available => Ok(()),
        Availability::Absent(m) | Availability::Unknown(m) => Err(m),
    }
}

/// [`check_available`], telling apart "there is no Hello" from "not right now".
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) fn availability() -> Availability {
    let query = || -> windows::core::Result<UserConsentVerifierAvailability> {
        UserConsentVerifier::CheckAvailabilityAsync()?.join()
    };
    let state = thread(query)
        .map_err(|e| e.to_string())
        .and_then(|t| t.join().map_err(|_| "the Windows Hello check failed".to_owned()))
        .and_then(|r| r.map_err(|e| format!("Windows Hello cannot be used: {e}")));
    let state = match state {
        Ok(s) => s,
        Err(e) => return Availability::Unknown(e),
    };
    if state == UserConsentVerifierAvailability::Available {
        return Availability::Available;
    }
    // the availability values 1..=4 mean the same as the verification results 1..=4
    let why = match map_hello_result(state.0) {
        Err(AuthFail::Unavailable(m) | AuthFail::Denied(m)) => m,
        Ok(()) => "Windows Hello is not available".into(),
    };
    match state {
        UserConsentVerifierAvailability::DeviceNotPresent
        | UserConsentVerifierAvailability::NotConfiguredForUser
        | UserConsentVerifierAvailability::DisabledByPolicy => Availability::Absent(why),
        _ => Availability::Unknown(why),
    }
}

/// The owner window of the dialog: 1x1 pixel in the middle of the screen, destroyed on drop.
struct Owner(HWND);

impl Owner {
    /// A small visible topmost window that owns the Hello dialog.
    fn new() -> std::io::Result<Self> {
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let title: Vec<u16> = "sesa\0".encode_utf16().collect();
        // SAFETY: plain calls; the system class `STATIC` and NUL-terminated strings.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                class.as_ptr(),
                title.as_ptr(),
                WS_POPUP | WS_VISIBLE,
                GetSystemMetrics(SM_CXSCREEN) / 2,
                GetSystemMetrics(SM_CYSCREEN) / 2,
                1,
                1,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            )
        };
        if hwnd.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // Works if the requesting client allowed it (the GUI does); else the dialog flashes in
        // the taskbar.
        // SAFETY: our own window.
        unsafe { SetForegroundWindow(hwnd) };
        Ok(Self(hwnd))
    }

    /// Dispatches the pending window messages of this thread.
    #[expect(clippy::borrow_as_ptr, reason = "plain pointers to a local message struct")]
    #[expect(clippy::unused_self, reason = "only meaningful while the window exists")]
    fn pump(&self) {
        // SAFETY: zero is valid for this plain struct; messages of this thread only.
        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&msg);
            }
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: created by this thread.
        unsafe { DestroyWindow(self.0) };
    }
}

/// Shows the Hello dialog with `message` and waits for the result, a cancel or the timeout.
fn ask(message: &str, cancel: &AtomicBool) -> Result<(), AuthFail> {
    let owner = Owner::new().map_err(unavailable)?;
    let interop: IUserConsentVerifierInterop =
        factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(unavailable)?;
    let hwnd = windows::Win32::Foundation::HWND(owner.0.cast());
    // SAFETY: a valid window of this thread.
    let op: IAsyncOperation<UserConsentVerificationResult> =
        unsafe { interop.RequestVerificationForWindowAsync(hwnd, &HSTRING::from(message)) }
            .map_err(unavailable)?;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        owner.pump();
        // `Started` is 0.
        if op.Status().map_err(unavailable)?.0 != 0 {
            break;
        }
        if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
            let _ = op.Cancel();
            return Err(AuthFail::Denied("authentication timed out".into()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    map_hello_result(op.GetResults().map_err(unavailable)?.0)
}

/// Cancels the dialog when the request is dropped (the client gave up).
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Asks the user to verify with Windows Hello. `Ok` only for a verification the system reports.
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) async fn verify(account: &AccountId) -> Result<(), AuthFail> {
    request(format!("sesa: unlock the vault account `{account}`")).await
}

/// Windows Hello as the verifier of approvals (`[approver] hello_confirm`).
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) struct HelloConsent;

#[async_trait::async_trait]
impl ConsentVerifier for HelloConsent {
    async fn verify(&self, message: &str) -> Consent {
        match request(message.to_owned()).await {
            Ok(()) => Consent::Verified,
            Err(AuthFail::Denied(m)) => Consent::Canceled(m),
            Err(AuthFail::Unavailable(m)) => Consent::Unavailable(m),
        }
    }

    async fn availability(&self) -> Availability {
        tokio::task::spawn_blocking(availability)
            .await
            .unwrap_or_else(|e| Availability::Unknown(e.to_string()))
    }
}

/// Runs the Hello dialog on its own thread; dropping the future cancels it.
async fn request(message: String) -> Result<(), AuthFail> {
    let cancel = Arc::new(AtomicBool::new(false));
    let _guard = CancelOnDrop(cancel.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    thread(move || {
        let _ = tx.send(ask(&message, &cancel));
    })
    .map_err(unavailable)?;
    rx.await.unwrap_or_else(|_| Err(unavailable("the verification thread ended")))
}

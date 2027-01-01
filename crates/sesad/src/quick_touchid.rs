//! Touch ID for the quick unlock and the confirmation of approvals on macOS (ADR 0048), the
//! counterpart of `quick_hello`: the daemon itself calls `LocalAuthentication`
//! (`LAContext evaluatePolicy`) and reads the result from the system, so no client takes part in
//! the verification and none can claim it happened.
//!
//! The policy is `DeviceOwnerAuthenticationWithBiometrics`: a finger on the sensor. The login
//! password is not accepted (the fallback button is hidden), and neither is an Apple Watch.
//! Nothing is stored in the Keychain: a biometry-bound item needs the data protection keychain,
//! which needs an Apple team id that the sesa signing certificate does not have. The wrapped
//! user key stays in the daemon's memory, as for Windows Hello and polkit (`quick`).

#![expect(unsafe_code, reason = "LocalAuthentication is an Objective-C API")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use sesa_core::ids::AccountId;

use crate::consent::{Availability, Consent, ConsentVerifier};
use crate::quick::{AuthFail, map_touch_id_error, touch_id_absent};

/// Same limit as for Windows Hello and the polkit / fingerprint helpers.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How often a running dialog is checked for a cancel or the timeout.
const POLL: Duration = Duration::from_millis(50);
/// Biometrics only: never the login password.
const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

/// Wraps a failure as "Touch ID cannot be used".
fn unavailable(e: impl std::fmt::Display) -> AuthFail {
    AuthFail::Unavailable(format!("Touch ID cannot be used: {e}"))
}

/// A new context; one per question, so that no earlier verification is reused.
fn context() -> Retained<LAContext> {
    // SAFETY: plain initialiser without arguments.
    unsafe { LAContext::new() }
}

/// Why `LocalAuthentication` refused: the `LAError` code and the `LABiometryType`.
type Refusal = (isize, isize);

/// The biometric hardware of the Mac; set once the context evaluated the policy.
fn biometry(context: &LAContext) -> isize {
    // SAFETY: a valid context; a plain property.
    unsafe { context.biometryType() }.0
}

/// Whether Touch ID can be asked now.
fn can_evaluate(context: &LAContext) -> Result<(), Refusal> {
    // SAFETY: a valid context and a policy constant of the framework.
    unsafe { context.canEvaluatePolicy_error(POLICY) }.map_err(|e| (e.code(), biometry(context)))
}

/// The text of a failed check.
fn reason((code, biometry): Refusal) -> String {
    match map_touch_id_error(code, biometry) {
        AuthFail::Denied(m) | AuthFail::Unavailable(m) => m,
    }
}

/// [`check_available`], telling apart "there is no Touch ID" from "not right now".
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) fn availability() -> Availability {
    autoreleasepool(|_| match can_evaluate(&context()) {
        Ok(()) => Availability::Available,
        Err((c, b)) if touch_id_absent(c, b) => Availability::Absent(reason((c, b))),
        Err(r) => Availability::Unknown(reason(r)),
    })
}

/// Whether the user can be asked (sensor present, a finger enrolled, not locked out).
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) fn check_available() -> Result<(), String> {
    match availability() {
        Availability::Available => Ok(()),
        Availability::Absent(m) | Availability::Unknown(m) => Err(m),
    }
}

/// Shows the Touch ID dialog with `message` and waits for the result, a cancel or the timeout.
/// Blocks: runs on a thread of its own.
fn ask(message: &str, cancel: &AtomicBool) -> Result<(), AuthFail> {
    // The framework raises an exception for an empty reason.
    if message.is_empty() {
        return Err(unavailable("there is nothing to name in the dialog"));
    }
    let context = context();
    can_evaluate(&context).map_err(|(c, b)| map_touch_id_error(c, b))?;
    // An empty title hides the "Enter Password" button.
    // SAFETY: a valid context and string.
    unsafe { context.setLocalizedFallbackTitle(Some(&NSString::from_str(""))) };
    let (tx, rx) = mpsc::channel::<Result<(), isize>>();
    // Called once, on a queue of the framework.
    let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
        let result = if success.as_bool() {
            Ok(())
        } else {
            // SAFETY: the framework passes nil or a valid error that lives during the call.
            Err(unsafe { error.as_ref() }.map_or(0, NSError::code))
        };
        let _ = tx.send(result);
    });
    // SAFETY: a non-empty reason; the block has the signature of the reply, owns its sender and
    // is copied by the framework.
    unsafe {
        context.evaluatePolicy_localizedReason_reply(POLICY, &NSString::from_str(message), &reply);
    }
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match rx.recv_timeout(POLL) {
            Ok(result) => {
                return result.map_err(|c| map_touch_id_error(c, biometry(&context)));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(unavailable("the system gave no answer"));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
            // Closes the dialog; a late reply goes nowhere.
            // SAFETY: a valid context.
            unsafe { context.invalidate() };
            return Err(AuthFail::Denied("authentication timed out".into()));
        }
    }
}

/// Cancels the dialog when the request is dropped (the client gave up).
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Runs the Touch ID dialog on its own thread; dropping the future cancels it.
async fn request(message: String) -> Result<(), AuthFail> {
    let cancel = Arc::new(AtomicBool::new(false));
    let _guard = CancelOnDrop(cancel.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("sesad-touchid".into())
        .spawn(move || {
            crate::hardening::protect_thread();
            let _ = tx.send(autoreleasepool(|_| ask(&message, &cancel)));
        })
        .map_err(unavailable)?;
    rx.await.unwrap_or_else(|_| Err(unavailable("the verification thread ended")))
}

/// Asks the user to verify with Touch ID. `Ok` only for a verification the system reports.
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) async fn verify(account: &AccountId) -> Result<(), AuthFail> {
    request(format!("sesa: unlock the vault account `{account}`")).await
}

/// Touch ID as the verifier of approvals (`[approver] hello_confirm`).
#[expect(clippy::redundant_pub_crate, reason = "states the intended visibility")]
pub(crate) struct TouchIdConsent;

#[async_trait::async_trait]
impl ConsentVerifier for TouchIdConsent {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on the CI runners too, which have no biometrics: an answer, no panic, and a reason
    /// when Touch ID cannot be used. No dialog is shown.
    #[test]
    fn availability_is_reported_without_a_dialog() {
        match availability() {
            Availability::Available => assert!(check_available().is_ok()),
            Availability::Absent(why) | Availability::Unknown(why) => assert_ne!(why, ""),
        }
    }
}

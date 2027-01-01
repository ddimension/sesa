//! macOS session events.
//!
//! * Screen lock: the `CGSSessionScreenIsLocked` flag of `CGSessionCopyCurrentDictionary`,
//!   polled every [`POLL_SECONDS`] seconds. The distributed notifications
//!   `com.apple.screenIsLocked` are only delivered to the run loop of the main thread, which the
//!   daemon gives to tokio.
//! * Fast user switching: a session that was switched out (`kCGSSessionOnConsoleKey` is
//!   false) counts as locked, although its screen was never locked. A missing key changes
//!   nothing.
//! * Sleep and wake: `IORegisterForSystemPower`, on the run loop of the same thread.
//!
//! The decisions are pure functions that every test run covers; the FFI is macOS only.

use super::SessionEvent;

#[cfg(target_os = "macos")]
pub use sys::MacSource;

/// How often the lock flag is read.
#[cfg(target_os = "macos")]
const POLL_SECONDS: f64 = 2.0;

/// `kIOMessageCanSystemSleep`: idle sleep asks whether it may happen.
const CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
/// `kIOMessageSystemWillSleep`.
const SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
/// `kIOMessageSystemHasPoweredOn`.
const SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

/// What a power message asks for: the event to report, and whether the kernel waits for
/// `IOAllowPowerChange`.
const fn power_message(message: u32) -> (Option<SessionEvent>, bool) {
    match message {
        CAN_SYSTEM_SLEEP => (None, true),
        SYSTEM_WILL_SLEEP => (Some(SessionEvent::PrepareForSleep(true)), true),
        SYSTEM_HAS_POWERED_ON => (Some(SessionEvent::PrepareForSleep(false)), false),
        _ => (None, false),
    }
}

/// Whether the session counts as locked, from the two flags of its dictionary (`None`: the key
/// is absent): the screen is locked, or the session is not the one on the console.
fn effective_lock(screen_locked: Option<bool>, on_console: Option<bool>) -> bool {
    screen_locked == Some(true) || on_console == Some(false)
}

/// The event for a polled lock state: only changes are reported, and a screen that is locked at
/// the first poll counts as a change.
fn lock_change(last: &mut bool, locked: bool) -> Option<SessionEvent> {
    (std::mem::replace(last, locked) != locked).then_some(SessionEvent::LockedHint(locked))
}

#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "CoreGraphics, CoreFoundation and IOKit have no safe bindings here")]
mod sys {
    //! The FFI side: the watch thread.

    use std::ffi::{CStr, c_void};

    use async_trait::async_trait;
    use core_foundation_sys::base::{CFGetTypeID, CFRelease};
    use core_foundation_sys::dictionary::{CFDictionaryGetValue, CFDictionaryRef};
    use core_foundation_sys::number::{
        CFBooleanGetTypeID, CFBooleanGetValue, CFNumberGetTypeID, CFNumberGetValue,
        kCFNumberSInt32Type,
    };
    use core_foundation_sys::runloop::{
        CFRunLoopAddSource, CFRunLoopGetCurrent, CFRunLoopRemoveSource, CFRunLoopRunInMode,
        CFRunLoopSourceRef, kCFRunLoopDefaultMode,
    };
    use core_foundation_sys::string::{CFStringCreateWithCString, kCFStringEncodingUTF8};
    use tokio::sync::{mpsc, oneshot};

    use super::{POLL_SECONDS, SessionEvent, effective_lock, lock_change, power_message};
    use crate::session_watch::{EventSource, warn_once};

    /// `IONotificationPortRef`.
    type NotificationPort = *mut c_void;
    /// `IOServiceInterestCallback`.
    type PowerCallback = unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void);

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            refcon: *mut c_void,
            port: *mut NotificationPort,
            callback: PowerCallback,
            notifier: *mut u32,
        ) -> u32;
        fn IONotificationPortGetRunLoopSource(port: NotificationPort) -> CFRunLoopSourceRef;
        fn IOAllowPowerChange(root_port: u32, notification_id: isize) -> i32;
        fn IODeregisterForSystemPower(notifier: *mut u32) -> i32;
        fn IONotificationPortDestroy(port: NotificationPort);
        fn IOServiceClose(connect: u32) -> i32;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    /// Screen lock and sleep source (macOS).
    #[derive(Debug)]
    pub struct MacSource;

    #[async_trait]
    impl EventSource for MacSource {
        async fn run(&self, tx: mpsc::UnboundedSender<SessionEvent>) -> Result<(), String> {
            let (done_tx, done_rx) = oneshot::channel();
            std::thread::Builder::new()
                .name("sesa-session-watch".into())
                .spawn(move || {
                    watch(&tx);
                    let _ = done_tx.send(());
                })
                .map_err(|e| format!("cannot start the session watch thread: {e}"))?;
            done_rx.await.map_err(|_| "the session watch thread died".to_owned())
        }
    }

    /// What the power callback needs.
    struct Power {
        /// Where events go.
        tx: mpsc::UnboundedSender<SessionEvent>,
        /// The connection to the power management root domain.
        root_port: u32,
    }

    /// Called by `IOKit` on the watch thread.
    ///
    /// # Safety
    /// `refcon` is the `Power` that [`SleepWatch`] registered and still owns.
    unsafe extern "C" fn on_power(
        refcon: *mut c_void,
        _service: u32,
        message: u32,
        argument: *mut c_void,
    ) {
        // SAFETY: see above; nothing else holds a reference while the run loop runs.
        let power = unsafe { &*refcon.cast::<Power>() };
        let (event, allow) = power_message(message);
        if let Some(ev) = event {
            let _ = power.tx.send(ev);
        }
        if allow {
            // SAFETY: the port and the id of this very message.
            unsafe { IOAllowPowerChange(power.root_port, argument as isize) };
        }
    }

    /// The registration for power messages on the current run loop.
    struct SleepWatch {
        /// Owned; freed after the deregistration.
        power: *mut Power,
        /// Delivers the messages to the run loop.
        port: NotificationPort,
        /// The registration.
        notifier: u32,
    }

    impl SleepWatch {
        /// Registers with `IOKit`; `None` if that fails.
        fn new(tx: mpsc::UnboundedSender<SessionEvent>) -> Option<Self> {
            let power = Box::into_raw(Box::new(Power { tx, root_port: 0 }));
            let mut port: NotificationPort = std::ptr::null_mut();
            let mut notifier = 0;
            // SAFETY: valid out-pointers; `power` lives until `drop`.
            let root_port = unsafe {
                IORegisterForSystemPower(power.cast(), &raw mut port, on_power, &raw mut notifier)
            };
            if root_port == 0 {
                // SAFETY: IOKit did not keep the pointer.
                drop(unsafe { Box::from_raw(power) });
                return None;
            }
            // SAFETY: the callback only runs from this thread's run loop, which is not running.
            unsafe { (*power).root_port = root_port };
            // SAFETY: a valid port and the run loop of this thread.
            unsafe {
                let source = IONotificationPortGetRunLoopSource(port);
                CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
            }
            Some(Self { power, port, notifier })
        }
    }

    impl Drop for SleepWatch {
        fn drop(&mut self) {
            // SAFETY: undoes the registration of `new` on the same thread, then frees `power`,
            // which no callback can reach any more.
            unsafe {
                let source = IONotificationPortGetRunLoopSource(self.port);
                CFRunLoopRemoveSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
                let root_port = (*self.power).root_port;
                IODeregisterForSystemPower(&raw mut self.notifier);
                IOServiceClose(root_port);
                IONotificationPortDestroy(self.port);
                drop(Box::from_raw(self.power));
            }
        }
    }

    /// The boolean (or number) under `name` in the dictionary; `None` if absent.
    fn flag(dict: CFDictionaryRef, name: &CStr) -> Option<bool> {
        // SAFETY: a static NUL-terminated string; the result is released below.
        let key = unsafe {
            CFStringCreateWithCString(std::ptr::null(), name.as_ptr(), kCFStringEncodingUTF8)
        };
        if key.is_null() {
            return None;
        }
        let mut result = None;
        // SAFETY: valid dictionary (the caller holds it) and key; the value is borrowed from the
        // dictionary and read with the accessor of its own type.
        unsafe {
            let value = CFDictionaryGetValue(dict, key.cast());
            if !value.is_null() {
                let kind = CFGetTypeID(value);
                if kind == CFBooleanGetTypeID() {
                    result = Some(CFBooleanGetValue(value.cast()));
                } else if kind == CFNumberGetTypeID() {
                    let mut n: i32 = 0;
                    CFNumberGetValue(value.cast(), kCFNumberSInt32Type, (&raw mut n).cast());
                    result = Some(n != 0);
                }
            }
            CFRelease(key.cast());
        }
        result
    }

    /// Whether this login session is locked or switched out ([`effective_lock`]); `None` without
    /// a graphical session.
    fn screen_locked() -> Option<bool> {
        // SAFETY: returns an owned dictionary or null.
        let dict = unsafe { CGSessionCopyCurrentDictionary() };
        if dict.is_null() {
            return None;
        }
        let locked = effective_lock(
            flag(dict, c"CGSSessionScreenIsLocked"),
            flag(dict, c"kCGSSessionOnConsoleKey"),
        );
        // SAFETY: we own the dictionary.
        unsafe { CFRelease(dict.cast()) };
        Some(locked)
    }

    /// The watch thread: runs until the receiver is gone.
    fn watch(tx: &mpsc::UnboundedSender<SessionEvent>) {
        let sleep = SleepWatch::new(tx.clone());
        if sleep.is_none() {
            warn_once("sleep notifications", "IORegisterForSystemPower failed");
        }
        if screen_locked().is_none() {
            warn_once("screen lock state", "no graphical login session");
        }
        let mut last = false;
        while !tx.is_closed() {
            if let Some(ev) = screen_locked().and_then(|l| lock_change(&mut last, l))
                && tx.send(ev).is_err()
            {
                break;
            }
            let started = std::time::Instant::now();
            // SAFETY: runs the run loop of this thread for one poll interval.
            unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, POLL_SECONDS, 0) };
            // without any source the run loop returns at once
            if sleep.is_none() {
                std::thread::sleep(
                    std::time::Duration::from_secs_f64(POLL_SECONDS)
                        .saturating_sub(started.elapsed()),
                );
            }
        }
    }

    #[cfg(test)]
    mod tests {
        /// On a CI runner without a locked screen this must not report "locked".
        #[test]
        fn the_lock_state_can_be_read() {
            assert_ne!(super::screen_locked(), Some(true));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_messages() {
        assert_eq!(power_message(CAN_SYSTEM_SLEEP), (None, true));
        assert_eq!(
            power_message(SYSTEM_WILL_SLEEP),
            (Some(SessionEvent::PrepareForSleep(true)), true)
        );
        assert_eq!(
            power_message(SYSTEM_HAS_POWERED_ON),
            (Some(SessionEvent::PrepareForSleep(false)), false)
        );
        assert_eq!(power_message(0), (None, false));
    }

    #[test]
    fn a_switched_out_session_counts_as_locked() {
        assert!(effective_lock(Some(true), Some(true)));
        assert!(effective_lock(None, Some(false)));
        assert!(effective_lock(Some(false), Some(false)));
        assert!(!effective_lock(None, Some(true)));
        assert!(!effective_lock(None, None));
        assert!(effective_lock(Some(true), None));
    }

    #[test]
    fn only_lock_changes_are_reported() {
        let mut last = false;
        assert_eq!(lock_change(&mut last, false), None);
        assert_eq!(lock_change(&mut last, true), Some(SessionEvent::LockedHint(true)));
        assert_eq!(lock_change(&mut last, true), None);
        assert_eq!(lock_change(&mut last, false), Some(SessionEvent::LockedHint(false)));
    }
}

//! The thread callback alone (without the restricted default DACL), Windows. A test binary of
//! its own: the change is process-wide.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
#![cfg(windows)]
#![expect(unsafe_code, reason = "reading the DACL of the test's own thread is an unsafe call")]

use sesa_platform::windows::kernel_object_dacl;
use sesa_platform::windows_harden::protect_threads;
use windows_sys::Win32::System::Threading::GetCurrentThread;

fn own_thread_dacl() -> String {
    // SAFETY: the pseudo handle of this thread.
    unsafe { kernel_object_dacl(GetCurrentThread()) }.unwrap()
}

fn restricted(sddl: &str) -> bool {
    !sddl.contains("GA;;;S-1-5-21") && (sddl.contains(";;;OW)") || sddl.contains(";;;S-1-3-4)"))
}

#[test]
fn the_callback_restricts_threads_that_start_later() {
    eprintln!("not restricted: {:?}", protect_threads().unwrap());
    // a second call is harmless
    protect_threads().unwrap();
    assert!(restricted(&own_thread_dacl()), "calling thread");
    let dacl = std::thread::spawn(own_thread_dacl).join().unwrap();
    assert!(restricted(&dacl), "new thread: {dacl}");
}

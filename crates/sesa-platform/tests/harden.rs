//! Thread and token hardening (Windows). A test binary of its own: the changes are
//! process-wide and cannot be undone.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
#![cfg(windows)]
#![expect(unsafe_code, reason = "reading the DACL of the test's own thread is an unsafe call")]

use sesa_platform::process::spawning;
use sesa_platform::windows::kernel_object_dacl;
use sesa_platform::windows_harden::{
    protect_threads, restrict_default_dacl, restrict_token_object,
};
use windows_sys::Win32::System::Threading::GetCurrentThread;

fn own_thread_dacl() -> String {
    // SAFETY: the pseudo handle of this thread.
    unsafe { kernel_object_dacl(GetCurrentThread()) }.unwrap()
}

fn restricted(sddl: &str) -> bool {
    !sddl.contains("GA;;;S-1-5-21") && (sddl.contains(";;;OW)") || sddl.contains(";;;S-1-3-4)"))
}

#[test]
fn new_and_existing_threads_are_restricted_and_children_still_work() {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (atx, arx) = std::sync::mpsc::channel();
    // a thread that exists before the hardening
    let old = std::thread::spawn(move || {
        rx.recv().unwrap();
        atx.send(own_thread_dacl()).unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    restrict_default_dacl().unwrap();
    restrict_token_object().unwrap();
    eprintln!("not restricted: {:?}", protect_threads().unwrap());
    // a second round is harmless
    restrict_default_dacl().unwrap();
    restrict_token_object().unwrap();
    protect_threads().unwrap();
    assert!(restricted(&own_thread_dacl()), "calling thread");

    tx.send(()).unwrap();
    let dacl = arx.recv().unwrap();
    assert!(restricted(&dacl), "existing thread: {dacl}");
    old.join().unwrap();
    // a new thread, without calling anything
    let dacl = std::thread::spawn(|| {
        // born restricted: restricting it again is no error
        sesa_platform::windows::restrict_current_thread().unwrap();
        own_thread_dacl()
    })
    .join()
    .unwrap();
    assert!(restricted(&dacl), "new thread: {dacl}");

    // piped children start and talk
    let out = spawning(|| {
        std::process::Command::new("cmd")
            .args(["/c", "echo hello"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
    })
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello"));
    let dacl = std::thread::spawn(own_thread_dacl).join().unwrap();
    assert!(restricted(&dacl), "after a child: {dacl}");
}

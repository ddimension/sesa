//! Windows: an inheritable handle of sesa (an agent harness pipe) must not reach a child once
//! [`sesa_client::sys::seal_inherited_handles`] ran. One test only: the function acts on every
//! handle of the process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]
#![cfg(windows)]
#![expect(
    unsafe_code,
    reason = "std cannot change handle inheritance or adopt a raw handle without unsafe"
)]
#![expect(clippy::assert_is_empty, reason = "the failure output shows nothing more here")]

use std::io::{Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

const ENV_HANDLE: &str = "SESA_TEST_LEAKED_HANDLE";
const NAME: &str = "an_inheritable_handle_does_not_reach_the_child_after_sealing";

/// The child writes to a handle value of the parent; returns what arrived in the pipe.
fn leak(seal: bool) -> Vec<u8> {
    let (mut reader, writer) = std::io::pipe().unwrap();
    // SAFETY: a valid handle that we own.
    let ok = unsafe {
        SetHandleInformation(writer.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
    };
    assert_ne!(ok, 0);
    if seal {
        sesa_client::sys::seal_inherited_handles();
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--test-threads=1"])
        .env(ENV_HANDLE, (writer.as_raw_handle() as usize).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    drop(writer);
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    got
}

#[test]
fn an_inheritable_handle_does_not_reach_the_child_after_sealing() {
    if let Ok(v) = std::env::var(ENV_HANDLE) {
        let h = v.parse::<usize>().unwrap() as RawHandle;
        // SAFETY: deliberately a handle value we may not own; never closed here.
        let mut f = ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(h) });
        let _ = f.write_all(b"leak");
        return;
    }
    // control: without sealing the child can write into our pipe
    assert_eq!(leak(false), b"leak");
    assert!(leak(true).is_empty());
}

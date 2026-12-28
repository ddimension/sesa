//! Process hardening on Windows (ADR 0040 point 4).
//!
//! * **Process DACL**: other processes of the same user may wait for the daemon, query basic
//!   facts and terminate it, nothing else: no `PROCESS_VM_READ` / `VM_WRITE` / `VM_OPERATION`,
//!   no `CREATE_THREAD`, `DUP_HANDLE` or `SET_INFORMATION`. The `OWNER RIGHTS` entry
//!   (`S-1-3-4`) takes the owner's implicit `WRITE_DAC` away, so the DACL cannot simply be
//!   rewritten. SYSTEM keeps full access. `QUERY_LIMITED_INFORMATION` also allows opening the
//!   token, which has a DACL of its own (below).
//! * **Threads and token** ([`early`], see [`sesa_platform::windows_harden`]): a thread handle
//!   with `SET_CONTEXT` would be another way in. Before any thread exists, the token default
//!   DACL is restricted (every new thread is born restricted, also thread-pool and `WinRT`
//!   threads), the token cannot be opened to change it back, and the threads that exist
//!   already are restricted. A TLS callback restricts attaching threads as a second layer.
//!   Child processes are started through [`sesa_platform::process::spawning`].
//! * **No crash dumps**: error mode without fault dialog, `WerSetFlags` without heap, and the
//!   executable on the user's Windows Error Reporting exclusion list. An administrator's
//!   `LocalDumps` registry setting still dumps.
//! * **Mitigation policies**: strict handle checks, no extension point DLLs, no images from
//!   remote or low-integrity locations, System32 first, and only Microsoft-signed DLLs from
//!   now on (the daemon loads system DLLs only; third-party hooks, IMEs and Winsock providers
//!   are kept out).
//!
//! An elevated administrator with `SeDebugPrivilege` passes all of this, as root does on Linux.

#![expect(unsafe_code, reason = "std has no error mode, error reporting or process mitigation API")]

use std::io;
use std::sync::OnceLock;

use sesa_platform::windows::{restrict_current_process, restrict_current_thread, wide};
use sesa_platform::windows_harden::{
    protect_threads, restrict_default_dacl, restrict_token_object,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WerAddExcludedApplication, WerSetFlags,
};
use windows_sys::Win32::System::Threading::{
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy,
    ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
};

/// Failures of [`early`], logged by [`apply`] once logging is up. The daemon starts anyway: the
/// restrictions are defence in depth against code of the same user, and without the daemon there
/// is no approval at all.
static EARLY: OnceLock<Vec<String>> = OnceLock::new();

/// [`protect_threads`] as a step of [`early`]: threads it could not restrict are one error.
fn threads() -> io::Result<()> {
    let failed = protect_threads()?;
    if failed.is_empty() { Ok(()) } else { Err(io::Error::other(failed.join("; "))) }
}

/// Restricts the threads and the token (see the module documentation). Call it first in `main`,
/// before anything can create a thread.
pub fn early() {
    type Step = fn() -> io::Result<()>;
    let steps: [(&str, Step); 3] = [
        ("the default DACL of new threads", restrict_default_dacl),
        ("the access to the process token", restrict_token_object),
        ("the access to the threads", threads),
    ];
    let failed = steps
        .iter()
        .filter_map(|(what, f)| f().err().map(|e| format!("could not restrict {what}: {e}")))
        .collect();
    let _ = EARLY.set(failed);
}

/// Restricts the calling thread (see the module documentation). Call it first in every thread
/// the daemon creates.
pub fn protect_thread() {
    if let Err(e) = restrict_current_thread() {
        tracing::warn!("could not restrict a thread: {e}");
    }
}

/// Turns off crash dialogs and excludes the process from error report dumps (memory holds secrets).
fn no_dumps() {
    // SAFETY: plain calls with constant arguments.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        if WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) < 0 {
            tracing::debug!("WerSetFlags failed");
        }
    }
    let exe = std::env::current_exe().ok().and_then(|p| p.file_name().map(wide));
    if let Some(exe) = exe {
        // SAFETY: NUL-terminated name; per user (second argument 0), no elevation needed.
        if unsafe { WerAddExcludedApplication(exe.as_ptr(), 0) } < 0 {
            tracing::warn!("could not exclude the daemon from Windows Error Reporting");
        }
    }
}

/// Applies the process mitigation policies; a refused one is only logged.
fn mitigations() {
    // Each policy structure is one DWORD of flags.
    let policies = [
        // raise on invalid handles, permanently
        ("strict handle checks", ProcessStrictHandleCheckPolicy, 0b11u32),
        ("extension points", ProcessExtensionPointDisablePolicy, 0b1),
        // no remote images, no low-integrity images, System32 first
        ("image loading", ProcessImageLoadPolicy, 0b111),
        // MicrosoftSignedOnly: the daemon needs no other DLLs (Hello and WinRT are Windows')
        ("signed images only", ProcessSignaturePolicy, 0b1),
    ];
    for (name, policy, flags) in policies {
        // SAFETY: the buffer is a DWORD of the given size.
        let ok = unsafe {
            SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>())
        };
        if ok == 0 {
            tracing::warn!(
                "mitigation policy ({name}) not applied: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// Applies all of the above to this process; logs a warning when the DACL cannot be set.
pub fn apply() {
    for problem in EARLY.get().into_iter().flatten() {
        tracing::warn!("{problem}");
    }
    if let Err(e) = restrict_current_process() {
        tracing::warn!("could not restrict the access to the daemon process: {e}");
    }
    protect_thread();
    no_dumps();
    mitigations();
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_platform::windows::{LIMITED_PROCESS_RIGHTS, kernel_object_dacl, limited_dacl};
    use windows_sys::Win32::System::Threading::GetCurrentThread;

    #[test]
    fn the_user_gets_no_memory_or_thread_access() {
        // only the DACL of this thread: restricting the test process would outlive the test
        std::thread::spawn(|| {
            protect_thread();
            // SAFETY: the pseudo handle of this thread.
            let sddl = unsafe { kernel_object_dacl(GetCurrentThread()) }.unwrap();
            assert!(!sddl.contains("GA;;;S-1-5-21"), "{sddl}");
            assert!(sddl.contains(";;;OW)") || sddl.contains(";;;S-1-3-4)"), "{sddl}");
        })
        .join()
        .unwrap();
        // PROCESS_VM_READ, VM_WRITE, VM_OPERATION, CREATE_THREAD, DUP_HANDLE, SET_INFORMATION,
        // WRITE_DAC, WRITE_OWNER
        for forbidden in [0x10, 0x20, 0x8, 0x2, 0x40, 0x200, 0x4_0000, 0x8_0000] {
            assert_eq!(LIMITED_PROCESS_RIGHTS & forbidden, 0, "{forbidden:#x}");
        }
        let dacl = limited_dacl(LIMITED_PROCESS_RIGHTS).unwrap();
        assert!(dacl.contains("(A;;0x101001;;;OW)"), "{dacl}");
    }
}

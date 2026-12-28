//! Keeping other processes of the same user out of the threads and the token of a sesa process
//! (ADR 0040 point 4). A thread handle with `SET_CONTEXT` is as good as code execution, and a
//! new thread gets its DACL from the **default DACL** of the process token, not from the DACL of
//! the process.
//!
//! Layers, in the order sesad applies them:
//! 1. [`restrict_default_dacl`]: every new thread (also thread-pool, `WinRT` and runtime threads)
//!    is born with the restricted DACL. [`crate::process::spawning`] restores the normal default
//!    while a child process is created.
//! 2. [`restrict_token_object`]: other processes cannot open the token to change that default.
//! 3. [`protect_threads`]: the threads that exist already are restricted, and a TLS callback
//!    restricts every thread that attaches later (a second layer; on its own it leaves a short
//!    window between the creation of a thread and its first instruction).
//!
//! None of this helps against a process that started the sesa process itself (it holds full
//! handles from `CreateProcess`), nor against elevated administrators.

#![expect(unsafe_code, reason = "std has no thread DACL, default DACL or thread callback API")]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TOKEN_QUERY, TokenDefaultDacl,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, OpenProcessToken,
    OpenThread,
};

use crate::windows::{
    LIMITED_THREAD_RIGHTS, PrivateDescriptor, limited_dacl, restrict_current_thread,
};

/// Access right: read the security descriptor.
const READ_CONTROL: u32 = 0x2_0000;
/// Access right: change the DACL.
const WRITE_DAC: u32 = 0x4_0000;
/// Reason code of the loader for a new thread.
const DLL_THREAD_ATTACH: u32 = 2;

/// What other processes of the user may do with the token of a hardened process: duplicate,
/// impersonate, query, read the DACL. Not `ADJUST_DEFAULT` / `ADJUST_PRIVILEGES` / `WRITE_DAC`.
pub const LIMITED_TOKEN_RIGHTS: u32 = 0x2 | 0x4 | 0x8 | 0x10 | READ_CONTROL;

/// The DACL descriptor of new threads once [`protect_threads`] ran (leaked, never freed).
static THREAD_SD: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());

/// Called by the loader in every new thread, before its start routine; under the loader lock,
/// so it only makes one system call.
unsafe extern "system" fn on_thread(_module: *mut core::ffi::c_void, reason: u32, _r: *mut u8) {
    if reason != DLL_THREAD_ATTACH {
        return;
    }
    let sd = THREAD_SD.load(Ordering::SeqCst);
    if !sd.is_null() {
        // SAFETY: the pseudo handle of this thread; a descriptor that lives forever.
        unsafe {
            SetKernelObjectSecurity(
                GetCurrentThread(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            )
        };
    }
}

/// The TLS callback table entry of [`on_thread`].
#[used]
#[unsafe(link_section = ".CRT$XLM")]
static THREAD_CALLBACK: unsafe extern "system" fn(*mut core::ffi::c_void, u32, *mut u8) = on_thread;

/// Turns the `BOOL` of a Win32 call into a result, with the last OS error.
fn check(ok: i32) -> io::Result<()> {
    if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Replaces the DACL of a kernel object by the protected one of `sd`.
fn set_dacl(handle: HANDLE, sd: &PrivateDescriptor) -> io::Result<()> {
    // SAFETY: a valid handle with WRITE_DAC and a valid descriptor.
    check(unsafe {
        SetKernelObjectSecurity(
            handle,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.raw(),
        )
    })
}

/// Restricts all threads of this process: the existing ones now, later ones when they start.
/// Fails if the calling thread cannot be restricted. Another thread that cannot be restricted
/// (one that is ending, for example) does not stop the rest: it is described in the result.
/// Safe to call again.
///
/// # Errors
/// If the calling thread cannot be restricted or the threads cannot be listed.
#[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
pub fn protect_threads() -> io::Result<Vec<String>> {
    // Keeps the callback entry in the link.
    std::hint::black_box(&THREAD_CALLBACK);
    let sd: &'static PrivateDescriptor =
        Box::leak(Box::new(PrivateDescriptor::from_sddl(&limited_dacl(LIMITED_THREAD_RIGHTS)?)?));
    THREAD_SD.store(sd.raw(), Ordering::SeqCst);
    restrict_current_thread()
        .map_err(|e| io::Error::new(e.kind(), format!("the calling thread: {e}")))?;
    let mut failed = Vec::new();
    // SAFETY: plain call.
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that we own.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(h) };
    // SAFETY: plain calls.
    let (pid, this) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
    // SAFETY: zero is valid for this plain struct.
    let mut e: THREADENTRY32 = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<THREADENTRY32>() as u32;
    // SAFETY: valid snapshot and a sized entry.
    let mut ok = unsafe { Thread32First(snapshot.as_raw_handle(), &raw mut e) };
    while ok != 0 {
        if e.th32OwnerProcessID == pid && e.th32ThreadID != this {
            // SAFETY: plain call; a null handle is skipped.
            let t = unsafe { OpenThread(WRITE_DAC, 0, e.th32ThreadID) };
            if !t.is_null() {
                // SAFETY: a fresh handle that we own.
                let t = unsafe { OwnedHandle::from_raw_handle(t) };
                if let Err(err) = set_dacl(t.as_raw_handle(), sd) {
                    failed.push(format!("thread {}: {err}", e.th32ThreadID));
                }
            }
            // else: restricted already (WRITE_DAC denied) or gone
        }
        // SAFETY: as above.
        ok = unsafe { Thread32Next(snapshot.as_raw_handle(), &raw mut e) };
    }
    Ok(failed)
}

/// The handle to the own token (opened before the token is restricted) and its original
/// default DACL.
struct Token {
    /// Opened with the right to adjust the default DACL.
    handle: OwnedHandle,
    /// A `TOKEN_DEFAULT_DACL` with its ACL (u64 keeps it aligned).
    original: Vec<u64>,
    /// Carries the DACL that new threads get.
    restricted: PrivateDescriptor,
    /// Held while the default DACL is relaxed, so that concurrent spawns do not interleave.
    lock: Mutex<()>,
}

/// Set once by [`restrict_default_dacl`].
static TOKEN: OnceLock<Token> = OnceLock::new();

/// Opens the token of this process with the rights to change its default DACL.
fn own_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle of the current process.
    check(unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_DEFAULT | TOKEN_QUERY | READ_CONTROL | WRITE_DAC,
            &raw mut token,
        )
    })?;
    // SAFETY: a fresh handle that we own.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The current default DACL of `token` as a `TOKEN_DEFAULT_DACL` buffer.
fn read_default_dacl(token: &OwnedHandle) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: size query.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenDefaultDacl, null_mut(), 0, &raw mut len)
    };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer has at least `len` bytes.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    })?;
    Ok(buf)
}

/// Sets the default DACL of `token`.
#[expect(clippy::cast_possible_truncation, reason = "the size of a small struct")]
fn set_default_dacl(token: &OwnedHandle, info: *const TOKEN_DEFAULT_DACL) -> io::Result<()> {
    // SAFETY: a valid token handle and a TOKEN_DEFAULT_DACL whose ACL is alive.
    check(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            info.cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    })
}

/// Makes the DACL of `sd` the default DACL of `token`.
fn set_restricted(token: &OwnedHandle, sd: &PrivateDescriptor) -> io::Result<()> {
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: a valid descriptor; `dacl` points into it.
    check(unsafe {
        GetSecurityDescriptorDacl(sd.raw(), &raw mut present, &raw mut dacl, &raw mut defaulted)
    })?;
    set_default_dacl(token, &TOKEN_DEFAULT_DACL { DefaultDacl: dacl })
}

/// New objects of this process without an explicit descriptor (above all its threads) get the
/// restricted DACL. Call before any thread is created.
///
/// # Errors
/// If the token cannot be opened, read or changed.
pub fn restrict_default_dacl() -> io::Result<()> {
    // done already: the token could not be opened for writing a second time
    if TOKEN.get().is_some() {
        return Ok(());
    }
    let handle = own_token()?;
    let original = read_default_dacl(&handle)?;
    let restricted = PrivateDescriptor::from_sddl(&limited_dacl(LIMITED_THREAD_RIGHTS)?)?;
    set_restricted(&handle, &restricted)?;
    let _ = TOKEN.set(Token { handle, original, restricted, lock: Mutex::new(()) });
    Ok(())
}

/// Other processes of the user can no longer change the token (its default DACL above all).
/// Call after [`restrict_default_dacl`], which keeps the only handle that still can.
///
/// # Errors
/// If the current user cannot be read or the token cannot be restricted.
pub fn restrict_token_object() -> io::Result<()> {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.load(Ordering::SeqCst) {
        return Ok(());
    }
    let me = crate::windows::current_user_sid()?;
    let r = LIMITED_TOKEN_RIGHTS;
    let sd = PrivateDescriptor::from_sddl(&format!(
        "D:P(A;;{r:#x};;;{me})(A;;{r:#x};;;OW)(A;;GA;;;SY)"
    ))?;
    let fresh;
    #[expect(clippy::single_match_else, reason = "the fallback arm also initializes `fresh`")]
    let token = match TOKEN.get() {
        Some(t) => &t.handle,
        None => {
            fresh = own_token()?;
            &fresh
        }
    };
    set_dacl(token.as_raw_handle(), &sd)?;
    DONE.store(true, Ordering::SeqCst);
    Ok(())
}

/// Runs `start` with the original default DACL, then restricts it again.
#[expect(clippy::items_after_statements, reason = "the guard type is only used here")]
pub(crate) fn spawning<T>(start: impl FnOnce() -> T) -> T {
    let Some(t) = TOKEN.get() else { return start() };
    let _one = t.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    /// Restores the restriction also when `start` panics.
    struct Restore<'a>(&'a Token);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if let Err(e) = set_restricted(&self.0.handle, &self.0.restricted) {
                // Without the restriction new threads rely on the thread callback alone.
                eprintln!("sesa: cannot restrict the default DACL again: {e}");
            }
        }
    }
    let _restore = Restore(t);
    if let Err(e) = set_default_dacl(&t.handle, t.original.as_ptr().cast()) {
        eprintln!("sesa: cannot restore the default DACL to start a process: {e}");
    }
    start()
}

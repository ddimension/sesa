//! Locking secret buffers into physical memory, so that they are not written to swap or the page
//! file. Best effort: callers continue unlocked when it fails (`RLIMIT_MEMLOCK` on Unix, the
//! working set minimum on Windows).

use std::io;

/// Locks the pages of `buf` (`mlock` / `VirtualLock`). An empty buffer is a no-op.
///
/// The buffer must not be reallocated or freed while locked; call [`unlock`] with the same slice
/// before that. Locks do not nest and work on whole pages.
///
/// # Errors
/// If the system refuses to lock the pages, for example because of the limit.
#[expect(unsafe_code, reason = "std has no mlock or VirtualLock")]
pub fn lock(buf: &[u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    // SAFETY: pointer and length describe a live, borrowed slice; locking does not modify it.
    #[cfg(unix)]
    let ok = unsafe { libc::mlock(buf.as_ptr().cast(), buf.len()) } == 0;
    // SAFETY: as above.
    #[cfg(windows)]
    let ok =
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(buf.as_ptr().cast(), buf.len()) }
            != 0;
    if ok { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Undoes [`lock`] for the same slice.
#[expect(unsafe_code, reason = "std has no munlock or VirtualUnlock")]
pub fn unlock(buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: a live slice; unlocking does not modify it.
    #[cfg(unix)]
    unsafe {
        libc::munlock(buf.as_ptr().cast(), buf.len());
    }
    // SAFETY: as above.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(buf.as_ptr().cast(), buf.len());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lock_and_unlock() {
        let b = vec![7u8; 64];
        if super::lock(&b).is_ok() {
            super::unlock(&b);
        }
        assert!(super::lock(&[]).is_ok());
    }
}

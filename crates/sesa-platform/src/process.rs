//! Starting child processes from a hardened process (ADR 0040 point 4).

/// Runs `start` (the call that creates a child process and its pipes) with the normal token
/// default DACL. A no-op unless [`crate::windows_harden::restrict_default_dacl`] ran: the
/// restricted default DACL would be inherited by the child and would make the pipes of a piped
/// child impossible to open. Threads created meanwhile are restricted by the thread callback.
///
/// Wrap every `spawn` / `output` of a process that hardens itself (sesad). Unix: calls `start`.
pub fn spawning<T>(start: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    {
        crate::windows_harden::spawning(start)
    }
    #[cfg(not(windows))]
    {
        start()
    }
}

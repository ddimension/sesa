//! Platform layer of sesa (ADR 0040): the few OS primitives that several crates need, each with a
//! Unix and a Windows implementation. A leaf crate without internal dependencies.
//!
//! * [`fs`]: files and directories that only the current user can access (`0600`/`0700` on Unix,
//!   an owner-only protected DACL on Windows) and the check that verifies it.
//! * [`user`]: identity of the current user (uid or SID) and machine facts.
//! * [`app_bundle`]: where `sesa.app` is installed on macOS.
//! * [`dirs`]: standard configuration, state, runtime and temporary directories.
//! * [`launchd`]: the launchd agent of the daemon on macOS (names, `launchctl`).
//! * [`ssh_alg`]: host key algorithm list of the installed OpenSSH and the hint for a failed
//!   negotiation (ADR 0038).
//! * [`stdio`]: pipes to a child (Windows: overlapped ones for the OpenSSH tools).
//! * [`mem`]: locking memory against swapping (`mlock` / `VirtualLock`).
//! * `windows` (Windows only): security descriptors and SIDs, shared with the pipe transport.

pub mod app_bundle;
pub mod dirs;
pub mod fs;
pub mod launchd;
pub mod mem;
pub mod process;
pub mod ssh_alg;
pub mod statelock;
pub mod stdio;
pub mod user;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub mod windows_harden;
#[cfg(windows)]
pub mod windows_image;

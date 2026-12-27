//! Process control: signals (Unix) or Job Objects and process termination (Windows), the
//! exclusive file lock and daemon detaching. The only `unsafe` of the crate lives here and in
//! the pseudo terminal setup of the children.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

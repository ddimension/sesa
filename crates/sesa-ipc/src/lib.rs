//! IPC protocol (UDS/named pipe), peer identification and process tree analysis.
//!
//! Currently contains: [`peer`] (Spike B, peer identification over Unix domain sockets) and
//! [`proto`] (wire types and framing; the transport follows in a later package).

pub mod forward;
pub mod peer;
pub mod proto;
pub mod secmem;

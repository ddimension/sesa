//! IPC protocol (UDS/named pipe), peer identification and process tree analysis.
//!
//! Contains [`transport`] (Unix sockets / Windows named pipes), [`peer`] (peer identification and
//! process chain), [`proto`] (wire types and framing), [`forward`] (relay host forwards), [`mux`] (stdio links) and
//! [`secmem`] (locked buffers).

pub mod forward;
pub mod mux;
pub mod peer;
pub mod proto;
pub mod secmem;
pub mod transport;

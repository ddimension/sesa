//! Vaultwarden backend based on the Bitwarden SDK (`VaultBackend` implementation).
//!
//! See `docs/vaultwarden-backends.md` for features, state files and the pinned SDK revision.

mod auth;
mod backend;
pub mod device;
mod device_login;
mod generate;
mod http;
mod model;
mod restart;
mod send;
mod sso;
mod sync;
mod watch;

pub use backend::SdkBackend;
pub use generate::generate;
pub use http::{CLIENT_NAME, CLIENT_VERSION, DEVICE_TYPE};

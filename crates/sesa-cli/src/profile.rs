//! Profiles: a saved item reference + mapping in `<config dir>/profiles/<name>.toml`
//! (implemented in `sesa_client::profile`, shared with the GUI).

pub use sesa_client::profile::{Profile, dir, list, load, remove, save};

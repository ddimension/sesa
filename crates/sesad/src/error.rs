//! Daemon error type (startup, storage, configuration). Request errors use `proto::Response::Error`.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration: {0}")]
    Config(#[from] sesa_core::config::ConfigError),
    #[error("store: {0}")]
    Store(#[from] rusqlite::Error),
    #[error("serialization: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
    /// Needs an unlocked account that is not available (user-facing, not an internal fault).
    #[error("{0}")]
    Locked(String),
}

pub type Result<T> = std::result::Result<T, Error>;

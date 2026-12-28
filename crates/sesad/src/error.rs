//! Daemon error type (startup, storage, configuration). Request errors use `proto::Response::Error`.

/// Errors that stop an operation.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// File or socket access failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid configuration.
    #[error("configuration: {0}")]
    Config(#[from] sesa_core::config::ConfigError),
    /// Database failure.
    #[error("store: {0}")]
    Store(#[from] rusqlite::Error),
    /// (De)serialization failed.
    #[error("serialization: {0}")]
    Json(#[from] serde_json::Error),
    /// Anything else, as a message.
    #[error("{0}")]
    Other(String),
    /// Needs an unlocked account that is not available (user-facing, not an internal fault).
    #[error("{0}")]
    Locked(String),
}

/// Result with the daemon error.
pub type Result<T> = std::result::Result<T, Error>;

use sesa_ipc::proto::{ErrorCode, FrameError};

/// Result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Errors of the client library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The daemon socket cannot be reached (daemon not running or wrong path).
    #[error("cannot connect to sesad at {path}: {source}")]
    Connect {
        /// Socket path that was tried.
        path: String,
        /// Why connecting failed.
        source: std::io::Error,
    },
    /// Local I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A protocol frame could not be read or written.
    #[error("protocol error: {0}")]
    Frame(#[from] FrameError),
    /// The daemon closed the connection.
    #[error("connection closed by the daemon")]
    Closed,
    /// The handshake was rejected.
    #[error("rejected by the daemon ({code:?}): {message}")]
    Rejected {
        /// Protocol error code.
        code: ErrorCode,
        /// Daemon's explanation.
        message: String,
    },
    /// The daemon answered a request with `error`.
    #[error("{message} ({code:?})")]
    Server {
        /// Protocol error code.
        code: ErrorCode,
        /// Daemon's explanation.
        message: String,
    },
    /// The answer does not fit the request.
    #[error("unexpected response `{0}`")]
    Unexpected(&'static str),
    /// Invalid or missing configuration.
    #[error("{0}")]
    Config(String),
    /// Any other failure, described by the message.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Error code if the daemon reported one.
    #[must_use]
    pub const fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Server { code, .. } | Self::Rejected { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// The daemon could not be reached at all.
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        matches!(self, Self::Connect { .. })
    }
}

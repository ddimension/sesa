use sesa_ipc::proto::{ErrorCode, FrameError};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The daemon socket cannot be reached (daemon not running or wrong path).
    #[error("cannot connect to sesad at {path}: {source}")]
    Connect {
        path: String,
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Frame(#[from] FrameError),
    #[error("connection closed by the daemon")]
    Closed,
    /// The handshake was rejected.
    #[error("rejected by the daemon ({code:?}): {message}")]
    Rejected { code: ErrorCode, message: String },
    /// The daemon answered a request with `error`.
    #[error("{message} ({code:?})")]
    Server { code: ErrorCode, message: String },
    #[error("unexpected response `{0}`")]
    Unexpected(&'static str),
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Error code if the daemon reported one.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Server { code, .. } | Self::Rejected { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Connect { .. })
    }
}

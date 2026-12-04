//! Errors from OAuth configuration and persistence.

/// An OAuth foundation operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Invalid application or OAuth configuration.
    #[error("{0}")]
    Configuration(&'static str),
    /// A caller supplied an invalid SHA-256 digest.
    #[error("expected a lowercase SHA-256 hex digest")]
    InvalidDigest,
    /// The OAuth store could not complete the operation. HTTP authentication maps this to 503.
    #[error("the OAuth store could not complete the operation")]
    Store(laravel::Error),
}

/// Result of an OAuth foundation operation.
pub type Result<T> = std::result::Result<T, Error>;

impl From<laravel::Error> for Error {
    fn from(error: laravel::Error) -> Self {
        Self::Store(error)
    }
}

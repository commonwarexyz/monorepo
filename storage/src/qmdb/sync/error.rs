//! Shared sync error types that can be used across different database implementations.

use crate::{
    merkle::{Family, Location},
    qmdb::{self},
};
use commonware_cryptography::Digest;
use commonware_utils::range::NonEmptyRange;

/// Errors from a [`Source`](crate::qmdb::sync::source::Source) when serving a request.
#[derive(Debug, thiserror::Error)]
pub enum ServeError<F: Family> {
    #[error("source database error: {0}")]
    Database(#[from] qmdb::Error<F>),
    #[error("source missing")]
    MissingSource,
}

impl<F: Family> crate::Error for ServeError<F> {
    fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Database(error) if error.is_closed_or_aborted())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError<F: Family, D: Digest> {
    /// Hash mismatch after sync
    #[error("root digest mismatch - expected {expected:?}, got {actual:?}")]
    RootMismatch { expected: D, actual: D },
    /// The source finished without a response that satisfies the request.
    #[error("source returned no valid response")]
    InvalidResponse,
    /// Invalid target parameters
    #[error("invalid target bounds [{}, {})", .bounds.start(), .bounds.end())]
    InvalidTarget { bounds: NonEmptyRange<Location<F>> },
    /// Invalid client state
    #[error("invalid client state")]
    InvalidState,
    /// Sync target root unchanged
    #[error("sync target root unchanged")]
    SyncTargetRootUnchanged,
    /// Sync stalled - no pending fetches
    #[error("sync stalled - no pending fetches")]
    SyncStalled,
    /// Sync finish signal channel closed before finish was requested.
    #[error("sync finish signal channel closed before finish was requested")]
    FinishChannelClosed,
}

/// Errors that can occur during database synchronization.
#[derive(Debug, thiserror::Error)]
pub enum Error<F, U, D>
where
    F: Family,
    U: std::error::Error + Send + 'static,
    D: Digest,
{
    /// Database error
    #[error("database error: {0}")]
    Database(crate::qmdb::Error<F>),

    /// Source error
    #[error("source error: {0:?}")]
    Source(U),

    /// Engine error
    #[error("engine error: {0}")]
    Engine(EngineError<F, D>),
}

impl<F, U, D> crate::Error for Error<F, U, D>
where
    F: Family,
    U: crate::Error + Send + 'static,
    D: Digest,
{
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Database(error) => error.is_closed_or_aborted(),
            Self::Source(error) => error.is_closed_or_aborted(),
            Self::Engine(_) => false,
        }
    }
}

impl<F, T, U, D> From<T> for Error<F, U, D>
where
    F: Family,
    U: std::error::Error + Send + 'static,
    D: Digest,
    T: Into<crate::qmdb::Error<F>>,
{
    fn from(err: T) -> Self {
        Self::Database(err.into())
    }
}

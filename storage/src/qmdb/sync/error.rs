//! Shared sync error types that can be used across different database implementations.

use crate::{
    merkle::{Family, Location},
    qmdb::{self},
    settle::StorageError,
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

impl<F: Family> ServeError<F> {
    /// Returns whether the runtime closed the resource or aborted the wait before the operation
    /// finished. The outcome of the operation is unknown. An error for which this returns
    /// `false` is a storage failure unless it is absent (see [`Self::is_absent`]).
    pub const fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Database(err) if err.is_closed_or_aborted())
    }

    /// Returns whether the source cannot serve the request: it is missing, or its database
    /// reports the request as absent (see [`qmdb::Error::is_absent`]).
    pub const fn is_absent(&self) -> bool {
        match self {
            Self::Database(err) => err.is_absent(),
            Self::MissingSource => true,
        }
    }
}

impl<F: Family> StorageError for ServeError<F> {
    fn is_closed_or_aborted(&self) -> bool {
        Self::is_closed_or_aborted(self)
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

impl<F, U, D> Error<F, U, D>
where
    F: Family,
    U: StorageError + 'static,
    D: Digest,
{
    /// Returns whether the runtime closed the resource or aborted the wait before an operation
    /// of the sync finished, on the database being synced or on its source. The outcome of that
    /// operation is unknown.
    pub fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Database(err) => err.is_closed_or_aborted(),
            Self::Source(err) => err.is_closed_or_aborted(),
            Self::Engine(_) => false,
        }
    }
}

impl<F, U, D> StorageError for Error<F, U, D>
where
    F: Family,
    U: StorageError + 'static,
    D: Digest,
{
    fn is_closed_or_aborted(&self) -> bool {
        Self::is_closed_or_aborted(self)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::Error as JournalError,
        merkle::{Error as MerkleError, mmr},
        metadata::Error as MetadataError,
    };
    use commonware_cryptography::sha256;
    use commonware_runtime::Error as RuntimeError;
    use rstest::rstest;
    use std::convert::Infallible;

    type TestServeError = ServeError<mmr::Family>;
    type TestSyncError = Error<mmr::Family, Infallible, sha256::Digest>;

    /// The error of a sync whose source is a database or a snapshot.
    type DirectSyncError = Error<mmr::Family, qmdb::Error<mmr::Family>, sha256::Digest>;

    /// The error of a sync whose source is an optional database or snapshot.
    type OptionalSyncError = Error<mmr::Family, TestServeError, sha256::Digest>;

    /// A source read the runtime interrupts interrupts the sync, whether the source serves
    /// directly or from behind an `Option`. A failed source read stays a failure.
    #[rstest]
    #[case::closed(|| RuntimeError::Closed, true)]
    #[case::aborted(|| RuntimeError::Aborted, true)]
    #[case::failed(|| RuntimeError::ReadFailed, false)]
    fn source_read_keeps_its_class(#[case] cause: fn() -> RuntimeError, #[case] interrupted: bool) {
        let read = || qmdb::Error::<mmr::Family>::Journal(JournalError::Runtime(cause()));
        let direct = DirectSyncError::Source(read());
        assert_eq!(direct.is_closed_or_aborted(), interrupted, "{direct}");
        let optional = OptionalSyncError::Source(read().into());
        assert_eq!(optional.is_closed_or_aborted(), interrupted, "{optional}");
    }

    /// A source that is missing or refuses a request does not interrupt the sync.
    #[test]
    fn source_refusal_is_not_an_interruption() {
        let missing = OptionalSyncError::Source(TestServeError::MissingSource);
        assert!(!missing.is_closed_or_aborted(), "{missing}");
        let pruned = DirectSyncError::Source(qmdb::Error::Journal(JournalError::ItemPruned(7)));
        assert!(!pruned.is_closed_or_aborted(), "{pruned}");
    }

    /// The refusals a serve returns for what a request can name are absent, never interruptions.
    #[test]
    fn serve_refusals_are_absent() {
        let location = mmr::Location::new(7);
        let refusals = [
            TestServeError::MissingSource,
            qmdb::Error::NotCommitBoundary(location).into(),
            qmdb::Error::HistoricalFloorPruned(location).into(),
            qmdb::Error::OperationPruned(location).into(),
            qmdb::Error::Journal(JournalError::ItemPruned(7)).into(),
            qmdb::Error::Journal(JournalError::ItemOutOfRange(7)).into(),
            qmdb::Error::Merkle(MerkleError::RangeOutOfBounds(location)).into(),
            qmdb::Error::Merkle(MerkleError::LocationOverflow(location)).into(),
            qmdb::Error::Merkle(MerkleError::ElementPruned(mmr::Position::new(7))).into(),
            qmdb::Error::Merkle(MerkleError::Empty).into(),
        ];
        for refusal in refusals {
            assert!(refusal.is_absent(), "{refusal}");
            assert!(!refusal.is_closed_or_aborted(), "{refusal}");
        }
    }

    /// An interrupted read is neither absent nor a failure, wherever the runtime error is wrapped.
    #[test]
    fn interruptions_are_closed_or_aborted() {
        let interruptions = [
            qmdb::Error::Runtime(RuntimeError::Closed),
            qmdb::Error::Journal(JournalError::Runtime(RuntimeError::Aborted)),
            qmdb::Error::Metadata(MetadataError::Runtime(RuntimeError::Closed)),
            qmdb::Error::Merkle(MerkleError::Journal(JournalError::Runtime(
                RuntimeError::Aborted,
            ))),
        ];
        for interruption in interruptions {
            let serve = TestServeError::from(interruption);
            assert!(serve.is_closed_or_aborted(), "{serve}");
            assert!(!serve.is_absent(), "{serve}");
            let TestServeError::Database(interruption) = serve else {
                unreachable!("built from a database error");
            };
            assert!(TestSyncError::Database(interruption).is_closed_or_aborted());
        }
    }

    /// A failed read and damaged data are neither absent nor interruptions.
    #[test]
    fn failures_are_neither_absent_nor_interruptions() {
        let failures = [
            qmdb::Error::DataCorrupted("injected"),
            qmdb::Error::Runtime(RuntimeError::ReadFailed),
            qmdb::Error::Journal(JournalError::Runtime(RuntimeError::BlobInsufficientLength)),
            qmdb::Error::Journal(JournalError::Runtime(RuntimeError::OffsetOverflow)),
            qmdb::Error::Journal(JournalError::Corruption("injected".into())),
            qmdb::Error::Journal(JournalError::OffsetOverflow),
            qmdb::Error::Metadata(MetadataError::Corruption("injected".into())),
            qmdb::Error::Merkle(MerkleError::MissingNode(mmr::Position::new(7))),
            qmdb::Error::Merkle(MerkleError::DataCorrupted("injected")),
            qmdb::Error::Merkle(MerkleError::Journal(JournalError::ItemPruned(7))),
            qmdb::Error::Merkle(MerkleError::Journal(JournalError::Runtime(
                RuntimeError::ReadFailed,
            ))),
        ];
        for failure in failures {
            let serve = TestServeError::from(failure);
            assert!(!serve.is_absent(), "{serve}");
            assert!(!serve.is_closed_or_aborted(), "{serve}");
            let TestServeError::Database(failure) = serve else {
                unreachable!("built from a database error");
            };
            assert!(!TestSyncError::Database(failure).is_closed_or_aborted());
        }
        assert!(!TestSyncError::Engine(EngineError::SyncStalled).is_closed_or_aborted());
    }
}

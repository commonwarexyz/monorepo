//! Handling storage results at the owner of the data.
//!
//! ```text
//! stored value or absence  --> caller handles the result
//! closed or aborted        --> stop without reporting progress
//! other storage error      --> panic
//! ```

use std::{convert::Infallible, error::Error, fmt::Display};
use tracing::debug;

/// Distinguishes a runtime interruption from an error reported by storage.
pub trait StorageError: Error + Send {
    /// Whether the runtime closed the resource or aborted the wait, leaving the outcome unknown.
    fn is_closed_or_aborted(&self) -> bool;
}

impl StorageError for commonware_runtime::Error {
    fn is_closed_or_aborted(&self) -> bool {
        Self::is_closed_or_aborted(self)
    }
}

impl StorageError for Infallible {
    fn is_closed_or_aborted(&self) -> bool {
        match *self {}
    }
}

/// The runtime interrupted a storage call. Its owner must stop without reporting progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shutdown;

/// Returns the value, reports an interrupted call as [`Shutdown`] or panics on a storage failure.
/// Handle expected absence, such as a pruned item, before calling.
pub fn settle<T, E: StorageError>(
    result: Result<T, E>,
    operation: impl Display,
) -> Result<T, Shutdown> {
    match result {
        Ok(value) => Ok(value),
        Err(err) if err.is_closed_or_aborted() => {
            debug!(%operation, %err, "runtime shutdown interrupted storage");
            Err(Shutdown)
        }
        Err(err) => panic!("{operation}: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{archive, freezer, journal, merkle, metadata, mmr, ordinal, qmdb};
    use commonware_runtime::Error as RError;
    use rstest::rstest;

    /// A shutdown error at any depth of a storage error stops the caller.
    #[rstest]
    #[case::closed(|| RError::Closed)]
    #[case::aborted(|| RError::Aborted)]
    fn shutdown_stops_the_caller(#[case] cause: fn() -> RError) {
        fn stopped(err: impl StorageError) -> bool {
            settle(Err::<(), _>(err), "read") == Err(Shutdown)
        }
        let journal = || journal::Error::Runtime(cause());
        let metadata = || metadata::Error::Runtime(cause());
        assert!(stopped(cause()));
        assert!(stopped(journal()));
        assert!(stopped(journal::Error::Metadata(metadata())));
        assert!(stopped(metadata()));
        assert!(stopped(ordinal::Error::Runtime(cause())));
        assert!(stopped(freezer::Error::Runtime(cause())));
        assert!(stopped(freezer::Error::Journal(journal())));
        assert!(stopped(archive::Error::Journal(journal())));
        assert!(stopped(archive::Error::Metadata(metadata())));
        assert!(stopped(archive::Error::Ordinal(ordinal::Error::Runtime(
            cause()
        ))));
        assert!(stopped(archive::Error::Freezer(freezer::Error::Journal(
            journal()
        ))));
        assert!(stopped(merkle::Error::<mmr::Family>::Journal(journal())));
        assert!(stopped(merkle::Error::<mmr::Family>::Metadata(metadata())));
        assert!(stopped(
            journal::authenticated::Error::<mmr::Family>::Journal(journal())
        ));
        assert!(stopped(qmdb::Error::<mmr::Family>::Runtime(cause())));
        assert!(stopped(qmdb::Error::<mmr::Family>::Journal(journal())));
        assert!(stopped(qmdb::Error::<mmr::Family>::Merkle(
            merkle::Error::Journal(journal())
        )));
        assert_eq!(settle(Ok::<_, RError>(7), "read"), Ok(7));
    }

    /// A storage failure panics with the operation and the error.
    #[test]
    #[should_panic(expected = "failed to get block: journal error: runtime error: read failed")]
    fn failure_panics() {
        let err = archive::Error::Journal(journal::Error::Runtime(RError::ReadFailed));
        let _ = settle(Err::<(), _>(err), "failed to get block");
    }

    /// Damaged data is fatal.
    #[test]
    #[should_panic(expected = "failed to get block: record corrupted")]
    fn corruption_panics() {
        let _ = settle(
            Err::<(), _>(archive::Error::RecordCorrupted),
            "failed to get block",
        );
    }
}

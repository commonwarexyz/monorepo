//! One rule for the result of a storage call made by an actor that owns the data.
//!
//! ```text
//!  storage call --> Ok(value)                    use the value, where absence is a value
//!               --> Err, absence variant         a miss, handled by the caller before settle
//!               --> Err, closed or aborted       stop without a panic and without acting
//!               --> Err, anything else           panic
//! ```
//!
//! The runtime reports a call it cut off while shutting down as closed or aborted. The outcome
//! of that call is unknown, so its caller must not report progress on its strength.
//!
//! Some calls report absent data through a dedicated error variant, such as a pruned item, a
//! location out of range or a missing source. A caller that can receive one handles it before
//! it calls [`settle`]. Every error that reaches [`settle`] and is not an interruption means
//! storage failed, and an owner cannot treat lost local state as absent.
//!
//! [`settle`] applies the last two rows, and [`StorageError`] is how it tells an interruption
//! from every other error.

use crate::{archive, freezer, journal, merkle, metadata, ordinal, qmdb};
use std::{convert::Infallible, error::Error, fmt::Display};
use tracing::debug;

/// An error returned by a storage call.
pub trait StorageError: Error + Send {
    /// Returns whether the runtime closed the resource or aborted the wait before the operation
    /// finished, as it does while shutting down. The outcome of the operation is unknown.
    ///
    /// A caller stops without a panic and without acting on the operation. This does not tell
    /// absence from failure: a caller handles the variants that report absent data itself.
    fn is_closed_or_aborted(&self) -> bool;
}

/// Implements [`StorageError`] with the inherent classification of each error type.
macro_rules! impl_storage_error {
    ($(<$family:ident> $error:ty),+ $(,)?) => {
        $(
            impl<$family: merkle::Family> StorageError for $error {
                fn is_closed_or_aborted(&self) -> bool {
                    Self::is_closed_or_aborted(self)
                }
            }
        )+
    };
    ($($error:ty),+ $(,)?) => {
        $(
            impl StorageError for $error {
                fn is_closed_or_aborted(&self) -> bool {
                    Self::is_closed_or_aborted(self)
                }
            }
        )+
    };
}

impl_storage_error!(
    commonware_runtime::Error,
    metadata::Error,
    journal::Error,
    ordinal::Error,
    freezer::Error,
    archive::Error,
);
impl_storage_error!(
    <F> merkle::Error<F>,
    <F> journal::authenticated::Error<F>,
    <F> qmdb::Error<F>,
);

// A store that cannot fail is never interrupted.
impl StorageError for Infallible {
    fn is_closed_or_aborted(&self) -> bool {
        match *self {}
    }
}

/// The runtime cut a storage call off while shutting down. The caller stops without acting on
/// the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shutdown;

/// Unwraps the result of a storage call.
///
/// A call the runtime closed or aborted returns [`Shutdown`]. Any other error panics with
/// `operation` and the error, so the caller must have handled the variants that report absent
/// data before it calls this.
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
    use crate::mmr;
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

    /// Damaged data is a failure, not a shutdown.
    #[test]
    #[should_panic(expected = "failed to get block: record corrupted")]
    fn corruption_panics() {
        let _ = settle(
            Err::<(), _>(archive::Error::RecordCorrupted),
            "failed to get block",
        );
    }
}

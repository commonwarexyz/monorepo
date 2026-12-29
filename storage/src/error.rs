use std::convert::Infallible;

/// Distinguishes interrupted storage operations from failures.
pub trait Error: std::error::Error {
    /// Returns true if the runtime closed the resource or aborted the wait.
    /// Delegate through storage errors only. Decoding errors always indicate failed validation.
    fn is_closed_or_aborted(&self) -> bool;
}

impl Error for commonware_runtime::Error {
    fn is_closed_or_aborted(&self) -> bool {
        Self::is_closed_or_aborted(self)
    }
}

impl Error for Infallible {
    fn is_closed_or_aborted(&self) -> bool {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::{archive, freezer, journal, merkle, metadata, mmr, ordinal, qmdb, queue};
    use commonware_codec::Error as CodecError;
    use commonware_cryptography::sha256::Digest;
    use commonware_runtime::Error as RuntimeError;

    #[test]
    fn storage_interruption_follows_the_operation() {
        type Authenticated = journal::authenticated::Error<mmr::Family>;

        // Track the same runtime result through both the data and index paths.
        for err in [
            RuntimeError::Closed,
            RuntimeError::Aborted,
            RuntimeError::ReadFailed,
        ] {
            let interrupted = Error::is_closed_or_aborted(&err);
            let data = || journal::Error::Runtime(err.clone());
            let index = || metadata::Error::Runtime(err.clone());
            let archive = archive::Error::Freezer(freezer::Error::Journal(data()));
            let ordinal = archive::Error::Ordinal(ordinal::Error::Runtime(err.clone()));
            let tree = qmdb::Error::<mmr::Family>::Merkle(merkle::Error::Metadata(index()));
            let leaves = Authenticated::Journal(data());
            let nodes = Authenticated::Merkle(merkle::Error::Metadata(index()));
            assert_eq!(leaves.is_closed_or_aborted(), interrupted);
            assert_eq!(nodes.is_closed_or_aborted(), interrupted);
            assert_eq!(
                queue::Error::Journal(data()).is_closed_or_aborted(),
                interrupted
            );
            assert_eq!(archive.is_closed_or_aborted(), interrupted);
            assert_eq!(ordinal.is_closed_or_aborted(), interrupted);
            assert_eq!(tree.is_closed_or_aborted(), interrupted);
            assert_eq!(
                archive::Error::from(data()).is_closed_or_aborted(),
                interrupted
            );
            assert_eq!(
                archive::Error::from(index()).is_closed_or_aborted(),
                interrupted
            );
            assert_eq!(
                journal::Error::Metadata(index()).is_closed_or_aborted(),
                interrupted
            );
        }

        // An acknowledgement beyond the published range is a caller error.
        assert!(!queue::Error::PositionOutOfRange(4, 4).is_closed_or_aborted());

        // A decoder can attach an arbitrary cause to invalid stored bytes.
        let codec = || CodecError::Wrapped("record", Box::new(RuntimeError::Closed));
        assert!(!archive::Error::from(journal::Error::Codec(codec())).is_closed_or_aborted());
        assert!(!freezer::Error::Codec(codec()).is_closed_or_aborted());
        assert!(!Authenticated::Journal(journal::Error::Codec(codec())).is_closed_or_aborted());
        assert!(!queue::Error::Journal(journal::Error::Codec(codec())).is_closed_or_aborted());
    }

    #[test]
    fn sync_interruption_follows_the_database_or_source() {
        type ServeError = qmdb::sync::ServeError<mmr::Family>;
        type SyncError = qmdb::sync::Error<mmr::Family, ServeError, Digest>;

        // Either side of a local sync can lose its storage worker.
        for error in [
            RuntimeError::Closed,
            RuntimeError::Aborted,
            RuntimeError::WriteFailed,
        ] {
            let interrupted = error.is_closed_or_aborted();
            let database = || qmdb::Error::Runtime(error.clone());
            assert_eq!(
                SyncError::Database(database()).is_closed_or_aborted(),
                interrupted
            );
            let source = ServeError::Database(database());
            assert_eq!(
                SyncError::Source(source).is_closed_or_aborted(),
                interrupted
            );
        }

        // Missing inputs and broken coordination are sync failures.
        assert!(!SyncError::Source(ServeError::MissingSource).is_closed_or_aborted());
        assert!(
            !SyncError::Engine(qmdb::sync::EngineError::FinishChannelClosed).is_closed_or_aborted()
        );
    }
}

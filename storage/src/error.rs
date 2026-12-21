use crate::{archive, freezer, journal, merkle, metadata, ordinal, qmdb};
use std::{convert::Infallible, error::Error};

/// Distinguishes interrupted storage operations from failures.
pub trait StorageError: Error {
    /// Returns true if the runtime closed the resource or aborted the wait.
    /// Delegate through storage errors only. Decoding errors always indicate failed validation.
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

impl StorageError for metadata::Error {
    fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Runtime(err) if err.is_closed_or_aborted())
    }
}

impl StorageError for ordinal::Error {
    fn is_closed_or_aborted(&self) -> bool {
        matches!(self, Self::Runtime(err) if err.is_closed_or_aborted())
    }
}

impl StorageError for journal::Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Runtime(err) => err.is_closed_or_aborted(),
            Self::Metadata(err) => err.is_closed_or_aborted(),
            _ => false,
        }
    }
}

impl StorageError for freezer::Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Runtime(err) => err.is_closed_or_aborted(),
            Self::Journal(err) => err.is_closed_or_aborted(),
            Self::Codec(_) | Self::CheckpointMismatch => false,
        }
    }
}

impl StorageError for archive::Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Journal(err) => err.is_closed_or_aborted(),
            Self::Ordinal(err) => err.is_closed_or_aborted(),
            Self::Metadata(err) => err.is_closed_or_aborted(),
            Self::Freezer(err) => err.is_closed_or_aborted(),
            Self::RecordCorrupted => false,
        }
    }
}

impl<F: merkle::Family> StorageError for merkle::Error<F> {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Journal(err) => err.is_closed_or_aborted(),
            Self::Metadata(err) => err.is_closed_or_aborted(),
            _ => false,
        }
    }
}

impl<F: merkle::Family> StorageError for qmdb::Error<F> {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Runtime(err) => err.is_closed_or_aborted(),
            Self::Journal(err) => err.is_closed_or_aborted(),
            Self::Metadata(err) => err.is_closed_or_aborted(),
            Self::Merkle(err) => err.is_closed_or_aborted(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr;
    use commonware_codec::Error as CodecError;
    use commonware_runtime::Error as RuntimeError;

    #[test]
    fn storage_interruption_follows_the_operation() {
        // Track the same runtime result through both the data and index paths.
        for err in [
            RuntimeError::Closed,
            RuntimeError::Aborted,
            RuntimeError::ReadFailed,
        ] {
            let interrupted = StorageError::is_closed_or_aborted(&err);
            let data = || journal::Error::Runtime(err.clone());
            let index = || metadata::Error::Runtime(err.clone());
            let archive = archive::Error::Freezer(freezer::Error::Journal(data()));
            let ordinal = archive::Error::Ordinal(ordinal::Error::Runtime(err.clone()));
            let tree = qmdb::Error::<mmr::Family>::Merkle(merkle::Error::Metadata(index()));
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

        // A decoder can attach an arbitrary cause to invalid stored bytes.
        let codec = || CodecError::Wrapped("record", Box::new(RuntimeError::Closed));
        assert!(!archive::Error::from(journal::Error::Codec(codec())).is_closed_or_aborted());
        assert!(!freezer::Error::Codec(codec()).is_closed_or_aborted());
    }
}

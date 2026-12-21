//! Marshal's durable stores.
//!
//! - [`log::Log`]: a segmented append log of fixed-width index rows locating values in
//!   per-segment blobs. Every mutation is a job, so the owner never awaits storage.
//! - [`record::DurableRecord`]: one durable value in its own metadata partition.
//!
//! Every stored record leads with a version byte. Loading a record whose version this binary does
//! not know fails the open, so a binary downgrade stops before misreading state.

pub(super) mod blocks;
pub(super) mod log;
pub(super) mod meta;
pub(super) mod proofs;
pub(super) mod record;

use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{Error as StorageError, journal, metadata};
use std::num::NonZeroUsize;

/// A marshal storage operation failed.
///
/// Every failed mutation is fatal, and the store that failed is not used again.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// Stored state contradicts itself or the operation applied to it.
    #[error("storage is inconsistent: {0}")]
    Inconsistent(&'static str),
    /// A mutable store was lost to a failed or canceled mutation.
    #[error("storage is unavailable after a failed or canceled mutation")]
    Poisoned,
    /// A journal operation failed.
    #[error("{0}")]
    Journal(#[from] journal::Error),
    /// A metadata operation failed.
    #[error("{0}")]
    Metadata(#[from] metadata::Error),
    /// A stored value could not be decoded.
    #[error("{0}")]
    Codec(#[from] commonware_codec::Error),
    /// A storage task failed.
    #[error("{0}")]
    Runtime(#[from] commonware_runtime::Error),
}

impl StorageError for Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Journal(err) => err.is_closed_or_aborted(),
            Self::Metadata(err) => err.is_closed_or_aborted(),
            Self::Runtime(err) => err.is_closed_or_aborted(),
            Self::Codec(_) | Self::Inconsistent(_) | Self::Poisoned => false,
        }
    }
}

/// Journal buffers and page cache shared by every log.
#[derive(Clone)]
pub(crate) struct Buffers {
    /// Cache for index journal pages.
    pub(crate) page_cache: CacheRef,
    /// Bytes buffered by index journals.
    pub(crate) index_write_buffer: NonZeroUsize,
    /// Bytes buffered by value journals.
    pub(crate) value_write_buffer: NonZeroUsize,
    /// Bytes buffered while replaying index journals, and the read prefetch for value reads.
    pub(crate) replay_buffer: NonZeroUsize,
}

//! Persist and retrieve data from an abstract store.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA, cfg(feature = "std") {
    pub mod cache;
    pub mod queue;
    #[cfg(any(test, feature = "test-utils"))]
    pub mod utils;
});
commonware_macros::stability_scope!(BETA, cfg(feature = "std") {
    pub mod archive;
    mod bitmap;
    mod view;
    pub use crate::bitmap::{BitMap as AuthenticatedBitMap, MerkleizedBitMap, UnmerkleizedBitMap};
    pub mod freezer;
    pub mod index;
    pub mod journal;
    pub mod metadata;
    pub mod ordinal;
    pub mod qmdb;
    pub mod rmap;

    /// Returns whether a storage operation was interrupted by a closed resource or an aborted wait.
    ///
    /// Wrappers must retain the runtime error as their [source](std::error::Error::source).
    /// A codec failure always means validation failed, even if the codec attaches a runtime error.
    pub fn is_closed_or_aborted(mut error: &(dyn std::error::Error + 'static)) -> bool {
        loop {
            if let Some(err) = error.downcast_ref::<commonware_runtime::Error>() {
                return err.is_closed_or_aborted();
            }
            if error.is::<commonware_codec::Error>() {
                return false;
            }
            let Some(source) = error.source() else {
                return false;
            };
            error = source;
        }
    }

    /// Section selector for storage operations that act on one or more sections.
    pub trait Sections {
        /// Iterator over selected sections.
        type Iter: Iterator<Item = u64>;

        /// Convert into selected section indices.
        ///
        /// This trait does not impose ordering or uniqueness; each storage operation decides how
        /// to handle duplicates and missing sections.
        fn sections(self) -> Self::Iter;
    }

    impl Sections for u64 {
        type Iter = core::iter::Once<Self>;

        fn sections(self) -> Self::Iter {
            core::iter::once(self)
        }
    }

    impl<const N: usize> Sections for [u64; N] {
        type Iter = core::array::IntoIter<u64, N>;

        fn sections(self) -> Self::Iter {
            self.into_iter()
        }
    }

    impl<'a, const N: usize> Sections for &'a [u64; N] {
        type Iter = core::iter::Copied<core::slice::Iter<'a, u64>>;

        fn sections(self) -> Self::Iter {
            self.iter().copied()
        }
    }

    impl<'a> Sections for &'a [u64] {
        type Iter = core::iter::Copied<core::slice::Iter<'a, u64>>;

        fn sections(self) -> Self::Iter {
            self.iter().copied()
        }
    }

    impl Sections for Vec<u64> {
        type Iter = std::vec::IntoIter<u64>;

        fn sections(self) -> Self::Iter {
            self.into_iter()
        }
    }

    impl<'a> Sections for &'a Vec<u64> {
        type Iter = core::iter::Copied<core::slice::Iter<'a, u64>>;

        fn sections(self) -> Self::Iter {
            self.iter().copied()
        }
    }

    impl Sections for std::collections::BTreeSet<u64> {
        type Iter = std::collections::btree_set::IntoIter<u64>;

        fn sections(self) -> Self::Iter {
            self.into_iter()
        }
    }

    impl<'a> Sections for &'a std::collections::BTreeSet<u64> {
        type Iter = core::iter::Copied<std::collections::btree_set::Iter<'a, u64>>;

        fn sections(self) -> Self::Iter {
            self.iter().copied()
        }
    }

    /// A runtime context providing storage, timing, and metrics capabilities.
    ///
    /// This is a convenience alias for the trait bound `Storage + Clock + Metrics`
    /// that appears on nearly every type in this crate.
    ///
    /// A context and its descendants must share one logical storage namespace.
    /// A storage primitive may scan a partition through the parent, open a blob
    /// through one child, and remove it through another.
    pub trait Context:
        commonware_runtime::Storage
        + commonware_runtime::Clock
        + commonware_runtime::Metrics
    {
    }
    impl<
        T: commonware_runtime::Storage
            + commonware_runtime::Clock
            + commonware_runtime::Metrics,
    > Context for T
    {
    }
});
commonware_macros::stability_scope!(BETA {
    extern crate alloc;

    pub mod bmt;
    pub mod merkle;
    pub use merkle::{mmb, mmr};
    pub mod translator;
});

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::{archive, is_closed_or_aborted, journal, metadata};
    use commonware_codec::Error as CodecError;
    use commonware_runtime::Error;

    #[test]
    fn storage_interruption_follows_the_cause() {
        // An archive can reach the runtime through data or metadata.
        let data = archive::Error::from(journal::Error::Runtime(Error::Closed));
        let index = archive::Error::from(metadata::Error::Runtime(Error::Aborted));
        assert!(is_closed_or_aborted(&data));
        assert!(is_closed_or_aborted(&index));

        // The codec can attach an arbitrary cause to invalid stored bytes.
        let codec = CodecError::Wrapped("record", Box::new(Error::Closed));
        let invalid = archive::Error::from(journal::Error::Codec(codec));
        let failed = archive::Error::from(journal::Error::Runtime(Error::ReadFailed));
        assert!(!is_closed_or_aborted(&invalid));
        assert!(!is_closed_or_aborted(&failed));
    }
}

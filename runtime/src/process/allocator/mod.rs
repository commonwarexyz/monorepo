//! Metrics for the process's global allocator.
//!
//! Each supported allocator has a submodule that registers its statistics
//! under the `allocator` family. [`super::metered::Metrics`] refreshes the
//! enabled ones, and only the one that is the global allocator registers.

#[cfg(feature = "bcmalloc")]
commonware_macros::stability_mod!(WIP, pub mod bcmalloc);
#[cfg(feature = "mimalloc")]
pub mod mimalloc;

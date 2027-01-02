//! Dispatch each generated input to the same law as the deterministic tests.

use super::laws::{self, inputs};
use crate::metadata::lawful::laws as creation;

/// An interface law and its input.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug)]
pub enum Law {
    /// A held slice survives coalescing.
    BufferSpec(inputs::BufferSpec),
    /// Healthy recovery runs a last-page script.
    OpenScriptHealthy(inputs::OpenScriptHealthy),
    /// A fresh store is empty.
    MetadataCreated(creation::inputs::MetadataCreated),
    /// Metadata edits agree with a map.
    MetadataSpecFull(inputs::MetadataSpecFull),
    /// Snapshots preserve their bytes.
    PagedSpec(inputs::PagedSpec),
    /// Journal barriers preserve positions.
    JournalLive(inputs::JournalLive),
}

/// Run one law on fresh state.
pub fn check(law: &Law) -> bool {
    match law {
        Law::BufferSpec(input) => laws::buffer_spec(input),
        Law::OpenScriptHealthy(input) => laws::open_script_healthy(input),
        Law::MetadataCreated(input) => creation::metadata_created(input),
        Law::MetadataSpecFull(input) => laws::metadata_spec_full(input),
        Law::PagedSpec(input) => laws::paged_spec(input),
        Law::JournalLive(input) => laws::journal_live(input),
    }
}

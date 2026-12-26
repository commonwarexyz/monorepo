//! What the claims quantify over.

use alloc::vec::Vec;

/// The chain of one translated `key`: its inline value `head` and its overflow values `chain`,
/// oldest first. [`chain_visits`](super::chain_visits) quantifies over it alone.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Debug))]
pub struct Chain {
    /// The translated key.
    pub key: u64,
    /// The inline value.
    pub head: u64,
    /// The overflow values.
    pub chain: Vec<u64>,
}

/// A cursor on `chain` that steps to its `steps`-th value and updates it to `new`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Debug))]
pub struct UpdateReplaces {
    /// The chain the cursor walks.
    pub chain: Chain,
    /// How many values the cursor steps to.
    pub steps: usize,
    /// The value the cursor writes.
    pub new: u64,
}

/// A cursor on `chain` that calls `next()` `steps` times and inserts `new`.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Debug))]
pub struct InsertFollows {
    /// The chain the cursor walks.
    pub chain: Chain,
    /// How many times the cursor steps.
    pub steps: usize,
    /// The value the cursor inserts.
    pub new: u64,
}

/// A cursor on `chain` that steps to its `steps`-th value and deletes it.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Debug))]
pub struct DeleteRemoves {
    /// The chain the cursor walks.
    pub chain: Chain,
    /// How many values the cursor steps to.
    pub steps: usize,
}

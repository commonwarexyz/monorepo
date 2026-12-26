//! The inputs of the claims of [`super`]: one struct per claim, named for it, holding everything
//! the claim quantifies over.

use super::super::alloc::vec::Vec;

/// The input of [`super::sequential_fold_is_fold_tree`]: the items folded.
#[cfg_attr(test, derive(arbitrary::Arbitrary))]
pub struct SequentialFoldIsFoldTree {
    /// The items, in the order the caller gives them.
    pub items: Vec<u64>,
}

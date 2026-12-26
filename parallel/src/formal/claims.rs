//! The claims about `Strategy::fold`. Every function here returns `true` on every input; Lean
//! proves it for each function of this module, and fails if one is missing. Each claim takes one
//! input of [`inputs`], which holds everything it quantifies over.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use crate::{Sequential, Strategy};
use terms::{fold, identity, is_fold_tree, reduce};

/// **A sequential fold is a fold tree of its items.** (Safety.) Production's public
/// `Strategy::fold` of `Sequential`, run on `input.items` with the operations that build a
/// [`terms::Term`] instead of computing a value, returns a fold tree of `input.items`: every
/// leaf folds a contiguous segment of the items from the identity in order, `reduce_op` combines
/// only whole subtrees, and the segments from left to right are `input.items`. So the fold
/// passes no result of `reduce_op` to `fold_op`, and drops, repeats or reorders no item. A caller
/// whose accumulator is unusable by `fold_op` once `reduce_op` has merged it, such as a pairing
/// product that commits before it merges, relies on exactly this. The operations are generic in
/// production and the term records every call they receive, so the term shows the calls
/// production makes for every accumulator; an implementation that folded an item into a merged
/// accumulator, or skipped the last item, would return a term that is no fold tree.
/// Link to production: calls `<commonware_parallel::Sequential as commonware_parallel::Strategy>::fold`.
/// Depends 26% on formal code (statement 26%, assumptions 0%, plumbing 0%) of 175 lines.
pub(crate) fn sequential_fold_is_fold_tree(input: &inputs::SequentialFoldIsFoldTree) -> bool {
    let term = Sequential.fold(input.items.iter(), identity, fold, reduce);
    is_fold_tree(&term, &input.items)
}

//! What the laws are stated in: the term a fold builds when its operations record their calls
//! instead of computing a value, and what makes a term a fold tree of the items.

use super::super::alloc::boxed::Box;

/// What a fold returns when each operation records its call.
pub enum Term {
    /// What `identity` returns.
    Identity,
    /// What `fold_op` returns for an accumulator and an item.
    Fold(Box<Self>, u64),
    /// What `reduce_op` returns for two accumulators.
    Reduce(Box<Self>, Box<Self>),
}

/// The `identity` that records its call.
pub(crate) const fn identity() -> Term {
    Term::Identity
}

/// The `fold_op` that records its call.
pub(crate) fn fold(acc: Term, item: &u64) -> Term {
    Term::Fold(Box::new(acc), *item)
}

/// The `reduce_op` that records its call.
pub(crate) fn reduce(left: Term, right: Term) -> Term {
    Term::Reduce(Box::new(left), Box::new(right))
}

/// Where the segment that `term` folds ends, if `term` folds the items from `start` on, one
/// after the other, from the identity: `fold_op` applied to the identity or to such a fold, and
/// never to a result of `reduce_op`.
pub(crate) fn segment_end(term: &Term, items: &[u64], start: usize) -> Option<usize> {
    match term {
        Term::Identity => Some(start),
        Term::Fold(acc, item) => match segment_end(acc, items, start) {
            Some(end) => {
                if end < items.len() && items[end] == *item {
                    Some(end + 1)
                } else {
                    None
                }
            }
            None => None,
        },
        Term::Reduce(_, _) => None,
    }
}

/// Where the items that `term` covers end, if `term` is a fold tree of the items from `start`
/// on: a segment folded from the identity, or `reduce_op` applied to a fold tree of the next
/// items and a fold tree of the items after those.
pub(crate) fn tree_end(term: &Term, items: &[u64], start: usize) -> Option<usize> {
    match term {
        Term::Reduce(left, right) => match tree_end(left, items, start) {
            Some(middle) => tree_end(right, items, middle),
            None => None,
        },
        _ => segment_end(term, items, start),
    }
}

/// Whether `term` is a fold tree of `items`: it covers all of them, from the first.
pub(crate) fn is_fold_tree(term: &Term, items: &[u64]) -> bool {
    let len = items.len();
    match tree_end(term, items, 0) {
        Some(end) => end == len,
        None => false,
    }
}

/// Intended domain of `Sequential::fold` (total over all item sequences).
pub(crate) const fn fold_domain(_input: &super::inputs::SequentialFoldIsFoldTree) -> bool {
    true
}

/// Independent postcondition: `term` is a valid fold tree for `input.items`.
pub(crate) fn fold_allows(input: &super::inputs::SequentialFoldIsFoldTree, term: &Term) -> bool {
    is_fold_tree(term, &input.items)
}

/// Production execution under test for `Sequential::fold`.
pub(crate) fn fold_run(input: &super::inputs::SequentialFoldIsFoldTree) -> Term {
    use crate::{Sequential, Strategy};
    Sequential.fold(input.items.iter(), identity, fold, reduce)
}

/// Method spec for `Sequential::fold` (chained preconditions + setup call before target):
/// when `items` is non-empty and has length 1, `Sequential::fold` produces a valid fold tree.
pub(crate) fn contract_fold_singleton(items: super::super::alloc::vec::Vec<u64>) -> bool {
    use crate::{Sequential, Strategy};
    if items.is_empty() {
        return true;
    }
    if items.len() != 1 {
        return true;
    }
    let term = Sequential.fold(items.iter(), identity, fold, reduce);
    is_fold_tree(&term, &items)
}

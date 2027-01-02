//! Tests that run the laws on production, and that show the terms the laws reject.

use super::laws::{
    inputs::SequentialFoldIsFoldTree,
    sequential_fold_is_fold_tree,
    terms::{contract_fold_singleton, fold, identity, is_fold_tree, reduce},
};
use commonware_invariants::minifuzz;

#[test]
fn sequential_fold_is_fold_tree_holds() {
    for len in 0..20u64 {
        let items: Vec<_> = (0..len).map(|item| item * 7 % 5).collect();
        assert!(contract_fold_singleton(items.clone()));
        assert!(sequential_fold_is_fold_tree(&SequentialFoldIsFoldTree {
            items
        }));
    }
}

#[test]
fn sequential_fold_is_fold_tree_holds_on_arbitrary_items() {
    minifuzz::Builder::default()
        .with_search_limit(256)
        .test(|u| {
            let input: SequentialFoldIsFoldTree = u.arbitrary()?;
            assert!(sequential_fold_is_fold_tree(&input));
            Ok(())
        });
}

#[test]
fn fold_tree_accepts_every_split() {
    let items = [3, 1, 4];
    // (identity + 3) reduced with ((identity + 1) reduced with (identity + 4)).
    let left = fold(identity(), &3);
    let right = reduce(fold(identity(), &1), fold(identity(), &4));
    assert!(is_fold_tree(&reduce(left, right), &items));
    // An empty segment is a leaf.
    let whole = fold(fold(fold(identity(), &3), &1), &4);
    assert!(is_fold_tree(&reduce(identity(), whole), &items));
}

#[test]
fn fold_tree_rejects_folding_into_a_merged_accumulator() {
    // The order a pairing product cannot survive: merge two accumulators, then fold an item in.
    let merged = reduce(fold(identity(), &3), fold(identity(), &1));
    assert!(!is_fold_tree(&fold(merged, &4), &[3, 1, 4]));
}

#[test]
fn fold_tree_rejects_dropped_repeated_and_reordered_items() {
    let items = [3, 1, 4];
    assert!(!is_fold_tree(&fold(fold(identity(), &3), &1), &items));
    assert!(!is_fold_tree(
        &fold(fold(fold(fold(identity(), &3), &1), &1), &4),
        &items
    ));
    assert!(!is_fold_tree(
        &reduce(fold(identity(), &1), fold(fold(identity(), &3), &4)),
        &items
    ));
}

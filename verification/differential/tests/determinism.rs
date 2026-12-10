//! A trace depends only on its seed and mode.

use commonware_differential::{Mode, empty_limits, removed_resize, trace};

#[test]
fn test_same_seed_same_trace() {
    for seed in 0..20 {
        for mode in [Mode::Main, Mode::Edges] {
            let first = trace(seed, mode, 40);
            assert_eq!(first, trace(seed, mode, 40), "seed {seed} mode {mode:?}");
            assert!(first.ends_with("end\n"));
        }
    }
    assert_eq!(removed_resize(3), removed_resize(3));
    assert_eq!(empty_limits(3), empty_limits(3));
}

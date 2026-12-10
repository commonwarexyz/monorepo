//! P2 on the deterministic runtime over many seeds, with the count of reads each run reaches.

use commonware_properties::p2;
use commonware_runtime::{
    Runner as _,
    deterministic::{Config, Runner},
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::num::NonZeroU16;

/// The seeds each case runs.
const SEEDS: u64 = 3000;

/// The inputs of P2 drawn from `seed`: a page size, a capacity and the bytes of two blobs.
fn inputs(seed: u64) -> (NonZeroU16, usize, Vec<u8>, Vec<u8>) {
    let mut rng = TestRng::new(seed);
    let page_size = NonZeroU16::new(rng.random_range(8..64u16)).unwrap();
    let page = usize::from(page_size.get());
    let capacity = rng.random_range(0..4 * page);
    let first = (0..rng.random_range(1..8 * page))
        .map(|_| rng.random())
        .collect();
    let second = (0..rng.random_range(1..8 * page))
        .map(|_| rng.random())
        .collect();
    (page_size, capacity, first, second)
}

#[test]
fn p2_two_tasks() {
    for seed in 0..SEEDS {
        let (page_size, capacity, first, second) = inputs(seed);
        let reached = Runner::new(Config::default().with_seed(seed)).start(|context| {
            p2(
                context,
                "properties".into(),
                page_size,
                capacity,
                (b"first".to_vec(), first),
                (b"second".to_vec(), second),
            )
        });
        assert_eq!(reached, 2, "seed {seed}: a task did not reach its read");
    }
}

/// Both tasks name the same blob. The second open finds the blob written, so that task takes the
/// early return of its assumption: the variant must not reach both reads.
#[test]
fn p2_shared_blob_takes_the_assumption() {
    let mut reached = 0;
    for seed in 0..SEEDS {
        let (page_size, capacity, first, second) = inputs(seed);
        reached += Runner::new(Config::default().with_seed(seed)).start(|context| {
            p2(
                context,
                "properties".into(),
                page_size,
                capacity,
                (b"same".to_vec(), first),
                (b"same".to_vec(), second),
            )
        });
    }
    println!("p2_shared_blob_takes_the_assumption: {reached} reads in {SEEDS} seeds");
    assert_eq!(reached, SEEDS as usize);
}

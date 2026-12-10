//! Random and edge inputs.

use commonware_utils::TestRng;
use rand::RngExt as _;

/// Edge values of a `u64`: small numbers, powers of two and their neighbours, and the top of the
/// `u32` and `u64` ranges.
pub(super) fn edges() -> Vec<u64> {
    let mut v: Vec<u64> = (0..=8).collect();
    for k in 1..64 {
        let p = 1u64 << k;
        v.extend([p - 1, p, p + 1]);
    }
    v.extend([u32::MAX as u64 - 1, u32::MAX as u64, u32::MAX as u64 + 1]);
    v.extend([u64::MAX - 2, u64::MAX - 1, u64::MAX]);
    v.sort_unstable();
    v.dedup();
    v
}

/// A random `u64`: an edge value, a small one, or any.
pub(super) fn u64_(rng: &mut TestRng, edges: &[u64]) -> u64 {
    match rng.random_range(0..10u32) {
        0..3 => edges[rng.random_range(0..edges.len())],
        3..6 => rng.random_range(0..1000u64),
        _ => rng.random::<u64>(),
    }
}

/// A random `u32`, biased to edge values.
pub(super) fn u32_(rng: &mut TestRng, edges: &[u64]) -> u32 {
    match rng.random_range(0..10u32) {
        0..4 => {
            let e: Vec<u64> = edges
                .iter()
                .copied()
                .filter(|&e| e <= u32::MAX as u64)
                .collect();
            e[rng.random_range(0..e.len())] as u32
        }
        4..6 => rng.random_range(0..5000u32),
        _ => rng.random::<u32>(),
    }
}

/// A random `u16`, biased to small values.
pub(super) fn u16_(rng: &mut TestRng) -> u16 {
    match rng.random_range(0..4u32) {
        0 => [0, 1, 2, u16::MAX - 1, u16::MAX][rng.random_range(0..5)],
        1 => rng.random_range(0..64u16),
        _ => rng.random::<u16>(),
    }
}

/// Random bytes of the given length.
pub(super) fn bytes(rng: &mut TestRng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.random::<u8>()).collect()
}

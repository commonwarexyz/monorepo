//! Tests that run the laws on production, and that compare the parts the extraction replaces.

use super::{
    environment::harness::hash_range,
    laws::{
        hash_across_is_blake3, hash_many_is_blake3,
        inputs::{HashAcrossIsBlake3, HashManyIsBlake3},
    },
};
use crate::blake3::{Blake3, tree::Input};

const CHUNK: usize = blake3::CHUNK_LEN;

fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Every set of cuts of `units` units.
fn cuts(units: usize) -> impl Iterator<Item = Vec<usize>> {
    (0..1usize << (units - 1))
        .map(move |set| (1..units).filter(|c| set >> (c - 1) & 1 == 1).collect())
}

#[test]
fn hash_across_holds_for_every_cut() {
    for len in [0, 1, CHUNK, CHUNK + 1, 2 * CHUNK, 5 * CHUNK + 7, 8 * CHUNK] {
        for cuts in cuts((len / CHUNK).max(1)) {
            assert!(hash_across_is_blake3(&HashAcrossIsBlake3 {
                message: message(len),
                cuts
            }));
        }
    }
}

#[test]
fn hash_many_holds_for_every_cut() {
    for lens in [
        &[][..],
        &[3 * CHUNK],
        &[0, 2 * CHUNK + 1, 0, 0, 5, 3 * CHUNK, 0],
        &[1, 4 * CHUNK + 9, CHUNK],
        &[5, 0, CHUNK],
    ] {
        let messages: Vec<_> = lens.iter().map(|len| message(*len)).collect();
        let units = lens
            .iter()
            .map(|len| (len / CHUNK).max(usize::from(*len != 0)))
            .sum::<usize>();
        for cuts in cuts(units.max(1)) {
            assert!(hash_many_is_blake3(&HashManyIsBlake3 {
                messages: messages.clone(),
                cuts
            }));
        }
    }
}

#[test]
fn hash_range_matches_input() {
    for len in [1, CHUNK, 3 * CHUNK + 5, 9 * CHUNK] {
        let message = message(len);
        let full = len / CHUNK;
        for start in 0..full.max(1) {
            for end in start + 1..=full.max(1) {
                let input = Input {
                    parts: &[&message],
                    base: 0,
                };
                let nodes: Vec<_> = input.hash::<Blake3>(start..end, len).collect();
                assert_eq!(nodes, hash_range::<Blake3>(&message, start..end));
            }
        }
    }
}

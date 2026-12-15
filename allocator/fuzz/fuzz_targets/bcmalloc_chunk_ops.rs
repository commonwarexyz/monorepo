//! Feeds arbitrary bcmalloc chunk allocator operations to its reference model.
//!
//! The reference model reads its operations from a byte program. Every input runs a program of
//! [`PROGRAM_BYTES`] bytes: the input is the start of the program, and [`FuzzRng`] output that
//! the first [`SEED_BYTES`] bytes of the input seed is the rest. libFuzzer starts from inputs of
//! a few bytes and lengthens them slowly, so an input of any length, even an empty one, runs a
//! whole operation sequence, and a longer input decides more of it.

#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_allocator::bcmalloc::testing;
use commonware_utils::FuzzRng;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;

/// Input bytes that seed the generated part of a program.
const SEED_BYTES: usize = 8;

/// Length of every program. The rest of a longer input is ignored.
const PROGRAM_BYTES: usize = 1 << 12;

/// A byte program for the reference model.
#[derive(Debug)]
struct FuzzInput {
    program: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let input = u.bytes(u.len())?;
        let seed = input[..input.len().min(SEED_BYTES)].to_vec();
        let mut program = vec![0; PROGRAM_BYTES];
        FuzzRng::new(seed).fill_bytes(&mut program);
        let literal = &input[..input.len().min(PROGRAM_BYTES)];
        program[..literal.len()].copy_from_slice(literal);
        Ok(Self { program })
    }
}

fn fuzz(input: FuzzInput) {
    testing::run_chunk_ops(&input.program);
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

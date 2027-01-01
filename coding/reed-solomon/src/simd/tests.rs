use super::*;
use crate::{Workspace, plan::Apply};
use commonware_simd::check_dispatch;
use commonware_utils::test_rng;
use rand::Rng;
use rstest::rstest;

#[derive(Clone, Copy)]
struct Check<'a> {
    encoder: &'a Plan,
    decoder: &'a Plan,
    input: &'a [&'a [u8]],
}

impl<S: Simd> Operation<S> for Check<'_> {
    type Output = (Vec<Vec<u8>>, Vec<Vec<u8>>);

    fn portable(self, simd: S) -> Self::Output {
        // Give each backend fresh scratch and save the output before the next pass reuses it.
        let mut work = Workspace::default();
        let mut apply = |plan: &Plan, shards: &[&[u8]]| {
            simd.execute(Apply {
                plan,
                shards,
                range: 0..shards[0].len(),
                work: &mut work,
            })
            .unwrap()
            .shards()
            .map(|(_, shard)| shard.to_vec())
            .collect::<Vec<_>>()
        };
        let parity = apply(self.encoder, self.input);

        // Replace the first original with the first recovery in wire order.
        let mut known = self.input[1..].to_vec();
        known.push(&parity[0]);
        let restored = apply(self.decoder, &known);
        (parity, restored)
    }
}

/// A backend can decode its own parity even if it disagrees with other encoders.
/// Compare the parity bytes as well as the recovered shards across backends.
#[rstest]
// Single parity spans a full chunk and a partial chunk.
#[case::xor(9, 1, 66)]
// Multiple high-rate original blocks feed one parity block.
#[case::high(11, 3, 62)]
// The final recovery block contains only two live positions.
#[case::low(16, 34, 66)]
// Positions and coefficients use both bytes.
#[case::wide(84, 166, 1026)]
fn backends(#[case] k: usize, #[case] m: usize, #[case] width: usize) {
    // Every backend gets the same plans, input bytes and erasure pattern.
    let encoder = Plan::encode(k, m).unwrap();
    let decoder = Plan::decode(k, m, 1..=k).unwrap();
    let mut bytes = vec![0; k * width];
    test_rng().fill_bytes(&mut bytes);
    let input: Vec<_> = bytes.chunks_exact(width).collect();

    // Check the dispatched backend and every emulated backend against scalar emulation.
    let (parity, restored) = check_dispatch(Check {
        encoder: &encoder,
        decoder: &decoder,
        input: &input,
    });

    // Indices 1 through k omit original zero and all but the first parity shard.
    assert_eq!(restored[0], input[0]);
    assert_eq!(restored[1..], parity[1..]);
}

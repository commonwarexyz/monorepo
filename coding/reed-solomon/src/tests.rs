//! Wire compatibility, scratch reuse and erasure patterns.

use super::*;
use commonware_cryptography::reed_solomon::Encoder;
use commonware_utils::test_rng;
use rand::{Rng, seq::SliceRandom};
use rstest::rstest;

fn samples(k: usize, width: usize) -> Vec<Vec<u8>> {
    let mut data = vec![vec![0; width]; k];
    let mut rng = test_rng();
    for shard in &mut data {
        rng.fill_bytes(shard);
    }
    data
}

/// Compare every recovery byte with the reference encoder, including partial
/// symbol blocks and both placements of equal-sized transform blocks.
#[rstest]
// A single parity shard is the XOR of all originals.
#[case::xor(9, 1, 2)]
// A partial final symbol block separates low and high bytes.
#[case::tail(4, 6, 98)]
// Both counts round to 16 and the recovery block comes first.
#[case::tie_high(9, 16, 64)]
// Both counts round to 16 and the original block comes first.
#[case::tie_low(16, 9, 62)]
// The high-rate encoder combines several original blocks.
#[case::high(37, 6, 130)]
// The recovery domain crosses a byte boundary.
#[case::wide(84, 166, 66)]
// Both coefficient bytes contribute on the last recovery block.
#[case::large(333, 667, 128)]
fn wire(#[case] k: usize, #[case] m: usize, #[case] width: usize) {
    // Use the reference encoder as the source of the expected parity bytes.
    let data = samples(k, width);
    let mut reference = Encoder::new(k, m, width).unwrap();
    for shard in &data {
        reference.add_original_shard(shard).unwrap();
    }
    let parity = reference.encode().unwrap();

    // Parity starts at wire index k. Iterator equality checks order, bytes and count.
    let plan = Plan::encode(k, m).unwrap();
    let mut work = Workspace::default();
    let output = plan.apply(&data, &mut work).unwrap();
    assert!(output.eq((k..k + m).zip(parity.recovery_iter())));
}

/// Every choice of k shards must reconstruct the remaining m shards in wire order.
#[rstest]
// A pair can occupy any one of four complete input blocks.
#[case::pairs(2, 6)]
// The last recovery block has an unused tail.
#[case::low(3, 5)]
// The parity block has one unused position.
#[case::high(5, 3)]
fn every_subset(#[case] k: usize, #[case] m: usize) {
    // Keep the entire codeword as the expected result for every erasure pattern.
    let mut work = Workspace::default();
    let mut data = samples(k, 66);
    let encoder = Plan::encode(k, m).unwrap();
    data.extend(
        encoder
            .apply(&data, &mut work)
            .unwrap()
            .map(|(_, s)| s.to_vec())
            .collect::<Vec<_>>(),
    );

    // Each set bit marks a received shard. Reuse the workspace across all masks.
    for mask in (0u32..1 << (k + m)).filter(|mask| mask.count_ones() as usize == k) {
        // Supply indices and bytes in reverse order to separate input order from wire order.
        let (known, missing): (Vec<_>, Vec<_>) = (0..k + m).partition(|&i| mask & (1 << i) != 0);
        let decoder = Plan::decode(k, m, known.iter().rev().copied()).unwrap();
        let inputs: Vec<_> = known.iter().rev().map(|&i| &data[i]).collect();

        // The unset bits give the expected output indices in ascending order.
        let restored = decoder.apply(&inputs, &mut work).unwrap();
        assert!(restored.eq(missing.into_iter().map(|i| (i, data[i].as_slice()))));
    }
}

/// A plan fixes point positions and scales independently of the shard width.
#[rstest]
// A single original is recoverable from any parity shard.
#[case::broadcast(1, 255)]
// One parity shard can replace any missing original.
#[case::single(255, 1)]
// The recovery domain starts on a 16-point boundary.
#[case::aligned(16, 34)]
// Equal block sizes and fewer originals place parity first.
#[case::tie(9, 16)]
// The recovery coefficients span both bytes.
#[case::large(333, 667)]
fn reuse(#[case] k: usize, #[case] m: usize) {
    // Omit original zero so every width exercises recovery with the same plan.
    let mut indices: Vec<_> = (1..k + m).collect();
    indices.shuffle(&mut test_rng());
    indices.truncate(k);
    let encode = Plan::encode(k, m).unwrap();
    let decode = Plan::decode(k, m, indices.iter().copied()).unwrap();

    // Vary the live width across block boundaries without replacing the workspace.
    let mut work = Workspace::default();
    for width in [130, 2, 64, 66] {
        // Retain the parity bytes before decoding overwrites the workspace.
        let mut data = samples(k, width);
        let parity: Vec<_> = encode
            .apply(&data, &mut work)
            .unwrap()
            .map(|(_, s)| s.to_vec())
            .collect();
        data.extend(parity);

        // Check both the missing originals and the parity outside the chosen subset.
        let inputs: Vec<_> = indices.iter().map(|&i| &data[i]).collect();
        let restored = decode.apply(&inputs, &mut work).unwrap();
        assert_eq!(restored.len(), m);
        for (index, bytes) in restored {
            assert!(!indices.contains(&index));
            assert_eq!(bytes, data[index]);
        }
    }
}

/// Missing positions and partial chunks are independent of the previous workspace contents.
#[test]
fn reuse_after_larger_codeword() {
    // A constant codeword fills more space than the next transform will use.
    let mut work = Workspace::default();
    let fill = Plan::encode(1, 127).unwrap();
    let full = [0xa5; 192];
    let output = fill.apply(&[full], &mut work).unwrap();
    assert!(output.eq((1..128).map(|i| (i, full.as_slice()))));

    // Every third position supplies a zero shard. All other positions must recover as zero.
    let decode = Plan::decode(17, 33, (0..50).step_by(3)).unwrap();
    let zero = &[0; 66][..];
    let output = decode.apply(&[zero; 17], &mut work).unwrap();
    assert!(output.eq((0..50).filter(|i| i % 3 != 0).map(|i| (i, zero))));
}

/// Both counts must be positive and the padded layout must fit the field.
#[test]
fn count_limits() {
    // All three totals are 65536. Rounding the smaller side up adds a point in each uneven split.
    assert!(Plan::supports(32768, 32768));
    assert!(!Plan::supports(32767, 32769));
    assert!(!Plan::supports(32769, 32767));

    // Reject extreme counts before rounding can overflow, in either argument order.
    assert!(!Plan::supports(usize::MAX, 1));
    assert!(!Plan::supports(1, usize::MAX));
    assert!(!Plan::supports(0, 1));
    assert!(!Plan::supports(1, 0));
}

/// Malformed plans and inputs fail before they can expose workspace contents.
#[test]
fn invalid_inputs() {
    // Reject duplicate and out-of-range indices even when the count is correct.
    assert_eq!(
        Plan::decode(2, 3, [1, 1]).unwrap_err(),
        Error::DuplicateIndex(1)
    );
    assert_eq!(
        Plan::decode(2, 3, [1, 5]).unwrap_err(),
        Error::InvalidIndex(5)
    );

    // Reject too few indices and stop at the first surplus index even on an infinite input.
    assert_eq!(Plan::decode(2, 3, [1]).unwrap_err(), Error::InputCount(2));
    assert_eq!(Plan::decode(2, 3, 0..).unwrap_err(), Error::InputCount(2));

    // A valid plan still needs exactly k inputs of equal, positive, whole-symbol width.
    let mut work = Workspace::default();
    let plan = Plan::encode(2, 3).unwrap();
    assert!(matches!(
        plan.apply(&[b"ab"], &mut work),
        Err(Error::InputCount(2))
    ));
    assert!(matches!(
        plan.apply(&[b"", b""], &mut work),
        Err(Error::InvalidShardSize(0))
    ));
    assert!(matches!(
        plan.apply(&[b"a", b"b"], &mut work),
        Err(Error::InvalidShardSize(1))
    ));
    assert!(matches!(
        plan.apply(&[&b"ab"[..], b"c"], &mut work),
        Err(Error::Inconsistent)
    ));
}

/// With one original the polynomial is constant. The last field point alone
/// must recover the other 65535 positions through the full Walsh transform.
#[test]
fn last_field_point() {
    let mut work = Workspace::default();
    let decoder = Plan::decode(1, 65535, [65535]).unwrap();
    let restored = decoder.apply(&[b"az"], &mut work).unwrap();
    assert!(restored.eq((0..65535).map(|i| (i, b"az".as_slice()))));
}

/// A wide transform must assemble the same contiguous outputs as narrow
/// independent transforms split at chunk boundaries, including the final tail.
#[test]
fn wide_shards() {
    // Leave one symbol after the final full chunk so recovery must rejoin a partial tile.
    let (k, m) = (17, 33);
    let width = 16 * 1024 + 2;
    let mut data = samples(k, width);
    let encoder = Plan::encode(k, m).unwrap();
    let mut work = Workspace::default();
    let mut parity = vec![Vec::new(); m];

    // Build expected parity one 512-byte slice at a time, including the two-byte tail.
    for start in (0..width).step_by(512) {
        let end = (start + 512).min(width);
        let columns: Vec<_> = data.iter().map(|s| &s[start..end]).collect();
        for (i, bytes) in encoder.apply(&columns, &mut work).unwrap() {
            parity[i - k].extend_from_slice(bytes);
        }
    }

    // A single wide encode must preserve the concatenated bytes at every position.
    let wide = encoder.apply(&data, &mut work).unwrap();
    assert!(wide.eq((k..k + m).zip(parity.iter().map(Vec::as_slice))));

    // Every third position gives exactly 17 inputs spanning originals and parity.
    data.extend(parity);
    let indices: Vec<_> = (0..k + m).step_by(3).collect();
    let decoder = Plan::decode(k, m, indices.iter().copied()).unwrap();
    let inputs: Vec<_> = indices.iter().map(|&i| &data[i]).collect();

    // Compare the joined recovery tiles with the missing full-width shards.
    let restored = decoder.apply(&inputs, &mut work).unwrap();
    assert!(
        restored.eq((0..k + m)
            .filter(|i| i % 3 != 0)
            .map(|i| (i, data[i].as_slice())))
    );
}

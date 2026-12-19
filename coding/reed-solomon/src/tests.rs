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
    let data = samples(k, width);
    let mut reference = Encoder::new(k, m, width).unwrap();
    for shard in &data {
        reference.add_original_shard(shard).unwrap();
    }
    let parity = reference.encode().unwrap();

    // Compare the entire ordered output, including its cardinality.
    let plan = Plan::encode(k, m).unwrap();
    let mut work = Workspace::default();
    let output = plan.apply(&data, &mut work).unwrap();
    assert!(output.eq((k..k + m).zip(parity.recovery_iter())));
}

/// Every threshold-sized subset reconstructs all other positions. Reverse
/// the inputs so the plan must preserve caller order and sort only outputs.
#[rstest]
// A pair can occupy any one of four complete input blocks.
#[case::pairs(2, 6)]
// The last recovery block has an unused tail.
#[case::low(3, 5)]
// The parity block has one unused position.
#[case::high(5, 3)]
fn every_subset(#[case] k: usize, #[case] m: usize) {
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

    // The same scratch space holds every possible input pattern in succession.
    for mask in (0u32..1 << (k + m)).filter(|mask| mask.count_ones() as usize == k) {
        let (known, missing): (Vec<_>, Vec<_>) = (0..k + m).partition(|&i| mask & (1 << i) != 0);
        let decoder = Plan::decode(k, m, known.iter().rev().copied()).unwrap();
        let inputs: Vec<_> = known.iter().rev().map(|&i| &data[i]).collect();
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
// Here the rounded counts tie and the original count is smaller.
#[case::tie(9, 16)]
// The recovery coefficients span both bytes.
#[case::large(333, 667)]
fn reuse(#[case] k: usize, #[case] m: usize) {
    let mut indices: Vec<_> = (1..k + m).collect();
    indices.shuffle(&mut test_rng());
    indices.truncate(k);
    let encode = Plan::encode(k, m).unwrap();
    let decode = Plan::decode(k, m, indices.iter().copied()).unwrap();

    // Vary the live width across block boundaries without replacing the workspace.
    let mut work = Workspace::default();
    for width in [130, 2, 64, 66] {
        let mut data = samples(k, width);
        let parity: Vec<_> = encode
            .apply(&data, &mut work)
            .unwrap()
            .map(|(_, s)| s.to_vec())
            .collect();
        data.extend(parity);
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

/// Validate the padded domain before allocating or rounding oversized counts.
#[test]
fn count_limits() {
    assert!(Plan::supports(32768, 32768));
    assert!(!Plan::supports(32767, 32769));
    assert!(!Plan::supports(32769, 32767));
    assert!(!Plan::supports(usize::MAX, 1));
    assert!(!Plan::supports(1, usize::MAX));
    assert!(!Plan::supports(0, 1));
    assert!(!Plan::supports(1, 0));
}

/// Malformed plans and inputs fail before they can expose workspace contents.
#[test]
fn invalid_inputs() {
    assert_eq!(
        Plan::decode(2, 3, [1, 1]).unwrap_err(),
        Error::DuplicateIndex(1)
    );
    assert_eq!(
        Plan::decode(2, 3, [1, 5]).unwrap_err(),
        Error::InvalidIndex(5)
    );
    assert_eq!(Plan::decode(2, 3, [1]).unwrap_err(), Error::InputCount(2));
    assert_eq!(Plan::decode(2, 3, 0..).unwrap_err(), Error::InputCount(2));

    // Check the width and count contracts separately.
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

/// At k = 1 every field point carries the same constant. Recover from the
/// largest 16-bit index to exercise all Walsh layers and the final table entry.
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
    let (k, m) = (17, 33);
    let width = 16 * 1024 + 2;
    let mut data = samples(k, width);
    let encoder = Plan::encode(k, m).unwrap();
    let mut work = Workspace::default();
    let mut parity = vec![Vec::new(); m];

    // Encode small tiles with an independent view of every input column.
    for start in (0..width).step_by(512) {
        let end = (start + 512).min(width);
        let columns: Vec<_> = data.iter().map(|s| &s[start..end]).collect();
        for (i, bytes) in encoder.apply(&columns, &mut work).unwrap() {
            parity[i - k].extend_from_slice(bytes);
        }
    }
    let wide = encoder.apply(&data, &mut work).unwrap();
    assert!(wide.eq((k..k + m).zip(parity.iter().map(Vec::as_slice))));

    // Interleave known original and recovery positions across the entire domain.
    data.extend(parity);
    let indices: Vec<_> = (0..k + m).step_by(3).collect();
    let decoder = Plan::decode(k, m, indices.iter().copied()).unwrap();
    let inputs: Vec<_> = indices.iter().map(|&i| &data[i]).collect();
    let restored = decoder.apply(&inputs, &mut work).unwrap();
    assert!(
        restored.eq((0..k + m)
            .filter(|i| i % 3 != 0)
            .map(|i| (i, data[i].as_slice())))
    );
}

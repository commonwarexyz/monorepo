//! Public scheme interoperability and malicious codewords.

use super::*;
use commonware_codec::{Decode, Encode};
use commonware_coding::ReedSolomon as Reference;
use commonware_cryptography::{Digest as _, Sha256, sha256::Digest};
use commonware_cryptography_sha2::Sha256 as SimdSha256;
use commonware_parallel::{Rayon, Sequential, mocks::explore, rayon::ThreadPoolBuilder};
use commonware_utils::{NZU16, NZUsize, test_rng};
use rand::Rng;
use rstest::rstest;

type Code = ReedSolomon<Sha256>;
type SimdCode = ReedSolomon<SimdSha256>;

const fn config(k: u16, m: u16) -> Config {
    Config {
        minimum_shards: NZU16!(k),
        extra_shards: NZU16!(m),
    }
}

/// A queued shard must not keep its siblings' payloads alive.
#[test]
fn encoded_shards_own_their_payloads() {
    // Keep the input alive so a slice of its allocation would also fail the uniqueness check.
    let config = config(17, 33);
    let data = Bytes::from(vec![42; 1 << 18]);

    // Check ownership with all siblings live and compare roots across worker schedules.
    explore(|strategy| {
        let (root, shards) = Code::encode(&config, data.clone(), strategy).unwrap();
        for shard in &shards {
            assert!(
                shard.data.is_unique(),
                "shard {} must own its payload",
                shard.index
            );
        }
        root
    });
}

/// Changing the SHA-256 backend and segmenting the input preserve the wire format.
#[rstest]
// The first 16 parity shards fill one transform block.
#[case::full(16, 34, 16 * 32768 - 4)]
// The first 17 parity shards leave gaps in a 32-point block.
#[case::partial(17, 33, 1 << 19)]
fn simd_sha256(#[case] k: u16, #[case] m: u16, #[case] len: usize) {
    // Use one payload for the serial and parallel SHA-256 paths.
    let cfg = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    // Split the serial input after several originals. Give the parallel encoder one slice.
    let (left, right) = data.split_at(len / 3);
    let (root, shards) = Code::encode(&cfg, left.chain(right), &Sequential).unwrap();
    let (other, encoded) = SimdCode::encode(&cfg, &data[..], &parallel).unwrap();

    // Both the commitment and each proof must survive the change of hash backend.
    assert_eq!(other, root);
    assert_eq!(encoded.len(), shards.len());
    for (a, b) in encoded.iter().zip(&shards) {
        assert_eq!(a.encode(), b.encode());
    }

    // Verify the other encoder's proofs and recover from parity alone.
    let parity: Vec<_> = (k..2 * k).map(|i| (i, &shards[usize::from(i)])).collect();
    let checked = SimdCode::check_many(&cfg, &root, &parity, &parallel)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        SimdCode::decode(&cfg, &root, checked.iter(), &parallel).unwrap(),
        data
    );
}

/// Both schemes must agree on the prefix, padding, parity and proofs, and each
/// must decode the other's shards.
#[rstest]
// The length prefix spans two originals.
#[case::empty(5, 3, 0)]
// An odd payload length requires padding.
#[case::low(4, 6, 501)]
// A high-rate code with unused parity positions.
#[case::high(13, 3, 2061)]
// Recovery spans two cosets and the shard width ends in a partial chunk.
#[case::wide(83, 167, 1 << 20)]
// Several stripes, tiles and a partial final chunk all contribute.
#[case::striped(17, 33, 2_097_173)]
fn interoperable(#[case] k: u16, #[case] m: u16, #[case] len: usize) {
    // Establish the reference commitment with a contiguous payload and a serial encoder.
    let config = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    let (expected_root, expected) =
        Reference::<Sha256>::encode(&config, &data[..], &Sequential).unwrap();

    // Split nonempty input inside the first original and encode with two workers.
    let (left, right) = data.split_at(len.min(3));
    let (root, shards) = Code::encode(&config, left.chain(right), &strategy).unwrap();
    assert_eq!(root, expected_root);
    assert_eq!(shards.len(), expected.len());
    assert_eq!(
        Code::max_shard_size(&config, len),
        Reference::<Sha256>::max_shard_size(&config, len)
    );

    // Compare every serialized shard, including the proof at its wire position.
    for (shard, old) in shards.iter().zip(&expected) {
        assert_eq!(shard.encode(), old.encode());
    }

    // Each decoder must accept the other encoder's commitment and shards.
    recover::<Code>(config, &expected_root, &expected, &data, &strategy);
    recover::<Reference<Sha256>>(config, &root, &shards, &data, &strategy);
}

/// Read the other scheme's wire format and recover from both ends of the codeword.
fn recover<C: Scheme<Commitment = Digest>>(
    config: Config,
    root: &Digest,
    shards: &[impl Encode],
    data: &[u8],
    strategy: &impl Strategy,
) {
    // Require the receiving scheme to parse and verify each proof at its wire index.
    let checked: Vec<_> = shards
        .iter()
        .enumerate()
        .map(|(i, encoded)| {
            let shard = C::Shard::decode_cfg(encoded.encode(), &(config, data.len())).unwrap();
            C::check(&config, root, i as u16, &shard, strategy).unwrap()
        })
        .collect();

    // The first k shards supply all originals, so the decoder regenerates only parity.
    let originals = checked
        .iter()
        .take(usize::from(config.minimum_shards.get()));
    assert_eq!(C::decode(&config, root, originals, strategy).unwrap(), data);

    // The last k positions always omit at least one original, even when m is less than k.
    let inputs = checked.iter().skip(usize::from(config.extra_shards.get()));
    assert_eq!(C::decode(&config, root, inputs, strategy).unwrap(), data);
}

/// A threshold of checked shards recovers the payload. Surplus shards, reverse
/// order and checking a batch preserve the same result.
#[rstest]
// The length prefix spans two originals.
#[case::empty(5, 3, 0)]
// The data ends partway through a symbol.
#[case::odd(3, 4, 5)]
// The smaller original count breaks the tie between rounded block sizes.
#[case::tie(9, 16, 117)]
// The payload crosses stripe and tile boundaries.
#[case::striped(17, 33, 2_097_173)]
fn threshold(#[case] k: u16, #[case] m: u16, #[case] len: usize) {
    // Keep one commitment fixed while varying the order and number of received shards.
    let config = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let (root, shards) = Code::encode(&config, &data[..], &Sequential).unwrap();

    // Every shard must round-trip within the advertised bound, including its proof.
    let bound = Code::max_shard_size(&config, len);
    for shard in &shards {
        let encoded = shard.encode();
        assert!(encoded.len() <= bound);
        assert_eq!(&Shard::decode_cfg(encoded, &(config, len)).unwrap(), shard);
    }

    // Put parity first so the first k checked shards require recovery.
    let requests: Vec<_> = shards
        .iter()
        .enumerate()
        .rev()
        .map(|(i, s)| (i as u16, s))
        .collect();
    let checked = Code::check_many(&config, &root, &requests, &Sequential)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    // Recover in parallel from the last k wire positions, then from all originals.
    let k = usize::from(k);
    let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    assert_eq!(
        Code::decode(&config, &root, checked.iter().take(k), &parallel).unwrap(),
        data
    );
    assert_eq!(
        Code::decode(&config, &root, checked.iter().rev().take(k), &parallel).unwrap(),
        data
    );

    // Surplus shards preserve the payload. One fewer than k must fail.
    assert_eq!(
        Code::decode(&config, &root, checked.iter(), &Sequential).unwrap(),
        data
    );
    assert_eq!(
        Code::decode(&config, &root, checked.iter().take(k - 1), &Sequential),
        Err(Error::InputCount(k))
    );
}

/// Borrowing the middle original and copying the two ends must leave every
/// shard fully initialized, including the last symbol.
#[commonware_macros::test_group("miri")]
#[test]
fn shard_buffers() {
    // The four-byte prefix brings the length to 194. Three even-width shards need 66 bytes each.
    let config = config(3, 3);
    let data = [0x5a; 190];
    let (root, shards) = Code::encode(&config, &data[..], &Sequential).unwrap();
    let checked: Vec<_> = shards
        .iter()
        .map(|s| Code::check(&config, &root, s.index, s, &Sequential).unwrap())
        .collect();

    // Cover re-encoding, mixed recovery and recovery from parity alone.
    for inputs in checked.windows(3) {
        let recovered = Code::decode(&config, &root, inputs.iter(), &Sequential).unwrap();
        assert_eq!(recovered, data);
    }
}

#[test]
fn check_many_independent_proofs() {
    // The three broken paths have the same shard sizes and metadata as the valid ones.
    let cfg = config(4, 5);
    let (root, shards) = Code::encode(&cfg, &b"independent checks"[..], &Sequential).unwrap();
    let mut short = shards[8].clone();
    short.proof.siblings.pop();
    let mut long = shards[0].clone();
    long.proof.siblings.push(root);
    let mut corrupt = shards[1].clone();
    corrupt.proof.siblings[0] = root;
    let requests = [
        (8, &shards[8]),
        (1, &corrupt),
        (1, &shards[1]),
        (8, &short),
        (0, &long),
        (3, &shards[3]),
        (8, &shards[8]),
    ];

    // Compare the entire checked context, including the digest reused by decode.
    explore(|strategy| {
        let checks = SimdCode::check_many(&cfg, &root, &requests, strategy);
        assert_eq!(checks.len(), requests.len());
        for (result, (index, shard)) in checks.into_iter().zip(requests) {
            let scalar = SimdCode::check(&cfg, &root, index, shard, strategy);
            let context =
                |s: CheckedShard<SimdSha256>| (s.config, s.root, s.index, s.data, s.digest);
            assert_eq!(result.map(context), scalar.map(context));
        }
    });
}

/// The checked digest belongs to the complete configuration and root. A
/// matching shard count alone does not authorize another threshold or root.
#[test]
fn checked_context() {
    // Change the commitment without changing the shard width or count.
    let cfg = config(2, 3);
    let (root, shards) = Code::encode(&cfg, &b"same length"[..], &Sequential).unwrap();
    let (other, _) = Code::encode(&cfg, &b"other bytes"[..], &Sequential).unwrap();

    // Change one payload but retain its proof under the first root.
    let mut damaged = shards[1].clone();
    damaged.data = vec![0; damaged.data.len()].into();

    // The wrong index forces individual checks. The two good entries must still pass.
    let requests = [
        (0, &shards[0]),
        (1, &damaged),
        (0, &shards[2]),
        (4, &shards[4]),
    ];
    let mut results = Code::check_many(&cfg, &root, &requests, &Sequential).into_iter();
    let first = results.next().unwrap().unwrap();
    assert!(matches!(results.next(), Some(Err(Error::InvalidProof))));
    assert!(matches!(results.next(), Some(Err(Error::InvalidIndex(_)))));
    let last = results.next().unwrap().unwrap();

    // Reuse the two good shards under a different root, then a different threshold.
    let valid = [&first, &last];
    assert_eq!(
        Code::decode(&cfg, &other, valid.into_iter(), &Sequential),
        Err(Error::CommitmentMismatch)
    );
    assert_eq!(
        Code::decode(&config(3, 2), &root, valid.into_iter(), &Sequential),
        Err(Error::CommitmentMismatch)
    );

    // A duplicate after the threshold must still invalidate the input.
    assert_eq!(
        Code::decode(
            &cfg,
            &root,
            [&first, &last, &first].into_iter(),
            &Sequential
        ),
        Err(Error::DuplicateIndex(0))
    );
}

/// All seven proofs verify, but shard 6 disagrees with the other six.
fn inconsistent_codeword(data: &[u8]) -> (Config, Digest, Vec<CheckedShard<Sha256>>) {
    // Corrupt only the last parity shard, leaving the original payload intact.
    let cfg = config(3, 4);
    let (_, mut shards) = Code::encode(&cfg, data, &Sequential).unwrap();
    let mut bytes = shards[6].data.to_vec();
    bytes[0] ^= 1;
    shards[6].data = bytes.into();

    // Commit to the corrupted bytes so the bad shard has a genuine proof.
    let mut builder = Builder::<Sha256>::new(shards.len());
    for shard in &shards {
        builder.add(&Sha256::hash(&[&shard.data]));
    }
    let tree = builder.build();

    // Each shard must pass inclusion checks before testing the full codeword.
    let mut checked = Vec::new();
    for (i, shard) in shards.iter_mut().enumerate() {
        shard.proof = tree.proof(i as u32).unwrap();
        checked.push(Code::check(&cfg, &tree.root(), i as u16, shard, &Sequential).unwrap());
    }
    (cfg, tree.root(), checked)
}

/// All inclusion proofs can pass for an inconsistent codeword. Decode must reject
/// the commitment even when the receiver never sees the bad parity shard.
#[test]
fn malicious_sender() {
    // Shard 6 can be absent, surplus or one of the three inputs used for recovery.
    let (cfg, root, checked) = inconsistent_codeword(b"arbitrary");
    for range in [0..3, 1..4, 1..7, 0..7, 4..7] {
        assert_eq!(
            Code::decode(&cfg, &root, checked[range].iter(), &Sequential),
            Err(Error::Inconsistent)
        );
    }
}

/// A failed recovery must not leave full-width scratch in the worker's cache.
#[test]
fn failed_recovery_retains_less_than_one_shard() {
    // One shard is wider than the entire working set of a single tile.
    let width = 128 * 1024;
    let (cfg, root, checked) = inconsistent_codeword(&vec![0; 3 * width - u32::SIZE]);

    // Discard the encoder's scratch. The three intact parity shards recover the
    // original payload, so only the rebuilt root reveals the bad fourth parity.
    stripes::drain_cached_bytes();
    assert_eq!(
        Code::decode(&cfg, &root, checked[3..6].iter(), &Sequential),
        Err(Error::Inconsistent)
    );

    // Sequential recovery must populate this thread's cache without retaining a full shard.
    let retained = stripes::drain_cached_bytes();
    assert!(retained > 0, "recovery must cache its workspace");
    assert!(
        retained < width,
        "cached {retained} bytes for a {width}-byte shard"
    );
}

/// The prefix, all padding and the canonical width must agree on one payload.
#[rstest]
// The length prefix is incomplete.
#[case::short(&[&[0, 0][..]])]
// The declared payload extends past all originals.
#[case::long(&[&[0, 0][..], &[0, 1][..]])]
// A valid prefix is followed by nonzero padding.
#[case::padding(&[&[0, 0, 0, 1][..], &[3, 0, 0, 1][..]])]
// Extra zero-filled columns would admit a second commitment to the payload.
#[case::width(&[&[0, 0, 0, 0][..], &[0, 0, 0, 0][..]])]
fn rejects_noncanonical(#[case] shards: &[&[u8]]) {
    assert_eq!(extract(shards), Err(Error::Inconsistent));
}

/// `supports` accepts exactly the shard counts that `encode` and `decode` accept.
#[rstest]
#[case::smallest(1, 1, true)]
#[case::most_recovery(16385, 32768, true)]
#[case::beyond_plan(16385, 32769, false)]
// The raw transform fits these counts, but their total exceeds the scheme's limit.
#[case::beyond_total(32768, 32768, false)]
fn supports(#[case] k: u16, #[case] m: u16, #[case] supported: bool) {
    let cfg = config(k, m);
    assert_eq!(Code::supports(&cfg), supported);
    assert_eq!(Code::encode(&cfg, &b""[..], &Sequential).is_ok(), supported);

    // Decoding checks the counts before it looks for shards.
    let decoded = Code::decode(&cfg, &Digest::EMPTY, [].iter(), &Sequential);
    assert_eq!(matches!(decoded, Err(Error::InputCount(_))), supported);
}

/// The total count must fit in a u16. The shard width rounds up to a whole symbol.
#[test]
fn size_limits() {
    // A full field fits the raw transform but exceeds the scheme's count limit.
    let cfg = config(32768, 32768);
    assert!(matches!(
        Code::encode(&cfg, &b"x"[..], &Sequential),
        Err(Error::UnsupportedShardCount { .. })
    ));

    // Five payload bytes need four bytes per shard. A two-byte payload permits only two.
    let cfg = config(3, 4);
    let (_, shards) = Code::encode(&cfg, &b"abcde"[..], &Sequential).unwrap();
    assert_eq!(shards[0].data.len(), 4);
    assert!(Shard::<Digest>::decode_cfg(shards[0].encode(), &(cfg, 2)).is_err());

    // Rounding a maximum-length input must not wrap to a small, valid width.
    assert!(checked_width(usize::MAX, 1, 1).is_err());
}

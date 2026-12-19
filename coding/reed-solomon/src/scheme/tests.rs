//! Public scheme interoperability and malicious codewords.

use super::*;
use commonware_codec::{Decode, Encode};
use commonware_coding::ReedSolomon as Reference;
use commonware_cryptography::{Sha256, sha256::Digest};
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
    let config = config(17, 33);
    let data = Bytes::from(vec![42; 1 << 18]);
    explore(|strategy| {
        let (root, shards) = Code::encode(&config, data.clone(), strategy).unwrap();
        for shard in &shards {
            assert!(
                shard.data.is_unique(),
                "shard {} shares its payload",
                shard.index
            );
        }
        root
    });
}

/// Changing the SHA-256 backend and segmenting the input preserve the wire format.
#[rstest]
// A full recovery block has no missing points inside it.
#[case::full(16, 34, 16 * 32768 - 4)]
// The input block has erasures and the last output block is partial.
#[case::partial(17, 33, 1 << 19)]
fn simd_sha256(#[case] k: u16, #[case] m: u16, #[case] len: usize) {
    let cfg = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    // Cross several original shards before reaching the last contiguous segment.
    let (left, right) = data.split_at(len / 3);
    let (root, shards) = Code::encode(&cfg, left.chain(right), &Sequential).unwrap();
    let (other, encoded) = SimdCode::encode(&cfg, &data[..], &parallel).unwrap();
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

/// The GF(2^16) format includes the prefix, padding, recovery bytes and
/// position proofs. Compare every serialized shard with the existing scheme.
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
    let config = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    let (expected_root, expected) =
        Reference::<Sha256>::encode(&config, &data[..], &Sequential).unwrap();

    // Split the input inside the first original shard.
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

fn recover<C: Scheme<Commitment = Digest>>(
    config: Config,
    root: &Digest,
    shards: &[impl Encode],
    data: &[u8],
    strategy: &impl Strategy,
) {
    let checked: Vec<_> = shards
        .iter()
        .enumerate()
        .map(|(i, encoded)| {
            let shard = C::Shard::decode_cfg(encoded.encode(), &(config, data.len())).unwrap();
            C::check(&config, root, i as u16, &shard, strategy).unwrap()
        })
        .collect();

    // Check parity regeneration from the originals and recovery from the last k positions.
    let originals = checked
        .iter()
        .take(usize::from(config.minimum_shards.get()));
    assert_eq!(C::decode(&config, root, originals, strategy).unwrap(), data);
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
    let config = config(k, m);
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    let (root, shards) = Code::encode(&config, &data[..], &Sequential).unwrap();

    // Enforce the wire bound before accepting any shard bytes.
    let bound = Code::max_shard_size(&config, len);
    for shard in &shards {
        let encoded = shard.encode();
        assert!(encoded.len() <= bound);
        assert_eq!(&Shard::decode_cfg(encoded, &(config, len)).unwrap(), shard);
    }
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

    // Reconstruct with parity, with all originals and with surplus shards.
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
    assert_eq!(
        Code::decode(&config, &root, checked.iter(), &Sequential).unwrap(),
        data
    );
    assert_eq!(
        Code::decode(&config, &root, checked.iter().take(k - 1), &Sequential),
        Err(Error::InputCount(k))
    );
}

/// The middle original is borrowed during coding. Each shard ends with
/// one live symbol after a complete chunk.
#[commonware_macros::test_group("miri")]
#[test]
fn shard_buffers() {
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

/// The checked digest belongs to the complete configuration and root. A
/// matching shard count alone does not authorize another threshold or root.
#[test]
fn checked_context() {
    let cfg = config(2, 3);
    let (root, shards) = Code::encode(&cfg, &b"same length"[..], &Sequential).unwrap();
    let (other, _) = Code::encode(&cfg, &b"other bytes"[..], &Sequential).unwrap();
    let mut damaged = shards[1].clone();
    damaged.data = vec![0; damaged.data.len()].into();

    // A bad position and bad proof leave neighboring batch entries valid.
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

    // Check all provided positions even after a threshold has been reached.
    let valid = [&first, &last];
    assert_eq!(
        Code::decode(&cfg, &other, valid.into_iter(), &Sequential),
        Err(Error::CommitmentMismatch)
    );
    assert_eq!(
        Code::decode(&config(3, 2), &root, valid.into_iter(), &Sequential),
        Err(Error::CommitmentMismatch)
    );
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

/// A malicious sender can prove inclusion in a tree of inconsistent shards.
/// Rebuilding the entire codeword must reject even an unrequested bad parity.
#[test]
fn malicious_sender() {
    let cfg = config(3, 4);
    let (_, mut shards) = Code::encode(&cfg, &b"arbitrary"[..], &Sequential).unwrap();
    let mut bytes = shards[6].data.to_vec();
    bytes[0] ^= 1;
    shards[6].data = bytes.into();

    // Authenticate the malformed codeword under its own root.
    let mut builder = Builder::<Sha256>::new(shards.len());
    for shard in &shards {
        builder.add(&Sha256::hash(&[&shard.data]));
    }
    let tree = builder.build();
    let mut checked = Vec::new();
    for (i, shard) in shards.iter_mut().enumerate() {
        shard.proof = tree.proof(i as u32).unwrap();
        checked.push(Code::check(&cfg, &tree.root(), i as u16, shard, &Sequential).unwrap());
    }

    // Try all originals, an erasure, and surplus inputs including the bad one.
    for range in [0..3, 1..4, 1..7, 0..7, 4..7] {
        assert_eq!(
            Code::decode(&cfg, &tree.root(), checked[range].iter(), &Sequential),
            Err(Error::Inconsistent)
        );
    }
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

/// The total count must fit in a u16. The shard width rounds up to a whole symbol.
#[test]
fn size_limits() {
    // A full field fits the raw transform but exceeds the scheme's count limit.
    let cfg = config(32768, 32768);
    assert!(matches!(
        Code::encode(&cfg, &b"x"[..], &Sequential),
        Err(Error::UnsupportedShardCount { .. })
    ));

    // The prefix and payload need four bytes per shard under this configuration.
    let cfg = config(3, 4);
    let (_, shards) = Code::encode(&cfg, &b"abcde"[..], &Sequential).unwrap();
    assert_eq!(shards[0].data.len(), 4);
    assert!(Shard::<Digest>::decode_cfg(shards[0].encode(), &(cfg, 2)).is_err());
    assert!(checked_width(usize::MAX, 1, 1).is_err());
}

use alloy_primitives::keccak256;
use commonware_codec::{Decode, Encode};
use commonware_coding::{Config, Scheme};
use commonware_coding_reed_solomon::ReedSolomon;
use commonware_cryptography::{Hasher, handshake::sake::authentication::Keys};
use commonware_evm::{consensus::wots::Records, types::shard::ShardHash};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::{NZU16, NZUsize};

fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 17) % 251) as u8).collect()
}

#[test]
fn shard_digest_matches_alloy_across_input_boundaries() {
    let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    let inputs: Vec<_> = [
        0, 1, 135, 136, 137, 16383, 16384, 16385, 32768, 180239, 2_097_173,
    ]
    .into_iter()
    .map(body)
    .collect();
    let digests = ShardHash::hash_many(&inputs, &parallel);
    let mut state = ShardHash::default();
    for (data, digest) in inputs.iter().zip(digests) {
        // Reconstruct the framing with Alloy's Keccak implementation.
        let mut encoded = b"_COMMONWARE_EVM_SHARD_HASH_V1".to_vec();
        for part in data.chunks(16 * 1024) {
            encoded.extend_from_slice(keccak256(part).as_slice());
        }
        encoded.extend_from_slice(&(data.len() as u128).to_be_bytes());
        assert_eq!(digest.as_ref(), keccak256(encoded).as_slice());

        // The stream may split anywhere and returns to the empty state after each message.
        let parts = data.chunks(4229).collect::<Vec<_>>();
        assert_eq!(ShardHash::hash_across(&parts, &parallel), digest);
        assert_eq!(ShardHash::hash(&[data]), digest);
        for part in parts {
            state.update(part);
        }
        let (reset, got) = state.finalize();
        state = reset;
        assert_eq!(got, digest);
    }
}

#[test]
fn shard_hash_checks_positions_and_recovers_from_parity() {
    type Code = ReedSolomon<ShardHash>;
    let parallel = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();
    let cfg = Config {
        minimum_shards: NZU16!(2),
        extra_shards: NZU16!(2),
    };
    let data = body(525_329);

    // Compare single-threaded and parallel encoding, including the inclusion proofs.
    let (root, shards) = Code::encode(&cfg, data.as_slice(), &parallel).unwrap();
    assert_eq!(
        (root, shards.clone()),
        Code::encode(&cfg, data.as_slice(), &Sequential).unwrap()
    );
    let requests = shards
        .iter()
        .enumerate()
        .map(|(i, x)| (i as u16, x))
        .collect::<Vec<_>>();
    let checked = Code::check_many(&cfg, &root, &requests, &parallel)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    for i in 0..4 {
        for j in 0..i {
            assert_eq!(
                Code::decode(
                    &cfg,
                    &root,
                    [&checked[i], &checked[j]].into_iter(),
                    &parallel
                )
                .unwrap(),
                data
            );
        }
    }

    // Reject a valid shard at the wrong index and a changed byte inside a chunk.
    assert!(Code::check(&cfg, &root, 0, &shards[1], &parallel).is_err());
    let mut bytes = shards[1].encode().to_vec();
    bytes[32_787] ^= 1;
    let modified =
        <Code as Scheme>::Shard::decode_cfg(bytes::Bytes::from(bytes), &(cfg, data.len())).unwrap();
    assert!(Code::check(&cfg, &root, 1, &modified, &parallel).is_err());
    let pair = Code::check_many(&cfg, &root, &[(0, &shards[0]), (1, &modified)], &parallel);
    assert!(pair[0].is_ok() && pair[1].is_err());
}

#[test]
fn records_bind_bytes_direction_and_position() {
    let mut rng = commonware_utils::test_rng();
    let (signer, key) = Records::generate(&mut rng);
    let (other, other_key) = Records::generate(&mut rng);
    let send = b"session A, dialer";
    let data = body(381_133);
    let mut split = vec![&data[..333], &data[333..333], &data[333..197_218]];
    split.extend(data[197_218..].chunks(917));
    let (signer, first) = Records::sign(signer, send, &split).unwrap();
    let (_, second) = Records::sign(signer, send, &[b"next"]).unwrap();

    // Only the original record and direction can advance the verifier.
    let fresh = || Records::verifier(key.clone());
    let mut edited = data.clone();
    edited[181_332] ^= 1;
    assert!(Records::verify(fresh(), send, &edited, &first).is_none());
    assert!(Records::verify(fresh(), send, &data[..data.len() - 1], &first).is_none());
    assert!(Records::verify(fresh(), b"session A, listener", &data, &first).is_none());
    assert!(Records::verify(fresh(), b"session B, dialer", &data, &first).is_none());
    assert!(Records::verify(fresh(), send, b"next", &second).is_none());
    let v = Records::verify(fresh(), send, &data, &first).unwrap();
    assert!(Records::verify(v, send, &data, &first).is_none());
    let v = Records::verify(fresh(), send, &data, &first).unwrap();
    assert!(Records::verify(v, send, b"next", &second).is_some());

    // A fresh chain on the same connection parameters has an independent initial key.
    let (_, proof) = Records::sign(other, send, &[&data]).unwrap();
    assert!(Records::verify(fresh(), send, &data, &proof).is_none());
    assert!(Records::verify(Records::verifier(other_key), send, &data, &proof).is_some());
}

//! Executed block records, store keys, codecs, and ML-DSA-65 signing.
//!
//! Store key layout (13 bytes):
//!
//! ```text
//!  byte 0        bytes 1..5              bytes 5..13
//!  +------------+-----------------------+---------------------+
//!  | 0x01       | validator (u32 BE)    | height (u64 BE)     |
//!  +------------+-----------------------+---------------------+
//! ```

use crate::{
    PUBLISH_NAMESPACE,
    report::Report,
    scheme::{MlDsaPrivateKey, MlDsaSignature},
    types::{Executed, Outcome, Transaction, ValidatorKey},
};
use bytes::BufMut;
use commonware_codec::{Buf, Encode, EncodeSize, Error, RangeCfg, Read, ReadExt as _, Write};
use commonware_consensus::types::Height;
use commonware_cryptography::{
    Digested, Digestible, Hasher as _, Sha256, Signer as _, Verifier as _,
    sha256::Digest as Sha256Digest,
};
use commonware_utils::Participant;

/// Leading byte identifying executed block records in the store keyspace.
pub const KEY_PREFIX: u8 = 0x01;

/// Exact byte length of a published block store key.
pub const KEY_LEN: usize = 1 + 4 + 8;

/// Encodes the 13-byte store key `0x01 || validator (u32 BE) || height (u64 BE)`.
pub fn encode_key(validator: Participant, height: Height) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    key[0] = KEY_PREFIX;
    key[1..5].copy_from_slice(&validator.get().to_be_bytes());
    key[5..13].copy_from_slice(&height.get().to_be_bytes());
    key
}

/// Parses a 13-byte store key, rejecting wrong length, wrong prefix, or height 0.
pub fn decode_key(key: &[u8]) -> Option<(Participant, Height)> {
    if key.len() != KEY_LEN || key[0] != KEY_PREFIX {
        return None;
    }
    let validator = u32::from_be_bytes(key[1..5].try_into().ok()?);
    let height = u64::from_be_bytes(key[5..13].try_into().ok()?);
    if height == 0 {
        return None;
    }
    Some((Participant::new(validator), Height::new(height)))
}

/// Non-rejected execution outcomes for one executed height `H >= 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedBlock {
    /// Executed height (`>= 1`). Height 0 (genesis) is never published.
    pub height: Height,
    /// Digest of `Executed(height)`.
    pub executed: Sha256Digest,
    /// Non-rejected transactions of `Executed(height - 1).pending` in block order.
    /// `true` means `Outcome::Applied` and `false` means `Outcome::Dropped`.
    pub transactions: Vec<(Transaction, bool)>,
}

impl PublishedBlock {
    /// Builds the record for `current` from its parent `Executed(H - 1)` and `Executed(H)`.
    ///
    /// # Panics
    ///
    /// Panics if `current` is height 0, if `parent.height + 1 != current.height`, if either
    /// block is compact (omits transfer lists), or if
    /// `parent.pending.len() != current.settled.len()`.
    pub fn from_executed(parent: &Executed, current: &Digested<Executed>) -> Self {
        let cur = current.inner();
        assert!(cur.height.get() >= 1, "genesis height 0 is not published");
        assert_eq!(
            parent.height.next(),
            cur.height,
            "parent height must precede current height"
        );
        let parent_pending = parent
            .pending()
            .expect("parent executed block must retain transfer lists for publishing");
        let cur_settled = cur
            .settled()
            .expect("current executed block must retain transfer lists for publishing");
        assert_eq!(
            parent_pending.len(),
            cur_settled.len(),
            "parent pending and current settled length mismatch"
        );

        let mut transactions = Vec::new();
        for (tx, &(_, _, outcome)) in parent_pending.iter().zip(cur_settled.iter()) {
            match outcome {
                Outcome::Applied => transactions.push((*tx, true)),
                Outcome::Dropped => transactions.push((*tx, false)),
                Outcome::Rejected => {}
            }
        }
        Self {
            height: cur.height,
            executed: current.digest(),
            transactions,
        }
    }
}

impl Write for PublishedBlock {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.executed.write(buf);
        self.transactions.write(buf);
    }
}

impl EncodeSize for PublishedBlock {
    fn encode_size(&self) -> usize {
        self.height.encode_size() + self.executed.encode_size() + self.transactions.encode_size()
    }
}

impl Read for PublishedBlock {
    /// Maximum number of transactions (clamped to [`Report::MAX_ENTRIES`]).
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_transactions: &Self::Cfg) -> Result<Self, Error> {
        let height = Height::read(buf)?;
        if height.get() == 0 {
            return Err(Error::Invalid(
                "PublishedBlock",
                "height must be at least 1",
            ));
        }
        let executed = Sha256Digest::read(buf)?;
        let max_txs = Report::clamp_entries(*max_transactions);
        let transactions =
            Vec::<(Transaction, bool)>::read_cfg(buf, &(RangeCfg::from(..=max_txs), ((), ())))?;
        Ok(Self {
            height,
            executed,
            transactions,
        })
    }
}

impl Digestible for PublishedBlock {
    type Digest = Sha256Digest;

    fn digest(&self) -> Sha256Digest {
        Sha256::hash(&[&self.encode()])
    }
}

/// Validator-signed [`PublishedBlock`] stored as the value under its 13-byte key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBlock {
    /// Executed block summary.
    pub block: PublishedBlock,
    /// Deterministic ML-DSA-65 signature over `encode(block)` under [`PUBLISH_NAMESPACE`].
    pub signature: MlDsaSignature,
}

impl SignedBlock {
    /// Signs `block` with `signer` under [`PUBLISH_NAMESPACE`].
    pub fn sign(block: PublishedBlock, signer: &MlDsaPrivateKey) -> Self {
        let encoded = block.encode();
        let signature = signer.sign(PUBLISH_NAMESPACE, &encoded);
        Self { block, signature }
    }

    /// Verifies the signature against `public_key` under [`PUBLISH_NAMESPACE`].
    pub fn verify(&self, public_key: &ValidatorKey) -> bool {
        let encoded = self.block.encode();
        self.verify_encoded(public_key, &encoded)
    }

    /// Verifies the signature against `public_key` using pre-encoded block bytes.
    ///
    /// Precondition: `encoded_block` must be the canonical `Encode::encode` bytes of `self.block`.
    pub fn verify_encoded(&self, public_key: &ValidatorKey, encoded_block: &[u8]) -> bool {
        public_key.verify(PUBLISH_NAMESPACE, encoded_block, &self.signature)
    }
}

impl Write for SignedBlock {
    fn write(&self, buf: &mut impl BufMut) {
        self.block.write(buf);
        self.signature.write(buf);
    }
}

impl EncodeSize for SignedBlock {
    fn encode_size(&self) -> usize {
        self.block.encode_size() + self.signature.encode_size()
    }
}

impl Read for SignedBlock {
    /// Maximum number of transactions in [`PublishedBlock`].
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_transactions: &Self::Cfg) -> Result<Self, Error> {
        let block = PublishedBlock::read_cfg(buf, max_transactions)?;
        let signature = MlDsaSignature::read(buf)?;
        Ok(Self { block, signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CONSENSUS_NAMESPACE,
        types::{Account, ExecutedTransfers, StateTarget},
    };
    use commonware_codec::{Copying, Decode as _};
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::Digest as _;
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_storage::mmr::Location;
    use commonware_utils::{non_empty_range, test_rng};
    use futures::executor::block_on;

    fn sample_tx(nonce: u64) -> Transaction {
        Transaction {
            account: Account::from_bytes([1u8; 32]),
            epoch: Epoch::new(2),
            nonce,
            to: Account::from_bytes([2u8; 32]),
            amount: 100 + nonce,
        }
    }

    fn sample_target(size: u64) -> StateTarget {
        StateTarget {
            root: Sha256Digest::from([size as u8; 32]),
            range: non_empty_range!(Location::new(0), Location::new(size)),
        }
    }

    fn digested(executed: Executed) -> Digested<Executed> {
        block_on(Digested::compute(executed, &Sequential))
    }

    #[test]
    fn key_round_trip_order_and_malformed_inputs() {
        let k1 = encode_key(Participant::new(0), Height::new(1));
        let k2 = encode_key(Participant::new(0), Height::new(2));
        let k3 = encode_key(Participant::new(1), Height::new(1));
        assert_eq!(k1.len(), KEY_LEN);
        assert!(k1 < k2);
        assert!(k2 < k3);
        assert_eq!(decode_key(&k1), Some((Participant::new(0), Height::new(1))));
        assert_eq!(
            decode_key(&encode_key(
                Participant::new(u32::MAX),
                Height::new(u64::MAX)
            )),
            Some((Participant::new(u32::MAX), Height::new(u64::MAX)))
        );

        // Wrong length, wrong prefix, and height 0 are rejected.
        assert_eq!(decode_key(&k1[..KEY_LEN - 1]), None);
        let mut too_long = k1.to_vec();
        too_long.push(0);
        assert_eq!(decode_key(&too_long), None);
        let mut wrong_prefix = k1;
        wrong_prefix[0] = 0x02;
        assert_eq!(decode_key(&wrong_prefix), None);
        assert_eq!(
            decode_key(&encode_key(Participant::new(0), Height::zero())),
            None
        );
    }

    #[test]
    fn codec_round_trip_and_malformed_inputs() {
        let mut rng = test_rng();
        let signer = MlDsaPrivateKey::random(&mut rng);
        let pk = signer.public_key();
        let other = MlDsaPrivateKey::random(&mut rng).public_key();

        let block = PublishedBlock {
            height: Height::new(7),
            executed: Sha256Digest::from([0xAA; 32]),
            transactions: vec![(sample_tx(0), true), (sample_tx(1), false)],
        };
        let encoded_block = block.encode();
        assert_eq!(encoded_block.len(), block.encode_size());
        assert_eq!(
            PublishedBlock::decode_cfg(encoded_block.clone(), &2).unwrap(),
            block
        );

        // Oversized list, truncated input, trailing bytes, and height 0 fail to decode.
        assert!(PublishedBlock::decode_cfg(encoded_block.clone(), &1).is_err());
        assert!(
            PublishedBlock::decode_cfg(Copying(&encoded_block[..encoded_block.len() - 1]), &2)
                .is_err()
        );
        let mut trailing = encoded_block.to_vec();
        trailing.push(0);
        assert!(PublishedBlock::decode_cfg(Copying(&trailing), &2).is_err());

        let mut height_zero = block.clone();
        height_zero.height = Height::zero();
        assert!(PublishedBlock::decode_cfg(height_zero.encode(), &2).is_err());

        // SignedBlock round trip, deterministic signature, and verification boundaries.
        let signed = SignedBlock::sign(block.clone(), &signer);
        let resigned = SignedBlock::sign(block, &signer);
        assert_eq!(signed, resigned);
        assert!(signed.verify(&pk));
        assert!(!signed.verify(&other));

        let wrong_ns_sig = signer.sign(CONSENSUS_NAMESPACE, &encoded_block);
        let wrong_ns = SignedBlock {
            block: signed.block.clone(),
            signature: wrong_ns_sig,
        };
        assert!(!wrong_ns.verify(&pk));

        let encoded_signed = signed.encode();
        assert_eq!(encoded_signed.len(), signed.encode_size());
        assert_eq!(
            SignedBlock::decode_cfg(encoded_signed.clone(), &2).unwrap(),
            signed
        );
        assert!(SignedBlock::decode_cfg(encoded_signed.clone(), &1).is_err());
        assert!(
            SignedBlock::decode_cfg(Copying(&encoded_signed[..encoded_signed.len() - 1]), &2)
                .is_err()
        );
        let mut signed_trailing = encoded_signed.to_vec();
        signed_trailing.push(0);
        assert!(SignedBlock::decode_cfg(Copying(&signed_trailing), &2).is_err());
        assert!(
            SignedBlock::decode_cfg(
                SignedBlock {
                    block: height_zero,
                    signature: signed.signature,
                }
                .encode(),
                &2,
            )
            .is_err()
        );
    }

    #[test]
    fn from_executed_filters_rejected_keeps_order_duplicates_and_empty_blocks() {
        let tx_a = sample_tx(0);
        let tx_b = sample_tx(1);
        let parent = Executed {
            height: Height::new(1),
            parent: Sha256Digest::EMPTY,
            input: Some(Sha256Digest::from([1u8; 32])),
            leader: Some(Participant::new(0)),
            state: sample_target(1),
            transfers: Some(ExecutedTransfers {
                settled: Vec::new(),
                pending: vec![tx_a, tx_b, tx_a],
            }),
        };
        let current = digested(Executed {
            height: Height::new(2),
            parent: parent.digest(),
            input: Some(Sha256Digest::from([2u8; 32])),
            leader: Some(Participant::new(1)),
            state: sample_target(2),
            transfers: Some(ExecutedTransfers {
                settled: vec![
                    (tx_a.account, tx_a.digest(), Outcome::Applied),
                    (tx_b.account, tx_b.digest(), Outcome::Rejected),
                    (tx_a.account, tx_a.digest(), Outcome::Dropped),
                ],
                pending: Vec::new(),
            }),
        });

        let published = PublishedBlock::from_executed(&parent, &current);
        assert_eq!(published.height, Height::new(2));
        assert_eq!(published.executed, current.digest());
        assert_eq!(published.transactions, vec![(tx_a, true), (tx_a, false)]);

        // Empty block (no pending transactions or all rejected) is still published.
        let empty_next = digested(Executed {
            height: Height::new(3),
            parent: current.digest(),
            input: Some(Sha256Digest::from([3u8; 32])),
            leader: Some(Participant::new(2)),
            state: sample_target(3),
            transfers: Some(ExecutedTransfers::empty()),
        });
        let published_empty = PublishedBlock::from_executed(current.inner(), &empty_next);
        assert_eq!(published_empty.height, Height::new(3));
        assert!(published_empty.transactions.is_empty());
    }

    #[test]
    #[should_panic(expected = "length mismatch")]
    fn from_executed_panics_on_length_mismatch() {
        let parent = Executed {
            height: Height::zero(),
            parent: Sha256Digest::EMPTY,
            input: None,
            leader: None,
            state: sample_target(1),
            transfers: Some(ExecutedTransfers {
                settled: Vec::new(),
                pending: vec![sample_tx(0)],
            }),
        };
        let current = digested(Executed {
            height: Height::new(1),
            parent: parent.digest(),
            input: None,
            leader: None,
            state: sample_target(2),
            transfers: Some(ExecutedTransfers::empty()),
        });
        let _ = PublishedBlock::from_executed(&parent, &current);
    }

    #[test]
    #[should_panic(expected = "parent executed block must retain transfer lists")]
    fn from_executed_panics_on_compact_parent() {
        let parent = Executed {
            height: Height::new(1),
            parent: Sha256Digest::EMPTY,
            input: Some(Sha256Digest::from([1u8; 32])),
            leader: Some(Participant::new(0)),
            state: sample_target(1),
            transfers: None,
        };
        let current = digested(Executed {
            height: Height::new(2),
            parent: parent.digest(),
            input: Some(Sha256Digest::from([2u8; 32])),
            leader: Some(Participant::new(1)),
            state: sample_target(2),
            transfers: Some(ExecutedTransfers::empty()),
        });
        let _ = PublishedBlock::from_executed(&parent, &current);
    }

    #[test]
    #[should_panic(expected = "current executed block must retain transfer lists")]
    fn from_executed_panics_on_compact_current() {
        let parent = Executed::genesis(sample_target(1));
        let current = digested(Executed {
            height: Height::new(1),
            parent: parent.digest(),
            input: Some(Sha256Digest::from([1u8; 32])),
            leader: Some(Participant::new(0)),
            state: sample_target(2),
            transfers: None,
        });
        let _ = PublishedBlock::from_executed(&parent, &current);
    }

    #[test]
    fn decode_clamps_config_above_report_max_entries() {
        let mut rng = test_rng();
        let signer = MlDsaPrivateKey::random(&mut rng);
        let over_limit = Report::MAX_ENTRIES + 1;
        let block = PublishedBlock {
            height: Height::new(1),
            executed: Sha256Digest::from([0x11; 32]),
            transactions: vec![(sample_tx(0), true); over_limit],
        };
        let encoded = block.encode();
        // Even with a caller config above Report::MAX_ENTRIES, MAX_ENTRIES + 1 must be rejected.
        assert!(PublishedBlock::decode_cfg(encoded, &(over_limit + 10)).is_err());

        let signed = SignedBlock::sign(block, &signer);
        assert!(SignedBlock::decode_cfg(signed.encode(), &usize::MAX).is_err());
    }
}

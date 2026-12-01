//! Proofs about the keys of an [immutable](super) database.

use crate::{
    merkle::{Family, Location, Proof},
    qmdb::{self, immutable::Operation, operation::Key, value::ValueEncoding},
};
use bytes::BufMut;
use commonware_codec::{Buf, Encode, EncodeSize, Read, ReadExt as _, Write};
use commonware_cryptography::{Digest, Hasher};
use core::fmt;

/// Proof that a key has a particular value in the database.
///
/// The proof authenticates the [Operation::Set] of the key and the last operation of the
/// database, a commit that carries the inactivity floor. [Self::verify] accepts the set only at
/// or above that floor, so a set that the floor has retired does not verify.
///
/// The proof shows that the root authenticates the set. It shows that the value is the only one
/// the key has at or above the floor if every batch of the database
/// [required new keys](super::batch::UnmerkleizedBatch::require_new_keys).
#[derive(Clone)]
pub struct KeyValueProof<F: Family, K: Key, V: ValueEncoding, D: Digest> {
    /// Multi-proof of the set operation and the last commit.
    pub proof: Proof<F, D>,

    /// The location of the set operation.
    pub loc: Location<F>,

    /// The last operation of the database. Verification fails unless it is a commit.
    pub commit: Operation<F, K, V>,
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> PartialEq for KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.proof == other.proof && self.loc == other.loc && self.commit == other.commit
    }
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> Eq for KeyValueProof<F, K, V, D> where
    Operation<F, K, V>: Eq
{
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> fmt::Debug for KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyValueProof")
            .field("proof", &self.proof)
            .field("loc", &self.loc)
            .field("commit", &self.commit)
            .finish()
    }
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: Encode,
{
    /// Return true if the proof authenticates that `key` has `value` in the database with the
    /// provided `root`, at or above its inactivity floor.
    pub fn verify<H: Hasher<Digest = D>>(&self, key: K, value: V::Value, root: &D) -> bool {
        let Operation::Commit(_, floor) = &self.commit else {
            return false;
        };

        // The root commits the number of operations, so a proof that verifies fixes the location
        // of the last one.
        let Some(last) = self.proof.leaves.checked_sub(1) else {
            return false;
        };
        if self.loc < *floor || self.loc >= last {
            return false;
        }

        let set = Operation::<F, K, V>::Set(key, value);
        let elements = [(self.loc, set.encode()), (last, self.commit.encode())];
        self.proof
            .verify_multi_inclusion(&qmdb::hasher::<H>(), &elements, root)
    }
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> Write for KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: Write,
{
    fn write(&self, buf: &mut impl BufMut) {
        self.proof.write(buf);
        self.loc.write(buf);
        self.commit.write(buf);
    }
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> EncodeSize for KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: EncodeSize,
{
    fn encode_size(&self) -> usize {
        self.proof.encode_size() + self.loc.encode_size() + self.commit.encode_size()
    }
}

impl<F: Family, K: Key, V: ValueEncoding, D: Digest> Read for KeyValueProof<F, K, V, D>
where
    Operation<F, K, V>: Read,
{
    /// The maximum number of digests in the proof and the configuration of the commit operation.
    type Cfg = (usize, <Operation<F, K, V> as Read>::Cfg);

    fn read_cfg(
        buf: &mut impl Buf,
        (max_digests, operation): &Self::Cfg,
    ) -> Result<Self, commonware_codec::Error> {
        let proof = Proof::<F, D>::read_cfg(buf, max_digests)?;
        let loc = Location::<F>::read(buf)?;
        let commit = Operation::<F, K, V>::read_cfg(buf, operation)?;
        if !matches!(commit, Operation::Commit(..)) {
            return Err(commonware_codec::Error::Invalid(
                "KeyValueProof",
                "last operation is not a commit",
            ));
        }
        Ok(Self { proof, loc, commit })
    }
}

#[cfg(feature = "arbitrary")]
impl<F: Family, K: Key, V: ValueEncoding, D: Digest> arbitrary::Arbitrary<'_>
    for KeyValueProof<F, K, V, D>
where
    Proof<F, D>: for<'a> arbitrary::Arbitrary<'a>,
    Location<F>: for<'a> arbitrary::Arbitrary<'a>,
    V::Value: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            proof: u.arbitrary()?,
            loc: u.arbitrary()?,
            commit: Operation::Commit(u.arbitrary()?, u.arbitrary()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{merkle::mmr, qmdb::value::FixedEncoding};
    use commonware_codec::Decode as _;
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_utils::sequence::U64;

    type FixedOp = Operation<mmr::Family, U64, FixedEncoding<U64>>;
    type FixedProof = KeyValueProof<mmr::Family, U64, FixedEncoding<U64>, Sha256Digest>;

    fn proof(commit: FixedOp) -> FixedProof {
        KeyValueProof {
            proof: Proof {
                leaves: mmr::Location::new(3),
                inactive_peaks: 0,
                digests: vec![Sha256Digest([7u8; 32])],
            },
            loc: mmr::Location::new(1),
            commit,
        }
    }

    #[test]
    fn test_codec_roundtrip() {
        let proof = proof(FixedOp::Commit(Some(U64::new(9)), mmr::Location::new(1)));
        let encoded = proof.encode();
        assert_eq!(encoded.len(), proof.encode_size());
        let decoded = FixedProof::decode_cfg(encoded.clone(), &(1, ())).unwrap();
        assert_eq!(decoded, proof);

        // The digest bound applies to the embedded proof.
        assert!(FixedProof::decode_cfg(encoded, &(0, ())).is_err());
    }

    #[test]
    fn test_decode_rejects_non_commit() {
        let proof = proof(FixedOp::Set(U64::new(1), U64::new(2)));
        let encoded = proof.encode();
        assert!(matches!(
            FixedProof::decode_cfg(encoded, &(1, ())),
            Err(commonware_codec::Error::Invalid("KeyValueProof", _))
        ));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::super::KeyValueProof;
        use crate::{
            merkle::{mmb, mmr},
            qmdb::value::FixedEncoding,
        };
        use commonware_codec::conformance::CodecConformance;
        use commonware_cryptography::sha256::Digest as Sha256Digest;
        use commonware_utils::sequence::U64;

        commonware_conformance::conformance_tests! {
            CodecConformance<KeyValueProof<mmr::Family, U64, FixedEncoding<U64>, Sha256Digest>>,
            CodecConformance<KeyValueProof<mmb::Family, U64, FixedEncoding<U64>, Sha256Digest>>,
        }
    }
}

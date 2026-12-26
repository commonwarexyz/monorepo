//! Production's `ExclusionProof::verify` run on a database's active updates, for the claims in
//! [`super::super::claims`].

use crate::{
    merkle::Graftable,
    qmdb::{
        any::ordered::{Operation, Update},
        current::{ordered::proof::ExclusionProof, proof::operation::Proof as OperationProof},
        value::ValueEncoding,
    },
};
use commonware_codec::{Buf, Encode, EncodeSize, Error as CodecError, Read, Write};
use commonware_cryptography::{Digest, Hasher};
use commonware_runtime::BufMut;

/// A `u64` key implementing `qmdb::operation::Key` with native `u64` ordering.
/// `ExclusionProof::verify` only compares keys with `==` and `Ord` before delegating to
/// `OperationProof::verify`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub(crate) struct Key64(pub(crate) u64);

impl AsRef<[u8]> for Key64 {
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

impl Write for Key64 {
    fn write(&self, _buf: &mut impl BufMut) {}
}

impl EncodeSize for Key64 {
    fn encode_size(&self) -> usize {
        0
    }
}

impl Read for Key64 {
    type Cfg = ();

    fn read_cfg(_buf: &mut impl Buf, _cfg: &()) -> Result<Self, CodecError> {
        unreachable!()
    }
}

/// How many of the active updates (`keys[i]` with next key `nexts[i]`) exclude `query` under
/// production's public [`ExclusionProof::verify`], when `op_proof` authenticates every active
/// update against `root`. Returns `None` if `op_proof` fails to authenticate some active update.
// The proofs follow this copy.
#[allow(clippy::redundant_clone)]
pub(crate) fn excluding<F: Graftable, V: ValueEncoding, D: Digest, H: Hasher<Digest = D>>(
    mut op_proof: OperationProof<F, D, [u8; 1]>,
    root: &D,
    value: &V::Value,
    keys: &[u64],
    nexts: &[u64],
    query: u64,
) -> Option<usize>
where
    Operation<F, Key64, V>: Encode,
{
    let mut count = 0;
    let mut i = 0;
    let q = Key64(query);
    while i < keys.len() {
        let update: Update<Key64, V> = Update {
            key: Key64(keys[i]),
            value: value.clone(),
            next_key: Key64(nexts[i]),
        };
        let proof: ExclusionProof<F, Key64, V, D, [u8; 1]> =
            ExclusionProof::KeyValue(op_proof, update);
        let accepted = proof.verify::<H>(&q, root);
        let ExclusionProof::KeyValue(returned_proof, update) = proof else {
            return None;
        };
        op_proof = returned_proof;
        if !op_proof.verify::<H, _>(Operation::<F, Key64, V>::Update(update.clone()), root) {
            return None;
        }
        if accepted {
            count += 1;
        }
        i += 1;
    }
    Some(count)
}

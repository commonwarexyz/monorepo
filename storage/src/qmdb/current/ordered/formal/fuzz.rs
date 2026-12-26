//! Runs the claims under a fuzzer, on production's `ExclusionProof::verify` and `find_next_key`.

use super::{
    claims::{self, inputs},
    environment::harness::Key64,
};
use crate::{
    merkle::{Location, Position, Proof as MerkleProof, Unused, hasher::Hasher as _, mmr},
    qmdb::{
        self,
        any::ordered::{Operation, Update},
        current::proof::{RangeProof, operation::Proof as OperationProof},
        value::VariableEncoding,
    },
};
use commonware_codec::Encode;
use commonware_cryptography::{Sha256, sha256::Digest};

/// A claim about exclusion proofs and the input it runs on.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug)]
pub enum Claim {
    /// The input of `exclusion_sound`.
    ExclusionSound(inputs::ExclusionSound),
    /// The input of `exclusion_complete`.
    ExclusionComplete(inputs::ExclusionComplete),
    /// The input of `commit_excludes_at_own_floor`, and the floor of the commit it runs on.
    CommitExcludesAtOwnFloor(inputs::CommitExcludesAtOwnFloor, u8),
}

type Op = Operation<mmr::Family, Key64, VariableEncoding<u8>>;

/// An update with value 0. Its encoding does not depend on its keys, as Key64 encodes to 0 bytes.
const fn update() -> Op {
    Operation::Update(Update {
        key: Key64(0),
        value: 0u8,
        next_key: Key64(0),
    })
}

/// A real 1-leaf OperationProof and root that OperationProof::verify accepts for `op` at location 0.
fn accepted_proof(op: Op) -> (OperationProof<mmr::Family, Digest, [u8; 1]>, Digest) {
    let chunk = [1u8];
    let ops_root = Digest::from([0u8; 32]);
    let hasher = qmdb::hasher::<Sha256>();
    let leaf = hasher.leaf_digest(Position::<mmr::Family>::new(0), &op.encode());
    let grafted_root = hasher
        .root(Location::<mmr::Family>::new(1), 0, core::iter::once(&leaf))
        .unwrap();
    let partial_chunk_digest = hasher.digest(&chunk);
    let next_bit = 1u64.to_be_bytes();
    let root = hasher.hash(&[
        ops_root.as_ref(),
        grafted_root.as_ref(),
        next_bit.as_slice(),
        partial_chunk_digest.as_ref(),
    ]);
    let proof = OperationProof {
        loc: Location::new(0),
        chunk,
        range_proof: RangeProof {
            proof: MerkleProof {
                leaves: Location::new(1),
                inactive_peaks: 0,
                digests: alloc::vec::Vec::new(),
            },
            partial_chunk_digest: Some(partial_chunk_digest),
            ops_root,
            pending_chunk_digest: Unused,
        },
    };
    (proof, root)
}

/// Whether `claim` holds on its input and on the input with its database replaced by the linked
/// database `linked` builds from the same keys.
pub fn check(claim: &Claim) -> bool {
    let (proof, root) = accepted_proof(update());
    match claim {
        Claim::ExclusionSound(input) => {
            claims::exclusion_sound::<mmr::Family, VariableEncoding<u8>, Digest, Sha256>(
                proof.clone(),
                &root,
                0u8,
                input,
            ) && claims::exclusion_sound::<mmr::Family, VariableEncoding<u8>, Digest, Sha256>(
                proof,
                &root,
                0u8,
                &inputs::ExclusionSound {
                    state: linked(&input.state),
                    i: input.i,
                    query: input.query,
                },
            )
        }
        Claim::ExclusionComplete(input) => {
            claims::exclusion_complete::<mmr::Family, VariableEncoding<u8>, Digest, Sha256>(
                proof.clone(),
                &root,
                &0u8,
                input,
            ) && claims::exclusion_complete::<mmr::Family, VariableEncoding<u8>, Digest, Sha256>(
                proof,
                &root,
                &0u8,
                &inputs::ExclusionComplete {
                    state: linked(&input.state),
                    query: input.query,
                },
            )
        }
        Claim::CommitExcludesAtOwnFloor(input, floor) => {
            let (proof, root) =
                accepted_proof(Operation::Commit(None, Location::new(u64::from(*floor))));
            claims::commit_excludes_at_own_floor::<mmr::Family, VariableEncoding<u8>, Digest, Sha256>(
                proof, &root, None, input,
            )
        }
    }
}

/// The database an honest ordered database holds for the keys of `state`: its distinct keys in
/// ascending order, each carrying the next key, the last carrying the first.
pub fn linked(state: &inputs::Ordered) -> inputs::Ordered {
    let mut keys = state.keys.clone();
    keys.sort_unstable();
    keys.dedup();
    let nexts = (0..keys.len())
        .map(|i| keys[(i + 1) % keys.len()])
        .collect();
    inputs::Ordered { keys, nexts }
}

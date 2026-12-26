//! The claims about exclusion proofs. Every function here returns `true` on every input; Lean
//! proves it for each function of this module, and fails if one is missing.
//!
//! Keys are `u64`; [`super`] argues why the claims carry over to production's keys.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::environment::harness::{Key64, excluding};
use crate::{
    merkle::Graftable,
    qmdb::{
        any::ordered::{Operation, Update},
        current::{ordered::proof::ExclusionProof, proof::operation::Proof as OperationProof},
        value::ValueEncoding,
    },
};
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher};
use terms::{active, linked};

/// **An accepted span proves that the key is not active.** (Safety.) In a database whose
/// active updates are linked, an active update that production's public `ExclusionProof::verify`
/// accepts for `query` proves `query` is not active. This rules out a server denying that an active
/// key exists, for every `Graftable` family, value encoding, `Hasher`, operation proof, and root.
/// Every honest database is linked, and a verifier that omitted the `query == key` check, included
/// `next` in the span, or treated every span as wrapping would accept an active key.
/// Link to production: calls `ExclusionProof::verify`.
/// Depends 69% on formal code (statement 51%, assumptions 0%, plumbing 18%) of 121 lines.
pub(crate) fn exclusion_sound<F: Graftable, V: ValueEncoding, D: Digest, H: Hasher<Digest = D>>(
    op_proof: OperationProof<F, D, [u8; 1]>,
    root: &D,
    value: V::Value,
    input: &inputs::ExclusionSound,
) -> bool
where
    Operation<F, Key64, V>: Encode,
{
    let keys: &[u64] = &input.state.keys;
    let nexts: &[u64] = &input.state.nexts;
    let i = input.i;
    let query = input.query;
    if i >= keys.len() || !linked(keys, nexts) {
        return true;
    }
    let proof: ExclusionProof<F, Key64, V, D, [u8; 1]> = ExclusionProof::KeyValue(
        op_proof,
        Update {
            key: Key64(keys[i]),
            value,
            next_key: Key64(nexts[i]),
        },
    );
    if !proof.verify::<H>(&Key64(query), root) {
        return true;
    }
    !active(keys, query)
}

/// **Exactly one active update excludes each key that is not active.** (Safety and liveness.) In a
/// database whose active updates are linked and not empty, every key that is not active is excluded
/// by exactly one active update under production's public `ExclusionProof::verify` (when the
/// underlying `OperationProof` authenticates each active update against `root`), so an honest
/// prover can always prove it absent and no two updates disagree on whose span holds it. A verifier
/// that ignored the span wrapping past the largest key would leave keys below the smallest and
/// above the largest without a proof, and one that treated every span as wrapping would let several
/// updates claim the same key.
/// Link to production: calls `<Update as Clone>::clone`, `ExclusionProof::verify`.
/// Depends 75% on formal code (statement 35%, assumptions 0%, plumbing 40%) of 149 lines.
pub(crate) fn exclusion_complete<F: Graftable, V: ValueEncoding, D: Digest, H: Hasher<Digest = D>>(
    op_proof: OperationProof<F, D, [u8; 1]>,
    root: &D,
    value: &V::Value,
    input: &inputs::ExclusionComplete,
) -> bool
where
    Operation<F, Key64, V>: Encode,
{
    let keys: &[u64] = &input.state.keys;
    let nexts: &[u64] = &input.state.nexts;
    let query = input.query;
    if keys.len() == 0 || !linked(keys, nexts) || active(keys, query) {
        return true;
    }
    match excluding::<F, V, D, H>(op_proof, root, value, keys, nexts, query) {
        None => true,
        Some(count) => count == 1,
    }
}

/// **A commit excludes keys exactly when its floor is its own location.** (Safety and liveness.)
/// Production's public `ExclusionProof::verify` accepts an `ExclusionProof::Commit` that carries
/// `metadata`, whatever the key, exactly when `op_proof` authenticates against `root` the commit with
/// that metadata whose floor is the location `op_proof` proves. Every active update lies between the
/// last commit's floor and the commit, so such a commit shows that no key is active. A verifier that
/// took the floor from the prover, or none, would let a server deny every key of a database that is
/// not empty. That `op_proof` proves the last commit is for the caller's `root` to fix.
/// Link to production: calls `ExclusionProof::verify`.
/// Depends 64% on formal code (statement 31%, assumptions 0%, plumbing 33%) of 67 lines.
pub(crate) fn commit_excludes_at_own_floor<
    F: Graftable,
    V: ValueEncoding,
    D: Digest,
    H: Hasher<Digest = D>,
>(
    op_proof: OperationProof<F, D, [u8; 1]>,
    root: &D,
    metadata: Option<V::Value>,
    input: &inputs::CommitExcludesAtOwnFloor,
) -> bool
where
    Operation<F, Key64, V>: Encode,
{
    let empty = op_proof.verify::<H, _>(
        Operation::<F, Key64, V>::Commit(metadata.clone(), op_proof.loc),
        root,
    );
    let proof: ExclusionProof<F, Key64, V, D, [u8; 1]> = ExclusionProof::Commit(op_proof, metadata);
    proof.verify::<H>(&Key64(input.query), root) == empty
}

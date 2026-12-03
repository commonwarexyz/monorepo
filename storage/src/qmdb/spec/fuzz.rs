//! Runs the claims of [`super`] on production's keyless operations, for the fuzz targets. This
//! glue is not extracted or proved.

use super::{claims, fixed, variable};
use crate::{
    merkle::{Family, Location, Proof, proof::FamilyNodes},
    qmdb::{
        self,
        keyless::Operation,
        value::{FixedEncoding, FixedValue, VariableEncoding, VariableValue},
    },
};
use alloc::{vec, vec::Vec};
use commonware_codec::Encode as _;
use commonware_cryptography::Hasher;

/// An operation's variant and the encodings of its parts, as [`super::variable`] takes them.
type Parts = (bool, Vec<u8>, bool, Vec<u8>);

fn variable_parts<F: Family, V: VariableValue>(op: &Operation<F, VariableEncoding<V>>) -> Parts {
    match op {
        Operation::Append(value) => (true, value.encode().to_vec(), false, Vec::new()),
        Operation::Commit(metadata, floor) => (
            false,
            metadata
                .as_ref()
                .map_or_else(Vec::new, |m| m.encode().to_vec()),
            metadata.is_some(),
            floor.encode().to_vec(),
        ),
    }
}

fn fixed_parts<F: Family, V: FixedValue>(op: &Operation<F, FixedEncoding<V>>) -> Parts {
    match op {
        Operation::Append(value) => (true, value.encode().to_vec(), false, vec![0; 8]),
        Operation::Commit(metadata, floor) => (
            false,
            metadata
                .as_ref()
                .map_or_else(|| vec![0; V::SIZE], |m| m.encode().to_vec()),
            metadata.is_some(),
            floor.as_u64().to_be_bytes().to_vec(),
        ),
    }
}

/// Run the formally verified claims about the variable encoding of keyless operations on `a`
/// and `b`, and check that production writes each as the claims render it. Returns `false` if
/// either check fails.
pub fn check_keyless_encoding<F: Family, V: VariableValue>(
    a: &Operation<F, VariableEncoding<V>>,
    b: &Operation<F, VariableEncoding<V>>,
) -> bool {
    let (pa, pb) = (variable_parts(a), variable_parts(b));
    a.encode()[..] == variable(pa.0, &pa.1, pa.2, &pa.3)[..]
        && b.encode()[..] == variable(pb.0, &pb.1, pb.2, &pb.3)[..]
        && claims::tags_differ()
        && claims::variable_injective(pa.0, &pa.1, pa.2, &pa.3, pb.0, &pb.1, pb.2, &pb.3)
}

/// As [`check_keyless_encoding`], for the fixed encoding.
pub fn check_keyless_fixed_encoding<F: Family, V: FixedValue>(
    a: &Operation<F, FixedEncoding<V>>,
    b: &Operation<F, FixedEncoding<V>>,
) -> bool {
    let (pa, pb) = (fixed_parts(a), fixed_parts(b));
    a.encode()[..] == fixed(pa.0, &pa.1, pa.2, V::SIZE, &pa.3)[..]
        && b.encode()[..] == fixed(pb.0, &pb.1, pb.2, V::SIZE, &pb.3)[..]
        && claims::fixed_injective(V::SIZE, pa.0, &pa.1, pa.2, &pa.3, pb.0, &pb.1, pb.2, &pb.3)
}

/// Run the formally verified binding claims on `proof`, a single-operation proof of `op` at
/// `location` from a keyless database, against `other`, an operation the adversary claims at
/// `location` with the same proof. Runs `claims::value_binding`, and `claims::commit_binding`
/// when both are commits. Returns `false` if a claim fails, which with SHA-256 would show a hash
/// collision.
pub fn check_keyless_proof<F: Family, H: Hasher, V: VariableValue>(
    location: Location<F>,
    op: &Operation<F, VariableEncoding<V>>,
    proof: &Proof<F, H::Digest>,
    other: &Operation<F, VariableEncoding<V>>,
) -> bool {
    let hasher = qmdb::hasher::<H>();
    let nodes = FamilyNodes::<F, _>::new(&hasher);
    let (a, b) = (variable_parts(op), variable_parts(other));
    let (n, i, d) = (*proof.leaves, proof.inactive_peaks, &proof.digests[..]);
    let value = claims::value_binding(
        &nodes, *location, a.0, &a.1, a.2, &a.3, n, i, d, b.0, &b.1, b.2, &b.3, n, i, d,
    );
    let commit = a.0
        || b.0
        || claims::commit_binding(
            &nodes, *location, &a.1, a.2, &a.3, n, i, d, *location, &b.1, b.2, &b.3, n, i, d,
        );
    value && commit
}

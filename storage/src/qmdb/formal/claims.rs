//! The claims about keyless operations: their encoding, and what a proof of one binds. Every
//! function here returns `true` on every input, for every implementation of its traits whose
//! functions return and every [`AssumedFamily`]; Lean proves it for each function of this module, and
//! fails if one is missing. Each claim takes one input of [`inputs`], after the Merkle hasher it runs
//! with if it verifies a proof.

#[path = "claims/attacker.rs"]
pub(crate) mod attacker;
#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::environment::harness::{FixedLen, fixed, variable, variable_op};
use crate::{
    formal_hash::{bytes_eq, same},
    merkle::{
        Family, FamilyNodes,
        formal::{
            claims::terms::is_collision,
            environment::{extract::extract_root, model::family::AssumedFamily},
        },
        range_root,
    },
    qmdb::{self, verify::ProofExt as _},
};
use alloc::vec::Vec;
use bytes::Bytes;
use commonware_cryptography::Hasher;
use terms::{fits, fixed_sizes, prefix_conflict, same_operation};

/// **Different keyless operations have different variable encodings.** (Safety.) Two different
/// keyless operations `input.a` and `input.b`, given by the encodings of their parts, have
/// different variable encodings, as production's public `Write` implementation on
/// `qmdb::keyless::Operation` writes them, unless the metadata of two commits are encodings of
/// which one is a proper prefix of the other: a value codec that is not prefix-free. Nothing is
/// assumed about the codecs of values or floors. The database's root commits to these bytes, so
/// two operations with one encoding would share every proof; `value_binding` relies on it. A
/// frame that left out the tag or the metadata's presence would break it, as an append's value
/// could then read as a commit.
/// Link to production: calls `<Operation as Write>::write`, `Location::new`.
/// Depends 51% on formal code (statement 31%, assumptions 1%, plumbing 19%) of 176 lines.
pub(crate) fn variable_injective<F: Family>(input: &inputs::VariableInjective) -> bool {
    let a = &input.a;
    let b = &input.b;
    if !fits(a) || !fits(b) {
        return true;
    }
    if same_operation(a, b) {
        return true;
    }
    if !bytes_eq(&variable::<F>(a), &variable::<F>(b)) {
        return true;
    }
    prefix_conflict(a, b)
}

/// **Different keyless operations have different fixed encodings.** (Safety.) Two different keyless
/// operations `input.a` and `input.b` whose values have `S::SIZE` bytes and whose floors have 8
/// bytes, as the fixed codecs write them, have different fixed encodings, as production's public
/// `Write` implementation on `qmdb::keyless::Operation` writes them. A fixed-size database's root
/// commits to these bytes, so two operations with one encoding would share every proof. A commit
/// without metadata is padded with zeros, so a frame without a presence marker would give it the
/// encoding of a commit with all-zero metadata.
/// Link to production: calls `<Operation as Write>::write`, `Location::new`.
/// Depends 46% on formal code (statement 25%, assumptions 1%, plumbing 20%) of 165 lines.
pub(crate) fn fixed_injective<F: Family, S: FixedLen>(input: &inputs::FixedInjective) -> bool {
    let a = &input.a;
    let b = &input.b;
    if !fits(a) || !fits(b) || !fixed_sizes(a, S::SIZE) || !fixed_sizes(b, S::SIZE) {
        return true;
    }
    if same_operation(a, b) {
        return true;
    }
    !bytes_eq(&fixed::<F, S>(a), &fixed::<F, S>(b))
}

/// **A proof under a root fixes the operation at its location.** (Safety.) Two keyless operations
/// at the same `input.location`, given by the encodings of their parts, whose single-operation
/// proofs `input.a` and `input.b` production's public `ProofExt::verify` accepts against the same
/// `input.root` under cryptographic hasher `H`, are the same operation: if a proof verifies
/// `Append(v)` at a location, the operation there is `Append(v)`. Otherwise the proofs give a hash
/// collision, or the metadata of two commits show that the value codec is not prefix-free, or `D`'s
/// `==` accepts as `input.root` two reconstructed roots whose bytes differ. Both proofs are the
/// adversary's, including the sizes they claim, and so is the root. It rules out a server
/// substituting another operation at a location, or passing one variant off as the other: binding
/// the bytes at a location is not enough, and the claim needs `variable_injective` to bind the
/// operation.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Operation as Write>::write`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `<Proof as ProofExt>::verify`, `Bagging::domain`, `Location::as_u64`, `Location::new`, `Position::new`, `qmdb::hasher`.
/// Depends 55% on formal code (statement 9%, assumptions 0%, plumbing 46%) of 1688 lines.
pub(crate) fn value_binding<F: AssumedFamily, H: Hasher>(
    input: &inputs::ValueBinding<F, H::Digest>,
) -> bool {
    let root = &input.root;
    let location = input.location;
    let oa = &input.a.operation;
    let pa = &input.a.proof;
    let ob = &input.b.operation;
    let pb = &input.b.proof;
    // Parts this long and slices of `usize::MAX` digests cannot exist.
    if !fits(oa) || !fits(ob) || pa.digests.len() == usize::MAX || pb.digests.len() == usize::MAX {
        return true;
    }
    if same_operation(oa, ob) {
        return true;
    }
    let hasher = qmdb::hasher::<H>();
    let nodes = FamilyNodes::<F, _>::new(&hasher);
    let mut ops_a = Vec::new();
    ops_a.push(variable_op::<F>(oa));
    let mut ops_b = Vec::new();
    ops_b.push(variable_op::<F>(ob));
    if !pa.verify::<H, _>(location, &ops_a[..], root)
        || !pb.verify::<H, _>(location, &ops_b[..], root)
    {
        return true;
    }
    let (va, vb) = (variable::<F>(oa), variable::<F>(ob));
    let mut ea = Vec::new();
    ea.push(va);
    let mut eb = Vec::new();
    eb.push(vb);
    let (ea, eb): (&[Bytes], &[Bytes]) = (&ea, &eb);
    let (a, b): (&[u8], &[u8]) = (&ea[0], &eb[0]);
    let (na, ia, da): (u64, usize, &[H::Digest]) =
        (pa.leaves.as_u64(), pa.inactive_peaks, &pa.digests);
    let (nb, ib, db): (u64, usize, &[H::Digest]) =
        (pb.leaves.as_u64(), pb.inactive_peaks, &pb.digests);
    let l = location.as_u64();
    let mut unused = Vec::new();
    match (
        range_root(
            &nodes,
            na,
            ia,
            l,
            ea.len() as u64,
            ea,
            da,
            false,
            &mut unused,
        ),
        range_root(
            &nodes,
            nb,
            ib,
            l,
            eb.len() as u64,
            eb,
            db,
            false,
            &mut unused,
        ),
    ) {
        (Ok(ra), Ok(rb)) => {
            // Both equal `root` under `D`'s `==`, which need not be byte equality.
            if !same(&ra, &rb) {
                return true;
            }
            if bytes_eq(a, b) {
                return prefix_conflict(oa, ob);
            }
            match extract_root(&nodes, l, a, na, ia, da, l, b, nb, ib, db) {
                None => false,
                Some(collision) => is_collision(&nodes, a, b, collision),
            }
        }
        _ => false,
    }
}

/// **Proofs of the last operation under a root agree on it.** (Safety.) Two single-operation proofs
/// `input.a` and `input.b`, each of the last operation (its location is one less than the leaf count
/// the proof claims), that production's public `ProofExt::verify` accepts against the same
/// `input.root` under cryptographic hasher `H`, are of the same operation. A database ends with a
/// commit, so they carry the same metadata and floor, and an append never passes for that commit.
/// Otherwise the proofs give a hash collision, or the metadata of two commits show that the value
/// codec is not prefix-free, or `D`'s `==` accepts as `input.root` two reconstructed roots whose
/// bytes differ. The proofs may claim different sizes, and so different locations. It rules out a
/// server showing a client two different last commits, and so two inactivity floors or metadata,
/// under one root. Binding the bytes at one location does not cover it, as the two locations differ:
/// it needs the root's commitment to the size.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Operation as Write>::write`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `<Proof as ProofExt>::verify`, `Bagging::domain`, `Location::as_u64`, `Location::new`, `Position::new`, `qmdb::hasher`.
/// Depends 56% on formal code (statement 10%, assumptions 0%, plumbing 46%) of 1700 lines.
pub(crate) fn last_operation_binding<F: AssumedFamily, H: Hasher>(
    input: &inputs::LastOperationBinding<F, H::Digest>,
) -> bool {
    let root = &input.root;
    let la = input.a.location;
    let oa = &input.a.operation;
    let pa = &input.a.proof;
    let lb = input.b.location;
    let ob = &input.b.operation;
    let pb = &input.b.proof;
    let (na, ia, da): (u64, usize, &[H::Digest]) =
        (pa.leaves.as_u64(), pa.inactive_peaks, &pa.digests);
    let (nb, ib, db): (u64, usize, &[H::Digest]) =
        (pb.leaves.as_u64(), pb.inactive_peaks, &pb.digests);
    if na == 0 || nb == 0 || la.as_u64() != na - 1 || lb.as_u64() != nb - 1 {
        return true;
    }
    if !fits(oa) || !fits(ob) || da.len() == usize::MAX || db.len() == usize::MAX {
        return true;
    }
    if same_operation(oa, ob) {
        return true;
    }
    let hasher = qmdb::hasher::<H>();
    let nodes = FamilyNodes::<F, _>::new(&hasher);
    let mut ops_a = Vec::new();
    ops_a.push(variable_op::<F>(oa));
    let mut ops_b = Vec::new();
    ops_b.push(variable_op::<F>(ob));
    if !pa.verify::<H, _>(la, &ops_a[..], root) || !pb.verify::<H, _>(lb, &ops_b[..], root) {
        return true;
    }
    let (va, vb) = (variable::<F>(oa), variable::<F>(ob));
    let mut ea = Vec::new();
    ea.push(va);
    let mut eb = Vec::new();
    eb.push(vb);
    let (ea, eb): (&[Bytes], &[Bytes]) = (&ea, &eb);
    let (a, b): (&[u8], &[u8]) = (&ea[0], &eb[0]);
    let mut unused = Vec::new();
    match (
        range_root(
            &nodes,
            na,
            ia,
            la.as_u64(),
            ea.len() as u64,
            ea,
            da,
            false,
            &mut unused,
        ),
        range_root(
            &nodes,
            nb,
            ib,
            lb.as_u64(),
            eb.len() as u64,
            eb,
            db,
            false,
            &mut unused,
        ),
    ) {
        (Ok(ra), Ok(rb)) => {
            // Both equal `root` under `D`'s `==`, which need not be byte equality.
            if !same(&ra, &rb) {
                return true;
            }
            if na == nb && ia == ib && bytes_eq(a, b) {
                return prefix_conflict(oa, ob);
            }
            match extract_root(
                &nodes,
                la.as_u64(),
                a,
                na,
                ia,
                da,
                lb.as_u64(),
                b,
                nb,
                ib,
                db,
            ) {
                None => false,
                Some(collision) => is_collision(&nodes, a, b, collision),
            }
        }
        _ => false,
    }
}

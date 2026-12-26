//! Runs the claims on production's encodings and on real proofs of one-operation databases.

use super::{
    claims::{
        self, attacker,
        inputs::{self, Operation},
        terms::{prefix_conflict, same_operation},
    },
    environment::harness::{variable, variable_op},
};
use crate::{
    merkle::{Location, Proof, mem::Mem, mmr},
    qmdb::{self, verify::ProofExt as _},
};
use alloc::vec::Vec;
use commonware_cryptography::{Sha256, sha256::Digest};

/// Appends and commits with one-byte, equal or missing metadata, so none has metadata that is a
/// proper prefix of another's.
fn operations() -> Vec<Operation> {
    let mut operations = Vec::new();
    for byte in 0..2 {
        operations.push(Operation::Append(vec![byte]));
        for floor in 0..3 {
            operations.push(Operation::Commit(Some(vec![byte]), floor));
        }
    }
    for floor in 0..3 {
        operations.push(Operation::Commit(None, floor));
    }
    operations
}

/// The exception of the claims is a proper prefix: commits that differ only in their floor, which
/// have equal metadata, are not excused.
#[test]
fn only_a_proper_prefix_conflicts() {
    let commit = |metadata: &[u8], floor| Operation::Commit(Some(metadata.to_vec()), floor);
    assert!(prefix_conflict(&commit(&[1], 0), &commit(&[1, 2], 1)));
    assert!(prefix_conflict(&commit(&[1, 2], 0), &commit(&[1], 0)));
    assert!(!prefix_conflict(&commit(&[1], 0), &commit(&[1], 1)));
    assert!(!prefix_conflict(&commit(&[], 0), &commit(&[], 1)));
    assert!(!prefix_conflict(&commit(&[1], 0), &commit(&[2, 1], 0)));
}

/// The claims hold on every pair of operations, with the proof of the first as the proof of both,
/// and production accepts that proof for the second only if the operations are the same.
#[test]
fn claims_hold_on_one_operation_databases() {
    let hasher = qmdb::hasher::<Sha256>();
    let location = Location::<mmr::Family>::new(0);
    let count = operations().len();
    for i in 0..count {
        let a = || operations().swap_remove(i);
        let mut mem = Mem::<mmr::Family, Digest>::new();
        let batch = mem
            .new_batch()
            .add(&hasher, &variable::<mmr::Family>(&a()))
            .merkleize(&mem, &hasher);
        mem.apply_batch(&batch).unwrap();
        let root = mem.root(&hasher, 0).unwrap();
        let proof = || Proof::<mmr::Family, Digest> {
            leaves: Location::new(1),
            inactive_peaks: 0,
            digests: Vec::new(),
        };
        for j in 0..count {
            let b = || operations().swap_remove(j);
            assert_eq!(
                proof().verify::<Sha256, _>(location, &[variable_op::<mmr::Family>(&b())], &root),
                same_operation(&a(), &b())
            );
            assert!(claims::variable_injective::<mmr::Family>(
                &inputs::VariableInjective { a: a(), b: b() }
            ));
            let single = |operation| attacker::OperationProof {
                operation,
                proof: proof(),
            };
            assert!(claims::value_binding::<mmr::Family, Sha256>(
                &inputs::ValueBinding {
                    root,
                    location,
                    a: single(a()),
                    b: single(b()),
                }
            ));
            let last = |operation| attacker::LocatedProof {
                location,
                operation,
                proof: proof(),
            };
            assert!(claims::last_operation_binding::<mmr::Family, Sha256>(
                &inputs::LastOperationBinding {
                    root,
                    a: last(a()),
                    b: last(b()),
                }
            ));
        }
    }
}

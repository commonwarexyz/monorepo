//! Runs the claims of `super` on production's keyless operations, for the fuzz targets. `Claim`
//! and `check` run any claim on production's nodes; `variable_parts` and `fixed_parts` convert
//! production's operations into the claims' inputs, and `keyless_proof_claims` builds the binding
//! claims of a proof; `encodes_variable` and `encodes_fixed` check that production writes the
//! bytes the claims render. This glue is not extracted or proved.

use super::{
    claims::{self, attacker, inputs},
    environment::harness::{FixedLen, fixed, variable},
};
use crate::{
    merkle::{Family, Location, Proof, formal::AssumedFamily},
    qmdb::{
        keyless::Operation,
        value::{FixedEncoding, FixedValue, VariableEncoding, VariableValue},
    },
};
use alloc::{vec, vec::Vec};
use commonware_codec::Encode as _;
use commonware_cryptography::Hasher;

struct Fixed8;

impl FixedLen for Fixed8 {
    const SIZE: usize = 8;
}

/// A claim of `super::claims` with its input, for the family `F` and digests `D`.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(
        bound = "F: Family, D: commonware_cryptography::Digest + for<'b> arbitrary::Arbitrary<'b>"
    )
)]
pub enum Claim<F: Family, D: commonware_cryptography::Digest> {
    /// `claims::variable_injective`.
    VariableInjective(inputs::VariableInjective),
    /// `claims::fixed_injective`.
    FixedInjective(inputs::FixedInjective),
    /// `claims::value_binding`.
    ValueBinding(inputs::ValueBinding<F, D>),
    /// `claims::last_operation_binding`.
    LastOperationBinding(inputs::LastOperationBinding<F, D>),
}

/// Whether `claim` holds, the binding claims on production's nodes of family `F` under the
/// database hasher of `H`. Lean proves every claim true: with SHA-256, a binding claim that fails
/// would show a hash collision.
pub fn check<F: AssumedFamily, H: Hasher>(claim: &Claim<F, H::Digest>) -> bool {
    match claim {
        Claim::VariableInjective(input) => claims::variable_injective::<F>(input),
        Claim::FixedInjective(input) => claims::fixed_injective::<F, Fixed8>(input),
        Claim::ValueBinding(input) => claims::value_binding::<F, H>(input),
        Claim::LastOperationBinding(input) => claims::last_operation_binding::<F, H>(input),
    }
}

/// `op` by the variable encodings of its parts.
fn variable_parts<F: Family, V: VariableValue>(
    op: &Operation<F, VariableEncoding<V>>,
) -> inputs::Operation {
    match op {
        Operation::Append(value) => inputs::Operation::Append(value.encode().to_vec()),
        Operation::Commit(metadata, floor) => inputs::Operation::Commit(
            metadata.as_ref().map(|m| m.encode().to_vec()),
            floor.as_u64(),
        ),
    }
}

/// `op` by the fixed encodings of its parts.
fn fixed_parts<F: Family, V: FixedValue>(op: &Operation<F, FixedEncoding<V>>) -> inputs::Operation {
    match op {
        Operation::Append(value) => inputs::Operation::Append(value.encode().to_vec()),
        Operation::Commit(metadata, floor) => inputs::Operation::Commit(
            metadata.as_ref().map(|m| m.encode().to_vec()),
            floor.as_u64(),
        ),
    }
}

/// Whether production writes `op` as `variable` renders its parts.
pub fn encodes_variable<F: Family, V: VariableValue>(
    op: &Operation<F, VariableEncoding<V>>,
) -> bool {
    op.encode()[..] == variable::<F>(&variable_parts(op))[..]
}

/// Whether production writes `op` as `fixed` renders its parts.
pub fn encodes_fixed<F: Family, V: FixedValue>(op: &Operation<F, FixedEncoding<V>>) -> bool {
    struct Size<V: FixedValue>(core::marker::PhantomData<V>);
    impl<V: FixedValue> FixedLen for Size<V> {
        const SIZE: usize = V::SIZE;
    }
    op.encode()[..] == fixed::<F, Size<V>>(&fixed_parts(op))[..]
}

/// The binding claims on `proof`, a single-operation proof of `op` at `location` from a keyless
/// database with root `root`, against `other`, an operation the adversary claims at `location`
/// with the same proof: `claims::value_binding` and `claims::last_operation_binding`.
pub fn keyless_proof_claims<F: Family, D: commonware_cryptography::Digest, V: VariableValue>(
    root: &D,
    location: Location<F>,
    op: &Operation<F, VariableEncoding<V>>,
    proof: &Proof<F, D>,
    other: &Operation<F, VariableEncoding<V>>,
) -> Vec<Claim<F, D>> {
    let last = |op| attacker::LocatedProof {
        location,
        operation: variable_parts(op),
        proof: proof.clone(),
    };
    let mut claims = vec![Claim::ValueBinding(inputs::ValueBinding {
        root: *root,
        location,
        a: attacker::OperationProof {
            operation: variable_parts(op),
            proof: proof.clone(),
        },
        b: attacker::OperationProof {
            operation: variable_parts(other),
            proof: proof.clone(),
        },
    })];
    claims.push(Claim::LastOperationBinding(inputs::LastOperationBinding {
        root: *root,
        a: last(op),
        b: last(other),
    }));
    claims
}

/// The claim that `a` and `b` have different variable encodings, `claims::variable_injective`.
pub fn variable_injective_claim<F: Family, V: VariableValue, D: commonware_cryptography::Digest>(
    a: &Operation<F, VariableEncoding<V>>,
    b: &Operation<F, VariableEncoding<V>>,
) -> Claim<F, D> {
    Claim::VariableInjective(inputs::VariableInjective {
        a: variable_parts(a),
        b: variable_parts(b),
    })
}

/// The claim that `a` and `b` have different fixed encodings, `claims::fixed_injective`.
pub fn fixed_injective_claim<F: Family, V: FixedValue, D: commonware_cryptography::Digest>(
    a: &Operation<F, FixedEncoding<V>>,
    b: &Operation<F, FixedEncoding<V>>,
) -> Claim<F, D> {
    Claim::FixedInjective(inputs::FixedInjective {
        a: fixed_parts(a),
        b: fixed_parts(b),
    })
}

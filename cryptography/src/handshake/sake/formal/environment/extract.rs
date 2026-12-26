//! The searches that find the collisions the claims report. They need no review: a claim returns
//! `true` on a collision only if `is_collision` accepts what they find.

use super::model::symbolic::Term;
use crate::formal_hash::Collision;

/// What `signature` signs, beside `transcript`, if `signature` is a signature.
pub(crate) fn signed_against(signature: &Term, transcript: Term) -> Option<Collision<Term>> {
    match signature {
        Term::Signature(_, message) => Some(Collision {
            a: (**message).clone(),
            b: transcript,
        }),
        _ => None,
    }
}

/// What two signatures sign, if both are signatures.
pub(crate) fn signed_both(a: &Term, b: &Term) -> Option<Collision<Term>> {
    match (a, b) {
        (Term::Signature(_, x), Term::Signature(_, y)) => Some(Collision {
            a: (**x).clone(),
            b: (**y).clone(),
        }),
        _ => None,
    }
}

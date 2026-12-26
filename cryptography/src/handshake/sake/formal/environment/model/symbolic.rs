//! The terms that stand for the values of a handshake. These are the cryptographic assumptions:
//! a term records how a value was computed, and two terms are equal when they were computed the
//! same way, so every function on terms is free. A transcript fixes every packet committed to it,
//! a signature verifies only for the key and message it was made with, and a code is computed only
//! from its transcript and label. The claims about single steps do not compare transcripts and
//! codes as terms but by their digests under any hash, in [`super::instance::Hashed`], so for
//! them a transcript need not be fixed by its digest.
//!
//! Public values are numbered rather than spelled out: a namespace is `Name(n)`, and a label of a
//! confirmation is its last byte. Production's two labels end in different bytes. Were two labels
//! to share a term, the attacker could only gain from it, so the claims would still hold for
//! production.
//!
//! Diffie-Hellman secrets are fresh values. `Shared` lists the smaller of the two secrets first,
//! so the secret of `a` with the public key of `b` equals that of `b` with the public key of `a`.
//! A shared secret with a value that is not an ephemeral public key is `Exchange`, which only the
//! owner of the secret computes.
//!
//! An ephemeral public key is the bytes on the wire, and X25519 reads many byte strings as one
//! point: it ignores the top bit, reduces a coordinate modulo the field's prime, and multiplies by
//! a clamped scalar, a multiple of the cofactor 8, so a point and that point plus one of small
//! order give the same secret. Two keys are equivalent when [`class`] gives them one class:
//! `Ephemeral(n, raw)` is the key of fresh value `n` in the encoding `raw`, honest keys use
//! encoding 0, and every encoding of `n` is equivalent to every other; `LowOrder(raw)` is a point
//! of small order, all of which are equivalent. [`shared`] reads its peer only through its class,
//! so the secret depends only on the class, while a transcript commits the key itself, its raw
//! bytes. A secret with a point of small order is not contributory: [`shared`] gives none, as
//! production's `SecretKey::exchange` does.

// Explicit matches translate directly to the Aeneas models.
#![allow(clippy::match_like_matches_macro, clippy::len_zero)]

/// A value of the handshake, by how it was computed.
#[derive(Clone, PartialEq)]
#[cfg_attr(test, derive(Debug))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) enum Term {
    /// An application namespace.
    Name(u64),
    /// The protocol version: `true` for V1, which commits the dialer's identity before it signs.
    Version(bool),
    /// The label of a confirmation, by its last byte.
    Label(u8),
    /// A timestamp in milliseconds.
    Time(u64),
    /// The fresh value that a run drew `n`-th.
    Fresh(usize),
    /// The identity signing key of a participant.
    Key(u64),
    /// The public identity of a signing key.
    Identity(Box<Self>),
    /// A signature of a message under a signing key. It reveals the message.
    Signature(Box<Self>, Box<Self>),
    /// The ephemeral public key of fresh value `n`, in the encoding `raw`: honest keys use 0.
    Ephemeral(usize, u64),
    /// A point of small order, in the encoding `raw`.
    LowOrder(u64),
    /// The secret that two fresh values share, the smaller first.
    Shared(usize, usize),
    /// The secret of fresh value `n` with a public value that is not an ephemeral key.
    Exchange(usize, Box<Self>),
    /// A transcript extended with one packet.
    Commit(Box<Self>, Box<Self>),
    /// The code of a label under a transcript.
    Code(Box<Self>, Box<Self>),
}

/// Append `packet` to `transcript`.
pub(crate) fn commit(transcript: &mut Term, packet: Term) {
    let prev = core::mem::replace(transcript, Term::Time(0));
    *transcript = Term::Commit(Box::new(prev), Box::new(packet));
}

/// The class of `key`: its point after X25519 clears the cofactor, as the key in encoding 0.
pub(crate) fn class(key: &Term) -> Term {
    match key {
        Term::Ephemeral(n, _) => Term::Ephemeral(*n, 0),
        Term::LowOrder(_) => Term::LowOrder(0),
        _ => key.clone(),
    }
}

/// The secret that fresh value `secret` shares with the public value `peer`, which depends only on
/// the class of `peer`, or none if `peer` has small order, so that the exchange is not
/// contributory.
pub(crate) fn shared(secret: usize, peer: &Term) -> Option<Term> {
    match class(peer) {
        Term::LowOrder(_) => None,
        Term::Ephemeral(other, _) => {
            if secret <= other {
                Some(Term::Shared(secret, other))
            } else {
                Some(Term::Shared(other, secret))
            }
        }
        point => Some(Term::Exchange(secret, Box::new(point))),
    }
}

/// The transcript that both peers start from: the application namespace, then the version.
pub(crate) fn start(namespace: u64, early: bool) -> Term {
    Term::Commit(
        Box::new(Term::Name(namespace)),
        Box::new(Term::Version(early)),
    )
}

/// The term of a label: its last byte, or 0 if it is empty.
pub(crate) const fn label(label: &[u8]) -> Term {
    if label.len() == 0 {
        Term::Label(0)
    } else {
        Term::Label(label[label.len() - 1])
    }
}

/// The public identity of a participant.
pub(crate) fn identity(participant: u64) -> Term {
    Term::Identity(Box::new(Term::Key(participant)))
}

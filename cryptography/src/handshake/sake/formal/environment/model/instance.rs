//! The symbolic instances of the traits of `rules.rs`: transcripts, keys, signatures and fresh values
//! as [`Term`]s. The claims run the steps of `rules.rs` on these instances.
//!
//! [`Native`] compares terms as terms. [`Hashed`] and [`Keyed`] replace its confirmations and its
//! peer identity: they compare transcripts and confirmations only by the bytes of their digests
//! under a hash, which may be any function.
//!
//! Production commits every packet to a BLAKE3 transcript, signs the transcript's digest and sends
//! confirmations as digests. A symbolic term records how a value was computed, so the claims about
//! single steps would otherwise assume that two transcripts with equal digests are the same
//! transcript: that the hash has no collisions. [`Hashed`] assumes nothing about the hash. A
//! transcript is still the term of what was committed to it, but a signature verifies when the
//! digest of what it signs has the bytes of the digest of the transcript it is checked against, a
//! confirmation is the digest of a code, and two confirmations are the same when their digests
//! have the same bytes. A claim stated over it holds for every [`Hash`] whose functions return,
//! or exhibits a collision: two different terms whose digests have the same bytes.

// Explicit matches keep the code in the subset Aeneas translates.
#![allow(clippy::match_like_matches_macro)]

use super::{
    super::rules::{Confirm, Exchange, Fresh, Identity, Peer, Terms},
    symbolic::{self, Term},
};
use crate::formal_hash::{Hash, same};

/// Transcripts, ephemeral keys and confirmations as terms.
pub(crate) struct Native;

impl Terms for Native {
    type Transcript = Term;
    type Ephemeral = Term;

    fn time(&self, transcript: &mut Term, time_ms: u64) {
        symbolic::commit(transcript, Term::Time(time_ms));
    }

    fn ephemeral(&self, transcript: &mut Term, key: &Term) {
        symbolic::commit(transcript, key.clone());
    }
}

impl Exchange<Term, Term> for Native {
    type Secret = usize;

    fn public(&self, secret: &usize) -> Term {
        Term::Ephemeral(*secret, 0)
    }

    fn exchange(&self, transcript: &mut Term, secret: usize, peer: &Term) -> bool {
        match symbolic::shared(secret, peer) {
            Some(shared) => {
                symbolic::commit(transcript, shared);
                true
            }
            None => false,
        }
    }
}

impl Confirm<Term> for Native {
    type Confirmation = Term;

    fn confirmation(&self, transcript: &Term, label: &'static [u8]) -> Term {
        Term::Code(
            Box::new(transcript.clone()),
            Box::new(symbolic::label(label)),
        )
    }

    fn same(&self, a: &Term, b: &Term) -> bool {
        *a == *b
    }
}

/// A participant, which commits its identity and signs with its identity key.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Signer(pub(crate) u64);

impl Identity<Term> for Signer {
    type Signature = Term;

    fn commit(&self, transcript: &mut Term) {
        symbolic::commit(transcript, symbolic::identity(self.0));
    }

    fn sign(&self, transcript: &Term) -> Term {
        Term::Signature(Box::new(Term::Key(self.0)), Box::new(transcript.clone()))
    }
}

/// The identity of a peer is a term: honest identities are `Identity(Key(p))`.
impl Peer<Self> for Term {
    type Signature = Self;

    fn commit(&self, transcript: &mut Self) {
        symbolic::commit(transcript, self.clone());
    }

    fn verify(&self, transcript: &Self, signature: &Self) -> bool {
        match (self, signature) {
            (Self::Identity(public), Self::Signature(key, message)) => {
                **public == **key && **message == *transcript
            }
            _ => false,
        }
    }
}

/// The fresh value that a step draws, numbered by the run.
pub(crate) struct Draw(pub(crate) usize);

impl Fresh<usize> for Draw {
    fn draw(self) -> usize {
        self.0
    }
}

/// Confirmations as digests under `hash` of the codes of [`Native`].
pub(crate) struct Hashed<'a, H> {
    /// The hash.
    pub(crate) hash: &'a H,
}

impl<H: Hash<Term>> Confirm<Term> for Hashed<'_, H>
where
    H::Digest: AsRef<[u8]>,
{
    type Confirmation = H::Digest;

    fn confirmation(&self, transcript: &Term, label: &'static [u8]) -> H::Digest {
        self.hash.hash(&Native.confirmation(transcript, label))
    }

    fn same(&self, a: &H::Digest, b: &H::Digest) -> bool {
        same(a, b)
    }
}

/// The identity of a peer, whose signatures verify by the digest of what they sign.
pub(crate) struct Keyed<'a, H> {
    /// The hash.
    pub(crate) hash: &'a H,
    /// The identity: honest identities are `Identity(Key(p))`.
    pub(crate) identity: Term,
}

impl<H: Hash<Term>> Peer<Term> for Keyed<'_, H>
where
    H::Digest: AsRef<[u8]>,
{
    type Signature = Term;

    fn commit(&self, transcript: &mut Term) {
        symbolic::commit(transcript, self.identity.clone());
    }

    fn verify(&self, transcript: &Term, signature: &Term) -> bool {
        match (&self.identity, signature) {
            (Term::Identity(public), Term::Signature(key, message)) => {
                **public == **key && same(&self.hash.hash(message), &self.hash.hash(transcript))
            }
            _ => false,
        }
    }
}

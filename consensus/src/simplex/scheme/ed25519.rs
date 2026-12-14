//! Ed25519 implementation of the [`Scheme`] trait for `simplex`.
//!
//! [`Scheme`] is **attributable**: individual signatures can be safely
//! presented to some third party as evidence of either liveness or of committing a fault.
//! Certificates contain signer indices alongside individual signatures, enabling secure
//! per-validator activity tracking and fault detection.
//!
//! Ed25519 benefits from batch verification, so the batcher defers vote verification to check
//! signatures in batches.

use crate::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography::impl_certificate_ed25519;
use commonware_utils::N3f1;

impl_certificate_ed25519!(Subject<'a, D>, Namespace, N3f1);

/// Builds an Ed25519 test fixture together with a non-signing member scheme for participant 0
/// over the same roster.
#[cfg(test)]
pub(crate) fn fixture_with_member<R: rand_core::CryptoRng>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
) -> (
    commonware_cryptography::certificate::mocks::Fixture<
        Scheme<commonware_cryptography::ed25519::PublicKey>,
    >,
    Scheme<commonware_cryptography::ed25519::PublicKey>,
) {
    let member = core::cell::RefCell::new(None);
    let fixture = commonware_cryptography::certificate::individual::mocks::fixture::<
        _,
        commonware_cryptography::ed25519::PrivateKey,
        _,
    >(
        rng,
        namespace,
        n,
        Scheme::signer,
        |namespace, participants| {
            let first = participants
                .keys()
                .get(0)
                .expect("fixture requires at least one participant")
                .clone();
            *member.borrow_mut() = Scheme::member(namespace, participants.clone(), &first);
            Scheme::verifier(namespace, participants)
        },
    );
    (
        fixture,
        member
            .into_inner()
            .expect("first participant must be a member"),
    )
}

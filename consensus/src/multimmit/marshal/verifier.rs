//! An [`LqcVerifier`] backed by the epoch's committee [`Scheme`].

use super::types::LqcVerifier;
use crate::multimmit::{
    scheme::{Generic, Scheme},
    types::{Artifact, Lqc},
};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_runtime::Supervisor;
use rand_core::CryptoRng;
use std::{future::Future, sync::Arc};

/// A committee's reason not to accept an L-QC.
#[derive(Debug, thiserror::Error)]
pub enum InvalidLqc {
    /// The L-QC fails verification.
    #[error("committee rejected the L-QC")]
    Rejected,
    /// This node lacks public material to check the L-QC, such as a signing forest.
    #[error("missing evidence to check the L-QC")]
    Unresolved,
}

/// Verifies each L-QC against a committee [`Scheme`] through `strategy`.
///
/// Each call submits the check to `strategy` as one spawned job before the returned future is
/// polled. The strategy runs it inline in the call or hands it to a worker while the marshal actor
/// awaits it, whichever it measures cheaper. A sequential strategy always runs it inline.
/// `context` seeds each verification's batch randomness.
pub struct SchemeVerifier<E, S: Scheme, T> {
    context: E,
    scheme: Arc<Generic<S>>,
    strategy: T,
}

impl<E, S: Scheme, T> SchemeVerifier<E, S, T> {
    /// Creates a verifier for `scheme`'s committee.
    pub fn new(context: E, scheme: Generic<S>, strategy: T) -> Self {
        Self {
            context,
            scheme: Arc::new(scheme),
            strategy,
        }
    }
}

impl<E, S, T> Clone for SchemeVerifier<E, S, T>
where
    E: Supervisor,
    S: Scheme,
    T: Clone,
{
    fn clone(&self) -> Self {
        Self {
            context: self.context.child("lqc_verifier"),
            scheme: Arc::clone(&self.scheme),
            strategy: self.strategy.clone(),
        }
    }
}

impl<E, H, S, T> LqcVerifier<H, S> for SchemeVerifier<E, S, T>
where
    E: CryptoRng + Supervisor,
    H: Hasher,
    S: Scheme,
    T: Strategy,
{
    type Error = InvalidLqc;

    fn verify(
        &mut self,
        proof: &Lqc<S, H::Digest>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let scheme = Arc::clone(&self.scheme);
        let strategy = self.strategy.clone();
        let mut rng = self.context.child("verify");
        let proof = proof.clone();
        let verified = self.strategy.spawn(1, move |_| {
            if scheme
                .verify_standalone_lqc::<H>(&mut rng, &proof, &strategy)
                .is_some()
            {
                return Ok(());
            }
            Err(if S::lacks_evidence::<H>(&scheme, &Artifact::Lqc(proof)) {
                InvalidLqc::Unresolved
            } else {
                InvalidLqc::Rejected
            })
        });
        async move { verified.await }
    }

    fn unresolved(error: &InvalidLqc) -> bool {
        matches!(error, InvalidLqc::Unresolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::mocks::{Committee, FnDsa},
        types::View,
    };
    use commonware_cryptography::Sha256;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn scheme_verifier_accepts_committee_lqcs_and_rejects_others() {
        deterministic::Runner::default().start(|context| async move {
            let committee = Committee::<FnDsa>::builder(91, 6).build();
            let other = Committee::<FnDsa>::builder(92, 6).build();
            let mut verifier = SchemeVerifier::new(
                context.child("verifier"),
                committee.verifier.clone(),
                Sequential,
            );

            assert!(
                LqcVerifier::<Sha256, FnDsa>::verify(&mut verifier, &committee.lqc(View::new(3)))
                    .await
                    .is_ok()
            );
            let mut clone = verifier.clone();
            assert!(matches!(
                LqcVerifier::<Sha256, FnDsa>::verify(&mut clone, &other.lqc(View::new(3))).await,
                Err(InvalidLqc::Rejected)
            ));
        });
    }
}

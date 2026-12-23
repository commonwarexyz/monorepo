//! CPU-bound jobs that the actors run through a [Strategy].

use crate::simplex::{scheme::CertificateVerifier, types::Certificate};
use commonware_cryptography::Digest;
use commonware_parallel::Strategy;
use rand::rngs::StdRng;
use rand_core::{CryptoRng, SeedableRng};
use std::{future::Future, sync::Arc};
use tracing::{Instrument as _, Span};

/// Runs a CPU-bound job through [Strategy::try_spawn], entering `span` on the worker thread and
/// instrumenting the returned future so the offloaded work stays attributed to the caller's trace.
pub(super) fn try_offload<P, F, T, E>(
    len: usize,
    span: Span,
    strategy: &P,
    job: F,
) -> impl Future<Output = Result<T, E>> + Send
where
    P: Strategy,
    F: FnOnce(P) -> Result<T, E> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    let worker_span = span.clone();
    strategy
        .try_spawn(len, move |strategy| worker_span.in_scope(|| job(strategy)))
        .instrument(span)
}

/// Verifies a certificate from a peer as a job on `strategy`, returning it if it is valid.
///
/// A scheme may check a quorum of signatures one at a time. The job keeps that off the async task.
pub(super) fn verify_certificate<R, S, D, P>(
    rng: &mut R,
    span: Span,
    scheme: &Arc<S>,
    certificate: Certificate<S, D>,
    strategy: &P,
) -> impl Future<Output = Option<Certificate<S, D>>> + Send
where
    R: CryptoRng,
    S: CertificateVerifier<D>,
    D: Digest,
    P: Strategy,
{
    let scheme = Arc::clone(scheme);
    let mut rng = StdRng::from_rng(rng);
    let job = try_offload(1, span, strategy, move |strategy| {
        if certificate.verify(&mut rng, scheme.as_ref(), &strategy) {
            Ok(certificate)
        } else {
            Err(())
        }
    });
    async move { job.await.ok() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            marshal::mocks::strategy::GatedStrategy,
            scheme::ml_dsa,
            types::{Nullification, Nullify},
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{certificate::mocks::Fixture, sha256::Digest as Sha256Digest};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::non_empty;

    /// Certificates are checked in a job, and an invalid one reports a failure.
    #[test]
    fn certificates_are_verified_in_a_job() {
        deterministic::Runner::default().start(|mut context| async move {
            let Fixture { schemes, .. } = ml_dsa::fixture::<
                commonware_cryptography_ml_dsa::MlDsa65,
                _,
            >(&mut context, b"offload", 4);
            let strategy = GatedStrategy::new(context.child("strategy"));
            let scheme = Arc::new(schemes[0].clone());
            let round = |view| Round::new(Epoch::zero(), View::new(view));
            let votes: Vec<_> = schemes
                .iter()
                .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round(1)).unwrap())
                .collect();
            let valid =
                Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
                    .unwrap();

            // The signatures cover another view.
            let mut invalid = valid.clone();
            invalid.round = round(2);

            for (nullification, failures) in [(valid, 0), (invalid, 1)] {
                let certificate = Certificate::<_, Sha256Digest>::Nullification(nullification);
                let gate = strategy.arm();
                let verified =
                    verify_certificate(&mut context, Span::none(), &scheme, certificate, &strategy);
                gate.started.await.expect("verification must be a job");
                gate.release.send(()).unwrap();
                assert_eq!(verified.await.is_some(), failures == 0);
                assert_eq!(strategy.failures(), failures);
            }
        });
    }
}

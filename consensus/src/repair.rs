//! Resolve dependencies of matched consensus responses before signature verification.

use bytes::Bytes;
use commonware_cryptography::certificate::Verifier;
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_resolver::{Consumer, Delivery, Outcome, p2p};
use commonware_runtime::{Clock, Handle, Metrics, Spawner};
use commonware_utils::{Array, channel::oneshot};
use rand_core::Rng;

// Simplex shares the resolver setup across stability levels. Only the
// ALPHA refresh service can produce a dependency check.
#[cfg(commonware_stability_BETA)]
type RepairCheck = std::convert::Infallible;

commonware_macros::stability_scope!(ALPHA {
    use futures::future::BoxFuture;

    /// The result of checking dependencies of a matched response.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RepairStatus {
        /// The consumer can verify the response with local material.
        Ready,
        /// A dependency is provably invalid. Forward for the consumer's verdict.
        Invalid,
        /// Verification still needs material. Retry without penalizing the supplier.
        Unavailable,
    }

    /// Work required before a matched response can be delivered.
    pub enum RepairCheck {
        /// The response is already provably malformed. Let the consumer attribute it.
        Invalid,
        /// A bounded, cancellation-safe check for missing verification material.
        Pending(BoxFuture<'static, RepairStatus>),
    }
});

/// Inspects a matched resolver response for missing verification material.
///
/// Receives the authenticated supplier, requested key and untrusted response.
/// Return `None` for a warm response or an unrelated key. A proven mismatch
/// takes precedence over missing material in a composite response.
pub type Preflight<N, K> = Box<dyn Fn(&N, &K, &Bytes) -> Option<RepairCheck> + Send + Sync>;

/// A byte consumer that accepts the resolver's original verdict sender.
///
/// Sending or dropping the verdict must be visible to the resolver immediately,
/// even if it handles a refetch or cancellation before the next task runs.
pub trait Repairable: Consumer<Value = Bytes> {
    /// Submit the response for validation and pass `verdict` to the decision maker.
    fn deliver_to(
        &mut self,
        delivery: Delivery<Self::Key, Self::Subscriber>,
        value: Bytes,
        verdict: oneshot::Sender<Self::Outcome>,
    );
}

commonware_macros::stability_scope!(ALPHA {
    use commonware_macros::select;
    use commonware_utils::channel::fallible::OneshotExt as _;
    use std::{future::pending, sync::Arc, time::Duration};

    /// A resolver consumer that fetches missing manifests from the peer that
    /// supplied a proof. The inner consumer still owns the validity decision.
    ///
    /// Pass this as the consumer to [p2p::Engine::new_with_source]. Keep the
    /// original producer, which serves ordinary response bytes.
    pub struct Repair<E, N, C: Repairable> {
        inner: C,
        shared: Arc<(E, Preflight<N, C::Key>)>,
        timeout: Option<Duration>,
    }

    impl<E, N, C: Repairable> Clone for Repair<E, N, C> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                shared: self.shared.clone(),
                timeout: self.timeout,
            }
        }
    }

    impl<E, N, C: Repairable> Repair<E, N, C> {
        /// Wraps a consumer. Warm responses go directly to the consumer.
        pub fn new(context: E, inner: C, check: Preflight<N, C::Key>) -> Self {
            Self {
                inner,
                shared: Arc::new((context, check)),
                timeout: None,
            }
        }

        /// Bounds how long one supplier's manifest repair can hold an in-flight
        /// resolver key before returning [`Outcome::Unresolved`] so another peer
        /// can be tried.
        pub const fn with_timeout(mut self, timeout: Duration) -> Self {
            self.timeout = Some(timeout);
            self
        }
    }

    impl<E, N, C> Consumer for Repair<E, N, C>
    where
        E: Clock + Spawner,
        N: Array,
        C: Repairable<Outcome = Outcome>,
    {
        type Key = C::Key;
        type Subscriber = C::Subscriber;
        type Value = (N, Bytes);
        type Outcome = Outcome;

        fn deliver(
            &mut self,
            delivery: Delivery<Self::Key, Self::Subscriber>,
            (peer, bytes): Self::Value,
        ) -> oneshot::Receiver<Outcome> {
            let (context, check) = self.shared.as_ref();
            let Some(RepairCheck::Pending(ready)) = check(&peer, &delivery.key, &bytes) else {
                return self.inner.deliver(delivery, bytes);
            };
            let mut inner = self.inner.clone();
            let (mut reply, result) = oneshot::channel();
            let timeout = self.timeout;
            context.child("repair").spawn(move |context| async move {
                let timed_out = async {
                    match timeout {
                        Some(limit) => context.sleep(limit).await,
                        None => pending().await,
                    }
                };
                select! {
                    _ = reply.closed() => return,
                    _ = timed_out => {
                        reply.send_lossy(Outcome::Unresolved);
                        return;
                    },
                    repaired = ready => {
                        if repaired == RepairStatus::Unavailable {
                            reply.send_lossy(Outcome::Unresolved);
                            return;
                        }
                    },
                }
                inner.deliver_to(delivery, bytes, reply);
            });
            result
        }
    }
});

/// Returns the verdict on a response if its certificate fails verification.
///
/// Without the material to check it, the supplier may be honest. The resolver
/// then asks again instead of blocking the peer. Decide before verifying, since
/// the material can arrive during the attempt.
#[cfg_attr(commonware_stability_BETA, expect(unused_variables))]
pub(crate) fn refusal<S: Verifier>(scheme: &S, certificate: &S::Certificate) -> Outcome {
    #[cfg(not(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    )))]
    if scheme.lacks_evidence(certificate) {
        return Outcome::Unresolved;
    }
    Outcome::Invalid
}

/// Select the ordinary byte consumer unless the caller supplied a repair check.
pub(crate) fn start<E, N, D, B, C, P>(
    context: E,
    config: p2p::Config<N, D, B, C::Key, C, P>,
    network: (impl Sender<Name = N>, impl Receiver<Name = N>),
    check: Option<Preflight<N, C::Key>>,
) -> (Handle<()>, p2p::Mailbox<C::Key, N, C::Subscriber>)
where
    E: Clock + Spawner + Rng + Metrics,
    N: Array,
    D: Provider<Name = N>,
    B: Blocker<Name = N>,
    C: Repairable<Outcome = Outcome>,
    C::Subscriber: Ord,
    P: p2p::Producer<Key = C::Key>,
{
    #[cfg(not(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    )))]
    if let Some(check) = check {
        let consumer = Repair::new(context.child("manifests"), config.consumer, check)
            .with_timeout(config.fetch_timeout.get());
        let (engine, mailbox) = p2p::Engine::new_with_source(
            context,
            p2p::Config {
                consumer,
                producer: config.producer,
                peer_provider: config.peer_provider,
                blocker: config.blocker,
                mailbox_size: config.mailbox_size,
                me: config.me,
                fetch_timeout: config.fetch_timeout,
                fetch_retry_delay: config.fetch_retry_delay,
                priority_requests: config.priority_requests,
                priority_responses: config.priority_responses,
            },
        );
        return (engine.start(network), mailbox);
    }
    debug_assert!(check.is_none());
    let (engine, mailbox) = p2p::Engine::new(context, config);
    (engine.start(network), mailbox)
}

//! Delivery timing of a byzantine leader's blocks at one honest replica's block cache.
//!
//! The byzantine leader of the block-dissemination target may send its own blocks on
//! the block channel at any instant before GST. Some instants are unreachable through
//! the simulated network: the marshal actor looks up one block several times in a row
//! at a single simulated instant, and a message arriving over a link lands before or
//! after all of those lookups. [PressureBuffer] places the leader's messages between
//! two such lookups instead: at the second lookup of the planned block it delivers the
//! block, as a message from the leader, to the replica's own block channel through
//! [PressureReceiver], answers the lookup from the real buffered engine, then delivers
//! further blocks from the leader. The real engine decides what it caches and evicts.
//!
//! Without a plan both adapters pass every call through unchanged.

use super::twins::{B, PublicKeyOf};
use commonware_broadcast::buffered;
use commonware_consensus::{
    simplex::marshal::{core::Buffer, standard::Standard},
    types::Round,
};
use commonware_consensus_fuzz_core::simplex::Simplex;
use commonware_cryptography::{Digested, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_p2p::{Receiver, Recipients};
use commonware_runtime::IoBuf;
use commonware_utils::{
    channel::{mpsc, oneshot},
    sync::Mutex,
};
use std::{num::NonZeroUsize, sync::Arc};

/// The lookup of the planned block, counted from 1 per replica, at which
/// [PressureBuffer] delivers the leader's messages.
pub(crate) const HIT_LOOKUP: u64 = 2;

/// Most engine reads [PressureBuffer] makes while it waits for the engine to take
/// in a delivered message. Reaching it is not a failure: the lookup goes on.
const MAX_SETTLE_READS: usize = 1_000;

/// The leader's messages for one replica.
pub(crate) struct Plan<P: Simplex> {
    /// The sender every delivered message claims (the byzantine leader).
    pub(crate) leader: PublicKeyOf<P>,
    /// Digest of the planned block, the block whose lookups are counted.
    pub(crate) digest: Sha256Digest,
    /// Encoding of the planned block.
    pub(crate) block: IoBuf,
    /// Further blocks of the leader, with their digests, delivered in this order
    /// after the planned block's lookup was answered.
    pub(crate) others: Vec<(Sha256Digest, IoBuf)>,
}

impl<P: Simplex> Clone for Plan<P> {
    fn clone(&self) -> Self {
        Self {
            leader: self.leader.clone(),
            digest: self.digest,
            block: self.block.clone(),
            others: self.others.clone(),
        }
    }
}

struct State<P: Simplex> {
    plan: Option<Plan<P>>,
    lookups: u64,
    acted: bool,
}

/// A cloneable handle on one replica's delivery plan: the plan (none at start), the
/// count of lookups of the planned block and whether the delivery ran.
///
/// All clones share the same state and deliver into the same [PressureReceiver].
pub(crate) struct Pressure<P: Simplex> {
    state: Arc<Mutex<State<P>>>,
    inject: mpsc::UnboundedSender<(PublicKeyOf<P>, IoBuf)>,
}

impl<P: Simplex> Clone for Pressure<P> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            inject: self.inject.clone(),
        }
    }
}

/// Where the block-dissemination runner hands the victim's [Pressure] to the
/// byzantine leader; empty when there is no victim.
pub(crate) type PressureSlot<P> = Arc<Mutex<Option<Pressure<P>>>>;

/// An empty [PressureSlot].
pub(crate) fn empty_slot<P: Simplex>() -> PressureSlot<P> {
    Arc::new(Mutex::new(None))
}

impl<P: Simplex> Pressure<P> {
    /// A handle with no plan, and the receiver adapter around `inner` that
    /// delivers its messages.
    pub(crate) fn new<R>(inner: R) -> (Self, PressureReceiver<R>)
    where
        R: Receiver<PublicKey = PublicKeyOf<P>>,
    {
        let (inject, injected) = mpsc::unbounded_channel();
        (
            Self {
                state: Arc::new(Mutex::new(State {
                    plan: None,
                    lookups: 0,
                    acted: false,
                })),
                inject: inject.clone(),
            },
            PressureReceiver {
                inner,
                injected,
                _open: inject,
            },
        )
    }

    /// Installs `plan`. Lookups of other digests stay untouched.
    pub(crate) fn publish(&self, plan: Plan<P>) {
        self.state.lock().plan = Some(plan);
    }

    /// Whether the delivery ran.
    #[cfg(test)]
    pub(crate) fn acted(&self) -> bool {
        self.state.lock().acted
    }

    fn deliver(&self, leader: &PublicKeyOf<P>, message: IoBuf) {
        // The receiver lives as long as the replica's buffered engine; a closed one
        // has no engine to deliver to.
        let _ = self.inject.send((leader.clone(), message));
    }
}

/// A block-channel receiver that yields the messages its [Pressure] delivers, ahead
/// of the inner receiver's.
///
/// With nothing delivered it returns exactly what the inner receiver returns, in the
/// same order.
#[derive(Debug)]
pub(crate) struct PressureReceiver<R: Receiver> {
    inner: R,
    injected: mpsc::UnboundedReceiver<(R::PublicKey, IoBuf)>,
    // Keeps the delivery channel open for the receiver's life: a channel that
    // closed when the last handle dropped would wake the engine's task, and a
    // wake is an extra task poll of the deterministic runtime.
    _open: mpsc::UnboundedSender<(R::PublicKey, IoBuf)>,
}

impl<R: Receiver> Receiver for PressureReceiver<R> {
    type Error = R::Error;
    type PublicKey = R::PublicKey;

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }

    async fn recv(&mut self) -> Result<(Self::PublicKey, IoBuf), Self::Error> {
        select! {
            message = self.injected.recv() => {
                Ok(message.expect("the receiver keeps its delivery channel open"))
            },
            message = self.inner.recv() => message,
        }
    }
}

/// The marshal actor's block buffer: the replica's buffered mailbox, with the
/// delivery of its [Pressure] at the [HIT_LOOKUP]th lookup of the planned block.
///
/// A lookup of digest `d`, by digest or by commitment:
/// 1. with no plan, or when `d` is not the planned digest, is answered by the mailbox;
/// 2. else counts one lookup; unless this is lookup [HIT_LOOKUP] and the delivery has
///    not run, it is answered by the mailbox;
/// 3. else delivers the planned block from the leader and reads the mailbox until it
///    holds the block (bounded), takes the mailbox's answer, delivers every other
///    block of the plan in order and reads the mailbox until it holds the last one
///    (bounded), and returns the answer it took.
///
/// Subscriptions and sends pass through.
pub(crate) struct PressureBuffer<P: Simplex> {
    inner: buffered::Mailbox<PublicKeyOf<P>, B<P>>,
    pressure: Pressure<P>,
}

impl<P: Simplex> Clone for PressureBuffer<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            pressure: self.pressure.clone(),
        }
    }
}

impl<P: Simplex> PressureBuffer<P> {
    /// The buffer over `inner` that delivers under `pressure`.
    pub(crate) fn new(
        inner: buffered::Mailbox<PublicKeyOf<P>, B<P>>,
        pressure: Pressure<P>,
    ) -> Self {
        Self { inner, pressure }
    }

    async fn settle(&self, digest: Sha256Digest) {
        for _ in 0..MAX_SETTLE_READS {
            if self.inner.get(digest).await.is_some() {
                return;
            }
        }
    }

    async fn lookup(&self, digest: Sha256Digest) -> Option<Digested<B<P>>> {
        let counted = {
            let mut state = self.pressure.state.lock();
            let planned = state
                .plan
                .as_ref()
                .is_some_and(|plan| plan.digest == digest);
            if planned {
                state.lookups += 1;
                let lookup = state.lookups;
                if lookup != HIT_LOOKUP || state.acted {
                    Some((lookup, None))
                } else {
                    state.acted = true;
                    Some((lookup, state.plan.clone()))
                }
            } else {
                None
            }
        };
        let Some((lookup, plan)) = counted else {
            return self.inner.get(digest).await;
        };
        let Some(plan) = plan else {
            let answer = self.inner.get(digest).await;
            #[cfg(test)]
            {
                let found = answer.is_some();
                super::runner::seams::push(super::runner::seams::Event::PressureLookup {
                    lookup,
                    found,
                    acted: false,
                    still: found,
                });
            }
            #[cfg(not(test))]
            let _ = lookup;
            return answer;
        };
        self.pressure.deliver(&plan.leader, plan.block.clone());
        self.settle(digest).await;
        let answer = self.inner.get(digest).await;
        for (_, other) in &plan.others {
            self.pressure.deliver(&plan.leader, other.clone());
        }
        if let Some((last, _)) = plan.others.last() {
            self.settle(*last).await;
        }
        #[cfg(test)]
        {
            let still = self.inner.get(digest).await.is_some();
            super::runner::seams::push(super::runner::seams::Event::PressureLookup {
                lookup,
                found: answer.is_some(),
                acted: true,
                still,
            });
        }
        answer
    }
}

impl<P: Simplex> Buffer<Standard<B<P>>> for PressureBuffer<P> {
    type PublicKey = PublicKeyOf<P>;

    async fn find_by_digest(&self, digest: Sha256Digest) -> Option<Digested<B<P>>> {
        self.lookup(digest).await
    }

    async fn find_by_commitment(&self, commitment: Sha256Digest) -> Option<Digested<B<P>>> {
        self.lookup(commitment).await
    }

    fn subscribe_by_digest(
        &self,
        digest: Sha256Digest,
    ) -> Option<oneshot::Receiver<Digested<B<P>>>> {
        Buffer::<Standard<B<P>>>::subscribe_by_digest(&self.inner, digest)
    }

    fn subscribe_by_commitment(
        &self,
        commitment: Sha256Digest,
    ) -> Option<oneshot::Receiver<Digested<B<P>>>> {
        Buffer::<Standard<B<P>>>::subscribe_by_commitment(&self.inner, commitment)
    }

    fn send(&self, round: Round, block: Digested<B<P>>, recipients: Recipients<PublicKeyOf<P>>) {
        Buffer::<Standard<B<P>>>::send(&self.inner, round, block, recipients);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{NAMESPACE, SimplexCertificateMock};
    use commonware_runtime::{Runner as _, deterministic};
    use std::collections::VecDeque;

    type Key = PublicKeyOf<SimplexCertificateMock>;

    /// A receiver that yields a fixed list of messages, then fails.
    #[derive(Debug)]
    struct Scripted(VecDeque<(Key, IoBuf)>);

    impl Receiver for Scripted {
        type Error = std::io::Error;
        type PublicKey = Key;

        fn capacity(&self) -> NonZeroUsize {
            NonZeroUsize::new(7).unwrap()
        }

        async fn recv(&mut self) -> Result<(Key, IoBuf), Self::Error> {
            self.0
                .pop_front()
                .ok_or_else(|| std::io::Error::other("exhausted"))
        }
    }

    #[test]
    fn receiver_without_delivery_passes_through() {
        deterministic::Runner::default().start(|mut context| async move {
            let (keys, _) = SimplexCertificateMock::setup(&mut context, NAMESPACE, 4);
            let messages: VecDeque<(Key, IoBuf)> = (0..20u8)
                .map(|i| (keys[usize::from(i) % 4].clone(), IoBuf::from(vec![i; 3])))
                .collect();
            let (pressure, mut receiver) =
                Pressure::<SimplexCertificateMock>::new(Scripted(messages.clone()));
            assert_eq!(receiver.capacity().get(), 7);
            for expected in messages {
                assert_eq!(receiver.recv().await.unwrap(), expected);
            }
            assert!(receiver.recv().await.is_err());
            assert!(!pressure.acted());
        });
    }

    #[test]
    fn receiver_yields_delivered_messages() {
        deterministic::Runner::default().start(|mut context| async move {
            let (keys, _) = SimplexCertificateMock::setup(&mut context, NAMESPACE, 4);
            let inner = VecDeque::from([(keys[1].clone(), IoBuf::from(vec![1u8]))]);
            let (pressure, mut receiver) = Pressure::<SimplexCertificateMock>::new(Scripted(inner));
            pressure.deliver(&keys[0], IoBuf::from(vec![9u8]));
            let first = receiver.recv().await.unwrap();
            let second = receiver.recv().await.unwrap();
            let mut got = vec![first, second];
            got.sort_by_key(|(_, bytes)| bytes.as_ref().to_vec());
            assert_eq!(
                got,
                vec![
                    (keys[1].clone(), IoBuf::from(vec![1u8])),
                    (keys[0].clone(), IoBuf::from(vec![9u8])),
                ]
            );
        });
    }
}

//! The executed chain as a source of aggregation checkpoints.

use super::{Mailbox, Stopped, mailbox::Certified};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{Decode as _, Encode as _};
use commonware_consensus::{
    Automaton, Block, Heightable as _, Reporter,
    aggregation::{
        scheme,
        types::{Activity, Certificate},
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{Digested, Digestible, certificate::Scheme};
use commonware_parallel::Strategy;
use commonware_runtime::Supervisor;
use commonware_utils::{
    NZUsize,
    channel::{fallible::OneshotExt as _, oneshot, ring},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{num::NonZeroU64, sync::Arc};

type Matched<S, B> = (Certificate<S, <B as Digestible>::Digest>, Digested<B>);

/// Shared by the driver and the probe. Publish only after the executor syncs the match.
struct Latest<S: Scheme, B: Block> {
    matched: Option<Matched<S, B>>,
    driver: Option<ring::Sender<Height>>,
}

impl<S: Scheme, B: Block> Latest<S, B> {
    fn publish(&mut self, certificate: Certificate<S, B::Digest>, block: &Digested<B>) {
        let height = certificate.item.height;
        if self
            .matched
            .as_ref()
            .is_some_and(|(old, _)| old.item.height >= height)
        {
            return;
        }
        self.matched = Some((certificate, block.clone()));
        if let Some(driver) = &self.driver {
            driver.send_lossy(height);
        }
    }
}

/// Returns the height of the block checkpoint `checkpoint` certifies when checkpoints are taken
/// every `interval` blocks, or `None` if it exceeds the height space.
pub(super) fn height(checkpoint: Height, interval: NonZeroU64) -> Option<Height> {
    checkpoint
        .get()
        .checked_add(1)?
        .checked_mul(interval.get())
        .map(|end| Height::new(end - 1))
}

/// Shares the executor's newest durable checkpoint with the driver and probe.
///
/// Checkpoint `k` certifies the block at height `(k + 1) * interval - 1`. Each block's
/// digest commits to its parent, so the checkpoint covers the chain below it.
///
/// The [`Automaton`] supplies digests as the executor produces blocks. The [`Reporter`]
/// accepts verified outcomes from the [`CheckpointDriver`](super::CheckpointDriver).
pub struct Checkpoints<S: Scheme, B: Block> {
    chain: Mailbox<B>,
    interval: NonZeroU64,
    latest: Arc<Mutex<Latest<S, B>>>,
}

impl<S: Scheme, B: Block> Clone for Checkpoints<S, B> {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            interval: self.interval,
            latest: Arc::clone(&self.latest),
        }
    }
}

impl<S: Scheme, B: Block> Checkpoints<S, B> {
    /// Creates checkpoints of `chain` every `interval` blocks.
    pub fn new(chain: Mailbox<B>, interval: NonZeroU64) -> Self {
        Self {
            chain,
            interval,
            latest: Arc::new(Mutex::new(Latest {
                matched: None,
                driver: None,
            })),
        }
    }

    /// Returns the height of the block checkpoint `checkpoint` certifies, or `None` if it exceeds
    /// the height space.
    pub fn height(&self, checkpoint: Height) -> Option<Height> {
        height(checkpoint, self.interval)
    }

    /// Returns the newest certified checkpoint, if any.
    pub fn latest(&self) -> Option<Certificate<S, B::Digest>> {
        self.latest
            .lock()
            .matched
            .as_ref()
            .map(|(proof, _)| proof.clone())
    }

    pub(super) const fn epoch(&self) -> Epoch {
        self.chain.epoch()
    }

    /// Signals the newest durable checkpoint index to the active driver.
    pub(super) fn subscribe_latest(&self) -> ring::Receiver<Height> {
        let (sender, receiver) = ring::channel(NZUsize!(1));
        self.latest.lock().driver = Some(sender);
        receiver
    }

    /// Wait for the base and authenticate its retained proof. Use the same verifier when
    /// execution reaches a newer target the sync left in the archive.
    pub(super) async fn restore(
        &mut self,
        rng: &mut (impl CryptoRng + Supervisor),
        scheme: &S,
        strategy: &impl Strategy,
    ) -> Result<(), Stopped>
    where
        S: scheme::Scheme<B::Digest>,
    {
        let mut rng = rng.child("recovery");
        let scheme = scheme.clone();
        let strategy = strategy.clone();
        let interval = self.interval;
        let epoch = self.epoch();
        let latest = Arc::clone(&self.latest);
        let recover = move |block: &Digested<B>, proof: Bytes| {
            let certificate =
                Certificate::<S, B::Digest>::decode_cfg(proof, &scheme.certificate_codec_config())
                    .expect("invalid stored checkpoint encoding");
            assert!(
                certificate.item.epoch == epoch
                    && height(certificate.item.height, interval) == Some(block.height())
                    && certificate.item.digest == block.digest()
                    && certificate.verify(&mut rng, &scheme, &strategy),
                "stored checkpoint does not certify the retained block"
            );
            latest.lock().publish(certificate, block);
        };
        self.chain.restore(Box::new(recover)).await
    }

    /// Returns the number of blocks per checkpoint.
    pub const fn interval(&self) -> NonZeroU64 {
        self.interval
    }

    /// Returns the newest durable checkpoint and the block it certifies together.
    pub fn latest_retained(&self) -> Option<Matched<S, B>> {
        self.latest.lock().matched.clone()
    }
}

impl<S: Scheme, B: Block> Automaton for Checkpoints<S, B> {
    type Context = Height;
    type Digest = B::Digest;

    /// Answers with the digest of the block `checkpoint` certifies once it is executed.
    ///
    /// The sender drops the answer if the height overflows, the block is unavailable, or the
    /// executor stops. A state sync can skip blocks below its installed base.
    async fn propose(&mut self, checkpoint: Height) -> oneshot::Receiver<Self::Digest> {
        let (response, receiver) = oneshot::channel();
        if let Some(height) = self.height(checkpoint) {
            self.chain.subscribe(
                height,
                Box::new(move |block| {
                    response.send_lossy(block.digest());
                }),
            );
        }
        receiver
    }

    /// Answers whether `digest` is the digest of the block `checkpoint` certifies.
    async fn verify(
        &mut self,
        checkpoint: Height,
        digest: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (response, receiver) = oneshot::channel();
        if let Some(height) = self.height(checkpoint) {
            self.chain.subscribe(
                height,
                Box::new(move |block| {
                    response.send_lossy(block.digest() == digest);
                }),
            );
        }
        receiver
    }
}

impl<S: Scheme, B: Block> Reporter for Checkpoints<S, B> {
    type Activity = Activity<S, B::Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match activity {
            Activity::Certified(certificate) => {
                let Some(height) = self.height(certificate.item.height) else {
                    return Feedback::Ok;
                };
                if certificate.item.epoch != self.epoch() {
                    return Feedback::Ok;
                }
                let latest = Arc::clone(&self.latest);
                self.chain.certified(
                    height,
                    Certified {
                        digest: certificate.item.digest,
                        proof: certificate.encode(),
                        publish: Box::new(move |block| latest.lock().publish(certificate, block)),
                    },
                )
            }
            Activity::Diverged(item) => match self.height(item.height) {
                Some(height) if item.epoch == self.epoch() => self.chain.diverged(height),
                _ => Feedback::Ok,
            },
        }
    }
}

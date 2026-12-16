//! The executed chain as a source of aggregation checkpoints.

use super::{
    Mailbox, Stopped,
    mailbox::{Certified, JoinProgress, Subscriber},
};
use crate::checkpoint::Pin;
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{Codec, Decode as _, Encode as _};
use commonware_consensus::{
    Block, Heightable as _,
    aggregation::{
        scheme,
        types::{Activity, Certificate},
    },
    multimmit::{
        epoch::{Candidate, Checkpoint},
        marshal::handoff::Handoff,
    },
    types::{Epoch, Height, OutputIndex},
};
use commonware_cryptography::{Digested, Digestible, certificate::Scheme};
use commonware_parallel::Strategy;
use commonware_runtime::Supervisor;
use commonware_storage::Context;
use commonware_utils::{
    NZUsize,
    channel::{oneshot, ring},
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
pub struct Checkpoints<S: Scheme, B: Block> {
    pub(super) chain: Mailbox<B>,
    interval: NonZeroU64,
    first: Height,
    latest: Arc<Mutex<Latest<S, B>>>,
}

impl<S: Scheme, B: Block> Clone for Checkpoints<S, B> {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            interval: self.interval,
            first: self.first,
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
            first: Height::zero(),
            latest: Arc::new(Mutex::new(Latest {
                matched: None,
                driver: None,
            })),
        }
    }

    /// Starts the successor committee at the first scheduled block after the
    /// selected predecessor's last output. Keep the same interval across epochs.
    ///
    /// Use the authenticated epoch checkpoint from the selected history, including
    /// on restart. Returns `None` for a root epoch, a different executor epoch or
    /// an exhausted output index. Use [Pin::seed] to replay from an older base.
    pub fn successor(
        chain: Mailbox<B>,
        interval: NonZeroU64,
        opening: &Checkpoint<B::Digest>,
    ) -> Option<Self> {
        opening.predecessor()?;
        if opening.epoch() != chain.epoch() {
            return None;
        }
        let next = opening.start_index().checked_add(1)?;
        let mut checkpoints = Self::new(chain, interval);
        checkpoints.first = Height::new(next / interval);
        Some(checkpoints)
    }

    /// Returns the first checkpoint index this committee may sign.
    pub const fn first(&self) -> Height {
        self.first
    }

    /// Returns the scheduled block height, or `None` for an earlier committee's
    /// checkpoint or a position outside the height space.
    pub fn height(&self, checkpoint: Height) -> Option<Height> {
        if checkpoint < self.first {
            return None;
        }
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
    /// Returns the first checkpoint this committee can sign at or above the
    /// first retained block of the executed chain.
    pub(super) async fn restore(
        &mut self,
        rng: &mut (impl CryptoRng + Supervisor),
        scheme: &S,
        strategy: &impl Strategy,
    ) -> Result<Height, Stopped>
    where
        S: scheme::Scheme<B::Digest>,
    {
        let mut rng = rng.child("recovery");
        let scheme = scheme.clone();
        let strategy = strategy.clone();
        let interval = self.interval;
        let first = self.first;
        let epoch = self.epoch();
        let latest = Arc::clone(&self.latest);
        let recover = move |block: &Digested<B>, proof: Bytes| {
            let certificate =
                Certificate::<S, B::Digest>::decode_cfg(proof, &scheme.certificate_codec_config())
                    .expect("invalid stored checkpoint encoding");
            assert!(
                certificate.item.epoch == epoch
                    && certificate.item.height >= first
                    && height(certificate.item.height, interval) == Some(block.height())
                    && certificate.item.digest == block.digest()
                    && certificate.verify(&mut rng, &scheme, &strategy),
                "stored checkpoint does not certify the retained block"
            );
            latest.lock().publish(certificate, block);
        };
        let retained = self.chain.restore(Box::new(recover)).await?;
        Ok(first.max(Height::new(retained.get() / interval)))
    }

    /// Returns the number of blocks per checkpoint.
    pub const fn interval(&self) -> NonZeroU64 {
        self.interval
    }

    /// Returns the newest durable checkpoint and the block it certifies together.
    pub fn latest_retained(&self) -> Option<Matched<S, B>> {
        self.latest.lock().matched.clone()
    }

    /// Checks early evidence before the executor archives the checkpoint block.
    /// A missing block returns None. A closed response means the executor stopped.
    pub(super) fn subscribe(
        &self,
        checkpoint: Height,
        conflicts: impl Fn(B::Digest) -> bool + Send + 'static,
    ) -> oneshot::Receiver<Option<B::Digest>> {
        let (response, receiver) = oneshot::channel();
        if let Some(height) = self.height(checkpoint) {
            self.chain.subscribe(
                height,
                Subscriber {
                    conflicts: Box::new(conflicts),
                    response,
                },
            );
        } else {
            let _ = response.send(None);
        }
        receiver
    }

    /// Reports a verified outcome after the driver checks the local digest.
    pub(crate) fn report(&self, activity: Activity<S, B::Digest>) -> Feedback {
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

impl<E: Context, B: Block + Codec> Pin<E, B> {
    /// Offers the pinned block to the successor executor after marshal persists
    /// the selected boundary. Seed before delivering any input. The executor
    /// ignores a target if the first held input leaves a gap above it.
    ///
    /// Recheck the same custody promises as [Pin::holds]. Serve the historical
    /// certificate from the pin until replacement custody is durable. Only a
    /// certificate from the new committee can enter its live checkpoint store.
    ///
    /// For a height-zero pin, start from [super::Start::Genesis]. The local
    /// genesis must match the pin. Other pins require [super::Start::Checkpoint].
    /// Returns false if custody or the epoch check fails, genesis is missing
    /// or different, or the executor cannot commit to reaching the base.
    /// Seeding can succeed while state sync is still in progress.
    /// After activation, restart from the successor's own store without seeding.
    pub async fn seed(
        &self,
        chain: &Mailbox<B>,
        handoff: &Handoff<impl Context, B::Digest>,
        retained: impl FnOnce(&B, &Candidate<B::Digest>) -> Option<OutputIndex>,
    ) -> bool {
        let selected = handoff.selected();
        if selected.checkpoint().epoch() != chain.epoch()
            || !self.holds(selected.candidate(), retained)
        {
            return false;
        }
        let (block, _) = self.get().expect("custody requires a pinned block");
        let height = block.height();
        if height.is_zero() {
            return chain
                .block_at(height)
                .await
                .is_some_and(|local| local.digest() == block.digest());
        }
        chain
            .sync_to(Digested::precomputed(block.clone(), block.digest()))
            .await;
        match chain.join_progress().await {
            Some(JoinProgress::Syncing(index) | JoinProgress::Based(index)) => {
                index.get() >= height.get()
            }
            Some(JoinProgress::Waiting) | None => false,
        }
    }
}

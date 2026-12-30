//! The public mailbox.

use super::{
    input::{Fence, Lane, Message, Reply},
    relay::Staged,
    store::blocks::Block,
    types::{Custody, Error, Floor, MarshalProgress, OutputIndex},
};
use crate::{
    Reporter,
    multimmit::{
        scheme::Scheme,
        types::{Activity, BlockRef, Body, CertificateId, FinalityFact, Lqc, LqcProof},
    },
};
use commonware_actor::Feedback;
use commonware_cryptography::Hasher;
use commonware_utils::{
    channel::{mpsc, oneshot},
    sync::Mutex,
};
use std::{num::NonZeroUsize, sync::Arc};

/// The handle to a running marshal: requests, and the reporter consensus feeds.
///
/// Staging ([`Mailbox::stage_block`]) and subscriptions ([`Mailbox::subscribe_block`],
/// [`Mailbox::subscribe_progress`]) wait for room when marshal's queue is full. Other requests
/// fail with [`Error::Busy`]. Once dequeued, a request that would exceed its outstanding key or
/// reply allowance in [`super::Limits::mailbox_size`] also returns [`Error::Busy`].
pub struct Mailbox<H: Hasher, S: Scheme, B: Body<H>> {
    pub(super) ordering: H::Digest,
    sender: mpsc::Sender<Message<H, S, B>>,
    lane: Arc<Lane<S, H::Digest>>,
    staged: Option<Arc<Mutex<Staged<H, B>>>>,
    max_pending_acks: NonZeroUsize,
}

impl<H: Hasher, S: Scheme, B: Body<H>> Clone for Mailbox<H, S, B> {
    fn clone(&self) -> Self {
        Self {
            ordering: self.ordering,
            sender: self.sender.clone(),
            lane: Arc::clone(&self.lane),
            staged: self.staged.clone(),
            max_pending_acks: self.max_pending_acks,
        }
    }
}

impl<H: Hasher, S: Scheme, B: Body<H>> Mailbox<H, S, B> {
    pub(super) const fn new(
        ordering: H::Digest,
        sender: mpsc::Sender<Message<H, S, B>>,
        lane: Arc<Lane<S, H::Digest>>,
        staged: Option<Arc<Mutex<Staged<H, B>>>>,
        max_pending_acks: NonZeroUsize,
    ) -> Self {
        Self {
            ordering,
            sender,
            lane,
            staged,
            max_pending_acks,
        }
    }

    /// Returns the most delivered outputs awaiting acknowledgement at once.
    pub const fn max_pending_acks(&self) -> NonZeroUsize {
        self.max_pending_acks
    }

    /// Sends a request built around its reply channel, waiting for room in marshal's queue, and
    /// waits for the reply.
    ///
    /// Room freed in a full queue goes to waiting senders first, so a request that only tries
    /// fails for as long as any other waits.
    async fn request_waiting<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> Message<H, S, B>,
    ) -> Result<T, Error> {
        let (reply, receiver) = oneshot::channel();
        self.sender
            .send(build(reply))
            .await
            .map_err(|_| Error::Closed)?;
        receiver.await.unwrap_or(Err(Error::Closed))
    }

    /// Sends a request built around its reply channel and waits for the reply, failing with
    /// [`Error::Busy`] when marshal's queue is full.
    async fn request<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> Message<H, S, B>,
    ) -> Result<T, Error> {
        let (reply, receiver) = oneshot::channel();
        match self.sender.try_send(build(reply)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return Err(Error::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(Error::Closed),
        }
        receiver.await.unwrap_or(Err(Error::Closed))
    }

    /// Holds a complete block durably.
    ///
    /// Returns once marshal accepted the block, and the returned [`Custody`] resolves when the
    /// block is crash-recoverable. With a [`Relay`](super::Relay), the block is also kept for
    /// broadcast.
    ///
    /// Waits for room while marshal's queue is full, so subscriptions waiting there cannot starve
    /// a producer's own blocks. Returns [`Error::Busy`] if the staging or custody reply budget is
    /// full and [`Error::Rejected`] if the block exceeds the encoded size limit.
    pub async fn stage_block(&self, block: impl Into<Block<H, B>>) -> Result<Custody, Error> {
        let block = block.into();
        let staged = self.staged.as_ref().map(|_| Arc::clone(&block));
        let custody = self
            .request_waiting(|reply| Message::Stage { block, reply })
            .await?;
        if let (Some(set), Some(block)) = (&self.staged, staged) {
            set.lock().insert(block);
        }
        Ok(custody)
    }

    /// Holds a complete block durably and waits until it is crash-recoverable.
    /// Supply a carried body under its active epoch and chain slot. Its
    /// commitment still identifies the original producer's block.
    pub async fn put_block(&self, block: impl Into<Block<H, B>>) -> Result<(), Error> {
        self.stage_block(block).await?.wait().await
    }

    /// Wait for any verified closing L-QC of this finite epoch. Prefer a durable
    /// local proof and ask peers for their newest proof if the live close was missed.
    /// Dropping the future withdraws this caller's demand.
    ///
    /// A closing L-QC supplies a candidate. Only a successor L-QC selects one.
    pub async fn fetch_closing(&self) -> Result<Arc<Lqc<S, H::Digest>>, Error> {
        let id = self.request(|reply| Message::Closing { reply }).await?;
        self.fetch_certificate(id).await
    }

    pub(super) async fn retain_closing(
        &self,
        proof: LqcProof<S, H::Digest>,
        fact: FinalityFact<H::Digest>,
    ) -> Result<(), Error> {
        self.request_waiting(|reply| Message::RetainClosing { proof, fact, reply })
            .await
    }

    /// Returns the retained L-QC with exactly `id`, without asking peers.
    pub async fn get_certificate(
        &self,
        id: CertificateId<H::Digest>,
    ) -> Result<Option<Arc<Lqc<S, H::Digest>>>, Error> {
        self.request(|reply| Message::Certificate {
            id,
            fetch: false,
            reply,
        })
        .await
    }

    /// Returns the L-QC with exactly `id`, asking peers when it is not retained. Dropping the
    /// future stops waiting.
    pub async fn fetch_certificate(
        &self,
        id: CertificateId<H::Digest>,
    ) -> Result<Arc<Lqc<S, H::Digest>>, Error> {
        self.request(|reply| Message::Certificate {
            id,
            fetch: true,
            reply,
        })
        .await?
        .ok_or(Error::Closed)
    }

    /// Returns the held block with exactly `reference`, without asking peers.
    pub async fn get_block(
        &self,
        reference: BlockRef<H::Digest>,
    ) -> Result<Option<Block<H, B>>, Error> {
        self.request(|reply| Message::Lookup {
            fetch: false,
            block: reference,
            reply,
        })
        .await
    }

    /// Returns the block with exactly `reference`, asking peers when it is not held. Dropping the
    /// future stops waiting. Returns [`Error::Rejected`] if retention excludes the block.
    pub async fn fetch_block(&self, reference: BlockRef<H::Digest>) -> Result<Block<H, B>, Error> {
        self.request(|reply| Message::Lookup {
            fetch: true,
            block: reference,
            reply,
        })
        .await?
        .ok_or(Error::Closed)
    }

    /// Returns the block with exactly `reference` once marshal holds it durably, from local
    /// custody or the broadcast buffer. Never asks peers. Returns [`Error::Rejected`] if
    /// retention excludes the block.
    pub async fn subscribe_block(
        &self,
        reference: BlockRef<H::Digest>,
    ) -> Result<Block<H, B>, Error> {
        let block = self
            .request_waiting(|reply| Message::Subscribe {
                block: reference,
                reply,
            })
            .await?;
        if let Some(staged) = &self.staged {
            staged.lock().remember(Arc::clone(&block));
        }
        Ok(block)
    }

    /// Returns the newest retained floor whose index is at most `at`, with its index.
    pub async fn floor_at(
        &self,
        at: OutputIndex,
    ) -> Result<Option<(OutputIndex, Floor<S, H::Digest>)>, Error> {
        self.request(|reply| Message::FloorAt { at, reply }).await
    }

    /// Verifies and installs a newer floor, resuming delivery after it.
    ///
    /// Marshal rejects a floor that fails verification, does not advance the installed floor
    /// or falls behind the acknowledged output. Rejection leaves the resume index in place.
    /// Dropping the future cancels an install that has not started storing the floor.
    pub async fn install_floor(&self, floor: Floor<S, H::Digest>) -> Result<(), Error> {
        self.request(|reply| Message::Install {
            floor,
            fence: None,
            reply,
        })
        .await
        .map(|_| ())
    }

    /// Verifies and installs a newer floor whose global index is at most `at_most`.
    ///
    /// Marshal sends on `commit` after verifying the floor and obtaining its boundary blocks.
    /// Closing the receiver before the send cancels the install. After the send, the install
    /// runs to completion unless marshal stops. Returns the durable index after installation.
    pub async fn install_floor_within(
        &self,
        floor: Floor<S, H::Digest>,
        at_most: OutputIndex,
        commit: oneshot::Sender<()>,
    ) -> Result<OutputIndex, Error> {
        self.request(|reply| Message::Install {
            floor,
            fence: Some(Fence { at_most, commit }),
            reply,
        })
        .await
    }

    /// Drops what the newest floor at or below `below` (and at or below the acknowledged output)
    /// makes obsolete, keeping that floor servable and every block the engine may still verify.
    pub async fn prune(&self, below: OutputIndex) -> Result<(), Error> {
        self.request(|reply| Message::Prune { below, reply }).await
    }

    /// Returns marshal's progress.
    pub async fn progress(&self) -> Result<MarshalProgress<H::Digest>, Error> {
        self.request(|reply| Message::Progress { reply }).await
    }

    /// Returns marshal's progress once it differs from `since`. Dropping the future stops
    /// waiting.
    pub async fn subscribe_progress(
        &self,
        since: MarshalProgress<H::Digest>,
    ) -> Result<MarshalProgress<H::Digest>, Error> {
        self.request_waiting(|reply| Message::SubscribeProgress { since, reply })
            .await
    }
}

/// Consensus reports its activity here. Only proofs, placement and certificate records matter
/// to marshal, and reporting never blocks consensus.
impl<H: Hasher, S: Scheme, B: Body<H>> Reporter for Mailbox<H, S, B> {
    type Activity = Activity<S, H::Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.lane.report(activity)
    }
}

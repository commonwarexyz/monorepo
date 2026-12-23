//! Acquire the ending of an old epoch before or after the successor selects it.
//!
//! An incoming validator follows the old committee as a secondary. It passes its live closing
//! proof to [Request::closing], or fetches one with [Mailbox::fetch_closing] if it missed the
//! close. [Closing::recover] and application custody must complete before [Bootstrap::remember]
//! and any opening vote. Use [Bootstrap::needed] and [Mailbox::fetch_certificate] to acquire
//! alternative candidates. Keep the old segment reachable.
//!
//! # Recovering an already selected ending
//!
//! Attach [Archive] and [Responses] to a dedicated `commonware_resolver::p2p` channel keyed by
//! the old epoch number. Size the channel for [Request::max_size] plus resolver framing. Keep the
//! corresponding old Marshal segments reachable for history, block and payment lookups, even
//! after stopping consensus.
//!
//! On startup, after a stall, or on a future-epoch hint, start with the application's last
//! adopted protocol. A newer hint never changes which epoch is needed first.
//!
//! [Client::acquire] checks the durable link before asking peers. [Boundary::recover] drives the
//! old segment through its final acknowledged record. After application custody, use
//! [Protocol::open_successor] with [Request::sources] and authenticate the returned witness with
//! [super::epochs::Epochs::select]. Complete [Handoff] before advancing the durable application
//! cursor and repeating with the next roster.

mod bootstrap;
use super::{
    Mailbox, OutputIndex,
    handoff::{Handoff, HandoffError, read_link},
    service::ordering_commitment,
    wire::lqc_id,
};
use crate::{
    Epochable, Viewable as _,
    multimmit::{
        algebra::FinalTips,
        config::Protocol,
        epoch::{Candidate, CandidateVerifier, Error as TransitionError},
        scheme::{Generic, Scheme},
        types::{
            Artifact, Body, CertificateId, ChainId, CodecConfig, DigestedLeader, FinalityFact,
            FinalityId, Lqc, LqcProof, genesis_history,
        },
    },
    types::Epoch,
};
pub use bootstrap::Bootstrap;
use bytes::Bytes;
use commonware_codec::{Decode, Encode, MaxEncodeSize, RangeCfg, varint::UInt};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::select;
use commonware_parallel::Strategy;
use commonware_resolver::{Consumer, Delivery, Outcome, Resolution, Resolver, p2p::Producer};
use commonware_storage::Context;
use commonware_utils::{
    channel::{mpsc, oneshot},
    sequence::U64,
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc, time::Duration};

/// A local failure while acquiring a boundary. Invalid peer responses are
/// reported to the resolver and retried there.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The resolver stopped before delivering the requested epoch.
    #[error("boundary resolver closed")]
    Closed,
    /// The local descriptors or persisted proofs are inconsistent.
    #[error(transparent)]
    Transition(#[from] TransitionError),
    /// The local decision record could not be reopened.
    #[error(transparent)]
    Handoff(#[from] HandoffError),
    /// The old segment could not supply or durably apply the missing data.
    #[error(transparent)]
    Segment(#[from] super::Error),
}

/// Serves only retained, authenticated proof pairs. Peer-chosen keys never open
/// a storage partition. Rebuild with [Self::restore] on restart.
#[derive(Clone)]
pub struct Archive {
    capacity: NonZeroUsize,
    entries: Arc<Mutex<BTreeMap<Epoch, Bytes>>>,
}

impl Archive {
    /// Retain at most `capacity` epochs. Only [Self::retire] removes a link, so
    /// publishing a newer link cannot strand a lagging reader.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            entries: Arc::default(),
        }
    }

    /// Publish a durable decision. Returns false when a new epoch would exceed
    /// capacity. Keep the selected tail bodies and frozen history servable too.
    pub fn publish<E: Context, D: Digest>(&self, handoff: &Handoff<E, D>) -> bool {
        let selected = handoff.selected();
        let epoch = selected.candidate().epoch();
        self.insert(
            epoch,
            (
                selected.candidate().proof().clone(),
                selected.witness().clone(),
            ),
        )
    }

    /// Republish a link from local handoff storage after a server restart. The
    /// link was authenticated when written, and readers verify both signatures
    /// again. Serving it needs neither historical keys nor the payment spool.
    ///
    /// `max_bytes` bounds each native proof. An absent link returns
    /// [TransitionError::Missing]. As in [Self::publish], false means full.
    pub async fn restore<E: Context>(
        &self,
        context: E,
        prefix: &str,
        epoch: Epoch,
        max_bytes: usize,
    ) -> Result<bool, HandoffError> {
        let pair = read_link(context, prefix, epoch, max_bytes)
            .await?
            .ok_or(TransitionError::Missing)?;
        Ok(self.insert(epoch, pair))
    }

    fn insert(&self, epoch: Epoch, pair: (Bytes, Bytes)) -> bool {
        let pair = pair.encode();
        let mut entries = self.entries.lock();
        if entries.len() == self.capacity.get() && !entries.contains_key(&epoch) {
            return false;
        }
        entries.insert(epoch, pair);
        true
    }

    /// Stop serving this link once the application releases its retention obligation.
    pub fn retire(&self, epoch: Epoch) -> bool {
        self.entries.lock().remove(&epoch).is_some()
    }
}

impl Producer for Archive {
    type Key = U64;

    fn produce(&mut self, key: U64) -> oneshot::Receiver<Bytes> {
        let (tx, rx) = oneshot::channel();
        if let Some(bytes) = self.entries.lock().get(&Epoch::new(key.into())).cloned() {
            let _ = tx.send(bytes);
        }
        rx
    }
}

struct Response {
    key: U64,
    bytes: Bytes,
    verdict: oneshot::Sender<Outcome>,
}

/// Resolver consumer. Verification runs in the pulling task, outside the network actor.
#[derive(Clone)]
pub struct Responses(mpsc::Sender<Response>);

impl Consumer for Responses {
    type Key = U64;
    type Subscriber = ();
    type Value = Bytes;
    type Outcome = Outcome;

    fn deliver(&mut self, delivery: Delivery<U64, ()>, bytes: Bytes) -> oneshot::Receiver<Outcome> {
        let (verdict, receiver) = oneshot::channel();
        crate::repair::Repairable::deliver_to(self, delivery, bytes, verdict);
        receiver
    }
}

impl crate::repair::Repairable for Responses {
    fn deliver_to(
        &mut self,
        delivery: Delivery<Self::Key, Self::Subscriber>,
        bytes: Bytes,
        verdict: oneshot::Sender<Self::Outcome>,
    ) {
        let response = Response {
            key: delivery.key,
            bytes,
            verdict,
        };
        if let Err(err) = self.0.try_send(response) {
            let _ = err.into_inner().verdict.send(Outcome::Unresolved);
        }
    }
}

/// Receives the [Responses] of one orchestrator. The orchestrator has at most
/// one outstanding request.
pub struct Client(mpsc::Receiver<Response>);

/// Clears the resolver's demand when acquisition returns or is cancelled.
struct Demand<'a, R: Resolver<Key = U64, Subscriber = ()>>(&'a mut R);

impl<R: Resolver<Key = U64, Subscriber = ()>> Drop for Demand<'_, R> {
    fn drop(&mut self) {
        self.0.retain(|_, _| false);
    }
}

impl Client {
    /// Wire the returned consumer into the dedicated boundary resolver.
    pub fn new() -> (Self, Responses) {
        let (tx, rx) = mpsc::channel(1);
        (Self(rx), Responses(tx))
    }

    /// Resume from the local link under the same prefix as [Handoff::open], or
    /// else request the link from peers and keep the demand live until success
    /// or cancellation. The resolver handles peer rotation and network timeouts.
    /// Reasserting the fetch every five seconds covers local queue pressure even
    /// when no future-epoch hint arrives.
    ///
    /// Authenticate both descriptors first, so the resolver can block a peer
    /// whose response fails verification under them. A missing response cannot
    /// prove pruning. Cancel the call when switching to application state sync.
    /// Use a dedicated resolver, since cancellation clears its demand.
    pub async fn acquire<H: Hasher, S: Scheme, N: Scheme>(
        &mut self,
        context: &mut (impl Context + CryptoRng),
        prefix: &str,
        resolver: &mut impl Resolver<Key = U64, Subscriber = ()>,
        request: &Request<'_, H, S, N>,
        strategy: &impl Strategy,
    ) -> Result<Boundary<H, S>, Error> {
        let epoch = request.protocol.epoch();
        if let Some((close, witness)) = Handoff::<_, H::Digest>::proofs(
            context.child("decision"),
            prefix,
            epoch,
            request.max_size()?,
        )
        .await?
        {
            return Ok(request.verify(close, witness, context, strategy)?);
        }

        let key = U64::from(epoch);
        let demand = Demand(resolver);
        loop {
            if !demand.0.fetch(key.clone()).accepted() {
                return Err(Error::Closed);
            }
            let response = select! {
                response = self.0.recv() => response.ok_or(Error::Closed)?,
                _ = context.sleep(Duration::from_secs(5)) => continue,
            };
            if response.key != key || response.verdict.is_closed() {
                continue;
            }
            let result = request
                .answer()
                .split(response.bytes)
                .and_then(|(close, witness)| request.verify(close, witness, context, strategy));
            match result {
                Ok(boundary) => {
                    let _ = response
                        .verdict
                        .send(Outcome::Resolved(Resolution::Complete));
                    return Ok(boundary);
                }
                Err(TransitionError::Missing) => {
                    let _ = response.verdict.send(Outcome::Unresolved);
                }
                Err(_) => {
                    let _ = response.verdict.send(Outcome::Invalid);
                }
            }
        }
    }
}

/// A closing L-QC and a successor L-QC that names it.
pub(super) type Pair<S, N, D> = (Lqc<S, D>, Lqc<N, D>);

/// Decides whether a pair of proofs answers a [Request], before checking any signature.
#[derive(Clone, Copy)]
pub(super) struct Answer<D: Digest> {
    closing: (CodecConfig, usize),
    witness: (CodecConfig, usize),
    predecessor: Option<CertificateId<D>>,
}

impl<D: Digest> Answer<D> {
    /// Bounds the two proofs independently.
    pub(super) fn split(&self, bytes: Bytes) -> Result<(Bytes, Bytes), TransitionError> {
        let bounds = (
            RangeCfg::from(1..=self.closing.1),
            RangeCfg::from(1..=self.witness.1),
        );
        <(Bytes, Bytes)>::decode_cfg(bytes, &bounds).map_err(|_| TransitionError::Proof)
    }

    /// Decodes a closing L-QC of the old epoch and a successor L-QC that names it.
    pub(super) fn open<H: Hasher<Digest = D>, S: Scheme, N: Scheme>(
        &self,
        close: Bytes,
        witness: Bytes,
    ) -> Result<Pair<S, N, D>, TransitionError> {
        if close.len() > self.closing.1 || witness.len() > self.witness.1 {
            return Err(TransitionError::Proof);
        }
        let id = lqc_id::<H>(&close);
        let closing =
            Lqc::<S, D>::decode_cfg(close, &self.closing.0).map_err(|_| TransitionError::Proof)?;
        let witness = Lqc::<N, D>::decode_cfg(witness, &self.witness.0)
            .map_err(|_| TransitionError::Proof)?;
        if !self.closing.0.closing(closing.view())
            || closing.leader().predecessor() != self.predecessor
            || witness.leader().predecessor() != Some(id)
        {
            return Err(TransitionError::Proof);
        }
        Ok((closing, witness))
    }
}

/// The two authenticated committees known at the start of the old epoch. The
/// next committee needs neither a preferred candidate nor an active engine.
pub struct Request<'a, H: Hasher, S: Scheme, N: Scheme> {
    protocol: &'a Protocol<H::Digest>,
    pub(super) current: &'a Generic<S>,
    pub(super) next: Generic<N>,
    sources: Vec<Option<ChainId>>,
    closing_limit: usize,
    witness_limit: usize,
}

impl<'a, H: Hasher, S: Scheme, N: Scheme> Request<'a, H, S, N> {
    /// Derive successor decoding rules from the active protocol and the next
    /// authenticated roster. Stable producer identities determine continuity.
    pub fn new(
        protocol: &'a Protocol<H::Digest>,
        current: &'a Generic<S>,
        successor: &Generic<N>,
    ) -> Result<Self, TransitionError> {
        if protocol.opening()
            || !protocol.matches_committee(current)
            || protocol.codec_config().closing_view().is_none()
            || successor.epoch().previous() != Some(protocol.epoch())
        {
            return Err(TransitionError::Configuration);
        }
        let mut slots = BTreeMap::new();
        for chain in protocol.codec_config().chain_ids() {
            let producer = protocol
                .producer(chain)
                .ok_or(TransitionError::Configuration)?;
            let identity = current
                .participants()
                .get(usize::from(producer))
                .ok_or(TransitionError::Configuration)?;
            slots.insert(identity.as_ref(), chain);
        }
        let mut sources = Vec::with_capacity(successor.codec_config().chains());
        let mut since = Vec::with_capacity(successor.codec_config().chains());
        for chain in successor.codec_config().chain_ids() {
            let producer = successor
                .parameters()
                .producer(chain)
                .ok_or(TransitionError::Configuration)?;
            let identity = successor
                .participants()
                .get(usize::from(producer))
                .ok_or(TransitionError::Configuration)?;
            let source = slots.get(identity.as_ref()).copied();
            if let Some(old) = source
                && protocol.payment_chain(old) != successor.parameters().payment_chain(chain)
            {
                return Err(TransitionError::Configuration);
            }
            sources.push(source);
            since.push(
                source
                    .and_then(|old| protocol.producer_since(old))
                    .unwrap_or(successor.epoch()),
            );
        }
        let next = successor.successor_verifier(&since);
        if !next.parameters().fits_suite::<N, H::Digest>() {
            return Err(TransitionError::Configuration);
        }
        let closing_limit = current
            .codec_config()
            .max_artifact_bytes::<S, H::Digest>()
            .ok_or(TransitionError::Overflow)?
            .get();
        let witness_limit = next
            .codec_config()
            .max_artifact_bytes::<N, H::Digest>()
            .ok_or(TransitionError::Overflow)?
            .get();
        Ok(Self {
            protocol,
            current,
            next,
            sources,
            closing_limit,
            witness_limit,
        })
    }

    /// Old producer slots in successor chain order for [Protocol::open_successor].
    pub fn sources(&self) -> &[Option<ChainId>] {
        &self.sources
    }

    /// Upper bound on the encoded pair, excluding resolver framing.
    pub fn max_size(&self) -> Result<usize, TransitionError> {
        self.closing_limit
            .checked_add(self.witness_limit)
            .and_then(|size| size.checked_add(2 * UInt::<u32>::MAX_ENCODE_SIZE))
            .ok_or(TransitionError::Overflow)
    }

    pub(super) fn answer(&self) -> Answer<H::Digest> {
        Answer {
            closing: (self.current.codec_config(), self.closing_limit),
            witness: (self.next.codec_config(), self.witness_limit),
            predecessor: self.protocol.predecessor(),
        }
    }

    /// Authenticate a local or remote pair before requesting any ancestry.
    /// Any successor L-QC naming the exact closing certificate suffices.
    pub fn verify(
        &self,
        close: Bytes,
        witness: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<Boundary<H, S>, TransitionError> {
        let (closing, proof) = self.answer().open::<H, S, N>(close, witness.clone())?;
        let unverified =
            TransitionError::unverified::<H, N>(&self.next, || Artifact::Lqc(proof.clone()));
        let closing = match self.closing(closing, rng, strategy) {
            Ok(closing) => closing,
            Err(TransitionError::Missing) => {
                // A proven mismatch in the witness takes precedence over missing
                // closing material so faulty suppliers remain attributable.
                if unverified == TransitionError::Proof
                    && self
                        .next
                        .verify_standalone_lqc::<H>(rng, &proof, strategy)
                        .is_none()
                {
                    return Err(TransitionError::Proof);
                }
                return Err(TransitionError::Missing);
            }
            Err(err) => return Err(err),
        };
        self.next
            .verify_standalone_lqc::<H>(rng, &proof, strategy)
            .ok_or(unverified)?;
        Ok(Boundary { closing, witness })
    }

    /// Authenticate a candidate before the successor has selected an ending. Use
    /// a live observer's proof, [Mailbox::fetch_closing] after a missed close, or
    /// [Mailbox::fetch_certificate] for a specific opening proposal.
    pub fn closing(
        &self,
        closing: Lqc<S, H::Digest>,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<Closing<H, S>, TransitionError> {
        let verifier =
            Candidate::verify::<H, S>(self.protocol, self.current, &closing, rng, strategy)?;
        let codec = self.current.codec_config();
        let id = verifier.id();
        let fact = FinalTips::from_lqc::<H, S>(&closing, codec)
            .and_then(|tips| {
                tips.fact(
                    FinalityId::Lqc(id),
                    DigestedLeader::new::<H>(closing.leader()),
                    codec.view_quorum(),
                    codec,
                )
            })
            .map_err(|_| TransitionError::Proof)?;
        let proof =
            LqcProof::new(id, Arc::new(Artifact::Lqc(closing))).ok_or(TransitionError::Proof)?;
        Ok(Closing {
            verifier,
            ordering: ordering_commitment::<H>(
                self.protocol,
                genesis_history::<H>(self.protocol.genesis()),
            ),
            proof,
            fact,
        })
    }
}

/// A selected closing certificate whose segment and payment data still need recovery.
pub struct Boundary<H: Hasher, S: Scheme> {
    closing: Closing<H, S>,
    witness: Bytes,
}

impl<H: Hasher, S: Scheme> Boundary<H, S> {
    /// Recover the exact candidate selected by the returned successor witness.
    pub async fn recover<B: Body<H>>(
        self,
        segment: &mut Mailbox<H, S, B>,
    ) -> Result<(Arc<Candidate<H::Digest>>, Bytes), Error> {
        Ok((self.closing.recover(segment).await?, self.witness))
    }
}

/// A verified old-epoch close. Several candidates can share one frozen prefix.
pub struct Closing<H: Hasher, S: Scheme> {
    verifier: CandidateVerifier<H>,
    ordering: H::Digest,
    proof: LqcProof<S, H::Digest>,
    fact: FinalityFact<H::Digest>,
}

impl<H: Hasher, S: Scheme> Closing<H, S> {
    /// Resolve certified ancestry, retain payment bodies, and wait for durable
    /// acknowledgement of the frozen record. The application must also keep the
    /// candidate proof and verify its execution dependencies before voting.
    /// Only a selected [Handoff] delivers payments beyond the frozen prefix.
    pub async fn recover<B: Body<H>>(
        self,
        segment: &mut Mailbox<H, S, B>,
    ) -> Result<Arc<Candidate<H::Digest>>, Error> {
        if segment.ordering != self.ordering {
            return Err(TransitionError::Configuration.into());
        }
        segment.retain_closing(self.proof, self.fact).await?;
        let mut verifier = self.verifier;
        while let Some(wanted) = verifier.wants() {
            let block = segment.fetch_block(wanted).await?;
            verifier.supply(block.header())?;
        }
        let candidate = verifier.finish()?;
        for range in candidate.tail_ranges() {
            let mut next = range.tip();
            while next.height() > range.floor().height() {
                let block = segment.fetch_block(next).await?;
                segment.subscribe_block(next).await?;
                next = block.header().parent_ref();
            }
            if next != range.floor() {
                return Err(TransitionError::Conflict.into());
            }
        }

        let frozen = OutputIndex::new(candidate.through() - candidate.tail_len());
        let mut progress = segment.progress().await?;
        while progress.acknowledged != frozen
            || progress.closed_history != Some(candidate.history())
        {
            if progress.acknowledged > frozen {
                return Err(TransitionError::Conflict.into());
            }
            progress = segment.subscribe_progress(progress).await?;
        }
        Ok(candidate)
    }
}

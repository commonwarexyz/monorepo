//! Exchange votes and repair an exact range for one committee.
//!
//! Give each epoch its own channels, signing scheme and archive. The authenticated
//! schedule assigns each height to one epoch. Keep driving the old range while
//! the next committee starts. Retain signing inputs and keys until every required
//! proof is durable, and serve old proofs while peers still need them.
//!
//! Before retiring a key, freeze the complete, nonempty list of ranges that
//! depend on it. Call [verify_range] for each range in the authenticated
//! schedule. Keep the archives through retirement. If retirement stops
//! before the key is erased, repeat these checks on restart.
//! Before disconnecting the old committee, give lagging peers reachable
//! replicas that serve the historical proofs with the original verifier.
//!
//! Votes, requests and proofs have separate quotas. A request names an epoch
//! and height. A delayed proof remains useful as long as that position is missing.
//! Reserve capacity for each honest peer on all three channels. Size messages for
//! the largest encoded vote and proof reply of the committee.
//!
//! Each round sends at most one proof request to each peer. Each peer answers
//! a requester at most once per round. Only queue replies for proofs that are
//! already durable. The oldest such request takes precedence over a vote.
//! Budget for round trips, signature checks and storage when sizing the window.
//! Startup verifies the archive from the beginning of the supplied range.
//! The driver checks at most one window between event polls. It checks a
//! height on disk before signing, requesting or serving that height.

use super::{
    History,
    budget::{Budget, Lane, Permit},
    scheme::Scheme,
    types::{Ack, Certificate, Item},
};
use crate::types::{Epoch, Height};
use bytes::Bytes;
use commonware_codec::{Copying, Decode, DecodeExt, Encode, Read, ReadExt};
use commonware_cryptography::Digest;
use commonware_macros::select;
use commonware_p2p::{Blocker, CheckedSender as _, Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Supervisor, utils::reschedule};
use commonware_utils::{Array, NonZeroDuration, futures::try_join_all, ordered::Set};
use futures::{FutureExt as _, Stream, StreamExt, future, stream};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    num::NonZeroU8,
    ops::RangeInclusive,
    pin::pin,
};
use thiserror::Error;

/// Reads exact proofs while the archive owner commits the next batch.
///
/// Reads must see all commits completed before the lookup started, including
/// commits made after this reader was created. A reader may see a write
/// before it is durable. The driver serves only confirmed heights.
pub trait Reader<S: Scheme<D>, D: Digest>: Send + Sync {
    /// A failed proof read.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Look up a proof without waiting for the writer or blocking its progress.
    fn get(
        &self,
        height: Height,
    ) -> impl Future<Output = Result<Option<Certificate<S, D>>, Self::Error>> + Send;
}

/// Durable proofs for one committee, chain and signing schedule.
///
/// Reopen the archive after a failed or interrupted commit. A recovered entry
/// must be durable before the driver confirms it to the window. Reads of a
/// committed height must keep returning the same proof while the driver runs.
pub trait Archive<S: Scheme<D>, D: Digest>: Sized + Send + Sync {
    /// A failed proof read or batch write.
    type Error: std::error::Error + Send + Sync + 'static;

    /// A read handle that remains usable across commits.
    type Reader: Reader<S, D, Error = Self::Error>;

    /// Share the archive's published proofs with the exchange.
    fn reader(&self) -> Self::Reader;

    /// Returns only after the entire batch is durable.
    fn commit(
        self,
        proofs: Vec<Certificate<S, D>>,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;
}

/// Why an archive could not establish coverage of a signing range.
#[derive(Debug, Error)]
pub enum CoverageError<E> {
    /// The schedule supplied an empty range.
    #[error("empty signing range")]
    Empty,
    /// The archive has no durable certificate at this height.
    #[error("missing certificate at {0}")]
    Missing(Height),
    /// The certificate has the wrong epoch, height or signature.
    #[error("invalid certificate at {0}")]
    Invalid(Height),
    /// The archive could not read this height.
    #[error("failed to read certificate at {0}: {1}")]
    Storage(Height, #[source] E),
}

/// Verify every durable certificate in an inclusive signing range.
///
/// Take the epoch, range and namespace-bound verifier from the authenticated
/// schedule. Keep the archive immutable during the scan. Success covers only
/// this range. A key shared across ranges requires a successful check of each.
///
/// The scan can read ahead by up to seven heights. It reports the first
/// error in height order, including a bad signature before a later read error.
pub async fn verify_range<S, D, A>(
    rng: &mut (impl CryptoRng + Send),
    archive: &A,
    epoch: Epoch,
    range: RangeInclusive<Height>,
    verifier: &S,
    strategy: &impl Strategy,
) -> Result<(), CoverageError<A::Error>>
where
    S: Scheme<D>,
    D: Digest,
    A: Archive<S, D>,
{
    if range.is_empty() {
        return Err(CoverageError::Empty);
    }
    // Limit each group to 64 KiB of encoded certificates. Use the vote
    // batching preference as a hint to avoid reading ahead for scalar schemes.
    const BATCH: usize = 8;
    let batchable = range.start() != range.end()
        && S::is_batchable()
        && u32::try_from(verifier.participants().len())
            .is_ok_and(|n| S::max_certificate_size(n) <= 64 * 1024 / BATCH);
    let reader = archive.reader();
    let mut batch = Vec::new();
    for index in range.start().get()..=range.end().get() {
        let height = Height::new(index);
        // In-memory archives can complete every read without yielding.
        if height != *range.start() {
            reschedule().await;
        }
        if !batchable {
            checked(rng, &reader, epoch, height, verifier, strategy)
                .await?
                .ok_or(CoverageError::Missing(height))?;
            continue;
        }

        let error = match reader.get(height).await {
            Ok(Some(proof)) if proof.item.epoch == epoch && proof.item.height == height => {
                batch.push(proof);
                None
            }
            Ok(Some(_)) => Some(CoverageError::Invalid(height)),
            Ok(None) => Some(CoverageError::Missing(height)),
            Err(err) => Some(CoverageError::Storage(height, err)),
        };
        if batch.len() < BATCH && height != *range.end() && error.is_none() {
            continue;
        }

        // Check earlier signatures before returning a read-ahead error.
        if !batch.is_empty() {
            let pairs: Vec<_> = batch.iter().map(|p| (&p.item, &p.certificate)).collect();
            let valid = verifier.verify_certificates::<_, D>(rng, &pairs, strategy);
            assert_eq!(valid.len(), batch.len());
            if let Some(i) = valid.iter().position(|ok| !ok) {
                return Err(CoverageError::Invalid(batch[i].item.height));
            }
            batch.clear();
        }
        if let Some(err) = error {
            return Err(err);
        }
    }
    Ok(())
}

pub(super) async fn checked<S, D, A>(
    rng: &mut (impl CryptoRng + Send),
    reader: &A,
    epoch: Epoch,
    height: Height,
    verifier: &S,
    strategy: &impl Strategy,
) -> Result<Option<Certificate<S, D>>, CoverageError<A::Error>>
where
    S: Scheme<D>,
    D: Digest,
    A: Reader<S, D>,
{
    let proof = reader
        .get(height)
        .await
        .map_err(|err| CoverageError::Storage(height, err))?;
    if let Some(proof) = &proof
        && (proof.item.epoch != epoch
            || proof.item.height != height
            || !proof.verify(rng, verifier, strategy))
    {
        return Err(CoverageError::Invalid(height));
    }
    Ok(proof)
}

/// Reason to stop driving a range.
#[derive(Debug, Error)]
pub enum Error<E> {
    /// A network receiver closed.
    #[error("aggregation channel closed")]
    Closed,
    /// Storage returned an invalid certificate or the wrong position.
    #[error("invalid archived proof at {0}")]
    Archive(Height),
    /// Verified evidence conflicts with execution.
    #[error("divergence at {0}")]
    Diverged(Height),
    /// An archive operation failed.
    #[error("archive operation failed: {0}")]
    Storage(E),
}

/// Transport and scheduling for a single epoch.
///
/// The channels carry native [Ack]s, `(Epoch, Height)` requests and native
/// [Certificate]s respectively. Route them by epoch before decoding signatures.
/// The application supplies a bounded set of authenticated peers.
pub struct Driver<E, T: Sender, R, B, P> {
    /// Timer and verification randomness.
    pub context: E,
    /// Authenticated direct votes.
    pub votes: (T, R),
    /// Requests for missing positions.
    pub requests: (T, R),
    /// Replies from durable storage.
    pub proofs: (T, R),
    /// Share this budget across all active and draining epochs on the node.
    pub budget: Option<Budget>,
    /// Additional authenticated sources for historical proofs. See [Outbound::replicas].
    pub replicas: Set<T::Name>,
    /// Excludes peers that supply malformed or invalid evidence.
    pub blocker: B,
    /// Interval between retry rounds.
    pub retry: NonZeroDuration,
    /// Parallelism for independent heights and signature checks.
    pub strategy: P,
}

// Explicit requests distribute repair across holders. A repeated vote is a
// fallback when the requester did not direct a lookup to this holder.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Demand {
    Request(Height),
    Vote(Height),
}

impl Demand {
    const fn height(self) -> Height {
        match self {
            Self::Request(height) | Self::Vote(height) => height,
        }
    }
}

// A lookup or commit can hold the only I/O permit. Keep polling it while
// recovery or an execution check waits for the same storage.
struct StorageTasks<F: Future> {
    pending: stream::FuturesUnordered<F>,
    ready: VecDeque<F::Output>,
}

impl<F: Future> StorageTasks<F> {
    fn new() -> Self {
        Self {
            pending: stream::FuturesUnordered::new(),
            ready: VecDeque::new(),
        }
    }

    async fn during<T>(&mut self, foreground: impl Future<Output = T>) -> T {
        let mut foreground = pin!(foreground);
        loop {
            select! {
                result = &mut foreground => return result,
                Some(result) = self.pending.next() => self.ready.push_back(result),
            }
        }
    }

    async fn next(&mut self) -> Option<F::Output> {
        if let Some(result) = self.ready.pop_front() {
            return Some(result);
        }
        self.pending.next().await
    }
}

// Keep encoding behind the transport's quota check. Only grouped replies
// allocate a vector, and their reads can finish in any order.
async fn read_reply<S, D, R>(
    reader: &R,
    height: Height,
    end: Height,
    limit: NonZeroU8,
) -> Result<impl FnOnce() -> Bytes + Send, Error<R::Error>>
where
    S: Scheme<D>,
    D: Digest,
    R: Reader<S, D>,
{
    let read = async |h| {
        reader
            .get(h)
            .await
            .map_err(Error::Storage)?
            .ok_or(Error::Archive(h))
    };
    let (single, batch) = if limit == NonZeroU8::MIN {
        (Some(read(height).await?), Vec::new())
    } else {
        let positions = (height.get()..=end.get()).map(Height::new);
        (None, try_join_all(positions.map(read)).await?)
    };
    Ok(move || single.map_or_else(|| batch.encode(), |proof| proof.encode()))
}

/// Authenticated input or a timer tick for one epoch.
pub enum Packet<N> {
    /// A direct vote from its signer.
    Vote(N, Bytes),
    /// An exact proof request.
    Request(N, Bytes),
    /// A proof reply encoded according to [Outbound::PROOFS_PER_REPLY].
    Proof(N, Bytes),
    /// Retry outstanding work and serve queued replies.
    Retry,
    /// A channel closed.
    Closed,
}

/// Sends votes, requests and proofs over independently limited channels.
pub trait Outbound: Send {
    /// Authenticated peer identity.
    type Name: Array;

    /// Maximum certificates per reply. All peers must agree on this setting.
    /// One uses a native [Certificate]. Larger limits use a nonempty encoded
    /// vector of certificates. Size the channel for the largest such vector.
    /// The driver includes a full group only within the durable prefix.
    /// Budget up to this many archive reads per outgoing reply and certificate
    /// verifications per incoming reply. A group larger than the receiving
    /// window wastes bandwidth.
    const PROOFS_PER_REPLY: NonZeroU8 = NonZeroU8::MIN;

    /// Use the same node-wide budget for live and historical recovery.
    fn budget(&self) -> Option<&Budget> {
        None
    }

    /// Additional peers to ask for proofs. The driver reads this set once at startup.
    ///
    /// Supply a bounded set of reachable replicas. Exclude the local transport
    /// identity when the verifier has no participant index. Replicas outside
    /// the committee can serve proofs but cannot contribute votes.
    fn replicas(&self) -> Option<&Set<Self::Name>> {
        None
    }

    /// Broadcast a local vote.
    fn broadcast(&mut self, message: Bytes) -> impl Future<Output = ()> + Send;

    /// Return true if the channel accepted the request for delivery.
    ///
    /// Return promptly on acceptance or refusal. A shared budget lease can
    /// expire during the call. Allow enough time in one lease to try every peer that
    /// can refuse a request. If refusals exhaust the lease, an untried
    /// peer can take the next turn ahead of a peer whose quota refilled.
    fn request(&mut self, peer: Self::Name, message: Bytes) -> impl Future<Output = bool> + Send;

    /// Encode a reply when quota permits. Return true if the channel accepted it.
    fn reply(
        &mut self,
        peer: Self::Name,
        message: impl FnOnce() -> Bytes + Send,
    ) -> impl Future<Output = bool> + Send;

    /// Exclude a peer that sent invalid evidence.
    fn block(&mut self, peer: Self::Name) -> impl Future<Output = ()> + Send;
}

/// Drives the same protocol as [Driver] over caller-supplied channels and timers.
pub struct Exchange<I, O, P> {
    /// Poll all three authenticated channels and retry ticks fairly.
    /// Emit [Packet::Closed] when a channel closes.
    pub packets: I,
    /// Submit messages with per-peer admission feedback.
    pub outbound: O,
    /// Parallelism for signing and verification.
    pub strategy: P,
}

struct Channels<'a, T: Sender, B> {
    budget: Option<&'a Budget>,
    replicas: &'a Set<T::Name>,
    votes: &'a mut T,
    requests: &'a mut T,
    proofs: &'a mut T,
    blocker: &'a mut B,
}

impl<T: Sender, B: Blocker<Name = T::Name>> Outbound for Channels<'_, T, B> {
    type Name = T::Name;

    fn budget(&self) -> Option<&Budget> {
        self.budget
    }

    fn replicas(&self) -> Option<&Set<Self::Name>> {
        Some(self.replicas)
    }

    async fn broadcast(&mut self, message: Bytes) {
        self.votes.send(Recipients::All, message, false);
    }

    async fn request(&mut self, peer: Self::Name, message: Bytes) -> bool {
        !self
            .requests
            .send(Recipients::One(peer), message, false)
            .is_empty()
    }

    async fn reply(&mut self, peer: Self::Name, message: impl FnOnce() -> Bytes + Send) -> bool {
        let Ok(sender) = self.proofs.check(Recipients::One(peer)) else {
            return false;
        };
        sender.send(message(), false).accepted()
    }

    async fn block(&mut self, peer: Self::Name) {
        commonware_p2p::block!(self.blocker, peer, "invalid aggregation message");
    }
}

fn incoming<R: Receiver>(
    receiver: &mut R,
    wrap: fn(R::Name, Bytes) -> Packet<R::Name>,
) -> impl Stream<Item = Packet<R::Name>> + '_ {
    stream::unfold(receiver, move |rx| async move {
        let event = match rx.recv().await {
            Ok((peer, bytes)) => wrap(peer, bytes.into()),
            Err(_) => Packet::Closed,
        };
        Some((event, rx))
    })
}

impl<E, T, R, B, P> Driver<E, T, R, B, P>
where
    E: Clock + CryptoRng + Supervisor,
    T: Sender,
    R: Receiver<Name = T::Name>,
    B: Blocker<Name = T::Name>,
    P: Strategy,
{
    /// Drives a range until `stop` returns true with no writes pending.
    /// The callback can observe durable progress while another batch is ready.
    ///
    /// Supply deterministic, finalized digests through `local`. Notify the driver
    /// when each result becomes available, including results that arrive after
    /// recovery of a proof. Retries also poll active heights that still need a
    /// certificate. Check any execution whose notice is still queued at return
    /// against the archive too. Keep a completed driver running to serve lagging
    /// peers until another source takes over.
    ///
    /// If a pending height is already in the archive, check that the stored proof
    /// has the expected epoch and height before starting. Pass it to
    /// [History::certificate] and stop on error or divergence. Confirm each
    /// matching item with [History::durable].
    ///
    /// On cancellation or error, reopen the archive and recreate the history.
    pub async fn drive<S, D, A>(
        &mut self,
        window: &mut History<S, D>,
        archive: A,
        local: impl Fn(Height) -> Option<D> + Send,
        notices: impl Stream<Item = Height> + Send,
        stop: impl Fn(&History<S, D>) -> bool + Send,
    ) -> Result<A, Error<A::Error>>
    where
        S: Scheme<D, Name = T::Name>,
        D: Digest,
        A: Archive<S, D>,
    {
        let messages = stream::select(
            incoming(&mut self.votes.1, Packet::Vote),
            stream::select(
                incoming(&mut self.requests.1, Packet::Request),
                incoming(&mut self.proofs.1, Packet::Proof),
            ),
        );
        let retry = self.retry.get();
        let ticks = stream::unfold(self.context.child("retry"), move |clock| async move {
            clock.sleep(retry).await;
            Some((Packet::Retry, clock))
        });
        // Preserve in-flight receives and alternate ready sources, including
        // timers. Neither an execution backlog nor a busy peer can monopolize us.
        Exchange {
            packets: stream::select(ticks, messages),
            outbound: Channels {
                budget: self.budget.as_ref(),
                replicas: &self.replicas,
                votes: &mut self.votes.0,
                requests: &mut self.requests.0,
                proofs: &mut self.proofs.0,
                blocker: &mut self.blocker,
            },
            strategy: self.strategy.clone(),
        }
        .drive(
            &mut self.context,
            window,
            archive,
            move |height| future::ready(local(height)),
            notices,
            stop,
        )
        .await
    }
}

impl<I, O, P> Exchange<I, O, P>
where
    O: Outbound,
    I: Stream<Item = Packet<O::Name>> + Send,
    P: Strategy,
{
    /// Collect and serve exact certificates using asynchronous execution and proof reads.
    ///
    /// Supply the same deterministic digests and per-height notifications as [Driver::drive].
    /// Return `None` from `local` if the height has not executed. Waiting for future
    /// execution stops packet processing and retries.
    /// The progress callback sees the durable prefix even when another batch is
    /// ready. Return true to stop when no writes remain.
    /// Reconcile pending proofs with the archive as described in [Driver::drive].
    /// The archive must have one writer. Reopen it after interruption or failure.
    /// Returning drops pending reply reads. Peers retry unanswered requests.
    pub async fn drive<S, D, A, L>(
        mut self,
        rng: &mut (impl CryptoRng + Send),
        window: &mut History<S, D>,
        archive: A,
        mut local: impl FnMut(Height) -> L + Send,
        notices: impl Stream<Item = Height> + Send,
        progress: impl Fn(&History<S, D>) -> bool + Send,
    ) -> Result<A, Error<A::Error>>
    where
        S: Scheme<D, Name = O::Name>,
        D: Digest,
        A: Archive<S, D>,
        L: Future<Output = Option<D>> + Send,
    {
        enum Event<N> {
            Network(Packet<N>),
            Executed(Height),
        }
        let packets = pin!(self.packets.map(Event::Network));
        let notices = pin!(notices.map(Event::Executed).fuse());
        let mut events = stream::select(packets, notices);
        let mut checked = None;
        let reader = archive.reader();
        let mut reads = StorageTasks::new();
        let mut reading = BTreeSet::<O::Name>::new();
        let mut store = Some(archive);
        let mut writes = StorageTasks::new();
        let mut lane = self.outbound.budget().map(Budget::lane);
        let mut requests = BTreeMap::new();
        let mut refused = Vec::new();
        let me = window.scheme.me().map(|member| usize::from(member.index()));
        let committee = window.scheme.participants();
        let replicas = self
            .outbound
            .replicas()
            .into_iter()
            .flatten()
            .filter(|name| committee.position(name).is_none());
        let mut peers: VecDeque<_> = committee
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != me)
            .map(|(_, name)| name)
            .chain(replicas)
            .cloned()
            .zip(0usize..)
            .collect();
        let mut replies = BTreeMap::<O::Name, Demand>::new();
        let mut serve = false;
        let mut sent = BTreeSet::new();
        let mut refresh = true;
        let mut announce = false;
        loop {
            if let Some(conflict) = window.diverged() {
                return Err(Error::Diverged(conflict.height));
            }
            if serve {
                // At most one lookup per peer can span retry rounds.
                for (peer, demand) in replies.extract_if(.., |peer, _| reading.insert(peer.clone()))
                {
                    let height = demand.height();
                    let limit = O::PROOFS_PER_REPLY;
                    let end = window.reply_end(height, limit);
                    let lookup = read_reply::<S, D, _>(&reader, height, end, limit);
                    reads
                        .pending
                        .push(async move { (peer, demand, lookup.await) });
                }
                serve = false;
            }
            if store.is_some() {
                if refresh {
                    let restore =
                        window.restore(rng, &reader, &mut local, &self.strategy, &mut checked);
                    refresh = reads.during(restore).await?;
                    requests.retain(|height, _| window.needs_proof(window.epoch, *height, checked));
                    window.release_if_idle(&mut lane, checked);
                    announce = true;
                }
                if announce {
                    announce = false;
                    sent.retain(|h| window.first().is_some_and(|first| *h >= first));
                    // Under a tight quota every signer must favor the same gap.
                    // Rotating by timer tick can strand signers on disjoint slots.
                    for vote in window.own() {
                        if sent.insert(vote.item.height) {
                            self.outbound.broadcast(vote.encode()).await;
                        }
                    }
                }
                let batch: Vec<_> = window.pending().cloned().collect();
                if progress(window) && batch.is_empty() {
                    return Ok(store.take().unwrap());
                }
                if !batch.is_empty() {
                    let writer = store.take().unwrap();
                    writes.pending.push(async move {
                        let items: Vec<_> = batch.iter().map(|p| p.item.clone()).collect();
                        writer.commit(batch).await.map(|archive| (archive, items))
                    });
                }
            }
            let incoming = async {
                if store.is_none() {
                    // Keep execution notices queued until the batch is durable.
                    Some(events.get_mut().0.next().await)
                } else if refresh {
                    reschedule().await;
                    events.next().now_or_never()
                } else {
                    Some(events.next().await)
                }
            };
            let event = select! {
                Some(result) = writes.next() => {
                    let (archive, items) = result.map_err(Error::Storage)?;
                    for item in items {
                        if reads.during(local(item.height)).await.is_some_and(|digest| digest != item.digest) {
                            return Err(Error::Diverged(item.height));
                        }
                        assert!(window.durable(&item));
                    }
                    store = Some(archive);
                    refresh = true;
                    // A steady stream of ready batches must not starve late execution.
                    let Some(notice) = events.get_mut().1.next().now_or_never().flatten() else {
                        continue;
                    };
                    notice
                },
                Some((peer, demand, result)) = reads.next() => {
                    reading.remove(&peer);
                    if !self.outbound.reply(peer.clone(), result?).await {
                        // A higher-priority request may have arrived during the read.
                        replies
                            .entry(peer)
                            .and_modify(|prior| *prior = (*prior).min(demand))
                            .or_insert(demand);
                    }
                    continue;
                },
                event = incoming => {
                    let Some(event) = event else { continue };
                    event.ok_or(Error::Closed)?
                },
            };
            let event = match event {
                Event::Network(packet) => packet,
                Event::Executed(height) => {
                    if window.archived(height) {
                        let proof = reads
                            .during(reader.get(height))
                            .await
                            .map_err(Error::Storage)?
                            .ok_or(Error::Archive(height))?;
                        if reads
                            .during(local(height))
                            .await
                            .is_some_and(|digest| digest != proof.item.digest)
                        {
                            return Err(Error::Diverged(height));
                        }
                    } else if window.first().is_some_and(|first| height >= first)
                        && Some(height) <= checked
                        && let Some(digest) = reads.during(local(height)).await
                    {
                        announce = window.local(height, digest, &self.strategy);
                        window.release_if_idle(&mut lane, checked);
                        if !window.needs_proof(window.epoch, height, checked) {
                            requests.remove(&height);
                        }
                    }
                    continue;
                }
            };
            let (peer, demand) = match event {
                Packet::Retry => {
                    serve = true;
                    sent.clear();
                    refresh = true;
                    // Stripe gaps across peers, at most one request per peer.
                    // Advance a peer's cursor only when its quota admits a send.
                    // A periodic quota can otherwise skip the first gap forever.
                    let missing: Vec<_> = window
                        .missing()
                        .take_while(|h| Some(*h) <= checked)
                        .take(peers.len())
                        .collect();
                    requests.clear();
                    let mut permit = None;
                    // Move accepted peers to the back. A refused peer keeps
                    // its place so a silent peer cannot take every open turn.
                    let mut accepted = 0;
                    for _ in 0..peers.len() {
                        if accepted == missing.len() {
                            break;
                        }
                        // Reuse credit after a refusal unless the lease expired.
                        if let Some(lane) = &mut lane
                            && permit.as_ref().is_none_or(Permit::expired)
                        {
                            permit = lane.acquire(accepted == 0);
                            if permit.is_none() {
                                // If refusals consumed the entire lease, give
                                // untried peers the next turn.
                                if accepted == 0 {
                                    peers.extend(refused.drain(..));
                                }
                                break;
                            }
                        }
                        let (peer, offset) = peers.pop_front().unwrap();
                        let height = missing[offset % missing.len()];
                        if self
                            .outbound
                            .request(peer.clone(), (window.epoch, height).encode())
                            .await
                        {
                            accepted += 1;
                            if let Some(permit) = permit.take() {
                                // Peers can share a cursor after a quota refusal.
                                // Keep each send charged until this gap closes.
                                requests.entry(height).or_insert_with(Vec::new).push(permit);
                            }
                            peers.push_back((peer, offset.wrapping_add(1)));
                        } else {
                            refused.push((peer, offset));
                        }
                    }
                    while let Some(peer) = refused.pop() {
                        peers.push_front(peer);
                    }
                    continue;
                }
                Packet::Closed => return Err(Error::Closed),
                Packet::Vote(peer, bytes) => {
                    if Epoch::read(&mut Copying(bytes.as_ref()))
                        .is_ok_and(|epoch| epoch != window.epoch)
                    {
                        continue;
                    }
                    let Ok(vote) = Ack::<S, D>::decode(bytes) else {
                        self.outbound.block(peer).await;
                        continue;
                    };
                    let height = vote.item.height;
                    let result = window.ack(rng, &peer, vote, &self.strategy);
                    window.release_if_idle(&mut lane, checked);
                    if !requests.is_empty() && !window.needs_proof(window.epoch, height, checked) {
                        requests.remove(&height);
                    }
                    let Ok(invalid) = result else {
                        self.outbound.block(peer).await;
                        continue;
                    };
                    for signer in invalid {
                        let name = window.scheme.participants()[usize::from(signer)].clone();
                        self.outbound.block(name).await;
                    }
                    (peer, Demand::Vote(height))
                }
                Packet::Request(peer, bytes) => {
                    let Ok((epoch, height)) = <(Epoch, Height)>::decode(bytes) else {
                        self.outbound.block(peer).await;
                        continue;
                    };
                    if epoch != window.epoch {
                        continue;
                    }
                    (peer, Demand::Request(height))
                }
                Packet::Proof(peer, bytes) => {
                    let limit = usize::from(O::PROOFS_PER_REPLY.get());
                    let decoded = if limit == 1 {
                        let mut header = Copying(bytes.as_ref());
                        let Ok((epoch, height)) =
                            <(Epoch, Height)>::read_cfg(&mut header, &((), ()))
                        else {
                            self.outbound.block(peer).await;
                            continue;
                        };
                        if !window.needs_proof(epoch, height, checked) {
                            continue;
                        }
                        let cfg = window.scheme.certificate_codec_config();
                        Certificate::<S, D>::decode_cfg(bytes, &cfg)
                            .map(|proof| (Some(proof), Vec::new()))
                    } else {
                        let cfg = window.scheme.certificate_codec_config();
                        Vec::<Certificate<S, D>>::decode_cfg(bytes, &((1..=limit).into(), cfg))
                            .map(|proofs| (None, proofs))
                    };
                    let Ok((single, batch)) = decoded else {
                        self.outbound.block(peer).await;
                        continue;
                    };
                    for proof in single.into_iter().chain(batch) {
                        let Item {
                            epoch,
                            height,
                            digest,
                        } = proof.item;
                        if limit > 1 && !window.needs_proof(epoch, height, checked) {
                            continue;
                        }
                        if window.certificate(rng, proof, &self.strategy).is_err() {
                            self.outbound.block(peer).await;
                            break;
                        }
                        requests.remove(&height);
                        window.release_if_idle(&mut lane, checked);
                        let execution = writes.during(reads.during(local(height))).await;
                        if execution.is_some_and(|d| d != digest) {
                            return Err(Error::Diverged(height));
                        }
                    }
                    continue;
                }
            };
            // A gap must not displace a reply we can serve.
            if !window.archived(demand.height()) {
                continue;
            }
            replies
                .entry(peer)
                .and_modify(|earliest| *earliest = (*earliest).min(demand))
                .or_insert(demand);
        }
    }
}

impl<S: Scheme<D>, D: Digest> History<S, D> {
    // Release a queued turn before waiting on storage or the transport.
    fn release_if_idle(&self, lane: &mut Option<Lane>, checked: Option<Height>) {
        if let Some(lane) = lane
            && lane.queued
            && !self.missing().any(|height| Some(height) <= checked)
        {
            lane.cancel();
        }
    }

    // Check one window per turn. Filling a gap may expose more archived positions.
    async fn restore<A: Reader<S, D>, L: Future<Output = Option<D>> + Send>(
        &mut self,
        rng: &mut (impl CryptoRng + Send),
        archive: &A,
        local: &mut (impl FnMut(Height) -> L + Send),
        strategy: &impl Strategy,
        checked: &mut Option<Height>,
    ) -> Result<bool, Error<A::Error>> {
        let mut ready = BTreeMap::new();
        for height in self.missing().collect::<Vec<_>>() {
            if Some(height) > *checked {
                let proof = archive.get(height).await.map_err(Error::Storage)?;
                *checked = Some(height);
                if let Some(proof) = proof {
                    let item = proof.item.clone();
                    if item.epoch != self.epoch
                        || item.height != height
                        || self.certificate(rng, proof, strategy).is_err()
                    {
                        return Err(Error::Archive(height));
                    }
                    if self.diverged().is_some()
                        || local(height)
                            .await
                            .is_some_and(|digest| digest != item.digest)
                    {
                        return Err(Error::Diverged(height));
                    }
                    assert!(self.durable(&item));
                    continue;
                }
            }
            if let Some(digest) = local(height).await {
                ready.insert(height, digest);
            }
        }
        self.admit(|height| ready.get(&height).copied(), strategy);
        if let Some(conflict) = self.diverged() {
            return Err(Error::Diverged(conflict.height));
        }
        Ok(self.missing().any(|height| Some(height) > *checked))
    }
}

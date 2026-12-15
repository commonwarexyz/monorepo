//! Exchange votes and repair an exact range for one committee.
//!
//! Give each epoch its own channels, signing scheme and archive. The authenticated
//! schedule assigns each height to one epoch. Keep driving the old range while
//! the next committee starts. Retain signing inputs and keys until every required
//! proof is durable, and serve old proofs while peers still need them.
//!
//! Votes, requests and proofs have separate quotas. A request names an epoch
//! and height. A delayed proof remains useful as long as that position is missing.
//! Reserve capacity for each honest peer on all three channels. Size messages for
//! the largest encoded vote and certificate of the committee.
//!
//! Each round requests up to one missing proof per authority. Each authority
//! answers at most once per peer per round. The oldest explicit request takes
//! precedence over a vote so that different peers can repair different gaps.
//! Budget for round trips, signature checks and storage when sizing the window.
//! Startup verifies the archive from the beginning of the supplied range.

use super::{
    History,
    scheme::Scheme,
    types::{Ack, Certificate},
};
use crate::types::{Epoch, Height};
use commonware_codec::{Copying, Decode, DecodeExt, Encode, Read, ReadExt};
use commonware_cryptography::Digest;
use commonware_macros::select;
use commonware_p2p::{Blocker, CheckedSender as _, Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, IoBuf, Supervisor};
use commonware_utils::NonZeroDuration;
use futures::{Stream, StreamExt, future, stream};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    pin::pin,
};
use thiserror::Error;

/// Durable proofs for one committee, chain and signing schedule.
///
/// Reopen the archive after a failed or interrupted commit. A recovered entry
/// must be durable before the driver confirms it to the window.
pub trait Archive<S: Scheme<D>, D: Digest>: Sized + Send {
    /// A failed batch write.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Looks up the exact proof, including after collection completes.
    fn get(&self, height: Height) -> Option<&Certificate<S, D>>;

    /// Returns only after the entire batch is durable.
    fn commit(
        self,
        proofs: Vec<Certificate<S, D>>,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;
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
    /// The archive failed to commit.
    #[error("could not persist proofs: {0}")]
    Storage(E),
}

/// Transport and scheduling for a single epoch.
///
/// The channels carry native [Ack]s, `(Epoch, Height)` requests and native
/// [Certificate]s respectively. Route them by epoch before decoding signatures.
/// The application supplies a bounded set of authenticated peers.
pub struct Driver<E, T, R, B, P> {
    /// Timer and verification randomness.
    pub context: E,
    /// Authenticated direct votes.
    pub votes: (T, R),
    /// Requests for missing positions.
    pub requests: (T, R),
    /// Replies from durable storage.
    pub proofs: (T, R),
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

enum Event<N> {
    Vote(N, IoBuf),
    Request(N, IoBuf),
    Proof(N, IoBuf),
    Notice(Height),
    Retry,
    Closed,
}

fn incoming<R: Receiver>(
    receiver: &mut R,
    wrap: fn(R::Name, IoBuf) -> Event<R::Name>,
) -> impl Stream<Item = Event<R::Name>> + '_ {
    stream::unfold(receiver, move |rx| async move {
        let event = match rx.recv().await {
            Ok((peer, bytes)) => wrap(peer, bytes),
            Err(_) => Event::Closed,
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
    /// Drives a range until `stop` returns true after all pending writes finish.
    ///
    /// Supply deterministic, finalized digests through `local`. Notify the driver
    /// when each result becomes available, including results that arrive after
    /// recovery of a proof. Retries also poll active heights. Check any execution
    /// whose notice is still queued at return against the archive too. Keep a completed driver
    /// running to serve lagging peers until another source takes over.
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
            incoming(&mut self.votes.1, Event::Vote),
            stream::select(
                incoming(&mut self.requests.1, Event::Request),
                incoming(&mut self.proofs.1, Event::Proof),
            ),
        );
        let retry = self.retry.get();
        let ticks = stream::unfold(self.context.child("retry"), move |clock| async move {
            clock.sleep(retry).await;
            Some((Event::Retry, clock))
        });
        // Preserve in-flight receives and alternate ready sources, including
        // timers. Neither an execution backlog nor a busy peer can monopolize us.
        let mut packets = pin!(stream::select(ticks, messages));
        let notices = pin!(notices.map(Event::Notice));
        let mut events = stream::select(packets.as_mut(), notices);
        let mut store = Some(archive);
        let mut writes = stream::FuturesUnordered::new();
        let mut turn = 0usize;
        let mut offsets: Vec<_> = (0..window.scheme.participants().len()).collect();
        let mut replies = BTreeMap::<T::Name, Demand>::new();
        let mut serve = false;
        let mut sent = BTreeSet::new();
        let mut refresh = true;
        loop {
            if let Some(conflict) = window.diverged() {
                return Err(Error::Diverged(conflict.height));
            }
            if let Some(archive) = store.as_ref() {
                if serve {
                    replies.retain(|peer, demand| {
                        let (Demand::Request(height) | Demand::Vote(height)) = *demand;
                        let Some(proof) = archive.get(height) else {
                            return false;
                        };
                        let Ok(sender) = self.proofs.0.check(Recipients::One(peer.clone())) else {
                            // Preserve the oldest request until the quota refills.
                            return true;
                        };
                        let _ = sender.send(proof.encode(), false);
                        false
                    });
                    serve = false;
                }
                if refresh {
                    window.restore(&mut self.context, archive, &local, &self.strategy)?;
                    sent.retain(|h| window.first().is_some_and(|first| *h >= first));
                    // Under a tight quota every signer must favor the same gap.
                    // Rotating by timer tick can strand signers on disjoint slots.
                    for vote in window.own() {
                        if sent.insert(vote.item.height) {
                            self.votes.0.send(Recipients::All, vote.encode(), false);
                        }
                    }
                    refresh = false;
                }
                let batch: Vec<_> = window.pending().cloned().collect();
                if !batch.is_empty() {
                    let writer = store.take().unwrap();
                    writes.push(async move {
                        let items: Vec<_> = batch.iter().map(|p| p.item.clone()).collect();
                        writer.commit(batch).await.map(|archive| (archive, items))
                    });
                } else if stop(window) {
                    return Ok(store.take().unwrap());
                }
            }
            let commit = if writes.is_empty() {
                future::Either::Left(future::pending())
            } else {
                future::Either::Right(writes.next())
            };
            let event = if store.is_some() {
                future::Either::Left(events.next())
            } else {
                // A notice for an already retired height needs the archive.
                future::Either::Right(events.get_mut().0.next())
            };
            let event = select! {
                result = commit => {
                    let (archive, items) = result.unwrap().map_err(Error::Storage)?;
                    for item in items {
                        if local(item.height).is_some_and(|digest| digest != item.digest) {
                            return Err(Error::Diverged(item.height));
                        }
                        assert!(window.durable(&item));
                    }
                    store = Some(archive);
                    refresh = true;
                    continue;
                },
                event = event => event.unwrap(),
            };
            let (peer, demand) = match event {
                Event::Retry => {
                    serve = true;
                    sent.clear();
                    refresh = true;
                    // Stripe gaps across peers, at most one request per peer.
                    // Advance a peer's cursor only when its quota admits a send.
                    // A periodic quota can otherwise skip the first gap forever.
                    let peers = window.scheme.participants();
                    let missing: Vec<_> = window.missing().take(peers.len()).collect();
                    for i in 0..missing.len() {
                        let index = turn.wrapping_add(i) % peers.len();
                        let offset = &mut offsets[index];
                        let height = missing[*offset % missing.len()];
                        let accepted = self.requests.0.send(
                            Recipients::One(peers[index].clone()),
                            (window.epoch, height).encode(),
                            false,
                        );
                        if !accepted.is_empty() {
                            *offset = offset.wrapping_add(1);
                        }
                    }
                    turn = turn.wrapping_add(1);
                    continue;
                }
                Event::Notice(height) => {
                    if let Some(proof) = store.as_ref().unwrap().get(height)
                        && local(height).is_some_and(|digest| digest != proof.item.digest)
                    {
                        return Err(Error::Diverged(height));
                    }
                    refresh = true;
                    continue;
                }
                Event::Closed => return Err(Error::Closed),
                Event::Vote(peer, bytes) => {
                    if Epoch::read(&mut Copying(bytes.as_ref()))
                        .is_ok_and(|epoch| epoch != window.epoch)
                    {
                        continue;
                    }
                    let Ok(vote) = Ack::<S, D>::decode(bytes) else {
                        commonware_p2p::block!(self.blocker, peer, "malformed vote");
                        continue;
                    };
                    let height = vote.item.height;
                    match window.optimistic_ack(&mut self.context, &peer, vote, &self.strategy) {
                        Err(_) => {
                            commonware_p2p::block!(self.blocker, peer, "invalid vote");
                            continue;
                        }
                        Ok(invalid) => {
                            for signer in invalid {
                                let name =
                                    window.scheme.participants()[usize::from(signer)].clone();
                                commonware_p2p::block!(self.blocker, name, "invalid vote in batch");
                            }
                        }
                    }
                    (peer, Demand::Vote(height))
                }
                Event::Request(peer, bytes) => {
                    let Ok((epoch, height)) = <(Epoch, Height)>::decode(bytes) else {
                        commonware_p2p::block!(self.blocker, peer, "malformed request");
                        continue;
                    };
                    if epoch != window.epoch {
                        continue;
                    }
                    (peer, Demand::Request(height))
                }
                Event::Proof(peer, bytes) => {
                    let mut header = Copying(bytes.as_ref());
                    let Ok((epoch, height)) = <(Epoch, Height)>::read_cfg(&mut header, &((), ()))
                    else {
                        commonware_p2p::block!(self.blocker, peer, "malformed proof header");
                        continue;
                    };
                    if epoch != window.epoch || !window.missing().any(|h| h == height) {
                        continue;
                    }
                    let cfg = window.scheme.certificate_codec_config();
                    let Ok(proof) = Certificate::<S, D>::decode_cfg(bytes, &cfg) else {
                        commonware_p2p::block!(self.blocker, peer, "malformed proof");
                        continue;
                    };
                    let digest = proof.item.digest;
                    if window
                        .certificate(&mut self.context, proof, &self.strategy)
                        .is_err()
                    {
                        commonware_p2p::block!(self.blocker, peer, "invalid proof");
                    } else if local(height).is_some_and(|d| d != digest) {
                        return Err(Error::Diverged(height));
                    }
                    continue;
                }
            };
            replies
                .entry(peer)
                .and_modify(|earliest| *earliest = (*earliest).min(demand))
                .or_insert(demand);
        }
    }
}

impl<S: Scheme<D>, D: Digest> History<S, D> {
    fn restore<A: Archive<S, D>>(
        &mut self,
        rng: &mut impl CryptoRng,
        archive: &A,
        local: &impl Fn(Height) -> Option<D>,
        strategy: &impl Strategy,
    ) -> Result<(), Error<A::Error>> {
        // Filling a gap can open more archived positions, even at width one.
        loop {
            let first = self.first();
            for height in self.missing().collect::<Vec<_>>() {
                let Some(proof) = archive.get(height) else {
                    continue;
                };
                if proof.item.epoch != self.epoch
                    || proof.item.height != height
                    || self.certificate(rng, proof.clone(), strategy).is_err()
                {
                    return Err(Error::Archive(height));
                }
                if self.diverged().is_some()
                    || local(height).is_some_and(|digest| digest != proof.item.digest)
                {
                    return Err(Error::Diverged(height));
                }
                assert!(self.durable(&proof.item));
            }
            if self.first() == first {
                break;
            }
        }
        self.admit(local, strategy);
        if let Some(conflict) = self.diverged() {
            return Err(Error::Diverged(conflict.height));
        }
        Ok(())
    }
}

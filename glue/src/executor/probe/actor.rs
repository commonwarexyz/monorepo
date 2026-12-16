//! The probe actor.

use super::{
    Checkpoint, Sampled, Source,
    mailbox::{Mailbox, Message},
    wire,
};
use crate::{executor::checkpoints, probe::sample::Sample};
use bytes::{Buf as _, Bytes};
use commonware_actor::mailbox::{self as actor_mailbox, Policy, Receiver as MailboxReceiver};
use commonware_codec::{Codec, Copying, Decode as _, Encode as _, Read, ReadExt as _};
use commonware_consensus::{
    Block, Heightable as _, Roundable,
    aggregation::scheme::Scheme,
    types::{Height, OutputIndex},
};
use commonware_cryptography::{Digested, Digestible as _};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, ContextCell, Error as RuntimeError, Handle, IoBuf, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_utils::{
    NonZeroDuration,
    channel::{fallible::OneshotExt as _, oneshot},
    futures::Pool,
};
use futures::future::{self, Either};
use rand_core::CryptoRng;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::{NonZeroU64, NonZeroUsize},
};
use tracing::{debug, warn};

type Verifications<P, R> = Pool<'static, (P, Option<R>)>;

/// Configuration of a [`Probe`].
pub struct Config<E, S, B, F, T, K>
where
    S: Scheme<B::Digest>,
    B: Block + Codec,
    F: Codec,
{
    /// The runtime context.
    pub context: E,
    /// Verifies checkpoint certificates. Its participants are the validators a sample asks.
    pub scheme: S,
    /// Strategy for verifying certificates.
    pub strategy: T,
    /// Blocks peers that send invalid messages.
    pub blocker: K,
    /// Codec configuration of executed blocks.
    pub block_codec: B::Cfg,
    /// Codec configuration of floors.
    pub floor_codec: F::Cfg,
    /// How long a sample waits for enough replies before asking the rest again.
    pub retry_timeout: NonZeroDuration,
    /// The largest response this node serves, at most the channel's maximum message size.
    pub max_response_size: NonZeroUsize,
    /// Capacity of the probe's mailbox.
    pub mailbox_size: NonZeroUsize,
}

/// The response this node serves, for the checkpoint it names.
struct Served {
    /// Height of the checkpoint.
    checkpoint: Height,
    /// The encoded response, or `None` if it is too large to serve.
    response: Option<Bytes>,
}

/// Samples validators for the newest checkpoint, and serves this node's checkpoint to peers.
///
/// See the [module documentation](super).
pub struct Probe<E, S, B, F, T, K>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: Scheme<B::Digest>,
    B: Block + Codec,
    F: Roundable + Codec + Clone + Send + Sync + 'static,
    T: Strategy,
    K: Blocker<PublicKey = S::PublicKey>,
{
    context: ContextCell<E>,
    /// Requests for samples, until every [`Mailbox`] is dropped.
    mailbox: Option<MailboxReceiver<Message<S, B, F>>>,
    scheme: S,
    strategy: T,
    blocker: K,
    codec: <wire::Message<S, B, F> as Read>::Cfg,
    retry_timeout: NonZeroDuration,
    max_response_size: NonZeroUsize,
    /// Callers awaiting the sample in progress.
    subscribers: Vec<oneshot::Sender<Sampled<S, B, F>>>,
    /// The floor bound to send on every retry of this sample.
    at_most: Option<OutputIndex>,
    sample: Sample<S::PublicKey, Checkpoint<S, B, F>>,
    /// One outstanding floor request or unverified floor per validator. A slow validator
    /// may be the only one that still has a usable floor when the sample completes.
    repair: BTreeMap<S::PublicKey, Option<F>>,
    /// Certificate checks owned by the sample in progress. Cancellation drops their task guards.
    verifications: Verifications<S::PublicKey, Checkpoint<S, B, F>>,
    /// The response this node serves, once it has a certified checkpoint.
    served: Option<Served>,
    /// Builds the response for a newer checkpoint, if one is being built.
    refresh: Option<Handle<Option<Served>>>,
    /// Bounded requests use one source lookup at a time. The active peer stays at the front.
    lookups: VecDeque<(S::PublicKey, OutputIndex)>,
    pending: BTreeSet<S::PublicKey>,

    samples_started: Counter,
    samples_completed: Counter,
    replies_recorded: Counter,
    replies_ignored: Counter,
    peers_blocked: Counter,
    requests_served: Counter,
    responses_too_large: Counter,
}

impl<E, S, B, F, T, K> Probe<E, S, B, F, T, K>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: Scheme<B::Digest>,
    B: Block + Codec,
    F: Roundable + Codec + Clone + Send + Sync + 'static,
    T: Strategy,
    K: Blocker<PublicKey = S::PublicKey>,
{
    /// Creates the probe and its [`Mailbox`].
    pub fn new(config: Config<E, S, B, F, T, K>) -> (Self, Mailbox<S, B, F>) {
        let (sender, mailbox) =
            actor_mailbox::new(config.context.child("mailbox"), config.mailbox_size);
        let codec =
            wire::Message::<S, B, F>::codec(&config.scheme, config.block_codec, config.floor_codec);
        let samples_started = config
            .context
            .counter("samples_started", "Number of samples started");
        let samples_completed = config
            .context
            .counter("samples_completed", "Number of samples completed");
        let replies_recorded = config
            .context
            .counter("replies_recorded", "Number of verified replies recorded");
        let replies_ignored = config
            .context
            .counter("replies_ignored", "Number of replies ignored");
        let peers_blocked = config
            .context
            .counter("peers_blocked", "Number of peer blocking decisions");
        let requests_served = config.context.counter(
            "requests_served",
            "Number of requests answered with a checkpoint",
        );
        let responses_too_large = config.context.counter(
            "responses_too_large",
            "Number of checkpoint responses exceeding the serving limit",
        );
        (
            Self {
                context: ContextCell::new(config.context),
                mailbox: Some(mailbox),
                scheme: config.scheme,
                strategy: config.strategy,
                blocker: config.blocker,
                codec,
                retry_timeout: config.retry_timeout,
                max_response_size: config.max_response_size,
                subscribers: Vec::new(),
                at_most: None,
                sample: Sample::new(),
                repair: BTreeMap::new(),
                verifications: Pool::default(),
                served: None,
                refresh: None,
                lookups: VecDeque::new(),
                pending: BTreeSet::new(),
                samples_started,
                samples_completed,
                replies_recorded,
                replies_ignored,
                peers_blocked,
                requests_served,
                responses_too_large,
            },
            Mailbox::new(sender),
        )
    }

    /// Starts the probe on `network`, serving the newest checkpoint of `source`, whose interval
    /// also checks the checkpoints validators reply with.
    pub fn start<R>(
        mut self,
        network: (
            impl Sender<PublicKey = S::PublicKey>,
            impl Receiver<PublicKey = S::PublicKey>,
        ),
        source: R,
    ) -> Handle<()>
    where
        R: Source<Scheme = S, Block = B, Floor = F>,
    {
        spawn_cell!(self.context, self.run(network, source))
    }

    async fn run<R>(
        mut self,
        (mut sender, mut receiver): (
            impl Sender<PublicKey = S::PublicKey>,
            impl Receiver<PublicKey = S::PublicKey>,
        ),
        source: R,
    ) where
        R: Source<Scheme = S, Block = B, Floor = F>,
    {
        let interval = source.interval();
        let mut deadline = self.context.current();
        let mut lookup = None;
        select_loop! {
            self.context,
            on_start => {
                if lookup.is_none()
                    && let Some((_, bound)) = self.lookups.front()
                {
                    lookup = Some(self.build(&source, Some(*bound)));
                }
                self.subscribers.retain(|subscriber| !subscriber.is_closed());
                let retry = if self.subscribers.is_empty() {
                    Either::Left(future::pending())
                } else {
                    Either::Right(self.context.sleep_until(deadline))
                };
            },
            on_stopped => {
                debug!("probe stopped");
            },
            (peer, verified) = self.verifications.next_completed() => {
                self.sample.release(&peer);
                match verified {
                    Some(checkpoint) if !self.subscribers.is_empty() => {
                        self.sample.record(peer, checkpoint);
                        self.replies_recorded.inc();
                        self.select();
                    }
                    _ => {
                        self.replies_ignored.inc();
                        debug!(?peer, "ignoring checkpoint");
                    }
                }
            },
            served = next_refresh(&mut lookup) => {
                lookup = None;
                let (peer, _) = self.lookups.pop_front().expect("lookup has a requester");
                self.pending.remove(&peer);
                if let Ok(Some(Served { response: Some(response), .. })) = served {
                    sender.send(Recipients::One(peer), response, false);
                    self.requests_served.inc();
                }
            },
            served = next_refresh(&mut self.refresh) => {
                self.refresh = None;
                if let Ok(Some(served)) = served {
                    self.served = Some(served);
                }
            },
            _ = retry => {
                debug!("too few validators replied, asking the rest again");
                self.request(&mut sender);
                deadline = self.context.current() + self.retry_timeout.get();
            },
            message = next_message(&mut self.mailbox) => match message {
                Some(Message::Sample { at_most, response }) => {
                    let sampling = self.subscribers.iter().any(|subscriber| !subscriber.is_closed());
                    self.subscribers.push(response);
                    // A joiner needs a bounded request even when a public sample is in progress.
                    // Later public callers can share that request without lifting the bound.
                    if !sampling || (at_most.is_some() && self.at_most.is_none()) {
                        self.at_most = at_most;
                        self.verifications.cancel_all();
                        self.sample.reset();
                        self.samples_started.inc();
                        self.request(&mut sender);
                        deadline = self.context.current() + self.retry_timeout.get();
                    }
                }
                // Nobody can ask for samples anymore, but peers still ask this node.
                None => self.mailbox = None,
            },
            Ok((peer, message)) = receiver.recv() else break => {
                self.receive(peer, message, &mut sender, &source, interval).await;
            },
        }
    }

    /// Asks validators whose replies are neither recorded nor under verification for their
    /// newest checkpoint.
    fn request(&mut self, sender: &mut impl Sender<PublicKey = S::PublicKey>) {
        let validators: Vec<_> = self
            .scheme
            .participants()
            .iter()
            .filter(|validator| self.sample.awaits(validator))
            .cloned()
            .collect();
        if self.at_most.is_some() {
            for peer in &validators {
                self.repair.entry(peer.clone()).or_default();
            }
        }
        let request = self
            .at_most
            .map_or(wire::Message::<S, B, F>::Request, wire::Message::RequestAt);
        sender.send(Recipients::Some(validators), request.encode(), false);
    }

    /// Serves a request, or records a reply to the sample in progress.
    async fn receive<R>(
        &mut self,
        peer: S::PublicKey,
        message: IoBuf,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
        source: &R,
        interval: NonZeroU64,
    ) where
        R: Source<Scheme = S, Block = B, Floor = F>,
    {
        // A late reply may still carry a requested floor. Only an active sample
        // needs the block digest and certificate checks.
        let bounded = message.chunk().first() == Some(&wire::RESPONSE_AT);
        let tag = wire::Tag::read(&mut Copying(message.chunk()));
        let sampling = !self.subscribers.is_empty() && self.sample.awaits(&peer);
        let requested_floor = bounded && matches!(self.repair.get(&peer), Some(None));
        if bounded || tag.is_ok_and(|tag| tag == wire::Tag::Response) {
            if requested_floor {
                self.repair.remove(&peer);
            }
            if !sampling && !requested_floor {
                self.replies_ignored.inc();
                return;
            }
            if self.scheme.participants().position(&peer).is_none() {
                self.replies_ignored.inc();
                debug!(?peer, "reply from a peer that is not a validator");
                return;
            }
        }
        let message = match wire::Message::<S, B, F>::decode_cfg(message, &self.codec) {
            Ok(message) => message,
            Err(err) => {
                self.repair.remove(&peer);
                self.peers_blocked.inc();
                commonware_p2p::block!(self.blocker, peer, ?err, "invalid probe message");
                return;
            }
        };
        match message {
            wire::Message::Request => self.serve(peer, sender, source),
            wire::Message::RequestAt(index) => {
                // Reserve room for every validator even if outsiders fill the queue.
                let validators = self.scheme.participants();
                if self.pending.len() >= validators.len() && validators.position(&peer).is_none() {
                    return;
                }
                if self.pending.insert(peer.clone()) {
                    self.lookups.push_back((peer, index));
                }
            }
            wire::Message::Response(response) | wire::Message::ResponseAt(response) => {
                if response.certificate.item.epoch != source.epoch() {
                    self.replies_ignored.inc();
                    return;
                }
                // Marshal authenticates the floor independently of the checkpoint.
                if requested_floor && response.floor.is_some() {
                    self.repair.insert(peer.clone(), response.floor.clone());
                }
                if !sampling {
                    return;
                }
                match Self::validate(response, interval, &self.strategy).await {
                    Ok(checkpoint) => {
                        self.sample.reserve(peer.clone());
                        let scheme = self.scheme.clone();
                        let strategy = self.strategy.clone();
                        let verification = self
                            .context
                            .child("verify")
                            .shared(true)
                            .spawn(move |mut context| async move {
                                checkpoint
                                    .certificate
                                    .verify(&mut context, &scheme, &strategy)
                                    .then_some(checkpoint)
                            })
                            .abort_on_drop();
                        self.verifications
                            .push(async move { (peer, verification.join().await.ok().flatten()) });
                    }
                    Err(reason) => {
                        self.repair.remove(&peer);
                        self.peers_blocked.inc();
                        commonware_p2p::block!(self.blocker, peer, reason, "invalid checkpoint");
                    }
                }
            }
        }
    }

    /// Answers `peer` with the response this node serves, if any, and builds a response for a
    /// newer checkpoint in the background. A request never waits on `source`.
    fn serve<R>(
        &mut self,
        peer: S::PublicKey,
        sender: &mut impl Sender<PublicKey = S::PublicKey>,
        source: &R,
    ) where
        R: Source<Scheme = S, Block = B, Floor = F>,
    {
        if let Some(response) = self
            .served
            .as_ref()
            .and_then(|served| served.response.clone())
        {
            sender.send(Recipients::One(peer), response, false);
            self.requests_served.inc();
        }
        let Some(latest) = source.latest() else {
            return;
        };
        if self.refresh.is_some()
            || self
                .served
                .as_ref()
                .is_some_and(|served| served.checkpoint == latest)
        {
            return;
        }
        self.refresh = Some(self.build(source, None));
    }

    /// Build the same response for both paths. Only unbounded responses enter the cache.
    fn build<R>(&self, source: &R, at_most: Option<OutputIndex>) -> Handle<Option<Served>>
    where
        R: Source<Scheme = S, Block = B, Floor = F>,
    {
        let source = source.clone();
        let max_response_size = self.max_response_size.get();
        let responses_too_large = self.responses_too_large.clone();
        self.context.child("refresh").spawn(move |_| async move {
            let checkpoint = source.newest(at_most).await?;
            let height = checkpoint.certificate.item.height;
            let response = wire::Response::new(checkpoint);
            let response = if at_most.is_some() {
                wire::Message::ResponseAt(response)
            } else {
                wire::Message::Response(response)
            }
            .encode();
            let response = if response.len() <= max_response_size {
                Some(response)
            } else {
                responses_too_large.inc();
                warn!(
                    size = response.len(),
                    max_response_size, "checkpoint response is too large to serve"
                );
                None
            };
            Some(Served {
                checkpoint: height,
                response,
            })
        })
    }

    /// Checks the checkpoint's height and block, computing the block's digest, before scheduling
    /// certificate verification.
    async fn validate(
        response: wire::Response<S, B, F>,
        interval: NonZeroU64,
        strategy: &T,
    ) -> Result<Checkpoint<S, B, F>, &'static str> {
        let wire::Response {
            certificate,
            block,
            floor,
        } = response;
        let item = &certificate.item;
        let height = checkpoints::height(item.height, interval)
            .ok_or("checkpoint exceeds the height space")?;
        if block.height() != height {
            return Err("block is not at the checkpoint's height");
        }
        let block = Digested::compute(block, strategy).await;
        if block.digest() != item.digest {
            return Err("block is not the certified one");
        }
        Ok(Checkpoint {
            certificate,
            block,
            floor,
        })
    }

    /// Answers the sample in progress once `f + 1` validators replied.
    fn select(&mut self) {
        let validators = self.scheme.participants().len();
        let Some(newest) = self.sample.select::<S::Faults, _>(
            validators,
            |_| true,
            |checkpoint| checkpoint.certificate.item.height,
        ) else {
            return;
        };
        let mut floors: Vec<_> = if self.at_most.is_some() {
            self.repair
                .extract_if(.., |_, floor| floor.is_some())
                .filter_map(|(_, floor)| floor)
                .collect()
        } else {
            self.sample
                .replies()
                .filter_map(|checkpoint| checkpoint.floor.clone())
                .collect()
        };
        floors.sort_by_key(|floor| Reverse(floor.round()));
        let sampled = Sampled {
            certificate: newest.certificate,
            block: newest.block,
            floors,
        };
        self.verifications.cancel_all();
        self.sample.reset();
        self.samples_completed.inc();
        for subscriber in self.subscribers.drain(..) {
            subscriber.send_lossy(sampled.clone());
        }
    }
}

/// Waits for the next request, or forever once every [`Mailbox`] is dropped.
async fn next_message<M: Policy>(mailbox: &mut Option<MailboxReceiver<M>>) -> Option<M> {
    match mailbox {
        Some(mailbox) => mailbox.recv().await,
        None => future::pending().await,
    }
}

/// Waits for the response being built, if any.
async fn next_refresh(
    refresh: &mut Option<Handle<Option<Served>>>,
) -> Result<Option<Served>, RuntimeError> {
    match refresh {
        Some(refresh) => refresh.await,
        None => future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::probe::tests::{Executed, Floor, Validators};
    use commonware_consensus::aggregation::scheme::ed25519;
    use commonware_cryptography::{
        Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZDuration, NZUsize};
    use std::{io, time::Duration};

    /// A ready request backlog followed by a closed network receiver.
    #[derive(Debug)]
    struct Backlog {
        peer: PublicKey,
        requests: usize,
    }

    impl Receiver for Backlog {
        type PublicKey = PublicKey;
        type Error = io::Error;

        fn capacity(&self) -> std::num::NonZeroUsize {
            NZUsize!(16)
        }

        async fn recv(&mut self) -> Result<(PublicKey, IoBuf), io::Error> {
            if self.requests == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.requests -= 1;
            Ok((self.peer.clone(), IoBuf::from(vec![0])))
        }
    }

    #[test]
    fn completed_checks_resolve_a_sample_before_a_ready_network_backlog() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let validators = Validators::start(&mut context, 4).await;
            let (mut probe, _mailbox) = Probe::new(Config {
                context: context.child("backlogged"),
                scheme: validators.schemes[0].clone(),
                strategy: Sequential,
                blocker: validators
                    .oracle
                    .control(validators.participants[0].clone()),
                block_codec: (),
                floor_codec: (),
                retry_timeout: NZDuration!(Duration::from_millis(100)),
                max_response_size: NZUsize!(1024 * 1024),
                mailbox_size: NZUsize!(16),
            });
            let (response, sampled) = oneshot::channel();
            probe.subscribers.push(response);
            for (index, height) in [(1, 1), (2, 3)] {
                let peer = validators.participants[index].clone();
                probe.sample.reserve(peer.clone());
                probe.verifications.push(future::ready((
                    peer,
                    Some(validators.checkpoint(height, height * 10, None)),
                )));
            }
            probe
                .start(
                    (
                        validators.senders[0].clone(),
                        Backlog {
                            peer: validators.participants[1].clone(),
                            requests: 32,
                        },
                    ),
                    validators.sources[0].clone(),
                )
                .await
                .unwrap();
            assert_eq!(
                sampled
                    .await
                    .expect("completed checks resolve the sample")
                    .certificate
                    .item
                    .height,
                Height::new(3)
            );
        });
    }

    #[test]
    fn outsiders_cannot_fill_the_bounded_request_queue_against_validators() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            let validators = Validators::start(&mut context, 4).await;
            let (mut probe, _mailbox) = Probe::new(Config {
                context: context.child("queued"),
                scheme: validators.schemes[0].clone(),
                strategy: Sequential,
                blocker: validators
                    .oracle
                    .control(validators.participants[0].clone()),
                block_codec: (),
                floor_codec: (),
                retry_timeout: NZDuration!(Duration::from_millis(100)),
                max_response_size: NZUsize!(1024 * 1024),
                mailbox_size: NZUsize!(16),
            });
            let mut sender = validators.senders[0].clone();
            let source = validators.sources[0].clone();
            let interval = source.interval();
            let request =
                wire::Message::<ed25519::Scheme, Executed, Floor>::RequestAt(OutputIndex::new(5))
                    .encode();

            // Outsiders take one slot per validator. The next outsider is dropped.
            let outsiders = validators.participants.len() as u64;
            for seed in 0..=outsiders {
                let outsider = PrivateKey::from_seed(1_000 + seed).public_key();
                probe
                    .receive(
                        outsider,
                        IoBuf::from(request.clone()),
                        &mut sender,
                        &source,
                        interval,
                    )
                    .await;
            }
            assert_eq!(probe.pending.len(), validators.participants.len());
            assert_eq!(probe.lookups.len(), validators.participants.len());

            // A validator still gets one slot. Its retry cannot displace the pending bound.
            let member = validators.participants[1].clone();
            for bound in [5, 7] {
                let request = wire::Message::<ed25519::Scheme, Executed, Floor>::RequestAt(
                    OutputIndex::new(bound),
                );
                probe
                    .receive(
                        member.clone(),
                        IoBuf::from(request.encode()),
                        &mut sender,
                        &source,
                        interval,
                    )
                    .await;
            }
            assert!(probe.pending.contains(&member));
            assert_eq!(probe.lookups.len(), validators.participants.len() + 1);
            assert_eq!(probe.lookups.back(), Some(&(member, OutputIndex::new(5))));
        });
    }
}

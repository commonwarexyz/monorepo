use super::{
    super::{Ask, Kind, Until},
    Config, Inbox, JournalReader, Location, Update,
    ingress::{Handler, HandlerMessage, Mailbox, MailboxMessage},
    state::{Effect, FetchReason, Response},
};
use crate::{
    Epochable, Viewable,
    simplex::{
        actors::{offload::verify_certificate, resolver::state::State, voter},
        scheme::CertificateVerifier,
        types::{Artifact, Certificate},
    },
    types::{Epoch, View},
};
use bytes::Bytes;
use commonware_actor::mailbox;
use commonware_codec::{Decode, Encode, Read};
use commonware_cryptography::{
    Digest,
    certificate::{Attester, ScopeCfg, Verifier},
};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Sender, utils::StaticProvider};
use commonware_parallel::Strategy;
use commonware_resolver::{Fetch, Outcome, Resolution, Resolver, TargetedResolver, p2p};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell,
    telemetry::traces::TracedExt as _,
};
use commonware_storage::journal;
use commonware_utils::{
    NonZeroDuration, channel::fallible::OneshotExt, futures::Pool, ordered::Quorum, sequence::U64,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use tracing::{Instrument as _, Span, debug, info_span};

pub(crate) fn answers<S: Verifier, D: Digest>(
    incoming: &Certificate<S, D>,
    view: View,
    terms: crate::types::TermLength,
) -> bool {
    // A nullification covers the rest of its term. A notarization or
    // finalization is servable from a peer's floor, which may sit above the
    // requested view.
    match incoming {
        Certificate::Nullification(nullification) => nullification.view().covers(view, terms),
        Certificate::Notarization(notarization) => notarization.view() >= view,
        Certificate::Finalization(finalization) => finalization.view() >= view,
    }
}

/// Requests are made concurrently to multiple peers.
pub struct Actor<
    E: Clock + CryptoRng + Metrics + Spawner + Storage,
    S: Attester<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    T: Strategy,
> {
    context: ContextCell<E>,
    scheme: Arc<S>,
    pub(crate) preflight: Option<crate::repair::Preflight<S::Name, U64>>,
    blocker: Option<B>,
    strategy: T,

    epoch: Epoch,
    mailbox_size: NonZeroUsize,
    fetch_timeout: NonZeroDuration,
    fetch_retry_delay: Duration,

    /// Certificates held and served, and the repair progress built on them.
    /// Emits the [Effect]s the actor applies to the resolver (see
    /// [Self::apply_effects]).
    state: State,

    reader: Option<JournalReader<E, S, D>>,
    reads: Pool<'static, Result<(), journal::Error>>,
    mailbox_receiver: mailbox::Receiver<MailboxMessage<S::Name, JournalReader<E, S, D>>>,
}

impl<
    E: Clock + CryptoRng + Metrics + Spawner + Storage,
    S: Attester<Certificate: Read<Cfg: ScopeCfg<Epoch>>> + CertificateVerifier<D>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    T: Strategy,
> Actor<E, S, B, D, T>
{
    pub fn new(context: E, cfg: Config<S, B, T>) -> (Self, Inbox<E, S, D>) {
        let (sender, receiver) = mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                scheme: Arc::new(cfg.scheme),
                preflight: None,
                blocker: Some(cfg.blocker),
                strategy: cfg.strategy,

                epoch: cfg.epoch,
                mailbox_size: cfg.mailbox_size,
                fetch_timeout: cfg.fetch_timeout,
                fetch_retry_delay: cfg.fetch_retry_delay,

                state: State::new(cfg.term_length),
                reader: None,
                reads: Pool::default(),

                mailbox_receiver: receiver,
            },
            Mailbox::new(sender),
        )
    }

    #[commonware_macros::stability(ALPHA)]
    pub(crate) const fn term_length(&self) -> crate::types::TermLength {
        self.state.term_length()
    }

    pub fn start(
        mut self,
        voter: voter::Mailbox<S, D>,
        sender: impl Sender<Name = S::Name>,
        receiver: impl Receiver<Name = S::Name>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(voter, sender, receiver))
    }

    async fn run(
        mut self,
        mut voter: voter::Mailbox<S, D>,
        sender: impl Sender<Name = S::Name>,
        receiver: impl Receiver<Name = S::Name>,
    ) {
        let participants = self.scheme.participants().clone();
        let me = self
            .scheme
            .me()
            .and_then(|m| participants.key(m.index()))
            .cloned();

        // Every handler entry is one message the network admitted on the resolver channel, and
        // peer requests are dropped once the ready queue is full, so hold as many as the channel.
        let (handler_tx, mut handler_rx) =
            mailbox::new(self.context.as_ref().child("handler"), receiver.capacity());
        let handler = Handler::new(handler_tx);

        let (mut resolver_task, mut resolver) = crate::repair::start(
            self.context.child("resolver"),
            p2p::Config {
                peer_provider: StaticProvider::new(self.epoch.get(), participants),
                blocker: self.blocker.take().expect("blocker must be set"),
                consumer: handler.clone(),
                producer: handler,
                mailbox_size: self.mailbox_size,
                me,
                fetch_timeout: self.fetch_timeout,
                fetch_retry_delay: self.fetch_retry_delay,
                priority_requests: true,
                priority_responses: false,
            },
            (sender, receiver),
            self.preflight.take(),
        );

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping resolver");
            },
            _ = &mut resolver_task => {
                break;
            },
            // It is possible that a voter proposes some block before the certificate(s) that back
            // it reach the resolver, allowing an external request to arrive in the meantime. We
            // accept this unlikely race, which requires the resolver to lag well behind the voter,
            // rather than block broadcast on an acknowledgment here.
            Some(message) = self.mailbox_receiver.recv() else break => {
                let span = info_span!(
                    parent: message.span(),
                    "simplex.resolver.process",
                    operation = message.name(),
                    epoch = self.epoch.traced(),
                    view = message.view().traced()
                );
                let _guard = span.entered();
                match message {
                    MailboxMessage::Updated { certificate, .. } => {
                        self.updated(&mut resolver, &certificate);
                    }
                    MailboxMessage::Certified { view, location, .. } => {
                        self.certified(&mut resolver, view, location);
                    }
                    MailboxMessage::Resolve {
                        proposal,
                        view,
                        kind,
                        target,
                        ..
                    } => {
                        self.resolve(&mut resolver, proposal, view, kind, target);
                    }
                    MailboxMessage::Replayed { reader, .. } => {
                        self.reader = Some(reader);
                        self.replayed(&mut resolver);
                    }
                }
            },
            // A cold section read must not block incoming evidence or other peers.
            result = self.reads.next_completed() => match result {
                Ok(()) => {}
                Err(journal::Error::Runtime(err)) if err.is_closed_or_aborted() => break,
                Err(err) => panic!("failed to read certificate: {err}"),
            },
            Some(message) = handler_rx.recv() else break => {
                if message.response_closed() {
                    continue;
                }
                self.handle_resolver(message, &mut voter, &mut resolver).await;
            },
        }
    }

    /// Records a certificate and applies its effects.
    fn updated<R: Resolver<Key = U64, Subscriber = Ask>>(
        &mut self,
        resolver: &mut R,
        certificate: &Update,
    ) {
        let effects = self.state.updated(certificate);
        self.apply_effects(resolver, effects);
    }

    /// Records a certification verdict and applies its effects.
    fn certified<R: Resolver<Key = U64, Subscriber = Ask>>(
        &mut self,
        resolver: &mut R,
        view: View,
        location: Option<Location>,
    ) {
        let effects = self.state.certified(view, location);
        self.apply_effects(resolver, effects);
    }

    /// Starts background repair once journal replay is complete.
    fn replayed<R: Resolver<Key = U64, Subscriber = Ask>>(&mut self, resolver: &mut R) {
        let effects = self.state.replayed();
        self.apply_effects(resolver, effects);
    }

    /// Applies the [Effect]s returned by [State] to the resolver.
    fn apply_effects<R: Resolver<Key = U64, Subscriber = Ask>>(
        &self,
        resolver: &mut R,
        effects: Vec<Effect>,
    ) {
        let mut fetches = Vec::with_capacity(effects.len());
        for effect in effects {
            match effect {
                Effect::Fetch {
                    view,
                    cause,
                    reason,
                } => fetches.push(self.fetch(view, cause, reason)),
                Effect::Settled { kind, start, end } => {
                    Self::retire(resolver, move |view, ask| {
                        ask.kind == kind && (start..=end).contains(&view)
                    });
                }
                Effect::Finalized(finalized) => {
                    Self::retire(resolver, move |view, _| view <= finalized);
                }
                Effect::Raised(floor) => {
                    // Resolver state does not repair at or below its floor, so a
                    // background ask there has nothing left to do. Only
                    // background asks retire here, because a proposal may name
                    // ancestry below the floor and only finalization rules that
                    // out.
                    Self::retire(resolver, move |view, ask| {
                        ask.until == Until::Floor && view <= floor
                    });
                }
            }
        }

        // Issue the fetches as one batch after the retires. No retire in these
        // effects matches a fetch in the batch, because each fetch asks for a
        // nullification that is still missing above the floor. Every
        // [Self::retire] predicate is also monotonic, so issuing the batch last
        // leaves the same asks open.
        if !fetches.is_empty() {
            let _ = resolver.fetch_all(fetches);
        }
    }

    /// Retires every ask for which `retired` holds.
    ///
    /// Every predicate tests a monotonic condition: settlement, finalization, or
    /// the floor. A retirement therefore stays true however the resolver orders it
    /// against fetches, which it reorders under backpressure.
    fn retire<R: Resolver<Key = U64, Subscriber = Ask>>(
        resolver: &mut R,
        retired: impl Fn(View, Ask) -> bool + Send + 'static,
    ) {
        let _ = resolver.retain(move |key, ask| !retired(View::new(u64::from(key)), *ask));
    }

    /// Builds a background fetch for the nullification covering `view`.
    ///
    /// Both [FetchReason]s want the same certificate: [State] only reports
    /// a view whose covering nullification is missing, whether the gap was found
    /// by scanning below the current view or opened by a failed certification.
    fn fetch(&self, view: View, cause: View, reason: FetchReason) -> Fetch<U64, Ask> {
        let ask = Ask::backfill();

        // State only emits a background fetch for a gap that is unsettled at
        // issuance. Later evidence may settle and retire the queued fetch.
        assert!(!self.state.settled(view, ask.kind));
        let span = info_span!(
            "simplex.resolver.fetch",
            epoch = self.epoch.traced(),
            cause = cause.traced(),
            view = view.traced(),
            reason = reason.as_str(),
            kind = ask.kind.as_str()
        );
        Fetch {
            key: U64::from(view),
            subscriber: ask,
            span,
        }
    }

    /// Fetches missing proposal ancestry. If `target` is provided, the resolver
    /// queries only that peer.
    fn resolve<R>(
        &self,
        resolver: &mut R,
        proposal: View,
        view: View,
        kind: Kind,
        target: Option<S::Name>,
    ) where
        R: TargetedResolver<Key = U64, Subscriber = Ask, Name = S::Name>,
    {
        if view >= proposal || self.state.settled(view, kind) {
            return;
        }
        let ask = Ask::ancestry(kind);
        let span = info_span!(
            "simplex.resolver.fetch",
            epoch = self.epoch.traced(),
            cause = proposal.traced(),
            view = view.traced(),
            reason = "proposal_ancestry",
            kind = ask.kind.as_str()
        );
        let fetch = Fetch {
            key: U64::from(view),
            subscriber: ask,
            span,
        };
        let _ = match target {
            Some(target) => resolver.fetch_targeted(fetch, NonEmptyVec::new(target)),
            None => resolver.fetch(fetch),
        };
    }

    /// Validates an incoming message, returning the parsed message if valid.
    ///
    /// Validity is judged against `view` alone, because that is all the request
    /// named. Any certificate an honest peer could serve for the view is accepted,
    /// including one that answers the other kind: rejecting it would fault a peer
    /// that answered the only question the wire key asked. Whether it
    /// settles the ask is a separate check (see [State::settled]).
    async fn validate(&mut self, view: View, data: Bytes) -> Option<Certificate<S, D>> {
        let incoming =
            Certificate::<S, D>::decode_cfg(data, &self.scheme.certificate_codec_config()).ok()?;

        if !answers(&incoming, view, self.state.term_length()) {
            debug!(%view, received = %incoming.view(), "certificate below requested view");
            return None;
        }

        if incoming.epoch() != self.epoch {
            debug!(
                %view,
                epoch = %incoming.epoch(),
                expected = %self.epoch,
                "rejecting certificate from different epoch"
            );
            return None;
        }

        let verified = verify_certificate(
            self.context.as_mut(),
            Span::current(),
            &self.scheme,
            incoming,
            &self.strategy,
        )
        .await;
        let Some(incoming) = verified else {
            debug!(%view, "certificate failed verification");
            return None;
        };

        debug!(%view, received = %incoming.view(), "received certificate for request");
        Some(incoming)
    }

    /// Handles a message from the [p2p::Engine].
    async fn handle_resolver<R: Resolver<Key = U64, Subscriber = Ask>>(
        &mut self,
        message: HandlerMessage,
        voter: &mut voter::Mailbox<S, D>,
        resolver: &mut R,
    ) {
        match message {
            HandlerMessage::Deliver {
                span,
                view,
                data,
                asks,
                response,
            } => {
                let span = info_span!(
                    parent: &span,
                    "simplex.resolver.deliver",
                    epoch = self.epoch.traced(),
                    view = view.traced()
                );

                // Ignoring is key-wide, so only skip validation after every
                // certificate kind that can share this view is settled.
                if self.state.key_settled(view) {
                    response.send_lossy(Outcome::Ignored);
                    return;
                }

                // Validate incoming message
                let validate = info_span!(
                    parent: &span,
                    "simplex.resolver.validate",
                    epoch = self.epoch.traced(),
                    view = view.traced()
                );
                let parsed = self.validate(view, data).instrument(validate).await;
                let _guard = span.entered();
                let Some(parsed) = parsed else {
                    response.send_lossy(Outcome::Invalid);
                    return;
                };
                let settled_before = asks
                    .iter()
                    .filter(|ask| self.state.settled(view, ask.kind))
                    .count();

                // A failed notarization remains valid protocol evidence, but
                // replaying it cannot satisfy any outstanding repair ask.
                let obsolete = matches!(
                    &parsed,
                    Certificate::Notarization(notarization)
                        if self.state.uncertifiable(notarization.view())
                );

                // Record evidence before judging the snapshot, but defer resolver
                // effects until after reporting the verdict.
                let effects = if obsolete {
                    Vec::new()
                } else {
                    self.state.updated(&Update::received(&parsed))
                };

                // Dropping the verdict retires this settled snapshot without scoring
                // the peer or removing subscribers that joined after this delivery.
                if settled_before == asks.len().get() {
                    drop(response);
                } else {
                    let settled_after = asks
                        .iter()
                        .filter(|ask| self.state.settled(view, ask.kind))
                        .count();
                    let outcome = if settled_after == asks.len().get() {
                        Outcome::Resolved(Resolution::Complete)
                    } else if settled_after > settled_before {
                        Outcome::Resolved(Resolution::Partial)
                    } else {
                        Outcome::Unresolved
                    };
                    response.send_lossy(outcome);
                }

                self.apply_effects(resolver, effects);
                if !obsolete {
                    let resolved = info_span!(
                        "simplex.resolver.resolved",
                        epoch = self.epoch.traced(),
                        view = view.traced(),
                        certificate_view = parsed.view().traced()
                    );
                    resolved.in_scope(|| voter.recovered(parsed));
                }
            }
            HandlerMessage::Produce { view, response } => {
                let span = info_span!(
                    "simplex.resolver.produce",
                    epoch = self.epoch.traced(),
                    view = view.traced()
                );
                // Dropping the reply tells the peer to retry. Replay and a concurrent
                // prune can temporarily leave a selected record outside the reader's view.
                match self.state.produce(view) {
                    Some(Response::Finalization(bytes)) => {
                        response.send_lossy(bytes);
                    }
                    Some(Response::Stored(location)) => {
                        let Some(reader) = self.reader.clone() else {
                            return;
                        };
                        self.reads.push(
                            async move {
                                let certificate = match reader
                                    .get(location.section, location.offset)
                                    .await?
                                {
                                    Some(Artifact::Nullification(n)) => {
                                        Certificate::Nullification(n)
                                    }
                                    Some(Artifact::Notarization(n)) => Certificate::Notarization(n),
                                    None => return Ok(()),
                                    Some(_) => {
                                        unreachable!("resolver location must name a certificate")
                                    }
                                };
                                response.send_lossy(certificate.encode());
                                Ok(())
                            }
                            .instrument(span),
                        );
                    }
                    None => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{super::test_helpers::*, *};
    use crate::{
        simplex::{
            elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
            scheme::ed25519,
            types::{Notarization, Notarize},
        },
        types::{Round, TermLength, ViewDelta},
    };
    use commonware_actor::Feedback;
    use commonware_cryptography::{
        Sha256,
        certificate::{Roster as _, mocks::Fixture},
        ed25519::PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use commonware_macros::{select, test_async, test_collect_traces};
    use commonware_p2p::{
        LimitedSender, Recipients,
        simulated::{self, Config as NetworkConfig, Link, Network},
        utils::mocks::{InertCheckedSender, NoopBlocker, inert_channel},
    };
    use commonware_parallel::Sequential;
    use commonware_resolver::{
        Consumer as _, Delivery,
        p2p::mocks::{Message as WireMessage, Payload},
    };
    use commonware_runtime::{
        Quota, ReadOptions, Runner, Supervisor,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{DelayedReadContext, Gates},
        telemetry::{metrics::has_metric_value, traces::collector::TraceStorage},
    };
    use commonware_storage::journal::segmented::variable::{Config as JournalConfig, Journal};
    use commonware_utils::{
        NZDuration, NZU16, NZU32, NZUsize,
        channel::{mpsc, oneshot},
        non_empty, non_empty_vec, probability,
        sync::Mutex,
    };
    use std::{collections::BTreeSet, num::NonZeroU32, sync::Arc, time::SystemTime};

    commonware_macros::stability_scope!(ALPHA {
        use crate::{
            multimmit::mocks::cluster::BOUNDED_QUOTA,
            simplex::types::{Nullification, Nullify},
            wots_c::{
                Protocol,
                tests::cold::{self, Simplex},
            },
        };
    });

    const NAMESPACE: &[u8] = b"resolver-actor";
    const EPOCH: Epoch = Epoch::new(9);
    const TERM_LENGTH: TermLength = TermLength::new(NZU32!(5));

    type TestScheme = ed25519::Scheme<PublicKey>;
    type TestActor<E = deterministic::Context> =
        Actor<E, TestScheme, NoopBlocker<PublicKey>, Sha256Digest, Sequential>;

    type TestCertificate = Certificate<TestScheme, Sha256Digest>;
    type TestJournal<E> = Journal<E, Artifact<TestScheme, Sha256Digest>>;
    type TestMailbox<E> = Inbox<E, TestScheme, Sha256Digest>;

    /// Attach a real reader before announcing any records to the resolver.
    async fn open<E: Storage + Metrics>(
        context: &E,
        partition: &str,
        mailbox: &mut TestMailbox<E>,
    ) -> TestJournal<E> {
        let mut journal = TestJournal::init(
            context
                .child("journal")
                .with_attribute("partition", partition),
            JournalConfig {
                partition: partition.into(),
                compression: None,
                codec_config: 4,
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(1)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            ReadOptions::default(),
        )
        .await
        .unwrap()
        .finish()
        .unwrap();
        mailbox.replayed(journal.reader().unwrap());
        journal
    }

    /// Make one certificate servable and keep the journal open for the request.
    async fn publish<E: Storage + Metrics>(
        journal: TestJournal<E>,
        mailbox: &mut TestMailbox<E>,
        certificate: TestCertificate,
    ) -> TestJournal<E> {
        let view = certificate.view();
        let section = view.get();
        let (journal, offset, _) = journal
            .append(section, &certificate.clone().into())
            .await
            .unwrap();
        let mut journal = journal.sync(section).await.unwrap();
        journal.publish(section).unwrap();
        let location = Location { section, offset };
        match certificate {
            Certificate::Notarization(_) => {
                mailbox.updated(Update::Notarization(view));
                mailbox.certified(view, Some(location));
            }
            Certificate::Nullification(_) => {
                mailbox.updated(Update::Nullification(view, Some(location)))
            }
            Certificate::Finalization(_) => unreachable!(),
        }
        journal
    }

    // State-only tests identify each notarization by its view.
    fn at(view: View) -> Location {
        Location {
            section: view.get(),
            offset: 0,
        }
    }

    fn certify(actor: &mut TestActor, resolver: &mut RecordingResolver, view: View) {
        actor.updated(resolver, &Update::Notarization(view));
        actor.certified(resolver, view, Some(at(view)));
    }

    #[derive(Clone)]
    struct RateLimitedSender {
        checked: mpsc::UnboundedSender<PublicKey>,
        ready_at: SystemTime,
    }

    impl LimitedSender for RateLimitedSender {
        type Name = PublicKey;
        type Checked<'a> = InertCheckedSender<PublicKey>;

        fn check(
            &mut self,
            recipients: Recipients<Self::Name>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            let Recipients::One(peer) = recipients else {
                panic!("resolver must check one recipient at a time");
            };
            self.checked
                .send(peer)
                .expect("candidate receiver must remain open");
            Err(self.ready_at)
        }
    }

    /// Tracks the set of pending requests the way the resolver engine would.
    #[derive(Clone, Default)]
    struct RecordingResolver {
        outstanding: Arc<Mutex<BTreeSet<(U64, Ask)>>>,
        targeted: Arc<Mutex<Vec<(U64, Ask, PublicKey)>>>,
        batches: Arc<Mutex<Vec<Vec<u64>>>>,
        singles: Arc<Mutex<Vec<u64>>>,
    }

    impl RecordingResolver {
        fn outstanding(&self) -> Vec<u64> {
            self.outstanding
                .lock()
                .iter()
                .map(|(key, _)| u64::from(key))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        }

        fn targeted(&self) -> Vec<(u64, Ask, PublicKey)> {
            self.targeted
                .lock()
                .iter()
                .map(|(key, subscription, target)| (u64::from(key), *subscription, target.clone()))
                .collect()
        }

        fn subscriptions(&self, view: u64) -> Vec<Ask> {
            self.outstanding
                .lock()
                .iter()
                .filter_map(|(key, subscription)| (u64::from(key) == view).then_some(*subscription))
                .collect()
        }

        /// Keys of each untargeted [Resolver::fetch_all] call, in call order.
        fn batches(&self) -> Vec<Vec<u64>> {
            self.batches.lock().clone()
        }

        /// Keys of each untargeted [Resolver::fetch] call, in call order.
        fn singles(&self) -> Vec<u64> {
            self.singles.lock().clone()
        }
    }

    impl Resolver for RecordingResolver {
        type Key = U64;
        type Subscriber = Ask;

        fn fetch<F>(&mut self, key: F) -> Feedback
        where
            F: Into<Fetch<U64, Ask>> + Send,
        {
            let fetch = key.into();
            self.singles.lock().push(u64::from(&fetch.key));
            self.outstanding
                .lock()
                .insert((fetch.key, fetch.subscriber));
            Feedback::Ok
        }

        fn fetch_all<F>(&mut self, keys: impl IntoIterator<Item = F>) -> Feedback
        where
            F: Into<Fetch<U64, Ask>> + Send,
        {
            let fetches: Vec<Fetch<U64, Ask>> = keys.into_iter().map(Into::into).collect();
            self.batches
                .lock()
                .push(fetches.iter().map(|fetch| u64::from(&fetch.key)).collect());
            self.outstanding.lock().extend(
                fetches
                    .into_iter()
                    .map(|fetch| (fetch.key, fetch.subscriber)),
            );
            Feedback::Ok
        }

        fn retain(&mut self, predicate: impl Fn(&U64, &Ask) -> bool + Send + 'static) -> Feedback {
            self.outstanding
                .lock()
                .retain(|(key, subscription)| predicate(key, subscription));
            Feedback::Ok
        }
    }

    impl TargetedResolver for RecordingResolver {
        type Name = PublicKey;

        fn fetch_targeted(
            &mut self,
            fetch: impl Into<Fetch<U64, Ask>> + Send,
            targets: NonEmptyVec<PublicKey>,
        ) -> Feedback {
            let fetch = fetch.into();
            self.targeted.lock().push((
                fetch.key.clone(),
                fetch.subscriber,
                targets.first().clone(),
            ));
            self.outstanding
                .lock()
                .insert((fetch.key, fetch.subscriber));
            Feedback::Ok
        }

        fn fetch_all_targeted<F>(
            &mut self,
            fetches: impl IntoIterator<Item = (F, NonEmptyVec<PublicKey>)>,
        ) -> Feedback
        where
            F: Into<Fetch<U64, Ask>> + Send,
        {
            for (fetch, targets) in fetches {
                self.fetch_targeted(fetch, targets);
            }
            Feedback::Ok
        }
    }

    fn build_actor(
        context: deterministic::Context,
        scheme: TestScheme,
        term_length: TermLength,
    ) -> TestActor {
        let (mut actor, _) = Actor::new(
            context,
            Config {
                scheme,
                blocker: NoopBlocker::default(),
                strategy: Sequential,
                epoch: EPOCH,
                mailbox_size: NZUsize!(8),
                fetch_timeout: NZDuration!(Duration::from_secs(1)),
                fetch_retry_delay: Duration::from_millis(100),
                term_length,
            },
        );
        assert!(actor.state.replayed().is_empty());
        actor
    }

    fn assert_targeted_fetch_does_not_restrict_existing_backfill(target_index: usize) {
        let runtime = deterministic::Runner::timed(Duration::from_secs(10));
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                NetworkConfig {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(participants.len()),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                participants.clone(),
            )
            .await;
            network.start();

            let mut connections = Vec::new();
            for participant in &participants {
                connections.push(
                    oracle
                        .control(participant.clone())
                        .register(2, Quota::per_second(NZU32!(1_000)))
                        .await
                        .unwrap(),
                );
            }
            let mut connections = connections.into_iter();
            let requester_connection = connections.next().unwrap();
            let (_silent_sender, mut silent_receiver) = connections.next().unwrap();
            let responder_connection = connections.next().unwrap();
            let _unused_connection = connections.next().unwrap();

            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(
                    participants[0].clone(),
                    participants[1].clone(),
                    link.clone(),
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    participants[1].clone(),
                    participants[0].clone(),
                    link.clone(),
                )
                .await
                .unwrap();

            let (requester_voter_sender, mut requester_voter_receiver) =
                mailbox::new(context.child("requester_voter"), NZUsize!(8));

            // Use the network control as the blocker so the requester's fetches skip
            // peers blocked on the network.
            let mut requester_control = oracle.control(participants[0].clone());
            let (requester, mut requester_mailbox) = Actor::<_, _, _, Sha256Digest, _>::new(
                context.child("requester"),
                Config {
                    scheme: schemes[0].clone(),
                    blocker: requester_control.clone(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TermLength::ONE,
                },
            );
            let requester_journal =
                open(&context, "requester_journal", &mut requester_mailbox).await;
            let _requester = requester.start(
                voter::Mailbox::new(requester_voter_sender),
                requester_connection.0,
                requester_connection.1,
            );

            let (responder_voter_sender, _responder_voter_receiver) =
                mailbox::new(context.child("responder_voter"), NZUsize!(8));
            let (responder, mut responder_mailbox) = TestActor::new(
                context.child("responder"),
                Config {
                    scheme: schemes[2].clone(),
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TermLength::ONE,
                },
            );
            let responder_journal =
                open(&context, "responder_journal", &mut responder_mailbox).await;
            let _responder = responder.start(
                voter::Mailbox::new(responder_voter_sender),
                responder_connection.0,
                responder_connection.1,
            );

            let requested = View::new(1);
            let available = build_nullification(&schemes, &verifier, EPOCH, requested);
            let _responder_journal = publish(
                responder_journal,
                &mut responder_mailbox,
                Certificate::Nullification(available.clone()),
            )
            .await;
            context.sleep(Duration::from_millis(10)).await;

            // Advancing to view 2 creates an unrestricted background ask for
            // view 1. The only connected peer is silent, so seeing
            // its request proves the background fetch is already in flight.
            let _requester_journal = publish(
                requester_journal,
                &mut requester_mailbox,
                Certificate::Nullification(build_nullification(
                    &schemes,
                    &verifier,
                    EPOCH,
                    View::new(2),
                )),
            )
            .await;
            let (requester_key, _) = select! {
                request = silent_receiver.recv() => request.expect("silent peer channel closed"),
                _ = context.sleep(Duration::from_secs(2)) => {
                    panic!("background request did not reach silent peer");
                },
            };
            assert_eq!(requester_key, participants[0]);

            // A later targeted ancestry request may name a remote peer or the
            // requester itself. It must attach its subscriber without
            // narrowing the in-flight unrestricted fetch.
            requester_mailbox.resolve(
                View::new(3),
                requested,
                Kind::Nullification,
                Some(participants[target_index].clone()),
            );
            context.sleep(Duration::from_millis(10)).await;

            // Block the silent and unlinked peers, then link a different responder. If
            // the targeted ask narrowed the fetch, recovery cannot finish.
            commonware_p2p::block!(requester_control, participants[1].clone(), "unavailable");
            commonware_p2p::block!(requester_control, participants[3].clone(), "unavailable");
            oracle
                .add_link(
                    participants[0].clone(),
                    participants[2].clone(),
                    link.clone(),
                )
                .await
                .unwrap();
            oracle
                .add_link(participants[2].clone(), participants[0].clone(), link)
                .await
                .unwrap();

            let recovered = select! {
                message = requester_voter_receiver.recv() => message.expect("voter mailbox closed"),
                _ = context.sleep(Duration::from_secs(2)) => {
                    panic!("unrestricted fetch was narrowed by the targeted request");
                },
            };
            assert!(matches!(
                recovered,
                voter::Message::Verified {
                    certificate: Certificate::Nullification(nullification),
                    ..
                } if nullification == available
            ));
        });
    }

    #[test_async]
    async fn targeted_fetch_does_not_restrict_existing_backfill() {
        assert_targeted_fetch_does_not_restrict_existing_backfill(1);
    }

    #[test_async]
    async fn self_targeted_fetch_does_not_restrict_existing_backfill() {
        assert_targeted_fetch_does_not_restrict_existing_backfill(0);
    }

    /// Request expiry and retry backoff use their independently configured durations.
    #[test_async]
    async fn retry_delay_is_independent_of_request_timeout() {
        let runtime = deterministic::Runner::timed(Duration::from_secs(5));
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let fetch_timeout = NZDuration!(Duration::from_secs(1));
            let fetch_retry_delay = Duration::from_millis(100);
            let start = context.current();

            // The peer accepts requests but remains silent.
            let (sender, receiver) = inert_channel(&participants);
            let (voter_sender, _voter_receiver) = mailbox::new(context.child("voter"), NZUsize!(8));
            let (requester, mut requester_mailbox) = TestActor::new(
                context.child("requester"),
                Config {
                    scheme: schemes[0].clone(),
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout,
                    fetch_retry_delay,
                    term_length: TermLength::ONE,
                },
            );
            let _requester = requester.start(voter::Mailbox::new(voter_sender), sender, receiver);
            let _requester_journal =
                open(&context, "requester_journal", &mut requester_mailbox).await;
            requester_mailbox.resolve(
                View::new(2),
                View::new(1),
                Kind::Notarization,
                Some(participants[1].clone()),
            );
            context.sleep_until(start + Duration::from_millis(50)).await;
            assert!(has_metric_value(
                &context.encode(),
                "requests_sent_total",
                1
            ));

            // Expiry alone cannot dispatch the next request while its backoff is pending.
            context
                .sleep_until(start + fetch_timeout.get() + fetch_retry_delay / 2)
                .await;
            assert!(has_metric_value(
                &context.encode(),
                "requests_sent_total",
                1
            ));

            // The shorter retry delay releases the request before another timeout elapses.
            context
                .sleep_until(start + fetch_timeout.get() + fetch_retry_delay * 2)
                .await;
            assert!(has_metric_value(
                &context.encode(),
                "requests_sent_total",
                2
            ));
        });
    }

    /// A committee member whose scheme cannot sign never selects itself as a fetch target.
    #[test_async]
    async fn member_without_share_does_not_fetch_from_itself() {
        let runtime = deterministic::Runner::timed(Duration::from_secs(10));
        runtime.start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let member = ed25519::first_member(&fixture, NAMESPACE);
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = fixture;
            let fetch_timeout = NZDuration!(Duration::from_secs(5));
            let (checked_sender, mut checked_receiver) = mpsc::unbounded_channel();
            let sender = RateLimitedSender {
                checked: checked_sender,
                ready_at: context.current() + fetch_timeout.get(),
            };
            let (_, receiver) = inert_channel(&participants);
            let (requester_voter_sender, _requester_voter_receiver) =
                mailbox::new(context.child("requester_voter"), NZUsize!(8));
            let (requester, mut requester_mailbox) = TestActor::new(
                context.child("requester"),
                Config {
                    scheme: member,
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout,
                    fetch_retry_delay: fetch_timeout.get(),
                    term_length: TermLength::ONE,
                },
            );
            let requester_journal =
                open(&context, "requester_journal", &mut requester_mailbox).await;
            let _requester = requester.start(
                voter::Mailbox::new(requester_voter_sender),
                sender,
                receiver,
            );

            // Advancing to view 2 opens a background fetch for view 1. Rate limiting
            // every peer makes it inspect the entire candidate set in one synchronous
            // pass, regardless of selection order.
            let _requester_journal = publish(
                requester_journal,
                &mut requester_mailbox,
                Certificate::Nullification(build_nullification(
                    &schemes,
                    &verifier,
                    EPOCH,
                    View::new(2),
                )),
            )
            .await;
            let mut checked = vec![
                checked_receiver
                    .recv()
                    .await
                    .expect("background fetch must check a candidate"),
            ];
            while let Ok(peer) = checked_receiver.try_recv() {
                checked.push(peer);
            }
            checked.sort();
            assert_eq!(
                checked,
                participants.iter().skip(1).cloned().collect::<Vec<_>>()
            );
        });
    }

    /// Certification recovery fetches a missing mid-term parent from an
    /// available holder when the term leader is unavailable.
    #[test_async]
    async fn untargeted_parent_fetch_uses_available_holder() {
        let runtime = deterministic::Runner::timed(Duration::from_secs(10));
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let elector: RoundRobinElector<TestScheme> = RoundRobin::<Sha256>::default()
                .with_term(
                    TERM_LENGTH,
                    NZDuration!(Duration::from_secs(1)),
                    ViewDelta::new(0),
                )
                .build(schemes[0].participants());
            let leader = usize::from(elector.elect(Round::new(EPOCH, View::new(1)), ()));
            assert_eq!(
                leader, 2,
                "fixture must leave the stable leader unavailable"
            );

            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                NetworkConfig {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(participants.len()),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                participants.clone(),
            )
            .await;
            network.start();

            let mut connections = Vec::new();
            for participant in &participants {
                connections.push(
                    oracle
                        .control(participant.clone())
                        .register(2, Quota::per_second(NZU32!(1_000)))
                        .await
                        .unwrap(),
                );
            }
            let mut connections = connections.into_iter();
            let requester_connection = connections.next().unwrap();
            let first_holder_connection = connections.next().unwrap();
            let _unavailable_leader_connection = connections.next().unwrap();
            let second_holder_connection = connections.next().unwrap();

            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            };
            for holder in [&participants[1], &participants[3]] {
                oracle
                    .add_link(participants[0].clone(), holder.clone(), link.clone())
                    .await
                    .unwrap();
                oracle
                    .add_link(holder.clone(), participants[0].clone(), link.clone())
                    .await
                    .unwrap();
            }

            let (requester_voter_sender, mut requester_voter_receiver) =
                mailbox::new(context.child("requester_voter"), NZUsize!(8));
            let (requester, mut requester_mailbox) = TestActor::new(
                context.child("requester"),
                Config {
                    scheme: schemes[0].clone(),
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TERM_LENGTH,
                },
            );
            let _requester_journal =
                open(&context, "requester_journal", &mut requester_mailbox).await;
            let _requester = requester.start(
                voter::Mailbox::new(requester_voter_sender),
                requester_connection.0,
                requester_connection.1,
            );

            let parent = build_notarization(&schemes, &verifier, EPOCH, View::new(2));
            let mut holders = Vec::new();
            for (index, connection) in [(1, first_holder_connection), (3, second_holder_connection)]
            {
                let (voter_sender, voter_receiver) =
                    mailbox::new(context.child("holder_voter"), NZUsize!(8));
                let (holder, mut holder_mailbox) = TestActor::new(
                    context.child("holder"),
                    Config {
                        scheme: schemes[index].clone(),
                        blocker: NoopBlocker::default(),
                        strategy: Sequential,
                        epoch: EPOCH,
                        mailbox_size: NZUsize!(8),
                        fetch_timeout: NZDuration!(Duration::from_millis(200)),
                        fetch_retry_delay: Duration::from_millis(200),
                        term_length: TERM_LENGTH,
                    },
                );
                let holder_journal = open(
                    &context,
                    &format!("holder_journal_{index}"),
                    &mut holder_mailbox,
                )
                .await;
                let handle = holder.start(
                    voter::Mailbox::new(voter_sender),
                    connection.0,
                    connection.1,
                );
                let journal = publish(
                    holder_journal,
                    &mut holder_mailbox,
                    Certificate::Notarization(parent.clone()),
                )
                .await;

                // Keep the holder and its mailboxes alive until the fetch completes.
                holders.push((handle, holder_mailbox, voter_receiver, journal));
            }

            // Request the parent from any peer. The voter test covers the child
            // that triggers this request.
            context.sleep(Duration::from_millis(10)).await;
            requester_mailbox.resolve(View::new(3), View::new(2), Kind::Notarization, None);

            let recovered = select! {
                message = requester_voter_receiver.recv() => {
                    message.expect("voter mailbox closed")
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("missing parent was not fetched from an available validator");
                },
            };
            assert!(matches!(
                recovered,
                voter::Message::Verified {
                    certificate: Certificate::Notarization(fetched),
                    ..
                } if fetched == parent
            ));
        });
    }

    type TestChannel = (
        simulated::Sender<PublicKey, deterministic::Context>,
        simulated::Receiver<PublicKey>,
    );
    type Wire = WireMessage<U64>;

    /// Connect the holder to each peer in committee order.
    async fn serving_network(
        context: &deterministic::Context,
        participants: &[PublicKey],
        holder: &PublicKey,
        quota: Quota,
    ) -> (TestChannel, Vec<TestChannel>) {
        // Track the whole committee before registering its channels.
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetworkConfig {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(participants.len()),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            participants.iter().cloned(),
        )
        .await;
        network.start();

        // Give each peer a bidirectional link to the holder.
        let channel = oracle
            .control(holder.clone())
            .register(2, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        let mut peers = Vec::new();
        for peer in participants.iter().filter(|peer| *peer != holder) {
            peers.push(
                oracle
                    .control(peer.clone())
                    .register(2, quota)
                    .await
                    .unwrap(),
            );
            oracle
                .add_link(peer.clone(), holder.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(holder.clone(), peer.clone(), link.clone())
                .await
                .unwrap();
        }
        (channel, peers)
    }

    async fn serving_actor<E: Clock + CryptoRng + Metrics + Spawner + Storage>(
        context: &E,
        scheme: TestScheme,
        proof: TestCertificate,
    ) -> (TestActor<E>, TestMailbox<E>, TestJournal<E>) {
        // Only the replay marker fits in the resolver's ready queue before startup.
        let (actor, mut mailbox) = TestActor::new(
            context.child("holder"),
            Config {
                scheme,
                blocker: NoopBlocker::default(),
                strategy: Sequential,
                epoch: EPOCH,
                mailbox_size: NZUsize!(1),
                fetch_timeout: NZDuration!(Duration::from_millis(200)),
                fetch_retry_delay: Duration::from_millis(200),
                term_length: TERM_LENGTH,
            },
        );

        // Keep the writer alive until all requests finish.
        let journal = open(context, "holder_journal", &mut mailbox).await;
        let journal = publish(journal, &mut mailbox, proof).await;
        (actor, mailbox, journal)
    }

    fn request(id: u64, view: View) -> Bytes {
        Wire {
            id,
            payload: Payload::Request(view.into()),
        }
        .encode()
    }

    async fn receive(receiver: &mut simulated::Receiver<PublicKey>) -> Wire {
        let (_, bytes) = receiver.recv().await.unwrap();
        Wire::decode_cfg(bytes, &()).unwrap()
    }

    #[commonware_macros::stability(ALPHA)]
    #[test]
    fn cold_nullification_fetch_repairs_before_verification() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut ctx| async move {
            let cold::Peers {
                network,
                source,
                observer,
                session,
                reader,
                ..
            } = cold::setup(ctx.child("forests"), Protocol::Simplex).await;
            let epoch = reader.catalog().epoch;
            let view = View::new(1);
            let signer = Simplex::signer(session).unwrap();
            assert!(signer.signing_ready().await);
            let vote = Nullify::sign::<Sha256Digest>(&signer, Round::new(epoch, view)).unwrap();
            let proof = Certificate::<Simplex, Sha256Digest>::Nullification(
                Nullification::from_owned_nullifies(&signer, non_empty![vote], &Sequential)
                    .unwrap(),
            );
            let verifier = Simplex::verifier(reader.catalog().clone()).unwrap();
            assert!(!proof.verify(&mut ctx, &verifier, &Sequential));

            let control = network.control(observer.clone());
            let (tx, rx) = control.register(1, BOUNDED_QUOTA).await.unwrap();
            let (mut peer, mut requests) = network
                .control(source.clone())
                .register(1, BOUNDED_QUOTA)
                .await
                .unwrap();
            let (mut actor, mut inbox) = Actor::<_, _, _, Sha256Digest, _>::new(
                ctx.child("resolver"),
                Config {
                    scheme: verifier.clone(),
                    blocker: control,
                    strategy: Sequential,
                    epoch,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(50),
                    term_length: TermLength::ONE,
                },
            );
            actor.preflight = Some(Simplex::resolver::<Sha256Digest>(
                &reader,
                actor.term_length(),
            ));
            let (voter, mut delivered) = mailbox::new(ctx.child("voter"), NZUsize!(2));
            actor.start(voter::Mailbox::new(voter), tx, rx);
            inbox.resolve(view.next(), view, Kind::Nullification, Some(source));
            let fetch = receive(&mut requests).await;
            assert_eq!(fetch.payload, Payload::Request(view.into()));
            let response = Wire {
                id: fetch.id,
                payload: Payload::Response(proof.encode()),
            };
            peer.send(Recipients::One(observer), response.encode(), true);
            assert!(matches!(delivered.recv().await,
                Some(voter::Message::Verified { certificate, .. }) if certificate == proof
            ));
            assert!(proof.verify(&mut ctx, &verifier, &Sequential));
            assert!(network.blocked().await.unwrap().is_empty());
        });
    }

    /// A peer reading a cold section must leave incoming repair and other peers free to progress.
    #[test_async]
    async fn cold_read_allows_repair_and_serving() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Two peers ask the holder for view 2. A third supplies a newer finalization.
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let holder = &participants[0];
            let ((sender, receiver), mut peers) = serving_network(
                &context,
                &participants,
                holder,
                Quota::per_second(NZU32!(10)),
            )
            .await;
            let [
                (first_tx, first_rx),
                (second_tx, second_rx),
                (source_tx, source_rx),
            ] = peers.as_mut_slice()
            else {
                panic!("expected two requesters and a repair source");
            };
            let gates = Gates::default();
            let storage = DelayedReadContext {
                inner: context.child("storage"),
                pending: gates.clone(),
            };
            let original = Certificate::Nullification(build_nullification(
                &schemes,
                &verifier,
                EPOCH,
                View::new(1),
            ));
            let (actor, mut mailbox, journal) =
                serving_actor(&storage, schemes[0].clone(), original.clone()).await;
            let (voter, mut delivered) = mailbox::new(context.child("voter"), NZUsize!(1));
            let _holder = actor.start(voter::Mailbox::new(voter), sender, receiver);

            // The proof spans more pages than the cache holds. Wait for actual storage I/O.
            let view = View::new(2);
            let gate = gates.arm();
            first_tx.send(Recipients::One(holder.clone()), request(1, view), true);
            gate.blocked.await.unwrap();

            // Resolve a missing parent through the network while the first reply is blocked.
            let parent = View::new(10);
            let finalized =
                Certificate::Finalization(build_finalization(&schemes, &verifier, EPOCH, parent));
            mailbox.resolve(
                parent.next(),
                parent,
                Kind::Notarization,
                Some(participants[3].clone()),
            );
            let fetch = receive(source_rx).await;
            assert_eq!(fetch.payload, Payload::Request(parent.into()));
            let response = Wire {
                id: fetch.id,
                payload: Payload::Response(finalized.encode()),
            };
            source_tx.send(Recipients::One(holder.clone()), response.encode(), true);
            assert!(matches!(
                delivered.recv().await.unwrap(),
                voter::Message::Verified { certificate, .. } if certificate == finalized
            ));

            // The second peer gets the finalization before the old read can finish.
            let (_journal, pruned) = journal.prune(parent.get()).await.unwrap();
            assert!(pruned);
            second_tx.send(Recipients::One(holder.clone()), request(2, view), true);
            assert_eq!(
                receive(second_rx).await,
                Wire {
                    id: 2,
                    payload: Payload::Response(finalized.encode())
                }
            );

            // The first reader still holds the section it selected before pruning.
            gate.release.send(()).unwrap();
            assert_eq!(
                receive(first_rx).await,
                Wire {
                    id: 1,
                    payload: Payload::Response(original.encode())
                }
            );
        });
    }

    #[test_async]
    async fn pruned_certificates_miss_without_stopping_the_resolver() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Publish a notarization and a covering nullification in separate sections.
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let holder = &participants[0];
            let ((sender, receiver), mut peers) = serving_network(
                &context,
                &participants,
                holder,
                Quota::per_second(NZU32!(10)),
            )
            .await;
            let exact = View::new(1);
            let notarization =
                Certificate::Notarization(build_notarization(&schemes, &verifier, EPOCH, exact));
            let nullification = |view| {
                Certificate::Nullification(build_nullification(&schemes, &verifier, EPOCH, view))
            };
            let skipped = nullification(View::new(2));
            let retained = nullification(View::new(6));
            let (actor, mut mailbox, journal) =
                serving_actor(&context, schemes[0].clone(), notarization.clone()).await;
            let journal = publish(journal, &mut mailbox, skipped.clone()).await;
            let journal = publish(journal, &mut mailbox, retained.clone()).await;
            let (voter, _delivered) = mailbox::new(context.child("voter"), NZUsize!(1));
            let _holder = actor.start(voter::Mailbox::new(voter), sender, receiver);

            // Prove the resolver knows both locations before the voter prunes them.
            let (tx, rx) = &mut peers[0];
            let mut check = async |id, view, payload| {
                tx.send(Recipients::One(holder.clone()), request(id, view), true);
                assert_eq!(receive(rx).await, Wire { id, payload });
            };
            let covered = View::new(3);
            check(1, exact, Payload::Response(notarization.encode())).await;
            check(2, covered, Payload::Response(skipped.encode())).await;

            // The journal's view advances before the resolver receives the finalization.
            let (_journal, pruned) = journal.prune(retained.view().get()).await.unwrap();
            assert!(pruned);
            check(3, exact, Payload::Error).await;
            check(4, covered, Payload::Error).await;
            check(5, retained.view(), Payload::Response(retained.encode())).await;
        });
    }

    #[rstest::rstest]
    #[case::closed(false)]
    #[should_panic(expected = "failed to read certificate")]
    #[case::failed(true)]
    fn interrupted_certificate_read(#[case] fail: bool) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|mut context| async move {
            // Serve a certificate too large to stay in the journal cache.
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let holder = &participants[0];
            let ((sender, receiver), mut peers) = serving_network(
                &context,
                &participants,
                holder,
                Quota::per_second(NZU32!(10)),
            )
            .await;
            let gates = Gates::default();
            let storage = DelayedReadContext {
                inner: context.child("storage"),
                pending: gates.clone(),
            };
            let proof = Certificate::Nullification(build_nullification(
                &schemes,
                &verifier,
                EPOCH,
                View::new(1),
            ));
            let (actor, _mailbox, _journal) =
                serving_actor(&storage, schemes[0].clone(), proof).await;
            let (voter, _delivered) = mailbox::new(context.child("voter"), NZUsize!(1));
            let task = actor.start(voter::Mailbox::new(voter), sender, receiver);

            // Interrupt the same read with either a storage fault or a closed worker.
            let gate = gates.arm();
            peers[0].0.send(
                Recipients::One(holder.clone()),
                request(1, View::new(2)),
                true,
            );
            gate.blocked.await.unwrap();
            if fail {
                context.storage().set_read_rate(Some(probability!(1.0)));
                gate.release.send(()).unwrap();
            } else {
                drop(gate.release);
            }
            task.await.unwrap();
        });
    }

    /// Peer requests the network admits are all served even when every peer bursts at once.
    #[test_async]
    async fn served_requests_hold_channel_capacity() {
        /// Requests sent by each peer before the holder starts.
        const BURST: u32 = 2;

        let runtime = deterministic::Runner::timed(Duration::from_secs(10));
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let quota = Quota::per_second(NonZeroU32::new(BURST).unwrap());
            let holder = &participants[1];
            let ((sender, receiver), mut requesters) =
                serving_network(&context, &participants, holder, quota).await;

            // Each requester sends its full burst before the holder starts, so the holder's
            // resolver engine forwards every request to the handler in one pass.
            let view = View::new(1);
            for (index, (peer, _)) in requesters.iter_mut().enumerate() {
                for id in 0..BURST {
                    let id = index as u64 * u64::from(BURST) + u64::from(id);
                    peer.send(Recipients::One(holder.clone()), request(id, view), true);
                }
            }
            context.sleep(Duration::from_millis(50)).await;

            // The handler mailbox holds the channel's capacity even with a mailbox size of one.
            let (voter_sender, _voter_receiver) =
                mailbox::new(context.child("holder_voter"), NZUsize!(8));
            let proof =
                Certificate::Nullification(build_nullification(&schemes, &verifier, EPOCH, view));
            let (actor, _mailbox, _journal) =
                serving_actor(&context, schemes[1].clone(), proof.clone()).await;
            let _holder = actor.start(voter::Mailbox::new(voter_sender), sender, receiver);

            // Check the proof on every reply and reject duplicate request IDs.
            let mut answered = BTreeSet::new();
            let expected = Payload::Response(proof.encode());
            for (_, receiver) in requesters.iter_mut() {
                for _ in 0..BURST {
                    let reply = select! {
                        reply = receive(receiver) => reply,
                        _ = context.sleep(Duration::from_secs(2)) => {
                            panic!("every request in the burst must be answered");
                        },
                    };
                    assert_eq!(reply.payload, expected);
                    assert!(answered.insert(reply.id));
                }
            }
        });
    }

    /// A valid notarization that does not settle the ask does not prevent a
    /// different peer from supplying the requested nullification.
    #[test_async]
    async fn unresolved_delivery_does_not_block_nullification_fetch() {
        let runtime = deterministic::Runner::timed(Duration::from_secs(10));
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                NetworkConfig {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(participants.len()),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                participants.clone(),
            )
            .await;
            network.start();

            let mut connections = Vec::new();
            for participant in &participants {
                connections.push(
                    oracle
                        .control(participant.clone())
                        .register(2, Quota::per_second(NZU32!(1_000)))
                        .await
                        .unwrap(),
                );
            }
            let mut connections = connections.into_iter();
            let requester_connection = connections.next().unwrap();
            let first_responder_connection = connections.next().unwrap();
            let nullification_holder_connection = connections.next().unwrap();
            let _unused_connection = connections.next().unwrap();

            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(
                    participants[0].clone(),
                    participants[1].clone(),
                    link.clone(),
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    participants[1].clone(),
                    participants[0].clone(),
                    link.clone(),
                )
                .await
                .unwrap();

            let (requester_voter_sender, mut requester_voter_receiver) =
                mailbox::new(context.child("requester_voter"), NZUsize!(8));

            // The resolver can retry an unlinked peer. Make the notarization
            // holder the only eligible responder for the first fetch.
            let mut requester_control = oracle.control(participants[0].clone());
            commonware_p2p::block!(requester_control, participants[2].clone(), "unavailable");
            commonware_p2p::block!(requester_control, participants[3].clone(), "unavailable");
            let (requester, mut requester_mailbox) = Actor::<_, _, _, Sha256Digest, _>::new(
                context.child("requester"),
                Config {
                    scheme: schemes[0].clone(),
                    blocker: requester_control.clone(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TermLength::ONE,
                },
            );
            let requester_journal =
                open(&context, "requester_journal", &mut requester_mailbox).await;
            let _requester = requester.start(
                voter::Mailbox::new(requester_voter_sender),
                requester_connection.0,
                requester_connection.1,
            );

            let (first_voter_sender, _first_voter_receiver) =
                mailbox::new(context.child("first_voter"), NZUsize!(8));
            let (first_responder, mut first_responder_mailbox) = TestActor::new(
                context.child("first_responder"),
                Config {
                    scheme: schemes[1].clone(),
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TermLength::ONE,
                },
            );
            let first_responder_journal = open(
                &context,
                "first_responder_journal",
                &mut first_responder_mailbox,
            )
            .await;
            let _first_responder = first_responder.start(
                voter::Mailbox::new(first_voter_sender),
                first_responder_connection.0,
                first_responder_connection.1,
            );

            let (holder_voter_sender, _holder_voter_receiver) =
                mailbox::new(context.child("holder_voter"), NZUsize!(8));
            let (nullification_holder, mut nullification_holder_mailbox) = TestActor::new(
                context.child("nullification_holder"),
                Config {
                    scheme: schemes[2].clone(),
                    blocker: NoopBlocker::default(),
                    strategy: Sequential,
                    epoch: EPOCH,
                    mailbox_size: NZUsize!(8),
                    fetch_timeout: NZDuration!(Duration::from_millis(200)),
                    fetch_retry_delay: Duration::from_millis(200),
                    term_length: TermLength::ONE,
                },
            );
            let nullification_holder_journal = open(
                &context,
                "nullification_holder_journal",
                &mut nullification_holder_mailbox,
            )
            .await;
            let _nullification_holder = nullification_holder.start(
                voter::Mailbox::new(holder_voter_sender),
                nullification_holder_connection.0,
                nullification_holder_connection.1,
            );

            let requested = View::new(1);
            let notarized = requested.next();
            let notarization = build_notarization(&schemes, &verifier, EPOCH, notarized);
            // The certified floor answers a lower-view request.
            let _first = publish(
                first_responder_journal,
                &mut first_responder_mailbox,
                Certificate::Notarization(notarization.clone()),
            )
            .await;
            let nullification = build_nullification(&schemes, &verifier, EPOCH, requested);
            let _nullification_holder_journal = publish(
                nullification_holder_journal,
                &mut nullification_holder_mailbox,
                Certificate::Nullification(nullification.clone()),
            )
            .await;
            context.sleep(Duration::from_millis(10)).await;

            // A later nullification exposes a gap and starts an unrestricted
            // background fetch. The only connected peer answers with a valid
            // notarization that does not settle the nullification ask.
            let _requester_journal = publish(
                requester_journal,
                &mut requester_mailbox,
                Certificate::Nullification(build_nullification(
                    &schemes, &verifier, EPOCH, notarized,
                )),
            )
            .await;
            let first = select! {
                message = requester_voter_receiver.recv() => {
                    message.expect("voter mailbox closed")
                },
                _ = context.sleep(Duration::from_secs(2)) => {
                    panic!("notarization was not fetched");
                },
            };
            assert!(matches!(
                first,
                voter::Message::Verified {
                    certificate: Certificate::Notarization(ref fetched),
                    ..
                } if fetched == &notarization
            ));

            // Switch to the nullification holder once both directions are linked.
            commonware_p2p::block!(requester_control, participants[1].clone(), "unavailable");
            oracle
                .add_link(
                    participants[0].clone(),
                    participants[2].clone(),
                    link.clone(),
                )
                .await
                .unwrap();
            oracle
                .add_link(participants[2].clone(), participants[0].clone(), link)
                .await
                .unwrap();
            oracle
                .unblock(participants[0].clone(), participants[2].clone())
                .await
                .unwrap();
            context.sleep(Duration::from_millis(10)).await;

            // The unresolved delivery releases the network slot. An ancestry subscriber
            // for the same view can fetch the needed nullification from another peer.
            requester_mailbox.resolve(
                View::new(3),
                requested,
                Kind::Nullification,
                Some(participants[2].clone()),
            );
            let recovered = select! {
                message = requester_voter_receiver.recv() => {
                    message.expect("voter mailbox closed")
                },
                _ = context.sleep(Duration::from_secs(2)) => {
                    panic!("unresolved delivery blocked ancestry repair");
                },
            };
            assert!(matches!(
                recovered,
                voter::Message::Verified {
                    certificate: Certificate::Nullification(fetched),
                    ..
                } if fetched == nullification
            ));
        });
    }

    /// One scan reaches the resolver as a single batch. An update that only
    /// settles an outstanding fetch retires it and sends no batch.
    #[test_async]
    async fn scan_fetches_issue_as_one_batch() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            actor.updated(&mut resolver, &Update::Nullification(View::new(20), None));
            assert_eq!(resolver.batches(), vec![vec![1, 6, 11, 16]]);

            actor.updated(&mut resolver, &Update::Nullification(View::new(6), None));
            assert_eq!(resolver.batches(), vec![vec![1, 6, 11, 16]]);
            assert!(resolver.singles().is_empty());
            assert_eq!(resolver.outstanding(), vec![1, 11, 16]);
        });
    }

    #[test_async]
    async fn updates_maintain_resolver_pending_set() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            // The first certificate emits requests at the term anchors.
            actor.updated(&mut resolver, &Update::Nullification(View::new(20), None));
            assert_eq!(resolver.outstanding(), vec![1, 6, 11, 16]);

            // A covering nullification retains out only its own term's requests
            // (here, the request at its own view): views below its start and
            // above its term end stay pending.
            actor.updated(&mut resolver, &Update::Nullification(View::new(6), None));
            assert_eq!(resolver.outstanding(), vec![1, 11, 16]);

            // A mid-term floor raise drops the requests below it and re-scans
            // the stranded term tail (view 5).
            let finalization = build_finalization(&schemes, &verifier, EPOCH, View::new(4));
            actor.updated(
                &mut resolver,
                &Update::received(&TestCertificate::Finalization(finalization)),
            );
            assert_eq!(resolver.outstanding(), vec![5, 11, 16]);

            // A below-floor nullification covering the floor's term retains
            // out the request at its term end (view 5), not just the request
            // at its own view.
            actor.updated(&mut resolver, &Update::Nullification(View::new(2), None));
            assert_eq!(resolver.outstanding(), vec![11, 16]);

            // A floor raise drops the request at the floor view itself and
            // re-scans the stranded term tail (view 12).
            let finalization = build_finalization(&schemes, &verifier, EPOCH, View::new(11));
            actor.updated(
                &mut resolver,
                &Update::received(&TestCertificate::Finalization(finalization)),
            );
            assert_eq!(resolver.outstanding(), vec![12, 16]);

            // A nullification at the floor covering the floor's term retains
            // out mid-term requests strictly inside its range.
            actor.updated(&mut resolver, &Update::Nullification(View::new(11), None));
            assert_eq!(resolver.outstanding(), vec![16]);
        });
    }

    /// A resolve without a target must open an untargeted fetch, not be
    /// dropped.
    #[test_async]
    async fn resolve_without_target_falls_back_to_untargeted_fetch() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let actor = build_actor(context, verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let requested = View::new(9);

            actor.resolve(
                &mut resolver,
                View::new(10),
                requested,
                Kind::Notarization,
                None,
            );
            assert!(resolver.targeted().is_empty());
            assert_eq!(resolver.outstanding(), vec![9]);
            assert_eq!(
                resolver.subscriptions(9),
                vec![Ask::ancestry(Kind::Notarization)]
            );
        });
    }

    #[test_async]
    async fn targeted_fetches_drop_only_when_ask_is_satisfied() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                schemes,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let requested = View::new(3);

            actor.resolve(
                &mut resolver,
                View::new(10),
                requested,
                Kind::Nullification,
                Some(participants[0].clone()),
            );
            actor.resolve(
                &mut resolver,
                View::new(11),
                requested,
                Kind::Notarization,
                Some(participants[1].clone()),
            );
            resolver.fetch(Fetch {
                key: U64::from(requested),
                subscriber: Ask::backfill(),
                span: tracing::Span::none(),
            });
            assert_eq!(
                resolver.targeted(),
                vec![
                    (
                        3,
                        Ask::ancestry(Kind::Nullification),
                        participants[0].clone()
                    ),
                    (
                        3,
                        Ask::ancestry(Kind::Notarization),
                        participants[1].clone()
                    ),
                ]
            );
            assert_eq!(
                resolver.subscriptions(3),
                vec![
                    Ask::backfill(),
                    Ask::ancestry(Kind::Nullification),
                    Ask::ancestry(Kind::Notarization),
                ]
            );

            // A covering nullification completes both background repair and
            // the targeted nullification request. It must preserve the
            // targeted parent request. That opposite evidence is the reason
            // the parent certificate is still needed.
            actor.updated(&mut resolver, &Update::Nullification(requested, None));
            assert_eq!(
                resolver.subscriptions(3),
                vec![Ask::ancestry(Kind::Notarization)]
            );
            actor.resolve(
                &mut resolver,
                View::new(14),
                requested,
                Kind::Nullification,
                Some(participants[2].clone()),
            );
            actor.resolve(
                &mut resolver,
                View::new(14),
                requested.next(),
                Kind::Nullification,
                Some(participants[2].clone()),
            );
            assert_eq!(resolver.targeted().len(), 2);

            // Exercise the mirror case at another key. Holding the exact
            // parent completes only the targeted parent request. It does not
            // provide the nullification needed to skip that view.
            let second_requested = requested.next_term_start(actor.state.term_length());
            actor.resolve(
                &mut resolver,
                View::new(12),
                second_requested,
                Kind::Nullification,
                Some(participants[2].clone()),
            );
            actor.resolve(
                &mut resolver,
                View::new(13),
                second_requested,
                Kind::Notarization,
                Some(participants[3].clone()),
            );
            resolver.fetch(Fetch {
                key: U64::from(second_requested),
                subscriber: Ask::backfill(),
                span: tracing::Span::none(),
            });
            certify(&mut actor, &mut resolver, second_requested);

            // The certified notarization is now the floor, which satisfies
            // background repair at that view. The targeted nullification ask
            // survives: a notarization is not a nullification covering it.
            assert_eq!(
                resolver.subscriptions(6),
                vec![Ask::ancestry(Kind::Nullification)]
            );
            actor.resolve(
                &mut resolver,
                View::new(14),
                second_requested,
                Kind::Notarization,
                Some(participants[0].clone()),
            );
            assert_eq!(resolver.targeted().len(), 4);

            // A numeric floor raise alone does not identify which ancestry
            // requirement it satisfies. Both remaining targeted requests
            // survive until matching evidence or finalization arrives.
            actor.apply_effects(&mut resolver, vec![Effect::Raised(second_requested)]);
            assert_eq!(resolver.outstanding(), vec![3, 6]);

            // Finalization is the universal boundary. No valid proposal can
            // require ancestry at or below it. It removes every such key and
            // prevents a delayed mailbox request from recreating stale work.
            let finalized = second_requested;
            actor.updated(
                &mut resolver,
                &Update::received(&TestCertificate::Finalization(build_finalization(
                    &schemes, &verifier, EPOCH, finalized,
                ))),
            );
            assert!(resolver.outstanding().is_empty());
            actor.resolve(
                &mut resolver,
                finalized.next(),
                requested,
                Kind::Notarization,
                Some(participants[0].clone()),
            );
            assert!(resolver.outstanding().is_empty());
            assert_eq!(resolver.targeted().len(), 4);
        });
    }

    #[test_async]
    async fn exact_certified_notarization_is_preferred_over_covering_nullification_and_floor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut responder = build_actor(context.child("responder"), verifier, TERM_LENGTH);
            let mut responder_resolver = RecordingResolver::default();

            let requested = View::new(3);
            let nullification = Location {
                section: requested.get(),
                offset: 1,
            };
            responder.updated(
                &mut responder_resolver,
                &Update::Nullification(requested, Some(nullification)),
            );
            let expected_parent = Response::Stored(at(requested));
            certify(&mut responder, &mut responder_resolver, requested);
            let floor = View::new(4);
            certify(&mut responder, &mut responder_resolver, floor);

            // Both a covering nullification and the exact certified parent are
            // held for the requested view.
            assert!(responder.state.settled(requested, Kind::Nullification));
            assert!(responder.state.settled(requested, Kind::Notarization));

            // The exact certified parent is preferred to both the covering
            // nullification and a nonmatching higher floor.
            assert_eq!(responder.state.produce(requested), Some(expected_parent));
        });
    }

    #[test_async]
    async fn higher_certified_floor_does_not_hide_older_finalization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut responder =
                build_actor(context.child("responder"), verifier.clone(), TERM_LENGTH);
            let mut responder_resolver = RecordingResolver::default();

            let requested = View::new(3);
            let finalization = Certificate::Finalization(build_finalization(
                &schemes, &verifier, EPOCH, requested,
            ));
            responder.updated(&mut responder_resolver, &Update::received(&finalization));

            let floor = View::new(6);
            certify(&mut responder, &mut responder_resolver, floor);

            // The notarization is now the construction floor, but returning it
            // for view 3 would leave the targeted ask unresolved. The retained
            // finalization settles that ask instead.
            let Some(Response::Finalization(data)) = responder.state.produce(requested) else {
                panic!("responder should retain settling finalization");
            };

            let (voter_tx, _voter_rx) = mailbox::new(context.child("requester_voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut requester = build_actor(context.child("requester"), verifier, TERM_LENGTH);
            let mut requester_resolver = RecordingResolver::default();
            let (response, receiver) = oneshot::channel();
            requester
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data,
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut requester_resolver,
                )
                .await;
            assert_eq!(
                receiver.await.unwrap(),
                Outcome::Resolved(Resolution::Complete)
            );
        });
    }

    #[test_async]
    async fn notarization_is_served_only_after_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(3);
            let notarization = build_notarization(&schemes, &verifier, EPOCH, view);
            let encoded = Certificate::Notarization(notarization).encode();

            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view,
                        data: encoded,
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert_eq!(
                receiver.await.unwrap(),
                Outcome::Resolved(Resolution::Complete)
            );
            assert!(actor.state.produce(view).is_none());

            actor.certified(&mut resolver, view, Some(at(view)));
            assert_eq!(actor.state.produce(view), Some(Response::Stored(at(view))));
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/pull/5097.
    ///
    /// The resolver engine can release its handles to a fetch span after the
    /// actor checks that a delivery is still wanted. The delivery then holds the
    /// only handle, and processing must still run under that span.
    #[test_collect_traces]
    fn pr_5097_regression(traces: TraceStorage) {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let (handler_tx, mut handler_rx) = mailbox::new(context.child("handler"), NZUsize!(8));
            let mut handler = Handler::new(handler_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(3);
            let notarization = build_notarization(&schemes, &verifier, EPOCH, view);

            // The handler keeps only a clone of the first subscriber's span and
            // drops the delivery, so the queued message holds the only handle.
            let _outcome = handler.deliver(
                Delivery {
                    key: U64::from(view),
                    subscribers: non_empty_vec![(
                        Ask::ancestry(Kind::Notarization),
                        tracing::info_span!("test.fetch"),
                    )],
                },
                Certificate::Notarization(notarization).encode(),
            );
            let message = handler_rx.recv().await.unwrap();
            actor
                .handle_resolver(message, &mut voter, &mut resolver)
                .await;
        });

        // Processing runs under a delivery span whose parent is the fetch span.
        traces
            .get_all()
            .expect_event(|event| {
                event.spans.windows(2).any(|pair| {
                    pair[0].content == "simplex.resolver.deliver" && pair[1].content == "test.fetch"
                })
            })
            .unwrap();
    }

    #[test_async]
    async fn nullification_satisfies_target_at_certified_floor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier, TermLength::ONE);
            let mut resolver = RecordingResolver::default();
            let view = View::new(3);

            // Certify the view first, then request its coexisting
            // nullification as ancestry for a proposal that skips it.
            certify(&mut actor, &mut resolver, view);
            let floor = View::new(8);
            certify(&mut actor, &mut resolver, floor);
            actor.resolve(
                &mut resolver,
                View::new(10),
                view,
                Kind::Nullification,
                Some(participants[0].clone()),
            );
            assert_eq!(
                resolver.subscriptions(3),
                vec![Ask::ancestry(Kind::Nullification)]
            );

            // The certified floor stays in place, but locally observing the
            // nullification must retire the exact targeted ask it satisfies.
            actor.updated(&mut resolver, &Update::Nullification(view, None));
            assert!(resolver.outstanding().is_empty());
            assert_eq!(
                actor.state.produce(View::new(6)),
                Some(Response::Stored(at(floor)))
            );
            actor.resolve(
                &mut resolver,
                View::new(11),
                view,
                Kind::Nullification,
                Some(participants[1].clone()),
            );
            assert_eq!(resolver.targeted().len(), 1);
        });
    }

    #[test_async]
    async fn higher_certified_floor_does_not_suppress_exact_parent_fetch() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let floor = View::new(6);

            certify(&mut actor, &mut resolver, floor);

            actor.resolve(
                &mut resolver,
                View::new(8),
                View::new(4),
                Kind::Notarization,
                Some(participants[0].clone()),
            );
            assert_eq!(
                resolver.targeted(),
                vec![(
                    4,
                    Ask::ancestry(Kind::Notarization),
                    participants[0].clone()
                )]
            );
        });
    }

    #[test_async]
    async fn certification_failure_retires_parent_target() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                participants,
                verifier,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(5);

            actor.resolve(
                &mut resolver,
                View::new(10),
                view,
                Kind::Notarization,
                Some(participants[0].clone()),
            );
            actor.updated(&mut resolver, &Update::Notarization(view));
            actor.certified(&mut resolver, view, None);

            // A false certification verdict is permanent. Parent repair is
            // retired, while ordinary repair asks for the nullification that
            // can now cover the failed view.
            assert_eq!(resolver.subscriptions(5), vec![Ask::backfill()]);
            actor.resolve(
                &mut resolver,
                View::new(11),
                view,
                Kind::Notarization,
                Some(participants[1].clone()),
            );
            assert_eq!(resolver.targeted().len(), 1);
        });
    }

    #[test_async]
    async fn parent_delivery_completes_on_possession_not_certification() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(6);

            // The exact parent was asked for and arrived. Certification is an
            // application verdict on evidence already in hand, so the fetch has
            // nothing left to retrieve and must not stay open waiting for it.
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view,
                        data: Certificate::<TestScheme, Sha256Digest>::Notarization(
                            build_notarization(&schemes, &verifier, EPOCH, view),
                        )
                        .encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert_eq!(
                receiver.await.unwrap(),
                Outcome::Resolved(Resolution::Complete)
            );

            // Possession settles the ask, but the notarization is not served
            // until it certifies.
            assert!(actor.state.settled(view, Kind::Notarization));
            assert!(actor.state.produce(view).is_none());
        });
    }

    #[test_async]
    async fn failed_certification_retires_parent_ask_until_finalization() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                verifier,
                participants,
                ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(6);

            actor.updated(&mut resolver, &Update::Notarization(view));
            actor.certified(&mut resolver, view, None);

            // The notarization is no longer an answer, and the tombstone keeps a
            // delayed request from recreating the ask. A floor raise above the
            // view must not resurrect it.
            assert!(actor.state.uncertifiable(view));
            assert!(actor.state.produce(view).is_none());
            let floor = View::new(9);
            certify(&mut actor, &mut resolver, floor);

            let targeted = resolver.targeted().len();
            actor.resolve(
                &mut resolver,
                View::new(11),
                view,
                Kind::Notarization,
                Some(participants[0].clone()),
            );
            assert_eq!(resolver.targeted().len(), targeted);
        });
    }

    #[test_async]
    async fn tombstoned_notarization_delivery_retires_without_recording() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, mut voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let view = View::new(6);

            let notarization = build_notarization(&schemes, &verifier, EPOCH, view);
            actor.updated(&mut resolver, &Update::Notarization(notarization.view()));
            actor.certified(&mut resolver, notarization.view(), None);

            // The failed verdict already settled this snapshot's ask. Its
            // notarization cannot become pending or notify the voter again.
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view,
                        data: Certificate::<TestScheme, Sha256Digest>::Notarization(notarization)
                            .encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert!(receiver.await.is_err());
            assert!(actor.state.uncertifiable(view));
            assert!(actor.state.produce(view).is_none());
            drop(voter);
            assert!(voter_rx.recv().await.is_none());

            // Finalization is the tombstone's retirement boundary.
            actor.updated(
                &mut resolver,
                &Update::received(&TestCertificate::Finalization(build_finalization(
                    &schemes,
                    &verifier,
                    EPOCH,
                    view.next(),
                ))),
            );
            assert!(!actor.state.uncertifiable(view));
        });
    }

    #[test_async]
    async fn valid_nullification_does_not_complete_parent_delivery() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            // The local requirement is intentionally absent from a delivery.
            // A covering nullification is a valid answer for the U64 key even
            // if the triggering proposal wanted a certified parent.
            let nullification = build_nullification(&schemes, &verifier, EPOCH, View::new(3));
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: View::new(4),
                        data: Certificate::<TestScheme, Sha256Digest>::Nullification(nullification)
                            .encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;

            assert_eq!(receiver.await.unwrap(), Outcome::Unresolved);
        });
    }

    #[test_async]
    async fn unrelated_higher_certified_notarization_does_not_complete_parent_delivery() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let requested = View::new(4);
            let notarization = build_notarization(&schemes, &verifier, EPOCH, View::new(6));
            certify(&mut actor, &mut resolver, notarization.view());
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: Certificate::<TestScheme, Sha256Digest>::Notarization(notarization)
                            .encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert_eq!(receiver.await.unwrap(), Outcome::Unresolved);
        });
    }

    #[test_async]
    async fn higher_notarization_does_not_complete_backfill_delivery() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            // A peer may answer a background fetch above our floor with its own
            // higher floor. That covers nothing at the requested view, so the
            // fetch stays open.
            let notarization = build_notarization(&schemes, &verifier, EPOCH, View::new(6));
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: View::new(4),
                        data: Certificate::<TestScheme, Sha256Digest>::Notarization(notarization)
                            .encode(),
                        asks: non_empty_vec![Ask::backfill()],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert_eq!(receiver.await.unwrap(), Outcome::Unresolved);
        });
    }

    #[test_async]
    async fn mixed_delivery_credits_only_newly_settled_asks() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let view = View::new(4);
            let certificates = [
                (
                    Kind::Nullification,
                    Certificate::Nullification(build_nullification(
                        &schemes, &verifier, EPOCH, view,
                    )),
                ),
                (
                    Kind::Notarization,
                    Certificate::Notarization(build_notarization(&schemes, &verifier, EPOCH, view)),
                ),
            ];

            for (kind, certificate) in certificates {
                let context = context.child(kind.as_str());
                let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
                let mut voter = voter::Mailbox::new(voter_tx);
                let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
                let mut resolver = RecordingResolver::default();

                // Coalesce backfill and both ancestry kinds under one key. Either
                // certificate can settle only part of this subscriber set.
                let asks = non_empty_vec![
                    Ask::backfill(),
                    Ask::ancestry(Kind::Nullification),
                    Ask::ancestry(Kind::Notarization),
                ];
                for ask in asks.iter() {
                    resolver.fetch(Fetch {
                        key: U64::from(view),
                        subscriber: *ask,
                        span: tracing::Span::none(),
                    });
                }

                // Credit the first response for settling some asks. Replaying the
                // same snapshot settles nothing new and must not earn more credit.
                for outcome in [Outcome::Resolved(Resolution::Partial), Outcome::Unresolved] {
                    let (response, receiver) = oneshot::channel();
                    actor
                        .handle_resolver(
                            HandlerMessage::Deliver {
                                span: tracing::Span::none(),
                                view,
                                data: certificate.encode(),
                                asks: asks.clone(),
                                response,
                            },
                            &mut voter,
                            &mut resolver,
                        )
                        .await;
                    assert_eq!(receiver.await.unwrap(), outcome);
                }

                // Nullification satisfies backfill and nullification ancestry.
                // Notarization satisfies only notarization ancestry.
                assert!(actor.state.settled(view, kind));
                let remaining = match kind {
                    Kind::Nullification => vec![Ask::ancestry(Kind::Notarization)],
                    Kind::Notarization => {
                        vec![Ask::backfill(), Ask::ancestry(Kind::Nullification)]
                    }
                };
                assert_eq!(resolver.subscriptions(view.get()), remaining);
            }
        });
    }

    #[test_async]
    async fn stale_delivery_records_new_evidence_without_credit() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, mut voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            // Settle the delivery's notarization ask while keeping a nullification
            // ask for the same view outstanding.
            let requested = View::new(4);
            actor.updated(&mut resolver, &Update::Notarization(requested));
            let higher = requested.next_term_start(TERM_LENGTH);
            actor.resolve(&mut resolver, higher, requested, Kind::Nullification, None);

            // The stale delivery contains a certificate for a later view, so its
            // evidence is still useful even though the original ask is settled.
            let certificate =
                Certificate::Notarization(build_notarization(&schemes, &verifier, EPOCH, higher));
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: certificate.encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;

            // A stale snapshot produces no scoring verdict and leaves the
            // outstanding nullification subscriber attached to the key.
            assert!(receiver.await.is_err());
            assert!(!actor.state.settled(requested, Kind::Nullification));
            assert_eq!(
                resolver.subscriptions(requested.get()),
                vec![Ask::ancestry(Kind::Nullification)]
            );

            // The new evidence must reach both the resolver state and the voter.
            assert!(actor.state.settled(higher, Kind::Notarization));
            assert!(matches!(
                voter_rx.recv().await.unwrap(),
                voter::Message::Verified { certificate: received, .. }
                    if received.encode() == certificate.encode()
            ));
        });
    }

    #[test_async]
    async fn already_certified_notarization_delivery_retires_snapshot() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let view = View::new(6);
            let notarization = build_notarization(&schemes, &verifier, EPOCH, view);
            certify(&mut actor, &mut resolver, notarization.view());

            // Build a second valid aggregate for the same proposal from a
            // different signer subset. Certification belongs to the proposal,
            // not to one encoding of its aggregate certificate.
            let votes: Vec<_> = schemes
                .iter()
                .take(3)
                .map(|scheme| Notarize::sign(scheme, notarization.proposal.clone()).unwrap())
                .collect();
            let alternate =
                Notarization::from_notarizes(&verifier, non_empty![@&votes], &Sequential).unwrap();
            assert_ne!(notarization, alternate);

            // Certification already settled this snapshot's parent ask, so
            // another aggregate for the same proposal cannot earn credit.
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view,
                        data: Certificate::<TestScheme, Sha256Digest>::Notarization(alternate)
                            .encode(),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert!(receiver.await.is_err());
            assert!(!actor.state.settled(view, Kind::Nullification));
        });
    }

    #[test_async]
    async fn finalization_completes_every_delivery_ask() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let requested = View::new(4);
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: Certificate::<TestScheme, Sha256Digest>::Finalization(
                            build_finalization(&schemes, &verifier, EPOCH, View::new(6)),
                        )
                        .encode(),
                        asks: non_empty_vec![
                            Ask::backfill(),
                            Ask::ancestry(Kind::Nullification),
                            Ask::ancestry(Kind::Notarization),
                        ],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;
            assert_eq!(
                receiver.await.unwrap(),
                Outcome::Resolved(Resolution::Complete)
            );
        });
    }

    #[test_async]
    async fn settled_key_ignores_delivery_without_validation() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, mut voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let requested = View::new(4);
            let finalization = Certificate::Finalization(build_finalization(
                &schemes,
                &verifier,
                EPOCH,
                View::new(6),
            ));
            actor.updated(&mut resolver, &Update::received(&finalization));
            assert!(actor.state.settled(requested, Kind::Nullification));
            assert!(actor.state.settled(requested, Kind::Notarization));

            // Garbage queued before local settlement is ignored without
            // decoding, verification, or peer penalty.
            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: Bytes::from_static(b"unverifiable"),
                        asks: non_empty_vec![
                            Ask::backfill(),
                            Ask::ancestry(Kind::Nullification),
                            Ask::ancestry(Kind::Notarization),
                        ],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;

            assert_eq!(receiver.await.unwrap(), Outcome::Ignored);
            assert!(!actor.state.settled(View::new(7), Kind::Nullification));
            assert_eq!(
                actor.state.produce(View::new(6)),
                Some(Response::Finalization(finalization.encode()))
            );
            drop(voter);
            assert!(voter_rx.recv().await.is_none());
        });
    }

    #[test_async]
    async fn nullification_only_settled_key_still_validates_delivery() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let requested = View::new(4);
            actor.updated(&mut resolver, &Update::Nullification(requested, None));
            assert!(actor.state.settled(requested, Kind::Nullification));
            assert!(!actor.state.settled(requested, Kind::Notarization));

            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: Bytes::from_static(b"unverifiable"),
                        asks: non_empty_vec![Ask::ancestry(Kind::Nullification)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;

            assert_eq!(receiver.await.unwrap(), Outcome::Invalid);
        });
    }

    #[test_async]
    async fn notarization_only_settled_key_still_validates_delivery() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture { verifier, .. } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let (voter_tx, _voter_rx) = mailbox::new(context.child("voter"), NZUsize!(8));
            let mut voter = voter::Mailbox::new(voter_tx);
            let mut actor = build_actor(context.child("actor"), verifier, TERM_LENGTH);
            let mut resolver = RecordingResolver::default();

            let requested = View::new(4);
            actor.updated(&mut resolver, &Update::Notarization(requested));
            assert!(!actor.state.settled(requested, Kind::Nullification));
            assert!(actor.state.settled(requested, Kind::Notarization));

            let (response, receiver) = oneshot::channel();
            actor
                .handle_resolver(
                    HandlerMessage::Deliver {
                        span: tracing::Span::none(),
                        view: requested,
                        data: Bytes::from_static(b"unverifiable"),
                        asks: non_empty_vec![Ask::ancestry(Kind::Notarization)],
                        response,
                    },
                    &mut voter,
                    &mut resolver,
                )
                .await;

            assert_eq!(receiver.await.unwrap(), Outcome::Invalid);
        });
    }

    #[test_async]
    async fn validate_accepts_nullification_covering_requested_view_in_term() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let nullification = build_nullification(&schemes, &verifier, EPOCH, View::new(6));
            assert!(View::new(6).same_term(View::new(10), TERM_LENGTH));
            let mut actor = build_actor(context, verifier, TERM_LENGTH);

            let validated = actor
                .validate(
                    View::new(10),
                    Certificate::<TestScheme, Sha256Digest>::Nullification(nullification.clone())
                        .encode(),
                )
                .await;

            assert!(matches!(
                validated,
                Some(Certificate::Nullification(parsed)) if parsed.view() == nullification.view()
            ));
        });
    }

    #[test_async]
    async fn validate_rejects_nullification_from_different_term() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let nullification = build_nullification(&schemes, &verifier, EPOCH, View::new(10));

            let validated = actor
                .validate(
                    View::new(11),
                    Certificate::<TestScheme, Sha256Digest>::Nullification(nullification).encode(),
                )
                .await;

            assert!(validated.is_none());
        });
    }

    #[test_async]
    async fn validate_rejects_nullification_above_requested_view() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let nullification = build_nullification(&schemes, &verifier, EPOCH, View::new(9));

            let validated = actor
                .validate(
                    View::new(8),
                    Certificate::<TestScheme, Sha256Digest>::Nullification(nullification).encode(),
                )
                .await;

            assert!(validated.is_none());
        });
    }

    #[test_async]
    async fn failed_verdict_survives_higher_certified_floor() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let mut resolver = RecordingResolver::default();
            let failed = View::new(7);
            actor.updated(&mut resolver, &Update::Notarization(failed));
            actor.certified(&mut resolver, failed, None);

            let floor = View::new(9);
            certify(&mut actor, &mut resolver, floor);

            // The tombstone survives the higher floor, which is served in place
            // of the failed notarization.
            let notarization = build_notarization(&schemes, &verifier, EPOCH, failed);
            assert!(actor.state.uncertifiable(failed));
            assert_eq!(
                actor.state.produce(failed),
                Some(Response::Stored(at(floor)))
            );
            assert!(
                actor
                    .validate(failed, Certificate::Notarization(notarization).encode())
                    .await
                    .is_some(),
                "failed certification does not make signed protocol evidence invalid",
            );
        });
    }

    #[test_async]
    async fn validate_rejects_finalization_from_different_epoch() {
        let runtime = deterministic::Runner::default();
        runtime.start(|mut context| async move {
            let Fixture {
                schemes, verifier, ..
            } = ed25519::fixture(&mut context, NAMESPACE, 4);
            let mut actor = build_actor(context, verifier.clone(), TERM_LENGTH);
            let finalization =
                build_finalization(&schemes, &verifier, Epoch::new(10), View::new(7));

            let validated = actor
                .validate(
                    View::new(7),
                    Certificate::Finalization(finalization).encode(),
                )
                .await;

            assert!(validated.is_none());
        });
    }
}

//! The resolver task: the `commonware-resolver` engine, retained proofs, and the codec pool.
//!
//! [`Actor::start`] spawns the p2p engine over the committee and one task that serves machine
//! controls, local proof queries, codec completions, and peer requests and deliveries. Codec work
//! is submitted to the strategy as it arrives, and the strategy's workers bound how much of it
//! runs at once.

use super::{
    CertificateRequest, Config, Mailbox, Message, ResolveRequest, ResolverKey, Serve,
    custody::Custody, metrics::Metrics as ActorMetrics,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::{
            util::{self, Handler, Tether, WorkerPanicked, offload, some_or_pending},
            voter::Resolutions,
        },
        machine::{
            CertificateCompletion, CertificateJob, Refusal, ResolutionCompletion, ResolutionJob,
            ViewRequirement,
        },
        scheme::{Generic, Scheme},
        types::{ChainId, CodecConfig, DaCertificate, ViewProof},
    },
    types::{Epoch, Height, Round, View},
};
use bytes::Bytes;
use commonware_actor::{Feedback, mailbox};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::select_loop;
use commonware_p2p::{Blocker, Receiver, Sender, utils::StaticProvider};
use commonware_parallel::Strategy;
use commonware_resolver::{Delivery, Fetch, Outcome as VerdictOutcome, Resolver, p2p};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::{metrics::HistogramExt as _, traces::TracedExt as _},
};
use commonware_utils::{
    Array, NonZeroDuration,
    channel::{fallible::OneshotExt as _, oneshot},
    futures::Pool,
};
use rand_core::Rng;
use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
    iter::repeat_n,
    marker::PhantomData,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::{Span, debug, error, info_span};

/// The issuing context of one outstanding resolution job.
struct Origin {
    /// The root span that owns terminal failures from this job.
    root: Span,
    /// The round that issued a view request. DA-certificate requests carry none.
    round: Option<Round>,
    /// When the resolver accepted the job.
    started_at: SystemTime,
}

/// The machine job a fetch serves.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Subscriber {
    /// A view-proof request.
    View(ResolutionJob),
    /// A DA-certificate request.
    Certificate(CertificateJob),
}

impl Subscriber {
    /// Returns the key that fetches this job.
    const fn key(self) -> ResolverKey {
        match self {
            Self::View(job) => match job.requirement {
                ViewRequirement::Exit | ViewRequirement::FloorProbe => {
                    ResolverKey::View(job.view())
                }
                ViewRequirement::Nullification => ResolverKey::Nullification(job.view()),
            },
            Self::Certificate(job) => ResolverKey::Certificate {
                chain: job.chain(),
                after: job.after(),
            },
        }
    }
}

/// A blocker that never blocks and forwards only the blocked-peer subscription.
///
/// `p2p::Engine` uses its blocker for two things: blocking peers that send invalid responses and
/// subscribing to peers blocked elsewhere. A bad response is not portable proof of a protocol
/// fault, so this actor keeps only the subscription.
#[derive(Clone)]
struct NonBlocking<B>(B);

impl<B: Blocker> Blocker for NonBlocking<B> {
    type Name = B::Name;

    fn block(&mut self, _: Self::Name) -> Feedback {
        Feedback::Ok
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::Name> {
        self.0.blocked()
    }
}

/// A fetched value to validate or a peer request to serve one.
type HandlerMessage = util::HandlerMessage<ResolverKey, Subscriber, VerdictOutcome>;

/// The result of one proof encode or decode on the codec pool.
pub(super) enum CodecCompletion<S: Scheme, D: Digest> {
    /// A peer response decoded for each subscribed job, or `None` if it is unusable.
    Decoded {
        proofs: Option<Vec<(ResolutionJob, ViewProof<S, D>)>>,
        response: oneshot::Sender<VerdictOutcome>,
    },
    /// A peer's DA certificate decoded for each subscribed job, or `None` if it is unusable.
    DecodedCertificate {
        certificates: Option<Vec<(CertificateJob, DaCertificate<S, D>)>>,
        response: oneshot::Sender<VerdictOutcome>,
    },
    /// A retained DA certificate encoded to serve one peer request.
    EncodedCertificate {
        certificate: Arc<DaCertificate<S, D>>,
        value: Bytes,
        response: oneshot::Sender<Bytes>,
    },
    /// A retained proof encoded to serve one peer request.
    Encoded {
        proof: Arc<ViewProof<S, D>>,
        value: Bytes,
        response: oneshot::Sender<Bytes>,
    },
    /// A copy of a retained proof that completes one job without a fetch.
    ///
    /// Retained proofs are shared with the serving state, while a completion hands the machine an
    /// owned proof. Copying a certificate deep-copies its transcript and signatures, so the copy
    /// runs on the codec pool and keeps the actor loop free.
    Materialized {
        job: ResolutionJob,
        proof: ViewProof<S, D>,
    },
}

type CodecResult<S, D> = (Span, CodecCompletion<S, D>);
type CodecResults<S, D> = Pool<'static, CodecResult<S, D>>;

/// Jobs a retained proof completes, awaiting submission of its copy, with their issuing span.
type PendingLocal<S, D> = BTreeMap<ResolutionJob, (Arc<ViewProof<S, D>>, Span)>;

/// Decodes peer input on `strategy`, turning a worker panic into an unusable result.
///
/// A panic while decoding peer input rejects only that delivery. A panic in local codec work
/// propagates through [`encode_local`].
async fn decode_peer<T: Send + 'static>(
    tether: Tether,
    strategy: impl Strategy,
    span: Span,
    decode: impl FnOnce() -> Option<T> + Send + 'static,
) -> (Span, Option<T>) {
    let (span, result) = offload(tether, strategy, 1, span, move |_| decode()).await;
    let decoded = result.unwrap_or_else(|WorkerPanicked| {
        span.in_scope(|| error!("resolver decode worker panicked"));
        None
    });
    (span, decoded)
}

/// Decodes an untrusted delivery on `strategy`, counting a worker panic as an invalid response so
/// a codec defect cannot stop the actor.
pub(super) async fn decode_delivery<St, S, D>(
    tether: Tether,
    strategy: St,
    span: Span,
    response: oneshot::Sender<VerdictOutcome>,
    decode: impl FnOnce() -> Option<Vec<(ResolutionJob, ViewProof<S, D>)>> + Send + 'static,
) -> CodecResult<S, D>
where
    St: Strategy,
    S: Scheme,
    D: Digest,
{
    let (span, proofs) = decode_peer(tether, strategy, span, decode).await;
    (span, CodecCompletion::Decoded { proofs, response })
}

/// Decodes an untrusted DA-certificate delivery on `strategy`, counting a worker panic as an
/// invalid response.
async fn decode_certificate_delivery<St, S, D>(
    tether: Tether,
    strategy: St,
    span: Span,
    response: oneshot::Sender<VerdictOutcome>,
    decode: impl FnOnce() -> Option<Vec<(CertificateJob, DaCertificate<S, D>)>> + Send + 'static,
) -> CodecResult<S, D>
where
    St: Strategy,
    S: Scheme,
    D: Digest,
{
    let (span, certificates) = decode_peer(tether, strategy, span, decode).await;
    (
        span,
        CodecCompletion::DecodedCertificate {
            certificates,
            response,
        },
    )
}

/// Runs codec work over locally held proofs on `strategy`. A worker panic is a local defect and
/// propagates.
async fn encode_local<St, S, D>(
    tether: Tether,
    strategy: St,
    span: Span,
    operation: impl FnOnce() -> CodecCompletion<S, D> + Send + 'static,
) -> CodecResult<S, D>
where
    St: Strategy,
    S: Scheme,
    D: Digest,
{
    let (span, completion) = offload(tether, strategy, 1, span, move |_| operation()).await;
    (
        span,
        completion.expect("a resolver codec worker must not panic on local proofs"),
    )
}

/// A peer delivery awaiting the first rejection or the last cancellation.
struct Verdict {
    jobs: BTreeSet<Subscriber>,
    response: oneshot::Sender<VerdictOutcome>,
}

/// A retained view proof and its canonical encoding, cached once a peer requests it.
pub(super) struct StoredProof<S: Scheme, D: Digest> {
    proof: Arc<ViewProof<S, D>>,
    canonical: Option<Bytes>,
}

impl<S: Scheme, D: Digest> From<ViewProof<S, D>> for StoredProof<S, D> {
    fn from(proof: ViewProof<S, D>) -> Self {
        Self {
            proof: Arc::new(proof),
            canonical: None,
        }
    }
}

impl<S: Scheme, D: Digest> Borrow<ViewProof<S, D>> for StoredProof<S, D> {
    fn borrow(&self) -> &ViewProof<S, D> {
        &self.proof
    }
}

/// In-memory view proofs this node serves to peers.
pub(super) type State<S, D> = Custody<S, D, StoredProof<S, D>>;

/// A durable DA certificate and its canonical encoding, cached once a peer requests it.
pub(super) struct StoredCertificate<S: Scheme, D: Digest> {
    certificate: Arc<DaCertificate<S, D>>,
    canonical: Option<Bytes>,
}

impl<S: Scheme, D: Digest> State<S, D> {
    /// Returns an empty state that refuses exits at the genesis view.
    pub(super) fn new() -> Self {
        let mut state = Self::empty();
        state.prune(View::zero());
        state
    }

    /// Returns the retained proof that resolves `view`.
    pub(super) fn proof(&self, view: View) -> Option<Arc<ViewProof<S, D>>> {
        self.lookup(view, ViewRequirement::Exit)
            .map(|stored| Arc::clone(&stored.proof))
    }

    /// Caches `canonical` as the encoding of `proof`, if `proof` is still retained.
    fn cache(&mut self, proof: &Arc<ViewProof<S, D>>, canonical: Bytes) {
        if let Some(stored) = self.get_mut(proof)
            && Arc::ptr_eq(&stored.proof, proof)
        {
            stored.canonical = Some(canonical);
        }
    }
}

/// Returns `certificate` if it answers a request for `chain` above `after` in `epoch`.
pub(crate) fn usable_certificate<S: Scheme, D: Digest>(
    epoch: Epoch,
    chain: ChainId,
    after: Height,
    certificate: DaCertificate<S, D>,
) -> Option<DaCertificate<S, D>> {
    let header = certificate.header();
    (header.epoch() == epoch && header.chain() == chain && header.height() > after)
        .then_some(certificate)
}

/// Fetches and serves view proofs and DA certificates for one epoch.
pub(crate) struct Actor<E, H, P, S, B, T>
where
    E: Clock + Spawner + Metrics + Rng,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    B: Blocker<Name = P>,
    T: Strategy,
{
    context: ContextCell<E>,
    pub(crate) scheme: Generic<S>,
    pub(crate) preflight: Option<crate::repair::Preflight<P, ResolverKey>>,
    blocker: B,
    strategy: T,
    fetch_timeout: NonZeroDuration,
    mailbox_size: NonZeroUsize,
    tether: Tether,
    mailbox: mailbox::Receiver<Message<S, H::Digest>>,
    queries: mailbox::UnreliableReceiver<Serve<S, H::Digest>>,
    metrics: ActorMetrics,
    _hasher: PhantomData<H>,
}

impl<E, H, P, S, B, T> Actor<E, H, P, S, B, T>
where
    E: Clock + Spawner + Metrics + Rng,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    B: Blocker<Name = P>,
    T: Strategy,
{
    /// Creates the resolver and its voter-facing control and query mailboxes.
    pub(crate) fn new(context: E, config: Config<S, B, T>) -> (Self, Mailbox<S, H::Digest>) {
        let (sender, receiver) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        let (query_sender, query_receiver) =
            mailbox::new_unreliable(context.child("queries"), config.mailbox_size);
        (
            Self {
                metrics: ActorMetrics::new(&context),
                context: ContextCell::new(context),
                scheme: config.scheme,
                preflight: None,
                blocker: config.blocker,
                strategy: config.strategy,
                fetch_timeout: config.fetch_timeout,
                mailbox_size: config.mailbox_size,
                tether: config.tether,
                mailbox: receiver,
                queries: query_receiver,
                _hasher: PhantomData,
            },
            Mailbox::new(sender, query_sender),
        )
    }

    /// Starts the resolver over the epoch's registered resolver plane.
    pub(crate) fn start(
        mut self,
        voter: Resolutions<S, H::Digest>,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
    ) -> Handle<()> {
        let tether = self.tether.clone();
        spawn_cell!(self.context, tether.hold(self.run(voter, network)))
    }

    /// Starts the p2p engine over the committee and serves until shutdown.
    async fn run(
        self,
        voter: Resolutions<S, H::Digest>,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
    ) {
        let Self {
            context,
            scheme,
            preflight,
            blocker,
            strategy,
            fetch_timeout,
            mailbox_size,
            tether,
            mailbox,
            queries,
            metrics,
            _hasher,
        } = self;
        let participants = scheme.participants().clone();
        let me = scheme
            .me()
            .and_then(|participant| participants.get(participant.into()))
            .cloned();
        let epoch = scheme.epoch();
        let (handler_sender, handler) =
            mailbox::new(context.as_ref().child("handler"), mailbox_size);

        // The p2p engine spawns its own tasks, so its handlers hold their tether.
        let endpoint = Handler::new(handler_sender).tethered(tether.clone());
        let (engine, fetcher) = crate::repair::start(
            context.as_ref().child("p2p"),
            p2p::Config {
                peer_provider: StaticProvider::new(epoch.get(), participants),
                blocker: NonBlocking(blocker),
                consumer: endpoint.clone(),
                producer: endpoint,
                mailbox_size,
                me,
                fetch_timeout,
                // A timed-out or unusable response already cost a fetch, so the next peer is
                // tried at once, paced by the channel's rate limit.
                fetch_retry_delay: Duration::ZERO,
                priority_requests: true,
                priority_responses: true,
            },
            network,
            preflight,
        );
        Service {
            context,
            epoch,
            codec: scheme.codec_config(),
            tether,
            strategy,
            mailbox,
            queries,
            handler,
            fetcher,
            engine,
            voter,
            state: State::new(),
            certificates: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            pending_local: PendingLocal::new(),
            verdicts: Verdicts::default(),
            codecs: CodecResults::default(),
            serving: 0,
            max_serving: mailbox_size.get(),
            metrics,
            _hasher: PhantomData::<H>,
        }
        .run()
        .await;
    }
}

/// The running resolver: its inputs, the p2p fetcher, retained proofs, and in-flight work.
struct Service<E, H, P, S, T>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
{
    context: ContextCell<E>,
    epoch: Epoch,
    codec: CodecConfig,
    tether: Tether,
    strategy: T,
    mailbox: mailbox::Receiver<Message<S, H::Digest>>,
    queries: mailbox::UnreliableReceiver<Serve<S, H::Digest>>,
    handler: mailbox::Receiver<HandlerMessage>,
    fetcher: p2p::Mailbox<ResolverKey, P, Subscriber>,
    engine: Handle<()>,
    voter: Resolutions<S, H::Digest>,
    /// The view proofs this node serves.
    state: State<S, H::Digest>,
    /// The durable DA certificate of each chain this node serves.
    certificates: BTreeMap<ChainId, StoredCertificate<S, H::Digest>>,
    /// Machine jobs not yet settled, with their issuing context.
    outstanding: BTreeMap<Subscriber, Origin>,
    /// Jobs a retained proof completes, awaiting submission of its copy.
    pending_local: PendingLocal<S, H::Digest>,
    /// Peer deliveries awaiting the machine's verdict.
    verdicts: Verdicts,
    /// Codec jobs in flight.
    codecs: CodecResults<S, H::Digest>,
    /// Peer responses being encoded.
    serving: usize,
    /// Most peer responses encoded at once.
    max_serving: usize,
    metrics: ActorMetrics,
    _hasher: PhantomData<H>,
}

impl<E, H, P, S, T> Service<E, H, P, S, T>
where
    E: Clock + Spawner + Metrics,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
{
    async fn run(mut self) {
        select_loop! {
            self.context,
            on_start => {
                self.metrics.subscribers.observe(self.outstanding.len());
                self.metrics.pending_local.observe(self.pending_local.len());
                self.metrics.pending_verdicts.observe(self.verdicts.0.len());
                self.materialize_pending();
                self.metrics.codec_jobs.observe(self.codecs.len());
                self.metrics.serving.observe(self.serving, self.max_serving);
            },
            on_stopped => {
                debug!("context shutdown, stopping resolver");
            },
            _ = &mut self.engine => break,
            result = self.codecs.next_completed() => {
                let (span, completion) = result;
                span.in_scope(|| self.on_codec(completion));
            },
            Some(message) = self.mailbox.recv() else break => self.on_control(message),
            // A closed query mailbox goes quiet while the actor keeps running.
            query = some_or_pending(self.queries.recv()) => {
                let Serve { view, responder } = query;
                let _ = responder.send(self.state.proof(view));
            },
            Some(message) = self.handler.recv() else break => {
                match message {
                    HandlerMessage::Produce { key, response } => match key {
                        ResolverKey::View(view) => self.on_produce(view, ViewRequirement::Exit,response),
                        ResolverKey::Nullification(view) => self.on_produce(view, ViewRequirement::Nullification, response),
                        ResolverKey::Certificate { chain, after } => {
                            self.on_produce_certificate(chain, after, response);
                        }
                    },
                    HandlerMessage::Deliver {
                        delivery,
                        value,
                        response,
                    } => self.on_deliver(delivery, value, response),
                }
            },
        }
    }

    /// Starts copying the retained proofs of every pending local job.
    fn materialize_pending(&mut self) {
        while let Some((job, (proof, parent))) = self.pending_local.pop_first() {
            let span = info_span!(
                parent: &parent,
                "multimmit.resolver.resolve.materialize",
                view = job.view().get().traced(),
                job = job.issued().id().get().traced(),
            );
            let operation = move || CodecCompletion::Materialized {
                job,
                proof: proof.as_ref().clone(),
            };
            self.codecs.push(encode_local(
                self.tether.clone(),
                self.strategy.clone(),
                span,
                operation,
            ));
        }
    }

    /// Completes the subscribers still live after decoding and registers the delivery's verdict.
    ///
    /// A replacement job for the same key has a different identity and cannot inherit this
    /// delivery. An unusable value is answered as invalid at once.
    fn finish_delivery<J: Copy, V>(
        &mut self,
        values: Option<Vec<(J, V)>>,
        response: oneshot::Sender<VerdictOutcome>,
        subscriber: impl Fn(J) -> Subscriber,
        complete: impl Fn(&Self, J, &Origin, V),
    ) {
        let Some(values) = values else {
            self.metrics.mismatched.inc();
            response.send_lossy(VerdictOutcome::Invalid);
            return;
        };
        let mut jobs = BTreeSet::new();
        for (job, value) in values {
            let key = subscriber(job);
            if let Some(origin) = self.outstanding.get(&key) {
                jobs.insert(key);
                complete(self, job, origin, value);
            }
        }
        self.verdicts.register(jobs, response);
    }

    /// Applies one finished codec job.
    fn on_codec(&mut self, completion: CodecCompletion<S, H::Digest>) {
        match completion {
            CodecCompletion::Decoded { proofs, response } => {
                self.finish_delivery(proofs, response, Subscriber::View, Self::complete);
            }
            CodecCompletion::DecodedCertificate {
                certificates,
                response,
            } => {
                self.finish_delivery(
                    certificates,
                    response,
                    Subscriber::Certificate,
                    Self::complete_certificate,
                );
            }
            CodecCompletion::EncodedCertificate {
                certificate,
                value,
                response,
            } => {
                self.serving -= 1;
                let chain = certificate.header().chain();
                if let Some(stored) = self.certificates.get_mut(&chain)
                    && Arc::ptr_eq(&stored.certificate, &certificate)
                {
                    stored.canonical = Some(value.clone());
                }
                self.metrics.served.inc();
                response.send_lossy(value);
            }
            CodecCompletion::Encoded {
                proof,
                value,
                response,
            } => {
                self.serving -= 1;
                self.state.cache(&proof, value.clone());
                self.metrics.served.inc();
                response.send_lossy(value);
            }
            CodecCompletion::Materialized { job, proof } => {
                if let Some(origin) = self.outstanding.get(&Subscriber::View(job)) {
                    self.complete(job, origin, proof);
                }
            }
        }
    }

    /// Applies one control message from the voter.
    fn on_control(&mut self, message: Message<S, H::Digest>) {
        match message {
            Message::Resolve(request) => self.on_resolve(request),
            Message::Cancel { job } => self.cancel(Subscriber::View(job)),
            Message::Reject { job, refusal } => self.refuse(Subscriber::View(job), refusal),
            Message::Retain { proof } => self.state.retain(proof),
            Message::Prune { through } => self.state.prune(through),
            Message::ResolveCertificate(request) => self.on_resolve_certificate(request),
            Message::CancelCertificate { job } => self.cancel(Subscriber::Certificate(job)),
            Message::RejectCertificate { job, refusal } => {
                self.refuse(Subscriber::Certificate(job), refusal);
            }
            Message::RetainCertificate { certificate } => self.retain_certificate(certificate),
        }
    }

    /// Starts one machine-issued request, completing it from retained proofs when possible.
    fn on_resolve(&mut self, request: ResolveRequest) {
        let process = info_span!(
            parent: &request.span,
            "multimmit.resolver.resolve.process",
            epoch = request.round.epoch().get().traced(),
            view = request.round.view().get().traced(),
            job = request.job.issued().id().get().traced(),
        );
        let _entered = process.enter();
        let job = request.job;
        if self.outstanding.contains_key(&Subscriber::View(job)) {
            return;
        }
        self.metrics.requests.inc();
        self.outstanding.insert(
            Subscriber::View(job),
            Origin {
                root: request.root,
                round: Some(request.round),
                started_at: self.context.current(),
            },
        );
        if let Some(stored) = self.state.lookup(job.view(), job.requirement) {
            self.pending_local
                .insert(job, (Arc::clone(&stored.proof), process.clone()));
            return;
        }
        let span = info_span!(
            parent: &process,
            "multimmit.resolver.resolve.fetch",
            view = job.view().get().traced(),
            job = job.issued().id().get().traced(),
        );
        self.fetch(Subscriber::View(job), span);
    }

    /// Asks peers for the answer to `job`.
    fn fetch(&mut self, job: Subscriber, span: Span) {
        let _ = self.fetcher.fetch(Fetch {
            key: job.key(),
            subscriber: job,
            span,
        });
    }

    /// Starts one machine-issued DA-certificate request.
    ///
    /// The request asks for a certificate above the node's durable height, so it goes directly
    /// to peers.
    fn on_resolve_certificate(&mut self, request: CertificateRequest) {
        let job = request.job;
        let subscriber = Subscriber::Certificate(job);
        if self.outstanding.contains_key(&subscriber) {
            return;
        }
        self.metrics.requests.inc();
        self.outstanding.insert(
            subscriber,
            Origin {
                root: request.root,
                round: None,
                started_at: self.context.current(),
            },
        );
        let span = info_span!(
            parent: &request.span,
            "multimmit.resolver.resolve_certificate.fetch",
            chain = job.chain().get().traced(),
            after = job.after().get().traced(),
            job = job.issued().id().get().traced(),
        );
        self.fetch(subscriber, span);
    }

    /// Serves one durable DA certificate, replacing a lower one of its chain.
    fn retain_certificate(&mut self, certificate: DaCertificate<S, H::Digest>) {
        let chain = certificate.header().chain();
        let higher = self.certificates.get(&chain).is_none_or(|stored| {
            stored.certificate.header().height() < certificate.header().height()
        });
        if higher {
            self.certificates.insert(
                chain,
                StoredCertificate {
                    certificate: Arc::new(certificate),
                    canonical: None,
                },
            );
        }
    }

    /// Serves one peer request for `chain`'s DA certificate above `after`.
    fn on_produce_certificate(
        &mut self,
        chain: ChainId,
        after: Height,
        response: oneshot::Sender<Bytes>,
    ) {
        let Some(stored) = self
            .certificates
            .get(&chain)
            .filter(|stored| stored.certificate.header().height() > after)
        else {
            return;
        };
        if let Some(value) = &stored.canonical {
            self.metrics.served.inc();
            response.send_lossy(value.clone());
            return;
        }
        let span = info_span!(
            "multimmit.resolver.serve_certificate.encode",
            epoch = self.epoch.get().traced(),
            chain = chain.get().traced(),
        );
        let certificate = Arc::clone(&stored.certificate);
        let operation = move || CodecCompletion::EncodedCertificate {
            value: certificate.encode(),
            certificate,
            response,
        };
        self.encode_response(span, operation);
    }

    /// Serves one peer request for `view` from retained proofs.
    fn on_produce(
        &mut self,
        view: View,
        requirement: ViewRequirement,
        response: oneshot::Sender<Bytes>,
    ) {
        let Some(stored) = self.state.lookup(view, requirement) else {
            return;
        };
        if let Some(value) = stored.canonical.clone() {
            self.metrics.served.inc();
            response.send_lossy(value);
            return;
        }
        let proof = Arc::clone(&stored.proof);
        let span = info_span!(
            "multimmit.resolver.serve.encode",
            epoch = self.epoch.get().traced(),
            view = view.get().traced(),
        );
        let encoded = Arc::clone(&proof);
        let operation = move || CodecCompletion::Encoded {
            proof,
            value: encoded.encode(),
            response,
        };
        self.encode_response(span, operation);
    }

    /// Encodes one peer response on the codec pool, within the serving limit.
    ///
    /// The limit bounds peer work apart from local materialization and delivery verdicts. Dropping
    /// an excess request lets the peer retry with another replica.
    fn encode_response(
        &mut self,
        span: Span,
        operation: impl FnOnce() -> CodecCompletion<S, H::Digest> + Send + 'static,
    ) {
        if self.serving >= self.max_serving {
            self.metrics.serve_busy.inc();
            return;
        }
        self.serving += 1;
        self.codecs.push(encode_local(
            self.tether.clone(),
            self.strategy.clone(),
            span,
            operation,
        ));
    }

    /// Decodes one fetched value for every job subscribed to its key.
    fn on_deliver(
        &mut self,
        delivery: Delivery<ResolverKey, Subscriber>,
        value: Bytes,
        response: oneshot::Sender<VerdictOutcome>,
    ) {
        let (requested, requirement) = match delivery.key {
            ResolverKey::View(view) => (view, ViewRequirement::Exit),
            ResolverKey::Nullification(view) => (view, ViewRequirement::Nullification),
            ResolverKey::Certificate { chain, after } => {
                return self.on_deliver_certificate(chain, after, delivery, value, response);
            }
        };
        let (_, cause) = delivery.subscribers.first();
        let deliver = info_span!(
            parent: cause,
            "multimmit.resolver.resolve.deliver",
            epoch = self.epoch.get().traced(),
            view = requested.get().traced(),
        );
        for (_, cause) in delivery.subscribers.iter().skip(1) {
            deliver.follows_from(cause.id());
        }
        let codec = self.codec;
        let decode = move || {
            let proof = ViewProof::<S, H::Digest>::decode_cfg(value, &codec)
                .ok()
                .filter(|proof| requirement.accepts(requested, proof))?;
            let jobs = delivery
                .subscribers
                .iter()
                .filter_map(|(subscriber, _)| match subscriber {
                    Subscriber::View(job) => Some(*job),
                    Subscriber::Certificate(_) => None,
                })
                .collect::<Vec<_>>();
            let proofs = repeat_n(proof, jobs.len())
                .zip(jobs)
                .map(|(proof, job)| (job, proof));
            Some(proofs.collect())
        };
        self.codecs.push(decode_delivery(
            self.tether.clone(),
            self.strategy.clone(),
            deliver,
            response,
            decode,
        ));
    }

    /// Decodes one fetched DA certificate for every job subscribed to `chain` above `after`.
    fn on_deliver_certificate(
        &mut self,
        chain: ChainId,
        after: Height,
        delivery: Delivery<ResolverKey, Subscriber>,
        value: Bytes,
        response: oneshot::Sender<VerdictOutcome>,
    ) {
        let (_, cause) = delivery.subscribers.first();
        let deliver = info_span!(
            parent: cause,
            "multimmit.resolver.resolve_certificate.deliver",
            epoch = self.epoch.get().traced(),
            chain = chain.get().traced(),
            after = after.get().traced(),
        );
        for (_, cause) in delivery.subscribers.iter().skip(1) {
            deliver.follows_from(cause.id());
        }
        let (codec, epoch) = (self.codec, self.epoch);
        let decode = move || {
            let certificate = DaCertificate::<S, H::Digest>::decode_cfg(value, &codec)
                .ok()
                .and_then(|certificate| usable_certificate(epoch, chain, after, certificate))?;
            let jobs = delivery
                .subscribers
                .iter()
                .filter_map(|(subscriber, _)| match subscriber {
                    Subscriber::Certificate(job) => Some(*job),
                    Subscriber::View(_) => None,
                })
                .collect::<Vec<_>>();
            let certificates = repeat_n(certificate, jobs.len())
                .zip(jobs)
                .map(|(certificate, job)| (job, certificate));
            Some(certificates.collect())
        };
        self.codecs.push(decode_certificate_delivery(
            self.tether.clone(),
            self.strategy.clone(),
            deliver,
            response,
            decode,
        ));
    }

    /// Hands one fetched DA certificate to the voter.
    fn complete_certificate(
        &self,
        job: CertificateJob,
        origin: &Origin,
        certificate: DaCertificate<S, H::Digest>,
    ) {
        self.metrics.resolved.inc();
        self.metrics
            .resolved_latency
            .observe_between(origin.started_at, self.context.current());
        let span = info_span!(
            "multimmit.resolver.resolve_certificate.complete",
            epoch = self.epoch.get().traced(),
            chain = job.chain().get().traced(),
        );
        let _ = self.voter.certified(
            origin.root.clone(),
            span,
            CertificateCompletion::new(job, certificate),
        );
    }

    /// Hands one resolved proof to the voter.
    fn complete(&self, job: ResolutionJob, origin: &Origin, proof: ViewProof<S, H::Digest>) {
        self.metrics.resolved.inc();
        self.metrics
            .resolved_latency
            .observe_between(origin.started_at, self.context.current());
        let completion = ResolutionCompletion::new(job, proof);
        let round = origin
            .round
            .unwrap_or_else(|| Round::new(self.epoch, job.view()));
        let span = info_span!(
            "multimmit.resolver.resolve.complete",
            epoch = round.epoch().get().traced(),
            view = round.view().get().traced()
        );
        let _ = self
            .voter
            .resolved(origin.root.clone(), span, round, completion);
    }

    /// Stops tracking one job the machine no longer needs.
    fn cancel(&mut self, job: Subscriber) {
        self.outstanding.remove(&job);
        if let Subscriber::View(view_job) = job {
            self.pending_local.remove(&view_job);
        }
        self.verdicts.cancel(job);
        let _ = self.fetcher.retain(move |_, candidate| *candidate != job);
    }

    /// Answers the peer whose proof the machine refused. The job and its fetch stay open, so the
    /// engine turns to other peers and remembers which it already tried.
    fn refuse(&mut self, job: Subscriber, refusal: Refusal) {
        let Some(origin) = self.outstanding.get(&job) else {
            return;
        };
        self.metrics.rejected.inc();
        let outcome = match refusal {
            Refusal::Invalid => VerdictOutcome::Invalid,
            Refusal::Unusable => VerdictOutcome::Unresolved,
        };
        if !self.verdicts.refuse(job, outcome) {
            // The proof came from this node's own store, which opened no fetch.
            let span = origin.root.clone();
            self.fetch(job, span);
        }
    }
}

/// Owns peer replies from registration through the final subscriber's decision.
#[derive(Default)]
struct Verdicts(Vec<Verdict>);

impl Verdicts {
    /// Tracks the jobs that can still reject this delivery. Accepts it immediately if none remain.
    fn register(&mut self, jobs: BTreeSet<Subscriber>, response: oneshot::Sender<VerdictOutcome>) {
        if jobs.is_empty() {
            response.send_lossy(true.into());
        } else {
            self.0.push(Verdict { jobs, response });
        }
    }

    /// Accepts every delivery that waited only on `job`.
    fn cancel(&mut self, job: Subscriber) {
        let accepted = self.0.extract_if(.., |verdict| {
            verdict.jobs.remove(&job) && verdict.jobs.is_empty()
        });
        for verdict in accepted {
            verdict.response.send_lossy(true.into());
        }
    }

    /// Answers every delivery for `job` with `outcome` and returns whether there was one.
    fn refuse(&mut self, job: Subscriber, outcome: VerdictOutcome) -> bool {
        let mut answered = false;
        for verdict in self.0.extract_if(.., |verdict| verdict.jobs.contains(&job)) {
            verdict.response.send_lossy(outcome);
            answered = true;
        }
        answered
    }
}

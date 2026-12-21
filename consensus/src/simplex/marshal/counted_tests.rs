//! Marshal with a counted channel, over the non-transferable certificate verifier of
//! [`crate::simplex::unsigned`], without a consensus engine.
//!
//! Peers are driven by the test on the simulated network, and the resolver records the body
//! fetches. Counting tests run at n = 7 (W = 3), so a threshold that is off by one fails.

use super::{
    Config, Start,
    core::{
        Actor, CommitmentFallback, Mailbox,
        counted::{Message, Range},
    },
    counted::Network as CountedNetwork,
    mocks::{
        application::Application as App,
        block::ready,
        harness::{
            B, CodingB, CodingHarness, D, HeldBlocks, K, NAMESPACE, PAGE_CACHE_SIZE, PAGE_SIZE,
            StandardHarness, StoredBlock, TEST_QUOTA, TestHarness, make_raw_block,
            setup_network_links, setup_network_with_participants, stored_block,
        },
        resolver::RecordingResolver,
        store::{Op, PacedStore, Recording},
    },
    resolver::handler,
    standard::Standard,
    store::{Blocks, Certificates},
    transfer_tests::{build_chain, init_archives},
};
use crate::{
    Heightable as _,
    simplex::{
        scheme::ed25519,
        types::{CertificateActivity, Finalization, Proposal},
        unsigned,
    },
    types::{Epoch, FixedEpocher, Height, Participant, Round, View, ViewDelta},
};
use commonware_codec::{DecodeExt as _, Encode as _, Read};
use commonware_cryptography::{
    Digested, Digestible as _,
    certificate::{
        ConstantProvider, Provider, Scoped, UnboundedCodec as _, Verifier, mocks::Fixture,
    },
};
use commonware_macros::{select, test_traced};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{self, Link, Oracle},
};
use commonware_parallel::Sequential;
use commonware_resolver::{Delivery, Outcome};
use commonware_runtime::{
    Clock as _, Handle, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{
    NZU8, NZU32, NZU64, NZUsize, NonZeroDuration, channel::oneshot, probability, vec::NonEmptyVec,
};
use rstest::rstest;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
    time::Duration,
};

type S = unsigned::Verifier<K>;
type Node = Mailbox<S, Standard<B>>;
type PeerSender = simulated::Sender<K, deterministic::Context>;
type PeerReceiver = simulated::Receiver<K>;

/// The channel of the counted reads.
const COUNTED: u64 = 7;
const RETRY: Duration = Duration::from_secs(1);
const LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::ZERO,
    success_rate: probability!(1.0),
};
/// Long enough for every message of one exchange to arrive.
const SETTLE: Duration = Duration::from_millis(100);

/// A peer of the actor on the counted channel, driven by the test.
struct Peer {
    key: K,
    sender: PeerSender,
    receiver: PeerReceiver,
}

/// Participant 0 runs the actor. The other participants act as peers on the simulated network.
struct Committee {
    oracle: Oracle<K, deterministic::Context>,
    fx: Fixture<S>,
    peers: Vec<Peer>,
}

async fn committee(context: &mut deterministic::Context, n: u32) -> Committee {
    let fx = unsigned::verifier::fixture(context, n);
    committee_with(context, fx, &[]).await
}

/// Returns the network of `fx` and of the `extra` keys, with peers for the members of `fx`
/// other than participant 0.
async fn committee_with(
    context: &deterministic::Context,
    fx: Fixture<S>,
    extra: &[K],
) -> Committee {
    let everyone: Vec<K> = fx
        .participants
        .iter()
        .cloned()
        .chain(extra.iter().cloned())
        .collect();
    let mut oracle = setup_network_with_participants(
        context.child("network"),
        NZUsize!(1),
        everyone.clone(),
        1024 * 1024,
    )
    .await;
    setup_network_links(&mut oracle, &everyone, LINK).await;
    let mut peers = Vec::new();
    for key in fx.participants.iter().skip(1) {
        let (sender, receiver) = oracle
            .control(key.clone())
            .register(COUNTED, TEST_QUOTA)
            .await
            .unwrap();
        peers.push(Peer {
            key: key.clone(),
            sender,
            receiver,
        });
    }
    Committee { oracle, fx, peers }
}

/// The parts of a running actor that tests observe.
struct Running {
    mailbox: Node,
    resolver: RecordingResolver<D>,
    app: App<B>,
    buffer: HeldBlocks<StandardHarness>,
    handle: Handle<()>,
}

/// How to start the actor.
struct Options<P> {
    provider: P,
    epoch_length: NonZeroU64,
    max_repair: usize,
    retry: Duration,
    counted: bool,
    app: App<B>,
}

impl Committee {
    fn options(&self) -> Options<ConstantProvider<S, Epoch>> {
        Options {
            provider: ConstantProvider::new(self.fx.schemes[0].clone()),
            epoch_length: NZU64!(1_000_000),
            max_repair: 10,
            retry: RETRY,
            counted: true,
            app: App::default(),
        }
    }

    fn me(&self) -> K {
        self.fx.participants[0].clone()
    }

    /// Starts the actor of participant 0 on archives under `prefix`.
    async fn start<P>(
        &self,
        context: &deterministic::Context,
        prefix: &str,
        options: Options<P>,
    ) -> Running
    where
        P: Provider<Scope = Epoch, Verifier = S>,
    {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (finalizations, blocks) = init_archives::<S>(context, prefix, &page_cache).await;
        self.start_with(context, prefix, options, finalizations, blocks)
            .await
    }

    /// Starts the actor of participant 0 on the given stores.
    async fn start_with<P, FC, FB>(
        &self,
        context: &deterministic::Context,
        prefix: &str,
        options: Options<P>,
        finalizations: FC,
        blocks: FB,
    ) -> Running
    where
        P: Provider<Scope = Epoch, Verifier = S>,
        FC: Certificates<BlockDigest = D, Commitment = D, Verifier = S>,
        FB: Blocks<Block = Arc<B>>,
    {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let config = Config {
            provider: options.provider,
            epocher: FixedEpocher::new(options.epoch_length),
            start: Start::Genesis(build_chain(0)[0].clone()),
            mailbox_size: NZUsize!(1024),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(options.max_repair),
            max_pending_acks: NZUsize!(16),
            block_codec_config: (),
            partition_prefix: prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, mailbox, _) =
            Actor::init(context.child("actor"), finalizations, blocks, config).await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let buffer = HeldBlocks::<StandardHarness>::default();
        let app = options.app;
        let handle = if options.counted {
            let control = self.oracle.control(self.me());
            let (sender, receiver) = control.register(COUNTED, TEST_QUOTA).await.unwrap();
            actor.start_counted(
                app.clone(),
                buffer.clone(),
                (resolver_rx, resolver.clone()),
                CountedNetwork {
                    sender,
                    receiver,
                    blocker: control,
                    retry: NonZeroDuration::new_panic(options.retry),
                },
            )
        } else {
            actor.start(app.clone(), buffer.clone(), (resolver_rx, resolver.clone()))
        };
        Running {
            mailbox,
            resolver,
            app,
            buffer,
            handle,
        }
    }
}

/// Returns a finalization of `block` with a receipt of `n` participants, in the round of its
/// height.
fn finalization(block: &Digested<B>, n: u32, epoch_length: u64) -> Finalization<S, D> {
    let height = block.height().get();
    let epoch = Epoch::new(height / epoch_length);
    Finalization {
        proposal: Proposal::new(
            Round::new(epoch, View::new(height)),
            View::new(height.saturating_sub(1)),
            block.digest(),
        ),
        certificate: unsigned::Certificate::new(n, (0..n).map(Participant::new)).unwrap(),
    }
}

/// Makes `block` final at the actor through a local report, with the block in the buffer, and
/// waits until the actor stores it as its tip.
async fn set_tip(
    context: &deterministic::Context,
    running: &mut Running,
    block: &Digested<B>,
    n: u32,
    epoch_length: u64,
) {
    running.buffer.insert(block.clone());
    running
        .mailbox
        .report_certificate(CertificateActivity::Finalization(finalization(
            block,
            n,
            epoch_length,
        )));
    while running.mailbox.get_info(super::Identifier::Latest).await
        != Some((block.height(), block.digest()))
    {
        context.sleep(Duration::from_millis(1)).await;
    }
}

/// Returns the range of `len` heights from `start`.
fn range(start: u64, len: usize) -> Range {
    Range::new(Height::new(start), len).unwrap()
}

/// Returns the commitments of `range` in `chain`.
fn commitments(chain: &[Digested<B>], range: Range) -> Vec<D> {
    range
        .heights()
        .map(|h| chain[h.get() as usize].digest())
        .collect()
}

fn page(chain: &[Digested<B>], range: Range) -> Message<D> {
    Message::Page {
        range,
        commitments: commitments(chain, range),
    }
}

impl Peer {
    /// Sends `message` to `to`.
    fn send(&mut self, to: &K, message: &Message<D>) {
        self.sender
            .send(Recipients::One(to.clone()), message.encode(), false);
    }

    /// Returns the messages that arrive within `within`.
    async fn drain(
        &mut self,
        context: &deterministic::Context,
        within: Duration,
    ) -> Vec<Message<D>> {
        let deadline = context.current() + within;
        let mut messages = Vec::new();
        loop {
            select! {
                received = self.receiver.recv() => {
                    let (_, bytes) = received.expect("peer receiver open");
                    messages.push(Message::decode(bytes).expect("actor sends valid messages"));
                },
                _ = context.sleep_until(deadline) => return messages,
            }
        }
    }
}

/// Returns the ranges requested in `messages`.
fn requests(messages: &[Message<D>]) -> Vec<Range> {
    messages
        .iter()
        .filter_map(|message| match message {
            Message::Request { range } => Some(*range),
            Message::Page { .. } => None,
        })
        .collect()
}

/// Returns the heights of the body fetches by height that the actor issued, in order.
fn body_fetches(resolver: &RecordingResolver<D>) -> Vec<Height> {
    resolver
        .fetches()
        .iter()
        .filter_map(|fetch| match fetch.subscriber {
            handler::Annotation::Finalized(handler::Finalized::ByHeight { height }) => Some(height),
            _ => None,
        })
        .collect()
}

/// Returns the heights of the fetches by height that no retain removed.
fn live_by_height(resolver: &RecordingResolver<D>) -> Vec<Height> {
    resolver
        .active()
        .iter()
        .filter_map(|fetch| match fetch.subscriber {
            handler::Annotation::Finalized(handler::Finalized::ByHeight { height }) => Some(height),
            _ => None,
        })
        .collect()
}

/// Delivers `block` for its fetch by height and returns the outcome.
async fn deliver(resolver: &RecordingResolver<D>, block: &Digested<B>, height: u64) -> Outcome {
    let (tx, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Deliver {
        delivery: Delivery {
            key: handler::Key::Block(block.digest()),
            subscribers: NonEmptyVec::new((
                handler::Annotation::Finalized(handler::Finalized::ByHeight {
                    height: Height::new(height),
                }),
                tracing::Span::none(),
            )),
        },
        value: block.encode(),
        response: tx,
    });
    rx.await.expect("delivery outcome")
}

/// Waits until `done` holds, checking every millisecond.
async fn until(context: &deterministic::Context, mut done: impl FnMut() -> bool) {
    while !done() {
        context.sleep(Duration::from_millis(1)).await;
    }
}

/// Answers every counted request of the actor honestly from `chain`, for ranges that end at or
/// below `holds`, until the task is aborted.
fn spawn_honest(
    context: &deterministic::Context,
    mut peer: Peer,
    actor: K,
    chain: Arc<Vec<Digested<B>>>,
    holds: u64,
) -> Handle<()> {
    context.child("honest").spawn(move |_| async move {
        while let Ok((_, bytes)) = peer.receiver.recv().await {
            let Ok(Message::Request { range }) = Message::<D>::decode(bytes) else {
                continue;
            };
            if range.last().get() <= holds {
                peer.send(&actor, &page(&chain, range));
            }
        }
    })
}

/// Delivers every block that the actor fetches by height, from `chain`, once per fetch, until
/// the task is aborted.
fn spawn_bodies(
    context: &deterministic::Context,
    resolver: RecordingResolver<D>,
    chain: Arc<Vec<Digested<B>>>,
    delay: Duration,
) -> Handle<()> {
    context.child("bodies").spawn(move |context| async move {
        let mut served = 0;
        loop {
            let fetches = resolver.fetches();
            for fetch in &fetches[served..] {
                let handler::Key::Block(commitment) = fetch.key else {
                    continue;
                };
                let Some(block) = chain.iter().find(|b| b.digest() == commitment) else {
                    continue;
                };
                let block = block.clone();
                let resolver = resolver.clone();
                let subscriber = fetch.subscriber;
                context.child("body").spawn(move |context| async move {
                    context.sleep(delay).await;
                    let (tx, rx) = oneshot::channel();
                    resolver.enqueue(handler::Message::Deliver {
                        delivery: Delivery {
                            key: handler::Key::Block(commitment),
                            subscribers: NonEmptyVec::new((subscriber, tracing::Span::none())),
                        },
                        value: block.encode(),
                        response: tx,
                    });
                    let _ = rx.await;
                });
            }
            served = fetches.len();
            context.sleep(Duration::from_millis(1)).await;
        }
    })
}

const N: u32 = 7;
const EPOCH: u64 = 1_000_000;

/// Returns blocks at heights 0 to `len` that are not the blocks of [`build_chain`].
fn forged_chain(len: u64) -> Vec<Digested<B>> {
    (0..=len)
        .map(|h| {
            ready(make_raw_block(
                build_chain(0)[0].digest(),
                Height::new(h),
                h + 7,
            ))
        })
        .collect()
}

/// Returns the pages in `messages`.
fn answers(messages: &[Message<D>]) -> Vec<Message<D>> {
    messages
        .iter()
        .filter(|message| !matches!(message, Message::Request { .. }))
        .cloned()
        .collect()
}

/// Drains the first requests of every peer and returns, per peer, the ranges asked.
async fn first_requests(
    context: &deterministic::Context,
    committee: &mut Committee,
) -> Vec<Vec<Range>> {
    let mut all = Vec::new();
    for peer in &mut committee.peers {
        all.push(requests(&peer.drain(context, SETTLE).await));
    }
    all
}

/// A member answers a read only for a range at or below its tip that it holds in full. Fails
/// if the server answers for heights above the tip or across a hole.
#[test_traced("WARN")]
fn test_server_answers_only_final_stored_ranges() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, 4).await;
        let chain = build_chain(30);
        let mut running = committee
            .start(&context, "server-rule", committee.options())
            .await;
        for block in &chain[1..=20] {
            set_tip(&context, &mut running, block, 4, EPOCH).await;
        }
        // Height 30 is the tip. Heights 21 to 29 are missing.
        set_tip(&context, &mut running, &chain[30], 4, EPOCH).await;
        let me = committee.me();
        let peer = &mut committee.peers[0];
        peer.drain(&context, SETTLE).await;

        peer.send(
            &me,
            &Message::Request {
                range: range(1, 20),
            },
        );
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(1, 20))]
        );
        peer.send(&me, &Message::Request { range: range(5, 7) });
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(5, 7))]
        );
        peer.send(
            &me,
            &Message::Request {
                range: range(30, 1),
            },
        );
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(30, 1))]
        );

        // The server must ignore requests across a gap or above its tip.
        peer.send(
            &me,
            &Message::Request {
                range: range(18, 5),
            },
        );
        peer.send(
            &me,
            &Message::Request {
                range: range(30, 2),
            },
        );
        peer.send(
            &me,
            &Message::Request {
                range: range(31, 1),
            },
        );
        assert!(answers(&peer.drain(&context, SETTLE).await).is_empty());
        assert!(committee.oracle.blocked().await.unwrap().is_empty());
        running.handle.abort();
    });
}

/// A member does not answer for a range that reaches a write no completed sync covers, and
/// answers once the sync completes. Fails if the server answers from blocks that are not yet
/// durable.
#[test_traced("WARN")]
fn test_server_waits_for_durability() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, 4).await;
        let chain = build_chain(1);
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (finalizations, blocks) =
            init_archives::<S>(&context, "server-durable", &page_cache).await;
        let pace = Duration::from_secs(5);
        let mut running = committee
            .start_with(
                &context,
                "server-durable",
                committee.options(),
                PacedStore {
                    inner: finalizations,
                    context: context.child("paced"),
                    pace,
                },
                PacedStore {
                    inner: blocks,
                    context: context.child("paced"),
                    pace,
                },
            )
            .await;
        context.sleep(pace * 2).await;
        set_tip(&context, &mut running, &chain[1], 4, EPOCH).await;
        let me = committee.me();
        let peer = &mut committee.peers[0];

        // The sync of block 1 keeps the barrier at height 1.
        peer.send(&me, &Message::Request { range: range(0, 2) });
        peer.send(&me, &Message::Request { range: range(0, 1) });
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(0, 1))]
        );

        // The sync completes.
        context.sleep(pace).await;
        peer.send(&me, &Message::Request { range: range(0, 2) });
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(0, 2))]
        );
        running.handle.abort();
    });
}

/// A cold page, with nothing in the window, is answered in one request from at most `len`
/// block reads inside the range. A second read of it is served from the window. Fails if the
/// server reads outside the range or answers only from the window.
#[test_traced("WARN")]
fn test_server_reads_a_cold_page_inside_the_range() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, 4).await;
        let chain = build_chain(100);
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (finalizations, blocks) =
            init_archives::<S>(&context, "server-cold", &page_cache).await;
        let mut blocks = blocks;
        for block in &chain {
            blocks = blocks
                .put(block.digest(), &block.inner().clone().into())
                .await
                .unwrap();
        }
        let blocks = blocks.sync().await.unwrap();
        let finalizations = finalizations
            .put(
                Height::new(100),
                chain[100].digest(),
                &finalization(&chain[100], 4, EPOCH),
            )
            .await
            .unwrap()
            .sync()
            .await
            .unwrap();
        let blocks = Recording::new(blocks, |block: &Arc<B>| Arc::as_ptr(block) as usize);
        let ops = blocks.ops();
        let running = committee
            .start_with(
                &context,
                "server-cold",
                committee.options(),
                finalizations,
                blocks,
            )
            .await;
        while running.app.blocks().len() < 101 {
            context.sleep(Duration::from_millis(10)).await;
        }
        let me = committee.me();
        let peer = &mut committee.peers[0];

        ops.lock().clear();
        peer.send(
            &me,
            &Message::Request {
                range: range(10, 32),
            },
        );
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(10, 32))]
        );
        let reads: Vec<_> = ops.lock().drain(..).collect();
        assert!(!reads.is_empty() && reads.len() <= 32, "{reads:?}");
        for op in &reads {
            let Op::Get(Some(height)) = op else {
                panic!("unexpected operation {op:?}");
            };
            assert!(
                (10..=41).contains(&height.get()),
                "read outside the range: {height}"
            );
        }

        // The commitments entered the window.
        peer.send(
            &me,
            &Message::Request {
                range: range(10, 32),
            },
        );
        assert_eq!(
            answers(&peer.drain(&context, SETTLE).await),
            vec![page(&chain, range(10, 32))]
        );
        assert!(ops.lock().is_empty());
        running.handle.abort();
    });
}

/// Each remote member gets one request per page on the counted channel. Before a page decides,
/// only the parent walk requests a body, at height 99.
#[test_traced("WARN")]
fn test_long_gap_asks_on_the_counted_channel() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let mut running = committee
            .start(&context, "long-gap", committee.options())
            .await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        let asked = first_requests(&context, &mut committee).await;
        let pages = [range(1, 32), range(33, 32), range(65, 32), range(97, 3)];
        for peer in &asked {
            let mut ranges = peer.clone();
            ranges.sort_by_key(|range| range.start());
            assert_eq!(ranges, pages.to_vec());
        }
        assert!(running.resolver.targeted_is_empty());
        assert_eq!(body_fetches(&running.resolver), vec![Height::new(99)]);
        running.handle.abort();
    });
}

/// With `start`, Marshal sends no counted requests and does not prune the walk's height demands
/// before the application acknowledges them.
#[test_traced("WARN")]
fn test_start_without_counted_channel_keeps_the_walk() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let mut options = committee.options();
        options.counted = false;
        options.app = App::manual_ack();
        let mut running = committee.start(&context, "no-counted", options).await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        for h in [99u64, 98] {
            until(&context, || {
                body_fetches(&running.resolver).contains(&Height::new(h))
            })
            .await;
            deliver(&running.resolver, &chain[h as usize], h).await;
        }

        until(&context, || {
            body_fetches(&running.resolver).contains(&Height::new(97))
        })
        .await;
        context.sleep(SETTLE).await;
        let live = live_by_height(&running.resolver);
        for h in [99u64, 98, 97] {
            assert!(live.contains(&Height::new(h)), "{live:?}");
        }
        for peer in &mut committee.peers {
            assert!(peer.drain(&context, SETTLE).await.is_empty());
        }
        running.handle.abort();
    });
}

/// W - 1 identical pages fetch no body. The W-th decides the page, and the actor fetches the
/// lowest max_repair missing heights. Bodies 1 to 5 reach the application while the higher
/// ones are missing, and the window moves up. Fails with a threshold of W - 1, or if delivery
/// waits for the gap to close.
#[test_traced("WARN")]
fn test_bodies_follow_w_identical_answers() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let mut running = committee
            .start(&context, "bodies", committee.options())
            .await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        first_requests(&context, &mut committee).await;
        let first = range(1, 32);
        let me = committee.me();

        committee.peers[0].send(&me, &page(&chain, first));
        committee.peers[1].send(&me, &page(&chain, first));
        context.sleep(SETTLE).await;
        assert_eq!(body_fetches(&running.resolver), vec![Height::new(99)]);

        committee.peers[2].send(&me, &page(&chain, first));
        context.sleep(SETTLE).await;
        let fetched: BTreeSet<_> = body_fetches(&running.resolver).into_iter().collect();
        let expected: BTreeSet<_> = (1..=10).chain([99]).map(Height::new).collect();
        assert_eq!(fetched, expected);
        for fetch in running.resolver.fetches() {
            if let handler::Annotation::Finalized(handler::Finalized::ByHeight { height }) =
                fetch.subscriber
            {
                assert_eq!(
                    fetch.key,
                    handler::Key::Block(chain[height.get() as usize].digest())
                );
            }
        }

        for h in 1..=5u64 {
            deliver(&running.resolver, &chain[h as usize], h).await;
        }
        until(&context, || running.app.blocks().len() == 6).await;
        context.sleep(SETTLE).await;
        assert_eq!(
            running.app.blocks().keys().copied().collect::<Vec<_>>(),
            (0..=5).map(Height::new).collect::<Vec<_>>()
        );
        let fetched: BTreeSet<_> = body_fetches(&running.resolver).into_iter().collect();
        let expected: BTreeSet<_> = (1..=15).chain([99]).map(Height::new).collect();
        assert_eq!(fetched, expected);
        assert!(committee.oracle.blocked().await.unwrap().is_empty());
        running.handle.abort();
    });
}

/// Pages that differ from the honest page do not count and do not block their senders, and the
/// honest page decides with W members. A malformed message blocks its sender. Fails if a page
/// that differs blocks its sender, or if a malformed message does not.
#[test_traced("WARN")]
fn test_different_pages_do_not_block_and_malformed_messages_do() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let forged = forged_chain(100);
        let mut running = committee
            .start(&context, "different", committee.options())
            .await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        first_requests(&context, &mut committee).await;
        let first = range(1, 32);
        let me = committee.me();

        // Two faulty members send a forged page, one of them twice.
        committee.peers[0].send(&me, &page(&forged, first));
        committee.peers[1].send(&me, &page(&forged, first));
        committee.peers[1].send(&me, &page(&forged, first));
        for peer in &mut committee.peers[2..5] {
            peer.send(&me, &page(&chain, first));
        }
        context.sleep(SETTLE).await;
        assert!(body_fetches(&running.resolver).contains(&Height::new(1)));
        for fetch in running.resolver.fetches() {
            if let handler::Annotation::Finalized(handler::Finalized::ByHeight { height }) =
                fetch.subscriber
            {
                assert_eq!(
                    fetch.key,
                    handler::Key::Block(chain[height.get() as usize].digest())
                );
            }
        }

        // A malformed message.
        committee.peers[5]
            .sender
            .send(Recipients::One(me.clone()), vec![9u8, 1, 1], false);
        context.sleep(SETTLE).await;
        let blocked: Vec<_> = committee
            .oracle
            .blocked()
            .await
            .unwrap()
            .into_iter()
            .map(|(_, peer)| peer)
            .collect();
        assert_eq!(blocked, vec![committee.peers[5].key.clone()]);
        running.handle.abort();
    });
}

/// Answers the first page honestly from every peer and waits until the actor decides it.
async fn decide_first_page(
    context: &deterministic::Context,
    committee: &mut Committee,
    chain: &[Digested<B>],
    first: Range,
) {
    let asked = first_requests(context, committee).await;
    let me = committee.me();
    for (peer, requests) in committee.peers.iter_mut().zip(&asked) {
        if requests.contains(&first) {
            peer.send(&me, &page(chain, first));
        }
    }
    context.sleep(SETTLE).await;
}

/// The processed height is 8, the epoch ends at 10 and the next stored block is
/// 60. The gap is long, so the page [9, 10] opens although it is short. Fails if the short-page
/// rule uses the page length.
#[test_traced("WARN")]
fn test_short_epoch_tail_below_a_long_gap_opens_its_page() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(60);
        let mut options = committee.options();
        options.epoch_length = NZU64!(11);
        let mut running = committee.start(&context, "epoch-tail", options).await;
        for block in &chain[1..=8] {
            set_tip(&context, &mut running, block, N, 11).await;
        }
        until(&context, || running.app.blocks().len() == 9).await;
        while running.mailbox.get_processed().await.map(|p| p.height()) != Some(Height::new(8)) {
            context.sleep(Duration::from_millis(1)).await;
        }
        for peer in &mut committee.peers {
            peer.drain(&context, SETTLE).await;
        }
        set_tip(&context, &mut running, &chain[60], N, 11).await;
        let asked = first_requests(&context, &mut committee).await;
        for requests in &asked {
            assert!(requests.contains(&range(9, 2)), "{requests:?}");
        }
        running.handle.abort();
    });
}

/// With blocks 0, 1 and 100 stored and max_repair = 1, only the request for block 2 can start
/// when page [2, 33] decides. It must count against the limit until a block arrives.
#[test_traced("WARN")]
fn test_one_body_request_live_with_max_repair_one() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let (finalizations, blocks) = seeded(
            &context,
            "repair-one",
            &[&chain[0], &chain[1], &chain[100]],
            &[&chain[100]],
        )
        .await;
        let mut options = committee.options();
        options.max_repair = 1;
        options.app = App::manual_ack();
        let running = committee
            .start_with(&context, "repair-one", options, finalizations, blocks)
            .await;
        decide_first_page(&context, &mut committee, &chain, range(2, 32)).await;
        for _ in 0..3 {
            running.mailbox.get_processed().await;
            context.sleep(SETTLE).await;
        }
        let page: Vec<_> = body_fetches(&running.resolver)
            .into_iter()
            .filter(|h| (2..=33).contains(&h.get()))
            .collect();
        assert_eq!(page, vec![Height::new(2)]);
        running.handle.abort();
    });
}

/// With fewer than W answers no page decides, and the parent walk completes the gap. Fails if
/// the walk is off while pages are open.
#[test_traced("WARN")]
fn test_walk_completes_with_fewer_than_w_answers() {
    let runner = deterministic::Runner::timed(Duration::from_secs(120));
    runner.start(|mut context| async move {
        let committee_ = committee(&mut context, N);
        let mut committee = committee_.await;
        let chain = Arc::new(build_chain(20));
        let mut running = committee.start(&context, "few", committee.options()).await;
        let me = committee.me();
        let mut peers = std::mem::take(&mut committee.peers);
        let honest: Vec<_> = peers
            .drain(..2)
            .map(|peer| spawn_honest(&context, peer, me.clone(), chain.clone(), 20))
            .collect();
        let bodies = spawn_bodies(
            &context,
            running.resolver.clone(),
            chain.clone(),
            Duration::from_millis(20),
        );
        set_tip(&context, &mut running, &chain[20], N, EPOCH).await;
        until(&context, || running.app.blocks().len() == 21).await;
        for (h, block) in chain.iter().enumerate() {
            assert_eq!(
                running.app.blocks()[&Height::new(h as u64)].digest(),
                block.digest()
            );
        }
        // The walk alone fetches one height at a time from the top.
        let fetched = body_fetches(&running.resolver);
        assert_eq!(fetched, (1..20).rev().map(Height::new).collect::<Vec<_>>());
        bodies.abort();
        for task in honest {
            task.abort();
        }
        running.handle.abort();
    });
}

/// With five pages and all members honest, the ranges must not overlap. Each remote member must
/// receive one request per page, and the application must receive every block in order.
#[test_traced("WARN")]
fn test_five_pages_ask_no_height_twice() {
    let runner = deterministic::Runner::timed(Duration::from_secs(120));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = Arc::new(build_chain(160));
        let mut options = committee.options();
        options.max_repair = 16;
        options.app = App::manual_ack();
        let mut running = committee.start(&context, "five", options).await;
        let me = committee.me();

        // Peers that record what they are asked and answer honestly.
        let asked = Arc::new(commonware_utils::sync::Mutex::new(BTreeMap::new()));
        let mut tasks = Vec::new();
        for mut peer in std::mem::take(&mut committee.peers) {
            let asked = asked.clone();
            let chain = chain.clone();
            let me = me.clone();
            tasks.push(context.child("peer").spawn(move |_| async move {
                while let Ok((_, bytes)) = peer.receiver.recv().await {
                    let Ok(Message::Request { range }) = Message::<D>::decode(bytes) else {
                        continue;
                    };
                    asked
                        .lock()
                        .entry((range.start(), range.last()))
                        .or_insert_with(Vec::new)
                        .push(peer.key.clone());
                    peer.send(&me, &page(&chain, range));
                }
            }));
        }
        let bodies = spawn_bodies(
            &context,
            running.resolver.clone(),
            chain.clone(),
            Duration::from_millis(20),
        );
        set_tip(&context, &mut running, &chain[160], N, EPOCH).await;
        for h in 0..=160 {
            assert_eq!(running.app.acknowledged().await, Height::new(h));
        }

        let mut expected = committee.fx.participants[1..].to_vec();
        expected.sort_unstable();
        let mut asked = asked.lock();
        assert!(asked.len() >= 5, "{asked:?}");
        let mut covered = BTreeSet::new();
        for ((start, last), recipients) in asked.iter_mut() {
            for h in start.get()..=last.get() {
                assert!(covered.insert(h), "height {h} in two pages");
            }
            recipients.sort_unstable();
            assert_eq!(*recipients, expected, "recipients of page {start}..{last}");
        }
        drop(asked);
        bodies.abort();
        for task in tasks {
            task.abort();
        }
        running.handle.abort();
    });
}

/// If a page names a block at the wrong height, Marshal must drop the page and its height demand
/// before notifying any subscriber. The replacement page must not overlap a queued page.
#[test_traced("WARN")]
fn test_misfit_block_is_not_stored_and_its_page_reopens() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let mut running = committee
            .start(&context, "misfit", committee.options())
            .await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;

        // W members agree on a page whose first commitment is block 2.
        let first = range(1, 32);
        let mut bad = commitments(&chain, first);
        bad[0] = chain[2].digest();
        let bad_page = Message::Page {
            range: first,
            commitments: bad,
        };
        first_requests(&context, &mut committee).await;
        let me = committee.me();
        for peer in &mut committee.peers[..3] {
            peer.send(&me, &bad_page);
        }
        context.sleep(SETTLE).await;
        assert!(running.resolver.fetches().iter().any(|fetch| {
            fetch.key == handler::Key::Block(chain[2].digest())
                && fetch.subscriber
                    == handler::Annotation::Finalized(handler::Finalized::ByHeight {
                        height: Height::new(1),
                    })
        }));

        let mut subscription = running
            .mailbox
            .subscribe_by_commitment(chain[2].digest(), CommitmentFallback::Wait);
        assert_eq!(
            deliver(&running.resolver, &chain[2], 1).await,
            Outcome::Unresolved
        );
        context.sleep(SETTLE).await;
        assert!(matches!(
            subscription.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(!live_by_height(&running.resolver).contains(&Height::new(1)));
        assert_eq!(running.mailbox.get_info(Height::new(1)).await, None);
        assert_eq!(running.mailbox.get_info(Height::new(2)).await, None);

        // The page reopens at height 1 and ends below the queued page [33, 64].
        let mut reopened = BTreeSet::new();
        for peer in &mut committee.peers {
            for range in requests(&peer.drain(&context, SETTLE).await) {
                reopened.insert((range.start().get(), range.last().get()));
            }
        }
        assert!(reopened.contains(&(1, 32)), "{reopened:?}");
        let queued = BTreeSet::from([(1, 32), (33, 64), (65, 96), (97, 99)]);
        assert!(reopened.is_subset(&queued), "{reopened:?}");
        running.handle.abort();
    });
}

/// Writes `blocks` and the finalizations of `finalized` into fresh archives under `prefix`
/// and syncs them before the actor starts to simulate a restart from disk.
async fn seeded(
    context: &deterministic::Context,
    prefix: &str,
    blocks: &[&Digested<B>],
    finalized: &[&Digested<B>],
) -> (
    impl Certificates<BlockDigest = D, Commitment = D, Verifier = S>,
    impl Blocks<Block = Arc<B>>,
) {
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (mut certificates, mut archive) = init_archives::<S>(context, prefix, &page_cache).await;
    for block in blocks {
        archive = archive
            .put(block.digest(), &block.inner().clone().into())
            .await
            .unwrap();
    }
    for block in finalized {
        certificates = certificates
            .put(
                block.height(),
                block.digest(),
                &finalization(block, N, EPOCH),
            )
            .await
            .unwrap();
    }
    (
        certificates.sync().await.unwrap(),
        archive.sync().await.unwrap(),
    )
}

/// Marshal opens pages at startup even if it lacks the block of the stored finalization. It must
/// neither request nor serve a page above its tip, even if it stores a higher block.
#[test_traced("WARN")]
fn test_pages_open_at_startup_and_stop_at_the_tip() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(60);

        // The tip block is missing and nothing is stored above the gap. The application holds
        // its acknowledgements, so no input of any kind reaches the actor.
        let (finalizations, blocks) =
            seeded(&context, "startup-a", &[&chain[0]], &[&chain[50]]).await;
        let mut options = committee.options();
        options.app = App::manual_ack();
        let running = committee
            .start_with(&context, "startup-a", options, finalizations, blocks)
            .await;
        let mut ranges = BTreeSet::new();
        for peer in &mut committee.peers {
            for range in requests(&peer.drain(&context, SETTLE).await) {
                ranges.insert((range.start().get(), range.last().get()));
            }
        }
        assert_eq!(ranges, BTreeSet::from([(1, 32), (33, 50)]));
        running.handle.abort();

        // A block stored at 60, above the tip at 50.
        let mut committee = self::committee(&mut context, N).await;
        let (finalizations, blocks) = seeded(
            &context,
            "startup-b",
            &[&chain[0], &chain[60]],
            &[&chain[50]],
        )
        .await;
        let running = committee
            .start_with(
                &context,
                "startup-b",
                committee.options(),
                finalizations,
                blocks,
            )
            .await;
        let mut ranges = BTreeSet::new();
        for peer in &mut committee.peers {
            for range in requests(&peer.drain(&context, SETTLE).await) {
                ranges.insert((range.start().get(), range.last().get()));
            }
        }
        assert_eq!(ranges, BTreeSet::from([(1, 32), (33, 50)]));

        // Height 60 is present, so only the tip check can prevent the reply.
        let me = committee.me();
        let peer = &mut committee.peers[0];
        peer.send(
            &me,
            &Message::Request {
                range: range(60, 1),
            },
        );
        assert!(answers(&peer.drain(&context, SETTLE).await).is_empty());
        running.handle.abort();
    });
}

/// Provider of two epochs with different committees.
#[derive(Clone)]
struct TwoEpochs {
    first: S,
    second: S,
}

impl Provider for TwoEpochs {
    type Scope = Epoch;
    type Verifier = S;

    fn scoped(&self, scope: Epoch) -> Option<Scoped<S>> {
        match scope.get() {
            0 => Some(Scoped::full(Arc::new(self.first.clone()))),
            1 => Some(Scoped::full(Arc::new(self.second.clone()))),
            _ => None,
        }
    }

    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
        S::certificate_codec_config_unbounded()
    }
}

/// Across two epochs, a page stops at the last height of its epoch, and only the committee of
/// that epoch counts for it. Fails if a page crosses an epoch or if any peer counts.
#[test_traced("WARN")]
fn test_page_stops_at_its_epoch_and_counts_its_committee() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let first_fx = unsigned::verifier::fixture(&mut context, N);
        let second = unsigned::verifier::fixture(&mut context, N);
        let extra: Vec<K> = second.participants.to_vec();
        let mut committee = committee_with(&context, first_fx, &extra).await;
        let mut next = Vec::new();
        for key in &second.participants {
            let (sender, receiver) = committee
                .oracle
                .control(key.clone())
                .register(COUNTED, TEST_QUOTA)
                .await
                .unwrap();
            next.push(Peer {
                key: key.clone(),
                sender,
                receiver,
            });
        }
        let epoch_length = 30;
        let chain = build_chain(50);
        let options = Options {
            provider: TwoEpochs {
                first: committee.fx.schemes[0].clone(),
                second: second.verifier.clone(),
            },
            epoch_length: NZU64!(30),
            max_repair: 10,
            retry: RETRY,
            counted: true,
            app: App::default(),
        };
        let mut running = committee.start(&context, "epochs", options).await;
        set_tip(&context, &mut running, &chain[50], N, epoch_length).await;

        // [1, 29] goes to the first committee, [30, 49] to every member of the second.
        let asked = first_requests(&context, &mut committee).await;
        // Retries repeat a range, so compare the distinct ranges.
        for requests in &asked {
            let ranges: BTreeSet<_> = requests
                .iter()
                .map(|r| (r.start().get(), r.last().get()))
                .collect();
            assert_eq!(ranges, BTreeSet::from([(1, 29)]));
        }
        for peer in &mut next {
            let ranges: BTreeSet<_> = requests(&peer.drain(&context, SETTLE).await)
                .iter()
                .map(|r| (r.start().get(), r.last().get()))
                .collect();
            assert_eq!(ranges, BTreeSet::from([(30, 49)]));
        }

        // Answers from the second committee must not count for the first epoch.
        let me = committee.me();
        let first = range(1, 29);
        for peer in &mut next {
            peer.send(&me, &page(&chain, first));
        }
        context.sleep(SETTLE).await;
        assert!(
            body_fetches(&running.resolver)
                .iter()
                .all(|h| h.get() >= 30)
        );

        // The first committee answers.
        for peer in &mut committee.peers {
            peer.send(&me, &page(&chain, first));
        }
        context.sleep(SETTLE).await;
        assert!(body_fetches(&running.resolver).contains(&Height::new(1)));
        running.handle.abort();
    });
}

/// Marshal stores blocks through height 5 before restart. Delivery resumes after the last
/// acknowledgement, and body fetches resume at height 6 in both cases.
#[rstest]
#[case::unacknowledged_tail(4)]
#[case::fully_acknowledged(5)]
#[test_traced("WARN")]
fn test_restart_mid_page_fetches_only_missing_bodies(#[case] acknowledged: u64) {
    let runner = deterministic::Runner::timed(Duration::from_secs(120));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = Arc::new(build_chain(100));
        let me = committee.me();
        let honest: Vec<_> = std::mem::take(&mut committee.peers)
            .into_iter()
            .map(|peer| spawn_honest(&context, peer, me.clone(), chain.clone(), 100))
            .collect();
        let options = || Options {
            app: App::manual_ack(),
            ..committee.options()
        };
        let mut running = committee.start(&context, "restart", options()).await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        until(&context, || {
            body_fetches(&running.resolver).contains(&Height::new(5))
        })
        .await;
        for h in 1..=5u64 {
            deliver(&running.resolver, &chain[h as usize], h).await;
        }
        until(&context, || running.app.blocks().len() == 6).await;
        for h in 0..=acknowledged {
            assert_eq!(running.app.acknowledged().await, Height::new(h));
        }
        while running.mailbox.get_processed().await.map(|p| p.height())
            != Some(Height::new(acknowledged))
        {
            context.sleep(Duration::from_millis(1)).await;
        }
        running.handle.abort();
        let _ = running.handle.await;

        let second = context.child("second");
        let restarted = committee.start(&second, "restart", options()).await;
        until(&context, || {
            body_fetches(&restarted.resolver).contains(&Height::new(6))
        })
        .await;
        let bodies = spawn_bodies(
            &second,
            restarted.resolver.clone(),
            chain,
            Duration::from_millis(20),
        );
        for h in acknowledged + 1..=100 {
            assert_eq!(restarted.app.acknowledged().await, Height::new(h));
        }
        let fetched = body_fetches(&restarted.resolver);
        assert!(fetched.iter().all(|h| h.get() >= 6), "{fetched:?}");
        bodies.abort();
        for task in honest {
            task.abort();
        }
        restarted.handle.abort();
    });
}

/// The bodies of a decided page that the buffer holds are stored without a fetch, a caller that
/// waits for one of them gets it, and the application receives them after their own sync with no
/// other input. Fails without the local lookup or without the sync at the end of the turn.
#[test_traced("WARN")]
fn test_local_bodies_are_stored_without_a_fetch() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, N).await;
        let chain = build_chain(100);
        let mut running = committee
            .start(&context, "local", committee.options())
            .await;
        set_tip(&context, &mut running, &chain[100], N, EPOCH).await;
        let mut waiter = running
            .mailbox
            .subscribe_by_commitment(chain[3].digest(), CommitmentFallback::Wait);
        // The actor reads its mailbox in order, so the waiter is registered before the buffer
        // holds the block.
        running.mailbox.get_processed().await;
        for block in &chain[1..=10] {
            running.buffer.insert(block.clone());
        }
        decide_first_page(&context, &mut committee, &chain, range(1, 32)).await;
        until(&context, || running.app.blocks().len() == 11).await;
        let fetched = body_fetches(&running.resolver);
        assert!(fetched.iter().all(|h| h.get() > 10), "{fetched:?}");
        assert_eq!(waiter.try_recv().unwrap().digest(), chain[3].digest());
        running.handle.abort();
    });
}

/// A closed counted receiver fails the first receive and panics on a second call.
#[derive(Debug)]
struct ClosedReceiver {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl commonware_p2p::Receiver for ClosedReceiver {
    type Error = std::io::Error;
    type Name = K;

    async fn recv(&mut self) -> Result<commonware_p2p::Message<K>, std::io::Error> {
        let calls = self
            .calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(calls, 0, "a closed counted receiver is polled again");
        Err(std::io::Error::other("closed"))
    }

    fn capacity(&self) -> std::num::NonZeroUsize {
        NZUsize!(1)
    }
}

/// When the counted receiver closes, the actor stops polling it and repairs by the walk. Fails
/// if a closed receiver is polled again.
#[test_traced("WARN")]
fn test_closed_counted_receiver_leaves_the_walk() {
    let runner = deterministic::Runner::timed(Duration::from_secs(120));
    runner.start(|mut context| async move {
        let committee = committee(&mut context, N).await;
        let chain = Arc::new(build_chain(20));
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (finalizations, blocks) = init_archives::<S>(&context, "closed", &page_cache).await;
        let config = Config {
            provider: ConstantProvider::new(committee.fx.schemes[0].clone()),
            epocher: FixedEpocher::new(NZU64!(EPOCH)),
            start: Start::Genesis(chain[0].clone()),
            mailbox_size: NZUsize!(1024),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(16),
            block_codec_config: (),
            partition_prefix: "closed".to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, mailbox, _) =
            Actor::init(context.child("actor"), finalizations, blocks, config).await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let control = committee.oracle.control(committee.me());
        let (sender, _) = control.register(COUNTED, TEST_QUOTA).await.unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let buffer = HeldBlocks::<StandardHarness>::default();
        let app = App::default();
        let handle = actor.start_counted(
            app.clone(),
            buffer.clone(),
            (resolver_rx, resolver.clone()),
            CountedNetwork {
                sender,
                receiver: ClosedReceiver {
                    calls: calls.clone(),
                },
                blocker: control,
                retry: NonZeroDuration::new_panic(RETRY),
            },
        );
        let mut running = Running {
            mailbox,
            resolver,
            app,
            buffer,
            handle,
        };
        let bodies = spawn_bodies(
            &context,
            running.resolver.clone(),
            chain.clone(),
            Duration::from_millis(20),
        );
        set_tip(&context, &mut running, &chain[20], N, EPOCH).await;
        until(&context, || running.app.blocks().len() == 21).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        bodies.abort();
        running.handle.abort();
    });
}

/// Peers answer only for heights 1 through 3. Once those blocks are local, the scheduler stores 1
/// and the walk must fill 3 and 2 and ask for 9.
#[test_traced("WARN")]
fn test_walk_runs_after_a_local_store() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, 4).await;
        let chain = build_chain(10);
        let (finalizations, blocks) = seeded(
            &context,
            "walk-after-store",
            &[&chain[0], &chain[4], &chain[10]],
            &[&chain[10]],
        )
        .await;
        let mut options = committee.options();
        options.max_repair = 1;
        let running = committee
            .start_with(&context, "walk-after-store", options, finalizations, blocks)
            .await;
        until(&context, || {
            body_fetches(&running.resolver).contains(&Height::new(3))
        })
        .await;
        for block in &chain[1..=3] {
            running.buffer.insert(block.clone());
        }
        let first = range(1, 3);
        decide_first_page(&context, &mut committee, &chain, first).await;
        context.sleep(RETRY * 3).await;
        assert!(
            body_fetches(&running.resolver).contains(&Height::new(9)),
            "{:?}",
            body_fetches(&running.resolver)
        );
        running.handle.abort();
    });
}

/// `start_counted` refuses a transferable scheme.
#[test]
#[should_panic(expected = "counted pages need a non-transferable scheme")]
fn test_start_counted_rejects_a_transferable_scheme() {
    deterministic::Runner::default().start(|mut context| async move {
        let committee = committee(&mut context, 4).await;
        let fx = ed25519::fixture(&mut context, NAMESPACE, 4);
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (finalizations, blocks) =
            init_archives::<ed25519::Scheme<K>>(&context, "transferable", &page_cache).await;
        let config = Config {
            provider: ConstantProvider::new(fx.schemes[0].clone()),
            epocher: FixedEpocher::new(NZU64!(EPOCH)),
            start: Start::Genesis(build_chain(0)[0].clone()),
            mailbox_size: NZUsize!(16),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(16),
            block_codec_config: (),
            partition_prefix: "transferable".to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, _, _) = Actor::<_, Standard<B>, _, _, _, _, _>::init(
            context.child("actor"),
            finalizations,
            blocks,
            config,
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let control = committee.oracle.control(committee.me());
        let (sender, receiver) = control.register(COUNTED, TEST_QUOTA).await.unwrap();
        actor.start_counted(
            App::<B>::default(),
            HeldBlocks::<StandardHarness>::default(),
            (resolver_rx, resolver),
            CountedNetwork {
                sender,
                receiver,
                blocker: control,
                retry: NonZeroDuration::new_panic(RETRY),
            },
        );
    });
}

/// Returns the configuration of an immutable archive under `prefix`.
fn archive_config<T>(prefix: &str, page_cache: &CacheRef, codec_config: T) -> immutable::Config<T> {
    immutable::Config {
        metadata_partition: format!("{prefix}-metadata"),
        freezer_table_partition: format!("{prefix}-freezer-table"),
        freezer_table_initial_size: 64,
        freezer_table_resize_frequency: NZU8!(10),
        freezer_table_resize_chunk_size: NZU32!(10),
        freezer_key_partition: format!("{prefix}-freezer-key"),
        freezer_key_page_cache: page_cache.clone(),
        freezer_value_partition: format!("{prefix}-freezer-value"),
        freezer_value_target_size: 1024,
        freezer_value_compression: None,
        ordinal_partition: format!("{prefix}-ordinal"),
        items_per_section: NZU64!(10),
        codec_config,
        replay_buffer: NZUsize!(1024),
        freezer_key_write_buffer: NZUsize!(1024),
        freezer_value_write_buffer: NZUsize!(1024),
        ordinal_write_buffer: NZUsize!(1024),
    }
}

/// A Coding member serves a cold page. A block with the wrong parent digest must release only its
/// height demand. On the next delivery the remaining subscriber must accept the correct coding
/// root and reject a different one.
#[rstest]
#[case::valid_root(true)]
#[case::wrong_root(false)]
#[test_traced("WARN")]
fn test_coding_pages_and_a_block_with_another_parent(#[case] valid_root: bool) {
    type H = CodingHarness;
    type C = <H as TestHarness>::Commitment;
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let mut committee = committee(&mut context, 4).await;
        let n = 4u16;
        let mut chain = vec![H::genesis_block(n)];
        for h in 1..=8u64 {
            let parent = chain.last().unwrap();
            let block = H::make_test_block(
                H::digest(parent),
                H::commitment(parent),
                Height::new(h),
                h,
                n,
            );
            chain.push(block);
        }
        // A block at 5 that names block 4's commitment as its parent and another parent digest.
        let misfit = H::make_test_block(
            H::digest(&chain[3]),
            H::commitment(&chain[4]),
            Height::new(5),
            99,
            n,
        );
        let finalize = |block: &<H as TestHarness>::TestBlock| {
            let height = H::height(block).get();
            Finalization::<S, C> {
                proposal: Proposal::new(
                    Round::new(Epoch::zero(), View::new(height)),
                    View::new(height - 1),
                    H::commitment(block),
                ),
                certificate: unsigned::Certificate::new(4, (0..4).map(Participant::new)).unwrap(),
            }
        };

        // Archives with blocks 0 to 4 and the finalization of 4, written before the actor starts.
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let mut blocks = immutable::Archive::<_, D, StoredBlock<H>>::init(
            context.child("blocks"),
            archive_config("coding-blocks", &page_cache, ()),
        )
        .await
        .unwrap();
        for block in &chain[..=4] {
            blocks = blocks
                .put(H::digest(block), &stored_block::<H>(block))
                .await
                .unwrap();
        }
        let blocks = blocks.sync().await.unwrap();
        let finalizations = immutable::Archive::<_, D, Finalization<S, C>>::init(
            context.child("finalizations"),
            archive_config(
                "coding-finalizations",
                &page_cache,
                S::certificate_codec_config_unbounded(),
            ),
        )
        .await
        .unwrap()
        .put(Height::new(4), H::digest(&chain[4]), &finalize(&chain[4]))
        .await
        .unwrap()
        .sync()
        .await
        .unwrap();
        let config = Config {
            provider: ConstantProvider::new(committee.fx.schemes[0].clone()),
            epocher: FixedEpocher::new(NZU64!(EPOCH)),
            start: Start::Genesis(chain[0].clone().into()),
            mailbox_size: NZUsize!(1024),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(16),
            block_codec_config: (),
            partition_prefix: "coding".to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, mut mailbox, _) = Actor::<_, <H as TestHarness>::Variant, _, _, _, _, _>::init(
            context.child("actor"),
            finalizations,
            blocks,
            config,
        )
        .await;
        let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
        let buffer = HeldBlocks::<H>::default();
        let control = committee.oracle.control(committee.me());
        let (sender, receiver) = control.register(COUNTED, TEST_QUOTA).await.unwrap();
        let handle = actor.start_counted(
            App::<CodingB>::default(),
            buffer.clone(),
            (resolver_rx, resolver.clone()),
            CountedNetwork {
                sender,
                receiver,
                blocker: control,
                retry: NonZeroDuration::new_panic(RETRY),
            },
        );
        let me = committee.me();
        let send = |peer: &mut Peer, message: Message<C>| {
            peer.sender
                .send(Recipients::One(me.clone()), message.encode(), false);
        };

        // A cold page of coded blocks.
        while mailbox.get_info(Height::new(4)).await.is_none() {
            context.sleep(Duration::from_millis(1)).await;
        }
        send(
            &mut committee.peers[0],
            Message::Request { range: range(1, 4) },
        );
        let (_, bytes) = committee.peers[0].receiver.recv().await.unwrap();
        let expected: Vec<C> = chain[1..=4].iter().map(H::commitment).collect();
        assert_eq!(
            Message::<C>::decode(bytes).unwrap(),
            Message::Page {
                range: range(1, 4),
                commitments: expected,
            }
        );

        // The tip moves to 8, and two members agree on a page that names the misfit block at 5.
        buffer.insert(chain[8].clone());
        mailbox.report_certificate(CertificateActivity::Finalization(finalize(&chain[8])));
        let mut commitment = H::commitment(&misfit);
        if !valid_root {
            let other_root = H::commitment(&chain[5]).root();
            assert_ne!(other_root, commitment.root());
            commitment = C::from((
                commitment.block(),
                other_root,
                commitment.context(),
                commitment.config(),
            ));
        }
        let page = Message::Page {
            range: range(5, 3),
            commitments: vec![
                commitment,
                H::commitment(&chain[6]),
                H::commitment(&chain[7]),
            ],
        };
        let key = handler::Key::Block(commitment);
        let by_height = handler::Annotation::Finalized(handler::Finalized::ByHeight {
            height: Height::new(5),
        });
        while !resolver.fetches().iter().any(|fetch| fetch.key == key) {
            for peer in &mut committee.peers[..2] {
                send(peer, page.clone());
            }
            context.sleep(SETTLE).await;
        }

        // A caller waits for the same block with an untrusted demand.
        let untrusted = handler::Annotation::Untrusted {
            height: Height::new(5),
            round: None,
        };
        let mut subscription = mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: Height::new(5),
                round: None,
            },
        );
        until(&context, || {
            resolver
                .active()
                .iter()
                .any(|fetch| fetch.key == key && fetch.subscriber == untrusted)
        })
        .await;
        let deliver = |subscribers: Vec<handler::Annotation>| {
            let (tx, rx) = oneshot::channel();
            let mut subscribers = subscribers
                .into_iter()
                .map(|annotation| (annotation, tracing::Span::none()));
            let mut list = NonEmptyVec::new(subscribers.next().unwrap());
            for subscriber in subscribers {
                list.push(subscriber);
            }
            resolver.enqueue(handler::Message::Deliver {
                delivery: Delivery {
                    key,
                    subscribers: list,
                },
                value: misfit.encode(),
                response: tx,
            });
            rx
        };
        assert_eq!(
            deliver(vec![by_height, untrusted]).await.unwrap(),
            Outcome::Unresolved
        );
        context.sleep(SETTLE).await;
        assert!(matches!(
            subscription.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(mailbox.get_info(Height::new(5)).await, None);
        let live: Vec<_> = resolver
            .active()
            .into_iter()
            .filter(|fetch| fetch.key == key)
            .map(|fetch| fetch.subscriber)
            .collect();
        assert_eq!(live, vec![untrusted]);

        // Only the height demand authenticated the root on the first delivery.
        let outcome = deliver(vec![untrusted]).await.unwrap();
        if valid_root {
            assert_eq!(
                outcome,
                Outcome::Resolved(commonware_resolver::Resolution::Complete)
            );
            let block = subscription.await.unwrap();
            assert_eq!(block.digest(), H::digest(&misfit));
        } else {
            assert_eq!(outcome, Outcome::Invalid);
            assert!(matches!(
                subscription.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
        assert_eq!(mailbox.get_info(Height::new(5)).await, None);
        handle.abort();
    });
}

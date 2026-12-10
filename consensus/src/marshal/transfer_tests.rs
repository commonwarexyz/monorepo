//! Marshal under each [`Transfer`](crate::simplex::scheme::Transfer) value, with mock schemes and
//! no consensus engine.
//!
//! The cases run over the Ed25519 scheme (`Transfer::All`) and the mock schemes of
//! [`crate::simplex::mocks::transfer`] (`Transfer::Finalizations` and `Transfer::Nothing`) and take
//! their expectations from the scheme's `TRANSFER`.

use crate::{
    Automaton as _, CertifiableAutomaton, Reporter as _,
    marshal::{
        Config, Identifier, Start,
        coding::{
            Coding, Marshaled, MarshaledConfig, shards,
            types::{CodedBlock, StoredCodedBlock, coding_config_for_participants},
        },
        core::{Actor, CommitmentFallback, Cutoff, DigestFallback, Mailbox, Processed},
        mocks::{
            application::Application as MockDeliveryApp,
            block::{encode_block, ready},
            harness::{
                B, BLOCKS_PER_EPOCH, CodingB, CodingCtx, Ctx, D, K, LINK, NAMESPACE,
                NUM_VALIDATORS, PAGE_CACHE_SIZE, PAGE_SIZE, QUORUM, RECORDS, TEST_QUOTA,
                default_leader, genesis_commitment, make_coding_block, make_raw_block,
                setup_network_with_participants,
            },
            resolver::RecordingResolver,
            verifying::{GatedVerifyingApp, MockVerifyingApp},
        },
        resolver::{handler, p2p as marshal_resolver},
        standard::{Deferred, Inline, Standard},
    },
    simplex::{
        mocks::transfer::{self, Finalizations, Nothing},
        scheme::{Scheme as SimplexScheme, ed25519},
        types::{Activity, Finalization, Notarization, Proposal, Subject},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta, coding::Commitment},
};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _, Read as _};
use commonware_coding::ReedSolomon;
use commonware_cryptography::{
    Committable as _, Digested, Digestible as _, Hasher as _, Sha256,
    certificate::{
        ConstantProvider, Provider, Scheme as CertificateScheme, Scoped, Signers, mocks::Fixture,
    },
};
use commonware_macros::{select, test_traced};
use commonware_p2p::{Manager as _, simulated::Oracle};
use commonware_parallel::Sequential;
use commonware_resolver::{Consumer, Delivery, Outcome, Resolution};
use commonware_runtime::{
    Clock, Handle, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{
    NZDuration, NZU64, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot},
    non_empty, non_empty_vec,
    ordered::Set,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use rstest::rstest;
use std::{marker::PhantomData, sync::Arc, time::Duration};

/// Scheme of a case, with the fixture that builds its committee and the constructor of its
/// finalization certificates.
pub(super) trait TestScheme: SimplexScheme<D, PublicKey = K> {
    /// Returns a committee of `n` participants.
    fn fixture(rng: &mut impl CryptoRng, n: u32) -> Fixture<Self>;

    /// Returns the finalization certificate of a quorum of `schemes` over `proposal`.
    fn finalization_certificate(schemes: &[Self], proposal: &Proposal<D>) -> Self::Certificate {
        certificate(schemes, Subject::Finalize { proposal })
    }
}

impl TestScheme for ed25519::Scheme {
    fn fixture(rng: &mut impl CryptoRng, n: u32) -> Fixture<Self> {
        ed25519::fixture(rng, NAMESPACE, n)
    }
}

impl TestScheme for Mock<Nothing> {
    fn fixture(rng: &mut impl CryptoRng, n: u32) -> Fixture<Self> {
        transfer::fixture(rng, NAMESPACE, n)
    }
}

impl TestScheme for Mock<Finalizations> {
    fn fixture(rng: &mut impl CryptoRng, n: u32) -> Fixture<Self> {
        transfer::fixture(rng, NAMESPACE, n)
    }

    fn finalization_certificate(schemes: &[Self], proposal: &Proposal<D>) -> Self::Certificate {
        let attestations: Vec<_> = schemes
            .iter()
            .take(QUORUM as usize)
            .map(|s| s.sign_finalization(proposal).expect("participant signs"))
            .collect();
        schemes[0]
            .assemble_finalization(non_empty![@attestations])
            .expect("quorum assembles")
    }
}

type All = ed25519::Scheme;
type Mock<T> = transfer::Scheme<T>;

/// Provider that has no scheme for any epoch.
#[derive(Clone)]
pub(super) struct EmptyProvider<S>(PhantomData<S>);

impl<S> EmptyProvider<S> {
    pub(super) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<S: CertificateScheme> Provider for EmptyProvider<S> {
    type Scope = Epoch;
    type Scheme = S;

    fn scoped(&self, _scope: Epoch) -> Option<Scoped<S>> {
        None
    }
}

pub(super) fn genesis_block() -> Digested<B> {
    ready(make_raw_block(Sha256::hash(&[b""]), Height::zero(), 0))
}

/// Builds a linear chain `[genesis, b1, ..., bN]` in epoch 0.
pub(super) fn build_chain(len: u64) -> Vec<Digested<B>> {
    let mut blocks = vec![genesis_block()];
    for h in 1..=len {
        let parent = blocks.last().unwrap().digest();
        blocks.push(ready(make_raw_block(parent, Height::new(h), h * 100)));
    }
    blocks
}

pub(super) async fn init_archives<S: SimplexScheme<D>>(
    context: &deterministic::Context,
    prefix: &str,
    page_cache: &CacheRef,
) -> (
    immutable::Archive<deterministic::Context, D, Finalization<S, D>>,
    immutable::Archive<deterministic::Context, D, Arc<B>>,
) {
    let finalizations = immutable::Archive::init(
        context.child("finalizations_by_height"),
        immutable::Config {
            metadata_partition: format!("{prefix}-finalizations-metadata"),
            freezer_table_partition: format!("{prefix}-finalizations-freezer-table"),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: 10,
            freezer_table_resize_chunk_size: 10,
            freezer_key_partition: format!("{prefix}-finalizations-freezer-key"),
            freezer_key_page_cache: page_cache.clone(),
            freezer_value_partition: format!("{prefix}-finalizations-freezer-value"),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{prefix}-finalizations-ordinal"),
            items_per_section: NZU64!(10),
            codec_config: S::certificate_codec_config_unbounded(),
            replay_buffer: NZUsize!(1024),
            freezer_key_write_buffer: NZUsize!(1024),
            freezer_value_write_buffer: NZUsize!(1024),
            ordinal_write_buffer: NZUsize!(1024),
        },
    )
    .await
    .expect("init finalizations archive");

    let blocks = immutable::Archive::init(
        context.child("finalized_blocks"),
        immutable::Config {
            metadata_partition: format!("{prefix}-blocks-metadata"),
            freezer_table_partition: format!("{prefix}-blocks-freezer-table"),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: 10,
            freezer_table_resize_chunk_size: 10,
            freezer_key_partition: format!("{prefix}-blocks-freezer-key"),
            freezer_key_page_cache: page_cache.clone(),
            freezer_value_partition: format!("{prefix}-blocks-freezer-value"),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{prefix}-blocks-ordinal"),
            items_per_section: NZU64!(10),
            codec_config: (),
            replay_buffer: NZUsize!(1024),
            freezer_key_write_buffer: NZUsize!(1024),
            freezer_value_write_buffer: NZUsize!(1024),
            ordinal_write_buffer: NZUsize!(1024),
        },
    )
    .await
    .expect("init finalized blocks archive");

    (finalizations, blocks)
}

/// Starts a standard marshal actor whose resolver records every fetch.
pub(super) async fn start_recording_actor<P, S>(
    context: deterministic::Context,
    prefix: &str,
    provider: P,
    start: Start<S, D, Digested<B>>,
    application: MockDeliveryApp<B>,
) -> (Mailbox<S, Standard<B>>, RecordingResolver<D>, Handle<()>)
where
    S: SimplexScheme<D, PublicKey = K>,
    P: Provider<Scope = Epoch, Scheme = S>,
{
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    let (finalizations, blocks) = init_archives::<S>(&context, prefix, &page_cache).await;
    let config = Config {
        provider,
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start,
        mailbox_size: NZUsize!(100),
        view_retention: ViewDelta::new(10),
        max_repair: NZUsize!(10),
        max_pending_acks: NZUsize!(10),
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
    let handle = actor.start_unbuffered(application, (resolver_rx, resolver.clone()));
    (mailbox, resolver, handle)
}

/// Delivers `value` for `key` to the actor and returns the outcome.
async fn deliver(
    resolver: &RecordingResolver<D>,
    key: handler::Key<D>,
    annotation: handler::Annotation,
    value: bytes::Bytes,
) -> Outcome {
    let (tx, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Deliver {
        delivery: Delivery {
            key,
            subscribers: NonEmptyVec::new((annotation, tracing::Span::none())),
        },
        value,
        response: tx,
    });
    rx.await.expect("delivery outcome")
}

pub(super) async fn deliver_block(
    resolver: &RecordingResolver<D>,
    commitment: D,
    annotation: handler::Annotation,
    block: &Digested<B>,
) -> Outcome {
    deliver(
        resolver,
        handler::Key::Block(commitment),
        annotation,
        block.encode(),
    )
    .await
}

/// Asks the actor to serve `key` and returns the response, if it serves one.
async fn produce(resolver: &RecordingResolver<D>, key: handler::Key<D>) -> Option<bytes::Bytes> {
    let (tx, rx) = oneshot::channel();
    resolver.enqueue(handler::Message::Produce { key, response: tx });
    rx.await.ok()
}

/// Returns a quorum certificate of `schemes` over `subject`.
fn certificate<S: TestScheme>(schemes: &[S], subject: Subject<'_, D>) -> S::Certificate {
    let attestations: Vec<_> = schemes
        .iter()
        .take(QUORUM as usize)
        .map(|s| s.sign::<D>(subject).expect("participant signs"))
        .collect();
    schemes[0]
        .assemble(non_empty![@attestations], &Sequential)
        .expect("quorum assembles")
}

fn finalization<S: TestScheme>(
    schemes: &[S],
    round: Round,
    parent: View,
    payload: D,
) -> Finalization<S, D> {
    let proposal = Proposal::new(round, parent, payload);
    let certificate = S::finalization_certificate(schemes, &proposal);
    Finalization {
        proposal,
        certificate,
    }
}

fn notarization<S: TestScheme>(
    schemes: &[S],
    round: Round,
    parent: View,
    payload: D,
) -> Notarization<S, D> {
    let proposal = Proposal::new(round, parent, payload);
    let certificate = certificate(
        schemes,
        Subject::Notarize {
            proposal: &proposal,
        },
    );
    Notarization {
        proposal,
        certificate,
    }
}

/// Returns a finalization whose certificate is a notarization certificate of the same proposal,
/// built on the generic certificate path. It never verifies as a finalization.
fn unverifiable_finalization<S: TestScheme>(
    schemes: &[S],
    round: Round,
    parent: View,
    payload: D,
) -> Finalization<S, D> {
    let proposal = Proposal::new(round, parent, payload);
    let certificate = certificate(
        schemes,
        Subject::Notarize {
            proposal: &proposal,
        },
    );
    Finalization {
        proposal,
        certificate,
    }
}

/// Returns a receipt of the mock schemes over `signers` of `NUM_VALIDATORS` participants. It
/// can hold fewer signers than a quorum, as a local report can.
fn receipt(signers: &[u32]) -> transfer::Certificate {
    transfer::Certificate::Receipt(
        Signers::new(
            NUM_VALIDATORS,
            signers.iter().copied().map(crate::types::Participant::new),
        )
        .expect("signers are distinct and in range"),
    )
}

/// Returns a finalization of a mock scheme whose certificate is a receipt over `signers`.
fn receipt_finalization<T: transfer::Kind>(
    round: Round,
    parent: View,
    payload: D,
    signers: &[u32],
) -> Finalization<Mock<T>, D> {
    Finalization {
        proposal: Proposal::new(round, parent, payload),
        certificate: receipt(signers),
    }
}

/// Waits until `done` holds for the fetches that `resolver` recorded.
async fn wait_for(
    context: &deterministic::Context,
    resolver: &RecordingResolver<D>,
    done: impl Fn(&RecordingResolver<D>) -> bool,
) {
    while !done(resolver) {
        context.sleep(Duration::from_millis(5)).await;
    }
}

fn has_fetch(resolver: &RecordingResolver<D>, key: &handler::Key<D>) -> bool {
    resolver.fetches().iter().any(|f| &f.key == key)
}

/// Marshal stores and delivers locally reported finalizations whatever their certificates hold,
/// issues no fetch for them, and keeps them across a restart.
#[rstest]
#[case::all(PhantomData::<All>)]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_local_reports_are_trusted<S: TestScheme>(#[case] _scheme: PhantomData<S>) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(4);
        let prefix = "transfer-local-reports";

        // Report blocks 1 to 3 with notarizations, certifications, and finalizations whose
        // certificates do not verify as finalizations.
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        let finalizations: Vec<_> = (1..=3u64)
            .map(|h| {
                unverifiable_finalization(
                    &fx.schemes,
                    Round::new(Epoch::zero(), View::new(h)),
                    View::new(h - 1),
                    chain[h as usize].digest(),
                )
            })
            .collect();
        for (h, fin) in (1usize..).zip(&finalizations) {
            let round = fin.round();
            assert!(mailbox.verified(round, chain[h].clone()).await);
            let not = notarization(&fx.schemes, round, fin.proposal.parent, chain[h].digest());
            mailbox.report(Activity::Notarization(not.clone()));
            mailbox.report(Activity::Certification(not));
            mailbox.report(Activity::Finalization(fin.clone()));
        }
        while app.blocks().len() < 4 {
            context.sleep(Duration::from_millis(5)).await;
        }
        for (h, block) in chain.iter().take(4).enumerate() {
            assert_eq!(
                app.blocks()[&Height::new(h as u64)].digest(),
                block.digest()
            );
        }
        for (h, fin) in (1u64..).zip(&finalizations) {
            assert_eq!(
                mailbox.get_finalization(Height::new(h)).await.as_ref(),
                Some(fin)
            );
        }
        assert!(resolver.fetches().is_empty());
        handle.abort();
        let _ = handle.await;

        // After a restart, replayed reports and a new one issue no fetch.
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        for fin in finalizations {
            mailbox.report(Activity::Finalization(fin));
        }
        let round4 = Round::new(Epoch::zero(), View::new(4));
        assert!(mailbox.verified(round4, chain[4].clone()).await);
        mailbox.report(Activity::Finalization(unverifiable_finalization(
            &fx.schemes,
            round4,
            View::new(3),
            chain[4].digest(),
        )));
        while !app.blocks().contains_key(&Height::new(4)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(resolver.fetches().is_empty());
        handle.abort();
        let _ = handle.await;
    });
}

/// Marshal stores and delivers local finalizations whose receipts hold fewer signers than a
/// quorum (`f + 1` and one), issues no fetch for them, and returns them after a restart.
#[rstest]
#[case::finalizations(PhantomData::<Finalizations>)]
#[case::nothing(PhantomData::<Nothing>)]
#[test_traced("WARN")]
fn test_transfer_local_reports_below_a_quorum_are_trusted<T: transfer::Kind>(
    #[case] _kind: PhantomData<T>,
) where
    Mock<T>: TestScheme,
{
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = Mock::<T>::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(2);
        let prefix = "transfer-small-receipts";
        let finalizations = [
            receipt_finalization::<T>(
                Round::new(Epoch::zero(), View::new(1)),
                View::zero(),
                chain[1].digest(),
                &[0, 1],
            ),
            receipt_finalization::<T>(
                Round::new(Epoch::zero(), View::new(2)),
                View::new(1),
                chain[2].digest(),
                &[3],
            ),
        ];

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        for (h, fin) in (1usize..).zip(&finalizations) {
            assert!(mailbox.verified(fin.round(), chain[h].clone()).await);
            mailbox.report(Activity::Finalization(fin.clone()));
        }
        while app.blocks().len() < 3 {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(resolver.fetches().is_empty());
        handle.abort();
        let _ = handle.await;

        // After a restart, both finalizations are read back from storage.
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        for (h, fin) in (1u64..).zip(&finalizations) {
            assert_eq!(
                mailbox.get_finalization(Height::new(h)).await.as_ref(),
                Some(fin)
            );
        }
        assert!(resolver.fetches().is_empty());
        handle.abort();
        let _ = handle.await;
    });
}

/// Marshal requests and serves a certificate only if its kind transfers. A block of a
/// notarization that does not transfer is fetched by commitment, bound to its round, and a gap
/// below a finalized block is repaired by finalizations only if they transfer.
#[rstest]
#[case::all(PhantomData::<All>)]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_fetches_and_serves_by_transferability<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(4);
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-fetches",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        let transfer = S::TRANSFER;
        let round = |v: u64| Round::new(Epoch::zero(), View::new(v));

        // A fallback by round and a notarized hint, a finalized hint to one peer, and a
        // finalization of block 4 above missing blocks 1 to 3.
        let _sub = mailbox.subscribe_by_commitment(
            chain[2].digest(),
            CommitmentFallback::FetchByRound { round: round(2) },
        );
        mailbox.hint_notarized(round(3), chain[3].digest());
        mailbox.hint_finalized(Height::new(7), NonEmptyVec::new(fx.participants[1].clone()));
        assert!(mailbox.verified(round(4), chain[4].clone()).await);
        let f4 = finalization(&fx.schemes, round(4), View::new(3), chain[4].digest());
        mailbox.report(Activity::Finalization(f4.clone()));

        let notarized = |v: u64, h: usize| {
            if transfer.notarizations() {
                (handler::Key::Notarized { round: round(v) }, None)
            } else {
                (
                    handler::Key::Block(chain[h].digest()),
                    Some(handler::Annotation::Notarization { round: round(v) }),
                )
            }
        };
        let expected = [notarized(2, 2), notarized(3, 3)];
        let finalized_one = handler::Key::Finalized {
            height: Height::new(1),
        };
        let finalized_seven = handler::Key::Finalized {
            height: Height::new(7),
        };
        wait_for(&context, &resolver, |r| {
            expected.iter().all(|(key, annotation)| {
                r.fetches().iter().any(|f| {
                    &f.key == key && annotation.as_ref().is_none_or(|a| &f.subscriber == a)
                })
            }) && (!transfer.finalizations()
                || (has_fetch(r, &finalized_one)
                    && r.targeted().iter().any(|(f, peers)| {
                        f.key == finalized_seven
                            && *peers == NonEmptyVec::new(fx.participants[1].clone())
                    })))
        })
        .await;
        let _ = mailbox.get_processed().await;
        context.sleep(Duration::from_millis(50)).await;
        let _ = mailbox.get_processed().await;
        if !transfer.notarizations() {
            assert!(
                resolver
                    .fetches()
                    .iter()
                    .all(|f| !matches!(f.key, handler::Key::Notarized { .. })),
                "{:?}",
                resolver.fetches()
            );
        }
        if !transfer.finalizations() {
            assert!(
                resolver
                    .fetches()
                    .iter()
                    .all(|f| !matches!(f.key, handler::Key::Finalized { .. })),
                "{:?}",
                resolver.fetches()
            );
            assert!(resolver.targeted_is_empty());
        }

        // Serving: a finalization or a notarization only if its kind transfers, a block always.
        assert!(mailbox.verified(round(1), chain[1].clone()).await);
        let n1 = notarization(&fx.schemes, round(1), View::zero(), chain[1].digest());
        mailbox.report(Activity::Notarization(n1.clone()));
        assert!(mailbox.certified(round(1), chain[1].clone()).await);
        let cfg = fx.verifier.certificate_codec_config();
        let served = produce(
            &resolver,
            handler::Key::Finalized {
                height: Height::new(4),
            },
        )
        .await;
        assert_eq!(served.is_some(), transfer.finalizations());
        if let Some(mut bytes) = served {
            assert_eq!(
                Finalization::<S, D>::read_cfg(&mut bytes, &cfg).unwrap(),
                f4
            );
            assert_eq!(B::decode(&mut bytes).unwrap().digest(), chain[4].digest());
        }
        let served = produce(&resolver, handler::Key::Notarized { round: round(1) }).await;
        assert_eq!(served.is_some(), transfer.notarizations());
        if let Some(mut bytes) = served {
            assert_eq!(
                Notarization::<S, D>::read_cfg(&mut bytes, &cfg).unwrap(),
                n1
            );
            assert_eq!(B::decode(&mut bytes).unwrap().digest(), chain[1].digest());
        }
        assert_eq!(
            produce(&resolver, handler::Key::Block(chain[1].digest())).await,
            Some(chain[1].encode())
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// Without transferable notarizations, a fallback by round, a notarized hint, and the certify
/// fallback of both wrappers fetch the block by commitment, bound to the round, and the round
/// and epoch floors prune those requests. A digest subscription issues no fetch.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_round_bound_block_fetches_and_pruning<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let chain = build_chain(4);

        // The provider has no scheme, so caching a delivered round-bound block also checks that
        // the provider is not consulted on this path.
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-round-bound",
            EmptyProvider::<S>::new(),
            Start::Genesis(chain[0].clone()),
            app,
        )
        .await;

        let r1 = Round::new(Epoch::zero(), View::new(5));
        let r2 = Round::new(Epoch::zero(), View::new(6));
        let r3 = Round::new(Epoch::zero(), View::new(7));
        let r4 = Round::new(Epoch::zero(), View::new(8));
        let sub1 = mailbox.subscribe_by_commitment(
            chain[1].digest(),
            CommitmentFallback::FetchByRound { round: r1 },
        );
        mailbox.hint_notarized(r2, chain[2].digest());
        let mut inline = Inline::new(
            context.child("inline"),
            MockVerifyingApp::<B, S>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let _cert_inline = inline.certify(r3, chain[3].digest()).await;
        let mut deferred = Deferred::new(
            context.child("deferred"),
            MockVerifyingApp::<B, S>::new(),
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let _cert_deferred = deferred.certify(r4, chain[4].digest()).await;
        let _sub_digest = mailbox.subscribe_by_digest(
            Sha256::hash(&[b"digest-only"]),
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(9)),
            },
        );

        wait_for(&context, &resolver, |r| r.fetches().len() >= 4).await;
        let _ = mailbox.get_processed().await;
        let fetches = resolver.fetches();
        assert_eq!(fetches.len(), 4, "{fetches:?}");
        for (commitment, round) in [
            (chain[1].digest(), r1),
            (chain[2].digest(), r2),
            (chain[3].digest(), r3),
            (chain[4].digest(), r4),
        ] {
            assert!(
                fetches.iter().any(|f| {
                    f.key == handler::Key::Block(commitment)
                        && f.subscriber == handler::Annotation::Notarization { round }
                }),
                "missing round-bound fetch for ({round}, {commitment}): {fetches:?}"
            );
        }

        // The round floor prunes a round-bound block request as it prunes Key::Notarized.
        let pred_round = handler::above_round_floor::<D>(Cutoff::Round(r1));
        assert!(!pred_round(&fetches[0].key, &fetches[0].subscriber));
        assert!(pred_round(&fetches[1].key, &fetches[1].subscriber));
        let pred_epoch = handler::above_round_floor::<D>(Cutoff::Epoch(Epoch::zero()));
        assert!(!pred_epoch(&fetches[1].key, &fetches[1].subscriber));
        assert!(pred_epoch(
            &handler::Key::Block(chain[1].digest()),
            &handler::Annotation::Notarization {
                round: Round::new(Epoch::new(1), View::zero()),
            }
        ));

        // Delivering the block wakes the subscription and caches the block.
        let outcome = deliver_block(
            &resolver,
            chain[1].digest(),
            handler::Annotation::Notarization { round: r1 },
            &chain[1],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        assert_eq!(sub1.await.unwrap().digest(), chain[1].digest());
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(chain[1].digest()))
                .await
                .map(|b| b.digest()),
            Some(chain[1].digest())
        );

        // Once block 1 is processed, the round floor retires the request of its round and keeps
        // the others, and requests at or below its round issue no fetch.
        let round_bound = |round| handler::Annotation::Notarization { round };
        let is_active = |round| {
            resolver
                .active()
                .iter()
                .any(|f| f.subscriber == round_bound(round))
        };
        assert!([r1, r2, r3, r4].into_iter().all(is_active));
        let mut reporter = mailbox.clone();
        reporter.report(Activity::Finalization(finalization(
            &fx.schemes,
            r1,
            View::zero(),
            chain[1].digest(),
        )));
        while mailbox.get_processed().await.map(|p| p.height()) != Some(Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(!is_active(r1));
        assert!([r2, r3, r4].into_iter().all(is_active));
        let before = resolver.fetches().len();
        mailbox.hint_notarized(
            Round::new(Epoch::zero(), View::new(4)),
            Sha256::hash(&[b"stale-round-hint"]),
        );
        let _stale_sub = mailbox.subscribe_by_commitment(
            Sha256::hash(&[b"stale-round-sub"]),
            CommitmentFallback::FetchByRound { round: r1 },
        );
        let _ = mailbox.get_processed().await;
        assert_eq!(resolver.fetches().len(), before);

        // Once the last block of epoch 0 is processed, epoch-0 requests issue no fetch and
        // epoch-1 requests do.
        let full_chain = build_chain(BLOCKS_PER_EPOCH.get());
        for h in 2..BLOCKS_PER_EPOCH.get() {
            let r = Round::new(Epoch::zero(), View::new(10 + h));
            assert!(mailbox.verified(r, full_chain[h as usize].clone()).await);
            reporter.report(Activity::Finalization(finalization(
                &fx.schemes,
                r,
                View::new(9 + h),
                full_chain[h as usize].digest(),
            )));
        }
        let boundary = Height::new(BLOCKS_PER_EPOCH.get() - 1);
        while mailbox.get_processed().await.map(|p| p.height()) != Some(boundary) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(![r2, r3, r4].into_iter().any(is_active));
        let before = resolver.fetches().len();
        let stale = Round::new(Epoch::zero(), View::new(999));
        mailbox.hint_notarized(stale, Sha256::hash(&[b"stale-epoch-hint"]));
        let _stale_epoch_sub = mailbox.subscribe_by_commitment(
            Sha256::hash(&[b"stale-epoch-sub"]),
            CommitmentFallback::FetchByRound { round: stale },
        );
        let _ = mailbox.get_processed().await;
        assert_eq!(resolver.fetches().len(), before);
        let next = Round::new(Epoch::new(1), View::new(1));
        let next_digest = Sha256::hash(&[b"epoch-1-hint"]);
        mailbox.hint_notarized(next, next_digest);
        wait_for(&context, &resolver, |r| r.fetches().len() > before).await;
        let last = resolver.fetches().pop().unwrap();
        assert_eq!(last.key, handler::Key::Block(next_digest));
        assert_eq!(
            last.subscriber,
            handler::Annotation::Notarization { round: next }
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// Without transferable notarizations, one delivery that answers a round-bound request and a
/// height-bound request of the same block stores the block, also in an epoch where the cache has
/// no write yet and the height-bound store declines. After a restart without a buffer and without
/// peers, the block is found.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_round_bound_block_with_a_height_bound_is_durable_in_a_new_epoch<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|context| async move {
        let genesis = genesis_block();
        let height = Height::new(BLOCKS_PER_EPOCH.get());
        let block = ready(make_raw_block(Sha256::hash(&[b"parent"]), height, 1));
        let commitment = block.digest();
        let notarized = Round::new(Epoch::new(1), View::new(1));
        let child = Round::new(Epoch::new(1), View::new(2));
        let prefix = "transfer-round-bound-new-epoch";

        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            EmptyProvider::<S>::new(),
            Start::Genesis(genesis.clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        mailbox.hint_notarized(notarized, commitment);
        let sub = mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height,
                round: Some(child),
            },
        );
        wait_for(&context, &resolver, |r| r.fetches().len() >= 2).await;
        let round_bound = handler::Annotation::Notarization { round: notarized };
        let height_bound = handler::Annotation::Untrusted {
            height,
            round: Some(child),
        };
        let fetches = resolver.fetches();
        for annotation in [&round_bound, &height_bound] {
            assert!(
                fetches.iter().any(
                    |f| f.key == handler::Key::Block(commitment) && f.subscriber == *annotation
                ),
                "missing fetch {annotation:?}: {fetches:?}"
            );
        }

        // The resolver answers both requests with one delivery.
        let (tx, rx) = oneshot::channel();
        resolver.enqueue(handler::Message::Deliver {
            delivery: Delivery {
                key: handler::Key::Block(commitment),
                subscribers: non_empty_vec![
                    (round_bound, tracing::Span::none()),
                    (height_bound, tracing::Span::none()),
                ],
            },
            value: block.encode(),
            response: tx,
        });
        assert_eq!(
            rx.await.expect("delivery outcome"),
            Outcome::Resolved(Resolution::Complete)
        );
        assert_eq!(sub.await.unwrap().digest(), commitment);
        let _ = mailbox.get_processed().await;
        handle.abort();
        let _ = handle.await;

        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("run2"),
            prefix,
            EmptyProvider::<S>::new(),
            Start::Genesis(genesis),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert_eq!(
            mailbox
                .get_block(Identifier::Digest(commitment))
                .await
                .map(|b| b.digest()),
            Some(commitment)
        );
        handle.abort();
        let _ = handle.await;
    });
}

/// A gap below a finalized block is repaired by walking parent commitments, block by block, and
/// by finalizations of the missing heights only if finalizations transfer. Blocks reach the
/// application in height order.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_gap_repair_by_parent_walk<S: TestScheme>(#[case] _scheme: PhantomData<S>) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(5);
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-gap-repair",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;

        // Report the finalization of block 5 while blocks 1 to 5 are missing.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let f5 = finalization(&fx.schemes, r5, View::new(4), chain[5].digest());
        mailbox.report(Activity::Finalization(f5.clone()));
        wait_for(&context, &resolver, |r| !r.fetches().is_empty()).await;
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );
        let outcome = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));

        // Walk back one block at a time.
        for h in (1usize..=4).rev() {
            let key = handler::Key::Block(chain[h].digest());
            wait_for(&context, &resolver, |r| has_fetch(r, &key)).await;
            let outcome = deliver_block(
                &resolver,
                chain[h].digest(),
                handler::Annotation::Finalized(handler::Finalized::ByHeight {
                    height: Height::new(h as u64),
                }),
                &chain[h],
            )
            .await;
            assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        }
        while app.blocks().len() < 6 {
            context.sleep(Duration::from_millis(5)).await;
        }
        for (h, block) in chain.iter().enumerate() {
            assert_eq!(
                app.blocks()[&Height::new(h as u64)].digest(),
                block.digest()
            );
        }
        assert_eq!(mailbox.get_finalization(Height::new(5)).await, Some(f5));
        for h in 1..=4u64 {
            assert_eq!(mailbox.get_finalization(Height::new(h)).await, None);
        }

        // Finalizations of the missing heights are requested only if they transfer, and never
        // a notarization.
        let finalized = resolver
            .fetches()
            .iter()
            .filter(|f| matches!(f.key, handler::Key::Finalized { .. }))
            .count();
        assert_eq!(finalized > 0, S::TRANSFER.finalizations());
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| !matches!(f.key, handler::Key::Notarized { .. }))
        );
        assert!(resolver.targeted_is_empty());

        handle.abort();
        let _ = handle.await;
    });
}

/// Without transferable finalizations, a configured floor and a floor set at runtime install
/// without verification, even when their receipts hold one signer and the provider has no
/// scheme.
#[test_traced("WARN")]
fn test_transfer_trusted_floor_installs_without_verification() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|context| async move {
        let chain = build_chain(10);
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let floor5 = receipt_finalization::<Nothing>(r5, View::new(4), chain[5].digest(), &[0]);
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-trusted-floor",
            EmptyProvider::<Mock<Nothing>>::new(),
            Start::Floor(floor5),
            app.clone(),
        )
        .await;
        wait_for(&context, &resolver, |r| !r.fetches().is_empty()).await;
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );
        assert_eq!(
            resolver.fetches()[0].subscriber,
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 })
        );
        let outcome = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(5)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks().len(), 1);
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(5)))
        );

        let r10 = Round::new(Epoch::zero(), View::new(10));
        mailbox.set_floor(receipt_finalization::<Nothing>(
            r10,
            View::new(9),
            chain[10].digest(),
            &[2],
        ));
        let key = handler::Key::Block(chain[10].digest());
        wait_for(&context, &resolver, |r| has_fetch(r, &key)).await;
        let outcome = deliver_block(
            &resolver,
            chain[10].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r10 }),
            &chain[10],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(10)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert!(
            resolver
                .fetches()
                .iter()
                .all(|f| matches!(f.key, handler::Key::Block(_)))
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// With transferable finalizations, a configured floor that verifies installs, and a
/// finalization fetched by height after a finalized hint is verified and stored.
#[rstest]
#[case::all(PhantomData::<All>)]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[test_traced("WARN")]
fn test_transfer_verified_floor_and_finalized_hint<S: TestScheme>(#[case] _scheme: PhantomData<S>) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(6);
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let r6 = Round::new(Epoch::zero(), View::new(6));
        let f5 = finalization(&fx.schemes, r5, View::new(4), chain[5].digest());
        let f6 = finalization(&fx.schemes, r6, View::new(5), chain[6].digest());
        let app = MockDeliveryApp::<B>::default();
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-verified-floor",
            provider,
            Start::Floor(f5.clone()),
            app.clone(),
        )
        .await;
        wait_for(&context, &resolver, |r| !r.fetches().is_empty()).await;
        assert_eq!(
            resolver.fetches()[0].key,
            handler::Key::Block(chain[5].digest())
        );
        let outcome = deliver_block(
            &resolver,
            chain[5].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r5 }),
            &chain[5],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(5)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(5)).await, Some(f5));

        mailbox.hint_finalized(Height::new(6), NonEmptyVec::new(fx.participants[1].clone()));
        while resolver.targeted_is_empty() {
            context.sleep(Duration::from_millis(5)).await;
        }
        let targeted = resolver.targeted();
        assert_eq!(
            targeted[0].0.key,
            handler::Key::Finalized {
                height: Height::new(6)
            }
        );
        assert_eq!(targeted[0].1, NonEmptyVec::new(fx.participants[1].clone()));
        let outcome = deliver(
            &resolver,
            handler::Key::Finalized {
                height: Height::new(6),
            },
            handler::Annotation::Finalized(handler::Finalized::ByHeight {
                height: Height::new(6),
            }),
            (f6.clone(), chain[6].clone()).encode(),
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&Height::new(6)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(Height::new(6)).await, Some(f6));

        handle.abort();
        let _ = handle.await;
    });
}

/// With transferable finalizations, a configured floor or a floor set at runtime whose
/// certificate does not verify stops Marshal.
#[rstest]
#[case::all_start(PhantomData::<All>, true)]
#[case::all_set(PhantomData::<All>, false)]
#[case::finalizations_start(PhantomData::<Mock<Finalizations>>, true)]
#[case::finalizations_set(PhantomData::<Mock<Finalizations>>, false)]
#[should_panic(expected = "floor finalization must verify")]
#[test_traced("WARN")]
fn test_transfer_unverifiable_floor_is_refused<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
    #[case] at_start: bool,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(3);
        let floor = unverifiable_finalization(
            &fx.schemes,
            Round::new(Epoch::zero(), View::new(2)),
            View::new(1),
            chain[2].digest(),
        );
        let start = if at_start {
            Start::Floor(floor.clone())
        } else {
            Start::Genesis(chain[0].clone())
        };
        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-unverifiable-floor",
            provider,
            start,
            MockDeliveryApp::<B>::default(),
        )
        .await;
        if !at_start {
            mailbox.set_floor(floor);
        }
        let _ = handle.await;
    });
}

/// With transferable finalizations, a finalization delivered by height is verified: one whose
/// certificate is of another kind or over another proposal is invalid, and a valid one is stored.
#[rstest]
#[case::all(PhantomData::<All>)]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[test_traced("WARN")]
fn test_transfer_finalizations_by_height_are_verified<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let chain = build_chain(2);
        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-finalized-by-height",
            provider,
            Start::Genesis(chain[0].clone()),
            app.clone(),
        )
        .await;
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let r2 = Round::new(Epoch::zero(), View::new(2));
        assert!(mailbox.verified(r1, chain[1].clone()).await);
        mailbox.report(Activity::Finalization(finalization(
            &fx.schemes,
            r1,
            View::zero(),
            chain[1].digest(),
        )));
        while !app.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }

        let f2 = finalization(&fx.schemes, r2, View::new(1), chain[2].digest());
        let mut other_proposal = f2.clone();
        other_proposal.proposal = Proposal::new(r2, View::zero(), chain[2].digest());
        let height = Height::new(2);
        let annotation = handler::Annotation::Finalized(handler::Finalized::ByHeight { height });
        for invalid in [
            unverifiable_finalization(&fx.schemes, r2, View::new(1), chain[2].digest()),
            other_proposal,
        ] {
            let outcome = deliver(
                &resolver,
                handler::Key::Finalized { height },
                annotation,
                (invalid, chain[2].clone()).encode(),
            )
            .await;
            assert_eq!(outcome, Outcome::Invalid);
        }
        let outcome = deliver(
            &resolver,
            handler::Key::Finalized { height },
            annotation,
            (f2.clone(), chain[2].clone()).encode(),
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app.blocks().contains_key(&height) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mailbox.get_finalization(height).await, Some(f2));

        handle.abort();
        let _ = handle.await;
    });
}

/// Standard wrapper under test, over the scheme `Scheme`.
trait Wrapper: CertifiableAutomaton<Context = Ctx, Digest = D> {
    type Scheme: TestScheme;

    fn wrap(context: deterministic::Context, mailbox: Mailbox<Self::Scheme, Standard<B>>) -> Self;
}

type InlineOf<S> = Inline<deterministic::Context, S, MockVerifyingApp<B, S>, B, FixedEpocher>;
type DeferredOf<S> = Deferred<deterministic::Context, S, MockVerifyingApp<B, S>, B, FixedEpocher>;

impl<S: TestScheme> Wrapper for InlineOf<S> {
    type Scheme = S;

    fn wrap(context: deterministic::Context, mailbox: Mailbox<S, Standard<B>>) -> Self {
        Self::new(
            context,
            MockVerifyingApp::new(),
            mailbox,
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        )
    }
}

impl<S: TestScheme> Wrapper for DeferredOf<S> {
    type Scheme = S;

    fn wrap(context: deterministic::Context, mailbox: Mailbox<S, Standard<B>>) -> Self {
        Self::new(
            context,
            MockVerifyingApp::new(),
            mailbox,
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        )
    }
}

/// Two blocks of one round are notarized. Certifying one keeps the certification gate of the
/// other only if notarizations do not transfer: with Marshal stopped, the verified block then
/// still certifies from its gate.
#[rstest]
#[case::inline_all(PhantomData::<InlineOf<All>>)]
#[case::inline_finalizations(PhantomData::<InlineOf<Mock<Finalizations>>>)]
#[case::inline_nothing(PhantomData::<InlineOf<Mock<Nothing>>>)]
#[case::deferred_all(PhantomData::<DeferredOf<All>>)]
#[case::deferred_finalizations(PhantomData::<DeferredOf<Mock<Finalizations>>>)]
#[case::deferred_nothing(PhantomData::<DeferredOf<Mock<Nothing>>>)]
#[test_traced("WARN")]
fn test_transfer_sibling_certification_gates<W: Wrapper>(#[case] _wrapper: PhantomData<W>) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = W::Scheme::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = Ctx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            201,
        ));
        let (mut mailbox, _resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-sibling-gates",
            provider,
            Start::Genesis(genesis),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(
            mailbox
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        let mut wrapper = W::wrap(context.child("wrapper"), mailbox.clone());

        // Verify block A, then report notarizations of both blocks.
        let verify_a = wrapper.verify(ctx.clone(), block_a.digest()).await;
        assert!(mailbox.verified(round, block_a.clone()).await);
        assert!(verify_a.await.expect("verify A completes"));
        context.sleep(Duration::from_millis(50)).await;
        for block in [&block_a, &block_b] {
            mailbox.report(Activity::Notarization(notarization(
                &fx.schemes,
                round,
                View::new(1),
                block.digest(),
            )));
        }

        // Certify block B, then stop Marshal so block A can only certify from its gate.
        let _cert_b = wrapper.certify(round, block_b.digest()).await;
        handle.abort();
        let _ = handle.await;
        let cert_a = wrapper.certify(round, block_a.digest()).await.await;
        if W::Scheme::TRANSFER.notarizations() {
            assert_ne!(cert_a, Ok(true), "the gate of block A must be dropped");
        } else {
            assert_eq!(cert_a, Ok(true), "block A must certify from its gate");
        }
    });
}

/// Without transferable notarizations, two blocks certified in one round persist across a
/// restart, and finalizing a child of the second walks back to it without a fetch.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_two_certified_blocks_in_one_round_are_durable<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.verifier.clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round2 = Round::new(Epoch::zero(), View::new(2));
        let round3 = Round::new(Epoch::zero(), View::new(3));
        let ctx2 = Ctx {
            round: round2,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx2.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(ctx2, parent.digest(), Height::new(2), 201));
        let child_of_b = ready(B::new::<Sha256>(
            Ctx {
                round: round3,
                leader: fx.participants[2].clone(),
                parent: (View::new(2), block_b.digest()),
            },
            block_b.digest(),
            Height::new(3),
            300,
        ));
        let prefix = "transfer-two-certified";

        // Neither block is verified first, so both certifications write the notarized cache of
        // one round.
        let (mailbox, _resolver, handle) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(genesis.clone()),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(mailbox.certified(round2, block_a.clone()).await);
        assert!(mailbox.certified(round2, block_b.clone()).await);
        handle.abort();
        let _ = handle.await;

        let app = MockDeliveryApp::<B>::default();
        let (mut mailbox, resolver, handle) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(genesis),
            app.clone(),
        )
        .await;
        for block in [&block_a, &block_b] {
            assert_eq!(
                mailbox
                    .get_block(Identifier::Digest(block.digest()))
                    .await
                    .map(|b| b.digest()),
                Some(block.digest()),
            );
        }
        assert!(
            mailbox
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        assert!(mailbox.verified(round3, child_of_b.clone()).await);
        mailbox.report(Activity::Finalization(finalization(
            &fx.schemes,
            round3,
            View::new(2),
            child_of_b.digest(),
        )));
        while !app.blocks().contains_key(&Height::new(3)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app.blocks()[&Height::new(1)].digest(), parent.digest());
        assert_eq!(app.blocks()[&Height::new(2)].digest(), block_b.digest());
        assert_eq!(app.blocks()[&Height::new(3)].digest(), child_of_b.digest());
        assert!(resolver.fetches().is_empty());

        handle.abort();
        let _ = handle.await;
    });
}

/// Without transferable notarizations, the coding wrapper keeps the verification gate of a block
/// when another block of its round is certified first.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_coding_sibling_verification_gate<S>(#[case] _scheme: PhantomData<S>)
where
    S: TestScheme + SimplexScheme<Commitment<CodingB, ReedSolomon<Sha256>, Sha256>>,
{
    type CodingVariant = Coding<CodingB, ReedSolomon<Sha256>, Sha256, K>;
    type TestCodedBlock = CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>;
    type TestCommitment = Commitment<CodingB, ReedSolomon<Sha256>, Sha256>;

    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            fx.participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = fx.participants[0].clone();
        let control = oracle.control(me.clone());
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let coding_config = coding_config_for_participants(NUM_VALIDATORS as u16);

        let genesis = make_coding_block(
            CodingCtx {
                round: Round::zero(),
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            },
            Sha256::hash(&[b""]),
            Height::zero(),
            0,
        );
        let coded_genesis: TestCodedBlock = encode_block(genesis.clone(), coding_config);

        let finalizations =
            immutable::Archive::<deterministic::Context, D, Finalization<S, TestCommitment>>::init(
                context.child("coding_finalizations"),
                immutable::Config {
                    metadata_partition: "transfer-coding-fin-meta".into(),
                    freezer_table_partition: "transfer-coding-fin-table".into(),
                    freezer_table_initial_size: 64,
                    freezer_table_resize_frequency: 10,
                    freezer_table_resize_chunk_size: 10,
                    freezer_key_partition: "transfer-coding-fin-key".into(),
                    freezer_key_page_cache: page_cache.clone(),
                    freezer_value_partition: "transfer-coding-fin-val".into(),
                    freezer_value_target_size: 1024,
                    freezer_value_compression: None,
                    ordinal_partition: "transfer-coding-fin-ord".into(),
                    items_per_section: NZU64!(10),
                    codec_config: S::certificate_codec_config_unbounded(),
                    replay_buffer: NZUsize!(1024),
                    freezer_key_write_buffer: NZUsize!(1024),
                    freezer_value_write_buffer: NZUsize!(1024),
                    ordinal_write_buffer: NZUsize!(1024),
                },
            )
            .await
            .expect("init coding finalizations archive");

        let blocks = immutable::Archive::<
            deterministic::Context,
            D,
            StoredCodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
        >::init(
            context.child("coding_blocks"),
            immutable::Config {
                metadata_partition: "transfer-coding-blk-meta".into(),
                freezer_table_partition: "transfer-coding-blk-table".into(),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: 10,
                freezer_table_resize_chunk_size: 10,
                freezer_key_partition: "transfer-coding-blk-key".into(),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: "transfer-coding-blk-val".into(),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: "transfer-coding-blk-ord".into(),
                items_per_section: NZU64!(10),
                codec_config: (),
                replay_buffer: NZUsize!(1024),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("init coding blocks archive");

        let marshal_cfg = Config {
            provider: provider.clone(),
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Arc::new(coded_genesis)),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(10),
            block_codec_config: (),
            partition_prefix: "transfer-coding".into(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache,
            strategy: Sequential,
        };
        let (actor, mailbox, _) = Actor::<_, CodingVariant, _, _, _, _, _, _>::init(
            context.child("coding_actor"),
            finalizations,
            blocks,
            marshal_cfg,
        )
        .await;

        let (shard_engine, shard_mailbox) = shards::Engine::new(
            context.child("shards"),
            shards::Config {
                scheme_provider: provider.clone(),
                blocker: oracle.control(me.clone()),
                block_codec_config: (),
                strategy: Sequential,
                mailbox_size: NZUsize!(10),
                peer_buffer_size: NZUsize!(64),
                records: RECORDS,
                peer_provider: oracle.manager(),
            },
        );
        let shard_net = control.register(2, TEST_QUOTA).await.unwrap();
        let shard_handle = shard_engine.start(shard_net);

        let (resolver_rx, resolver) =
            RecordingResolver::<TestCommitment>::holding(context.child("coding_resolver"));
        let actor_handle = actor.start(
            MockDeliveryApp::<CodingB>::default(),
            shard_mailbox.clone(),
            (resolver_rx, resolver.clone()),
        );

        // Seed parent at view 1 and block A at view 2.
        let parent_round = Round::new(Epoch::zero(), View::new(1));
        let parent = make_coding_block(
            CodingCtx {
                round: parent_round,
                leader: default_leader(),
                parent: (View::zero(), genesis_commitment()),
            },
            genesis.digest(),
            Height::new(1),
            100,
        );
        let coded_parent: TestCodedBlock = encode_block(parent.clone(), coding_config);
        let parent_commitment = coded_parent.commitment();
        assert!(mailbox.verified(parent_round, coded_parent).await);

        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = CodingCtx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent_commitment),
        };
        let block_a = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 200);
        let block_b = make_coding_block(ctx.clone(), parent.digest(), Height::new(2), 201);
        let coded_a: TestCodedBlock = encode_block(block_a, coding_config);
        let coded_b: TestCodedBlock = encode_block(block_b, coding_config);
        let (a_commitment, b_commitment) = (coded_a.commitment(), coded_b.commitment());
        assert_ne!(a_commitment, b_commitment);
        assert!(mailbox.verified(round, coded_a).await);

        let (gated_app, started_rx, release_tx) = GatedVerifyingApp::<CodingB, S>::new();
        let mut marshaled = Marshaled::new(
            context.child("marshaled"),
            MarshaledConfig {
                application: gated_app,
                marshal: mailbox,
                shards: shard_mailbox,
                scheme_provider: provider,
                epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                strategy: Sequential,
            },
        );

        // Start deferred verification of A (pauses inside GatedVerifyingApp::verify).
        // Keep verify_a alive without awaiting shard validity, which waits for assigned shards.
        let _verify_a = marshaled.verify(ctx, a_commitment).await;
        started_rx.await.expect("app.verify for A started");

        // Certify sibling B in the same round while A is still verifying.
        let _cert_b = marshaled.certify(round, b_commitment).await;
        while !resolver
            .fetches()
            .iter()
            .any(|f| f.key == handler::Key::Block(b_commitment))
        {
            context.sleep(Duration::from_millis(5)).await;
        }

        // Release A's verification and certify A. If certify(B) had dropped A's gate, certify(A)
        // would re-enter GatedVerifyingApp::verify and panic on the missing release receiver.
        let _ = release_tx.send(());
        let cert_a = marshaled.certify(round, a_commitment).await;
        assert!(
            cert_a
                .await
                .expect("coding certify A resolves from preserved gate")
        );

        actor_handle.abort();
        let _ = actor_handle.await;
        shard_handle.abort();
        let _ = shard_handle.await;
    });
}

/// Without transferable notarizations, the Deferred wrapper keeps the gate of a block whose
/// verification is still running when another block of its round is certified. Certifying the
/// first block then resolves from its gate and does not verify it again.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_deferred_keeps_in_flight_sibling_gate<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let genesis = genesis_block();
        let parent = ready(make_raw_block(genesis.digest(), Height::new(1), 100));
        let round = Round::new(Epoch::zero(), View::new(2));
        let ctx = Ctx {
            round,
            leader: fx.participants[1].clone(),
            parent: (View::new(1), parent.digest()),
        };
        let block_a = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            200,
        ));
        let block_b = ready(B::new::<Sha256>(
            ctx.clone(),
            parent.digest(),
            Height::new(2),
            201,
        ));
        let (mailbox, resolver, handle) = start_recording_actor(
            context.child("actor"),
            "transfer-deferred-in-flight",
            provider,
            Start::Genesis(genesis),
            MockDeliveryApp::<B>::default(),
        )
        .await;
        assert!(
            mailbox
                .verified(Round::new(Epoch::zero(), View::new(1)), parent.clone())
                .await
        );
        assert!(mailbox.verified(round, block_a.clone()).await);

        // The gated application pauses inside the verification of block A. A second
        // verification panics, because the release receiver is gone.
        let (gated_app, started_rx, release_tx) = GatedVerifyingApp::<B, S>::new();
        let mut deferred = Deferred::new(
            context.child("deferred"),
            gated_app,
            mailbox.clone(),
            FixedEpocher::new(BLOCKS_PER_EPOCH),
        );
        let verify_a = deferred.verify(ctx, block_a.digest()).await;
        assert!(verify_a.await.expect("optimistic verify A returns true"));
        started_rx.await.expect("app.verify for A started");

        // Certify block B while the verification of block A still runs.
        let _cert_b = deferred.certify(round, block_b.digest()).await;
        let key = handler::Key::Block(block_b.digest());
        wait_for(&context, &resolver, |r| has_fetch(r, &key)).await;

        // Release the verification of block A. Its gate is still there.
        let _ = release_tx.send(());
        let cert_a = deferred.certify(round, block_a.digest()).await;
        assert!(
            cert_a
                .await
                .expect("certify A resolves from preserved gate")
        );

        handle.abort();
        let _ = handle.await;
    });
}

/// Without transferable finalizations, a restart between a local finalization report and the
/// write of its block leaves the finalization stored without the block. When consensus repeats
/// the report after the restart, Marshal requests the block again and delivers it.
#[test_traced("WARN")]
fn test_transfer_restart_between_finalization_and_block_write() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = Mock::<Nothing>::fixture(&mut context, NUM_VALIDATORS);
        let provider = ConstantProvider::new(fx.schemes[0].clone());
        let chain = build_chain(2);
        let prefix = "transfer-restart-before-write";

        // Run 1: report the finalization of block 1 while the block is missing, wait for the
        // Key::Block fetch, and stop before the block arrives.
        let app1 = MockDeliveryApp::<B>::default();
        let (mut mailbox1, resolver1, handle1) = start_recording_actor(
            context.child("run1"),
            prefix,
            provider.clone(),
            Start::Genesis(chain[0].clone()),
            app1.clone(),
        )
        .await;
        let r1 = Round::new(Epoch::zero(), View::new(1));
        let f1 = receipt_finalization::<Nothing>(r1, View::zero(), chain[1].digest(), &[0, 1]);
        mailbox1.report(Activity::Finalization(f1.clone()));
        wait_for(&context, &resolver1, |r| !r.fetches().is_empty()).await;
        assert_eq!(
            resolver1.fetches()[0].key,
            handler::Key::Block(chain[1].digest())
        );
        assert!(!app1.blocks().contains_key(&Height::new(1)));
        handle1.abort();
        let _ = handle1.await;

        // Run 2: startup alone does not fetch the missing block.
        let app2 = MockDeliveryApp::<B>::default();
        let (mut mailbox2, resolver2, handle2) = start_recording_actor(
            context.child("run2"),
            prefix,
            provider,
            Start::Genesis(chain[0].clone()),
            app2.clone(),
        )
        .await;
        context.sleep(Duration::from_millis(20)).await;
        assert!(!app2.blocks().contains_key(&Height::new(1)));
        assert!(resolver2.fetches().is_empty());

        // The repeated report requests the block again, and the block is delivered.
        mailbox2.report(Activity::Finalization(f1.clone()));
        wait_for(&context, &resolver2, |r| !r.fetches().is_empty()).await;
        assert_eq!(
            resolver2.fetches()[0].key,
            handler::Key::Block(chain[1].digest())
        );
        assert_eq!(
            resolver2.fetches()[0].subscriber,
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r1 })
        );
        let outcome = deliver_block(
            &resolver2,
            chain[1].digest(),
            handler::Annotation::Finalized(handler::Finalized::ByRound { round: r1 }),
            &chain[1],
        )
        .await;
        assert_eq!(outcome, Outcome::Resolved(Resolution::Complete));
        while !app2.blocks().contains_key(&Height::new(1)) {
            context.sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(app2.blocks()[&Height::new(1)].digest(), chain[1].digest());
        assert_eq!(mailbox2.get_finalization(Height::new(1)).await, Some(f1));

        handle2.abort();
        let _ = handle2.await;
    });
}

/// Resolver consumer that rejects every delivery.
#[derive(Clone)]
struct NoopBlockConsumer;

impl Consumer for NoopBlockConsumer {
    type Key = handler::Key<D>;
    type Value = Bytes;
    type Subscriber = handler::Annotation;
    type Outcome = bool;

    fn deliver(
        &mut self,
        _delivery: Delivery<Self::Key, Self::Subscriber>,
        _value: Self::Value,
    ) -> oneshot::Receiver<bool> {
        let (sender, receiver) = oneshot::channel();
        sender.send_lossy(false);
        receiver
    }
}

/// Resolver producer that answers one key with fixed bytes.
#[derive(Clone)]
struct StaticBlockProducer {
    key: handler::Key<D>,
    value: Bytes,
}

impl commonware_resolver::p2p::Producer for StaticBlockProducer {
    type Key = handler::Key<D>;

    fn produce(&mut self, key: Self::Key) -> oneshot::Receiver<Bytes> {
        let (sender, receiver) = oneshot::channel();
        if key == self.key {
            sender.send_lossy(self.value.clone());
        }
        receiver
    }
}

/// Without transferable notarizations, a peer that answers a round-bound `Key::Block` request
/// with another block is blocked, and the request completes at an honest peer.
#[rstest]
#[case::finalizations(PhantomData::<Mock<Finalizations>>)]
#[case::nothing(PhantomData::<Mock<Nothing>>)]
#[test_traced("WARN")]
fn test_transfer_wrong_block_peer_is_blocked_and_retry_succeeds<S: TestScheme>(
    #[case] _scheme: PhantomData<S>,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let fx = S::fixture(&mut context, 3);
        let victim = fx.participants[0].clone();
        let malicious = fx.participants[1].clone();
        let honest = fx.participants[2].clone();

        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(2),
            vec![victim.clone(), malicious.clone()],
            1024 * 1024,
        )
        .await;
        oracle
            .add_link(victim.clone(), malicious.clone(), LINK)
            .await
            .unwrap();
        oracle
            .add_link(malicious.clone(), victim.clone(), LINK)
            .await
            .unwrap();

        let chain = build_chain(2);
        let wrong_block = ready(make_raw_block(chain[0].digest(), Height::new(1), 999));
        assert_ne!(wrong_block.digest(), chain[1].digest());

        // Start the victim and the honest marshal over real p2p resolvers.
        let start_p2p_marshal =
            |subctx: deterministic::Context,
             pk: K,
             scheme: S,
             prefix: String,
             oracle: &mut Oracle<K, deterministic::Context>| {
                let genesis = chain[0].clone();
                let control = oracle.control(pk.clone());
                let manager = oracle.manager();
                async move {
                    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
                    let (finalizations, blocks) =
                        init_archives::<S>(&subctx, &prefix, &page_cache).await;
                    let config = Config {
                        provider: ConstantProvider::new(scheme),
                        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
                        start: Start::Genesis(genesis),
                        mailbox_size: NZUsize!(100),
                        view_retention: ViewDelta::new(10),
                        max_repair: NZUsize!(10),
                        max_pending_acks: NZUsize!(10),
                        block_codec_config: (),
                        partition_prefix: prefix,
                        prunable_items_per_section: NZU64!(10),
                        replay_buffer: NZUsize!(1024),
                        key_write_buffer: NZUsize!(1024),
                        value_write_buffer: NZUsize!(1024),
                        page_cache,
                        strategy: Sequential,
                    };
                    let backfill = control.register(1, TEST_QUOTA).await.unwrap();
                    let resolver = marshal_resolver::init(
                        subctx.child("resolver"),
                        marshal_resolver::Config {
                            public_key: pk,
                            peer_provider: manager,
                            blocker: control,
                            mailbox_size: config.mailbox_size,
                            fetch_timeout: NZDuration!(Duration::from_secs(2)),
                            fetch_retry_delay: Duration::from_millis(100),
                            priority_requests: false,
                            priority_responses: false,
                        },
                        backfill,
                    );
                    let (actor, mailbox, _) =
                        Actor::init(subctx.child("actor"), finalizations, blocks, config).await;
                    let handle = actor.start_unbuffered(MockDeliveryApp::<B>::default(), resolver);
                    (mailbox, handle)
                }
            };
        let (victim_mailbox, victim_handle): (Mailbox<S, Standard<B>>, _) = start_p2p_marshal(
            context.child("victim"),
            victim.clone(),
            fx.schemes[0].clone(),
            "wrong-block-victim".into(),
            &mut oracle,
        )
        .await;
        let (honest_mailbox, honest_handle): (Mailbox<S, Standard<B>>, _) = start_p2p_marshal(
            context.child("honest"),
            honest.clone(),
            fx.schemes[2].clone(),
            "wrong-block-honest".into(),
            &mut oracle,
        )
        .await;
        let r1 = Round::new(Epoch::zero(), View::new(1));
        assert!(honest_mailbox.verified(r1, chain[1].clone()).await);

        // A faulty resolver peer answers Key::Block of block 1 with another block.
        let mal_backfill = oracle
            .control(malicious.clone())
            .register(1, TEST_QUOTA)
            .await
            .unwrap();
        let (mal_engine, _mal_mailbox) = commonware_resolver::p2p::Engine::new(
            context.child("malicious_resolver"),
            commonware_resolver::p2p::Config {
                peer_provider: oracle.manager(),
                blocker: oracle.control(malicious.clone()),
                consumer: NoopBlockConsumer,
                producer: StaticBlockProducer {
                    key: handler::Key::Block(chain[1].digest()),
                    value: wrong_block.encode(),
                },
                mailbox_size: NZUsize!(100),
                me: Some(malicious.clone()),
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
        );
        let mal_handle = mal_engine.start(mal_backfill);

        // The victim requests block 1 by round. Only the faulty peer is reachable.
        let sub = victim_mailbox.subscribe_by_commitment(
            chain[1].digest(),
            CommitmentFallback::FetchByRound { round: r1 },
        );
        let start = context.current();
        loop {
            let blocked = oracle.blocked().await.unwrap();
            if blocked
                .iter()
                .any(|(blocker, peer)| blocker == &victim && peer == &malicious)
            {
                break;
            }
            assert!(
                context.current().duration_since(start).unwrap_or_default()
                    <= Duration::from_secs(5),
                "a peer serving the wrong block must be blocked"
            );
            context.sleep(Duration::from_millis(10)).await;
        }

        // Bring the honest peer online. The request completes there.
        oracle
            .add_link(victim.clone(), honest.clone(), LINK)
            .await
            .unwrap();
        oracle
            .add_link(honest.clone(), victim.clone(), LINK)
            .await
            .unwrap();
        let mut manager = oracle.manager();
        manager.track(1, Set::from_iter_dedup([honest.clone()]));
        select! {
            result = sub => {
                let block: Digested<B> = result.expect("block subscription resolved");
                assert_eq!(block.digest(), chain[1].digest());
            },
            _ = context.sleep(Duration::from_secs(10)) => {
                panic!("fetch did not complete at the honest peer");
            },
        }
        assert_eq!(
            victim_mailbox
                .get_block(Identifier::Digest(chain[1].digest()))
                .await
                .map(|b| b.digest()),
            Some(chain[1].digest()),
        );
        let blocked = oracle.blocked().await.unwrap();
        assert!(
            !blocked.iter().any(|(_, peer)| peer == &honest),
            "the honest peer must not be blocked"
        );

        victim_handle.abort();
        let _ = victim_handle.await;
        honest_handle.abort();
        let _ = honest_handle.await;
        mal_handle.abort();
        let _ = mal_handle.await;
    });
}

//! Test harness for marshal variants.
//!
//! This module provides a trait-based abstraction that allows writing tests once
//! and running them against both the standard and coding marshal variants.

use crate::{
    BoundedBlock, CertifiableBlock, Heightable, Reporter,
    simplex::{
        marshal::{
            Identifier, Update,
            ancestry::BlockProvider,
            coding::{
                Coding, shards,
                types::{CodedBlock, coding_config_for_participants, hash_context},
            },
            config::{Config, Start},
            core::{
                Actor, Buffer, CheckPayload, CommitmentFallback, Cutoff, DigestFallback, Floor,
                Mailbox, Message, Processed, Variant, cache,
            },
            mocks::{
                application::{Application, ApplicationReporter},
                block::{Block, encode_block, ready},
                resolver::{FetchRecord, RecordingResolver},
                store::{DescendingRanges, Held, Op, PacedStore, Recording, WithheldSync},
            },
            resolver::{handler, p2p as resolver},
            standard::Standard,
            store::{Blocks, Certificates},
        },
        scheme::{
            CertificateVerifier, Scheme, bls12381_threshold::vrf as bls12381_threshold_vrf,
            ed25519 as ed25519_scheme,
        },
        types::{
            Activity, CertificateActivity, Context, Finalization, Finalize, Notarization, Notarize,
            Proposal,
        },
    },
    types::{Epoch, Epocher, FixedEpocher, Height, Round, View, ViewDelta, coding::Commitment},
};
use bytes::{BufMut, Bytes};
use commonware_actor::mailbox;
use commonware_broadcast::buffered;
use commonware_codec::{Buf, Encode, EncodeSize, Error as CodecError, Read, Write, varint::UInt};
use commonware_coding::ReedSolomon;
use commonware_cryptography::{
    Committable, Digest as DigestTrait, Digested, Digestible, Hasher, Signer,
    bls12381::primitives::variant::MinPk,
    certificate::{
        ConstantProvider, Provider, Roster, ScopeCfg, Scoped, Verifier, indexed, mocks::Fixture,
    },
    ed25519::{PrivateKey, PublicKey},
    sha256::{Digest as Sha256Digest, Sha256},
};
use commonware_macros::select;
use commonware_p2p::{
    Recipients,
    simulated::{self, Link, Network, Oracle},
};
use commonware_parallel::Sequential;
use commonware_resolver::{Delivery, Outcome, Resolution};
use commonware_runtime::{
    Clock, Handle, Metrics, Quota, Runner, Spawner, Storage, Supervisor as _,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{
        DeferredRemoveContext, DelayedSyncContext, PendingSyncs, drive_pending_syncs,
        next_pending_sync,
    },
    telemetry::metrics::{
        MetricsExt as _, has_metric_value,
        histogram::{Buckets, Timed},
    },
};
use commonware_storage::{
    archive::{Identifier as ArchiveID, immutable, prunable},
    metadata::{self, Metadata},
    translator::EightCap,
};
use commonware_utils::{
    NZDuration, NZU8, NZU16, NZU32, NZU64, NZUsize, TestRng,
    channel::{fallible::OneshotExt as _, mpsc, oneshot},
    non_empty, probability,
    sequence::U64,
    sync::Mutex,
    test_rng,
    vec::NonEmptyVec,
};
use futures::{FutureExt as _, StreamExt};
use rand::{
    RngExt as _,
    seq::{IteratorRandom, SliceRandom},
};
use rand_core::CryptoRng;
use std::{
    collections::BTreeMap,
    future::Future,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    panic::AssertUnwindSafe,
    pin::pin,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tracing::info;

// Common type aliases
pub type D = Sha256Digest;
pub type K = PublicKey;
pub type Ctx = Context<D, K>;
pub type B = Block<D, Ctx>;
pub type V = MinPk;
pub type S = bls12381_threshold_vrf::Scheme<K, V>;
pub type P = ConstantProvider<S, Epoch>;

// Coding variant type aliases (uses Commitment in context)
type TestCommitment = Commitment<CodingB, ReedSolomon<Sha256>, Sha256>;
pub type CodingCtx = Context<TestCommitment, K>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodingB(Block<D, CodingCtx>);

impl CodingB {
    pub fn new<H: Hasher<Digest = D>>(
        context: CodingCtx,
        parent: D,
        height: Height,
        timestamp: u64,
    ) -> Self {
        Self(Block::new::<H>(context, parent, height, timestamp))
    }
}

impl Write for CodingB {
    fn write(&self, writer: &mut impl BufMut) {
        self.0.write(writer);
    }
}

impl Read for CodingB {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Block::read_cfg(reader, cfg).map(Self)
    }
}

impl EncodeSize for CodingB {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl Digestible for CodingB {
    type Digest = D;

    fn digest(&self) -> Self::Digest {
        self.0.digest()
    }
}

impl Heightable for CodingB {
    fn height(&self) -> Height {
        self.0.height()
    }
}

impl crate::Block for CodingB {
    fn parent(&self) -> Self::Digest {
        self.0.parent()
    }
}

impl CertifiableBlock for CodingB {
    type Context = CodingCtx;

    fn context(&self) -> Self::Context {
        self.0.context()
    }
}

impl BoundedBlock for CodingB {
    fn max_encode_size(cfg: &Self::Cfg) -> usize {
        Block::<D, CodingCtx>::max_encode_size(cfg)
    }
}

// Common test constants
pub const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
pub const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
pub const NAMESPACE: &[u8] = b"test";
pub const NUM_VALIDATORS: u32 = 4;
pub const QUORUM: u32 = 3;
pub const NUM_BLOCKS: u64 = 160;
pub const BLOCKS_PER_EPOCH: NonZeroU64 = NZU64!(20);
pub const RECORDS: NonZeroUsize = NZUsize!(16);
pub const LINK: Link = Link {
    latency: Duration::from_millis(100),
    jitter: Duration::from_millis(1),
    success_rate: probability!(1.0),
};
pub const UNRELIABLE_LINK: Link = Link {
    latency: Duration::from_millis(200),
    jitter: Duration::from_millis(50),
    success_rate: probability!(0.7),
};
pub const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

/// A provider that always returns `None`, modeling an application that
/// has pruned all epoch state.
#[derive(Clone)]
pub struct EmptyProvider;

impl Provider for EmptyProvider {
    type Scope = Epoch;
    type Verifier = S;

    fn scoped(&self, _scope: Epoch) -> Option<Scoped<S>> {
        None
    }

    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Verifier as Verifier>::Certificate as Read>::Cfg {
        S::certificate_codec_config_unbounded()
    }
}

/// Default leader key for tests.
pub fn default_leader() -> K {
    PrivateKey::from_seed(0).public_key()
}

/// The receiving end of a marshal mailbox, held by a test in place of the actor.
pub(crate) type HeldMarshal<V> = mailbox::Receiver<Message<S, V, K>>;

/// Returns a marshal mailbox that no actor serves and the receiver that holds its messages.
///
/// The reader task is absent, so even height lookups reach the held actor mailbox.
pub(crate) fn held_marshal<V: Variant>(
    context: deterministic::Context,
) -> (Mailbox<S, V>, HeldMarshal<V>) {
    let (sender, receiver) = mailbox::new(context.child("actor"), NZUsize!(16));
    let (reader, _) = mailbox::new(context.child("reader"), NZUsize!(1));
    let mailbox = Mailbox::new(sender, reader, NZUsize!(1));
    (mailbox, receiver)
}

/// Receives the next message, which must hand a proposal to marshal at its lock-in broadcast,
/// and returns the proposal's round and block.
pub(crate) async fn take_proposed<V: Variant>(held: &mut HeldMarshal<V>) -> (Round, V::Block) {
    match held.recv().await {
        Some(Message::Proposed { round, block, .. }) => (round, block),
        Some(message) => panic!("expected a proposed block, received {}", message.name()),
        None => panic!("marshal mailbox closed"),
    }
}

/// Receives the next message, which must request `parent` by its commitment with a fetch by
/// `round`, and answers it with `parent`.
pub(crate) async fn answer_parent_request<V: Variant>(
    held: &mut HeldMarshal<V>,
    round: Round,
    parent: &V::Block,
) {
    match held.recv().await {
        Some(Message::SubscribeByCommitment {
            commitment,
            fallback,
            response,
            ..
        }) => {
            assert_eq!(commitment, V::commitment(parent));
            assert_eq!(fallback, CommitmentFallback::FetchByRound { round });
            response.send_lossy(parent.clone());
        }
        Some(message) => panic!("expected a parent request, received {}", message.name()),
        None => panic!("marshal mailbox closed"),
    }
}

/// Awaits a proposal's digest, which must arrive while marshal answers no request.
pub async fn proposed_without_marshal<D>(
    context: &deterministic::Context,
    digest: oneshot::Receiver<D>,
) -> D {
    select! {
        digest = digest => digest.expect("the proposal must build"),
        _ = context.sleep(Duration::from_secs(1)) => {
            panic!("the proposal waited on marshal");
        },
    }
}

/// Why a wrapper does not hold a block this node built.
#[derive(Clone, Copy, Debug)]
pub enum Unheld {
    /// A restart replaced the wrapper that built the block.
    Restarted,
    /// Consensus finalized the block's round.
    Finalized,
    /// Consensus locked in a later proposal.
    Replaced,
}

/// Create a raw test block with a derived context.
pub fn make_raw_block(parent: D, height: Height, timestamp: u64) -> B {
    let parent_view = height
        .previous()
        .map(|h| View::new(h.get()))
        .unwrap_or(View::zero());
    let context = Ctx {
        round: Round::new(Epoch::zero(), View::new(height.get())),
        leader: default_leader(),
        parent: (parent_view, parent),
    };
    B::new::<Sha256>(context, parent, height, timestamp)
}

/// Sets up a test network with an initial participant peer set and a message limit of `max_size`.
pub async fn setup_network_with_participants<I>(
    context: deterministic::Context,
    tracked_peer_sets: NonZeroUsize,
    participants: I,
    max_size: u32,
) -> Oracle<K, deterministic::Context>
where
    I: IntoIterator<Item = K>,
{
    let participants: Vec<_> = participants.into_iter().collect();
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        simulated::Config {
            max_size,
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: true,
            tracked_peer_sets,
        },
        participants,
    )
    .await;
    network.start();
    oracle
}

/// Epochs whose cache archives are open under the metrics context `root`. Each open epoch's
/// finalizations archive registers an `items_tracked` gauge labeled with the epoch.
pub fn opened_cache_epochs(context: &deterministic::Context, root: &str) -> Vec<u64> {
    let needle = format!("{root}_cache_finalizations_items_tracked{{");
    let mut epochs: Vec<u64> = context
        .encode()
        .lines()
        .filter(|line| line.starts_with(&needle))
        .map(|line| {
            let start = line
                .find("epoch=\"")
                .expect("gauge must have an epoch label")
                + "epoch=\"".len();
            let end = start
                + line[start..]
                    .find('"')
                    .expect("epoch label must have a closing quote");
            line[start..end]
                .parse()
                .expect("epoch label must be an integer")
        })
        .collect();
    epochs.sort_unstable();
    epochs
}

/// Setup network links between peers.
pub async fn setup_network_links(
    oracle: &mut Oracle<K, deterministic::Context>,
    peers: &[K],
    link: Link,
) {
    for p1 in peers.iter() {
        for p2 in peers.iter() {
            if p2 == p1 {
                continue;
            }
            let _ = oracle.add_link(p1.clone(), p2.clone(), link.clone()).await;
        }
    }
}

/// A provider a harness can run marshal on.
pub trait TestProvider<C: DigestTrait>:
    Provider<
        Scope = Epoch,
        Verifier: CertificateVerifier<C, Certificate: Read<Cfg: ScopeCfg<Epoch>>>
                      + Roster<Name = K>,
    >
{
}

impl<C: DigestTrait, Pr> TestProvider<C> for Pr where
    Pr: Provider<
            Scope = Epoch,
            Verifier: CertificateVerifier<C, Certificate: Read<Cfg: ScopeCfg<Epoch>>>
                          + Roster<Name = K>,
        >
{
}

/// Result of setting up a validator.
pub struct ValidatorSetup<H: TestHarness, Ver: Verifier = S> {
    pub application: Application<H::ApplicationBlock>,
    pub mailbox: Mailbox<Ver, H::Variant, K>,
    pub extra: H::ValidatorExtra,
    pub height: Option<Height>,
    pub actor_handle: commonware_runtime::Handle<()>,
}

impl<H: TestHarness, Ver: Verifier> ValidatorSetup<H, Ver> {
    /// Aborts and joins the marshal actor to simulate a validator crash.
    pub async fn crash(self) {
        self.actor_handle.abort();
        let _ = self.actor_handle.await;
    }
}

/// Per-validator handle for test operations.
pub struct ValidatorHandle<H: TestHarness, Ver: Verifier = S> {
    pub mailbox: Mailbox<Ver, H::Variant, K>,
    pub extra: H::ValidatorExtra,
}

impl<H: TestHarness, Ver: Verifier> Clone for ValidatorHandle<H, Ver> {
    fn clone(&self) -> Self {
        Self {
            mailbox: self.mailbox.clone(),
            extra: self.extra.clone(),
        }
    }
}

/// A test harness that abstracts over marshal variant differences.
pub trait TestHarness: 'static + Sized {
    /// The application block type.
    type ApplicationBlock: BoundedBlock<Cfg = ()> + Digestible<Digest = D>;

    /// The marshal variant type.
    type Variant: CheckPayload<S>
        + Variant<ApplicationBlock = Self::ApplicationBlock, Commitment = Self::Commitment>;

    /// The block type used in test operations.
    type TestBlock: Heightable
        + Clone
        + Send
        + Sync
        + Into<<Self::Variant as crate::simplex::marshal::core::Variant>::Block>;

    /// Additional per-validator state (e.g., shards mailbox for coding).
    type ValidatorExtra: Clone + Send;

    /// The commitment type for consensus certificates.
    type Commitment: DigestTrait;

    /// Setup a single validator with all necessary infrastructure.
    fn setup_validator<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
    ) -> impl Future<Output = ValidatorSetup<Self, Pr::Verifier>> + Send;

    /// Setup a single validator with custom acknowledgement pipeline settings.
    fn setup_validator_with<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
        max_pending_acks: NonZeroUsize,
        application: Application<Self::ApplicationBlock>,
    ) -> impl Future<Output = ValidatorSetup<Self, Pr::Verifier>> + Send;

    /// Create a test block from parent and height.
    fn genesis_parent_commitment(num_participants: u16) -> Self::Commitment;

    /// Create the child of `parent` proposed in `round`. `parent_view` is the parent's view, or
    /// zero if the child is the first block of its epoch.
    fn make_child_block(
        round: Round,
        parent_view: View,
        parent: &Self::TestBlock,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock;

    /// Create a test block from parent and height.
    fn make_test_block(
        parent: D,
        parent_commitment: Self::Commitment,
        height: Height,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock;

    /// Create the height-zero block used to seed a fresh marshal actor.
    fn genesis_block(num_participants: u16) -> Self::TestBlock {
        Self::make_test_block(
            Sha256::hash(&[b""]),
            Self::genesis_parent_commitment(num_participants),
            Height::zero(),
            0,
            num_participants,
        )
    }

    /// Get the commitment from a test block.
    fn commitment(block: &Self::TestBlock) -> Self::Commitment;

    /// Get the digest from a test block.
    fn digest(block: &Self::TestBlock) -> D;

    /// Get the height from a test block.
    fn height(block: &Self::TestBlock) -> Height;

    /// Drive the leader's propose durability handshake: persist the proposed
    /// block and assert it is durable, without broadcasting it (mirroring the
    /// certify-time flush of a staged proposal whose broadcast was never
    /// requested). Scenarios drive dissemination explicitly, so a proposal
    /// must not pre-seed peer buffers and mask delivery and backfill paths.
    fn propose<Ver: Verifier>(
        handle: &mut ValidatorHandle<Self, Ver>,
        round: Round,
        block: &Self::TestBlock,
    ) -> impl Future<Output = ()> + Send {
        async move {
            let block: <Self::Variant as crate::simplex::marshal::core::Variant>::Block =
                block.clone().into();
            assert!(
                handle.mailbox.verified(round, block).await,
                "proposed block must be durable"
            );
        }
    }

    /// Mark a block as verified.
    fn verify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
        all_handles: &mut [ValidatorHandle<Self>],
    ) -> impl Future<Output = ()> + Send;

    /// Mark a block as certified.
    fn certify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) -> impl Future<Output = bool> + Send;

    /// Create a finalization certificate.
    fn make_finalization<N: Scheme<Self::Commitment>>(
        proposal: Proposal<Self::Commitment>,
        schemes: &[N],
        quorum: u32,
    ) -> Finalization<N, Self::Commitment> {
        let finalizes: Vec<_> = schemes
            .iter()
            .take(quorum as usize)
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential).unwrap()
    }

    /// Create a notarization certificate.
    fn make_notarization<N: Scheme<Self::Commitment>>(
        proposal: Proposal<Self::Commitment>,
        schemes: &[N],
        quorum: u32,
    ) -> Notarization<N, Self::Commitment> {
        let notarizes: Vec<_> = schemes
            .iter()
            .take(quorum as usize)
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes], &Sequential).unwrap()
    }

    /// Report a finalization to the mailbox.
    fn report_finalization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        finalization: Finalization<S, Self::Commitment>,
    ) -> impl Future<Output = ()> + Send;

    /// Report a notarization to the mailbox.
    fn report_notarization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        notarization: Notarization<S, Self::Commitment>,
    ) -> impl Future<Output = ()> + Send;

    /// Get the timeout duration for the finalize test.
    fn finalize_timeout() -> Duration;

    /// Setup validator for pruning test with prunable archives.
    #[allow(clippy::type_complexity)]
    fn setup_prunable_validator(
        context: deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        validator: K,
        schemes: &[S],
        partition_prefix: &str,
        page_cache: CacheRef,
    ) -> impl Future<
        Output = (
            Mailbox<S, Self::Variant>,
            Self::ValidatorExtra,
            Application<Self::ApplicationBlock>,
        ),
    > + Send;

    /// Verify a block for the pruning test (simpler than full verify).
    fn verify_for_prune(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) -> impl Future<Output = ()> + Send;
}

fn contract_runner(seed: u64) -> deterministic::Runner {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30))),
    )
}

fn restart_cycles_for_seed(seed: u64) -> usize {
    let mut rng = TestRng::new(seed);
    rng.random_range(2..=4)
}

struct HailstormValidator<H: TestHarness> {
    application: Application<H::ApplicationBlock>,
    handle: ValidatorHandle<H>,
    actor_handle: commonware_runtime::Handle<()>,
}

type CanonicalEntry<H> = (Height, D, Finalization<S, <H as TestHarness>::Commitment>);
type CanonicalChain<H> = Vec<CanonicalEntry<H>>;

struct HailstormState<'a, H: TestHarness> {
    validators: &'a mut [Option<HailstormValidator<H>>],
    canonical: &'a mut CanonicalChain<H>,
    parent: &'a mut D,
    parent_commitment: &'a mut H::Commitment,
    participants: &'a [K],
    schemes: &'a [S],
}

fn active_validator_indices<H: TestHarness>(
    validators: &[Option<HailstormValidator<H>>],
) -> Vec<usize> {
    validators
        .iter()
        .enumerate()
        .filter_map(|(idx, validator)| validator.as_ref().map(|_| idx))
        .collect()
}

async fn wait_for_validator_height<H: TestHarness>(
    context: &mut deterministic::Context,
    validator: &HailstormValidator<H>,
    height: Height,
    expected_digest: D,
    expected_finalization: &Finalization<S, H::Commitment>,
    label: &str,
) {
    loop {
        let block = validator.handle.mailbox.get_block(height).await;
        let finalization = validator.handle.mailbox.get_finalization(height).await;
        if let (Some(block), Some(finalization)) = (block, finalization) {
            assert_eq!(
                block.digest(),
                expected_digest,
                "{label}: wrong block digest at height {}",
                height.get()
            );
            assert_eq!(
                finalization.round(),
                expected_finalization.round(),
                "{label}: wrong finalization round at height {}",
                height.get()
            );
            assert_eq!(
                finalization.proposal.payload,
                expected_finalization.proposal.payload,
                "{label}: wrong finalization payload at height {}",
                height.get()
            );
            break;
        }
        context.sleep(Duration::from_millis(10)).await;
    }
}

async fn assert_validator_matches_canonical<H: TestHarness>(
    validator: &HailstormValidator<H>,
    canonical: &[CanonicalEntry<H>],
    num_participants: u16,
    label: &str,
) {
    let genesis_digest = H::digest(&H::genesis_block(num_participants));
    let delivered = validator.application.blocks();
    for (height, block) in delivered {
        let expected_digest = canonical
            .iter()
            .find(|(expected_height, _, _)| *expected_height == height)
            .map(|(_, digest, _)| *digest)
            .or_else(|| (height == Height::zero()).then_some(genesis_digest))
            .unwrap_or_else(|| {
                panic!(
                    "{label}: unexpected delivered block at height {}",
                    height.get()
                )
            });
        assert_eq!(
            block.digest(),
            expected_digest,
            "{label}: application delivered wrong digest at height {}",
            height.get()
        );
    }

    if let Some((height, digest)) = validator.application.tip() {
        let (expected_height, expected_digest) =
            if let Some((expected_height, expected_digest, _)) = canonical.last() {
                (*expected_height, *expected_digest)
            } else {
                (Height::zero(), genesis_digest)
            };
        assert_eq!(
            height, expected_height,
            "{label}: application reported wrong tip height",
        );
        assert_eq!(
            digest,
            expected_digest,
            "{label}: application reported wrong tip digest at height {}",
            height.get()
        );
    }

    for (height, expected_digest, expected_finalization) in canonical {
        let stored_block = validator
            .handle
            .mailbox
            .get_block(*height)
            .await
            .unwrap_or_else(|| {
                panic!(
                    "{label}: missing finalized block at height {}",
                    height.get()
                )
            });
        assert_eq!(
            stored_block.digest(),
            *expected_digest,
            "{label}: stored wrong block digest at height {}",
            height.get()
        );

        let stored_finalization = validator
            .handle
            .mailbox
            .get_finalization(*height)
            .await
            .unwrap_or_else(|| panic!("{label}: missing finalization at height {}", height.get()));
        assert_eq!(
            stored_finalization.round(),
            expected_finalization.round(),
            "{label}: stored wrong finalization round at height {}",
            height.get()
        );
        assert_eq!(
            stored_finalization.proposal.payload,
            expected_finalization.proposal.payload,
            "{label}: stored wrong finalization payload at height {}",
            height.get()
        );
    }

    if let Some((height, digest, _)) = canonical.last() {
        assert_eq!(
            validator.handle.mailbox.get_info(Identifier::Latest).await,
            Some((*height, *digest)),
            "{label}: latest info should match the canonical tip",
        );
    }
}

async fn assert_active_validators_match_canonical<H: TestHarness>(
    validators: &[Option<HailstormValidator<H>>],
    canonical: &[CanonicalEntry<H>],
    num_participants: u16,
) {
    for idx in active_validator_indices(validators) {
        let validator = validators[idx]
            .as_ref()
            .expect("active validator should be present");
        assert_validator_matches_canonical(
            validator,
            canonical,
            num_participants,
            &format!("validator_{idx}"),
        )
        .await;
    }
}

/// A height that has been driven through propose + verify but has not yet had
/// its finalization reported to the validators.
struct PendingHailstormHeight<H: TestHarness> {
    height: Height,
    expected_digest: D,
    finalization: Finalization<S, H::Commitment>,
    next_parent: D,
    next_parent_commitment: H::Commitment,
}

/// Drives one height through the propose and verify phases without reporting
/// finalization. The returned pending height must be committed via
/// [`finalize_hailstorm_height`] to advance the canonical chain.
async fn drive_hailstorm_height_up_to_verify<H: TestHarness>(
    height_value: u64,
    context: &mut deterministic::Context,
    state: &mut HailstormState<'_, H>,
) -> PendingHailstormHeight<H> {
    let height = Height::new(height_value);
    let active = active_validator_indices(state.validators);
    let proposer_idx = active[context.random_range(0..active.len())];
    let verifier_count = usize::min(QUORUM as usize, active.len());
    let verifier_indices = active
        .iter()
        .copied()
        .filter(|idx| *idx != proposer_idx)
        .sample(context, verifier_count.saturating_sub(1));
    let block = H::make_test_block(
        *state.parent,
        *state.parent_commitment,
        height,
        height_value,
        state.participants.len() as u16,
    );
    let epoch = FixedEpocher::new(BLOCKS_PER_EPOCH)
        .containing(height)
        .expect("hailstorm heights must be covered by the epocher")
        .epoch();
    let round = Round::new(epoch, View::new(height_value));
    let proposal = Proposal {
        round,
        parent: height
            .previous()
            .map(|previous| View::new(previous.get()))
            .unwrap_or(View::zero()),
        payload: H::commitment(&block),
    };
    let expected_digest = H::digest(&block);
    let finalization = H::make_finalization(proposal.clone(), state.schemes, QUORUM);

    {
        let proposer = state.validators[proposer_idx]
            .as_mut()
            .expect("proposer should be active");
        H::propose(&mut proposer.handle, round, &block).await;
        H::report_notarization(
            &mut proposer.handle.mailbox,
            H::make_notarization(proposal, state.schemes, QUORUM),
        )
        .await;
    }

    for verifier_idx in verifier_indices.iter().copied() {
        let verifier = state.validators[verifier_idx]
            .as_mut()
            .expect("verifier should be active");
        H::verify(&mut verifier.handle, round, &block, &mut []).await;
    }

    PendingHailstormHeight {
        height,
        expected_digest,
        finalization,
        next_parent: expected_digest,
        next_parent_commitment: H::commitment(&block),
    }
}

/// Reports the finalization for a previously-driven pending height to every
/// currently-active validator, waits for them to reach the height, and updates
/// the canonical chain.
async fn finalize_hailstorm_height<H: TestHarness>(
    pending: PendingHailstormHeight<H>,
    context: &mut deterministic::Context,
    state: &mut HailstormState<'_, H>,
) {
    let PendingHailstormHeight {
        height,
        expected_digest,
        finalization,
        next_parent,
        next_parent_commitment,
    } = pending;

    for idx in active_validator_indices(state.validators) {
        let validator = state.validators[idx]
            .as_mut()
            .expect("validator should remain active");
        H::report_finalization(&mut validator.handle.mailbox, finalization.clone()).await;
    }

    state
        .canonical
        .push((height, expected_digest, finalization));
    *state.parent = next_parent;
    *state.parent_commitment = next_parent_commitment;

    let (_, _, expected_finalization) = state
        .canonical
        .last()
        .expect("canonical chain should contain the new height");
    for idx in active_validator_indices(state.validators) {
        let validator = state.validators[idx]
            .as_ref()
            .expect("validator should be active");
        wait_for_validator_height(
            context,
            validator,
            height,
            expected_digest,
            expected_finalization,
            &format!("validator_{idx}"),
        )
        .await;
    }
}

async fn advance_hailstorm_to<H: TestHarness>(
    target: u64,
    context: &mut deterministic::Context,
    state: &mut HailstormState<'_, H>,
) {
    for height_value in (state.canonical.len() as u64 + 1)..=target {
        let pending = drive_hailstorm_height_up_to_verify(height_value, context, state).await;
        finalize_hailstorm_height(pending, context, state).await;
    }

    assert_active_validators_match_canonical(
        state.validators,
        state.canonical,
        state.participants.len() as u16,
    )
    .await;
}

/// Stress marshal with repeated validator crashes and recoveries while a
/// canonical finalized chain continues to advance.
pub fn hailstorm<H: TestHarness>(
    seed: u64,
    shutdowns: usize,
    interval: u64,
    max_down: usize,
    link: Link,
) -> String {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(H::finalize_timeout())),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        setup_network_links(&mut oracle, &participants, link.clone()).await;

        let mut validators = Vec::new();
        for (idx, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", idx),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[idx].clone()),
            )
            .await;
            validators.push(Some(HailstormValidator::<H> {
                application: setup.application,
                handle: ValidatorHandle {
                    mailbox: setup.mailbox,
                    extra: setup.extra,
                },
                actor_handle: setup.actor_handle,
            }));
        }

        let mut canonical = CanonicalChain::<H>::new();
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let mut target_height = 0u64;
        let max_interval = interval.max(1);
        let max_down = max_down.max(1);

        for shutdown_idx in 0..shutdowns {
            let leadup = context.random_range(1..=max_interval);
            target_height += leadup;

            // Pick validators to crash and compute how far the advance should
            // run before aborting them. `crash_after == leadup` fires the
            // crash after every new height has fully finalized; any smaller
            // value lands mid-cycle, after `verified` / `certified` have
            // returned for the post-crash height but before finalization is
            // reported for it.
            let active_pre = active_validator_indices(&validators);
            let down_limit = usize::min(max_down, active_pre.len().saturating_sub(1));
            let down_count = context.random_range(1..=down_limit.max(1));
            let mut selected = active_pre.iter().copied().sample(&mut context, down_count);
            selected.sort_unstable();
            let crash_after = context.random_range(0..=leadup);
            let persisted_height = target_height - leadup + crash_after;

            {
                let mut state = HailstormState {
                    validators: &mut validators,
                    canonical: &mut canonical,
                    parent: &mut parent,
                    parent_commitment: &mut parent_commitment,
                    participants: &participants,
                    schemes: &schemes,
                };
                advance_hailstorm_to(persisted_height, &mut context, &mut state).await;
            }

            // Crash mid-advance: drive propose + verify for the next height
            // and abort the selected validators before reporting
            // finalization. If `crash_after == leadup - 1` the crash still
            // happens after the last height's finalization because the loop
            // below is a no-op.
            let pending = if persisted_height < target_height {
                let mut state = HailstormState {
                    validators: &mut validators,
                    canonical: &mut canonical,
                    parent: &mut parent,
                    parent_commitment: &mut parent_commitment,
                    participants: &participants,
                    schemes: &schemes,
                };
                Some(
                    drive_hailstorm_height_up_to_verify(
                        persisted_height + 1,
                        &mut context,
                        &mut state,
                    )
                    .await,
                )
            } else {
                None
            };

            for idx in selected.iter().copied() {
                let crashed = validators[idx]
                    .take()
                    .expect("selected validator should be active");
                crashed.actor_handle.abort();
                let _ = crashed.actor_handle.await;
            }

            if let Some(pending) = pending {
                let mut state = HailstormState {
                    validators: &mut validators,
                    canonical: &mut canonical,
                    parent: &mut parent,
                    parent_commitment: &mut parent_commitment,
                    participants: &participants,
                    schemes: &schemes,
                };
                finalize_hailstorm_height(pending, &mut context, &mut state).await;
            }

            info!(
                seed,
                shutdown_idx,
                ?selected,
                down_count,
                persisted_height,
                leadup,
                crash_after,
                "marshal hailstorm shutdown"
            );

            let downtime = context.random_range(1..=max_interval);
            target_height += downtime;
            let mut state = HailstormState {
                validators: &mut validators,
                canonical: &mut canonical,
                parent: &mut parent,
                parent_commitment: &mut parent_commitment,
                participants: &participants,
                schemes: &schemes,
            };
            advance_hailstorm_to(target_height, &mut context, &mut state).await;

            for idx in selected.iter().copied() {
                let restarted = H::setup_validator(
                    context
                        .child("validator")
                        .with_attribute("index", idx)
                        .with_attribute("restart", shutdown_idx),
                    &mut oracle,
                    participants[idx].clone(),
                    ConstantProvider::new(schemes[idx].clone()),
                )
                .await;
                assert_eq!(
                    restarted.height,
                    Some(Height::new(persisted_height)),
                    "validator {idx} should recover its persisted finalized height before replay"
                );

                let mut restarted = HailstormValidator::<H> {
                    application: restarted.application,
                    handle: ValidatorHandle {
                        mailbox: restarted.mailbox,
                        extra: restarted.extra,
                    },
                    actor_handle: restarted.actor_handle,
                };
                for (_, _, finalization) in canonical.iter().skip(persisted_height as usize) {
                    H::report_finalization(&mut restarted.handle.mailbox, finalization.clone())
                        .await;
                }
                validators[idx] = Some(restarted);
            }

            for idx in selected.iter().copied() {
                let validator = validators[idx]
                    .as_ref()
                    .expect("restarted validator should be active");
                for (height, digest, finalization) in canonical.iter() {
                    wait_for_validator_height(
                        &mut context,
                        validator,
                        *height,
                        *digest,
                        finalization,
                        &format!("validator_{idx}_restarted"),
                    )
                    .await;
                }
            }
            assert_active_validators_match_canonical(
                &validators,
                &canonical,
                participants.len() as u16,
            )
            .await;
            info!(
                seed,
                shutdown_idx,
                ?selected,
                target_height,
                downtime,
                "marshal hailstorm recovered"
            );
        }

        context.auditor().state()
    })
}

/// Contract: a durable propose handshake (the proposal's sync handle
/// resolving durable) means the block survives an immediate crash and
/// repeated recoveries.
pub fn proposed_success_implies_recoverable_after_restart<H: TestHarness>(
    seeds: impl IntoIterator<Item = u64>,
) {
    for seed in seeds {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(seed),
            NAMESPACE,
            NUM_VALIDATORS,
        );

        let me = participants[0].clone();
        let provider = ConstantProvider::new(schemes[0].clone());
        let round = Round::new(Epoch::zero(), View::new(1));
        let block = H::make_test_block(
            Sha256::hash(&[b""]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(1),
            100,
            NUM_VALIDATORS as u16,
        );
        let digest = H::digest(&block);
        let recovery_cycles = restart_cycles_for_seed(seed);

        let (_, mut checkpoint) = contract_runner(seed).start_and_recover({
            let participants = participants.clone();
            let me = me.clone();
            let provider = provider.clone();
            move |context| async move {
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let setup = H::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    provider.clone(),
                )
                .await;
                let mut handle = ValidatorHandle::<H> {
                    mailbox: setup.mailbox,
                    extra: setup.extra,
                };
                H::propose(&mut handle, round, &block).await;
            }
        });

        for cycle in 0..recovery_cycles {
            let ((), next_checkpoint) =
                deterministic::Runner::from(checkpoint).start_and_recover({
                    let participants = participants.clone();
                    let me = me.clone();
                    let provider = provider.clone();
                    move |context| async move {
                        let mut oracle = setup_network_with_participants(
                            context.child("network"),
                            NZUsize!(1),
                            participants.clone(),
                            1024 * 1024,
                        )
                        .await;
                        let restarted = H::setup_validator(
                            context
                                .child("validator")
                                .with_attribute("index", 0)
                                .with_attribute("restart", cycle),
                            &mut oracle,
                            me.clone(),
                            provider.clone(),
                        )
                        .await;
                        let recovered = restarted.mailbox.get_verified(round).await.unwrap_or_else(
                            || panic!("durable proposal lost after restart (seed={seed}, cycle={cycle})"),
                        );
                        assert_eq!(
                            recovered.digest(),
                            digest,
                            "get_verified(round) must return the proposed block \
                             (seed={seed}, cycle={cycle})"
                        );
                        assert!(
                            restarted.mailbox.get_block(&digest).await.is_some(),
                            "get_block(&digest) must also recover the proposed block \
                             (seed={seed}, cycle={cycle})"
                        );
                    }
                });
            checkpoint = next_checkpoint;
        }
    }
}

/// Contract: `marshal.verified(...)=true` means the block survives an
/// immediate crash and repeated recoveries.
pub fn verified_success_implies_recoverable_after_restart<H: TestHarness>(
    seeds: impl IntoIterator<Item = u64>,
) {
    for seed in seeds {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(seed),
            NAMESPACE,
            NUM_VALIDATORS,
        );

        let me = participants[0].clone();
        let provider = ConstantProvider::new(schemes[0].clone());
        let round = Round::new(Epoch::zero(), View::new(1));
        let block = H::make_test_block(
            Sha256::hash(&[b""]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(1),
            100,
            NUM_VALIDATORS as u16,
        );
        let digest = H::digest(&block);
        let recovery_cycles = restart_cycles_for_seed(seed);

        let (_, mut checkpoint) = contract_runner(seed).start_and_recover({
            let participants = participants.clone();
            let me = me.clone();
            let provider = provider.clone();
            move |context| async move {
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let setup = H::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    provider.clone(),
                )
                .await;
                let mut handle = ValidatorHandle::<H> {
                    mailbox: setup.mailbox,
                    extra: setup.extra,
                };
                let mut peers: [ValidatorHandle<H>; 0] = [];
                H::verify(&mut handle, round, &block, &mut peers).await;
            }
        });

        for cycle in 0..recovery_cycles {
            let ((), next_checkpoint) =
                deterministic::Runner::from(checkpoint).start_and_recover({
                    let participants = participants.clone();
                    let me = me.clone();
                    let provider = provider.clone();
                    move |context| async move {
                        let mut oracle = setup_network_with_participants(
                            context.child("network"),
                            NZUsize!(1),
                            participants.clone(),
                            1024 * 1024,
                        )
                        .await;
                        let restarted = H::setup_validator(
                            context
                                .child("validator")
                                .with_attribute("index", 0)
                                .with_attribute("restart", cycle),
                            &mut oracle,
                            me.clone(),
                            provider.clone(),
                        )
                        .await;
                        let recovered =
                            restarted
                                .mailbox
                                .get_verified(round)
                                .await
                                .unwrap_or_else(|| {
                                    panic!(
                                        "marshal.verified() returning true must imply \
                                     get_verified(round) recovers the block after restart \
                                     (seed={seed}, cycle={cycle})"
                                    )
                                });
                        assert_eq!(
                            recovered.digest(),
                            digest,
                            "get_verified(round) must return the verified block \
                             (seed={seed}, cycle={cycle})"
                        );
                        assert!(
                            restarted.mailbox.get_block(&digest).await.is_some(),
                            "get_block(&digest) must also recover the verified block \
                             (seed={seed}, cycle={cycle})"
                        );
                    }
                });
            checkpoint = next_checkpoint;
        }
    }
}

/// Contract: `marshal.certified(...)=true` means the block survives an
/// immediate crash and repeated recoveries.
///
/// Complements [`verified_success_implies_recoverable_after_restart`] by
/// exercising the `Message::Certified -> put_notarized -> sync handle` handshake.
/// A regression that acked before the sync handle completed would surface here
/// as a missing block after restart.
pub fn certified_success_implies_recoverable_after_restart<H: TestHarness>(
    seeds: impl IntoIterator<Item = u64>,
) {
    for seed in seeds {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(seed),
            NAMESPACE,
            NUM_VALIDATORS,
        );

        let me = participants[0].clone();
        let provider = ConstantProvider::new(schemes[0].clone());
        let round = Round::new(Epoch::zero(), View::new(1));
        let block = H::make_test_block(
            Sha256::hash(&[b""]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(1),
            100,
            NUM_VALIDATORS as u16,
        );
        let digest = H::digest(&block);
        let recovery_cycles = restart_cycles_for_seed(seed);

        let (_, mut checkpoint) = contract_runner(seed).start_and_recover({
            let participants = participants.clone();
            let me = me.clone();
            let provider = provider.clone();
            move |context| async move {
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let setup = H::setup_validator(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    provider.clone(),
                )
                .await;
                let mut handle = ValidatorHandle::<H> {
                    mailbox: setup.mailbox,
                    extra: setup.extra,
                };
                assert!(
                    H::certify(&mut handle, round, &block).await,
                    "certify must ack"
                );
            }
        });

        for cycle in 0..recovery_cycles {
            let ((), next_checkpoint) =
                deterministic::Runner::from(checkpoint).start_and_recover({
                    let participants = participants.clone();
                    let me = me.clone();
                    let provider = provider.clone();
                    move |context| async move {
                        let mut oracle = setup_network_with_participants(
                            context.child("network"),
                            NZUsize!(1),
                            participants.clone(),
                            1024 * 1024,
                        )
                        .await;
                        let restarted = H::setup_validator(
                            context
                                .child("validator")
                                .with_attribute("index", 0)
                                .with_attribute("restart", cycle),
                            &mut oracle,
                            me.clone(),
                            provider.clone(),
                        )
                        .await;
                        let recovered =
                            restarted
                                .mailbox
                                .get_block(&digest)
                                .await
                                .unwrap_or_else(|| {
                                    panic!(
                                        "marshal.certified() returning true must imply \
                                     get_block(&digest) recovers the block after restart \
                                     (seed={seed}, cycle={cycle})"
                                    )
                                });
                        assert_eq!(
                            recovered.digest(),
                            digest,
                            "get_block(&digest) must return the certified block \
                             (seed={seed}, cycle={cycle})"
                        );
                    }
                });
            checkpoint = next_checkpoint;
        }
    }
}

/// Regression: when the same block is verified at an earlier view and later
/// certified at a much later view (epoch-boundary reproposal), both writes
/// must land so retention can prune the earlier view without losing the
/// block. A naive "skip the sibling write if the block's digest is already
/// present in the other archive" optimization is unsafe because the two
/// archives prune per-view on the same boundary: if the block lives only in
/// `verified_blocks[V_early]` and never gets written to
/// `notarized_blocks[V_late]`, advancing retention past V_early drops the
/// block even though V_late is still within the window.
pub fn certify_at_later_view_survives_earlier_view_pruning<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let application = setup.application;
        let mut handle = ValidatorHandle::<H> {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // A repeated block that we will verify at an early view and certify
        // at a later view. Its height is intentionally well beyond the chain
        // we'll drive below, so it never enters the finalized archive via
        // gap repair and lives solely in the prunable caches.
        let repeated = H::make_test_block(
            Sha256::hash(&[b""]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(5_000),
            9_999,
            NUM_VALIDATORS as u16,
        );
        let repeated_digest = H::digest(&repeated);

        // Negative control: a verify-only block at a distinct early view.
        // Placing `orphan` at its own view V=2 keeps its retention behavior
        // independent of `repeated` at V=1. Because it is never certified, it
        // lives solely in that verified entry and must disappear once
        // retention pruning advances past V=2. Asserting it is gone (after
        // asserting it was present before pruning) confirms the prune
        // actually fires at the expected floor.
        let orphan = H::make_test_block(
            Sha256::hash(&[b"orphan"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(6_000),
            9_998,
            NUM_VALIDATORS as u16,
        );
        let orphan_digest = H::digest(&orphan);

        // Verify `repeated` at V=1, then certify at V=25 (reproposal-style gap).
        // The chain below starts at V=3 so V=1 (`repeated`) and V=2 (`orphan`)
        // keep their own verified entries.
        let v_early = Round::new(Epoch::zero(), View::new(1));
        let v_orphan = Round::new(Epoch::zero(), View::new(2));
        let v_late = Round::new(Epoch::zero(), View::new(25));
        let mut peers: [ValidatorHandle<H>; 0] = [];
        H::verify(&mut handle, v_early, &repeated, &mut peers).await;
        assert!(
            H::certify(&mut handle, v_late, &repeated).await,
            "certify must ack"
        );

        // Verify `orphan` at its own distinct view V=2 (no certify).
        H::verify(&mut handle, v_orphan, &orphan, &mut peers).await;
        assert!(
            handle.mailbox.get_block(&orphan_digest).await.is_some(),
            "negative control assumes `orphan` is present before pruning; \
             if it is not, the V=2 write was dropped and the post-prune \
             assertion would pass vacuously"
        );

        // Move the ten-view retention window past views 1 and 2 while keeping view 25.
        const CHAIN_LEN: u64 = 21;
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);
        for i in 1..=CHAIN_LEN {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                NUM_VALIDATORS as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i + 2));
            H::propose(&mut handle, round, &block).await;
            let proposal = Proposal {
                round,
                parent: View::new(i),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;
            parent = digest;
            parent_commitment = commitment;
        }
        while application.tip().map(|(height, _)| height) != Some(Height::new(CHAIN_LEN)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        context.sleep(Duration::from_millis(100)).await;

        // Negative control: the verify-only orphan at V=2 must be gone, which
        // proves retention pruning actually evicted the early-view entries at
        // the expected floor.
        assert!(
            handle.mailbox.get_block(&orphan_digest).await.is_none(),
            "verify-only block at V=2 must be evicted by retention pruning"
        );

        // The repeated block must still be retrievable: verified_blocks[V=1]
        // has been pruned, but notarized_blocks[V=25] still holds it.
        let recovered = handle.mailbox.get_block(&repeated_digest).await;
        assert!(
            recovered.is_some(),
            "block certified at V=25 must survive retention pruning of V=1"
        );
        assert_eq!(recovered.unwrap().digest(), repeated_digest);
    });
}

/// Regression: when a leader equivocates, a validator may verify one block
/// (A) and then certify a different block (B) at the same round. Both blocks
/// must remain retrievable: a same-round collision must not silently drop the
/// second block while the mailbox returns success.
pub fn certify_persists_equivocated_block<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle::<H> {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        let round = Round::new(Epoch::zero(), View::new(1));
        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);

        // Two distinct blocks at the same height/round (leader equivocation):
        // distinct timestamps yield distinct digests.
        let block_a = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            NUM_VALIDATORS as u16,
        );
        let digest_a = H::digest(&block_a);
        let block_b = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            2,
            NUM_VALIDATORS as u16,
        );
        let digest_b = H::digest(&block_b);
        assert_ne!(digest_a, digest_b, "test requires distinct digests");

        let mut peers: [ValidatorHandle<H>; 0] = [];
        H::verify(&mut handle, round, &block_a, &mut peers).await;
        assert!(
            H::certify(&mut handle, round, &block_b).await,
            "certified must ack"
        );

        let got_a = handle.mailbox.get_block(&digest_a).await;
        assert!(
            got_a.is_some(),
            "verified block A must be persisted in verified_blocks"
        );
        assert_eq!(got_a.unwrap().digest(), digest_a);
        let got_b = handle.mailbox.get_block(&digest_b).await;
        assert!(
            got_b.is_some(),
            "certified block B must be persisted despite a verify at the same round"
        );
        assert_eq!(got_b.unwrap().digest(), digest_b);
    });
}

/// Regression: a pre-restart same-round candidate must not satisfy the
/// durability ack for a different block verified after restart. An
/// equivocating leader can land block A in the verified archive before a
/// crash. When the validator verifies block B at the same round after
/// restart, `verified()` acking durable success must imply B itself is
/// recoverable, not merely covered by A's stale same-round write.
pub fn verified_after_restart_reverify_same_round_implies_recoverable<H: TestHarness>() {
    reverify_same_round_implies_recoverable::<H, _, _>(
        "marshal.verified() returning true must imply get_block(&digest_b) \
         recovers the verified same-round block after restart",
        |mut handle, round, block_a, block_b| async move {
            // Re-verify A (a replayed duplicate of the pre-crash write), then
            // verify equivocated block B at the same round.
            let mut peers: [ValidatorHandle<H>; 0] = [];
            H::verify(&mut handle, round, &block_a, &mut peers).await;
            H::verify(&mut handle, round, &block_b, &mut peers).await;
        },
    );
}

/// Regression: extends
/// [`verified_after_restart_reverify_same_round_implies_recoverable`] through
/// certification. The certify path may reuse the verified archive's covering
/// sync for a block it believes that archive holds. A stale same-round write
/// for A must not be treated as coverage for certifying B: `certified()`
/// acking success must imply B is recoverable after restart.
pub fn certify_after_restart_reverify_same_round_implies_recoverable<H: TestHarness>() {
    reverify_same_round_implies_recoverable::<H, _, _>(
        "marshal.certified() returning true must imply get_block(&digest_b) \
         recovers the certified same-round block after restart",
        |mut handle, round, _block_a, block_b| async move {
            // Verify only equivocated block B, so certification is covered by
            // B's verified write (the elision path) rather than a fresh
            // notarized write, then certify it.
            let mut peers: [ValidatorHandle<H>; 0] = [];
            H::verify(&mut handle, round, &block_b, &mut peers).await;
            assert!(
                H::certify(&mut handle, round, &block_b).await,
                "certify must ack"
            );
        },
    );
}

/// Shared scaffolding for the same-round reverify-after-restart contracts.
///
/// Phase 1 verifies block A and crashes with it durable in the verified
/// archive. `phase_two` runs on the restarted validator and exercises the
/// equivocated same-round block B. Phase 3 restarts once more and asserts
/// both candidates are recoverable by digest, panicking with `durable_claim`
/// when B is missing.
fn reverify_same_round_implies_recoverable<H, F, Fut>(durable_claim: &'static str, phase_two: F)
where
    H: TestHarness,
    F: FnOnce(ValidatorHandle<H>, Round, H::TestBlock, H::TestBlock) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let Fixture {
        participants,
        schemes,
        ..
    } = bls12381_threshold_vrf::fixture::<V, _>(&mut test_rng(), NAMESPACE, NUM_VALIDATORS);

    let me = participants[0].clone();
    let provider = ConstantProvider::new(schemes[0].clone());
    let round = Round::new(Epoch::zero(), View::new(1));
    let parent = Sha256::hash(&[b""]);
    let parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);

    // Two distinct blocks at the same height/round (leader equivocation):
    // distinct timestamps yield distinct digests.
    let block_a = H::make_test_block(
        parent,
        parent_commitment,
        Height::new(1),
        1,
        NUM_VALIDATORS as u16,
    );
    let digest_a = H::digest(&block_a);
    let block_b = H::make_test_block(
        parent,
        parent_commitment,
        Height::new(1),
        2,
        NUM_VALIDATORS as u16,
    );
    let digest_b = H::digest(&block_b);
    assert_ne!(digest_a, digest_b, "test requires distinct digests");

    // Phase 1: verify block A, then crash with A durable in the verified archive.
    let (_, checkpoint) = contract_runner(0).start_and_recover({
        let participants = participants.clone();
        let me = me.clone();
        let provider = provider.clone();
        let block_a = block_a.clone();
        move |context| async move {
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", 0),
                &mut oracle,
                me.clone(),
                provider.clone(),
            )
            .await;
            let mut handle = ValidatorHandle::<H> {
                mailbox: setup.mailbox,
                extra: setup.extra,
            };
            let mut peers: [ValidatorHandle<H>; 0] = [];
            H::verify(&mut handle, round, &block_a, &mut peers).await;
        }
    });

    // Phase 2: restart and exercise equivocated block B at the same round,
    // then crash again. A's pre-crash write must not stand in for B's
    // durability.
    let (_, checkpoint) = deterministic::Runner::from(checkpoint).start_and_recover({
        let participants = participants.clone();
        let me = me.clone();
        let provider = provider.clone();
        move |context| async move {
            let mut oracle = setup_network_with_participants(
                context.child("network"),
                NZUsize!(1),
                participants.clone(),
                1024 * 1024,
            )
            .await;
            let setup = H::setup_validator(
                context
                    .child("validator")
                    .with_attribute("index", 0)
                    .with_attribute("restart", 0),
                &mut oracle,
                me.clone(),
                provider.clone(),
            )
            .await;
            let handle = ValidatorHandle::<H> {
                mailbox: setup.mailbox,
                extra: setup.extra,
            };
            phase_two(handle, round, block_a, block_b).await;
        }
    });

    // Phase 3: both same-round candidates must be recoverable.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        let restarted = H::setup_validator(
            context
                .child("validator")
                .with_attribute("index", 0)
                .with_attribute("restart", 1),
            &mut oracle,
            me.clone(),
            provider.clone(),
        )
        .await;
        assert!(
            restarted.mailbox.get_block(&digest_a).await.is_some(),
            "pre-restart verified block A must remain recoverable"
        );
        let recovered = restarted
            .mailbox
            .get_block(&digest_b)
            .await
            .unwrap_or_else(|| panic!("{durable_claim}"));
        assert_eq!(recovered.digest(), digest_b);
    });
}

/// Contract: once marshal has delivered a finalized block that it wrote with its certificate,
/// both must already be durable.
pub fn delivery_visibility_implies_recoverable_after_restart<H: TestHarness>(
    seeds: impl IntoIterator<Item = u64>,
) {
    for seed in seeds {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(seed),
            NAMESPACE,
            NUM_VALIDATORS,
        );

        let me = participants[0].clone();
        let provider = ConstantProvider::new(schemes[0].clone());
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let round = Round::new(Epoch::zero(), View::new(1));
        let block = H::make_test_block(
            Sha256::hash(&[b""]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            Height::new(1),
            100,
            NUM_VALIDATORS as u16,
        );
        let finalization = H::make_finalization(
            Proposal::new(round, View::zero(), H::commitment(&block)),
            &schemes,
            QUORUM,
        );
        let recovery_cycles = restart_cycles_for_seed(seed);

        let (_, mut checkpoint) = contract_runner(seed).start_and_recover({
            let participants = participants.clone();
            let me = me.clone();
            let provider = provider.clone();
            let finalization = finalization.clone();
            move |context| async move {
                let mut oracle = setup_network_with_participants(
                    context.child("network"),
                    NZUsize!(1),
                    participants.clone(),
                    1024 * 1024,
                )
                .await;
                let setup = H::setup_validator_with(
                    context.child("validator").with_attribute("index", 0),
                    &mut oracle,
                    me.clone(),
                    provider.clone(),
                    NZUsize!(1),
                    application.clone(),
                )
                .await;
                let mut mailbox = setup.mailbox;
                let mut handle = ValidatorHandle::<H> {
                    mailbox: mailbox.clone(),
                    extra: setup.extra,
                };
                let mut peers: [ValidatorHandle<H>; 0] = [];
                H::verify(&mut handle, round, &block, &mut peers).await;
                H::report_finalization(&mut mailbox, finalization.clone()).await;

                loop {
                    let height = application.acknowledged().await;
                    if height == Height::new(1) {
                        break;
                    }
                    assert_eq!(
                        height,
                        Height::zero(),
                        "only genesis may precede the first finalized block before restart \
                         (seed={seed})"
                    );
                }
            }
        });

        for cycle in 0..recovery_cycles {
            let expected_round = finalization.round();
            let ((), next_checkpoint) =
                deterministic::Runner::from(checkpoint).start_and_recover({
                    let participants = participants.clone();
                    let me = me.clone();
                    let provider = provider.clone();
                    move |context| async move {
                        let mut oracle = setup_network_with_participants(
                            context.child("network"),
                            NZUsize!(1),
                            participants.clone(),
                            1024 * 1024,
                        )
                        .await;
                        let restarted = H::setup_validator(
                            context
                                .child("validator")
                                .with_attribute("index", 0)
                                .with_attribute("restart", cycle),
                            &mut oracle,
                            me.clone(),
                            provider.clone(),
                        )
                        .await;
                        let recovered = restarted.mailbox.get_block(Height::new(1)).await.expect(
                            "delivered finalized block must be recoverable after restart \
                             (seed={seed}, cycle={cycle})",
                        );
                        assert_eq!(
                            recovered.height(),
                            Height::new(1),
                            "restart should recover the delivered finalized block by height \
                         (seed={seed}, cycle={cycle})"
                        );
                        assert_eq!(
                            restarted
                                .mailbox
                                .get_finalization(Height::new(1))
                                .await
                                .expect(
                                    "delivered finalization must be recoverable after restart \
                                 (seed={seed}, cycle={cycle})",
                                )
                                .round(),
                            expected_round,
                            "restart should recover the delivered finalization by height \
                         (seed={seed}, cycle={cycle})"
                        );
                    }
                });
            checkpoint = next_checkpoint;
        }
    }
}

/// Standard variant test harness.
pub struct StandardHarness;

impl TestHarness for StandardHarness {
    type ApplicationBlock = B;
    type Variant = Standard<B>;
    type TestBlock = Digested<B>;
    type ValidatorExtra = buffered::Mailbox<K, B>;
    type Commitment = D;

    async fn setup_validator<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        Self::setup_validator_with(
            context,
            oracle,
            validator,
            provider,
            NZUsize!(1),
            Application::default(),
        )
        .await
    }

    async fn setup_validator_with<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
        max_pending_acks: NonZeroUsize,
        application: Application<Self::ApplicationBlock>,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let config = Config {
            provider,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Self::genesis_block(NUM_VALIDATORS as u16)),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks,
            block_codec_config: (),
            partition_prefix: format!("validator-{}", validator.clone()),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            strategy: Sequential,
        };
        let control = oracle.control(validator.clone());
        let backfill = control.register(1, TEST_QUOTA).await.unwrap();
        let resolver_cfg = resolver::Config {
            name: validator.clone(),
            peer_provider: oracle.manager(),
            blocker: oracle.control(validator.clone()),
            mailbox_size: config.mailbox_size,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = resolver::init(context.child("resolver"), resolver_cfg, backfill);

        let broadcast_config = buffered::Config {
            name: validator.clone(),
            mailbox_size: config.mailbox_size,
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            strategy: Sequential,
        };
        let (broadcast_engine, buffer) =
            buffered::Engine::new(context.child("broadcast"), broadcast_config);
        let network = control.register(2, TEST_QUOTA).await.unwrap();
        broadcast_engine.start(network);

        let start = Instant::now();
        let finalizations_by_height = immutable::Archive::init(
            context.child("finalizations_by_height"),
            immutable::Config {
                metadata_partition: format!(
                    "{}-finalizations-by-height-metadata",
                    config.partition_prefix
                ),
                freezer_table_partition: format!(
                    "{}-finalizations-by-height-freezer-table",
                    config.partition_prefix
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{}-finalizations-by-height-freezer-key",
                    config.partition_prefix
                ),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{}-finalizations-by-height-freezer-value",
                    config.partition_prefix
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!(
                    "{}-finalizations-by-height-ordinal",
                    config.partition_prefix
                ),
                items_per_section: NZU64!(10),
                codec_config: config.provider.certificate_codec_config_unbounded(),
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations by height archive");
        info!(elapsed = ?start.elapsed(), "restored finalizations by height archive");

        let start = Instant::now();
        let finalized_blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            immutable::Config {
                metadata_partition: format!(
                    "{}-finalized_blocks-metadata",
                    config.partition_prefix
                ),
                freezer_table_partition: format!(
                    "{}-finalized_blocks-freezer-table",
                    config.partition_prefix
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{}-finalized_blocks-freezer-key",
                    config.partition_prefix
                ),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{}-finalized_blocks-freezer-value",
                    config.partition_prefix
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{}-finalized_blocks-ordinal", config.partition_prefix),
                items_per_section: NZU64!(10),
                codec_config: config.block_codec_config,
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        info!(elapsed = ?start.elapsed(), "restored finalized blocks archive");

        let (actor, mailbox, floor) = Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let actor_handle = actor.start(application.clone(), buffer.clone(), resolver);

        ValidatorSetup {
            application,
            mailbox,
            extra: buffer,
            height: floor.processed().map(Processed::height),
            actor_handle,
        }
    }

    fn genesis_parent_commitment(_num_participants: u16) -> D {
        Sha256::hash(&[b""])
    }

    fn make_child_block(
        round: Round,
        parent_view: View,
        parent: &Digested<B>,
        timestamp: u64,
        _num_participants: u16,
    ) -> Digested<B> {
        let context = Ctx {
            round,
            leader: default_leader(),
            parent: (parent_view, parent.digest()),
        };
        let height = parent.height().next();
        ready(B::new::<Sha256>(
            context,
            parent.digest(),
            height,
            timestamp,
        ))
    }

    fn make_test_block(
        parent: D,
        _parent_commitment: D,
        height: Height,
        timestamp: u64,
        _num_participants: u16,
    ) -> Digested<B> {
        ready(make_raw_block(parent, height, timestamp))
    }

    fn commitment(block: &Digested<B>) -> D {
        block.digest()
    }

    fn digest(block: &Digested<B>) -> D {
        block.digest()
    }

    fn height(block: &Digested<B>) -> Height {
        block.height()
    }

    async fn verify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Digested<B>,
        _all_handles: &mut [ValidatorHandle<Self>],
    ) {
        assert!(handle.mailbox.verified(round, block.clone()).await);
    }

    async fn certify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Digested<B>,
    ) -> bool {
        handle.mailbox.certified(round, block.clone()).await
    }

    async fn report_finalization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        finalization: Finalization<S, D>,
    ) {
        mailbox.report(Activity::Finalization(finalization));
    }

    async fn report_notarization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        notarization: Notarization<S, D>,
    ) {
        mailbox.report(Activity::Notarization(notarization));
    }

    fn finalize_timeout() -> Duration {
        Duration::from_secs(600)
    }

    async fn setup_prunable_validator(
        context: deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        validator: K,
        schemes: &[S],
        partition_prefix: &str,
        page_cache: CacheRef,
    ) -> (
        Mailbox<S, Self::Variant>,
        Self::ValidatorExtra,
        Application<B>,
    ) {
        let control = oracle.control(validator.clone());
        let provider = ConstantProvider::new(schemes[0].clone());
        let config = Config {
            provider,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Self::genesis_block(NUM_VALIDATORS as u16)),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            block_codec_config: (),
            partition_prefix: partition_prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: page_cache.clone(),
            strategy: Sequential,
        };

        let backfill = control.register(0, TEST_QUOTA).await.unwrap();
        let resolver_cfg = resolver::Config {
            name: validator.clone(),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            mailbox_size: config.mailbox_size,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = resolver::init(context.child("resolver"), resolver_cfg, backfill);

        let broadcast_config = buffered::Config {
            name: validator.clone(),
            mailbox_size: config.mailbox_size,
            deque_size: 10,
            priority: false,
            codec_config: (),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            strategy: Sequential,
        };
        let (broadcast_engine, buffer) =
            buffered::Engine::new(context.child("broadcast"), broadcast_config);
        let network = control.register(1, TEST_QUOTA).await.unwrap();
        broadcast_engine.start(network);

        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!(
                    "{}-finalizations-by-height-metadata",
                    partition_prefix
                ),
                key_partition: format!("{}-finalizations-by-height-key", partition_prefix),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{}-finalizations-by-height-value", partition_prefix),
                compression: None,
                codec_config: config.provider.certificate_codec_config_unbounded(),
                items_per_section: NZU64!(10),
                key_write_buffer: config.key_write_buffer,
                value_write_buffer: config.value_write_buffer,
                replay_buffer: config.replay_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations by height archive");

        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{}-finalized-blocks-metadata", partition_prefix),
                key_partition: format!("{}-finalized-blocks-key", partition_prefix),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{}-finalized-blocks-value", partition_prefix),
                compression: None,
                codec_config: config.block_codec_config,
                items_per_section: NZU64!(10),
                key_write_buffer: config.key_write_buffer,
                value_write_buffer: config.value_write_buffer,
                replay_buffer: config.replay_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");

        let (actor, mailbox, _) = Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let application = Application::<B>::default();
        actor.start(application.clone(), buffer.clone(), resolver);

        (mailbox, buffer, application)
    }

    async fn verify_for_prune(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Digested<B>,
    ) {
        assert!(handle.mailbox.verified(round, block.clone()).await);
    }
}

/// Inline wrapper test harness for standard marshal behavior.
pub struct InlineHarness;

impl TestHarness for InlineHarness {
    type ApplicationBlock = <StandardHarness as TestHarness>::ApplicationBlock;
    type Variant = <StandardHarness as TestHarness>::Variant;
    type TestBlock = <StandardHarness as TestHarness>::TestBlock;
    type ValidatorExtra = <StandardHarness as TestHarness>::ValidatorExtra;
    type Commitment = <StandardHarness as TestHarness>::Commitment;

    async fn setup_validator<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let setup = StandardHarness::setup_validator(context, oracle, validator, provider).await;
        ValidatorSetup {
            application: setup.application,
            mailbox: setup.mailbox,
            extra: setup.extra,
            height: setup.height,
            actor_handle: setup.actor_handle,
        }
    }

    async fn setup_validator_with<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
        max_pending_acks: NonZeroUsize,
        application: Application<Self::ApplicationBlock>,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let setup = StandardHarness::setup_validator_with(
            context,
            oracle,
            validator,
            provider,
            max_pending_acks,
            application,
        )
        .await;
        ValidatorSetup {
            application: setup.application,
            mailbox: setup.mailbox,
            extra: setup.extra,
            height: setup.height,
            actor_handle: setup.actor_handle,
        }
    }

    fn genesis_parent_commitment(num_participants: u16) -> Self::Commitment {
        StandardHarness::genesis_parent_commitment(num_participants)
    }

    fn make_child_block(
        round: Round,
        parent_view: View,
        parent: &Self::TestBlock,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock {
        StandardHarness::make_child_block(round, parent_view, parent, timestamp, num_participants)
    }

    fn make_test_block(
        parent: D,
        parent_commitment: Self::Commitment,
        height: Height,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock {
        StandardHarness::make_test_block(
            parent,
            parent_commitment,
            height,
            timestamp,
            num_participants,
        )
    }

    fn commitment(block: &Self::TestBlock) -> Self::Commitment {
        StandardHarness::commitment(block)
    }

    fn digest(block: &Self::TestBlock) -> D {
        StandardHarness::digest(block)
    }

    fn height(block: &Self::TestBlock) -> Height {
        StandardHarness::height(block)
    }

    async fn verify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
        _all_handles: &mut [ValidatorHandle<Self>],
    ) {
        StandardHarness::verify(
            &mut ValidatorHandle::<StandardHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
            &mut [],
        )
        .await;
    }

    async fn certify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) -> bool {
        StandardHarness::certify(
            &mut ValidatorHandle::<StandardHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
        )
        .await
    }

    async fn report_finalization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        finalization: Finalization<S, Self::Commitment>,
    ) {
        StandardHarness::report_finalization(mailbox, finalization).await;
    }

    async fn report_notarization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        notarization: Notarization<S, Self::Commitment>,
    ) {
        StandardHarness::report_notarization(mailbox, notarization).await;
    }

    fn finalize_timeout() -> Duration {
        StandardHarness::finalize_timeout()
    }

    async fn setup_prunable_validator(
        context: deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        validator: K,
        schemes: &[S],
        partition_prefix: &str,
        page_cache: CacheRef,
    ) -> (
        Mailbox<S, Self::Variant>,
        Self::ValidatorExtra,
        Application<Self::ApplicationBlock>,
    ) {
        StandardHarness::setup_prunable_validator(
            context,
            oracle,
            validator,
            schemes,
            partition_prefix,
            page_cache,
        )
        .await
    }

    async fn verify_for_prune(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) {
        StandardHarness::verify_for_prune(
            &mut ValidatorHandle::<StandardHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
        )
        .await;
    }
}

/// Deferred wrapper test harness for standard marshal behavior.
pub struct DeferredHarness;

impl TestHarness for DeferredHarness {
    type ApplicationBlock = <InlineHarness as TestHarness>::ApplicationBlock;
    type Variant = <InlineHarness as TestHarness>::Variant;
    type TestBlock = <InlineHarness as TestHarness>::TestBlock;
    type ValidatorExtra = <InlineHarness as TestHarness>::ValidatorExtra;
    type Commitment = <InlineHarness as TestHarness>::Commitment;

    async fn setup_validator<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let setup = InlineHarness::setup_validator(context, oracle, validator, provider).await;
        ValidatorSetup {
            application: setup.application,
            mailbox: setup.mailbox,
            extra: setup.extra,
            height: setup.height,
            actor_handle: setup.actor_handle,
        }
    }

    async fn setup_validator_with<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
        max_pending_acks: NonZeroUsize,
        application: Application<Self::ApplicationBlock>,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let setup = InlineHarness::setup_validator_with(
            context,
            oracle,
            validator,
            provider,
            max_pending_acks,
            application,
        )
        .await;
        ValidatorSetup {
            application: setup.application,
            mailbox: setup.mailbox,
            extra: setup.extra,
            height: setup.height,
            actor_handle: setup.actor_handle,
        }
    }

    fn genesis_parent_commitment(num_participants: u16) -> Self::Commitment {
        InlineHarness::genesis_parent_commitment(num_participants)
    }

    fn make_child_block(
        round: Round,
        parent_view: View,
        parent: &Self::TestBlock,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock {
        InlineHarness::make_child_block(round, parent_view, parent, timestamp, num_participants)
    }

    fn make_test_block(
        parent: D,
        parent_commitment: Self::Commitment,
        height: Height,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock {
        InlineHarness::make_test_block(
            parent,
            parent_commitment,
            height,
            timestamp,
            num_participants,
        )
    }

    fn commitment(block: &Self::TestBlock) -> Self::Commitment {
        InlineHarness::commitment(block)
    }

    fn digest(block: &Self::TestBlock) -> D {
        InlineHarness::digest(block)
    }

    fn height(block: &Self::TestBlock) -> Height {
        InlineHarness::height(block)
    }

    async fn verify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
        _all_handles: &mut [ValidatorHandle<Self>],
    ) {
        InlineHarness::verify(
            &mut ValidatorHandle::<InlineHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
            &mut [],
        )
        .await;
    }

    async fn certify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) -> bool {
        InlineHarness::certify(
            &mut ValidatorHandle::<InlineHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
        )
        .await
    }

    async fn report_finalization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        finalization: Finalization<S, Self::Commitment>,
    ) {
        InlineHarness::report_finalization(mailbox, finalization).await;
    }

    async fn report_notarization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        notarization: Notarization<S, Self::Commitment>,
    ) {
        InlineHarness::report_notarization(mailbox, notarization).await;
    }

    fn finalize_timeout() -> Duration {
        InlineHarness::finalize_timeout()
    }

    async fn setup_prunable_validator(
        context: deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        validator: K,
        schemes: &[S],
        partition_prefix: &str,
        page_cache: CacheRef,
    ) -> (
        Mailbox<S, Self::Variant>,
        Self::ValidatorExtra,
        Application<Self::ApplicationBlock>,
    ) {
        InlineHarness::setup_prunable_validator(
            context,
            oracle,
            validator,
            schemes,
            partition_prefix,
            page_cache,
        )
        .await
    }

    async fn verify_for_prune(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &Self::TestBlock,
    ) {
        InlineHarness::verify_for_prune(
            &mut ValidatorHandle::<InlineHarness> {
                mailbox: handle.mailbox.clone(),
                extra: handle.extra.clone(),
            },
            round,
            block,
        )
        .await;
    }
}

/// Coding variant test harness.
pub struct CodingHarness;

type CodingVariant = Coding<CodingB, ReedSolomon<Sha256>, Sha256, K>;
type ShardsMailbox = shards::Mailbox<CodingB, ReedSolomon<Sha256>, Sha256>;

/// Genesis blocks use a special coding config that doesn't actually encode.
pub const GENESIS_CODING_CONFIG: commonware_coding::Config = commonware_coding::Config {
    minimum_shards: NZU16!(1),
    extra_shards: NZU16!(1),
};

/// Create a genesis Commitment (all zeros for digests, genesis config).
pub fn genesis_commitment() -> TestCommitment {
    Commitment::from((
        D::EMPTY,
        D::EMPTY,
        Sha256Digest::EMPTY,
        GENESIS_CODING_CONFIG,
    ))
}

/// Create the coding height-zero block used to seed fresh marshal actors.
pub fn make_coding_genesis_block() -> CodingB {
    let context = CodingCtx {
        round: Round::zero(),
        leader: default_leader(),
        parent: (View::zero(), genesis_commitment()),
    };
    make_coding_block(context, Sha256::hash(&[b""]), Height::zero(), 0)
}

/// Create a test block with a Commitment-based context.
pub fn make_coding_block(context: CodingCtx, parent: D, height: Height, timestamp: u64) -> CodingB {
    CodingB::new::<Sha256>(context, parent, height, timestamp)
}

impl TestHarness for CodingHarness {
    type ApplicationBlock = CodingB;
    type Variant = CodingVariant;
    type TestBlock = CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>;
    type ValidatorExtra = ShardsMailbox;
    type Commitment = TestCommitment;

    async fn setup_validator<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        Self::setup_validator_with(
            context,
            oracle,
            validator,
            provider,
            NZUsize!(1),
            Application::default(),
        )
        .await
    }

    async fn setup_validator_with<Pr: TestProvider<Self::Commitment>>(
        context: deterministic::Context,
        oracle: &mut Oracle<K, deterministic::Context>,
        validator: K,
        provider: Pr,
        max_pending_acks: NonZeroUsize,
        application: Application<Self::ApplicationBlock>,
    ) -> ValidatorSetup<Self, Pr::Verifier> {
        let config = Config {
            provider: provider.clone(),
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Self::genesis_block(NUM_VALIDATORS as u16).into()),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks,
            block_codec_config: (),
            partition_prefix: format!("validator-{}", validator.clone()),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            strategy: Sequential,
        };

        let control = oracle.control(validator.clone());
        let backfill = control.register(1, TEST_QUOTA).await.unwrap();
        let resolver_cfg = resolver::Config {
            name: validator.clone(),
            peer_provider: oracle.manager(),
            blocker: oracle.control(validator.clone()),
            mailbox_size: config.mailbox_size,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = resolver::init(context.child("resolver"), resolver_cfg, backfill);

        let start = Instant::now();
        let finalizations_by_height = immutable::Archive::init(
            context.child("finalizations_by_height"),
            immutable::Config {
                metadata_partition: format!(
                    "{}-finalizations-by-height-metadata",
                    config.partition_prefix
                ),
                freezer_table_partition: format!(
                    "{}-finalizations-by-height-freezer-table",
                    config.partition_prefix
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{}-finalizations-by-height-freezer-key",
                    config.partition_prefix
                ),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{}-finalizations-by-height-freezer-value",
                    config.partition_prefix
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!(
                    "{}-finalizations-by-height-ordinal",
                    config.partition_prefix
                ),
                items_per_section: NZU64!(10),
                codec_config: config.provider.certificate_codec_config_unbounded(),
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations by height archive");
        info!(elapsed = ?start.elapsed(), "restored finalizations by height archive");

        let start = Instant::now();
        let finalized_blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            immutable::Config {
                metadata_partition: format!(
                    "{}-finalized_blocks-metadata",
                    config.partition_prefix
                ),
                freezer_table_partition: format!(
                    "{}-finalized_blocks-freezer-table",
                    config.partition_prefix
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{}-finalized_blocks-freezer-key",
                    config.partition_prefix
                ),
                freezer_key_page_cache: config.page_cache.clone(),
                freezer_value_partition: format!(
                    "{}-finalized_blocks-freezer-value",
                    config.partition_prefix
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{}-finalized_blocks-ordinal", config.partition_prefix),
                items_per_section: NZU64!(10),
                codec_config: config.block_codec_config,
                replay_buffer: config.replay_buffer,
                freezer_key_write_buffer: config.key_write_buffer,
                freezer_value_write_buffer: config.value_write_buffer,
                ordinal_write_buffer: config.key_write_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        info!(elapsed = ?start.elapsed(), "restored finalized blocks archive");

        let shard_config: shards::Config<_, _, _, _, _, _> = shards::Config {
            verifier_provider: provider.clone(),
            blocker: oracle.control(validator.clone()),
            block_codec_config: (),
            strategy: Sequential,
            mailbox_size: NZUsize!(10),
            peer_buffer_size: NZUsize!(64),
            records: RECORDS,
            peer_provider: oracle.manager(),
        };
        let (shard_engine, shard_mailbox) =
            shards::Engine::new(context.child("shards"), shard_config);
        let network = control.register(2, TEST_QUOTA).await.unwrap();
        shard_engine.start(network);

        let (actor, mailbox, floor) = Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let actor_handle = actor.start(application.clone(), shard_mailbox.clone(), resolver);

        ValidatorSetup {
            application,
            mailbox,
            extra: shard_mailbox,
            height: floor.processed().map(Processed::height),
            actor_handle,
        }
    }

    fn make_child_block(
        round: Round,
        parent_view: View,
        parent: &Self::TestBlock,
        timestamp: u64,
        num_participants: u16,
    ) -> Self::TestBlock {
        let context = CodingCtx {
            round,
            leader: default_leader(),
            parent: (parent_view, parent.commitment()),
        };
        let height = parent.height().next();
        let raw = CodingB::new::<Sha256>(context, parent.digest(), height, timestamp);
        encode_block(raw, coding_config_for_participants(num_participants))
    }

    fn make_test_block(
        parent: D,
        parent_commitment: TestCommitment,
        height: Height,
        timestamp: u64,
        num_participants: u16,
    ) -> CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256> {
        let parent_view = height
            .previous()
            .map(|h| View::new(h.get()))
            .unwrap_or(View::zero());
        let context = CodingCtx {
            round: Round::new(Epoch::zero(), View::new(height.get())),
            leader: default_leader(),
            parent: (parent_view, parent_commitment),
        };
        let raw = CodingB::new::<Sha256>(context, parent, height, timestamp);
        let coding_config = coding_config_for_participants(num_participants);
        encode_block(raw, coding_config)
    }

    fn genesis_parent_commitment(_num_participants: u16) -> TestCommitment {
        genesis_commitment()
    }

    fn genesis_block(_num_participants: u16) -> Self::TestBlock {
        let inner = make_coding_genesis_block();
        let commitment = Commitment::from((
            inner.digest(),
            inner.digest(),
            hash_context::<Sha256, _>(&inner.context()),
            GENESIS_CODING_CONFIG,
        ));
        let digest = inner.digest();
        CodedBlock::precomputed(Digested::precomputed(inner, digest), commitment)
    }

    fn commitment(block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>) -> TestCommitment {
        block.commitment()
    }

    fn digest(block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>) -> D {
        block.digest()
    }

    fn height(block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>) -> Height {
        block.height()
    }

    async fn verify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
        _all_handles: &mut [ValidatorHandle<Self>],
    ) {
        assert!(handle.mailbox.verified(round, block.clone()).await);
    }

    async fn certify(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
    ) -> bool {
        handle.mailbox.certified(round, block.clone()).await
    }

    async fn report_finalization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        finalization: Finalization<S, TestCommitment>,
    ) {
        mailbox.report(Activity::Finalization(finalization));
    }

    async fn report_notarization(
        mailbox: &mut Mailbox<S, Self::Variant>,
        notarization: Notarization<S, TestCommitment>,
    ) {
        mailbox.report(Activity::Notarization(notarization));
    }

    fn finalize_timeout() -> Duration {
        Duration::from_secs(900)
    }

    async fn setup_prunable_validator(
        context: deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        validator: K,
        schemes: &[S],
        partition_prefix: &str,
        page_cache: CacheRef,
    ) -> (
        Mailbox<S, Self::Variant>,
        Self::ValidatorExtra,
        Application<CodingB>,
    ) {
        let control = oracle.control(validator.clone());
        let provider = ConstantProvider::new(schemes[0].clone());
        let config = Config {
            provider: provider.clone(),
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
            start: Start::Genesis(Self::genesis_block(NUM_VALIDATORS as u16).into()),
            mailbox_size: NZUsize!(100),
            view_retention: ViewDelta::new(10),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            block_codec_config: (),
            partition_prefix: partition_prefix.to_string(),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: page_cache.clone(),
            strategy: Sequential,
        };

        let backfill = control.register(0, TEST_QUOTA).await.unwrap();
        let resolver_cfg = resolver::Config {
            name: validator.clone(),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            mailbox_size: config.mailbox_size,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = resolver::init(context.child("resolver"), resolver_cfg, backfill);

        let shard_config: shards::Config<_, _, _, _, _, _> = shards::Config {
            verifier_provider: provider.clone(),
            blocker: oracle.control(validator.clone()),
            block_codec_config: (),
            strategy: Sequential,
            mailbox_size: NZUsize!(10),
            peer_buffer_size: NZUsize!(64),
            records: RECORDS,
            peer_provider: oracle.manager(),
        };
        let (shard_engine, shard_mailbox) =
            shards::Engine::new(context.child("shards"), shard_config);
        let network = control.register(1, TEST_QUOTA).await.unwrap();
        shard_engine.start(network);

        let finalizations_by_height = prunable::Archive::init(
            context.child("finalizations_by_height"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!(
                    "{}-finalizations-by-height-metadata",
                    partition_prefix
                ),
                key_partition: format!("{}-finalizations-by-height-key", partition_prefix),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{}-finalizations-by-height-value", partition_prefix),
                compression: None,
                codec_config: config.provider.certificate_codec_config_unbounded(),
                items_per_section: NZU64!(10),
                key_write_buffer: config.key_write_buffer,
                value_write_buffer: config.value_write_buffer,
                replay_buffer: config.replay_buffer,
            },
        )
        .await
        .expect("failed to initialize finalizations by height archive");

        let finalized_blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{}-finalized-blocks-metadata", partition_prefix),
                key_partition: format!("{}-finalized-blocks-key", partition_prefix),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{}-finalized-blocks-value", partition_prefix),
                compression: None,
                codec_config: config.block_codec_config,
                items_per_section: NZU64!(10),
                key_write_buffer: config.key_write_buffer,
                value_write_buffer: config.value_write_buffer,
                replay_buffer: config.replay_buffer,
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");

        let (actor, mailbox, _) = Actor::init(
            context.child("actor"),
            finalizations_by_height,
            finalized_blocks,
            config,
        )
        .await;
        let application = Application::<CodingB>::default();
        actor.start(application.clone(), shard_mailbox.clone(), resolver);

        (mailbox, shard_mailbox, application)
    }

    async fn verify_for_prune(
        handle: &mut ValidatorHandle<Self>,
        round: Round,
        block: &CodedBlock<CodingB, ReedSolomon<Sha256>, Sha256>,
    ) {
        assert!(handle.mailbox.verified(round, block.clone()).await);
    }
}

/// Run the finalization test with the given parameters.
///
/// The network limit is exactly marshal's [`max_payload_size`](crate::simplex::marshal::max_payload_size)
/// for the committee, so every payload the buffer sends and every backfill response must fit it.
pub fn finalize<H: TestHarness>(seed: u64, link: Link, quorum_sees_finalization: bool) -> String {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(H::finalize_timeout())),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let payload =
            crate::simplex::marshal::max_payload_size::<H::Variant, S>(NUM_VALIDATORS, &());
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            commonware_p2p::max_message_size([payload]),
        )
        .await;

        let mut applications = BTreeMap::new();
        let mut handles = Vec::new();

        for (i, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            applications.insert(validator.clone(), setup.application);
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }

        setup_network_links(&mut oracle, &participants, link.clone()).await;

        let mut blocks = Vec::new();
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        for i in 1..=NUM_BLOCKS {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            parent = H::digest(&block);
            parent_commitment = H::commitment(&block);
            blocks.push(block);
        }

        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
        blocks.shuffle(&mut context);

        for block in blocks.iter() {
            let height = H::height(block);
            assert!(
                !height.is_zero(),
                "genesis block should not have been generated"
            );

            let bounds = epocher.containing(height).unwrap();
            let round = Round::new(bounds.epoch(), View::new(height.get()));

            let actor_index: usize = (height.get() % (NUM_VALIDATORS as u64)) as usize;
            let mut handle = handles[actor_index].clone();
            H::propose(&mut handle, round, block).await;
            H::verify(&mut handle, round, block, &mut handles).await;

            context.sleep(link.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(height.previous().unwrap().get()),
                payload: H::commitment(block),
            };
            let notarization = H::make_notarization(proposal.clone(), &schemes, QUORUM);
            H::report_notarization(&mut handle.mailbox, notarization).await;

            let fin = H::make_finalization(proposal, &schemes, QUORUM);
            if quorum_sees_finalization {
                let do_finalize = context.random_bool(0.2);
                for (i, h) in handles
                    .iter_mut()
                    .sample(&mut context, NUM_VALIDATORS as usize)
                    .iter_mut()
                    .enumerate()
                {
                    if (do_finalize && i < QUORUM as usize)
                        || height.get() == NUM_BLOCKS
                        || height == bounds.last()
                    {
                        H::report_finalization(&mut h.mailbox, fin.clone()).await;
                    }
                }
            } else {
                for h in handles.iter_mut() {
                    if context.random_bool(0.2)
                        || height.get() == NUM_BLOCKS
                        || height == bounds.last()
                    {
                        H::report_finalization(&mut h.mailbox, fin.clone()).await;
                    }
                }
            }
        }

        let mut finished = false;
        while !finished {
            context.sleep(Duration::from_secs(1)).await;
            if applications.len() != NUM_VALIDATORS as usize {
                continue;
            }
            finished = true;
            for app in applications.values() {
                if app.blocks().len() != (NUM_BLOCKS + 1) as usize {
                    finished = false;
                    break;
                }
                let Some((height, _)) = app.tip() else {
                    finished = false;
                    break;
                };
                if height.get() < NUM_BLOCKS {
                    finished = false;
                    break;
                }
            }
        }

        context.auditor().state()
    })
}

/// Test that marshal can pipeline application acknowledgements up to the configured backlog.
pub fn ack_pipeline_backlog<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(0xA11CE)
            .with_timeout(Some(Duration::from_secs(120))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let setup = H::setup_validator_with(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator,
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(3),
            application,
        )
        .await;
        let application = setup.application;
        let mut handles = vec![ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        }];
        let mut handle = handles[0].clone();
        assert_eq!(application.acknowledged().await, Height::zero());

        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);
        for i in 1..=5 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                NUM_VALIDATORS as u16,
            );
            let commitment = H::commitment(&block);
            parent = H::digest(&block);
            parent_commitment = commitment;
            let round = Round::new(
                epocher.containing(H::height(&block)).unwrap().epoch(),
                View::new(i),
            );
            H::verify(&mut handle, round, &block, &mut handles).await;
            let proposal = Proposal {
                round,
                parent: View::new(i.saturating_sub(1)),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;
        }

        // Backlog should fill to configured capacity before any ack is released.
        while application.blocks().len() < 3 || application.pending_ack_heights().len() < 3 {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            application.pending_ack_heights(),
            vec![Height::new(1), Height::new(2), Height::new(3)]
        );
        assert!(!application.blocks().contains_key(&Height::new(4)));
        assert!(!application.blocks().contains_key(&Height::new(5)));

        // Releasing acks should preserve FIFO order and allow further dispatch.
        for expected in 1..=5 {
            let expected = Height::new(expected);
            while application.pending_ack_heights().first().copied() != Some(expected) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let acknowledged = application
                .acknowledge_next()
                .expect("pending ack should be present");
            assert_eq!(acknowledged, expected);
        }

        // All finalized blocks should eventually be delivered after draining the backlog.
        while application.blocks().len() < 5 || !application.pending_ack_heights().is_empty() {
            context.sleep(Duration::from_millis(10)).await;
        }
    });
}

/// Test that batched pending-ack progress survives restart.
pub fn ack_pipeline_backlog_persists_on_restart<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(0xA11CF)
            .with_timeout(Some(Duration::from_secs(120))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let setup = H::setup_validator_with(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(3),
            application,
        )
        .await;
        let application = setup.application;
        let mut handles = vec![ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        }];
        let mut handle = handles[0].clone();
        assert_eq!(application.acknowledged().await, Height::zero());

        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);
        for i in 1..=3 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                NUM_VALIDATORS as u16,
            );
            let commitment = H::commitment(&block);
            parent = H::digest(&block);
            parent_commitment = commitment;
            let round = Round::new(
                epocher.containing(H::height(&block)).unwrap().epoch(),
                View::new(i),
            );
            H::verify(&mut handle, round, &block, &mut handles).await;
            let proposal = Proposal {
                round,
                parent: View::new(i.saturating_sub(1)),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;
        }

        while application.pending_ack_heights().len() < 3 {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            application.pending_ack_heights(),
            vec![Height::new(1), Height::new(2), Height::new(3)]
        );

        // Acknowledge all pending blocks without yielding so marshal can drain
        // them in one ack arm and sync metadata once.
        assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
        assert_eq!(application.acknowledge_next(), Some(Height::new(2)));
        assert_eq!(application.acknowledge_next(), Some(Height::new(3)));

        // Yield to marshal.
        context.sleep(Duration::from_millis(10)).await;

        // Assert that the application has processed up to height 3.
        assert_eq!(
            application.tip().map(|(height, _)| height),
            Some(Height::new(3))
        );

        // Restart marshal and confirm the processed height restored from metadata.
        setup.actor_handle.abort();
        let _ = setup.actor_handle.await;
        let restart = H::setup_validator_with(
            context
                .child("validator_restart")
                .with_attribute("index", 0),
            &mut oracle,
            validator,
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(3),
            Application::manual_ack(),
        )
        .await;
        assert_eq!(restart.height, Some(Height::new(3)));
    });
}

/// Test that genesis is delivered once and then suppressed after its ack is durable.
pub fn genesis_emitted_once<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();
        let setup = H::setup_validator_with(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(1),
            Application::<H::ApplicationBlock>::manual_ack(),
        )
        .await;
        assert_eq!(setup.height, None);
        assert_eq!(setup.mailbox.get_processed().await, None);
        assert!(setup.mailbox.get_anchor().await.is_none());
        assert_eq!(setup.application.acknowledged().await, Height::zero());
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(
            setup.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        assert!(setup.application.blocks().contains_key(&Height::zero()));

        // Restart from the durable genesis acknowledgement.
        setup.crash().await;

        let restart = H::setup_validator_with(
            context
                .child("validator_restart")
                .with_attribute("index", 0),
            &mut oracle,
            validator,
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(1),
            Application::<H::ApplicationBlock>::manual_ack(),
        )
        .await;
        assert_eq!(restart.height, Some(Height::zero()));
        context.sleep(Duration::from_millis(100)).await;
        assert!(
            restart.application.blocks().is_empty(),
            "genesis should not be emitted again after height zero is acknowledged"
        );
        assert!(
            restart.application.pending_ack_heights().is_empty(),
            "restart should not leave a duplicate genesis ack pending"
        );
    });
}

/// Test sync height floor.
pub fn sync_height_floor<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(0xFF)
            .with_timeout(Some(Duration::from_secs(300))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let mut applications = BTreeMap::new();
        let mut handles = Vec::new();

        // Skip first validator
        for (i, validator) in participants.iter().enumerate().skip(1) {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            applications.insert(validator.clone(), setup.application);
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }

        setup_network_links(&mut oracle, &participants[1..], LINK).await;

        let mut blocks = Vec::new();
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        for i in 1..=NUM_BLOCKS {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            parent = H::digest(&block);
            parent_commitment = H::commitment(&block);
            blocks.push(block);
        }

        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);

        for block in blocks.iter() {
            let height = H::height(block);
            assert!(
                !height.is_zero(),
                "genesis block should not have been generated"
            );

            let bounds = epocher.containing(height).unwrap();
            let round = Round::new(bounds.epoch(), View::new(height.get()));

            let actor_index: usize = (height.get() % (applications.len() as u64)) as usize;
            let mut handle = handles[actor_index].clone();
            H::propose(&mut handle, round, block).await;
            H::verify(&mut handle, round, block, &mut handles).await;

            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(height.previous().unwrap().get()),
                payload: H::commitment(block),
            };
            let notarization = H::make_notarization(proposal.clone(), &schemes, QUORUM);
            H::report_notarization(&mut handle.mailbox, notarization).await;

            let fin = H::make_finalization(proposal, &schemes, QUORUM);
            for h in handles.iter_mut() {
                H::report_finalization(&mut h.mailbox, fin.clone()).await;
            }
        }

        let mut finished = false;
        while !finished {
            context.sleep(Duration::from_secs(1)).await;
            finished = true;
            for app in applications.values().skip(1) {
                if app.blocks().len() != (NUM_BLOCKS + 1) as usize {
                    finished = false;
                    break;
                }
                let Some((height, _)) = app.tip() else {
                    finished = false;
                    break;
                };
                if height.get() < NUM_BLOCKS {
                    finished = false;
                    break;
                }
            }
        }

        // Create the first validator now
        let validator = participants.first().unwrap();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let app = setup.application;
        let mut mailbox = setup.mailbox;

        setup_network_links(&mut oracle, &participants, LINK).await;

        const NEW_SYNC_FLOOR: u64 = 100;
        let second_handle = &mut handles[1];
        let latest_finalization = second_handle
            .mailbox
            .get_finalization(Height::new(NUM_BLOCKS))
            .await
            .unwrap();
        let floor_finalization = second_handle
            .mailbox
            .get_finalization(Height::new(NEW_SYNC_FLOOR))
            .await
            .unwrap();

        mailbox.set_floor(floor_finalization);
        H::report_finalization(&mut mailbox, latest_finalization).await;

        let mut finished = false;
        while !finished {
            context.sleep(Duration::from_secs(1)).await;
            finished = true;
            if app.blocks().len() != (NUM_BLOCKS - NEW_SYNC_FLOOR + 2) as usize {
                finished = false;
                continue;
            }
            let Some((height, _)) = app.tip() else {
                finished = false;
                continue;
            };
            if height.get() < NUM_BLOCKS {
                finished = false;
                continue;
            }
        }

        for height in 1..=NUM_BLOCKS {
            let block = mailbox
                .get_block(Identifier::Height(Height::new(height)))
                .await;
            if height < NEW_SYNC_FLOOR {
                assert!(block.is_none());
            } else {
                assert_eq!(block.unwrap().height().get(), height);
            }
        }
    })
}

/// Test pruning of finalized archives.
pub fn prune_finalized_archives<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new().with_timeout(Some(Duration::from_secs(120))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();
        let partition_prefix = format!("prune-test-{}", validator.clone());
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);

        let init_marshal = |ctx: deterministic::Context| {
            let validator = validator.clone();
            let schemes = schemes.clone();
            let partition_prefix = partition_prefix.clone();
            let page_cache = page_cache.clone();
            let oracle = &oracle;
            async move {
                H::setup_prunable_validator(
                    ctx,
                    oracle,
                    validator,
                    &schemes,
                    &partition_prefix,
                    page_cache,
                )
                .await
            }
        };

        let (mut mailbox, extra, application) = init_marshal(context.child("init")).await;
        let _ = extra; // Used by CodingHarness, silence warning for StandardHarness

        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);
        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
        for i in 1..=20u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                NUM_VALIDATORS as u16,
            );
            let commitment = H::commitment(&block);
            parent = H::digest(&block);
            parent_commitment = commitment;
            let bounds = epocher.containing(Height::new(i)).unwrap();
            let round = Round::new(bounds.epoch(), View::new(i));

            let mut handle = ValidatorHandle {
                mailbox: mailbox.clone(),
                extra: extra.clone(),
            };
            H::verify_for_prune(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut mailbox, finalization).await;
        }

        while application.tip().map(|(height, _)| height) != Some(Height::new(20)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        while mailbox.get_processed().await.map(Processed::height) != Some(Height::new(20)) {
            context.sleep(Duration::from_millis(10)).await;
        }

        for i in 1..=20u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_some(),
                "block {i} should exist before pruning"
            );
            assert!(
                mailbox.get_finalization(Height::new(i)).await.is_some(),
                "finalization {i} should exist before pruning"
            );
        }

        // Each processed query runs on the actor after the preceding prune.
        let processed = Some(Processed::Block(Height::new(20)));

        // Requests above the processed height are ignored.
        mailbox.prune(Height::new(25));
        assert_eq!(mailbox.get_processed().await, processed);
        for i in 1..=20u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_some(),
                "block {i} should still exist after pruning above floor"
            );
        }

        // Pruning keeps the requested height and removes older sections.
        mailbox.prune(Height::new(10));
        assert_eq!(mailbox.get_processed().await, processed);
        for i in 1..10u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_none(),
                "block {i} should be pruned"
            );
            assert!(
                mailbox.get_finalization(Height::new(i)).await.is_none(),
                "finalization {i} should be pruned"
            );
        }

        for i in 10..=20u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_some(),
                "block {i} should still exist after pruning"
            );
            assert!(
                mailbox.get_finalization(Height::new(i)).await.is_some(),
                "finalization {i} should still exist after pruning"
            );
        }

        // Pruning at the processed height keeps the processed block.
        mailbox.prune(Height::new(20));
        assert_eq!(mailbox.get_processed().await, processed);
        for i in 10..20u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_none(),
                "block {i} should be pruned after second prune"
            );
            assert!(
                mailbox.get_finalization(Height::new(i)).await.is_none(),
                "finalization {i} should be pruned after second prune"
            );
        }

        assert!(
            mailbox.get_block(Height::new(20)).await.is_some(),
            "block 20 should still exist"
        );
        assert!(
            mailbox.get_finalization(Height::new(20)).await.is_some(),
            "finalization 20 should still exist"
        );

        drop(mailbox);
        drop(extra);
        let (mailbox, _extra, _application) = init_marshal(context.child("restart")).await;

        // Startup classifies the stored processed block.
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(20)))
        );

        for i in 1..20u64 {
            assert!(
                mailbox.get_block(Height::new(i)).await.is_none(),
                "block {i} should still be pruned after restart"
            );
            assert!(
                mailbox.get_finalization(Height::new(i)).await.is_none(),
                "finalization {i} should still be pruned after restart"
            );
        }

        assert!(
            mailbox.get_block(Height::new(20)).await.is_some(),
            "block 20 should still exist after restart"
        );
        assert!(
            mailbox.get_finalization(Height::new(20)).await.is_some(),
            "finalization 20 should still exist after restart"
        );
    })
}

/// Installing a floor at a section boundary keeps its processed predecessor.
pub fn floor_retains_processed_predecessor<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new().with_timeout(Some(Duration::from_secs(120))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        // Prunable archives use ten-item sections, so a floor at 20 starts a new section.
        let validator = participants[0].clone();
        let (mut mailbox, extra, _application) = H::setup_prunable_validator(
            context.child("validator"),
            &oracle,
            validator.clone(),
            &schemes,
            &format!("floor-predecessor-{validator}"),
            CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        )
        .await;

        // Finalize blocks 1 through 19. Block 20 is only verified, so its floor lands above
        // the processed height.
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(NUM_VALIDATORS as u16);
        let epocher = FixedEpocher::new(BLOCKS_PER_EPOCH);
        let mut floor = None;
        for i in 1..=20u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                NUM_VALIDATORS as u16,
            );
            let commitment = H::commitment(&block);
            parent = H::digest(&block);
            parent_commitment = commitment;
            let bounds = epocher.containing(Height::new(i)).unwrap();
            let round = Round::new(bounds.epoch(), View::new(i));

            let mut handle = ValidatorHandle {
                mailbox: mailbox.clone(),
                extra: extra.clone(),
            };
            H::verify_for_prune(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            if i < 20 {
                H::report_finalization(&mut mailbox, finalization).await;
            } else {
                floor = Some(finalization);
            }
        }
        while mailbox.get_processed().await.map(Processed::height) != Some(Height::new(19)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(19)))
        );
        assert_eq!(
            mailbox
                .get_anchor()
                .await
                .map(|(processed, block)| (processed, block.height())),
            Some((Processed::Block(Height::new(19)), Height::new(19)))
        );

        // Installing the floor prunes before it dispatches block 20, so processing 20 means
        // pruning finished.
        mailbox.set_floor(floor.unwrap());
        while mailbox.get_processed().await.map(Processed::height) != Some(Height::new(20)) {
            context.sleep(Duration::from_millis(10)).await;
        }

        // The predecessor at height 19 stays readable. Height 18 shares its section.
        assert!(mailbox.get_block(Height::new(18)).await.is_none());
        assert!(mailbox.get_finalization(Height::new(18)).await.is_none());
        assert!(mailbox.get_block(Height::new(19)).await.is_some());
        assert!(mailbox.get_finalization(Height::new(19)).await.is_some());
        assert!(mailbox.get_block(Height::new(9)).await.is_none());
        assert!(mailbox.get_finalization(Height::new(9)).await.is_none());
    })
}

/// Regression test: delayed block backfill delivered after floor advancement must not crash.
///
/// This models a resolver peer that responds to `Key::Block` only after the
/// victim has advanced its floor past the requested height. The stale delivery
/// must be rejected and must not be persisted.
pub fn reject_stale_block_delivery_after_floor_update<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(0xBADC0DE)
            .with_timeout(Some(Duration::from_secs(120))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

        let victim = participants[0].clone();
        let attacker = participants[1].clone();
        let peers = vec![victim.clone(), attacker.clone()];
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            peers.clone(),
            1024 * 1024,
        )
        .await;

        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let (mut victim_mailbox, victim_extra, _victim_application) = H::setup_prunable_validator(
            context.child("victim"),
            &oracle,
            victim.clone(),
            &schemes,
            &format!("stale-floor-victim-{}", victim),
            page_cache.clone(),
        )
        .await;
        let (attacker_mailbox, attacker_extra, _attacker_application) =
            H::setup_prunable_validator(
                context.child("attacker"),
                &oracle,
                attacker.clone(),
                &schemes,
                &format!("stale-floor-attacker-{}", attacker),
                page_cache,
            )
            .await;
        setup_network_links(&mut oracle, &peers, LINK).await;
        oracle
            .remove_link(attacker.clone(), victim.clone())
            .await
            .unwrap();

        // Make the attacker able to serve the block by commitment.
        let stale_height = Height::new(5);
        let round = Round::new(Epoch::zero(), View::new(stale_height.get()));
        let stale_block = H::make_test_block(
            Sha256::hash(&[b"stale-parent"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            stale_height,
            stale_height.get(),
            NUM_VALIDATORS as u16,
        );
        let commitment = H::commitment(&stale_block);
        let mut attacker_handle = ValidatorHandle {
            mailbox: attacker_mailbox,
            extra: attacker_extra,
        };
        H::propose(&mut attacker_handle, round, &stale_block).await;
        let mut no_handles: Vec<ValidatorHandle<H>> = Vec::new();
        H::verify(
            &mut attacker_handle,
            round,
            &stale_block,
            no_handles.as_mut_slice(),
        )
        .await;

        // Trigger victim fetch for this block via finalization report.
        let proposal = Proposal {
            round,
            parent: View::new(stale_height.get() - 1),
            payload: commitment,
        };
        let finalization = H::make_finalization(proposal, &schemes, QUORUM);
        H::report_finalization(&mut victim_mailbox, finalization).await;

        // Let block requests get issued while responses are still blocked.
        context.sleep(Duration::from_millis(500)).await;

        // Advance floor beyond the stale block.
        let floor = Height::new(10);
        let floor_parent = H::make_test_block(
            Sha256::hash(&[b"floor-grandparent"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            floor.previous().expect("floor must have a parent"),
            floor.get() - 1,
            NUM_VALIDATORS as u16,
        );
        let floor_anchor = H::make_test_block(
            H::digest(&floor_parent),
            H::commitment(&floor_parent),
            floor,
            floor.get(),
            NUM_VALIDATORS as u16,
        );
        let floor_round = Round::new(Epoch::zero(), View::new(floor.get()));
        let floor_proposal = Proposal {
            round: floor_round,
            parent: View::new(floor.get() - 1),
            payload: H::commitment(&floor_anchor),
        };
        let floor_finalization = H::make_finalization(floor_proposal, &schemes, QUORUM);
        victim_mailbox.set_floor(floor_finalization);
        let mut victim_handle = ValidatorHandle {
            mailbox: victim_mailbox.clone(),
            extra: victim_extra,
        };
        let mut no_handles: Vec<ValidatorHandle<H>> = Vec::new();
        H::verify(
            &mut victim_handle,
            floor_round,
            &floor_anchor,
            no_handles.as_mut_slice(),
        )
        .await;

        // Wait for the actor to handle `set_floor` before restoring delayed delivery.
        let _ = victim_mailbox.get_processed().await;

        // Restore attacker -> victim traffic so delayed resolver responses can arrive.
        oracle
            .add_link(attacker.clone(), victim.clone(), LINK)
            .await
            .unwrap();
        context.sleep(Duration::from_secs(3)).await;

        // Stale-but-valid delivery should not be considered Byzantine behavior.
        let blocked = oracle.blocked().await.unwrap();
        assert!(
            !blocked
                .iter()
                .any(|(blocker, blocked)| blocker == &victim && blocked == &attacker),
            "stale delivery below floor must not block the serving peer"
        );

        assert!(
            victim_mailbox.get_block(stale_height).await.is_none(),
            "stale block below floor must not be persisted"
        );
        assert!(
            victim_mailbox
                .get_finalization(stale_height)
                .await
                .is_none(),
            "stale finalization below floor must not be persisted"
        );
    });
}

/// Commitment fetch height metadata bounds caching without changing response delivery.
pub fn commitment_fetch_height_hint_mismatch_wakes_subscriber<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);

        let victim = participants[0].clone();
        let server = participants[1].clone();
        let peers = vec![victim.clone(), server.clone()];
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            peers.clone(),
            1024 * 1024,
        )
        .await;

        let victim_setup = H::setup_validator(
            context.child("victim"),
            &mut oracle,
            victim.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let server_setup = H::setup_validator(
            context.child("server"),
            &mut oracle,
            server.clone(),
            ConstantProvider::new(schemes[1].clone()),
        )
        .await;

        let victim_handle: ValidatorHandle<H> = ValidatorHandle {
            mailbox: victim_setup.mailbox,
            extra: victim_setup.extra,
        };
        let mut server_handle: ValidatorHandle<H> = ValidatorHandle {
            mailbox: server_setup.mailbox,
            extra: server_setup.extra,
        };

        let actual_height = Height::new(7);
        let expected_height = Height::new(1_000_000);
        let block = H::make_test_block(
            Sha256::hash(&[b"commitment-fetch-height-hint-mismatch"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            actual_height,
            7,
            NUM_VALIDATORS as u16,
        );
        let commitment = H::commitment(&block);
        H::propose(
            &mut server_handle,
            Round::new(Epoch::zero(), View::new(actual_height.get())),
            &block,
        )
        .await;

        let subscription = victim_handle.mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: expected_height,
                round: None,
            },
        );

        setup_network_links(&mut oracle, &peers, LINK).await;

        let received = select! {
            result = subscription => {
                result.expect("commitment subscription should receive the fetched block")
            },
            _ = context.sleep(Duration::from_secs(5)) => {
                panic!("commitment subscription was not woken by height-hint-mismatched block");
            },
        };
        assert_eq!(
            <<H as TestHarness>::Variant as crate::simplex::marshal::core::Variant>::commitment(
                &received
            ),
            commitment
        );
        assert_eq!(received.height(), actual_height);
        let cached = victim_handle
            .mailbox
            .get_block(&received.digest())
            .await
            .expect("height-hint-mismatched fetch should cache by decoded height");
        assert_eq!(cached.height(), actual_height);

        let expected_height = Height::new(7);
        let actual_height = Height::new(8);
        let block = H::make_test_block(
            Sha256::hash(&[b"commitment-fetch-height-above-hint"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            actual_height,
            8,
            NUM_VALIDATORS as u16,
        );
        let commitment = H::commitment(&block);
        H::propose(
            &mut server_handle,
            Round::new(Epoch::zero(), View::new(8)),
            &block,
        )
        .await;

        let subscription = victim_handle.mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: expected_height,
                round: None,
            },
        );
        let received = select! {
            result = subscription => {
                result.expect("commitment subscription should receive the block above its hint")
            },
            _ = context.sleep(Duration::from_secs(5)) => {
                panic!("commitment subscription was not woken by block above height hint");
            },
        };
        assert_eq!(received.height(), actual_height);
        assert!(
            victim_handle
                .mailbox
                .get_block(&received.digest())
                .await
                .is_none(),
            "block above the local height hint must not be cached"
        );
    });
}

/// Test basic block subscription delivery.
pub fn subscribe_basic_block_delivery<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let mut handles = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }
        let mut handle = handles[0].clone();

        setup_network_links(&mut oracle, &participants, LINK).await;

        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let digest = H::digest(&block);
        let commitment = H::commitment(&block);

        let subscription_rx = handle.mailbox.subscribe_by_digest(
            digest,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(1)),
            },
        );
        H::propose(&mut handle, Round::new(Epoch::zero(), View::new(1)), &block).await;
        H::verify(
            &mut handle,
            Round::new(Epoch::zero(), View::new(1)),
            &block,
            &mut handles,
        )
        .await;

        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(1)),
            parent: View::zero(),
            payload: commitment,
        };
        let notarization = H::make_notarization(proposal.clone(), &schemes, QUORUM);
        H::report_notarization(&mut handle.mailbox, notarization).await;

        let finalization = H::make_finalization(proposal, &schemes, QUORUM);
        H::report_finalization(&mut handle.mailbox, finalization).await;

        let received_block = subscription_rx.await.unwrap();
        assert_eq!(received_block.digest(), digest);
        assert_eq!(received_block.height().get(), 1);
    })
}

/// Test multiple subscriptions.
pub fn subscribe_multiple_subscriptions<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let mut handles = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }
        let mut handle = handles[0].clone();

        setup_network_links(&mut oracle, &participants, LINK).await;

        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block1 = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let block2 = H::make_test_block(
            H::digest(&block1),
            H::commitment(&block1),
            Height::new(2),
            2,
            participants.len() as u16,
        );
        let digest1 = H::digest(&block1);
        let digest2 = H::digest(&block2);

        let sub1_rx = handle.mailbox.subscribe_by_digest(
            digest1,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(1)),
            },
        );
        let sub2_rx = handle.mailbox.subscribe_by_digest(
            digest2,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(2)),
            },
        );
        let sub3_rx = handle.mailbox.subscribe_by_digest(
            digest1,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(1)),
            },
        );
        for (view, block) in [(1u64, &block1), (2, &block2)] {
            let round = Round::new(Epoch::zero(), View::new(view));
            H::propose(&mut handle, round, block).await;
            H::verify(&mut handle, round, block, &mut handles).await;

            let proposal = Proposal {
                round,
                parent: View::new(view.checked_sub(1).unwrap()),
                payload: H::commitment(block),
            };
            let notarization = H::make_notarization(proposal.clone(), &schemes, QUORUM);
            H::report_notarization(&mut handle.mailbox, notarization).await;

            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;
        }

        let received1_sub1 = sub1_rx.await.unwrap();
        let received2 = sub2_rx.await.unwrap();
        let received1_sub3 = sub3_rx.await.unwrap();

        assert_eq!(received1_sub1.digest(), digest1);
        assert_eq!(received2.digest(), digest2);
        assert_eq!(received1_sub3.digest(), digest1);
        assert_eq!(received1_sub1.height().get(), 1);
        assert_eq!(received2.height().get(), 2);
        assert_eq!(received1_sub3.height().get(), 1);
    })
}

/// Test canceled subscriptions.
pub fn subscribe_canceled_subscriptions<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let mut handles = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }
        let mut handle = handles[0].clone();

        setup_network_links(&mut oracle, &participants, LINK).await;

        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block1 = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let block2 = H::make_test_block(
            H::digest(&block1),
            H::commitment(&block1),
            Height::new(2),
            2,
            participants.len() as u16,
        );
        let digest1 = H::digest(&block1);
        let digest2 = H::digest(&block2);

        let sub1_rx = handle.mailbox.subscribe_by_digest(
            digest1,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(1)),
            },
        );
        let sub2_rx = handle.mailbox.subscribe_by_digest(
            digest2,
            DigestFallback::FetchByRound {
                round: Round::new(Epoch::zero(), View::new(2)),
            },
        );
        drop(sub1_rx);

        for (view, block) in [(1u64, &block1), (2, &block2)] {
            let round = Round::new(Epoch::zero(), View::new(view));
            H::propose(&mut handle, round, block).await;
            H::verify(&mut handle, round, block, &mut handles).await;

            let proposal = Proposal {
                round,
                parent: View::new(view.checked_sub(1).unwrap()),
                payload: H::commitment(block),
            };
            let notarization = H::make_notarization(proposal.clone(), &schemes, QUORUM);
            H::report_notarization(&mut handle.mailbox, notarization).await;

            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;
        }

        let received2 = sub2_rx.await.unwrap();
        assert_eq!(received2.digest(), digest2);
        assert_eq!(received2.height().get(), 2);
    })
}

/// Test blocks from different sources.
pub fn subscribe_blocks_from_different_sources<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let mut handles = Vec::new();
        for (i, validator) in participants.iter().enumerate() {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }
        let mut handle = handles[0].clone();

        setup_network_links(&mut oracle, &participants, LINK).await;

        let parent = Sha256::hash(&[b""]);
        let n = participants.len() as u16;
        let block1 = H::make_test_block(
            parent,
            H::genesis_parent_commitment(n),
            Height::new(1),
            1,
            n,
        );
        let block2 = H::make_test_block(
            H::digest(&block1),
            H::commitment(&block1),
            Height::new(2),
            2,
            n,
        );
        let block3 = H::make_test_block(
            H::digest(&block2),
            H::commitment(&block2),
            Height::new(3),
            3,
            n,
        );
        let block4 = H::make_test_block(
            H::digest(&block3),
            H::commitment(&block3),
            Height::new(4),
            4,
            n,
        );
        let block5 = H::make_test_block(
            H::digest(&block4),
            H::commitment(&block4),
            Height::new(5),
            5,
            n,
        );

        let sub1_rx = handle
            .mailbox
            .subscribe_by_digest(H::digest(&block1), DigestFallback::Wait);
        let sub2_rx = handle
            .mailbox
            .subscribe_by_digest(H::digest(&block2), DigestFallback::Wait);
        let sub3_rx = handle
            .mailbox
            .subscribe_by_digest(H::digest(&block3), DigestFallback::Wait);
        let sub4_rx = handle
            .mailbox
            .subscribe_by_digest(H::digest(&block4), DigestFallback::Wait);
        let sub5_rx = handle
            .mailbox
            .subscribe_by_digest(H::digest(&block5), DigestFallback::Wait);

        // Block1: Broadcasted by the actor
        H::propose(
            &mut handle,
            Round::new(Epoch::zero(), View::new(1)),
            &block1,
        )
        .await;
        context.sleep(Duration::from_millis(20)).await;

        let received1 = sub1_rx.await.unwrap();
        assert_eq!(received1.digest(), H::digest(&block1));
        assert_eq!(received1.height().get(), 1);

        // Block2: Verified by the actor
        H::propose(
            &mut handle,
            Round::new(Epoch::zero(), View::new(2)),
            &block2,
        )
        .await;
        H::verify(
            &mut handle,
            Round::new(Epoch::zero(), View::new(2)),
            &block2,
            &mut handles,
        )
        .await;

        let received2 = sub2_rx.await.unwrap();
        assert_eq!(received2.digest(), H::digest(&block2));
        assert_eq!(received2.height().get(), 2);

        // Block3: Notarized by the actor
        let proposal3 = Proposal {
            round: Round::new(Epoch::zero(), View::new(3)),
            parent: View::new(2),
            payload: H::commitment(&block3),
        };
        let notarization3 = H::make_notarization(proposal3.clone(), &schemes, QUORUM);
        H::report_notarization(&mut handle.mailbox, notarization3).await;
        H::propose(
            &mut handle,
            Round::new(Epoch::zero(), View::new(3)),
            &block3,
        )
        .await;
        H::verify(
            &mut handle,
            Round::new(Epoch::zero(), View::new(3)),
            &block3,
            &mut handles,
        )
        .await;

        let received3 = sub3_rx.await.unwrap();
        assert_eq!(received3.digest(), H::digest(&block3));
        assert_eq!(received3.height().get(), 3);

        // Block4: Finalized by the actor
        let finalization4 = H::make_finalization(
            Proposal {
                round: Round::new(Epoch::zero(), View::new(4)),
                parent: View::new(3),
                payload: H::commitment(&block4),
            },
            &schemes,
            QUORUM,
        );
        H::report_finalization(&mut handle.mailbox, finalization4).await;
        H::propose(
            &mut handle,
            Round::new(Epoch::zero(), View::new(4)),
            &block4,
        )
        .await;
        H::verify(
            &mut handle,
            Round::new(Epoch::zero(), View::new(4)),
            &block4,
            &mut handles,
        )
        .await;

        let received4 = sub4_rx.await.unwrap();
        assert_eq!(received4.digest(), H::digest(&block4));
        assert_eq!(received4.height().get(), 4);

        // Block5: Finalized by the actor with notarization
        let proposal5 = Proposal {
            round: Round::new(Epoch::zero(), View::new(5)),
            parent: View::new(4),
            payload: H::commitment(&block5),
        };
        let notarization5 = H::make_notarization(proposal5.clone(), &schemes, QUORUM);
        H::report_notarization(&mut handle.mailbox, notarization5).await;
        let finalization5 = H::make_finalization(proposal5, &schemes, QUORUM);
        H::report_finalization(&mut handle.mailbox, finalization5).await;
        H::propose(
            &mut handle,
            Round::new(Epoch::zero(), View::new(5)),
            &block5,
        )
        .await;
        H::verify(
            &mut handle,
            Round::new(Epoch::zero(), View::new(5)),
            &block5,
            &mut handles,
        )
        .await;

        let received5 = sub5_rx.await.unwrap();
        assert_eq!(received5.digest(), H::digest(&block5));
        assert_eq!(received5.height().get(), 5);
    })
}

/// Test basic get_info queries for present and missing data.
pub fn get_info_basic_queries_present_and_missing<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Initially, no latest
        assert!(handle.mailbox.get_info(Identifier::Latest).await.is_none());

        // The genesis anchor is stored as a finalized block without a finalization row.
        let genesis = H::genesis_block(participants.len() as u16);
        let genesis_digest = H::digest(&genesis);
        assert_eq!(
            handle.mailbox.get_info(Height::zero()).await,
            Some((Height::zero(), genesis_digest))
        );
        assert_eq!(
            handle.mailbox.get_info(&genesis_digest).await,
            Some((Height::zero(), genesis_digest))
        );

        // Before finalization, specific height returns None
        assert!(handle.mailbox.get_info(Height::new(1)).await.is_none());

        // Create and verify a block, then finalize it
        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let digest = H::digest(&block);
        let commitment = H::commitment(&block);
        let round = Round::new(Epoch::zero(), View::new(1));

        H::propose(&mut handle, round, &block).await;
        context.sleep(LINK.latency).await;

        let proposal = Proposal {
            round,
            parent: View::zero(),
            payload: commitment,
        };
        let finalization = H::make_finalization(proposal, &schemes, QUORUM);
        H::report_finalization(&mut handle.mailbox, finalization).await;

        // Latest should now be the finalized block
        assert_eq!(
            handle.mailbox.get_info(Identifier::Latest).await,
            Some((Height::new(1), digest))
        );

        // Height 1 now present
        assert_eq!(
            handle.mailbox.get_info(Height::new(1)).await,
            Some((Height::new(1), digest))
        );

        // Commitment should map to its height
        assert_eq!(
            handle.mailbox.get_info(&digest).await,
            Some((Height::new(1), digest))
        );

        // Missing height
        assert!(handle.mailbox.get_info(Height::new(2)).await.is_none());

        // Missing commitment
        let missing = Sha256::hash(&[b"missing"]);
        assert!(handle.mailbox.get_info(&missing).await.is_none());
    })
}

/// Test get_info latest progression with multiple finalizations.
pub fn get_info_latest_progression_multiple_finalizations<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let mut digests = Vec::new();

        for i in 1..=5u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i));

            H::propose(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;

            // Latest should always point to most recently finalized
            assert_eq!(
                handle.mailbox.get_info(Identifier::Latest).await,
                Some((Height::new(i), digest))
            );

            parent = digest;
            parent_commitment = commitment;
            digests.push(digest);
        }

        // Verify each height is accessible
        for (i, digest) in digests.iter().enumerate() {
            let height = Height::new(i as u64 + 1);
            assert_eq!(
                handle.mailbox.get_info(height).await,
                Some((height, *digest))
            );
        }
    })
}

/// Test get_block by height and latest.
pub fn get_block_by_height_and_latest<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Initially, no blocks
        assert!(
            handle
                .mailbox
                .get_block(Identifier::Height(Height::new(1)))
                .await
                .is_none()
        );
        assert!(handle.mailbox.get_block(Identifier::Latest).await.is_none());

        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let mut blocks = Vec::new();

        for i in 1..=3u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i));

            H::propose(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;

            parent = digest;
            parent_commitment = commitment;
            blocks.push((digest, block));
        }

        // Verify each block by height
        for (i, (digest, _block)) in blocks.iter().enumerate() {
            let height = Height::new(i as u64 + 1);
            let fetched = handle
                .mailbox
                .get_block(Identifier::Height(height))
                .await
                .unwrap();
            assert_eq!(fetched.digest(), *digest);
            assert_eq!(fetched.height(), height);
        }

        // Latest should be last block
        let latest = handle.mailbox.get_block(Identifier::Latest).await.unwrap();
        assert_eq!(latest.digest(), blocks[2].0);
        assert_eq!(latest.height(), Height::new(3));

        // Missing height
        assert!(
            handle
                .mailbox
                .get_block(Identifier::Height(Height::new(10)))
                .await
                .is_none()
        );
    })
}

/// Test get_block by commitment from various sources.
pub fn get_block_by_commitment_from_sources_and_missing<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Create and finalize a block
        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let digest = H::digest(&block);
        let commitment = H::commitment(&block);
        let round = Round::new(Epoch::zero(), View::new(1));

        H::propose(&mut handle, round, &block).await;
        context.sleep(LINK.latency).await;

        let proposal = Proposal {
            round,
            parent: View::zero(),
            payload: commitment,
        };
        let finalization = H::make_finalization(proposal, &schemes, QUORUM);
        H::report_finalization(&mut handle.mailbox, finalization).await;

        // Get by commitment
        let fetched = handle.mailbox.get_block(&digest).await.unwrap();
        assert_eq!(fetched.digest(), digest);
        assert_eq!(fetched.height(), Height::new(1));

        // Missing commitment
        let missing = Sha256::hash(&[b"missing"]);
        assert!(handle.mailbox.get_block(&missing).await.is_none());
    })
}

/// Test get_finalization by height.
pub fn get_finalization_by_height<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Initially, no finalization
        assert!(
            handle
                .mailbox
                .get_finalization(Height::new(1))
                .await
                .is_none()
        );

        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);

        for i in 1..=3u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i));

            H::propose(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal.clone(), &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;

            // Verify finalization is retrievable
            let fin = handle
                .mailbox
                .get_finalization(Height::new(i))
                .await
                .unwrap();
            assert_eq!(fin.proposal.payload, commitment);
            assert_eq!(fin.round().view(), View::new(i));

            parent = digest;
            parent_commitment = commitment;
        }

        // Missing height
        assert!(
            handle
                .mailbox
                .get_finalization(Height::new(10))
                .await
                .is_none()
        );
    })
}

/// Test hint_finalized triggers fetch.
pub fn hint_finalized_triggers_fetch<H: TestHarness>() {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(42)
            .with_timeout(Some(Duration::from_secs(60))),
    );
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        // Set up two validators
        let setup0 = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let app0 = setup0.application;
        let mut handle0 = ValidatorHandle {
            mailbox: setup0.mailbox,
            extra: setup0.extra,
        };

        let setup1 = H::setup_validator(
            context.child("validator").with_attribute("index", 1),
            &mut oracle,
            participants[1].clone(),
            ConstantProvider::new(schemes[1].clone()),
        )
        .await;
        let handle1: ValidatorHandle<H> = ValidatorHandle {
            mailbox: setup1.mailbox,
            extra: setup1.extra,
        };

        // Add links between validators
        setup_network_links(&mut oracle, &participants[..2], LINK).await;

        // Validator 0: Create and finalize blocks 1-5
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        for i in 1..=5u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::new(0), View::new(i));

            H::propose(&mut handle0, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle0.mailbox, finalization).await;

            parent = digest;
            parent_commitment = commitment;
        }

        // Wait for validator 0 to process all blocks
        while app0.tip().map(|(height, _)| height) != Some(Height::new(5)) {
            context.sleep(Duration::from_millis(10)).await;
        }

        // Validator 1 should not have block 5 yet
        assert!(
            handle1
                .mailbox
                .get_finalization(Height::new(5))
                .await
                .is_none()
        );

        // Validator 1: hint that block 5 is finalized, targeting validator 0
        handle1
            .mailbox
            .hint_finalized(Height::new(5), NonEmptyVec::new(participants[0].clone()));

        // Wait for the fetch to complete
        while handle1
            .mailbox
            .get_finalization(Height::new(5))
            .await
            .is_none()
        {
            context.sleep(Duration::from_millis(10)).await;
        }

        // Verify validator 1 now has the finalization
        let finalization = handle1
            .mailbox
            .get_finalization(Height::new(5))
            .await
            .expect("finalization should be fetched");
        assert_eq!(finalization.proposal.round.view(), View::new(5));
    })
}

/// Test ancestry stream.
pub fn ancestry_stream<H: TestHarness>()
where
    Mailbox<S, H::Variant>: BlockProvider<Block = H::ApplicationBlock>,
{
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let me = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            me,
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Finalize blocks at heights 1-5
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        for i in 1..=5u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i));

            H::propose(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;

            parent = digest;
            parent_commitment = commitment;
        }

        // Stream from latest -> height 1
        let (_, commitment) = handle.mailbox.get_info(Identifier::Latest).await.unwrap();
        let fetch_duration = Timed::new(context.histogram(
            "ancestor_fetch_duration",
            "Histogram of time taken to fetch a block via the ancestry stream, in seconds",
            Buckets::LOCAL,
        ));
        let ancestry = handle
            .mailbox
            .ancestry(
                Arc::new(context.child("ancestor_stream")),
                (DigestFallback::Wait, commitment),
                fetch_duration,
            )
            .await
            .unwrap();

        // Consume the known finalized range. The stream may keep waiting for
        // an older parent while that parent can still become available.
        let blocks = ancestry.take(5).collect::<Vec<_>>().await;

        // Ensure correct delivery order: 5,4,3,2,1
        assert_eq!(blocks.len(), 5);
        (0..5).for_each(|i| {
            assert_eq!(blocks[i].height().get(), 5 - i as u64);
        });
    })
}

/// Test finalize same height different views.
pub fn finalize_same_height_different_views<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        // Set up two validators
        let mut handles = Vec::new();
        for (i, validator) in participants.iter().enumerate().take(2) {
            let setup = H::setup_validator(
                context.child("validator").with_attribute("index", i),
                &mut oracle,
                validator.clone(),
                ConstantProvider::new(schemes[i].clone()),
            )
            .await;
            handles.push(ValidatorHandle {
                mailbox: setup.mailbox,
                extra: setup.extra,
            });
        }

        // Create block at height 1
        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let digest = H::digest(&block);
        let commitment = H::commitment(&block);

        // Both validators receive the block
        for handle in handles.iter_mut() {
            H::propose(handle, Round::new(Epoch::new(0), View::new(1)), &block).await;
        }
        context.sleep(LINK.latency).await;

        // Validator 0: Finalize with view 1
        let proposal_v1 = Proposal {
            round: Round::new(Epoch::new(0), View::new(1)),
            parent: View::new(0),
            payload: commitment,
        };
        let notarization_v1 = H::make_notarization(proposal_v1.clone(), &schemes, QUORUM);
        let finalization_v1 = H::make_finalization(proposal_v1.clone(), &schemes, QUORUM);
        H::report_notarization(&mut handles[0].mailbox, notarization_v1.clone()).await;
        H::report_finalization(&mut handles[0].mailbox, finalization_v1.clone()).await;

        // Validator 1: Finalize with view 2 (simulates receiving finalization from different view)
        let proposal_v2 = Proposal {
            round: Round::new(Epoch::new(0), View::new(2)), // Different view
            parent: View::new(0),
            payload: commitment, // Same block
        };
        let notarization_v2 = H::make_notarization(proposal_v2.clone(), &schemes, QUORUM);
        let finalization_v2 = H::make_finalization(proposal_v2.clone(), &schemes, QUORUM);
        H::report_notarization(&mut handles[1].mailbox, notarization_v2.clone()).await;
        H::report_finalization(&mut handles[1].mailbox, finalization_v2.clone()).await;

        // Wait for finalization processing
        context.sleep(Duration::from_millis(100)).await;

        // Verify both validators stored the block correctly
        let block0 = handles[0].mailbox.get_block(Height::new(1)).await.unwrap();
        let block1 = handles[1].mailbox.get_block(Height::new(1)).await.unwrap();
        assert_eq!(block0.digest(), digest);
        assert_eq!(block1.digest(), digest);

        // Verify both validators have finalizations stored
        let fin0 = handles[0]
            .mailbox
            .get_finalization(Height::new(1))
            .await
            .unwrap();
        let fin1 = handles[1]
            .mailbox
            .get_finalization(Height::new(1))
            .await
            .unwrap();

        // Verify the finalizations have the expected different views
        assert_eq!(fin0.proposal.payload, commitment);
        assert_eq!(fin0.round().view(), View::new(1));
        assert_eq!(fin1.proposal.payload, commitment);
        assert_eq!(fin1.round().view(), View::new(2));

        // Both validators can retrieve block by height
        assert_eq!(
            handles[0].mailbox.get_info(Height::new(1)).await,
            Some((Height::new(1), digest))
        );
        assert_eq!(
            handles[1].mailbox.get_info(Height::new(1)).await,
            Some((Height::new(1), digest))
        );

        // Test that a validator receiving BOTH finalizations handles it correctly
        H::report_finalization(&mut handles[0].mailbox, finalization_v2.clone()).await;
        H::report_finalization(&mut handles[1].mailbox, finalization_v1.clone()).await;

        // A height lookup can hit the original certificate before the actor handles
        // the second report. Each actor answers this request in mailbox order.
        for handle in &handles {
            let _ = handle.mailbox.get_processed().await;
        }

        // Validator 0 should still have the original finalization (v1)
        let fin0_after = handles[0]
            .mailbox
            .get_finalization(Height::new(1))
            .await
            .unwrap();
        assert_eq!(fin0_after.round().view(), View::new(1));

        // Validator 1 should still have the original finalization (v2)
        let fin1_after = handles[1]
            .mailbox
            .get_finalization(Height::new(1))
            .await
            .unwrap();
        assert_eq!(fin1_after.round().view(), View::new(2));
    })
}

/// Test init processed height.
pub fn init_processed_height<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        let validator = participants[0].clone();

        // First session: create validator and finalize some blocks
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let app = setup.application;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };
        let initial_height = setup.height;

        // Initially no block has been durably acknowledged.
        assert_eq!(initial_height, None);

        // Finalize blocks 1-5
        let mut parent = Sha256::hash(&[b""]);
        let mut parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        for i in 1..=5u64 {
            let block = H::make_test_block(
                parent,
                parent_commitment,
                Height::new(i),
                i,
                participants.len() as u16,
            );
            let digest = H::digest(&block);
            let commitment = H::commitment(&block);
            let round = Round::new(Epoch::zero(), View::new(i));

            H::propose(&mut handle, round, &block).await;
            context.sleep(LINK.latency).await;

            let proposal = Proposal {
                round,
                parent: View::new(i - 1),
                payload: commitment,
            };
            let finalization = H::make_finalization(proposal, &schemes, QUORUM);
            H::report_finalization(&mut handle.mailbox, finalization).await;

            parent = digest;
            parent_commitment = commitment;
        }

        // Wait for application to process all blocks
        while app.tip().map(|(height, _)| height) != Some(Height::new(5)) {
            context.sleep(Duration::from_millis(10)).await;
        }

        // Drop the handle to simulate shutdown
        drop(handle);

        // Second session: create new validator instance, should recover processed height
        let setup2 = H::setup_validator(
            context
                .child("validator_restart")
                .with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let recovered_height = setup2.height;

        // Should have recovered to height 5
        assert_eq!(recovered_height, Some(Height::new(5)));
    })
}

/// Test broadcast caches block.
pub fn broadcast_caches_block<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(60));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(1),
            participants.clone(),
            1024 * 1024,
        )
        .await;

        // Set up one validator
        let validator = participants[0].clone();
        let setup = H::setup_validator(
            context.child("validator").with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox,
            extra: setup.extra,
        };

        // Create block at height 1
        let parent = Sha256::hash(&[b""]);
        let parent_commitment = H::genesis_parent_commitment(participants.len() as u16);
        let block = H::make_test_block(
            parent,
            parent_commitment,
            Height::new(1),
            1,
            participants.len() as u16,
        );
        let digest = H::digest(&block);
        let commitment = H::commitment(&block);

        // Broadcast the block
        H::propose(&mut handle, Round::new(Epoch::new(0), View::new(1)), &block).await;

        // Ensure the block is cached and retrievable
        handle
            .mailbox
            .get_block(&digest)
            .await
            .expect("block should be cached after broadcast");

        // Restart marshal, removing any in-memory cache
        drop(handle);
        setup.actor_handle.abort();
        let _ = setup.actor_handle.await;
        let setup2 = H::setup_validator(
            context
                .child("validator_restart")
                .with_attribute("index", 0),
            &mut oracle,
            validator.clone(),
            ConstantProvider::new(schemes[0].clone()),
        )
        .await;
        let mut handle2: ValidatorHandle<H> = ValidatorHandle {
            mailbox: setup2.mailbox,
            extra: setup2.extra,
        };

        // Put a notarization into the cache to re-initialize the ephemeral cache for the
        // first epoch.
        let notarization = H::make_notarization(
            Proposal {
                round: Round::new(Epoch::new(0), View::new(1)),
                parent: View::new(0),
                payload: commitment,
            },
            &schemes,
            QUORUM,
        );
        H::report_notarization(&mut handle2.mailbox, notarization).await;

        // Ensure the block is cached and retrievable
        handle2
            .mailbox
            .get_block(&digest)
            .await
            .expect("block should be cached after broadcast");
    })
}

/// The working block type of a harness's marshal variant.
pub type VariantBlock<H> = <<H as TestHarness>::Variant as Variant>::Block;

/// The stored block type of a harness's marshal variant.
pub type StoredBlock<H> = <<H as TestHarness>::Variant as Variant>::StoredBlock;

/// A block of a test chain and its finalization.
pub type Finalized<H> = (
    <H as TestHarness>::TestBlock,
    Finalization<S, <H as TestHarness>::Commitment>,
);

/// The configuration of an actor started by [`start_actor`].
pub type ActorConfig<H> = Config<
    P,
    FixedEpocher,
    Sequential,
    <H as TestHarness>::ApplicationBlock,
    VariantBlock<H>,
    <H as TestHarness>::Commitment,
>;

/// The archives behind the finalized stores of an actor started by [`start_actor`].
///
/// A case opens the stores, seeds them through [`Blocks`] and [`Certificates`], wraps them if
/// it needs to hold or observe their calls, and passes them to [`start_actor`].
pub trait Stores<H: TestHarness, E = deterministic::Context> {
    /// The store of finalizations by height.
    type Certificates: Certificates<BlockDigest = D, Commitment = H::Commitment, Verifier = S>;

    /// The store of finalized blocks.
    type Blocks: Blocks<Block = StoredBlock<H>>;

    /// Opens both stores under `partition_prefix`.
    fn open(
        context: &E,
        partition_prefix: &str,
    ) -> impl Future<Output = (Self::Certificates, Self::Blocks)> + Send;
}

/// Prunable archives with ten heights per section.
pub struct Prunable;

impl<H: TestHarness, E: commonware_storage::Context> Stores<H, E> for Prunable {
    type Certificates = prunable::Archive<EightCap, E, D, Finalization<S, H::Commitment>>;
    type Blocks = prunable::Archive<EightCap, E, D, StoredBlock<H>>;

    async fn open(context: &E, partition_prefix: &str) -> (Self::Certificates, Self::Blocks) {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let certificates = prunable::Archive::init(
            context.child("finalizations_by_height"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-fbh-metadata"),
                key_partition: format!("{partition_prefix}-fbh-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-fbh-value"),
                compression: None,
                codec_config: S::certificate_codec_config_unbounded(),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalizations archive");
        let blocks = prunable::Archive::init(
            context.child("finalized_blocks"),
            prunable::Config {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-fb-metadata"),
                key_partition: format!("{partition_prefix}-fb-key"),
                key_page_cache: page_cache,
                value_partition: format!("{partition_prefix}-fb-value"),
                compression: None,
                codec_config: (),
                items_per_section: NZU64!(10),
                key_write_buffer: NZUsize!(1024),
                value_write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        (certificates, blocks)
    }
}

/// [`Prunable`] archives whose finalization ranges are listed in descending order.
pub struct Descending;

impl<H: TestHarness> Stores<H> for Descending {
    type Certificates = DescendingRanges<<Prunable as Stores<H>>::Certificates>;
    type Blocks = <Prunable as Stores<H>>::Blocks;

    async fn open(
        context: &deterministic::Context,
        partition_prefix: &str,
    ) -> (Self::Certificates, Self::Blocks) {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(context, partition_prefix).await;
        (DescendingRanges(certificates), blocks)
    }
}

/// Immutable archives in the partitions [`TestHarness::setup_validator_with`] opens for the same
/// prefix, so a case can seed them and start a validator on them.
pub struct Immutable;

impl<H: TestHarness> Stores<H> for Immutable {
    type Certificates =
        immutable::Archive<deterministic::Context, D, Finalization<S, H::Commitment>>;
    type Blocks = immutable::Archive<deterministic::Context, D, StoredBlock<H>>;

    async fn open(
        context: &deterministic::Context,
        partition_prefix: &str,
    ) -> (Self::Certificates, Self::Blocks) {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let certificates = immutable::Archive::init(
            context.child("finalizations_by_height"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-finalizations-by-height-metadata"),
                freezer_table_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-table"
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-key"
                ),
                freezer_key_page_cache: page_cache.clone(),
                freezer_value_partition: format!(
                    "{partition_prefix}-finalizations-by-height-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalizations-by-height-ordinal"),
                items_per_section: NZU64!(10),
                codec_config: S::certificate_codec_config_unbounded(),
                replay_buffer: NZUsize!(1024),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalizations archive");
        let blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            immutable::Config {
                metadata_partition: format!("{partition_prefix}-finalized_blocks-metadata"),
                freezer_table_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-table"
                ),
                freezer_table_initial_size: 64,
                freezer_table_resize_frequency: NZU8!(10),
                freezer_table_resize_chunk_size: NZU32!(10),
                freezer_key_partition: format!("{partition_prefix}-finalized_blocks-freezer-key"),
                freezer_key_page_cache: page_cache,
                freezer_value_partition: format!(
                    "{partition_prefix}-finalized_blocks-freezer-value"
                ),
                freezer_value_target_size: 1024,
                freezer_value_compression: None,
                ordinal_partition: format!("{partition_prefix}-finalized_blocks-ordinal"),
                items_per_section: NZU64!(10),
                codec_config: (),
                replay_buffer: NZUsize!(1024),
                freezer_key_write_buffer: NZUsize!(1024),
                freezer_value_write_buffer: NZUsize!(1024),
                ordinal_write_buffer: NZUsize!(1024),
            },
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        (certificates, blocks)
    }
}

/// Builds the configuration [`start_actor`] takes, with the limits every harness uses.
pub fn actor_config<H: TestHarness>(
    partition_prefix: &str,
    provider: P,
    max_pending_acks: NonZeroUsize,
) -> ActorConfig<H> {
    Config {
        provider,
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start: Start::Genesis(H::genesis_block(NUM_VALIDATORS as u16).into()),
        mailbox_size: NZUsize!(100),
        view_retention: ViewDelta::new(10),
        max_repair: NZUsize!(10),
        max_pending_acks,
        block_codec_config: (),
        partition_prefix: partition_prefix.to_string(),
        prunable_items_per_section: NZU64!(10),
        replay_buffer: NZUsize!(1024),
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        strategy: Sequential,
    }
}

/// A marshal actor started by [`start_actor`].
pub struct Marshal<H: TestHarness> {
    /// Mailbox of the running actor.
    pub mailbox: Mailbox<S, H::Variant>,
    /// Records the actor's requests and holds its handler, so a case can deliver responses
    /// through it.
    pub resolver: RecordingResolver<H::Commitment>,
    /// Runs the actor until aborted.
    pub handle: Handle<()>,
    /// Floor the actor recovered from its stores at startup.
    pub floor: Floor,
}

/// Starts marshal on the stores a case supplies, with a resolver that records requests without
/// answering them.
///
/// The stores are the hook for a case that needs more than the archives. It opens them with
/// [`Stores::open`], seeds them, wraps either one, for example in [`WithheldSync`],
/// [`Recording`] or [`PacedStore`], keeps the handles the wrapper exposes, and passes the
/// result here. A case that needs a buffer passes one, and the others pass `None`.
///
/// The actor runs under the `actor` child of `context` and the resolver under its `resolver`
/// child.
pub async fn start_actor<H, E, FC, FB>(
    context: &E,
    certificates: FC,
    blocks: FB,
    config: ActorConfig<H>,
    application: impl Reporter<Activity = Update<H::ApplicationBlock>>,
    buffer: Option<HeldBlocks<H>>,
) -> Marshal<H>
where
    H: TestHarness,
    E: CryptoRng + Spawner + Metrics + Clock + Storage,
    FC: Certificates<BlockDigest = D, Commitment = H::Commitment, Verifier = S>,
    FB: Blocks<Block = StoredBlock<H>>,
{
    let (actor, mailbox, floor) = Actor::<_, H::Variant, _, _, _, _, _>::init(
        context.child("actor"),
        certificates,
        blocks,
        config,
    )
    .await;
    let (resolver_rx, resolver) = RecordingResolver::holding(context.child("resolver"));
    let handle = match buffer {
        Some(buffer) => actor.start(application, buffer, (resolver_rx, resolver.clone())),
        None => actor.start_unbuffered(application, (resolver_rx, resolver.clone())),
    };
    Marshal {
        mailbox,
        resolver,
        handle,
        floor,
    }
}

/// A subscription to a [`HeldBlocks`] buffer, by digest and, if given, by commitment.
type HeldWaiter<H> = (
    D,
    Option<<H as TestHarness>::Commitment>,
    oneshot::Sender<VariantBlock<H>>,
);

/// A buffer that serves the blocks a case inserted. It resolves subscriptions only when built with
/// [`Self::announcing`].
pub struct HeldBlocks<H: TestHarness> {
    blocks: Arc<Mutex<Vec<VariantBlock<H>>>>,
    /// Blocks that arrive right after the first lookup by their commitment.
    late: Arc<Mutex<Vec<VariantBlock<H>>>>,
    /// Open subscriptions, or `None` if the buffer does not announce blocks.
    waiters: Option<Arc<Mutex<Vec<HeldWaiter<H>>>>>,
}

impl<H: TestHarness> Clone for HeldBlocks<H> {
    fn clone(&self) -> Self {
        Self {
            blocks: self.blocks.clone(),
            late: self.late.clone(),
            waiters: self.waiters.clone(),
        }
    }
}

impl<H: TestHarness> Default for HeldBlocks<H> {
    fn default() -> Self {
        Self {
            blocks: Arc::default(),
            late: Arc::default(),
            waiters: None,
        }
    }
}

impl<H: TestHarness> HeldBlocks<H> {
    /// Builds a buffer that resolves a subscription when its block is inserted.
    pub fn announcing() -> Self {
        Self {
            waiters: Some(Arc::default()),
            ..Self::default()
        }
    }

    /// Makes `block` available to marshal and resolves the subscriptions it matches.
    pub fn insert(&self, block: H::TestBlock) {
        self.blocks.lock().push(block.clone().into());
        self.deliver(block);
    }

    /// Resolves the subscriptions `block` matches and does not keep it, as a buffer does for a
    /// block from a peer that may not fill it.
    pub fn deliver(&self, block: H::TestBlock) {
        let block: VariantBlock<H> = block.into();
        let Some(waiters) = &self.waiters else {
            return;
        };
        let commitment = <H::Variant as Variant>::commitment(&block);
        let matched = waiters
            .lock()
            .extract_if(.., |(digest, expected, _)| {
                *digest == block.digest() && expected.is_none_or(|expected| expected == commitment)
            })
            .collect::<Vec<_>>();
        for (_, _, waiter) in matched {
            waiter.send_lossy(block.clone());
        }
    }

    fn subscribe(
        &self,
        digest: D,
        commitment: Option<H::Commitment>,
    ) -> Option<oneshot::Receiver<VariantBlock<H>>> {
        let waiters = self.waiters.as_ref()?;
        let (waiter, receiver) = oneshot::channel();
        waiters.lock().push((digest, commitment, waiter));
        Some(receiver)
    }

    /// Makes `block` available once a lookup by its commitment has missed it.
    pub fn insert_after_miss(&self, block: H::TestBlock) {
        self.late.lock().push(block.into());
    }
}

impl<H: TestHarness> Buffer<H::Variant> for HeldBlocks<H> {
    type Name = K;

    async fn find_by_digest(&self, digest: D) -> Option<VariantBlock<H>> {
        self.blocks
            .lock()
            .iter()
            .find(|block| block.digest() == digest)
            .cloned()
    }

    async fn find_by_commitment(&self, commitment: H::Commitment) -> Option<VariantBlock<H>> {
        let matches =
            |block: &VariantBlock<H>| <H::Variant as Variant>::commitment(block) == commitment;
        let mut blocks = self.blocks.lock();
        let found = blocks.iter().find(|block| matches(block)).cloned();
        blocks.extend(self.late.lock().extract_if(.., |block| matches(block)));
        found
    }

    fn subscribe_by_digest(&self, digest: D) -> Option<oneshot::Receiver<VariantBlock<H>>> {
        self.subscribe(digest, None)
    }

    fn subscribe_by_commitment(
        &self,
        commitment: H::Commitment,
    ) -> Option<oneshot::Receiver<VariantBlock<H>>> {
        let digest = <H::Variant as Variant>::commitment_to_inner(commitment);
        self.subscribe(digest, Some(commitment))
    }

    fn send(&self, _round: Round, _block: VariantBlock<H>, _recipients: Recipients<K>) {}
}

/// Encodes the application block that a working block carries, so two blocks can be compared in
/// full and not by digest alone.
pub fn application_encoding<H: TestHarness>(block: VariantBlock<H>) -> bytes::Bytes {
    <H::Variant as Variant>::into_shared(block).inner().encode()
}

/// Converts a test block to the form the block store holds.
pub fn stored_block<H: TestHarness>(block: &H::TestBlock) -> StoredBlock<H> {
    let block: VariantBlock<H> = block.clone().into();
    block.into()
}

/// Writes `blocks` and the finalizations of `finalized` straight into the stores under
/// `partition_prefix`, syncs both and closes them. A block seeded this way has nothing in
/// marshal's cache. No other handle to the stores may be open.
pub async fn seed_stores<H: TestHarness, St: Stores<H>>(
    context: &deterministic::Context,
    partition_prefix: &str,
    blocks: &[&H::TestBlock],
    finalized: &[&Finalized<H>],
) {
    let (mut certificates, mut archive) = St::open(context, partition_prefix).await;
    for block in blocks {
        archive = archive
            .put(H::digest(block), &stored_block::<H>(block))
            .await
            .expect("seeded block must be stored");
    }
    let archive = archive.sync().await.expect("seeded blocks must sync");
    for (block, finalization) in finalized {
        certificates = certificates
            .put(H::height(block), H::digest(block), finalization)
            .await
            .expect("seeded finalization must be stored");
    }
    let certificates = certificates
        .sync()
        .await
        .expect("seeded finalizations must sync");

    // Every seeded entry is readable before the stores close.
    for block in blocks {
        assert!(has_block(&archive, H::height(block)).await);
    }
    for (block, _) in finalized {
        assert!(certificates.has(H::height(block)).await.unwrap());
    }
}

/// Stores `block` straight into the prunable block archive with no finalization and nothing
/// cached, as a block that marshal did not write. No other handle to the archive may be open.
pub async fn seed_uncached_block<H: TestHarness>(
    context: &deterministic::Context,
    partition_prefix: &str,
    block: &H::TestBlock,
) {
    seed_stores::<H, Prunable>(context, partition_prefix, &[block], &[]).await;
}

/// Returns whether `blocks` holds a readable block at `height`.
pub async fn has_block<FB: Blocks>(blocks: &FB, height: Height) -> bool {
    blocks
        .get(ArchiveID::Index(height.get()))
        .await
        .expect("block lookup must succeed")
        .is_some()
}

/// Replaces the application metadata with a store that holds `height` as the processed height
/// and, when given, `round` as the round floor. The store holds no epoch cutoff, so a restart
/// derives any higher floor from the archives and the epocher.
pub async fn seed_processed_height(
    context: deterministic::Context,
    partition_prefix: &str,
    height: Height,
    round: Option<Round>,
) {
    let mut metadata: Metadata<deterministic::Context, U64, UInt<u64>> = Metadata::init(
        context.child("seed_application_metadata"),
        metadata::Config {
            partition: format!("{partition_prefix}-application-metadata"),
            codec_config: (),
        },
    )
    .await
    .expect("failed to initialize application metadata for seeded restart state");
    metadata.clear();
    metadata.put(U64::new(0xFF), UInt(height.get()));
    if let Some(round) = round {
        metadata.put(U64::new(0xFE), UInt(round.epoch().get()));
        metadata.put(U64::new(0xFD), UInt(round.view().get()));
    }
    metadata
        .sync()
        .await
        .expect("failed to sync seeded application metadata");
}

/// Opens marshal's cache under `partition_prefix`, so a case can seed it before the actor starts.
pub(crate) async fn seed_cache<H: TestHarness>(
    context: deterministic::Context,
    partition_prefix: &str,
) -> cache::Manager<deterministic::Context, H::Variant, S> {
    cache::Manager::init(
        context.child("seed_cache"),
        cache::Config {
            partition_prefix: format!("{partition_prefix}-cache"),
            prunable_items_per_section: NZU64!(10),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        },
        (),
        (),
    )
    .await
}

/// Puts the finalization of `finalized` into marshal's cache under `partition_prefix` and
/// closes the cache. The actor must not be running.
pub async fn seed_cached_finalization<H: TestHarness>(
    context: deterministic::Context,
    partition_prefix: &str,
    (block, finalization): &Finalized<H>,
) {
    drop(
        seed_cache::<H>(context, partition_prefix)
            .await
            .put_finalization(finalization.round(), H::digest(block), finalization)
            .await,
    );
}

/// Reopens marshal's cache under `partition_prefix` and checks that it holds the finalization of
/// `finalized`. The actor must not be running.
pub async fn assert_cached_finalization<H: TestHarness>(
    context: deterministic::Context,
    partition_prefix: &str,
    (block, finalization): &Finalized<H>,
) {
    let cache = seed_cache::<H>(context, partition_prefix)
        .await
        .load_persisted_epochs()
        .await;
    assert_eq!(
        cache.get_finalization_for(H::digest(block)).await.as_ref(),
        Some(finalization),
        "the finalization must be in the cache before marshal starts"
    );
}

/// Poll `cond` on a 10ms tick until it returns true, panicking on timeout.
pub async fn wait_until<F: FnMut() -> bool>(
    context: &deterministic::Context,
    deadline: Duration,
    label: &str,
    mut cond: F,
) {
    let start = context.current();
    while !cond() {
        if context.current().duration_since(start).unwrap_or_default() > deadline {
            panic!("{label} did not hold within {deadline:?}");
        }
        context.sleep(Duration::from_millis(10)).await;
    }
}

/// Parse the `processed_height` gauge value from a prometheus-encoded
/// metrics dump produced by `Metrics::encode`. Looks for any line of the
/// form `<prefix>processed_height <value>` or
/// `<prefix>processed_height{labels} <value>`.
pub fn parse_processed_height(metrics: &str) -> Option<u64> {
    for line in metrics.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }

        let Some(idx) = line.find("processed_height") else {
            continue;
        };
        let mut rest = &line[idx + "processed_height".len()..];
        if let Some(labeled) = rest.strip_prefix('{') {
            let Some(labels_end) = labeled.find('}') else {
                continue;
            };
            rest = &labeled[labels_end + 1..];
        }
        if rest.chars().next().is_some_and(char::is_whitespace) {
            let value = rest.split_whitespace().next()?;
            return value.parse().ok();
        }
    }
    None
}

/// Builds a consecutive chain above genesis with one finalization per block.
pub fn finalized_chain<H: TestHarness, const N: usize>(schemes: &[S]) -> [Finalized<H>; N] {
    // Block one extends genesis and each later block extends the one before it. Each block is
    // finalized in the view equal to its height.
    let genesis = H::genesis_block(NUM_VALIDATORS as u16);
    let mut parent = (H::digest(&genesis), H::commitment(&genesis));
    std::array::from_fn(|index| {
        let view = index as u64 + 1;
        let round = Round::new(Epoch::zero(), View::new(view));
        let block = H::make_test_block(
            parent.0,
            parent.1,
            Height::new(view),
            view * 100,
            NUM_VALIDATORS as u16,
        );
        let finalization = H::make_finalization(
            Proposal::new(round, View::new(view - 1), H::commitment(&block)),
            schemes,
            QUORUM,
        );
        parent = (H::digest(&block), H::commitment(&block));
        (block, finalization)
    })
}

/// Encodes the response a peer gives for the finalization at a height, which carries the
/// finalization and its block.
pub fn finalized_response<H: TestHarness>(
    block: &H::TestBlock,
    finalization: &Finalization<S, H::Commitment>,
) -> bytes::Bytes {
    let shared = <H::Variant as Variant>::into_shared(block.clone().into());
    (finalization.clone(), shared).encode()
}

/// Hands marshal a peer's response to the fetch for `key` and returns marshal's verdict on it.
pub async fn deliver<H: TestHarness>(
    marshal: &Marshal<H>,
    key: handler::Key<H::Commitment>,
    subscriber: handler::Annotation,
    value: bytes::Bytes,
) -> Outcome {
    enqueue_delivery(marshal, key, subscriber, value)
        .await
        .expect("marshal must answer the delivery")
}

/// Queues a peer's response to the fetch for `key`. Marshal handles responses queued without an
/// await between them as one batch.
pub fn enqueue_delivery<H: TestHarness>(
    marshal: &Marshal<H>,
    key: handler::Key<H::Commitment>,
    subscriber: handler::Annotation,
    value: bytes::Bytes,
) -> oneshot::Receiver<Outcome> {
    let (response, response_rx) = oneshot::channel();
    assert!(
        marshal
            .resolver
            .enqueue(handler::Message::Deliver {
                delivery: Delivery {
                    key,
                    subscribers: NonEmptyVec::new((subscriber, tracing::Span::none())),
                },
                value,
                response,
            })
            .accepted()
    );
    response_rx
}

/// Sends marshal a peer request for a block it does not have and waits for the refusal. Marshal
/// runs its repair pass before it answers, and the request itself stores nothing.
pub async fn request_missing_block<H: TestHarness>(
    marshal: &Marshal<H>,
    commitment: H::Commitment,
) {
    let (response, reply) = oneshot::channel();
    assert!(
        marshal
            .resolver
            .enqueue(handler::Message::Produce {
                key: handler::Key::Block(commitment),
                response,
            })
            .accepted()
    );
    assert!(reply.await.is_err(), "the requested block must be missing");
}

/// How a block and its finalization reach marshal.
#[derive(Clone, Copy)]
pub enum Origin {
    /// Consensus reports the finalization, so marshal caches it before it writes the block.
    Reported,
    /// The resolver delivers the finalization with its block after a hint. Marshal does not
    /// cache it.
    Delivered,
    /// Marshal verifies the block and never receives its finalization. Gap repair stores the
    /// block without one under the next finalization reported above it.
    Repaired,
    /// Neither consensus nor the resolver delivers this block or its finalization.
    Missing,
}

/// Hints `height` to marshal with `peer` as the only target and returns the request marshal
/// issues for it.
pub async fn hint_finalized<H: TestHarness>(
    context: &deterministic::Context,
    marshal: &Marshal<H>,
    peer: K,
    height: Height,
) -> FetchRecord<H::Commitment> {
    // Marshal answers the hint with one targeted fetch.
    let hinted = marshal.resolver.targeted().len();
    marshal
        .mailbox
        .hint_finalized(height, NonEmptyVec::new(peer.clone()));
    wait_until(context, Duration::from_secs(5), "hinted fetch", || {
        marshal.resolver.targeted().len() > hinted
    })
    .await;
    let mut recorded = marshal.resolver.targeted();
    assert_eq!(recorded.len(), hinted + 1);

    // The fetch asks for the finalization at that height and names the hinted peer alone.
    let (fetch, targets) = recorded.pop().expect("the hint must record a fetch");
    assert_eq!(fetch.key, handler::Key::Finalized { height });
    assert_eq!(
        fetch.subscriber,
        handler::Annotation::Finalized(handler::Finalized::ByHeight { height })
    );
    assert_eq!(targets.into_vec(), vec![peer]);
    fetch
}

/// Hints the height of `block` to marshal and answers the resulting fetch with the block and
/// its finalization.
pub async fn hint_and_deliver_finalization<H: TestHarness>(
    context: &deterministic::Context,
    marshal: &Marshal<H>,
    peer: K,
    (block, finalization): &Finalized<H>,
) {
    // Marshal answers the hint with a targeted fetch for the height.
    let fetch = hint_finalized(context, marshal, peer, H::height(block)).await;

    // The response to that fetch carries the finalization and its block, and marshal must
    // resolve it.
    let value = finalized_response::<H>(block, finalization);
    assert_eq!(
        deliver(marshal, fetch.key, fetch.subscriber, value).await,
        Outcome::Resolved(Resolution::Complete)
    );
}

/// Builds a block and finalization for each entry of `origins` and hands each one to marshal
/// on the path its origin names. The block archive syncs while the certificate archive stays
/// pending. A crash preserves the stored blocks and loses their archived finalizations.
pub async fn interrupt_finalized_sync<H: TestHarness, St: Stores<H>, const N: usize>(
    mut context: deterministic::Context,
    partition_prefix: &str,
    origins: [Origin; N],
) -> (P, K, [Finalized<H>; N]) {
    // Create the validator set. Hints name the second participant as the peer to fetch from.
    let Fixture {
        schemes,
        participants,
        ..
    } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
    let provider = ConstantProvider::new(schemes[0].clone());
    let peer = participants[1].clone();

    // Marshal runs on a certificate archive whose syncs never complete. The application
    // acknowledges genesis and nothing else, and marshal records genesis as processed before
    // any finalization reaches it.
    let chain = finalized_chain::<H, N>(&schemes);
    let (certificates, blocks) = St::open(&context, partition_prefix).await;
    let application = Application::<H::ApplicationBlock>::manual_ack();
    let mut marshal = start_actor::<H, _, _, _>(
        &context,
        WithheldSync::new(certificates),
        blocks,
        actor_config::<H>(partition_prefix, provider.clone(), NZUsize!(1)),
        application.clone(),
        None,
    )
    .await;
    assert_eq!(application.acknowledged().await, Height::zero());
    assert_eq!(
        marshal.mailbox.get_processed().await,
        Some(Processed::Block(Height::zero()))
    );

    // Each block reaches marshal on the path its origin names, and a missing one never reaches
    // it.
    let mut tip = None;
    for (origin, finalized @ (block, finalization)) in origins.into_iter().zip(&chain) {
        match origin {
            Origin::Missing => continue,
            Origin::Repaired => {
                assert!(
                    marshal
                        .mailbox
                        .verified(finalization.round(), block.clone().into())
                        .await
                );
                continue;
            }
            Origin::Reported => {
                assert!(
                    marshal
                        .mailbox
                        .verified(finalization.round(), block.clone().into())
                        .await
                );
                H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
            }
            Origin::Delivered => {
                hint_and_deliver_finalization(&context, &marshal, peer.clone(), finalized).await;
            }
        }
        tip = Some((H::height(block), H::digest(block)));
    }

    // The newest finalization is the tip although its write is only buffered. The block
    // archive finishes its syncs and the certificate archive never does, so the running actor
    // delivers none of the blocks.
    assert_eq!(marshal.mailbox.get_info(Identifier::Latest).await, tip);
    context.sleep(Duration::from_secs(1)).await;
    assert_eq!(
        application.blocks().len(),
        1,
        "block must not be delivered before a finalization at or above it is durable"
    );
    assert!(
        application.pending_ack_heights().is_empty(),
        "block must not be delivered before a finalization at or above it is durable"
    );
    (provider, peer, chain)
}

/// Reopens the stores after an interrupted sync. The supplied blocks must be durable and the
/// certificate archive must be empty.
pub async fn reopen_interrupted_sync<H: TestHarness, St: Stores<H>>(
    context: &deterministic::Context,
    partition_prefix: &str,
    chain: &[Finalized<H>],
) -> (St::Certificates, St::Blocks) {
    // The block archive synced before the crash, so it still holds every height of `chain`.
    let (certificates, blocks) = St::open(context, partition_prefix).await;
    for (block, _) in chain {
        assert!(
            has_block(&blocks, H::height(block)).await,
            "every block must survive the crash"
        );
    }

    // The certificate archive never synced, so no finalization is stored by height.
    assert_eq!(
        certificates.last_index(),
        None,
        "every finalization must be lost in the crash"
    );
    (certificates, blocks)
}

/// Starts marshal after an interrupted sync with an application that acknowledges blocks
/// manually.
pub async fn restart_after_interrupted_sync<H: TestHarness, St: Stores<H>>(
    context: &deterministic::Context,
    partition_prefix: &str,
    provider: P,
    chain: &[Finalized<H>],
    max_pending_acks: NonZeroUsize,
) -> (Marshal<H>, Application<H::ApplicationBlock>) {
    // Marshal starts on the stores the crash left. The resolver records requests without
    // answering them, and the application acknowledges a block only when the test asks.
    let (certificates, blocks) =
        reopen_interrupted_sync::<H, St>(context, partition_prefix, chain).await;
    let application = Application::<H::ApplicationBlock>::manual_ack();
    let marshal = start_actor::<H, _, _, _>(
        context,
        certificates,
        blocks,
        actor_config::<H>(partition_prefix, provider, max_pending_acks),
        application.clone(),
        None,
    )
    .await;
    (marshal, application)
}

/// Waits for the application to acknowledge the block at `height`, which marshal delivers
/// under a finalization above it.
pub async fn assert_block_is_delivered<B: crate::Block>(
    context: &deterministic::Context,
    application: &Application<B>,
    height: Height,
) {
    select! {
        acknowledged = application.acknowledged() => assert_eq!(acknowledged, height),
        _ = context.sleep(Duration::from_secs(5)) => {
            panic!("block must be delivered under the higher finalization");
        },
    }
}

/// Waits for the application to acknowledge `block` and checks that its finalization is
/// stored and reported as the tip.
pub async fn assert_processed_block_is_covered<H: TestHarness>(
    context: &deterministic::Context,
    marshal: &Marshal<H>,
    application: &Application<H::ApplicationBlock>,
    (block, finalization): &Finalized<H>,
) {
    // The application receives the block at this height and acknowledges it, and marshal
    // records the new processed height.
    let height = H::height(block);
    let digest = H::digest(block);
    select! {
        acknowledged = application.acknowledged() => assert_eq!(acknowledged, height),
        _ = context.sleep(Duration::from_secs(5)) => panic!("block must be delivered"),
    }
    while marshal.mailbox.get_processed().await != Some(Processed::Block(height)) {
        context.sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        application
            .blocks()
            .get(&height)
            .map(|delivered| delivered.digest()),
        Some(digest)
    );

    // The block's own finalization is the highest one stored, is the tip the application saw,
    // and is readable by height.
    assert_eq!(
        marshal.mailbox.get_info(Identifier::Latest).await,
        Some((height, digest)),
        "the highest stored finalization must cover the processed height"
    );
    assert_eq!(application.tip(), Some((height, digest)));
    assert_eq!(
        marshal.mailbox.get_finalization(height).await.as_ref(),
        Some(finalization)
    );
}

/// Checks that marshal neither delivers the next block nor issues any resolver request.
pub async fn assert_next_block_is_held<H: TestHarness>(
    context: &deterministic::Context,
    marshal: &Marshal<H>,
    application: &Application<H::ApplicationBlock>,
) {
    // Give marshal a second to dispatch the block or to request something. It must do neither.
    context.sleep(Duration::from_secs(1)).await;
    assert!(
        application.pending_ack_heights().is_empty(),
        "block must not be delivered before a finalization at or above it is durable"
    );
    assert!(
        marshal.resolver.fetches().is_empty() && marshal.resolver.targeted_is_empty(),
        "marshal must not issue a resolver request for a held block"
    );
}

/// Returns the sync counts of marshal's cached finalizations, one metric line per open epoch.
pub fn cache_finalization_syncs(metrics: &str) -> Vec<String> {
    metrics
        .lines()
        .filter(|line| {
            !line.starts_with('#')
                && line.contains("cache_finalizations")
                && line.contains("_syncs")
        })
        .map(str::to_owned)
        .collect()
}

/// A verified write acknowledged while an older view section awaits deletion must survive
/// a crash. Its finalization alone must then be enough to deliver the block.
pub fn restart_during_view_prune<H: TestHarness>() {
    // Park only the actor's cache deletions. The finalized stores run normally.
    const PREFIX: &str = "restart-during-view-prune";
    let start = async |context: &deterministic::Context, provider: P| {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(context, PREFIX).await;
        let (storage, deletes) = DeferredRemoveContext::new(context.child("marshal"));
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let config = Config {
            prunable_items_per_section: NZU64!(4),
            view_retention: ViewDelta::new(1),
            ..actor_config::<H>(PREFIX, provider, NZUsize!(1))
        };
        let marshal = start_actor::<H, _, _, _>(
            &storage,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        (marshal, application, deletes)
    };

    // Start at genesis with an application that acknowledges one block at a time.
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, retired, next), checkpoint) = runner.start_and_recover(async |mut context| {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(schemes[0].clone());
        let (mut marshal, application, deletes) = start(&context, provider.clone()).await;
        assert_eq!(application.acknowledged().await, Height::zero());

        // Acknowledging view 6 prunes behind view 5, keeping one earlier view.
        //
        // views     1 2 3 | 4 5 6 7
        //           prune | retain
        let [processed @ .., next] = finalized_chain::<H, 7>(&schemes);
        let retired = Round::new(Epoch::zero(), View::new(3));
        for pair @ (block, finalization) in &processed {
            assert!(deletes.is_empty());
            assert!(
                marshal
                    .mailbox
                    .verified(finalization.round(), block.clone().into())
                    .await
            );
            H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
            assert_processed_block_is_covered(&context, &marshal, &application, pair).await;
        }

        // The verified block and finalization batches stay parked through the next receipt.
        assert_eq!(deletes.len(), 2);
        assert!(marshal.mailbox.get_verified(retired).await.is_none());
        assert!(
            marshal
                .mailbox
                .verified(next.1.round(), next.0.clone().into())
                .await
        );
        assert_eq!(deletes.len(), 2);
        (provider, retired, next)
    });

    deterministic::Runner::from(checkpoint).start(async |context| {
        // The old section stays hidden and application progress does not roll back.
        let (mut marshal, application, _) = start(&context, provider).await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(6)))
        );
        assert!(marshal.mailbox.get_verified(retired).await.is_none());
        assert_eq!(
            marshal
                .mailbox
                .get_verified(next.1.round())
                .await
                .map(application_encoding::<H>),
            Some(application_encoding::<H>(next.0.clone().into()))
        );

        // Supply only the certificate. Marshal delivers the recovered block.
        H::report_finalization(&mut marshal.mailbox, next.1.clone()).await;
        assert_processed_block_is_covered(&context, &marshal, &application, &next).await;
    });
}

/// Runs the interrupted-sync restore for a finalization that consensus reported. The crash
/// keeps block one and loses its finalization by height. Restart delivers the block under the
/// finalization it restored from the cache. Nothing hints the height, and marshal asks no peer
/// for anything.
fn restores_finalization_after_interrupted_sync<H: TestHarness, St: Stores<H>>(
    partition_prefix: &'static str,
) {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, St, 1>(context, partition_prefix, [Origin::Reported])
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let (marshal, application) = restart_after_interrupted_sync::<H, St>(
            &context,
            partition_prefix,
            provider,
            &chain,
            NZUsize!(1),
        )
        .await;
        assert_processed_block_is_covered(&context, &marshal, &application, &chain[0]).await;
        assert!(marshal.resolver.fetches().is_empty() && marshal.resolver.targeted_is_empty());
    });
}

/// A crash between the two finalized-archive syncs leaves a block durable without its
/// finalization. When consensus reported that finalization, restart stores it again from the
/// cache before it delivers the block, and requests nothing.
pub fn restart_restores_reported_finalization_after_interrupted_sync<H: TestHarness>() {
    // Consensus reports the finalization of block one. The crash keeps the block and loses its
    // finalization by height. The case runs on prunable and on immutable archives.
    const PREFIX: &str = "interrupted-sync-reported";
    restores_finalization_after_interrupted_sync::<H, Prunable>(PREFIX);
    restores_finalization_after_interrupted_sync::<H, Immutable>(PREFIX);
}

/// Regression test for https://github.com/commonwarexyz/monorepo/issues/5831.
///
/// A prune followed by a restart with a walkback block as the floor preserves ordered delivery.
pub fn issue_5831_regression<H: TestHarness>(gap: bool) {
    const PREFIX: &str = "pruned-walkback-floor";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, chain), mut checkpoint) = runner.start_and_recover(|mut context| async move {
        // Only block 13 has a certificate. With a gap at 12, walkback starts at block 11,
        // which survived an interrupted sync without its certificate.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(schemes[0].clone());
        let chain = finalized_chain::<H, 14>(&schemes);
        let buffer = HeldBlocks::<H>::default();
        for (block, _) in &chain[..11] {
            buffer.insert(block.clone());
        }
        if gap {
            let seed = context.child("seed");
            seed_uncached_block::<H>(&seed, PREFIX, &chain[10].0).await;
        } else {
            buffer.insert(chain[11].0.clone());
        }
        buffer.insert(chain[12].0.clone());

        // Deliver blocks under the finalization of block 13.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1)),
            application.clone(),
            Some(buffer),
        )
        .await;
        assert_eq!(application.acknowledged().await, Height::zero());
        H::report_finalization(&mut marshal.mailbox, chain[12].1.clone()).await;

        // Acknowledge through 10 and request pruning of the section containing block 4.
        for height in 1..=10 {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        let processed = Some(Processed::Block(Height::new(10)));
        assert_eq!(marshal.mailbox.get_processed().await, processed);
        assert!(marshal.mailbox.get_block(Height::new(4)).await.is_some());
        assert_eq!(marshal.mailbox.get_finalization(Height::new(4)).await, None);
        assert_eq!(
            marshal.mailbox.get_block(Height::new(12)).await.is_none(),
            gap
        );
        marshal.mailbox.prune(Height::new(10));
        assert_eq!(marshal.mailbox.get_processed().await, processed);
        (provider, chain)
    });

    // The certificate for 11 is visible to prune but can still be lost.
    //
    //   put(11) -> start_sync -> prune(10) -> crash before the sync completes
    if gap {
        let (_, recovered) =
            deterministic::Runner::from(checkpoint).start_and_recover(async |context| {
                let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
                assert!(has_block(&blocks, Height::new(4)).await);
                let certificates = WithheldSync::new(certificates);
                let syncing = certificates.sync_started();
                let mut marshal = start_actor::<H, _, _, _>(
                    &context,
                    certificates,
                    blocks,
                    actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1)),
                    Application::manual_ack(),
                    None,
                )
                .await;
                H::report_finalization(&mut marshal.mailbox, chain[10].1.clone()).await;
                wait_until(&context, Duration::from_secs(5), "certificate sync", || {
                    syncing.load(Ordering::Acquire)
                })
                .await;
                marshal.mailbox.prune(Height::new(10));
                assert_eq!(
                    marshal.mailbox.get_processed().await,
                    Some(Processed::Block(Height::new(10)))
                );
            });
        checkpoint = recovered;
    }

    // Restart without peers or a buffer. Leave block 11 unacknowledged so only the
    // floor's own round can advance the cutoff. Then request the missing block at
    // height 12 in the gap or at height 14 above the tip.
    let floor = &chain[3].1;
    let future = if gap { &chain[11].1 } else { &chain[13].1 };
    let covered = Cutoff::Round(floor.round());
    for (start, cutoff) in [(floor, Cutoff::zero()), (floor, covered), (future, covered)] {
        let (_, recovered) =
            deterministic::Runner::from(checkpoint).start_and_recover(async |context| {
                let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
                assert_eq!(has_block(&blocks, Height::new(4)).await, gap);
                assert!(!certificates.has(Height::new(11)).await.unwrap());
                let config = Config {
                    start: Start::Floor(start.clone()),
                    ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
                };
                let application = Application::manual_ack();
                let marshal = start_actor::<H, _, _, _>(
                    &context,
                    certificates,
                    blocks,
                    config,
                    application.clone(),
                    None,
                )
                .await;
                assert_eq!(marshal.floor.cutoff(), cutoff);

                // The actor answers after its startup pass over repair and dispatch.
                assert_eq!(
                    marshal.mailbox.get_processed().await,
                    Some(Processed::Block(Height::new(10)))
                );
                let fetches = marshal.resolver.fetches();
                let requested = |commitment| {
                    fetches
                        .iter()
                        .any(|f| f.key == handler::Key::Block(commitment))
                };
                if start == floor {
                    assert_eq!(application.pending_ack_heights(), [Height::new(11)]);
                    assert!(!requested(floor.proposal.payload));
                    assert_eq!(requested(future.proposal.payload), gap);
                } else {
                    assert!(application.pending_ack_heights().is_empty());
                    assert!(requested(future.proposal.payload));
                }
            });
        checkpoint = recovered;
    }
}

/// An unavailable floor below a local anchor must not strand its successor, whichever
/// arrives first. A floor above the successor must still hold delivery.
pub fn live_floor_after_anchor<H: TestHarness>(proof_first: bool) {
    const PREFIX: &str = "live-floor-after-anchor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Only block 10 is local. Its finalization and earlier blocks are unavailable.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 13>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let archives = PendingSyncs::default();
        archives.unblock();
        let (certificates, blocks) = <Prunable as Stores<H, _>>::open(
            &DelayedSyncContext {
                inner: context.child("archives"),
                pending: archives.clone(),
            },
            PREFIX,
        )
        .await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let peer = participants[1].clone();
        let floor = &chain[3].1;
        let successor = &chain[10];

        // A late request must preserve the outstanding acknowledgement. An early
        // request must release its hold as soon as the successor proves it stale.
        if proof_first {
            hint_and_deliver_finalization(&context, &marshal, peer.clone(), successor).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "successor dispatch",
                || application.pending_ack_heights() == [Height::new(11)],
            )
            .await;
        }
        marshal.mailbox.set_floor(floor.clone());
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert_eq!(
            marshal
                .resolver
                .fetches()
                .iter()
                .any(|fetch| fetch.key == handler::Key::Block(floor.proposal.payload)),
            !proof_first
        );

        // Learning that the old floor is stale does not make the successor durable.
        if !proof_first {
            assert!(futures::poll!(&mut settled).is_pending());
            archives.arm();
            let sync = next_pending_sync(&archives);
            hint_and_deliver_finalization(&context, &marshal, peer.clone(), successor).await;
            sync.blocked.await.unwrap();
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );
            assert!(application.pending_ack_heights().is_empty());
            sync.release.send(Ok(())).unwrap();
        }
        let settled = settled.await.expect("the successor must settle the floor");
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        assert_processed_block_is_covered(&context, &marshal, &application, successor).await;
        assert!(application.pending_ack_heights().is_empty());

        // Block 12 cannot supersede a request for 13. Only the exact anchor may resume delivery.
        marshal.mailbox.set_floor(chain[12].1.clone());
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(11)))
        );
        hint_and_deliver_finalization(&context, &marshal, peer.clone(), &chain[11]).await;
        assert_eq!(
            marshal
                .mailbox
                .get_finalization(Height::new(12))
                .await
                .as_ref(),
            Some(&chain[11].1)
        );
        assert!(futures::poll!(&mut settled).is_pending());
        hint_and_deliver_finalization(&context, &marshal, peer, &chain[12]).await;
        let settled = settled.await.expect("the anchor must settle the floor");
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(12))));
        assert_eq!(settled.cutoff(), Cutoff::Round(chain[12].1.round()));
        assert_processed_block_is_covered(&context, &marshal, &application, &chain[12]).await;
        assert!(!application.blocks().contains_key(&Height::new(12)));
    });
}

/// An input that helps prove an unavailable floor at height 4 stale.
#[derive(Clone, Copy, Debug)]
pub enum FloorInput {
    /// The request for the floor at height 4.
    Floor,
    /// Block 11, which reaches marshal's cache with no finalization of its own.
    Parent,
    /// Block 12 with its finalization.
    Successor,
}

/// A stale floor settles from local data in every arrival order.
///
/// ```text
///   processed | cached | finalized
///      10     |   11   |    12       floor 4 has no block
/// ```
pub fn stale_floor_settles_in_any_order<H: TestHarness>(order: [FloorInput; 3]) {
    const PREFIX: &str = "stale-floor-order";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Block 10 is processed. No peer or buffer can supply block 4 or block 11.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let peer = participants[1].clone();
        let floor = &chain[3].1;

        // Hand over each input and wait for marshal to handle it before the next one.
        for input in order {
            match input {
                FloorInput::Floor => marshal.mailbox.set_floor(floor.clone()),
                FloorInput::Parent => {
                    let (block, finalization) = &chain[10];
                    assert!(
                        marshal
                            .mailbox
                            .verified(finalization.round(), block.clone())
                            .await
                    );
                }
                FloorInput::Successor => {
                    hint_and_deliver_finalization(&context, &marshal, peer.clone(), &chain[11])
                        .await;
                }
            }
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(Height::new(10)))
            );
        }

        // The floor settles below the processed height, and delivery resumes at the next block.
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        for height in 11..=12 {
            select! {
                acknowledged = application.acknowledged() => {
                    assert_eq!(acknowledged, Height::new(height));
                },
                _ = context.sleep(Duration::from_secs(5)) => panic!("block must be delivered"),
            }
        }
    });
}

/// A restart with a stale configured floor settles it from a gap whose missing block is cached.
pub fn stale_floor_settles_after_restart<H: TestHarness>() {
    const PREFIX: &str = "stale-floor-restart";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, chain), checkpoint) = runner.start_and_recover(|mut context| async move {
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(schemes[0].clone());
        let chain = finalized_chain::<H, 12>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::manual_ack(),
            None,
        )
        .await;

        // Archive block 12 above a gap, then cache block 11.
        hint_and_deliver_finalization(&context, &marshal, participants[1].clone(), &chain[11])
            .await;
        let (block, finalization) = &chain[10];
        assert!(
            marshal
                .mailbox
                .verified(finalization.round(), block.clone())
                .await
        );
        context.sleep(Duration::from_secs(1)).await;
        assert!(marshal.mailbox.get_block(Height::new(11)).await.is_none());
        (provider, chain)
    });

    // Restart with the floor at height 4 and no peers.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        assert!(!has_block(&blocks, Height::new(11)).await);
        assert!(has_block(&blocks, Height::new(12)).await);
        let floor = &chain[3].1;
        let config = Config {
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(PREFIX, provider, NZUsize!(1))
        };
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        assert!(marshal.resolver.fetches().is_empty());
        assert_eq!(application.acknowledged().await, Height::new(11));
        assert_processed_block_is_covered(&context, &marshal, &application, &chain[11]).await;
    });
}

/// The block that completes the proof can reach the buffer while startup runs. The next resolver
/// message must settle the stale floor, even if it stores no new finalization.
///
/// ```text
///   processed | buffer, after one miss | finalized
///      10     |           11           |    12       floor 4 has no block
/// ```
pub fn stale_floor_settles_after_startup_misses_parent<H: TestHarness>() {
    const PREFIX: &str = "stale-floor-startup-miss";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Persist processed height 10 and block 12 with its finalization.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&chain[9].0, &chain[11].0], &[&chain[11]])
            .await;
        seed_processed_height(seed, PREFIX, Height::new(10), None).await;

        // The first lookup of block 11 misses, and every later one finds it.
        let buffer = HeldBlocks::<H>::default();
        buffer.insert_after_miss(chain[10].0.clone());
        let floor = &chain[3].1;
        let config = Config {
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer),
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert!(futures::poll!(&mut settled).is_pending());

        // A peer request makes marshal look again.
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        let settled = select! {
            settled = settled => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        assert_eq!(application.acknowledged().await, Height::new(11));
        assert_processed_block_is_covered(&context, &marshal, &application, &chain[11]).await;
    });
}

/// Seeds processed height 10 with its block and the state a stop leaves above it: archived
/// `blocks` and `finalized`, and `cached_blocks` and `cached_finalizations` in marshal's cache.
/// The actor must not be running.
async fn seed_stopped_state<H: TestHarness>(
    context: &deterministic::Context,
    partition_prefix: &str,
    blocks: &[&Finalized<H>],
    finalized: &[&Finalized<H>],
    cached_blocks: &[&Finalized<H>],
    cached_finalizations: &[&Finalized<H>],
) {
    let seed = context.child("seed");
    let blocks: Vec<_> = blocks.iter().map(|(block, _)| block).collect();
    seed_stores::<H, Prunable>(&seed, partition_prefix, &blocks, finalized).await;
    let mut cache = seed_cache::<H>(seed.child("cache"), partition_prefix).await;
    for (block, finalization) in cached_blocks {
        let round = finalization.round();
        let sync;
        (cache, sync) = cache
            .put_verified(round, H::digest(block), &block.clone().into())
            .await
            .expect("cached block must be written");
        sync.await.expect("cached block must sync");
    }
    for (block, finalization) in cached_finalizations {
        cache = cache
            .put_finalization(finalization.round(), H::digest(block), finalization)
            .await;
    }
    drop(cache);
    seed_processed_height(seed, partition_prefix, Height::new(10), None).await;
}

/// A crash can follow the write that settles a floor and lose archive writes that prove it. Either
/// archive can finish its sync first. A restart with the same floor must deliver every block below
/// the first missing one, with no peer and no repeated report.
///
/// ```text
///   processed | round floor | archived before | missing | cache
///      10     |   floor 4   | block 17 and    |   16    | blocks 11 to 15,
///             |             | finalization 17 |         | finalizations 12 and 15
///
///   lost          still archived           delivered
///   blocks        finalizations 12, 15     11 to 15
///   finalizations blocks 11 to 15          11 to 15
///   both                                   11 to 15
/// ```
pub fn settled_floor_delivers_after_crash<H: TestHarness>(lost: CachedOnly) {
    const PREFIX: &str = "settled-floor-crash";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((schemes, chain), checkpoint) = runner.start_and_recover(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 17>(&schemes);
        let (ten, seventeen) = (&chain[9], &chain[16]);
        seed_stopped_state::<H>(&context, PREFIX, &[ten, seventeen], &[seventeen], &[], &[]).await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let (certificates, blocks) = (Held::new(certificates), Held::new(blocks));
        let mut syncs = Vec::new();
        if !matches!(lost, CachedOnly::Block) {
            syncs.push(certificates.controls().sync);
        }
        if !matches!(lost, CachedOnly::Finalization) {
            syncs.push(blocks.controls().sync);
        }
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        for (block, finalization) in &chain[10..15] {
            assert!(
                marshal
                    .mailbox
                    .verified(finalization.round(), block.clone())
                    .await
            );
        }

        // Marshal handles both reports together. The floor settles while a sync is held, and the
        // crash loses the writes of that archive.
        for sync in &syncs {
            sync.close();
        }
        for (_, finalization) in [&chain[11], &chain[14]] {
            H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
        }
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.cutoff(), Cutoff::Round(chain[3].1.round()));
        context.sleep(Duration::from_secs(1)).await;
        for sync in &syncs {
            assert_eq!(sync.held(), 1);
        }
        assert!(application.blocks().is_empty());
        (schemes, chain)
    });

    deterministic::Runner::from(checkpoint).start(|context| async move {
        // The crash kept exactly the archive whose sync was not held.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        for height in [12, 15].map(Height::new) {
            assert_eq!(
                certificates.has(height).await.unwrap(),
                matches!(lost, CachedOnly::Block)
            );
            assert_eq!(
                has_block(&blocks, height).await,
                matches!(lost, CachedOnly::Finalization)
            );
        }
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        assert_eq!(marshal.floor.cutoff(), Cutoff::Round(chain[3].1.round()));
        for height in 11..=15 {
            select! {
                delivered = application.acknowledged() => {
                    assert_eq!(delivered, Height::new(height));
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("block {height} must be delivered");
                },
            }
        }
    });
}

/// The part of the proving finalized block that a stop left only in the cache.
#[derive(Clone, Copy, Debug)]
pub enum CachedOnly {
    /// The block. Its finalization is archived.
    Block,
    /// The finalization. Its block is archived.
    Finalization,
    /// The block and its finalization.
    Both,
}

/// A stop can leave part of a finalized block only in the cache. Restart settles a stale floor from
/// what is on disk, and delivery resumes in order.
///
/// ```text
///                  processed | blocks | finalizations | cache
///   Block             10     |        |    12, 14     | blocks 11 and 12
///   Finalization      10     | 11, 13 |      13       | finalization 11
///   Both              10     |        |      14       | blocks 11 and 12, finalization 12
/// ```
pub fn stale_floor_settles_from_persisted_state<H: TestHarness, St: Stores<H>>(cached: CachedOnly) {
    const PREFIX: &str = "stale-floor-persisted";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let (proof, checkpoint) = runner.start_and_recover(|mut context| async move {
        // `proof` is the finalization that proves the floor stale, and `missing` is the first
        // block that no store holds.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let [ten, eleven, twelve, thirteen, fourteen] = [9, 10, 11, 12, 13].map(|i| &chain[i]);
        let (blocks, finalized, cached_blocks, cached_finalizations, proof, missing) = match cached
        {
            CachedOnly::Block => (
                vec![ten],
                vec![twelve, fourteen],
                vec![eleven, twelve],
                vec![],
                twelve,
                fourteen,
            ),
            CachedOnly::Finalization => (
                vec![ten, eleven, thirteen],
                vec![thirteen],
                vec![],
                vec![eleven],
                eleven,
                twelve,
            ),
            CachedOnly::Both => (
                vec![ten],
                vec![fourteen],
                vec![eleven, twelve],
                vec![twelve],
                twelve,
                fourteen,
            ),
        };
        seed_stopped_state::<H>(
            &context,
            PREFIX,
            &blocks,
            &finalized,
            &cached_blocks,
            &cached_finalizations,
        )
        .await;

        // Restart with the floor at height 4 and no buffer. No peer answers.
        let (floor_block, floor) = &chain[3];
        let config = Config {
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = St::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert!(settled.cutoff().covers(floor.round()));

        // Marshal asks for the next missing block and never for the floor's block.
        let requested = |commitment| {
            marshal
                .resolver
                .fetches()
                .iter()
                .any(|fetch| fetch.key == handler::Key::Block(commitment))
        };
        assert!(requested(H::commitment(&missing.0)));
        assert!(!requested(H::commitment(floor_block)));

        // Delivery runs through the proof and stops at the gap above it.
        let proof = H::height(&proof.0);
        for height in 11..=proof.get() {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        while marshal.mailbox.get_processed().await != Some(Processed::Block(proof)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert!(application.pending_ack_heights().is_empty());
        proof
    });

    // A second crash keeps the delivered blocks and the finalization that proved them.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (certificates, blocks) = St::open(&context, PREFIX).await;
        assert!(certificates.has(proof).await.unwrap());
        for height in 11..=proof.get() {
            assert!(has_block(&blocks, Height::new(height)).await);
        }
    });
}

/// The finalization of the processed block can be cached before its round is recorded. Restart
/// settles an older floor from it, then delivers the cached block above the processed height.
///
/// ```text
///   processed | cached blocks | cached finalizations
///      10     |      11       |      10 and 11
/// ```
pub fn stale_floor_settles_from_processed_block<H: TestHarness>() {
    const PREFIX: &str = "stale-floor-processed";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 11>(&schemes);
        let [ten, eleven] = [9, 10].map(|i| &chain[i]);
        seed_stopped_state::<H>(&context, PREFIX, &[ten], &[], &[eleven], &[ten, eleven]).await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(ten.1.round()));
        assert_processed_block_is_covered(&context, &marshal, &application, eleven).await;
        assert!(marshal.resolver.fetches().is_empty());
    });
}

/// A stored block whose finalization is only cached can sit above a gap at startup. The floor
/// settles once the gap fills, without another finalization.
///
/// ```text
///   processed | blocks | finalizations | cache           | later
///      10     | 12, 14 |      14       | finalization 12 | block 11 is verified
/// ```
pub fn stale_floor_settles_when_gap_fills<H: TestHarness>() {
    const PREFIX: &str = "stale-floor-gap-fills";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let [ten, eleven, twelve, fourteen] = [9, 10, 11, 13].map(|i| &chain[i]);
        let blocks = [ten, twelve, fourteen];
        seed_stopped_state::<H>(&context, PREFIX, &blocks, &[fourteen], &[], &[twelve]).await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;

        // Block 11 is missing, so the floor waits after a complete repair pass. A settled floor
        // would answer the waiter and request block 11 from peers.
        let missing = H::commitment(&chain[3].0);
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        request_missing_block(&marshal, missing).await;
        assert!(futures::poll!(&mut settled).is_pending());
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert!(application.blocks().is_empty());
        let parent = handler::Key::Block(H::commitment(&eleven.0));
        assert!(
            marshal
                .resolver
                .fetches()
                .iter()
                .all(|fetch| fetch.key != parent)
        );

        // The block arrives and completes the proof.
        assert!(
            marshal
                .mailbox
                .verified(eleven.1.round(), eleven.0.clone())
                .await
        );
        let settled = select! {
            settled = settled => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        for height in 11..=12 {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
    });
}

/// A floor that stays pending above a long stored run with no finalization must not read that run
/// again for each finalization stored above it.
pub fn pending_floor_reads_stored_run_once<H: TestHarness>() {
    const PREFIX: &str = "pending-floor-reads";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 19>(&schemes);
        let run: Vec<_> = chain[9..15].iter().collect();
        seed_stopped_state::<H>(&context, PREFIX, &run, &[], &[], &[]).await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let blocks = Recording::new(blocks, |_| 0);
        let operations = blocks.ops();
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        operations.lock().clear();

        // Block 16 stays missing, so none of these finalizations completes a proof.
        for finalized in &chain[16..19] {
            let peer = participants[1].clone();
            hint_and_deliver_finalization(&context, &marshal, peer, finalized).await;
        }
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert!(futures::poll!(&mut settled).is_pending());
        let operations = operations.lock();
        assert!(operations.contains(&Op::Put(Height::new(19), 0)));
        for height in 11..=15 {
            assert!(!operations.contains(&Op::Get(Some(Height::new(height)))));
        }
    });
}

/// How a block reaches marshal.
#[derive(Clone, Copy, Debug)]
pub enum BlockArrival {
    /// The application verified it.
    Verified,
    /// It reached the certify stage.
    Certified,
    /// Consensus reported its notarization while a buffer held it.
    Notarized,
    /// A buffer delivered it to a caller that subscribed by commitment.
    SubscribedByCommitment,
    /// A buffer delivered it to a caller that subscribed by digest.
    SubscribedByDigest,
}

/// A finalization can be reported before its block is local. A stale floor settles when the block
/// arrives, with no peer and no later finalization. The block is proposed at view 12 and
/// `finalized_view` can be later, because block 12 ends its epoch.
///
/// ```text
///   processed | cached | pending | reported        | arrives last
///      10     |   11   | floor 4 | finalization 12 | block 12
/// ```
pub fn stale_floor_settles_when_finalized_block_arrives<H: TestHarness>(
    arrival: BlockArrival,
    finalized_view: u64,
) {
    const PREFIX: &str = "stale-floor-block-arrives";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let buffer = HeldBlocks::<H>::announcing();
        let config = Config {
            epocher: FixedEpocher::new(NZU64!(13)),
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        let floor = &chain[3].1;
        marshal.mailbox.set_floor(floor.clone());
        let (parent, parent_finalization) = &chain[10];
        assert!(
            marshal
                .mailbox
                .verified(parent_finalization.round(), parent.clone())
                .await
        );

        // Report the finalization of block 12 while no store or buffer has the block.
        let block = &chain[11].0;
        let round = |view| Round::new(Epoch::zero(), View::new(view));
        let proposal = |view| Proposal::new(round(view), View::new(view - 1), H::commitment(block));
        let finalization = H::make_finalization(proposal(finalized_view), &schemes, QUORUM);
        H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert!(application.blocks().is_empty());

        // The block arrives. A write is acknowledged as it would be without a floor.
        match arrival {
            BlockArrival::Verified => {
                assert!(marshal.mailbox.verified(round(12), block.clone()).await);
            }
            BlockArrival::Certified => {
                assert!(marshal.mailbox.certified(round(12), block.clone()).await);
            }
            BlockArrival::Notarized => {
                buffer.insert(block.clone());
                let notarization = H::make_notarization(proposal(12), &schemes, QUORUM);
                H::report_notarization(&mut marshal.mailbox, notarization).await;
            }
            BlockArrival::SubscribedByCommitment | BlockArrival::SubscribedByDigest => {
                let subscription = if matches!(arrival, BlockArrival::SubscribedByDigest) {
                    marshal
                        .mailbox
                        .subscribe_by_digest(H::digest(block), DigestFallback::Wait)
                } else {
                    marshal
                        .mailbox
                        .subscribe_by_commitment(H::commitment(block), CommitmentFallback::Wait)
                };
                let _ = marshal.mailbox.get_processed().await;
                buffer.insert(block.clone());
                let delivered = subscription
                    .await
                    .expect("the subscriber must get the block");
                assert_eq!(delivered.digest(), H::digest(block));
            }
        }
        let settled = select! {
            settled = marshal.mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        assert_eq!(application.acknowledged().await, Height::new(11));
        let finalized = (block.clone(), finalization);
        assert_processed_block_is_covered(&context, &marshal, &application, &finalized).await;
    });
}

/// A block that arrives after its finalization must leave a newer floor pending. The pair is
/// archived, and repair walks back from it as far as the floor. With `subscribed`, a buffer
/// delivers the block to a subscriber. Otherwise the application verifies it.
///
/// ```text
///   processed | cached    | pending                 | reported        | arrives last
///      10     | 11 and 13 | floor 12, block missing | finalization 14 | block 14
/// ```
pub fn arriving_block_leaves_newer_floor_pending<H: TestHarness>(subscribed: bool) {
    const PREFIX: &str = "arriving-newer-floor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let buffer = HeldBlocks::<H>::announcing();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        let (anchor, floor) = &chain[11];
        marshal.mailbox.set_floor(floor.clone());
        for (block, finalization) in [&chain[10], &chain[12]] {
            let round = finalization.round();
            assert!(marshal.mailbox.verified(round, block.clone()).await);
        }
        let (block, finalization) = &chain[13];
        H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
        let mailbox = marshal.mailbox.clone();
        let mut settled = pin!(mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        if subscribed {
            let subscription =
                mailbox.subscribe_by_commitment(H::commitment(block), CommitmentFallback::Wait);
            let _ = mailbox.get_processed().await;
            buffer.insert(block.clone());
            subscription
                .await
                .expect("the subscriber must get the block");
        } else {
            assert!(mailbox.verified(finalization.round(), block.clone()).await);
        }

        // Blocks 13 and 14 are archived, and nothing is delivered.
        for height in [13, 14] {
            assert!(mailbox.get_block(Height::new(height)).await.is_some());
        }
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(application.blocks().is_empty());

        // The floor's block arrives and delivery starts there.
        assert!(mailbox.verified(floor.round(), anchor.clone()).await);
        let settled = settled.await.expect("the anchor must settle the floor");
        assert_eq!(
            settled.processed(),
            Some(Processed::Absent(Height::new(11)))
        );
        for height in [12, 13] {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        assert_processed_block_is_covered(&context, &marshal, &application, &chain[13]).await;
    });
}

/// A block can reach marshal several times after its finalization. Under a pending floor, only the
/// first arrival writes the pair to the archives.
pub fn arriving_block_is_archived_once<H: TestHarness>() {
    const PREFIX: &str = "arriving-once";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let blocks = Recording::new(blocks, |_| 0);
        let operations = blocks.ops();
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;

        // Block 11 stays missing, so the floor waits throughout.
        marshal.mailbox.set_floor(chain[3].1.clone());
        let (block, finalization) = &chain[11];
        H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
        let round = finalization.round();
        assert!(marshal.mailbox.verified(round, block.clone()).await);
        let notarization = H::make_notarization(finalization.proposal.clone(), &schemes, QUORUM);
        H::report_notarization(&mut marshal.mailbox, notarization).await;
        assert!(marshal.mailbox.certified(round, block.clone()).await);
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert!(application.blocks().is_empty());
        let writes = operations
            .lock()
            .iter()
            .filter(|op| **op == Op::Put(Height::new(12), 0))
            .count();
        assert_eq!(writes, 1);
    });
}

/// A finalization can be archived without its block. The floor settles when the block arrives, even
/// though the finalization needs no write.
///
/// ```text
///   processed | blocks | finalizations | cache                            | arrives last
///      10     |   14   |    12, 14     | blocks 9 and 11, finalization 12 | block 12
/// ```
///
/// If `settled` is set, marshal takes a late finalization of block 9 from its mailbox together with
/// block 12. That finalization settles the floor by itself, but blocks 11 and 12 still need
/// delivery.
pub fn stale_floor_settles_when_archived_finalization_gets_block<H: TestHarness>(settled: bool) {
    const PREFIX: &str = "stale-floor-archived-finalization";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let [nine, ten, eleven, twelve, fourteen] = [8, 9, 10, 11, 13].map(|i| &chain[i]);
        seed_stopped_state::<H>(
            &context,
            PREFIX,
            &[ten, fourteen],
            &[twelve, fourteen],
            &[nine, eleven],
            &[twelve],
        )
        .await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mailbox = marshal.mailbox.clone();
        let mut floor = pin!(mailbox.wait_for_floor());
        assert!(futures::poll!(&mut floor).is_pending());
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert!(futures::poll!(&mut floor).is_pending());

        // Queue both messages before marshal runs, so it takes them together.
        let mut verified = pin!(mailbox.verified(twelve.1.round(), twelve.0.clone()));
        assert!(futures::poll!(&mut verified).is_pending());
        if settled {
            H::report_finalization(&mut marshal.mailbox, nine.1.clone()).await;
        }
        assert!(verified.await);
        let floor = select! {
            floor = floor => floor.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(floor.processed(), Some(Processed::Block(Height::new(10))));
        for height in [11, 12] {
            select! {
                delivered = application.acknowledged() => {
                    assert_eq!(delivered, Height::new(height));
                },
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("block {height} must be delivered");
                },
            }
        }
    });
}

/// A buffer can hand a block to a subscriber without keeping it. The block still completes the
/// proof that a floor is stale, as a missing parent or as the block of an archived finalization.
///
/// ```text
///                 processed | blocks | finalizations | cache    | delivered, not kept
///   parent           10     |   12   |      12       |          | block 11
///   otherwise        10     |        |      12       | block 11 | block 12
/// ```
pub fn stale_floor_settles_from_unretained_block<H: TestHarness>(parent: bool) {
    const PREFIX: &str = "stale-floor-unretained";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let [ten, eleven, twelve] = [9, 10, 11].map(|i| &chain[i]);
        let (blocks, cached, delivered) = if parent {
            (vec![ten, twelve], vec![], &eleven.0)
        } else {
            (vec![ten], vec![eleven], &twelve.0)
        };
        seed_stopped_state::<H>(&context, PREFIX, &blocks, &[twelve], &cached, &[]).await;
        let buffer = HeldBlocks::<H>::announcing();
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        let subscription = marshal
            .mailbox
            .subscribe_by_commitment(H::commitment(delivered), CommitmentFallback::Wait);
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert!(futures::poll!(&mut settled).is_pending());

        // The subscriber gets the block, and no later lookup in the buffer finds it.
        buffer.deliver(delivered.clone());
        subscription
            .await
            .expect("the subscriber must get the block");
        let settled = select! {
            settled = settled => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        assert_eq!(application.acknowledged().await, Height::new(11));
        assert_processed_block_is_covered(&context, &marshal, &application, twelve).await;
    });
}

/// The message queued behind a lookup in [`stale_floor_settles_from_block_between_messages`].
#[derive(Clone, Copy, Debug)]
pub enum QueuedMessage {
    /// The finalization of block 12.
    Finalization,
    /// A late finalization of block 9, which settles the floor by itself.
    ProcessedFinalization,
    /// A digest subscription to block 12.
    DigestSubscription,
}

/// A buffer can deliver a block between two messages that marshal took from its mailbox together.
/// Marshal must use the block even though nothing keeps it.
///
/// ```text
///   processed 10, floor 4, blocks 9 and 11 cached, block 12 arrives between the two messages
///
///   also cached     | taken together
///                   | lookup, finalization 12
///   finalization 12 | lookup, finalization 9
///   finalization 12 | lookup, digest subscription
/// ```
pub fn stale_floor_settles_from_block_between_messages<H: TestHarness>(queued: QueuedMessage) {
    const PREFIX: &str = "stale-floor-between-messages";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let [nine, ten, eleven, twelve] = [8, 9, 10, 11].map(|i| &chain[i]);
        let config = Config {
            start: Start::Anchor(ten.0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let blocks = Held::new(blocks);
        let lookup = blocks.controls().block_lookup;
        let buffer = HeldBlocks::<H>::announcing();
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        marshal.mailbox.set_floor(chain[3].1.clone());
        for (block, finalization) in [nine, eleven] {
            assert!(
                marshal
                    .mailbox
                    .verified(finalization.round(), block.clone())
                    .await
            );
        }
        let reported = !matches!(queued, QueuedMessage::Finalization);
        if reported {
            H::report_finalization(&mut marshal.mailbox, twelve.1.clone()).await;
        }
        let commitment = H::commitment(&twelve.0);
        let mut subscriptions = vec![
            marshal
                .mailbox
                .subscribe_by_commitment(commitment, CommitmentFallback::Wait),
        ];
        let mailbox = marshal.mailbox.clone();
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );

        // Hold the lookup, with the other message queued right behind it.
        lookup.close();
        let mut anchor = pin!(mailbox.get_anchor());
        assert!(futures::poll!(&mut anchor).is_pending());
        match queued {
            QueuedMessage::Finalization => {
                H::report_finalization(&mut marshal.mailbox, twelve.1.clone()).await;
            }
            QueuedMessage::ProcessedFinalization => {
                H::report_finalization(&mut marshal.mailbox, nine.1.clone()).await;
            }
            QueuedMessage::DigestSubscription => subscriptions
                .push(mailbox.subscribe_by_digest(H::digest(&twelve.0), DigestFallback::Wait)),
        }
        wait_until(
            &context,
            Duration::from_secs(5),
            "the lookup to start",
            || lookup.held() == 1,
        )
        .await;

        // Block 12 arrives before marshal handles that message.
        buffer.deliver(twelve.0.clone());
        lookup.open();
        assert!(anchor.await.is_some());
        for subscription in subscriptions {
            select! {
                block = subscription => assert!(block.is_ok()),
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("every subscriber must get the block");
                },
            }
        }
        let settled = select! {
            settled = mailbox.wait_for_floor() => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        select! {
            height = application.acknowledged() => assert_eq!(height, Height::new(11)),
            _ = context.sleep(Duration::from_secs(5)) => panic!("block 11 must be delivered"),
        }
        assert_processed_block_is_covered(&context, &marshal, &application, twelve).await;

        // Marshal requests block 12 only if its finalization came first.
        let requested = handler::Key::Block(commitment);
        assert_eq!(
            marshal
                .resolver
                .fetches()
                .iter()
                .any(|fetch| fetch.key == requested),
            reported
        );
    });
}

/// The highest finalization names one coding of a block, and marshal can hold another coding of it
/// for a pending floor. A lookup of the latest block must return the finalized coding.
pub fn latest_block_is_finalized_coding() {
    const PREFIX: &str = "latest-finalized-coding";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<CodingHarness, 12>(&schemes);
        let [ten, twelve] = [9, 11].map(|i| &chain[i]);
        seed_stopped_state::<CodingHarness>(&context, PREFIX, &[ten, twelve], &[twelve], &[], &[])
            .await;
        let other = encode_block(
            twelve.0.inner().clone(),
            coding_config_for_participants(NUM_VALIDATORS as u16 + 3),
        );
        let [finalized, held] = [&twelve.0, &other].map(CodingHarness::commitment);
        assert_eq!(finalized.block(), held.block());
        assert_ne!(finalized, held);

        // Block 11 is missing, so the floor stays pending.
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<CodingHarness>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) =
            <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
        let blocks = Held::new(blocks);
        let lookup = blocks.controls().block_lookup;
        let buffer = HeldBlocks::<CodingHarness>::announcing();
        let marshal = start_actor::<CodingHarness, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::manual_ack(),
            Some(buffer.clone()),
        )
        .await;
        let mailbox = marshal.mailbox;
        let subscription = mailbox.subscribe_by_commitment(held, CommitmentFallback::Wait);
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );

        // The other coding arrives between two lookups that marshal took together.
        lookup.close();
        let mut anchor = pin!(mailbox.get_anchor());
        assert!(futures::poll!(&mut anchor).is_pending());
        let mut latest = pin!(mailbox.get_block(Identifier::Latest));
        assert!(futures::poll!(&mut latest).is_pending());
        wait_until(
            &context,
            Duration::from_secs(5),
            "the lookup to start",
            || lookup.held() == 1,
        )
        .await;
        buffer.deliver(other);
        lookup.open();
        assert!(anchor.await.is_some());
        let delivered = subscription
            .await
            .expect("the subscriber must get its block");
        assert_eq!(delivered.commitment(), held);
        let latest = latest.await.expect("the finalized block must be found");
        assert_eq!(latest.commitment(), finalized);
    });
}

/// A delivered block that the buffer does not keep must leave a newer floor pending. Repair stores
/// it as the parent of block 14 and stops at the floor's own block.
///
/// ```text
///   processed | blocks | finalizations | cache    | floor             | delivered, not kept
///      10     |   14   |      14       | block 11 | 12, block missing | block 13
/// ```
pub fn unretained_block_leaves_newer_floor_pending<H: TestHarness>() {
    const PREFIX: &str = "unretained-newer-floor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let [ten, eleven, twelve, thirteen, fourteen] = [9, 10, 11, 12, 13].map(|i| &chain[i]);
        let blocks = [ten, fourteen];
        seed_stopped_state::<H>(&context, PREFIX, &blocks, &[fourteen], &[eleven], &[]).await;
        let buffer = HeldBlocks::<H>::announcing();
        let config = Config {
            start: Start::Floor(twelve.1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        let subscription = marshal
            .mailbox
            .subscribe_by_commitment(H::commitment(&thirteen.0), CommitmentFallback::Wait);
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        buffer.deliver(thirteen.0.clone());
        subscription
            .await
            .expect("the subscriber must get the block");
        assert!(marshal.mailbox.get_block(Height::new(13)).await.is_some());
        assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(application.blocks().is_empty());
    });
}

/// Builds blocks 1 to 12 of epoch zero with their finalizations, block 13 as the first block of
/// epoch one, and block 14 with its finalization. The epocher must place 13 heights in an epoch.
fn epoch_crossing_chain<H: TestHarness>(
    schemes: &[S],
) -> ([Finalized<H>; 12], H::TestBlock, Finalized<H>) {
    let chain = finalized_chain::<H, 12>(schemes);
    let round = |view| Round::new(Epoch::new(1), View::new(view));
    let child = |view: u64, parent| {
        H::make_child_block(
            round(view),
            View::new(view - 1),
            parent,
            view * 100,
            NUM_VALIDATORS as u16,
        )
    };
    let thirteen = child(1, &chain[11].0);
    let fourteen = child(2, &thirteen);
    let proposal = Proposal::new(round(2), View::new(1), H::commitment(&fourteen));
    let finalization = H::make_finalization(proposal, schemes, QUORUM);
    (chain, thirteen, (fourteen, finalization))
}

/// Marshal does not cache a fetched block from an epoch later than any it has cached. The block
/// still completes a chain that a pending floor waits for. With `loaded`, block 14 is cached too,
/// so marshal also caches the delivered block. With `newer`, the floor is above the processed
/// height and must stay pending.
///
/// ```text
///   epoch 0                               | epoch 1
///   10 processed | 11 cached | 12         | 13            14
///   stale floor 4            | cached     | delivered     stored and finalized
///   newer floor 12           | missing    | delivered     stored and finalized
/// ```
pub fn delivered_block_completes_chain_across_epochs<H: TestHarness>(loaded: bool, newer: bool) {
    const PREFIX: &str = "delivered-across-epochs";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Epoch zero ends at block 12. Blocks 13 and 14 are the first two of epoch one.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let (chain, thirteen, fourteen) = epoch_crossing_chain::<H>(&schemes);
        let [ten, eleven, twelve] = [9, 10, 11].map(|i| &chain[i]);

        // Nothing in the cache belongs to epoch one unless block 14 does.
        let mut cached = vec![eleven];
        if !newer {
            cached.push(twelve);
        }
        if loaded {
            cached.push(&fourteen);
        }
        let blocks = [ten, &fourteen];
        seed_stopped_state::<H>(&context, PREFIX, &blocks, &[&fourteen], &cached, &[]).await;
        let floor = if newer { &twelve.1 } else { &chain[3].1 };
        let config = Config {
            epocher: FixedEpocher::new(NZU64!(13)),
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());

        // A caller walks down from block 14, and a peer answers its request for block 13.
        let commitment = H::commitment(&thirteen);
        let subscription = marshal.mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: Height::new(13),
                round: None,
            },
        );
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert!(futures::poll!(&mut settled).is_pending());
        let fetches = marshal.resolver.fetches();
        assert_eq!(
            fetches.len(),
            2,
            "only the floor and the subscriber may fetch"
        );
        let fetch = fetches
            .into_iter()
            .find(|fetch| fetch.key == handler::Key::Block(commitment))
            .expect("the subscriber must fetch block 13");
        let block: VariantBlock<H> = thirteen.into();
        assert_eq!(
            deliver(&marshal, fetch.key, fetch.subscriber, block.encode()).await,
            Outcome::Resolved(Resolution::Complete)
        );
        subscription
            .await
            .expect("the subscriber must get the block");

        // A newer floor keeps waiting for its own block, and nothing more is requested.
        if newer {
            assert!(marshal.mailbox.get_block(Height::new(13)).await.is_some());
            assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());
            assert!(futures::poll!(&mut settled).is_pending());
            assert!(application.blocks().is_empty());
            assert_eq!(marshal.resolver.fetches().len(), 2);
            return;
        }

        // A stale floor settles, and every block is delivered in order.
        let settled = select! {
            settled = settled => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        for height in 11..=13 {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        assert_processed_block_is_covered(&context, &marshal, &application, &fourteen).await;
        assert_eq!(marshal.resolver.fetches().len(), 2);
    });
}

/// The order in which two peer responses reach marshal.
#[derive(Clone, Copy, Debug)]
pub enum ResponseOrder {
    /// The finalized block, then its parent, in one batch.
    FinalizedFirst,
    /// The parent, then the finalized block, in one batch.
    ParentFirst,
    /// The finalized block, then its parent, in two batches.
    Separate,
}

/// Responses in one batch complete a chain in any order, even if the cache declines one of them.
/// With `newer`, the floor is above the processed height and must stay pending.
///
/// ```text
///   epoch 0                               | epoch 1
///   10 processed | 11 cached | 12         | 13                      14
///   stale floor 4            | cached     | fetched by commitment   fetched with its finalization
///   newer floor 12           | missing    | fetched by commitment   fetched with its finalization
/// ```
pub fn batched_responses_complete_chain<H: TestHarness>(order: ResponseOrder, newer: bool) {
    const PREFIX: &str = "batched-responses";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Nothing in the cache belongs to epoch one.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let (chain, thirteen, fourteen) = epoch_crossing_chain::<H>(&schemes);
        let [ten, eleven, twelve] = [9, 10, 11].map(|i| &chain[i]);
        let mut cached = vec![eleven];
        if !newer {
            cached.push(twelve);
        }
        seed_stopped_state::<H>(&context, PREFIX, &[ten], &[], &cached, &[]).await;
        let floor = if newer { &twelve.1 } else { &chain[3].1 };
        let config = Config {
            epocher: FixedEpocher::new(NZU64!(13)),
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());

        // Open both requests before a peer answers either.
        let commitment = H::commitment(&thirteen);
        let subscription = marshal.mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: Height::new(13),
                round: None,
            },
        );
        let peer = participants[1].clone();
        let finalized = hint_finalized(&context, &marshal, peer, Height::new(14)).await;
        let parent = marshal
            .resolver
            .fetches()
            .into_iter()
            .find(|fetch| fetch.key == handler::Key::Block(commitment))
            .expect("the subscriber must fetch block 13");
        let block: VariantBlock<H> = thirteen.into();
        let send_parent =
            || enqueue_delivery(&marshal, parent.key, parent.subscriber, block.encode());
        let send_finalized = || {
            let value = finalized_response::<H>(&fourteen.0, &fourteen.1);
            enqueue_delivery(&marshal, finalized.key, finalized.subscriber, value)
        };
        let responses = match order {
            ResponseOrder::FinalizedFirst => [send_finalized(), send_parent()],
            ResponseOrder::ParentFirst => [send_parent(), send_finalized()],
            ResponseOrder::Separate => {
                let first = send_finalized();
                while marshal.mailbox.get_block(Height::new(14)).await.is_none() {
                    context.sleep(Duration::from_millis(10)).await;
                }
                [first, send_parent()]
            }
        };
        for response in responses {
            assert_eq!(
                response.await.expect("marshal must answer the delivery"),
                Outcome::Resolved(Resolution::Complete)
            );
        }
        subscription
            .await
            .expect("the subscriber must get the block");

        // A newer floor keeps waiting for its own block, and nothing more is requested.
        if newer {
            for height in [13, 14] {
                assert!(
                    marshal
                        .mailbox
                        .get_block(Height::new(height))
                        .await
                        .is_some()
                );
            }
            assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());
            assert!(futures::poll!(&mut settled).is_pending());
            assert!(application.blocks().is_empty());
            assert_eq!(marshal.resolver.fetches().len(), 2);
            return;
        }

        // A stale floor settles, and every block is delivered in order.
        let settled = select! {
            settled = settled => settled.expect("marshal must reply"),
            _ = context.sleep(Duration::from_secs(5)) => panic!("stale floor must settle"),
        };
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(10))));
        for height in 11..=13 {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        assert_processed_block_is_covered(&context, &marshal, &application, &fourteen).await;
        assert_eq!(marshal.resolver.fetches().len(), 2);
    });
}

/// A batch can deliver the pending floor's block after another block that waits for the end of the
/// batch. The floor installs, and delivery starts at its block.
///
/// ```text
///   processed | cached | floor             | one batch
///      10     |   11   | 12, block missing | block 13, then block 12
/// ```
pub fn floor_installs_after_delivered_block_in_batch<H: TestHarness>() {
    const PREFIX: &str = "floor-installs-in-batch";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let (chain, thirteen, _) = epoch_crossing_chain::<H>(&schemes);
        let [ten, eleven, twelve] = [9, 10, 11].map(|i| &chain[i]);
        seed_stopped_state::<H>(&context, PREFIX, &[ten], &[], &[eleven], &[]).await;
        let floor = &twelve.1;
        let config = Config {
            epocher: FixedEpocher::new(NZU64!(13)),
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());

        let commitment = H::commitment(&thirteen);
        let _subscription = marshal.mailbox.subscribe_by_commitment(
            commitment,
            CommitmentFallback::FetchByCommitment {
                height: Height::new(13),
                round: None,
            },
        );
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;

        // Answer both open requests in one batch.
        let responses = [thirteen, twelve.0.clone()].map(|block| {
            let block: VariantBlock<H> = block.into();
            let key = handler::Key::Block(<H::Variant as Variant>::commitment(&block));
            let fetch = marshal
                .resolver
                .fetches()
                .into_iter()
                .find(|fetch| fetch.key == key)
                .expect("the block must be requested");
            enqueue_delivery(&marshal, fetch.key, fetch.subscriber, block.encode())
        });
        for response in responses {
            assert_eq!(
                response.await.expect("marshal must answer the delivery"),
                Outcome::Resolved(Resolution::Complete)
            );
        }
        let settled = settled.await.expect("the anchor must settle the floor");
        assert_eq!(
            settled.processed(),
            Some(Processed::Absent(Height::new(11)))
        );
        assert_processed_block_is_covered(&context, &marshal, &application, twelve).await;
        assert!(!application.blocks().contains_key(&Height::new(11)));
        assert!(marshal.mailbox.get_block(Height::new(13)).await.is_none());
    });
}

/// Without a pending floor, caching a block does not look for its finalization. The open request
/// for the block or a later finalization archives it.
pub fn arriving_block_is_only_cached_without_floor<H: TestHarness>() {
    const PREFIX: &str = "arriving-no-floor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let (block, finalization) = &chain[11];
        H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
        assert!(
            marshal
                .mailbox
                .verified(finalization.round(), block.clone())
                .await
        );
        assert!(marshal.mailbox.get_block(&H::digest(block)).await.is_some());
        assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());
        assert!(application.blocks().is_empty());
    });
}

/// Finalizes another coding of a finalized block in the same round. The two commitments share the
/// block digest and differ in the coding root.
fn finalize_other_coding(
    (block, finalization): &Finalized<CodingHarness>,
    schemes: &[S],
) -> Finalization<S, TestCommitment> {
    let commitment = CodingHarness::commitment(block);
    let other = TestCommitment::from((
        commitment.block(),
        Sha256::hash(&[b"other root"]),
        commitment.context(),
        commitment.config(),
    ));
    let proposal = &finalization.proposal;
    CodingHarness::make_finalization(
        Proposal::new(proposal.round, proposal.parent, other),
        schemes,
        QUORUM,
    )
}

/// A cached finalization that names another coding of the same block must not finalize the block.
pub fn arriving_block_needs_its_own_commitment() {
    const PREFIX: &str = "arriving-other-commitment";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<CodingHarness, 12>(&schemes);
        let config = Config {
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<CodingHarness>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) =
            <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let mut marshal = start_actor::<CodingHarness, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        marshal.mailbox.set_floor(chain[3].1.clone());
        let (parent, parent_finalization) = &chain[10];
        assert!(
            marshal
                .mailbox
                .verified(parent_finalization.round(), parent.clone())
                .await
        );

        let (block, finalization) = &chain[11];
        let round = finalization.round();
        let other = finalize_other_coding(&chain[11], &schemes);
        CodingHarness::report_finalization(&mut marshal.mailbox, other).await;
        let mailbox = marshal.mailbox.clone();
        let mut settled = pin!(mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(mailbox.verified(round, block.clone()).await);
        assert!(mailbox.get_block(Height::new(12)).await.is_none());
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(application.blocks().is_empty());
    });
}

/// Repair must not archive a cached finalization that names another coding of the parent it stores.
///
/// ```text
///   processed | archived                     | cache
///      10     | block 12 and finalization 12 | block 11 and a finalization of its other coding
/// ```
pub fn repaired_parent_needs_its_own_commitment() {
    const PREFIX: &str = "repaired-other-commitment";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<CodingHarness, 12>(&schemes);
        let [ten, eleven, twelve] = [9, 10, 11].map(|i| &chain[i]);
        let other = (eleven.0.clone(), finalize_other_coding(eleven, &schemes));
        seed_stopped_state::<CodingHarness>(
            &context,
            PREFIX,
            &[ten, twelve],
            &[twelve],
            &[eleven],
            &[&other],
        )
        .await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<CodingHarness>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) =
            <Prunable as Stores<CodingHarness>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<CodingHarness, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;

        // Repair stores block 11 and settles the floor. Block 11 has no finalization of its own.
        assert_eq!(application.acknowledged().await, Height::new(11));
        assert_eq!(application.acknowledged().await, Height::new(12));
        assert!(
            marshal
                .mailbox
                .get_finalization(Height::new(11))
                .await
                .is_none()
        );
        assert!(
            marshal
                .mailbox
                .get_finalization(Height::new(12))
                .await
                .is_some()
        );
    });
}

/// Installing a floor must not read back finalized blocks whose finalizations are archived.
///
/// ```text
///   processed | blocks   | finalizations | cached finalizations
///      10     | 12 to 19 |   12 to 19    |       12 to 19
/// ```
pub fn pending_floor_skips_archived_finalizations<H: TestHarness>() {
    const PREFIX: &str = "pending-floor-skips";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 19>(&schemes);
        let archived: Vec<_> = chain[11..].iter().collect();
        let mut blocks = vec![&chain[9]];
        blocks.extend(&archived);
        seed_stopped_state::<H>(&context, PREFIX, &blocks, &archived, &[], &archived).await;
        let config = Config {
            start: Start::Floor(chain[3].1.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let blocks = Recording::new(blocks, |_| 0);
        let operations = blocks.ops();
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::new(10)))
        );
        assert!(application.blocks().is_empty());

        // Marshal looks up the floor's block and block 11 by digest, never the archived blocks.
        // Repair reads block 12 by height for its parent.
        let operations = operations.lock();
        assert!(!operations.iter().any(|op| matches!(op, Op::Put(..))));
        for height in 13..=19 {
            assert!(!operations.contains(&Op::Get(Some(Height::new(height)))));
        }
        let lookups = operations
            .iter()
            .filter(|op| matches!(op, Op::Get(None)))
            .count();
        assert!(
            lookups < archived.len(),
            "{lookups} blocks looked up by digest"
        );
    });
}

/// Cached finalizations above and below a newer floor must leave that floor pending. The one above
/// is archived with its block, and repair walks back from it as far as the floor.
///
/// ```text
///   processed | blocks | cached blocks | cached finalizations | floor
///      10     |   11   |   13 and 14   |       11 and 14      | 12, block missing
/// ```
pub fn cached_finalization_leaves_newer_floor_pending<H: TestHarness>() {
    const PREFIX: &str = "cached-around-newer-floor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 14>(&schemes);
        let [ten, eleven, thirteen, fourteen] = [9, 10, 12, 13].map(|i| &chain[i]);
        seed_stopped_state::<H>(
            &context,
            PREFIX,
            &[ten, eleven],
            &[],
            &[thirteen, fourteen],
            &[eleven, fourteen],
        )
        .await;

        // The floor waits for its own block, and block 11 is not delivered meanwhile.
        let (anchor, floor) = &chain[11];
        let config = Config {
            start: Start::Floor(floor.clone()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(application.pending_ack_heights().is_empty());
        assert_eq!(marshal.resolver.fetches().len(), 1);
        for height in [13, 14] {
            assert!(
                marshal
                    .mailbox
                    .get_block(Height::new(height))
                    .await
                    .is_some()
            );
        }
        assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());

        // The floor's block arrives and delivery starts there.
        assert!(
            marshal
                .mailbox
                .verified(floor.round(), anchor.clone())
                .await
        );
        let settled = settled.await.expect("the anchor must settle the floor");
        assert_eq!(settled.processed(), Some(Processed::Block(Height::new(11))));
        assert_eq!(settled.cutoff(), Cutoff::Round(floor.round()));
        for height in [12, 13] {
            assert_eq!(application.acknowledged().await, Height::new(height));
        }
        assert_processed_block_is_covered(&context, &marshal, &application, fourteen).await;
        assert!(!application.blocks().contains_key(&Height::new(11)));
    });
}

/// How repair meets the block of a pending floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloorBlockSeen {
    /// As the parent of a stored block.
    Parent,
    /// Through an archived finalization whose block is not stored.
    Archived,
    /// Through a cached finalization.
    Cached,
}

/// Repair under a pending floor must leave the floor's own block to the floor. Epoch zero ends at
/// block 12, which is finalized at view 12 and again at view 13. Storing it as an ordinary block
/// under the later finalization would make the floor at view 12 look already processed.
///
/// ```text
///              processed | cached | floor (buffer only) | later finalizations
///   Parent        10     |   11   |         12          | 13 with its block, 12 at view 13 cached
///   Archived      10     |   11   |         12          | 12 at view 13 and 13 without blocks
///   Cached        10     |   11   |         12          | 12 at view 13 cached
/// ```
pub fn repair_leaves_pending_floor_anchor<H: TestHarness>(seen: FloorBlockSeen) {
    const PREFIX: &str = "repair-pending-anchor";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Block 12 ends epoch zero and block 13 starts epoch one.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let chain = finalized_chain::<H, 12>(&schemes);
        let (anchor, floor) = &chain[11];
        let block = H::make_child_block(
            Round::new(Epoch::new(1), View::new(1)),
            View::zero(),
            anchor,
            1300,
            NUM_VALIDATORS as u16,
        );
        let finalize = |round, parent, block| {
            let proposal = Proposal::new(round, parent, H::commitment(block));
            H::make_finalization(proposal, &schemes, QUORUM)
        };
        let later = finalize(
            Round::new(Epoch::zero(), View::new(13)),
            View::new(12),
            anchor,
        );
        let later = (anchor.clone(), later);
        let successor = finalize(
            Round::new(Epoch::new(1), View::new(1)),
            View::zero(),
            &block,
        );
        let successor = (block, successor);

        // Start from block 10, with both later finalizations archived if the case needs them.
        if seen == FloorBlockSeen::Archived {
            let seed = context.child("seed");
            seed_stores::<H, Prunable>(&seed, PREFIX, &[], &[&later, &successor]).await;
        }
        let config = Config {
            epocher: FixedEpocher::new(NZU64!(13)),
            start: Start::Anchor(chain[9].0.clone().into()),
            ..actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            )
        };
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::manual_ack();
        let buffer = HeldBlocks::<H>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            Some(buffer.clone()),
        )
        .await;

        let peer = participants[1].clone();

        // Cache block 11, then request the earlier finalization of block 12 as the floor. The
        // block itself is not available yet.
        let (parent, parent_finalization) = &chain[10];
        assert!(
            marshal
                .mailbox
                .verified(parent_finalization.round(), parent.clone())
                .await
        );
        if seen != FloorBlockSeen::Archived {
            H::report_finalization(&mut marshal.mailbox.clone(), later.1.clone()).await;
        }
        let processed = Some(Processed::Block(Height::new(10)));
        assert_eq!(marshal.mailbox.get_processed().await, processed);

        // Installing the floor looks up block 12 before it reads the cached finalizations. The
        // block arrives between the two.
        if seen == FloorBlockSeen::Cached {
            buffer.insert_after_miss(anchor.clone());
        }
        marshal.mailbox.set_floor(floor.clone());
        let mut settled = pin!(marshal.mailbox.wait_for_floor());
        assert!(futures::poll!(&mut settled).is_pending());
        assert_eq!(marshal.mailbox.get_processed().await, processed);

        // The buffer now holds block 12 but does not announce it. The next repair pass meets the
        // floor's commitment and must leave the floor pending.
        if seen != FloorBlockSeen::Cached {
            buffer.insert(anchor.clone());
        }
        if seen == FloorBlockSeen::Parent {
            hint_and_deliver_finalization(&context, &marshal, peer, &successor).await;
        } else {
            request_missing_block(&marshal, H::commitment(&chain[3].0)).await;
        }
        assert_eq!(marshal.mailbox.get_processed().await, processed);
        assert!(futures::poll!(&mut settled).is_pending());
        assert!(application.pending_ack_heights().is_empty());
        assert!(marshal.mailbox.get_block(Height::new(12)).await.is_none());

        // The anchor reaches marshal and delivery skips to it.
        assert!(
            marshal
                .mailbox
                .verified(floor.round(), anchor.clone())
                .await
        );
        let settled = settled.await.expect("the anchor must settle the floor");
        assert_eq!(
            settled.processed(),
            Some(Processed::Absent(Height::new(11)))
        );
        assert_eq!(settled.cutoff(), Cutoff::Epoch(Epoch::zero()));
        assert_eq!(application.acknowledged().await, Height::new(12));
        if seen != FloorBlockSeen::Parent {
            buffer.insert(successor.0.clone());
            H::report_finalization(&mut marshal.mailbox.clone(), successor.1.clone()).await;
        }
        assert_processed_block_is_covered(&context, &marshal, &application, &successor).await;
        assert!(!application.blocks().contains_key(&Height::new(11)));
    });
}

/// A crash between the two finalized-archive syncs leaves a block durable without its
/// finalization. When the resolver delivered that finalization, no local copy survives,
/// because marshal does not cache a delivered finalization. Restart holds the block without
/// requesting anything, and delivers it once its height is hinted again and the finalization
/// is stored.
pub fn restart_holds_block_until_delivered_finalization_is_stored<H: TestHarness>() {
    // The resolver delivers block one with its finalization after a hint. The crash keeps the
    // block and loses its finalization by height.
    const PREFIX: &str = "interrupted-sync-delivered";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, peer, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 1>(context, PREFIX, [Origin::Delivered])
    });

    // Restart on those stores, and crash again afterwards.
    let (_, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(move |context| async move {
            // Startup has no finalization to restore. The block is held, no finalization is
            // readable for it, and marshal requests nothing.
            let (marshal, application) = restart_after_interrupted_sync::<H, Prunable>(
                &context,
                PREFIX,
                provider,
                &chain,
                NZUsize!(1),
            )
            .await;
            let height = H::height(&chain[0].0);
            assert_next_block_is_held(&context, &marshal, &application).await;
            assert_eq!(marshal.mailbox.get_info(Identifier::Latest).await, None);
            assert_eq!(marshal.mailbox.get_finalization(height).await, None);

            // Hint the height again and answer the fetch. The block is delivered once its
            // finalization is stored.
            hint_and_deliver_finalization(&context, &marshal, peer, &chain[0]).await;
            assert_processed_block_is_covered(&context, &marshal, &application, &chain[0]).await;
        });

    // The second crash shows that the delivered finalization became durable by height.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (certificates, _) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        assert!(
            certificates.has(Height::new(1)).await.unwrap(),
            "the delivered finalization must be archived"
        );
    });
}

/// A crash can leave blocks durable without their finalizations. Restart restores the highest
/// cached finalization and can deliver all blocks through that height before any are
/// acknowledged. The next block waits until the resolver delivers its finalization.
pub fn restart_dispatches_through_highest_cached_finalization<H: TestHarness>() {
    // Gap repair stores block one without a finalization, and consensus reports the
    // finalizations of blocks two and three. The crash keeps the three blocks and no
    // finalization by height, and only blocks two and three have a cached finalization.
    const PREFIX: &str = "interrupted-sync-mixed";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, peer, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 4>(
            context,
            PREFIX,
            [
                Origin::Repaired,
                Origin::Reported,
                Origin::Reported,
                Origin::Missing,
            ],
        )
    });

    // Restart on those stores with room to dispatch four blocks before any acknowledgement, and
    // crash again afterwards.
    let (_, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(move |context| async move {
            // Block four is stored above them with no finalization and nothing cached, as a
            // block that marshal did not write.
            let seed = context.child("seed");
            seed_uncached_block::<H>(&seed, PREFIX, &chain[3].0).await;

            // Startup restores the finalization of block three, the highest cached one, and
            // dispatches blocks one through three before any acknowledgement.
            let (marshal, application) = restart_after_interrupted_sync::<H, Prunable>(
                &context,
                PREFIX,
                provider,
                &chain,
                NZUsize!(4),
            )
            .await;
            let processed = marshal.mailbox.get_processed().await;
            assert_eq!(processed, Some(Processed::Block(Height::zero())));
            assert_eq!(
                application.pending_ack_heights(),
                chain[..3]
                    .iter()
                    .map(|(block, _)| H::height(block))
                    .collect::<Vec<_>>()
            );

            // Blocks one through three are processed in order under the restored finalization
            // of block three. That finalization is the tip.
            for (block, _) in &chain[..2] {
                assert_block_is_delivered(&context, &application, H::height(block)).await;
            }
            assert_processed_block_is_covered(&context, &marshal, &application, &chain[2]).await;

            // Block four has no finalization at or above it. It waits, and marshal requests
            // nothing for it.
            assert_next_block_is_held(&context, &marshal, &application).await;

            // Hint block four and answer the fetch. Its finalization becomes durable and
            // releases the block.
            hint_and_deliver_finalization(&context, &marshal, peer, &chain[3]).await;
            assert_processed_block_is_covered(&context, &marshal, &application, &chain[3]).await;
        });

    // The second crash shows which finalizations became durable by height. They are the
    // restored one at height three and the delivered one at height four. Block one has none,
    // and the cached finalization of block two was not copied.
    deterministic::Runner::from(checkpoint).start(|context| async move {
        let (certificates, _) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        for height in 1..=4 {
            assert_eq!(
                certificates.has(Height::new(height)).await.unwrap(),
                height >= 3,
                "only the highest cached finalization and the delivered one must be archived"
            );
        }
    });
}

/// Restart restores the cached finalization of a block that sits below a block with none. It
/// delivers the lower block without any new input and holds the block above it without
/// requesting anything.
///
/// Marshal reaches this state by its own writes. Consensus reports block one, so its
/// finalization is cached. The resolver delivers block two after a hint, and a delivered
/// finalization is not cached. A stop then keeps both blocks and loses both finalizations by
/// height.
///
/// The case also seeds the cached finalization of block three without storing its block.
/// Startup must still restore the finalization of block one.
pub fn restart_delivers_cached_block_below_uncached_block<H: TestHarness>() {
    // Consensus reports block one, and the resolver delivers block two after a hint. The crash
    // keeps both blocks and loses their finalizations by height. Only the finalization of
    // block one is in the cache.
    const PREFIX: &str = "interrupted-sync-uncached-above";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 3>(
            context,
            PREFIX,
            [Origin::Reported, Origin::Delivered, Origin::Missing],
        )
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        // Block three is not stored, and its finalization is in the cache.
        let [one, two, three] = chain;
        seed_cached_finalization::<H>(context.child("cache"), PREFIX, &three).await;
        assert_cached_finalization::<H>(context.child("reopened_cache"), PREFIX, &three).await;

        // Restart on those stores. Startup passes block two, restores the finalization of
        // block one and delivers block one.
        let stored = [one, two];
        let (marshal, application) = restart_after_interrupted_sync::<H, Prunable>(
            &context,
            PREFIX,
            provider,
            &stored,
            NZUsize!(1),
        )
        .await;
        assert!(
            marshal
                .mailbox
                .get_block(H::height(&three.0))
                .await
                .is_none()
        );
        assert_processed_block_is_covered(&context, &marshal, &application, &stored[0]).await;

        // Block two has no finalization at or above it. It waits, and marshal requests
        // nothing for it.
        assert_next_block_is_held(&context, &marshal, &application).await;
        assert_eq!(
            marshal
                .mailbox
                .get_finalization(H::height(&stored[1].0))
                .await,
            None
        );
    });
}

/// A stop can leave a block stored below a block that was lost, with the cached finalization
/// of the lost block and no finalization by height. Restart holds the stored block. The
/// cached finalization releases nothing and triggers no request, and an answered hint for the
/// held height releases the block.
///
/// Marshal can reach this state by its own writes. The resolver delivers block one after a
/// hint, and a delivered finalization is not cached. Consensus then reports block two, so its
/// finalization is cached. A stop keeps block one, whose section of the block archive synced,
/// and loses block two and both finalizations by height.
///
/// ```text
///                          1      2
///                       +------+------+
///  store::Blocks        |  B   |      |  block 2 was lost in the stop
///                       +------+------+
///  cache                |      |  f   |  the finalization of block 1 was not cached
///                       +------+------+
///  store::Certificates  |      |      |
///                       +------+------+
///  held                 |<---->|         until a hint for height 1 is answered or a
///                                        finalization at or above it is stored
/// ```
pub fn restart_holds_block_below_lost_finalized_block<H: TestHarness>() {
    const PREFIX: &str = "held-below-lost-block";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Seed block one with no finalization, and the finalization of block two in the
        // cache. Block two is not stored, and no finalization is stored by height.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [one, two] = finalized_chain::<H, 2>(&schemes);
        let seed = context.child("seed");
        seed_uncached_block::<H>(&seed, PREFIX, &one.0).await;
        seed_cached_finalization::<H>(context.child("cache"), PREFIX, &two).await;
        assert_cached_finalization::<H>(context.child("reopened_cache"), PREFIX, &two).await;
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        assert!(!has_block(&blocks, H::height(&two.0)).await);
        assert_eq!(certificates.last_index(), None);

        // Start marshal on those stores. The resolver records requests without answering
        // them, and the application acknowledges a block only when the test asks.
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            None,
        )
        .await;
        assert_eq!(application.acknowledged().await, Height::zero());

        // Block one is held. The cached finalization of block two does not release it, and
        // marshal requests neither block two nor a finalization.
        assert_next_block_is_held(&context, &marshal, &application).await;
        assert_eq!(marshal.mailbox.get_info(Identifier::Latest).await, None);
        assert_eq!(
            marshal.mailbox.get_finalization(H::height(&one.0)).await,
            None
        );

        // Hint block one and answer the fetch. Its finalization becomes durable and releases
        // the block.
        let peer = participants[1].clone();
        hint_and_deliver_finalization(&context, &marshal, peer, &one).await;
        assert_processed_block_is_covered(&context, &marshal, &application, &one).await;
    });
}

/// Restart can find a reported finalization in the cache after a crash loses its archive
/// copy. It holds the block while the restored copy is still syncing.
pub fn restart_holds_block_while_restored_finalization_syncs<H: TestHarness>() {
    // Consensus reports the finalization of block one. The crash keeps the block and loses its
    // finalization by height.
    const PREFIX: &str = "interrupted-restore-sync";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 1>(context, PREFIX, [Origin::Reported])
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        // Restart on a certificate archive whose syncs never complete, so the restored
        // finalization is written and never becomes durable.
        let (certificates, blocks) =
            reopen_interrupted_sync::<H, Prunable>(&context, PREFIX, &chain).await;
        let certificates = WithheldSync::new(certificates);
        let sync_started = certificates.sync_started();
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(PREFIX, provider, NZUsize!(1)),
            application.clone(),
            None,
        )
        .await;

        // Wait until startup reaches the sync of the restored finalization. A dispatch would
        // end the wait as well and fail the checks below.
        wait_until(
            &context,
            Duration::from_secs(5),
            "restore reaches its sync or dispatch",
            || sync_started.load(Ordering::Acquire) || !application.blocks().is_empty(),
        )
        .await;

        // The block stays held while that sync is pending, and nothing is requested.
        assert_next_block_is_held(&context, &marshal, &application).await;
        assert!(
            sync_started.load(Ordering::Acquire),
            "the restored finalization must start syncing"
        );
    });
}

/// A store can already have processed a block whose finalization is only in the cache.
/// Restart resumes at the processed height and leaves the older archived tip in place.
/// A new report for the processed block then advances the tip without redelivering it.
pub fn restart_keeps_processed_height_above_archived_tip<H: TestHarness>() {
    const PREFIX: &str = "processed-above-archived-tip";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        // Create the validator set and a chain of three finalized blocks.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [one, two, three] = finalized_chain::<H, 3>(&schemes);
        let archived_round = one.1.round();

        // Seed a store whose processed height is above its highest stored finalization. Blocks
        // one and two are stored and processed, only block one has a finalization by height,
        // and the finalization of block two is in the cache.
        let archives = context.child("archives");
        seed_stores::<H, Immutable>(&archives, PREFIX, &[&one.0, &two.0], &[&one]).await;
        seed_processed_height(
            context.child("metadata"),
            PREFIX,
            H::height(&two.0),
            Some(archived_round),
        )
        .await;
        seed_cached_finalization::<H>(context.child("cache"), PREFIX, &two).await;

        // Restart keeps both positions. The cached finalization of block two is readable, but
        // startup does not copy it into the archive for a processed block, so the tip stays at
        // block one and nothing is delivered or requested.
        let restart = context.child("restart");
        let (certificates, blocks) = <Immutable as Stores<H>>::open(&restart, PREFIX).await;
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &restart,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(H::height(&two.0)))
        );
        assert_eq!(
            marshal
                .mailbox
                .get_finalization(H::height(&two.0))
                .await
                .as_ref(),
            Some(&two.1)
        );
        let archived_tip = Some((H::height(&one.0), H::digest(&one.0)));
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            archived_tip
        );
        assert_eq!(application.tip(), archived_tip);
        assert_next_block_is_held(&context, &marshal, &application).await;

        // Reporting the finalization of the processed block stores it and moves the tip to
        // block two without delivering that block again.
        H::report_finalization(&mut marshal.mailbox, two.1.clone()).await;
        let new_tip = Some((H::height(&two.0), H::digest(&two.0)));
        assert_eq!(marshal.mailbox.get_info(Identifier::Latest).await, new_tip);
        assert_eq!(application.tip(), new_tip);
        assert_next_block_is_held(&context, &marshal, &application).await;

        // The next finalized block is delivered under its own finalization.
        assert!(
            marshal
                .mailbox
                .verified(three.1.round(), three.0.clone().into())
                .await
        );
        H::report_finalization(&mut marshal.mailbox, three.1.clone()).await;
        assert_processed_block_is_covered(&context, &marshal, &application, &three).await;
    });
}

/// Restart restores a cached finalization even if a stored block above the gap has none.
/// It delivers the covered block and requests only missing blocks.
pub fn restart_delivers_covered_block_below_gap<H: TestHarness>() {
    // Consensus reports block one, block two never reaches marshal, and the resolver delivers
    // block three after a hint. The crash keeps blocks one and three with no finalization by
    // height. Only the finalization of block one is in the cache.
    const PREFIX: &str = "interrupted-sync-gap";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 3>(
            context,
            PREFIX,
            [Origin::Reported, Origin::Missing, Origin::Delivered],
        )
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        // Restart on the two stored blocks. Block two is missing.
        let [one, (two, _), three] = chain;
        let stored = [one, three];
        let (marshal, application) = restart_after_interrupted_sync::<H, Prunable>(
            &context,
            PREFIX,
            provider,
            &stored,
            NZUsize!(1),
        )
        .await;
        assert!(marshal.mailbox.get_block(H::height(&two)).await.is_none());

        // Block three has no cached finalization, so startup passes it, crosses the gap and
        // restores the finalization of block one. Block one is delivered and block three stays
        // held.
        assert_processed_block_is_covered(&context, &marshal, &application, &stored[0]).await;
        assert!(application.pending_ack_heights().is_empty());

        // Gap repair requests block two by its commitment, and every fetch is for block two or
        // the finalization at its height. Marshal sends no targeted request.
        let block_two = handler::Key::Block(H::commitment(&two));
        let fetches = marshal.resolver.fetches();
        assert!(fetches.iter().any(|fetch| fetch.key == block_two));
        assert!(fetches.iter().all(|fetch| {
            fetch.key == block_two
                || fetch.key
                    == handler::Key::Finalized {
                        height: H::height(&two),
                    }
        }));
        assert!(marshal.resolver.targeted_is_empty());
    });
}

/// Restart restores the cached finalization of the highest stored block even if a gap separates
/// that block from a lower one whose finalization is also cached. It delivers the lower block
/// under the restored finalization and requests only the missing block.
pub fn restart_restores_cached_finalization_above_gap<H: TestHarness>() {
    // Consensus reports blocks one and three, and block two never reaches marshal. The crash
    // keeps both blocks with no finalization by height. Both finalizations are still in the
    // cache.
    const PREFIX: &str = "interrupted-sync-cached-above-gap";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 3>(
            context,
            PREFIX,
            [Origin::Reported, Origin::Missing, Origin::Reported],
        )
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        // Restart on the two stored blocks. Block two is missing.
        let [one, (two, _), three] = chain;
        let stored = [one, three];
        let (marshal, application) = restart_after_interrupted_sync::<H, Prunable>(
            &context,
            PREFIX,
            provider,
            &stored,
            NZUsize!(1),
        )
        .await;
        assert!(marshal.mailbox.get_block(H::height(&two)).await.is_none());

        // Startup visits the stored blocks from the top, so it reaches block three before it
        // crosses the gap and restores that finalization, not the one cached for block one.
        let (block, finalization) = &stored[1];
        let tip = Some((H::height(block), H::digest(block)));
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            tip,
            "startup must restore the highest cached finalization"
        );
        assert_eq!(application.tip(), tip);
        assert_eq!(
            marshal
                .mailbox
                .get_finalization(H::height(block))
                .await
                .as_ref(),
            Some(finalization)
        );

        // The restored finalization covers block one, which is delivered. Block three waits
        // for block two.
        let height = H::height(&stored[0].0);
        assert_block_is_delivered(&context, &application, height).await;
        while marshal.mailbox.get_processed().await != Some(Processed::Block(height)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert!(application.pending_ack_heights().is_empty());

        // Gap repair requests block two by its commitment, and every fetch is for block two or
        // the finalization at its height. Marshal sends no targeted request.
        let block_two = handler::Key::Block(H::commitment(&two));
        let fetches = marshal.resolver.fetches();
        assert!(fetches.iter().any(|fetch| fetch.key == block_two));
        assert!(fetches.iter().all(|fetch| {
            fetch.key == block_two
                || fetch.key
                    == handler::Key::Finalized {
                        height: H::height(&two),
                    }
        }));
        assert!(marshal.resolver.targeted_is_empty());
    });
}

/// Restart can open an archive with a distant block and no finalization. The gap does not
/// prevent it from answering requests, and the distant block stays held.
pub fn restart_skips_empty_heights_above_tip<H: TestHarness>() {
    const PREFIX: &str = "sparse-interrupted-sync";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Seed genesis and one block at a height far above it, with no finalization and nothing
        // cached. A startup that visited every height in between would not finish.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);
        let height = Height::new(1 << 40);
        let parent = H::make_test_block(
            H::digest(&genesis),
            H::commitment(&genesis),
            height.previous().unwrap(),
            100,
            NUM_VALIDATORS as u16,
        );
        let distant = H::make_test_block(
            H::digest(&parent),
            H::commitment(&parent),
            height,
            200,
            NUM_VALIDATORS as u16,
        );
        let digest = H::digest(&distant);
        let archives = context.child("archives");
        seed_stores::<H, Immutable>(&archives, PREFIX, &[&genesis, &distant], &[]).await;

        // Start marshal with no finalization that could cover the distant block.
        let restart = context.child("restart");
        let (certificates, blocks) = <Immutable as Stores<H>>::open(&restart, PREFIX).await;
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &restart,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            None,
        )
        .await;

        // Startup completes and marshal answers requests. The distant block is readable and has
        // no finalization, so it stays held, and marshal requests neither the block nor its
        // finalization.
        assert_eq!(application.acknowledged().await, Height::zero());
        assert_eq!(
            marshal
                .mailbox
                .get_block(height)
                .await
                .map(|block| block.digest()),
            Some(digest)
        );
        assert_eq!(marshal.mailbox.get_info(Identifier::Latest).await, None);
        assert_eq!(marshal.mailbox.get_finalization(height).await, None);
        assert_eq!(application.blocks().len(), 1);
        assert!(marshal.resolver.fetches().iter().all(|fetch| {
            fetch.key != handler::Key::Finalized { height }
                && fetch.key != handler::Key::Block(H::commitment(&distant))
        }));
        assert!(marshal.resolver.targeted_is_empty());
    });
}

/// Restart restores a cached finalization below a gap before applying a configured floor.
/// The floor block is the first block delivered even if an older finalization was restored.
pub fn restart_restores_finalization_below_gap_before_floor<H: TestHarness>() {
    // Consensus reports block one, and blocks two and three never reach marshal. The crash
    // keeps block one with no finalization by height. The finalization of block one is still
    // in the cache.
    const PREFIX: &str = "interrupted-sync-gap-with-floor";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, _, chain), checkpoint) = runner.start_and_recover(|context| {
        interrupt_finalized_sync::<H, Prunable, 3>(
            context,
            PREFIX,
            [Origin::Reported, Origin::Missing, Origin::Missing],
        )
    });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        // Block three is stored above a gap with no finalization and nothing cached, as a
        // block that marshal did not write. Reopen the stores. Block two is missing from the
        // block archive.
        let [one, two, three] = chain;
        let seed = context.child("seed");
        seed_uncached_block::<H>(&seed, PREFIX, &three.0).await;
        let (certificates, blocks) =
            reopen_interrupted_sync::<H, Prunable>(&context, PREFIX, &[one.clone(), three]).await;
        assert!(!has_block(&blocks, H::height(&two.0)).await);

        // Restart with the finalization of block two as the configured floor. The buffer holds
        // block two, so the floor installs without a fetch, and the reporter forwards every
        // update in order.
        let config = Config {
            start: Start::Floor(two.1.clone()),
            ..actor_config::<H>(PREFIX, provider, NZUsize!(1))
        };
        let (updates, mut received) = mpsc::unbounded_channel();
        let buffer = HeldBlocks::<H>::default();
        buffer.insert(two.0.clone());
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            ApplicationReporter { updates },
            Some(buffer),
        )
        .await;

        // The restored finalization of block one is reported as the tip before the finalization
        // of the floor is.
        for (block, finalization) in [&one, &two] {
            assert!(
                matches!(
                    received.recv().await,
                    Some(Update::Tip(round, height, digest))
                        if round == finalization.round()
                            && height == H::height(block)
                            && digest == H::digest(block)
                ),
                "tip at height {} must be reported before dispatch",
                H::height(block)
            );
        }

        // The floor block is the first block delivered. The processed height sits just below
        // it, and nothing was requested.
        let Some(Update::Block(block, _ack)) = received.recv().await else {
            panic!("configured floor block must be delivered");
        };
        assert_eq!(block.digest(), H::digest(&two.0));
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(H::height(&one.0)))
        );
        assert!(marshal.resolver.fetches().is_empty() && marshal.resolver.targeted_is_empty());
    });
}

/// A block persisted at a height beyond the last finalization is still surfaced via get_block,
/// and it is dispatched to the application only once a finalization at or above its height is
/// stored. This can happen if a crash occurs after persisting the block but before persisting
/// its finalization.
pub fn restart_surfaces_block_without_finalization<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        let Fixture {
            participants,
            schemes,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        setup_network_links(&mut oracle, &participants, LINK).await;

        let recovering_validator = participants[0].clone();

        // Build chain: genesis -> block_one -> block_two
        // Only block_one gets a finalization; block_two is an orphan.
        let [one, two] = finalized_chain::<H, 2>(&schemes);
        let (block_one, block_two) = (&one.0, &two.0);

        // Seed state: both blocks persisted, but only block_one has a
        // finalization. block_two is a block without a corresponding
        // finalization row.
        let partition_prefix = format!("validator-{recovering_validator}");
        let storage = context.child("storage");
        seed_stores::<H, Immutable>(
            &storage,
            &partition_prefix,
            &[block_one, block_two],
            &[&one],
        )
        .await;

        let mut recovering = H::setup_validator_with(
            context.child("recovering_validator"),
            &mut oracle,
            recovering_validator,
            ConstantProvider::new(schemes[0].clone()),
            NZUsize!(1),
            Application::manual_ack(),
        )
        .await;

        // The tip tracks the highest finalization, not the highest block.
        assert_eq!(
            recovering.mailbox.get_info(Identifier::Latest).await,
            Some((Height::new(1), H::digest(block_one))),
            "latest tip should be derived from the highest stored finalization"
        );
        assert_eq!(
            recovering
                .mailbox
                .get_block(Height::new(2))
                .await
                .map(application_encoding::<H>),
            Some(application_encoding::<H>(block_two.clone().into())),
            "block without a finalization row should still be queryable by height"
        );
        assert_eq!(
            recovering.mailbox.get_info(Height::new(2)).await,
            Some((Height::new(2), H::digest(block_two))),
            "block info should fall back to the finalized-block archive"
        );

        // Walk the application through sequential acks. The stored
        // finalization covers block_one. block_two has no finalization at
        // or above its height, so it is not dispatched.
        assert_eq!(recovering.application.acknowledged().await, Height::zero());
        assert_eq!(recovering.application.acknowledged().await, Height::new(1));
        while recovering.mailbox.get_processed().await != Some(Processed::Block(Height::new(1))) {
            context.sleep(Duration::from_millis(10)).await;
        }
        context.sleep(Duration::from_secs(1)).await;
        assert!(
            recovering.application.pending_ack_heights().is_empty(),
            "block without a finalization at or above its height must not be dispatched"
        );

        // Reporting the finalization again stores it and releases the block.
        H::report_finalization(&mut recovering.mailbox, two.1.clone()).await;
        assert_eq!(recovering.application.acknowledged().await, Height::new(2));
        let stored = recovering
            .mailbox
            .get_finalization(Height::new(2))
            .await
            .expect("finalization reported for a stored block must be kept");
        assert_eq!(stored.proposal, two.1.proposal);
        assert_eq!(
            recovering.mailbox.get_info(Identifier::Latest).await,
            Some((Height::new(2), H::digest(block_two))),
            "latest finalized height must follow the reported finalization"
        );
        assert_eq!(
            recovering.application.tip(),
            Some((Height::new(2), H::digest(block_two))),
            "application tip must follow the reported finalization"
        );
    });
}

/// If a crash interrupts the sync of the height archives, the lookup recovers the finalization
/// from the digest cache when the block was stored by height without its certificate. The
/// block above it has a stored finalization, so startup leaves the cached one in the cache and
/// the lookup must read it from there.
pub fn restart_reads_cached_finalization<H: TestHarness>() {
    const PARTITION_PREFIX: &str = "restart-reads-cached-finalization";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        // Create the validator set, block one and its finalization.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);

        // Block two sits above it with a finalization stored by height, so startup has nothing
        // to restore and leaves the finalization of block one in the cache.
        let [one, above] = finalized_chain::<H, 2>(&schemes);

        // The digest cache sync and the block archive sync completed before the crash.
        let storage = context.child("storage");
        seed_cached_finalization::<H>(storage.child("cache"), PARTITION_PREFIX, &one).await;
        seed_stores::<H, Immutable>(
            &storage,
            PARTITION_PREFIX,
            &[&genesis, &one.0, &above.0],
            &[&above],
        )
        .await;

        // Restart without reporting anything, so only stored state can answer the lookup.
        let restart = context.child("restart");
        let (certificates, blocks) =
            <Immutable as Stores<H>>::open(&restart, PARTITION_PREFIX).await;
        let marshal = start_actor::<H, _, _, _>(
            &restart,
            certificates,
            blocks,
            actor_config::<H>(
                PARTITION_PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            Application::<H::ApplicationBlock>::manual_ack(),
            None,
        )
        .await;

        // The tip is block two, and the lookup for block one reads its finalization from the
        // cache.
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            Some((H::height(&above.0), H::digest(&above.0)))
        );
        assert_eq!(
            marshal.mailbox.get_finalization(H::height(&one.0)).await,
            Some(one.1)
        );
    });
}

/// Opens prunable stores whose syncs take `pace` of deterministic time.
pub(crate) async fn paced_stores<H: TestHarness>(
    context: &deterministic::Context,
    partition_prefix: &str,
    pace: Duration,
) -> (
    PacedStore<<Prunable as Stores<H>>::Certificates>,
    PacedStore<<Prunable as Stores<H>>::Blocks>,
) {
    let (certificates, blocks) = <Prunable as Stores<H>>::open(context, partition_prefix).await;
    (
        PacedStore {
            inner: certificates,
            context: context.child("finalizations_pacer"),
            pace,
        },
        PacedStore {
            inner: blocks,
            context: context.child("blocks_pacer"),
            pace,
        },
    )
}

/// A repair at or below the archived tip adds a new block write. The preceding block's
/// acknowledgement must not release the repaired block until its write is durable.
///
/// With `repair_at_tip` the archived tip is the finalization of the repaired block. Without it
/// the archived tip is the finalization of block three, above the repaired block.
pub fn repaired_block_waits_for_durability_at_or_below_tip<H: TestHarness>(repair_at_tip: bool) {
    const PREFIX: &str = "repair-durability-at-or-below-tip";
    const PACE: Duration = Duration::from_millis(400);
    deterministic::Runner::timed(Duration::from_secs(30)).start(move |mut context| async move {
        // Create the validator set and three finalized blocks. The archived tip is the
        // finalization of block two or of block three, as the case selects.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [one, two, three] = finalized_chain::<H, 3>(&schemes);
        let tip = if repair_at_tip { &two } else { &three };

        // Seed blocks one and three and the finalization of the tip, all durable. Block two is
        // missing from the block archive, and its finalization is in the cache.
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&one.0, &three.0], &[tip]).await;
        seed_cached_finalization::<H>(context.child("cache"), PREFIX, &two).await;

        // Start marshal on stores whose syncs take one pace. It dispatches block one. Block two
        // is missing at or below the tip, so marshal requests it.
        let (certificates, blocks) = paced_stores::<H>(&context, PREFIX, PACE).await;
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            None,
        )
        .await;
        assert_eq!(application.acknowledged().await, Height::zero());
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            Some((H::height(&tip.0), H::digest(&tip.0)))
        );
        assert!(marshal.mailbox.get_block(H::height(&two.0)).await.is_none());
        assert_eq!(
            marshal.mailbox.get_finalization(H::height(&two.0)).await,
            repair_at_tip.then(|| two.1.clone())
        );
        assert_eq!(application.pending_ack_heights(), vec![H::height(&one.0)]);

        // Answer the request for block two. Marshal stores the block with its cached
        // finalization and has not yet seen the sync of that write complete.
        let key = handler::Key::Block(H::commitment(&two.0));
        let fetch = marshal
            .resolver
            .fetches()
            .into_iter()
            .find(|fetch| fetch.key == key)
            .expect("marshal must request the missing block");
        let block: VariantBlock<H> = two.0.clone().into();
        assert_eq!(
            deliver(&marshal, fetch.key, fetch.subscriber, block.encode()).await,
            Outcome::Resolved(Resolution::Complete)
        );
        assert_eq!(
            marshal
                .mailbox
                .get_block(H::height(&two.0))
                .await
                .map(|stored| stored.digest()),
            Some(H::digest(&two.0))
        );

        // Acknowledging block one retries dispatch before marshal sees the sync of the repair
        // complete. Block two must stay held, although a finalization at or above it is
        // already durable.
        assert_eq!(application.acknowledge_next(), Some(H::height(&one.0)));
        wait_until(
            &context,
            Duration::from_secs(5),
            "first block processed",
            || parse_processed_height(&context.encode()) == Some(H::height(&one.0).get()),
        )
        .await;
        context.sleep(PACE / 8).await;
        assert!(
            application.pending_ack_heights().is_empty(),
            "the repair must sync before its block is delivered at tip {}",
            H::height(&tip.0)
        );

        // The sync releases block two. Block three is delivered after it only in the case
        // whose tip covers block three.
        assert_eq!(application.acknowledged().await, H::height(&two.0));
        if repair_at_tip {
            // Marshal retries dispatch before get_processed can report block two.
            let processed = Some(Processed::Block(H::height(&two.0)));
            while marshal.mailbox.get_processed().await != processed {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert!(!application.blocks().contains_key(&H::height(&three.0)));
        } else {
            assert_eq!(application.acknowledged().await, H::height(&three.0));
        }
    });
}

/// A block stored above every finalization waits for a finalization at or above it to become
/// durable. A finalization that is stored but still syncing does not release it when an
/// earlier sync completes or when an acknowledgement retries dispatch, because a crash could
/// lose that finalization after the application has processed the block.
pub fn block_waits_for_durable_finalization_above_it<H: TestHarness>() {
    const PREFIX: &str = "durable-finalization-above";
    const PACE: Duration = Duration::from_millis(400);
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    runner.start(|mut context| async move {
        // Create the validator set and three chained blocks. Each block is finalized in the
        // view of its height.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [one, two, three] = finalized_chain::<H, 3>(&schemes);

        // Block two is stored and no finalization is.
        seed_uncached_block::<H>(&context, PREFIX, &two.0).await;

        // Marshal starts on stores whose syncs take one pace each.
        let storage = context.child("paced");
        let (certificates, finalized) = paced_stores::<H>(&storage, PREFIX, PACE).await;
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            finalized,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(4),
            ),
            application.clone(),
            None,
        )
        .await;
        assert_eq!(application.acknowledged().await, Height::zero());

        // The finalization of block one starts a paced sync, and the finalization of block
        // three starts a second one half a pace later.
        for ((block, finalization), wait) in [(&one, PACE / 2), (&three, Duration::ZERO)] {
            assert!(
                marshal
                    .mailbox
                    .verified(finalization.round(), block.clone().into())
                    .await
            );
            H::report_finalization(&mut marshal.mailbox, finalization.clone()).await;
            wait_until(
                &context,
                Duration::from_secs(5),
                "finalization stored",
                || application.tip() == Some((H::height(block), H::digest(block))),
            )
            .await;
            context.sleep(wait).await;
        }

        // The first sync completes and releases block one only.
        wait_until(
            &context,
            Duration::from_secs(5),
            "block one delivered",
            || !application.pending_ack_heights().is_empty(),
        )
        .await;
        assert_eq!(
            application.pending_ack_heights(),
            vec![Height::new(1)],
            "block must not be delivered before a finalization at or above it is durable"
        );

        // Acknowledging block one retries dispatch while the second sync is still in flight.
        assert_eq!(application.acknowledge_next(), Some(Height::new(1)));
        wait_until(
            &context,
            Duration::from_secs(5),
            "block one processed",
            || parse_processed_height(&context.encode()) == Some(1),
        )
        .await;
        context.sleep(PACE / 8).await;
        assert!(
            application.pending_ack_heights().is_empty(),
            "block must not be delivered before a finalization at or above it is durable"
        );

        // The second sync releases blocks two and three.
        wait_until(&context, Duration::from_secs(5), "blocks delivered", || {
            application.pending_ack_heights() == vec![Height::new(2), Height::new(3)]
        })
        .await;
    });
}

type SyncRelease = oneshot::Sender<Result<(), commonware_runtime::Error>>;

/// A marshal with independent controls for cache and finalized archive syncs.
struct HeldSyncRun<H: TestHarness> {
    /// The running actor.
    marshal: Marshal<H>,
    /// Holds the dispatched blocks until the case acknowledges them.
    application: Application<H::ApplicationBlock>,
    /// The syncs of the round cache and stream metadata.
    cache: PendingSyncs,
    /// The syncs of the two finalized archives.
    archives: PendingSyncs,
    /// The puts and gets the block archive received.
    operations: Arc<Mutex<Vec<Op>>>,
}

impl<H: TestHarness> HeldSyncRun<H> {
    /// Start at genesis with a chain of unreported finalizations.
    async fn start<const N: usize>(
        context: &mut deterministic::Context,
        partition_prefix: &str,
    ) -> (Self, [Finalized<H>; N]) {
        // Give the archives a separate gate from the actor's own storage.
        let archives = PendingSyncs::default();
        archives.unblock();
        let (certificates, blocks) = <Prunable as Stores<H, _>>::open(
            &DelayedSyncContext {
                inner: context.child("archives"),
                pending: archives.clone(),
            },
            partition_prefix,
        )
        .await;
        let blocks = Recording::new(blocks, |_| 0);
        let operations = blocks.ops();
        let cache = PendingSyncs::default();
        cache.unblock();

        // Acknowledge genesis before the case reports any certificates.
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(context, NAMESPACE, NUM_VALIDATORS);
        let provider = ConstantProvider::new(schemes[0].clone());
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let marshal = start_actor::<H, _, _, _>(
            &DelayedSyncContext {
                inner: context.child("held"),
                pending: cache.clone(),
            },
            certificates,
            blocks,
            actor_config::<H>(partition_prefix, provider, NZUsize!(1)),
            application.clone(),
            None,
        )
        .await;
        assert_eq!(application.acknowledged().await, Height::zero());
        let run = Self {
            marshal,
            application,
            cache,
            archives,
            operations,
        };
        (run, finalized_chain::<H, N>(&schemes))
    }

    /// Pause the first block's archive sync and the second certificate's cache sync.
    async fn hold_overlapping_syncs(
        &mut self,
        one: &Finalized<H>,
        two: &Finalized<H>,
    ) -> (SyncRelease, SyncRelease) {
        // Make both blocks available before reporting either finalization.
        let mailbox = &mut self.marshal.mailbox;
        for (block, certificate) in [one, two] {
            assert!(
                mailbox
                    .verified(certificate.round(), block.clone().into())
                    .await
            );
        }

        // Wait for each write to reach its own gate.
        self.archives.arm();
        let first = next_pending_sync(&self.archives);
        H::report_finalization(mailbox, one.1.clone()).await;
        first.blocked.await.unwrap();
        self.cache.arm();
        let second = next_pending_sync(&self.cache);
        H::report_finalization(mailbox, two.1.clone()).await;
        second.blocked.await.unwrap();
        assert!(self.application.pending_ack_heights().is_empty());
        (first.release, second.release)
    }

    /// Returns whether the block archive received a put at `height`.
    fn wrote_block(&self, height: Height) -> bool {
        self.operations
            .lock()
            .iter()
            .any(|op| matches!(op, Op::Put(written, _) if *written == height))
    }
}

/// A locally available block cannot reach the finalized archive while its reported
/// finalization is still syncing in the cache.
pub fn reported_finalization_sync_precedes_block_write<H: TestHarness>() {
    const PREFIX: &str = "reported-finalization-sync";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        let (mut run, [finalized]) = HeldSyncRun::<H>::start::<1>(&mut context, PREFIX).await;
        let (block, finalization) = &finalized;

        // Make the block available locally, so handling its finalization needs no fetch.
        assert!(
            run.marshal
                .mailbox
                .verified(finalization.round(), block.clone().into())
                .await
        );
        assert_eq!(
            run.marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        assert_eq!(
            run.marshal
                .mailbox
                .get_block(&H::digest(block))
                .await
                .map(|stored| stored.digest()),
            Some(H::digest(block))
        );

        // Hold the next sync and report the finalization. Marshal starts syncing the
        // finalization into its cache and must wait there before it writes the block.
        run.cache.arm();
        let sync = next_pending_sync(&run.cache);
        H::report_finalization(&mut run.marshal.mailbox, finalization.clone()).await;
        select! {
            entered = sync.blocked => {
                entered.expect("reported finalization must wait for its cache sync");
            },
            _ = run.application.acknowledged() => {
                panic!("block must not be delivered while the cache sync is pending");
            },
            _ = context.sleep(Duration::from_secs(5)) => panic!("the cache sync must begin"),
        }

        // While that sync is held, the block has not reached the block archive.
        assert!(
            !run.wrote_block(H::height(block)),
            "block must not be written while the cache sync is pending"
        );

        // Releasing the sync lets marshal write the block and deliver it.
        sync.release
            .send(Ok(()))
            .expect("the cache sync must still be waiting");
        assert_processed_block_is_covered(&context, &run.marshal, &run.application, &finalized)
            .await;
        assert!(run.wrote_block(H::height(block)));
    });
}

/// The second certificate must hold back its own block and tip, even as block 1 dispatches.
pub fn dispatch_while_next_finalization_syncs<H: TestHarness>() {
    const PREFIX: &str = "dispatch-during-cache-sync";
    deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
        // Hold both writes with room to deliver block 1.
        let (mut run, [one, two]) = HeldSyncRun::<H>::start::<2>(&mut context, PREFIX).await;
        let (archive, cache) = run.hold_overlapping_syncs(&one, &two).await;

        // Releasing only the archive must deliver exactly block 1.
        archive.send(Ok(())).unwrap();
        select! {
            height = run.application.acknowledged() => assert_eq!(height, H::height(&one.0)),
            _ = context.sleep(Duration::from_secs(1)) => {
                panic!("block 1 waited for the next certificate")
            },
        }
        assert_eq!(
            run.application.tip(),
            Some((H::height(&one.0), H::digest(&one.0)))
        );
        assert!(!run.wrote_block(H::height(&two.0)));

        // The second certificate now permits its block write and delivery.
        cache.send(Ok(())).unwrap();
        assert_processed_block_is_covered(&context, &run.marshal, &run.application, &two).await;
    });
}

/// An interrupted archive sync or failed certificate sync stops delivery while the other waits.
pub fn archive_shutdown_during_finalization_sync<H: TestHarness>(failed: bool) {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(15))),
    );
    runner.start(|mut context| async move {
        // Hold the first block's archive write and the next certificate's cache write.
        let (mut run, [one, two]) =
            HeldSyncRun::<H>::start::<2>(&mut context, "archive-shutdown").await;
        let (archive, cache) = run.hold_overlapping_syncs(&one, &two).await;

        // Finish only the write that stops the actor.
        if failed {
            cache
                .send(Err(commonware_runtime::Error::WriteFailed))
                .unwrap();
        } else {
            drop(archive);
        }

        // Neither block can be delivered.
        let result = run.marshal.handle.await;
        if failed {
            assert!(matches!(result, Err(commonware_runtime::Error::Exited)));
        } else {
            result.expect("a pending cache write must not prevent shutdown");
        }
        assert!(run.application.pending_ack_heights().is_empty());
        assert_eq!(run.application.tip().unwrap().0, H::height(&one.0));
    });
}

/// Closing the floor's cache writer stops installation before it can advance the floor.
pub fn shutdown_during_floor_cache_sync<H: TestHarness>() {
    deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
        // Stop the cache writer after the floor proof has reached it.
        let (run, [(_, proof)]) =
            HeldSyncRun::<H>::start::<1>(&mut context, "floor-cache-stop").await;
        assert_eq!(
            run.marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        run.cache.arm();
        let sync = next_pending_sync(&run.cache);
        run.marshal.mailbox.set_floor(proof);
        sync.blocked.await.unwrap();
        drop(sync.release);

        // The floor has no durable anchor to dispatch.
        run.marshal.handle.await.unwrap();
        assert!(run.application.pending_ack_heights().is_empty());
    });
}

/// A write Marshal waits for before handling the next message.
#[derive(Clone, Copy, Debug)]
pub enum SyncPoint {
    Progress,
    FloorMetadata,
    PeerBlock,
}

/// A worker interruption must stop the actor without hiding a real write failure.
pub fn shutdown_during_blocking_sync<H: TestHarness>(
    point: SyncPoint,
    error: commonware_runtime::Error,
) {
    let runner = deterministic::Runner::new(
        deterministic::Config::new()
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(15))),
    );
    runner.start(|mut context| async move {
        // Wait for genesis to be durable before arming any write.
        let (mut run, [(one, proof), (two, second)]) =
            HeldSyncRun::<H>::start::<2>(&mut context, "blocking-sync").await;
        let mailbox = &mut run.marshal.mailbox;
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );

        // Hold the write that completes the selected operation.
        let sync = match point {
            SyncPoint::Progress => {
                // Only the application acknowledgement can advance the processed height.
                assert!(mailbox.verified(proof.round(), one.into()).await);
                H::report_finalization(mailbox, proof).await;
                wait_until(&context, Duration::from_secs(5), "block delivered", || {
                    !run.application.pending_ack_heights().is_empty()
                })
                .await;
                run.cache.arm();
                let sync = next_pending_sync(&run.cache);
                assert_eq!(run.application.acknowledge_next(), Some(Height::new(1)));
                sync
            }
            SyncPoint::FloorMetadata => {
                // The floor proof is already cached when the anchor reaches the archives.
                assert!(mailbox.verified(second.round(), two.into()).await);
                run.archives.arm();
                let anchor = next_pending_sync(&run.archives);
                mailbox.set_floor(second);
                anchor.blocked.await.unwrap();
                run.cache.arm();
                let sync = next_pending_sync(&run.cache);
                anchor.release.send(Ok(())).unwrap();
                sync
            }
            SyncPoint::PeerBlock => {
                // A fetched ancestor without a finalization goes into the height cache.
                let commitment = H::commitment(&one);
                let subscription = mailbox.subscribe_by_commitment(
                    commitment,
                    CommitmentFallback::FetchByCommitment {
                        height: H::height(&one),
                        round: Some(proof.round()),
                    },
                );
                let _ = mailbox.get_processed().await;
                let fetch = run
                    .marshal
                    .resolver
                    .fetches()
                    .into_iter()
                    .find(|fetch| fetch.key == handler::Key::Block(commitment))
                    .expect("missing ancestor fetch");
                run.cache.arm();
                let sync = next_pending_sync(&run.cache);
                let block: VariantBlock<H> = one.into();
                assert_eq!(
                    deliver(&run.marshal, fetch.key, fetch.subscriber, block.encode()).await,
                    Outcome::Resolved(Resolution::Complete)
                );
                assert_eq!(subscription.await.unwrap().digest(), block.digest());
                sync
            }
        };

        // Keep ingress open so only the interrupted write can stop the actor.
        sync.blocked.await.unwrap();
        let failed = matches!(error, commonware_runtime::Error::WriteFailed);
        sync.release.send(Err(error)).unwrap();
        if failed {
            assert!(matches!(
                run.marshal.handle.await,
                Err(commonware_runtime::Error::Exited)
            ));
        } else {
            run.marshal.handle.await.unwrap();
        }
        assert!(run.application.pending_ack_heights().is_empty());
    });
}

/// A cooperative stop cancels the archive wait before the actor can deliver the block.
pub fn shutdown_cancels_archive_wait<H: TestHarness>(failed: bool) {
    deterministic::Runner::timed(Duration::from_secs(15)).start(|mut context| async move {
        // Leave the actor in its outer select with a pending archive receipt.
        let (mut run, [(block, proof)]) =
            HeldSyncRun::<H>::start::<1>(&mut context, "archive-stop").await;
        let mailbox = &mut run.marshal.mailbox;
        assert!(mailbox.verified(proof.round(), block.into()).await);
        run.archives.arm();
        let sync = next_pending_sync(&run.archives);
        H::report_finalization(mailbox, proof).await;
        sync.blocked.await.unwrap();
        assert_eq!(
            mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );

        // Stop before the actor can poll either a pending or a failed write again.
        if failed {
            sync.release
                .send(Err(commonware_runtime::Error::WriteFailed))
                .unwrap();
        }
        context.child("stop").stop(0, None).await.unwrap();
        run.marshal.handle.await.unwrap();
        assert!(run.application.pending_ack_heights().is_empty());
    });
}

/// A peer can answer after a local candidate reaches the verified archive. Only an exact
/// match can cover the reply, and its write may still be in flight.
pub fn late_notarized_reply_reuses_verified_block<H: TestHarness>() {
    const PREFIX: &str = "late-notarized";
    for (same_digest, same_view) in [(false, true), (true, false), (true, true)] {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            // Delay only the actor's cache writes. Let genesis finish first.
            let Fixture { schemes, .. } =
                bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
            let provider = ConstantProvider::new(schemes[0].clone());
            let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
            let writes = PendingSyncs::default();
            let cache = DelayedSyncContext {
                inner: context.child("cache"),
                pending: writes.clone(),
            };
            let application = Application::<H::ApplicationBlock>::manual_ack();
            let marshal = drive_pending_syncs(
                &writes,
                start_actor::<H, _, _, _>(
                    &cache,
                    certificates,
                    blocks,
                    actor_config::<H>(PREFIX, provider, NZUsize!(1)),
                    application.clone(),
                    None,
                ),
            )
            .await;
            let mailbox = &marshal.mailbox;
            drive_pending_syncs(&writes, async {
                assert_eq!(application.acknowledged().await, Height::zero());
                while mailbox.get_processed().await != Some(Processed::Block(Height::zero())) {
                    commonware_runtime::utils::reschedule().await;
                }
            })
            .await;

            // Request the missing block before the local candidate arrives.
            let genesis = H::genesis_block(NUM_VALIDATORS as u16);
            let make = |time| {
                H::make_test_block(
                    H::digest(&genesis),
                    H::commitment(&genesis),
                    Height::new(1),
                    time,
                    NUM_VALIDATORS as u16,
                )
            };
            let block = make(100);
            let commitment = H::commitment(&block);
            let verified = Round::new(Epoch::zero(), View::new(1));
            let round = Round::new(Epoch::zero(), View::new(if same_view { 1 } else { 2 }));
            let proof = H::make_notarization(
                Proposal::new(round, View::zero(), commitment),
                &schemes,
                QUORUM,
            );
            mailbox.hint_notarized(round, commitment);
            mailbox.get_processed().await;
            let fetch = marshal.resolver.fetches().pop().expect("missing fetch");
            assert_eq!(fetch.key, handler::Key::Notarized { round });

            // Leave a matching write pending. A different digest or view needs a new copy.
            let local = if same_digest {
                block.clone()
            } else {
                make(101)
            };
            assert_eq!(H::digest(&local) == H::digest(&block), same_digest);
            let (tx, rx) = oneshot::channel();
            mailbox.verified_deferred(verified, local.into(), tx);
            let receipt = rx.await.expect("verified write was dropped");
            let reuse = same_digest && same_view;
            let held = reuse.then(|| next_pending_sync(&writes));
            writes.unblock();

            // Only the reply handler can poll the held write while we keep its receipt idle.
            let block: VariantBlock<H> = block.into();
            let value = (proof, block).encode();
            assert_eq!(
                deliver(&marshal, fetch.key, fetch.subscriber, value).await,
                Outcome::Resolved(Resolution::Complete)
            );
            if let Some(sync) = held {
                select! {
                    result = sync.blocked => result.expect("verified sync abandoned"),
                    _ = mailbox.get_processed() => panic!("recovery bypassed the verified sync"),
                }
                select! {
                    _ = mailbox.get_processed() => panic!("recovery advanced before durability"),
                    _ = context.sleep(Duration::from_secs(1)) => {}
                }
                sync.release.send(Ok(())).unwrap();
            }
            receipt.await.expect("verified sync failed");

            // Read the gauges after the actor has finished handling the reply.
            assert_eq!(
                mailbox.get_processed().await,
                Some(Processed::Block(Height::zero()))
            );
            let metrics = context.encode();
            assert!(has_metric_value(
                &metrics,
                "cache_verified_items_tracked",
                1
            ));
            assert!(has_metric_value(
                &metrics,
                "cache_notarizations_items_tracked",
                1
            ));
            assert!(has_metric_value(
                &metrics,
                "cache_notarized_items_tracked",
                u64::from(!reuse)
            ));
        });
    }
}

/// A finalization that the resolver delivers is not cached, whether it is below the tip, at
/// the tip or above it. Neither a filled gap nor an answered hint adds a cache sync.
pub fn delivered_finalization_skips_cache<H: TestHarness>() {
    const PREFIX: &str = "delivered-finalization-uncached";
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Create the validator set and three chained blocks with their finalizations, and start
        // marshal with a resolver that records requests without answering them.
        let Fixture {
            schemes,
            participants,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [(one, first), (two, second), three] = finalized_chain::<H, 3>(&schemes);
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::<H::ApplicationBlock>::default();
        let mut marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            None,
        )
        .await;

        // A hint for height two leaves a request for its finalization open.
        let peer = participants[1].clone();
        let hinted = hint_finalized(&context, &marshal, peer.clone(), H::height(&two)).await;

        // Consensus reports the finalization of block two, which becomes the tip. Block one is
        // missing, so gap repair requests the finalization at its height.
        let tip = (H::height(&two), H::digest(&two));
        assert!(
            marshal
                .mailbox
                .verified(second.round(), two.clone().into())
                .await
        );
        H::report_finalization(&mut marshal.mailbox, second).await;
        let key = handler::Key::Finalized {
            height: H::height(&one),
        };
        wait_until(&context, Duration::from_secs(5), "gap repair fetch", || {
            marshal
                .resolver
                .fetches()
                .iter()
                .any(|fetch| fetch.key == key)
        })
        .await;
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            Some(tip)
        );

        // Record the sync counts of the cached finalizations. The report above synced them
        // once.
        let before = cache_finalization_syncs(&context.encode());
        assert!(
            !before.is_empty(),
            "sync metrics must cover the cached finalizations"
        );

        // The hinted peer answers with block two and a finalization from a later view, which is
        // exactly at the tip. Marshal accepts it, and the cache does not sync.
        let later = H::make_finalization(
            Proposal::new(
                Round::new(Epoch::zero(), View::new(3)),
                View::new(1),
                H::commitment(&two),
            ),
            &schemes,
            QUORUM,
        );
        let value = finalized_response::<H>(&two, &later);
        assert_eq!(
            deliver(&marshal, hinted.key, hinted.subscriber, value).await,
            Outcome::Resolved(Resolution::Complete)
        );
        assert_eq!(
            marshal.mailbox.get_info(Identifier::Latest).await,
            Some(tip)
        );
        assert_eq!(
            cache_finalization_syncs(&context.encode()),
            before,
            "a finalization at the tip must not sync the cache"
        );

        // Answer the request with block one and its finalization, and wait until both blocks
        // are processed.
        let fetch = marshal
            .resolver
            .fetches()
            .into_iter()
            .find(|fetch| fetch.key == key)
            .expect("marshal must request the missing finalization");
        let value = finalized_response::<H>(&one, &first);
        assert_eq!(
            deliver(&marshal, fetch.key, fetch.subscriber, value).await,
            Outcome::Resolved(Resolution::Complete)
        );
        wait_until(&context, Duration::from_secs(5), "blocks processed", || {
            parse_processed_height(&context.encode()) == Some(tip.0.get())
        })
        .await;

        // The delivered finalization is stored by height, and the cache did not sync again.
        assert_eq!(
            marshal.mailbox.get_finalization(H::height(&one)).await,
            Some(first)
        );
        assert_eq!(
            cache_finalization_syncs(&context.encode()),
            before,
            "a finalization at or below the tip must not sync the cache"
        );

        // Hint block three, which is above the tip, and answer the fetch. Marshal stores the
        // finalization by height and delivers the block, and the cache still does not sync.
        let height = H::height(&three.0);
        hint_and_deliver_finalization(&context, &marshal, peer, &three).await;
        wait_until(
            &context,
            Duration::from_secs(5),
            "block three processed",
            || parse_processed_height(&context.encode()) == Some(height.get()),
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_finalization(height).await,
            Some(three.1)
        );
        assert_eq!(
            cache_finalization_syncs(&context.encode()),
            before,
            "a finalization above the tip must not sync the cache"
        );
    });
}

/// A second certificate scheme, for cases that change the scheme between epochs.
pub type S2 = ed25519_scheme::Scheme<PublicKey>;

/// Flat multi-era verifier over [S] and [S2].
pub mod both {
    use super::{Epoch, S, S2};

    commonware_cryptography::impl_certificate_indexed!(
        Epoch;
        First => S,
        Second => S2,
    );
}

/// Holds the certificates of [S] and [S2].
pub type Both = both::Verifier;

/// Longest a scheme change case waits for marshal to deliver the blocks below an announced tip.
///
/// Repair fetches the missing blocks in round trips over [LINK], and a case repairs fewer than
/// fifty blocks, so the bound is far above what a healthy run needs.
const DELIVERY_BOUND: Duration = Duration::from_secs(10);

/// The chain a scheme change case builds.
struct Chain<H: TestHarness> {
    parent: D,
    parent_commitment: H::Commitment,

    /// The block at each height, from height 1.
    blocks: Vec<H::TestBlock>,

    /// The finalization of each block, as the scheme that certified it encodes it.
    finalizations: Vec<Bytes>,
}

impl<H: TestHarness> Chain<H> {
    /// Returns a chain that holds only genesis.
    fn new() -> Self {
        Self {
            parent: Sha256::hash(&[b""]),
            parent_commitment: H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            blocks: Vec::new(),
            finalizations: Vec::new(),
        }
    }

    /// Returns the round that certifies the block at `height`.
    fn round(height: u64) -> Round {
        let epoch = FixedEpocher::new(BLOCKS_PER_EPOCH)
            .containing(Height::new(height))
            .unwrap()
            .epoch();
        Round::new(epoch, View::new(height))
    }

    /// Returns the block at `height`.
    fn block(&self, height: u64) -> &H::TestBlock {
        &self.blocks[height as usize - 1]
    }

    /// Proposes the next block to `handle`, then reports its notarization and its finalization
    /// as `signers` certify them. `wrap` turns a certificate of the signers into one of the
    /// scheme `handle` runs on.
    async fn extend<Ver, N>(
        &mut self,
        handle: &mut ValidatorHandle<H, Ver>,
        signers: &[N],
        wrap: impl Fn(N::Certificate) -> Ver::Certificate,
    ) where
        Ver: Verifier,
        N: Scheme<H::Commitment>,
    {
        // Propose the next block.
        let height = self.blocks.len() as u64 + 1;
        let block = H::make_test_block(
            self.parent,
            self.parent_commitment,
            Height::new(height),
            height,
            NUM_VALIDATORS as u16,
        );
        let round = Self::round(height);
        H::propose(handle, round, &block).await;

        // Certify it under the scheme of the signers.
        let proposal = Proposal {
            round,
            parent: View::new(height - 1),
            payload: H::commitment(&block),
        };
        let notarization = H::make_notarization(proposal.clone(), signers, QUORUM);
        let finalization = H::make_finalization(proposal, signers, QUORUM);
        self.finalizations.push(finalization.encode());

        // Report both certificates.
        handle
            .mailbox
            .report_certificate(CertificateActivity::Notarization(Notarization {
                proposal: notarization.proposal,
                certificate: wrap(notarization.certificate),
            }));
        handle
            .mailbox
            .report_certificate(CertificateActivity::Finalization(Finalization {
                proposal: finalization.proposal,
                certificate: wrap(finalization.certificate),
            }));

        self.parent = H::digest(&block);
        self.parent_commitment = H::commitment(&block);
        self.blocks.push(block);
    }

    /// Waits until marshal announces the finalized tip `through` to `application`, then at most
    /// [DELIVERY_BOUND] for the block at that height. Checks that `application` holds a block at
    /// every height from at most `resumed` through `through`, and that the last block it recorded
    /// at each height is this chain's. A restarted marshal may deliver the blocks just below
    /// `resumed` again.
    async fn assert_delivered(
        &self,
        context: &deterministic::Context,
        application: &Application<H::ApplicationBlock>,
        resumed: u64,
        through: u64,
    ) {
        // Wait for the tip, then for its block.
        while application.tip().map(|(height, _)| height) != Some(Height::new(through)) {
            context.sleep(Duration::from_millis(10)).await;
        }
        let deadline = context.current() + DELIVERY_BOUND;
        while !application.blocks().contains_key(&Height::new(through))
            && context.current() < deadline
        {
            context.sleep(Duration::from_millis(10)).await;
        }

        // The delivered heights form one run that reaches back to `resumed`.
        let delivered = application.blocks();
        let heights: Vec<u64> = delivered.keys().map(|height| height.get()).collect();
        let lowest = heights.first().copied().unwrap_or(resumed);
        assert!(
            lowest <= resumed,
            "delivery must resume at or below height {resumed}, not at {lowest}"
        );
        assert_eq!(
            heights,
            (lowest..=through).collect::<Vec<_>>(),
            "marshal must deliver every height from {lowest} through {through}"
        );

        // The last block recorded at each height is the one this chain holds there.
        let genesis = H::digest(&H::genesis_block(NUM_VALIDATORS as u16));
        for (height, block) in delivered {
            let expected = match height.get() {
                0 => genesis,
                height => H::digest(self.block(height)),
            };
            assert_eq!(
                block.digest(),
                expected,
                "the last block delivered at height {height} must be the chain's"
            );
        }
    }

    /// Waits until `mailbox` holds the finalization of each of `heights`, then checks that it
    /// is a certificate of `era` with the encoding its own scheme gave it.
    async fn assert_finalized(
        &self,
        context: &deterministic::Context,
        mailbox: &Mailbox<Both, H::Variant>,
        heights: impl IntoIterator<Item = u64>,
        era: both::Kind,
    ) {
        for height in heights {
            let finalization = loop {
                if let Some(finalization) = mailbox.get_finalization(Height::new(height)).await {
                    break finalization;
                }
                context.sleep(Duration::from_millis(10)).await;
            };
            let held = match finalization.certificate {
                both::Certificate::First(_) => both::Kind::First,
                both::Certificate::Second(_) => both::Kind::Second,
            };
            assert_eq!(held, era, "era of the finalization at height {height}");
            assert_eq!(
                finalization.encode(),
                self.finalizations[height as usize - 1],
                "encoding of the finalization at height {height}"
            );
        }
    }
}

/// Test that one marshal finalizes, restarts, and serves a chain whose epochs use different
/// certificate schemes, on stores a marshal of one scheme wrote. Before each restart and at the
/// end, the validator's application has received every block from where its run resumed. At the
/// end, a peer that syncs from the validator has received every block from height 1.
///
/// ```text
///   heights    1..=10      11..=19     20..=39     40..=45
///   epoch      0           0           1           2
///   scheme     S           S           S2          S
///   marshal    of S        of both     of both     of both
/// ```
pub fn scheme_change<H: TestHarness>() {
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|context| async move {
        // Create two schemes over the same participants.
        let Fixture {
            participants,
            schemes: left,
            verifier: left_verifier,
            ..
        } = bls12381_threshold_vrf::fixture::<V, _>(&mut test_rng(), NAMESPACE, NUM_VALIDATORS);
        let Fixture {
            participants: right_participants,
            schemes: right,
            verifier: right_verifier,
            ..
        } = ed25519_scheme::fixture(&mut test_rng(), NAMESPACE, NUM_VALIDATORS);
        assert_eq!(participants, right_participants);
        let provider = |schedule: &indexed::Index<Epoch, both::Kind>| {
            both::Provider::new(
                schedule.clone(),
                ConstantProvider::<S, Epoch>::new(left_verifier.clone()),
                ConstantProvider::<S2, Epoch>::new(right_verifier.clone()),
            )
        };
        let mut oracle = setup_network_with_participants(
            context.child("network"),
            NZUsize!(3),
            participants.clone(),
            1024 * 1024,
        )
        .await;
        setup_network_links(&mut oracle, &participants[..2], LINK).await;
        let mut chain = Chain::<H>::new();

        // Finalize part of epoch 0 on a marshal that knows one scheme.
        let setup = H::setup_validator(
            context.child("single").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            ConstantProvider::<S, Epoch>::new(left_verifier.clone()),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox.clone(),
            extra: setup.extra.clone(),
        };
        for _ in 1..=10 {
            chain
                .extend(&mut handle, &left, |certificate| certificate)
                .await;
        }
        chain
            .assert_delivered(&context, &setup.application, 1, 10)
            .await;
        setup.crash().await;

        // Reopen the same stores on a marshal that holds both schemes.
        let schedule = indexed::Index::new();
        schedule.set(Epoch::new(0), both::Kind::First);
        let setup = H::setup_validator(
            context.child("both").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            provider(&schedule),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox.clone(),
            extra: setup.extra.clone(),
        };
        chain
            .assert_finalized(&context, &handle.mailbox, 1..=10, both::Kind::First)
            .await;

        // Finish epoch 0 on the first scheme.
        for _ in 11..=19 {
            chain
                .extend(&mut handle, &left, both::Certificate::First)
                .await;
        }

        // Name the second scheme for epoch 1 once the network decides it, then finalize part of
        // the epoch.
        schedule.set(Epoch::new(1), both::Kind::Second);
        for _ in 20..=30 {
            chain
                .extend(&mut handle, &right, both::Certificate::Second)
                .await;
        }
        chain
            .assert_delivered(&context, &setup.application, 11, 30)
            .await;
        setup.crash().await;

        // Restart with the schedule an application restores from its own state.
        let schedule = indexed::Index::new();
        schedule.set(Epoch::new(0), both::Kind::First);
        schedule.set(Epoch::new(1), both::Kind::Second);
        let setup = H::setup_validator(
            context.child("restarted").with_attribute("index", 0),
            &mut oracle,
            participants[0].clone(),
            provider(&schedule),
        )
        .await;
        let mut handle = ValidatorHandle {
            mailbox: setup.mailbox.clone(),
            extra: setup.extra.clone(),
        };
        chain
            .assert_finalized(&context, &handle.mailbox, 1..=19, both::Kind::First)
            .await;
        chain
            .assert_finalized(&context, &handle.mailbox, 20..=30, both::Kind::Second)
            .await;

        // Start a peer that fetches a notarization of the second scheme. The first validator
        // serves it from the cache it reopened.
        let peer_schedule = indexed::Index::new();
        peer_schedule.set(Epoch::new(0), both::Kind::First);
        peer_schedule.set(Epoch::new(1), both::Kind::Second);
        let peer = H::setup_validator(
            context.child("peer").with_attribute("index", 1),
            &mut oracle,
            participants[1].clone(),
            provider(&peer_schedule),
        )
        .await;
        let notarized = chain.block(30);
        peer.mailbox
            .hint_notarized(Chain::<H>::round(30), H::commitment(notarized));
        while peer
            .mailbox
            .get_block(&H::digest(notarized))
            .await
            .is_none()
        {
            context.sleep(Duration::from_millis(10)).await;
        }

        // Finish epoch 1, name the first scheme again for epoch 2, then finalize part of it.
        for _ in 31..=39 {
            chain
                .extend(&mut handle, &right, both::Certificate::Second)
                .await;
        }
        schedule.set(Epoch::new(2), both::Kind::First);
        peer_schedule.set(Epoch::new(2), both::Kind::First);
        for _ in 40..=45 {
            chain
                .extend(&mut handle, &left, both::Certificate::First)
                .await;
        }
        chain
            .assert_delivered(&context, &setup.application, 31, 45)
            .await;
        chain
            .assert_finalized(&context, &handle.mailbox, 1..=19, both::Kind::First)
            .await;
        chain
            .assert_finalized(&context, &handle.mailbox, 20..=39, both::Kind::Second)
            .await;
        chain
            .assert_finalized(&context, &handle.mailbox, 40..=45, both::Kind::First)
            .await;

        // The peer fetches a finalization of each epoch and backfills the whole chain.
        for height in [5, 25, 45] {
            peer.mailbox.hint_finalized(
                Height::new(height),
                NonEmptyVec::new(participants[0].clone()),
            );
        }
        chain
            .assert_finalized(&context, &peer.mailbox, [5, 45], both::Kind::First)
            .await;
        chain
            .assert_finalized(&context, &peer.mailbox, [25], both::Kind::Second)
            .await;
        chain
            .assert_delivered(&context, &peer.application, 1, 45)
            .await;
    })
}

/// The anchor request returns the processed position, its backing block, and the finalized block
/// stored just above a processed block. A block held only by the buffer or stored above a gap is
/// not a successor.
pub fn anchor_and_successor_follow_finalized_storage<H: TestHarness>() {
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Hold dispatched blocks so each step controls the processed position.
        const PREFIX: &str = "anchor-and-successor";
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let genesis = H::commitment(&H::genesis_block(NUM_VALIDATORS as u16));
        let [(one, one_proof), (two, two_proof)] = finalized_chain::<H, 2>(&schemes);
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let application = Application::<H::ApplicationBlock>::manual_ack();
        let buffer = HeldBlocks::<H>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            actor_config::<H>(
                PREFIX,
                ConstantProvider::new(schemes[0].clone()),
                NZUsize!(1),
            ),
            application.clone(),
            Some(buffer.clone()),
        )
        .await;
        let mut mailbox = marshal.mailbox.clone();

        // Nothing is processed before the application acknowledges genesis.
        assert_eq!(anchor_and_successor::<H>(&mailbox).await, None);
        acknowledge::<H>(&mailbox, &application, Height::zero()).await;
        let at_genesis = |successor| Some((Processed::Block(Height::zero()), genesis, successor));
        assert_eq!(anchor_and_successor::<H>(&mailbox).await, at_genesis(None));

        // Block 2 is stored above a gap at height 1.
        buffer.insert(two.clone());
        H::report_finalization(&mut mailbox, two_proof).await;
        assert!(mailbox.get_block(Height::new(2)).await.is_some());
        assert_eq!(anchor_and_successor::<H>(&mailbox).await, at_genesis(None));

        // Block 1 is in the buffer but not in finalized storage.
        buffer.insert(one.clone());
        assert!(mailbox.get_block(&H::digest(&one)).await.is_some());
        assert_eq!(anchor_and_successor::<H>(&mailbox).await, at_genesis(None));

        // Finalizing block 1 stores it above genesis.
        H::report_finalization(&mut mailbox, one_proof).await;
        assert_eq!(
            anchor_and_successor::<H>(&mailbox).await,
            at_genesis(Some(H::commitment(&one)))
        );

        // The successor moves with the processed position and ends at the last stored block.
        acknowledge::<H>(&mailbox, &application, Height::new(1)).await;
        assert_eq!(
            anchor_and_successor::<H>(&mailbox).await,
            Some((
                Processed::Block(Height::new(1)),
                H::commitment(&one),
                Some(H::commitment(&two))
            ))
        );
        acknowledge::<H>(&mailbox, &application, Height::new(2)).await;
        assert_eq!(
            anchor_and_successor::<H>(&mailbox).await,
            Some((Processed::Block(Height::new(2)), H::commitment(&two), None))
        );
    });
}

/// A floor installed without its predecessor is itself the anchor, so the anchor request returns
/// no successor even when the block above the floor is stored.
pub fn absent_position_has_no_successor<H: TestHarness>() {
    deterministic::Runner::timed(Duration::from_secs(30)).start(|mut context| async move {
        // Start at block 2 without block 1, and hold block 2 so the position does not move.
        const PREFIX: &str = "absent-position-successor";
        let Fixture { schemes, .. } =
            bls12381_threshold_vrf::fixture::<V, _>(&mut context, NAMESPACE, NUM_VALIDATORS);
        let [_, (two, two_proof), (three, three_proof)] = finalized_chain::<H, 3>(&schemes);
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let buffer = HeldBlocks::<H>::default();
        buffer.insert(two.clone());
        buffer.insert(three);
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            Config {
                start: Start::Floor(two_proof),
                ..actor_config::<H>(
                    PREFIX,
                    ConstantProvider::new(schemes[0].clone()),
                    NZUsize!(1),
                )
            },
            Application::<H::ApplicationBlock>::manual_ack(),
            Some(buffer),
        )
        .await;
        let mut mailbox = marshal.mailbox.clone();

        // Store block 3 above the floor.
        H::report_finalization(&mut mailbox, three_proof).await;
        assert!(mailbox.get_block(Height::new(3)).await.is_some());
        assert_eq!(
            anchor_and_successor::<H>(&mailbox).await,
            Some((Processed::Absent(Height::new(1)), H::commitment(&two), None))
        );
    });
}

/// Requests the anchor and its successor, and names each block by its full commitment.
async fn anchor_and_successor<H: TestHarness>(
    mailbox: &Mailbox<S, H::Variant>,
) -> Option<(Processed, H::Commitment, Option<H::Commitment>)> {
    let (processed, anchor, successor) = mailbox.get_anchor_and_successor().await?;
    Some((
        processed,
        <H::Variant as Variant>::commitment(&anchor),
        successor.map(|block| <H::Variant as Variant>::commitment(&block)),
    ))
}

/// Acknowledges the block at `height` and waits for marshal to record it as processed.
async fn acknowledge<H: TestHarness>(
    mailbox: &Mailbox<S, H::Variant>,
    application: &Application<H::ApplicationBlock>,
    height: Height,
) {
    assert_eq!(application.acknowledged().await, height);
    while mailbox.get_processed().await != Some(Processed::Block(height)) {
        commonware_runtime::utils::reschedule().await;
    }
}

/// Starting from `Start::Anchor` stores the anchor as processed without dispatching it, closes
/// any epoch ending at or below the anchor, skips repairing earlier heights, and delivers from
/// the next height onward across restarts.
pub fn start_anchor_starts_above_anchor_and_closes_epoch<H: TestHarness>() {
    const PREFIX: &str = "start-anchor-closes-epoch";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, anchor, block_20), checkpoint) =
        runner.start_and_recover(|context| async move {
            let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                &mut TestRng::new(0),
                NAMESPACE,
                NUM_VALIDATORS,
            );
            let provider = ConstantProvider::new(schemes[0].clone());

            // Build a local anchor at height 19 (the last height of epoch 0) and its child at 20.
            let anchor_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let anchor = H::make_test_block(
                Sha256::hash(&[b"prev-anchor"]),
                H::genesis_parent_commitment(NUM_VALIDATORS as u16),
                anchor_height,
                190,
                NUM_VALIDATORS as u16,
            );
            let block_20 = H::make_test_block(
                H::digest(&anchor),
                H::commitment(&anchor),
                anchor_height.next(),
                200,
                NUM_VALIDATORS as u16,
            );
            let fin_20 = H::make_finalization(
                Proposal::new(
                    Round::new(Epoch::new(1), View::new(1)),
                    View::zero(),
                    H::commitment(&block_20),
                ),
                &schemes,
                QUORUM,
            );

            let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
            let config = Config {
                start: Start::Anchor(anchor.clone().into()),
                ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
            };
            let application = Application::<H::ApplicationBlock>::default();
            let buffer = HeldBlocks::<H>::default();
            buffer.insert(block_20.clone());
            let marshal = start_actor::<H, _, _, _>(
                &context,
                certificates,
                blocks,
                config,
                application.clone(),
                Some(buffer),
            )
            .await;

            // The anchor is recorded as processed and readable, and nothing below or at it is
            // dispatched or repaired.
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(anchor_height))
            );
            let (processed, stored_anchor) = marshal
                .mailbox
                .get_anchor()
                .await
                .expect("anchor must be available");
            assert_eq!(processed, Processed::Block(anchor_height));
            assert_eq!(stored_anchor.digest(), H::digest(&anchor));
            assert!(application.blocks().is_empty());
            assert!(marshal.resolver.fetches().is_empty());

            // Epoch 0 ended at height 19, so a notarized hint in epoch 0 for a block marshal does
            // not hold issues no fetch.
            let unknown = H::make_test_block(
                Sha256::hash(&[b"unknown"]),
                H::genesis_parent_commitment(NUM_VALIDATORS as u16),
                Height::new(7),
                70,
                NUM_VALIDATORS as u16,
            );
            let closed_round = Round::new(Epoch::zero(), View::new(50));
            marshal
                .mailbox
                .hint_notarized(closed_round, H::commitment(&unknown));
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(anchor_height))
            );
            assert!(marshal.resolver.fetches().is_empty());

            // The same hint in the open epoch 1 issues a fetch.
            let open_round = Round::new(Epoch::new(1), View::new(50));
            marshal
                .mailbox
                .hint_notarized(open_round, H::commitment(&unknown));
            assert_eq!(
                marshal.mailbox.get_processed().await,
                Some(Processed::Block(anchor_height))
            );
            assert!(
                marshal
                    .resolver
                    .fetches()
                    .iter()
                    .any(|fetch| fetch.key == handler::Key::Notarized { round: open_round })
            );

            // Finalizing height 20 delivers only height 20 and advances processed to 20.
            let mut mailbox = marshal.mailbox.clone();
            H::report_finalization(&mut mailbox, fin_20).await;
            while marshal.mailbox.get_processed().await
                != Some(Processed::Block(anchor_height.next()))
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                application.blocks().keys().copied().collect::<Vec<_>>(),
                vec![anchor_height.next()]
            );

            marshal.handle.abort();
            let _ = marshal.handle.await;
            (provider, anchor, block_20)
        });

    // Restarting with the same Start::Anchor preserves progress at height 20 without regressing.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = Config {
            start: Start::Anchor(anchor.clone().into()),
            ..actor_config::<H>(PREFIX, provider, NZUsize!(1))
        };
        let application = Application::<H::ApplicationBlock>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(H::height(&block_20)))
        );
        let stored = marshal
            .mailbox
            .get_block(H::height(&anchor))
            .await
            .expect("anchor block must remain readable after restart");
        assert_eq!(stored.digest(), H::digest(&anchor));
        assert!(application.blocks().is_empty());
        assert!(marshal.resolver.fetches().is_empty());
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

/// Restarting after a crash between writing a local anchor block and syncing stream metadata
/// finishes advancing processed height and never walks back from the uncertified anchor.
pub fn pending_anchor_completes_on_restart_without_walkback<H: TestHarness>() {
    const PREFIX: &str = "pending-anchor-crash-recovery";
    deterministic::Runner::timed(Duration::from_secs(30)).start(move |context| async move {
        let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(1),
            NAMESPACE,
            NUM_VALIDATORS,
        );
        let provider = ConstantProvider::new(schemes[0].clone());
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);
        let anchor_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
        let anchor_19 = H::make_test_block(
            Sha256::hash(&[b"external-18"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            anchor_height,
            190,
            NUM_VALIDATORS as u16,
        );

        // Simulate a crash after the pending anchor marker and anchor block synced, before
        // stream metadata advanced processed height.
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&genesis, &anchor_19], &[]).await;
        let mut metadata: commonware_storage::metadata::Metadata<
            deterministic::Context,
            commonware_utils::sequence::U64,
            commonware_codec::varint::UInt<u64>,
        > = commonware_storage::metadata::Metadata::init(
            context.child("seed_stream"),
            commonware_storage::metadata::Config {
                partition: format!("{PREFIX}-application-metadata"),
                codec_config: (),
            },
        )
        .await
        .expect("stream metadata must open");
        metadata.put(
            commonware_utils::sequence::U64::new(0xFC),
            commonware_codec::varint::UInt(anchor_height.get()),
        );
        metadata.sync().await.expect("stream metadata must sync");

        // Restarting from Start::Genesis completes the pending anchor without walking back.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider, NZUsize!(1));
        let application = Application::<H::ApplicationBlock>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(anchor_height))
        );
        assert!(application.blocks().is_empty());
        assert!(marshal.resolver.fetches().is_empty());
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

/// Restarting after a crash between syncing the pending anchor marker and syncing the anchor block
/// clears the marker and keeps the processed height.
pub fn pending_anchor_without_block_clears_on_restart<H: TestHarness>() {
    const PREFIX: &str = "pending-anchor-without-block";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, anchor_19), checkpoint) = runner.start_and_recover(|context| async move {
        let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(1),
            NAMESPACE,
            NUM_VALIDATORS,
        );
        let provider = ConstantProvider::new(schemes[0].clone());
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);
        let anchor_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
        let anchor_19 = H::make_test_block(
            Sha256::hash(&[b"external-18"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            anchor_height,
            190,
            NUM_VALIDATORS as u16,
        );

        // Simulate a crash after genesis was processed and the pending anchor marker synced,
        // before the anchor block synced.
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&genesis], &[]).await;
        let mut metadata: commonware_storage::metadata::Metadata<
            deterministic::Context,
            commonware_utils::sequence::U64,
            commonware_codec::varint::UInt<u64>,
        > = commonware_storage::metadata::Metadata::init(
            context.child("seed_stream"),
            commonware_storage::metadata::Config {
                partition: format!("{PREFIX}-application-metadata"),
                codec_config: (),
            },
        )
        .await
        .expect("stream metadata must open");
        metadata.put(
            commonware_utils::sequence::U64::new(0xFF),
            commonware_codec::varint::UInt(0),
        );
        metadata.put(
            commonware_utils::sequence::U64::new(0xFC),
            commonware_codec::varint::UInt(anchor_height.get()),
        );
        metadata.sync().await.expect("stream metadata must sync");

        // Restarting from Start::Genesis keeps the processed height at genesis.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1));
        let application = Application::<H::ApplicationBlock>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        assert!(application.blocks().is_empty());
        marshal.handle.abort();
        let _ = marshal.handle.await;
        (provider, anchor_19)
    });

    // Store the anchor block and restart again. A marker that survived the first restart would
    // advance the processed height to the anchor.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&anchor_19], &[]).await;
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider, NZUsize!(1));
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::<H::ApplicationBlock>::default(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

/// A conflicting startup anchor must fail before recording a pending height that a later
/// restart could mistake for processed progress.
pub fn conflicting_start_anchor_keeps_processed_height<H: TestHarness>() {
    const PREFIX: &str = "conflicting-start-anchor";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, stored), checkpoint) = runner.start_and_recover(|context| async move {
        let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(1),
            NAMESPACE,
            NUM_VALIDATORS,
        );
        let provider = ConstantProvider::new(schemes[0].clone());
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);
        let height = Height::new(5);
        let stored = H::make_test_block(
            Sha256::hash(&[b"stored-5"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            height,
            50,
            NUM_VALIDATORS as u16,
        );
        let conflicting = H::make_test_block(
            Sha256::hash(&[b"conflicting-5"]),
            H::genesis_parent_commitment(NUM_VALIDATORS as u16),
            height,
            51,
            NUM_VALIDATORS as u16,
        );
        assert_ne!(H::digest(&stored), H::digest(&conflicting));

        // Store a block above the processed genesis without a finalization.
        let seed = context.child("seed");
        seed_stores::<H, Prunable>(&seed, PREFIX, &[&genesis, &stored], &[]).await;
        seed_processed_height(seed, PREFIX, Height::zero(), None).await;

        // Only the commitment mismatch may stop startup.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = Config {
            start: Start::Anchor(conflicting.into()),
            ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
        };
        let init = Actor::<_, H::Variant, _, _, _, _, _>::init(
            context.child("actor"),
            certificates,
            blocks,
            config,
        );
        let Err(panic) = AssertUnwindSafe(init).catch_unwind().await else {
            panic!("conflicting anchor must stop startup");
        };
        assert_eq!(
            panic.downcast_ref::<String>().map(String::as_str),
            Some("stored anchor block does not match configured anchor")
        );
        (provider, stored)
    });

    // Genesis remains processed and the stored block survives the failed startup.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider, NZUsize!(1));
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::<H::ApplicationBlock>::manual_ack(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        assert_eq!(
            marshal
                .mailbox
                .get_block(H::height(&stored))
                .await
                .expect("stored block must survive restart")
                .digest(),
            H::digest(&stored)
        );
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

/// A floor at height one records the missing genesis as processed. Restarting from
/// `Start::Genesis` stores genesis at that processed height, so it is classified as processed
/// with its block.
pub fn genesis_restart_after_height_one_floor_stores_genesis<H: TestHarness>() {
    const PREFIX: &str = "genesis-restart-after-floor";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let (provider, checkpoint) = runner.start_and_recover(|context| async move {
        let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
            &mut TestRng::new(1),
            NAMESPACE,
            NUM_VALIDATORS,
        );
        let provider = ConstantProvider::new(schemes[0].clone());
        let genesis = H::genesis_block(NUM_VALIDATORS as u16);
        let block_1 = H::make_test_block(
            H::digest(&genesis),
            H::commitment(&genesis),
            Height::new(1),
            10,
            NUM_VALIDATORS as u16,
        );
        let fin_1 = H::make_finalization(
            Proposal::new(
                Round::new(Epoch::zero(), View::new(1)),
                View::zero(),
                H::commitment(&block_1),
            ),
            &schemes,
            QUORUM,
        );

        // Install the floor at height one without storing genesis. The application never
        // acknowledges block one, so the processed height stays at the missing genesis.
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = Config {
            start: Start::Floor(fin_1),
            ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
        };
        let buffer = HeldBlocks::<H>::default();
        buffer.insert(block_1);
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::<H::ApplicationBlock>::manual_ack(),
            Some(buffer),
        )
        .await;
        while marshal.mailbox.get_processed().await != Some(Processed::Absent(Height::zero())) {
            context.sleep(Duration::from_millis(10)).await;
        }
        assert!(marshal.mailbox.get_block(Height::zero()).await.is_none());
        marshal.handle.abort();
        let _ = marshal.handle.await;
        provider
    });

    // Restart from Start::Genesis: genesis is stored at the processed height.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider, NZUsize!(1));
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            Application::<H::ApplicationBlock>::manual_ack(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(Height::zero()))
        );
        assert_eq!(
            marshal
                .mailbox
                .get_block(Height::zero())
                .await
                .expect("genesis must be stored on restart")
                .digest(),
            H::digest(&H::genesis_block(NUM_VALIDATORS as u16))
        );
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

/// A startup anchor advances past a gap without pruning earlier finalized history.
/// Equal and older anchors preserve that progress on subsequent starts.
pub fn start_anchor_advances_floor_and_keeps_history<H: TestHarness>() {
    const PREFIX: &str = "start-anchor-keeps-history";
    let runner = deterministic::Runner::timed(Duration::from_secs(30));
    let ((provider, one, anchor_19, block_20, fin_20), mut checkpoint) =
        runner.start_and_recover(|context| async move {
            // Seed the durable history through block one.
            let Fixture { schemes, .. } = bls12381_threshold_vrf::fixture::<V, _>(
                &mut TestRng::new(1),
                NAMESPACE,
                NUM_VALIDATORS,
            );
            let provider = ConstantProvider::new(schemes[0].clone());
            let genesis = H::genesis_block(NUM_VALIDATORS as u16);
            let [one] = finalized_chain::<H, 1>(&schemes);
            seed_stores::<H, Prunable>(&context, PREFIX, &[&genesis, &one.0], &[&one]).await;
            seed_processed_height(context, PREFIX, H::height(&one.0), Some(one.1.round())).await;

            // The trusted anchor skips heights 2 through 18. Its child starts epoch one.
            let anchor_height = Height::new(BLOCKS_PER_EPOCH.get() - 1);
            let anchor_19 = H::make_test_block(
                Sha256::hash(&[b"external-18"]),
                H::genesis_parent_commitment(NUM_VALIDATORS as u16),
                anchor_height,
                190,
                NUM_VALIDATORS as u16,
            );
            let block_20 = H::make_test_block(
                H::digest(&anchor_19),
                H::commitment(&anchor_19),
                anchor_height.next(),
                200,
                NUM_VALIDATORS as u16,
            );
            let fin_20 = H::make_finalization(
                Proposal::new(
                    Round::new(Epoch::new(1), View::new(1)),
                    View::zero(),
                    H::commitment(&block_20),
                ),
                &schemes,
                QUORUM,
            );

            (provider, one, anchor_19, block_20, fin_20)
        });

    // Install the anchor, reopen at the same height, then reopen with an older anchor.
    let anchor_height = H::height(&anchor_19);
    for anchor in [&anchor_19, &anchor_19, &one.0] {
        let (_, recovered) =
            deterministic::Runner::from(checkpoint).start_and_recover(async |context| {
                let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
                let config = Config {
                    start: Start::Anchor(anchor.clone().into()),
                    ..actor_config::<H>(PREFIX, provider.clone(), NZUsize!(1))
                };
                let application = Application::<H::ApplicationBlock>::default();
                let buffer = HeldBlocks::<H>::default();
                buffer.insert(block_20.clone());
                let mut marshal = start_actor::<H, _, _, _>(
                    &context,
                    certificates,
                    blocks,
                    config,
                    application.clone(),
                    Some(buffer),
                )
                .await;
                assert_eq!(
                    marshal.mailbox.get_processed().await,
                    Some(Processed::Block(anchor_height))
                );
                assert!(application.blocks().is_empty());
                assert!(marshal.resolver.fetches().is_empty());

                // Height 1 and its finalization remain readable for late peers.
                assert_eq!(
                    marshal
                        .mailbox
                        .get_block(Height::new(1))
                        .await
                        .expect("height 1 must not be pruned")
                        .digest(),
                    H::digest(&one.0)
                );
                assert_eq!(
                    marshal
                        .mailbox
                        .get_finalization(Height::new(1))
                        .await
                        .as_ref(),
                    Some(&one.1)
                );

                // The cutoff covers epoch zero and leaves epoch one open.
                assert!(
                    marshal
                        .floor
                        .cutoff()
                        .covers(Round::new(Epoch::zero(), View::new(50)))
                );
                assert!(
                    !marshal
                        .floor
                        .cutoff()
                        .covers(Round::new(Epoch::new(1), View::new(1)))
                );

                // After the stale start, only the successor is delivered.
                if H::height(anchor) < anchor_height {
                    H::report_finalization(&mut marshal.mailbox, fin_20.clone()).await;
                    while marshal.mailbox.get_processed().await
                        != Some(Processed::Block(anchor_height.next()))
                    {
                        commonware_runtime::utils::reschedule().await;
                    }
                    assert_eq!(
                        application.blocks().keys().copied().collect::<Vec<_>>(),
                        vec![anchor_height.next()]
                    );
                }
            });
        checkpoint = recovered;
    }

    // Restart from genesis and check progress and both retained blocks.
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let (certificates, blocks) = <Prunable as Stores<H>>::open(&context, PREFIX).await;
        let config = actor_config::<H>(PREFIX, provider, NZUsize!(1));
        let application = Application::<H::ApplicationBlock>::default();
        let marshal = start_actor::<H, _, _, _>(
            &context,
            certificates,
            blocks,
            config,
            application.clone(),
            None,
        )
        .await;
        assert_eq!(
            marshal.mailbox.get_processed().await,
            Some(Processed::Block(H::height(&block_20)))
        );
        assert_eq!(
            marshal
                .mailbox
                .get_block(Height::new(1))
                .await
                .expect("height 1 must survive restart")
                .digest(),
            H::digest(&one.0)
        );
        assert_eq!(
            marshal
                .mailbox
                .get_block(H::height(&anchor_19))
                .await
                .expect("anchor 19 must survive restart")
                .digest(),
            H::digest(&anchor_19)
        );
        assert!(application.blocks().is_empty());
        assert!(marshal.resolver.fetches().is_empty());
        marshal.handle.abort();
        let _ = marshal.handle.await;
    });
}

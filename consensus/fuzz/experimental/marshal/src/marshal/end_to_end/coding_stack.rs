//! Coding-variant validator and engine setup for the multi-node liveness
//! runner, generic over the consensus scheme.
//!
//! Mirrors the standard stack in `twins::stack`, with two differences
//! the coding variant requires: shard dissemination replaces the buffered
//! broadcast engine on the block channel, and the Simplex automaton/relay is
//! the [`Marshaled`] wrapper (whose consensus payload is a `Commitment` rather
//! than a `Sha256Digest`).

use super::{
    app::{BlockContextRegistry, BuildableBlock, DeliveryReporter, is_term_end},
    channel_cut,
    finalized_log::FinalizedLog,
    knobs,
    processed_tap::{ProcessedTap, TappedContext},
    twins::{PublicKeyOf, SchemeOf, stack::spawn_acknowledger},
};
use arbitrary::Arbitrary;
use bytes::BufMut;
use commonware_actor::Feedback;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, Write};
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    Block, BoundedBlock, CertifiableAutomaton, CertifiableBlock, Handoff, Heightable, Relay,
    Reporter,
    simplex::{
        Engine, Floor, ForwardPolicy, Plan, config,
        elector::Config as ElectorConfig,
        marshal::{
            Config, Start,
            ancestry::Ancestry,
            coding::{
                Coding, Marshaled, MarshaledConfig, shards,
                types::{CodedBlock, hash_context},
            },
            core::{Actor, DigestFallback, Mailbox},
            mocks::{
                application::Application,
                block::{Block as MockBlock, ready},
                harness::{
                    BLOCKS_PER_EPOCH, GENESIS_CODING_CONFIG, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA,
                },
            },
            resolver::p2p as resolver,
        },
        scheme::Scheme as SimplexScheme,
        types::{Activity, Context as SimplexContext},
    },
    types::{Epoch, FixedEpocher, Height, Round, TermLength, View, ViewDelta, coding::Commitment},
};
use commonware_consensus_fuzz_core::{
    EngineSettings,
    channel_cut::Channel as CutChannel,
    clog,
    continuation::{MarshalChannel, ReplicaTap, marshal_gate, tap_blocker},
    ingress,
    knobs::KnobPlan,
    late_timers::{self, LateTimerContext},
    simplex::Simplex,
    sizes, storage_io,
};
use commonware_cryptography::{
    Digest as _, Digested, Digestible, Hasher, Sha256,
    certificate::{ConstantProvider, UnboundedCodec as _},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender, simulated::Oracle};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{FuzzRng, NZU8, NZU32, NZU64, NZUsize, NonZeroDuration, SystemTimeExt as _};
use rand::RngExt as _;
use std::{
    cell::RefCell, collections::BTreeSet, fmt, future::Future, marker::PhantomData,
    num::NonZeroUsize, sync::Arc, time::Duration,
};

/// Largest encoded block the shard engines accept: the bound of [`CodingB`] under its codec
/// configuration, from which the engines derive the shard decode bound.
pub(crate) fn max_block_size<P: Simplex>() -> usize {
    CodingB::<P>::max_encode_size(&())
}

/// Largest shard mailbox the harnesses sample.
const MAX_SHARDS_MAILBOX_SIZE: usize = 16;

/// Commitment records every honest shard engine of the coding stack retains.
pub(crate) const SHARD_RECORDS: NonZeroUsize = NZUsize!(16);

/// Samples a shard mailbox size. Half of the runs take a size of one or two,
/// which overflows under normal load: the only way into the overflow policy.
pub(crate) fn sample_shards_mailbox_size(rng: &mut FuzzRng) -> NonZeroUsize {
    if rng.random_range(0..2u8) == 0 {
        NZUsize!(rng.random_range(1..=2))
    } else {
        NZUsize!(rng.random_range(1..=MAX_SHARDS_MAILBOX_SIZE))
    }
}

/// The coding scheme of every honest coding stack: Reed-Solomon, with every
/// `encode` call observed.
pub type CodingSchemeOf = ObservedCoding<ReedSolomon<Sha256>>;

/// A coding scheme that forwards to `C` and checks every `encode` against the
/// run's `forbid_encode` set.
///
/// Every method returns what `C` returns for the same arguments. `encode`
/// additionally counts the call and panics with a message that starts with
/// `CC-1 violated:` when the SHA-256 digest of its input bytes was forbidden
/// on this thread since the last `reset_encode_ledger`.
#[derive(Debug, Clone)]
pub struct ObservedCoding<C>(PhantomData<fn() -> C>);

/// The encode ledger of one run.
#[derive(Default)]
struct EncodeLedger {
    /// Digests of bytes no honest node may erasure-code in this run.
    forbidden: BTreeSet<Sha256Digest>,
    /// `encode` calls seen since the last reset.
    encodes: u64,
}

thread_local! {
    // The deterministic runtime runs a run's tasks on the thread that started
    // it, and every honest stack encodes with `Sequential`.
    static ENCODE_LEDGER: RefCell<EncodeLedger> = RefCell::new(EncodeLedger::default());
}

/// Clears the encode ledger of the previous run on this thread: no digest is
/// forbidden and the encode count is 0.
pub(crate) fn reset_encode_ledger() {
    ENCODE_LEDGER.with(|ledger| *ledger.borrow_mut() = EncodeLedger::default());
}

/// Records that no honest node may erasure-code bytes with this digest, until
/// the next [`reset_encode_ledger`] on this thread.
pub(crate) fn forbid_encode(digest: Sha256Digest) {
    ENCODE_LEDGER.with(|ledger| ledger.borrow_mut().forbidden.insert(digest));
}

/// `encode` calls of [`ObservedCoding`] seen on this thread since the last
/// [`reset_encode_ledger`].
#[cfg(test)]
pub(crate) fn encode_count() -> u64 {
    ENCODE_LEDGER.with(|ledger| ledger.borrow().encodes)
}

impl<C: commonware_coding::Scheme> commonware_coding::Scheme for ObservedCoding<C> {
    type Commitment = C::Commitment;
    type Shard = C::Shard;
    type CheckedShard = C::CheckedShard;
    type Error = C::Error;

    fn supports(config: &commonware_coding::Config) -> bool {
        C::supports(config)
    }

    fn max_shard_size(config: &commonware_coding::Config, data: usize) -> usize {
        C::max_shard_size(config, data)
    }

    fn encode(
        config: &commonware_coding::Config,
        mut data: impl bytes::Buf,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Result<(Self::Commitment, Vec<Self::Shard>), Self::Error> {
        let len = bytes::Buf::remaining(&data);
        let bytes = bytes::Buf::copy_to_bytes(&mut data, len);
        let digest = Sha256::hash(&[bytes.as_ref()]);
        ENCODE_LEDGER.with(|ledger| {
            let mut ledger = ledger.borrow_mut();
            ledger.encodes += 1;
            // CC-1: no honest node erasure-codes the block bytes of an answer
            // whose certificate does not verify.
            assert!(
                !ledger.forbidden.contains(&digest),
                "CC-1 violated: an honest node erasure-coded block bytes {digest} ({len} bytes) of \
                 an answer whose certificate does not verify"
            );
        });
        C::encode(config, bytes, strategy)
    }

    fn check(
        config: &commonware_coding::Config,
        commitment: &Self::Commitment,
        index: u16,
        shard: &Self::Shard,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Result<Self::CheckedShard, Self::Error> {
        C::check(config, commitment, index, shard, strategy)
    }

    fn check_many(
        config: &commonware_coding::Config,
        commitment: &Self::Commitment,
        shards: &[(u16, &Self::Shard)],
        strategy: &impl commonware_parallel::Strategy,
    ) -> Vec<Result<Self::CheckedShard, Self::Error>> {
        C::check_many(config, commitment, shards, strategy)
    }

    fn decode<'a>(
        config: &commonware_coding::Config,
        commitment: &Self::Commitment,
        shards: impl Iterator<Item = &'a Self::CheckedShard>,
        strategy: &impl commonware_parallel::Strategy,
    ) -> Result<Vec<u8>, Self::Error> {
        C::decode(config, commitment, shards, strategy)
    }
}

/// Consensus payload for the coding variant: a commitment over the block, its
/// coding root, and its context.
pub type CommitmentOf<P> = Commitment<CodingB<P>, CodingSchemeOf, Sha256>;

/// Consensus context for the coding variant: the payload is a [`CommitmentOf`].
pub type CodingCtx<P> = SimplexContext<CommitmentOf<P>, PublicKeyOf<P>>;

/// Application block carried by the coding stack.
///
/// A block's context carries the commitment over that same block, so the block
/// type appears inside its own definition. A newtype breaks the cycle a type
/// alias cannot express; every trait it needs forwards to the inner mock block.
pub struct CodingB<P: Simplex>(pub(crate) MockBlock<Sha256Digest, CodingCtx<P>>);

impl<P: Simplex> BuildableBlock for CodingB<P> {
    fn build(context: CodingCtx<P>, parent: Sha256Digest, height: Height, timestamp: u64) -> Self {
        Self(MockBlock::new::<Sha256>(context, parent, height, timestamp))
    }
}

impl<P: Simplex> Clone for CodingB<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: Simplex> fmt::Debug for CodingB<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CodingB").field(&self.0).finish()
    }
}

impl<P: Simplex> PartialEq for CodingB<P> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<P: Simplex> Eq for CodingB<P> {}

impl<P: Simplex> Write for CodingB<P> {
    fn write(&self, writer: &mut impl BufMut) {
        self.0.write(writer);
    }
}

impl<P: Simplex> Read for CodingB<P> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        MockBlock::read_cfg(reader, cfg).map(Self)
    }
}

impl<P: Simplex> EncodeSize for CodingB<P> {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl<P: Simplex> Digestible for CodingB<P> {
    type Digest = Sha256Digest;

    fn digest(&self) -> Self::Digest {
        self.0.digest()
    }
}

impl<P: Simplex> Heightable for CodingB<P> {
    fn height(&self) -> Height {
        self.0.height()
    }
}

impl<P: Simplex> Block for CodingB<P> {
    fn parent(&self) -> Self::Digest {
        self.0.parent()
    }
}

impl<P: Simplex> CertifiableBlock for CodingB<P> {
    type Context = CodingCtx<P>;

    fn context(&self) -> Self::Context {
        self.0.context()
    }
}

impl<P: Simplex> BoundedBlock for CodingB<P> {
    fn max_encode_size(cfg: &Self::Cfg) -> usize {
        MockBlock::<Sha256Digest, CodingCtx<P>>::max_encode_size(cfg)
    }
}

/// Marshal variant for the coding stack.
pub(crate) type CodingVariant<P> = Coding<CodingB<P>, CodingSchemeOf, Sha256, PublicKeyOf<P>>;

/// Erasure-coded block the marshal actor stores; the raw [`CodingB`] is what
/// marshal delivers to the application sink.
pub(crate) type CodingCoded<P> = CodedBlock<CodingB<P>, CodingSchemeOf, Sha256>;

/// Where a coding marshal starts: from the genesis coded block or from a
/// finalization of a coding commitment.
pub(crate) type CodingStart<P> = Start<SchemeOf<P>, CommitmentOf<P>, Arc<CodingCoded<P>>>;

/// Shard dissemination mailbox handed to the marshal actor and the engine.
pub(crate) type ShardsMailbox<P> = shards::Mailbox<CodingB<P>, CodingSchemeOf, Sha256>;

pub(crate) type CodingMarshaled<P, A> = Marshaled<
    deterministic::Context,
    A,
    CodingB<P>,
    CodingSchemeOf,
    Sha256,
    ConstantProvider<SchemeOf<P>, Epoch>,
    Sequential,
    FixedEpocher,
>;

/// One coding validator: the marshal mailbox, the delivery sink, and the shard
/// mailbox the engine needs to disseminate and reconstruct blocks.
pub(crate) struct CodingValidator<P: Simplex> {
    pub(crate) mailbox: Mailbox<SchemeOf<P>, CodingVariant<P>>,
    pub(crate) application: Application<CodingB<P>>,
    pub(crate) shards: ShardsMailbox<P>,
    /// The height its marshal dispatches first: one above the last height it
    /// processed before a restart, genesis otherwise.
    pub(crate) dispatch_from: Height,
    /// The tasks of its marshal actor and its shard engine.
    pub(crate) tasks: [Handle<()>; 2],
    /// The processed height its actor records, also after the actor ends.
    pub(crate) processed: ProcessedTap,
}

/// Records every peer an honest resolver blocks into the extended poison
/// records, as `(node, blocked participant, simulated time)`; without a record
/// target it only forwards.
pub(crate) struct ResolverBlockRecorder<K, B> {
    inner: B,
    record: Option<Arc<(usize, Vec<K>, deterministic::Context)>>,
}

impl<K, B: Clone> Clone for ResolverBlockRecorder<K, B> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            record: self.record.clone(),
        }
    }
}

impl<K, B> Blocker for ResolverBlockRecorder<K, B>
where
    K: commonware_utils::Array,
    B: Blocker<Name = K>,
{
    type Name = K;

    #[allow(
        clippy::disallowed_methods,
        reason = "a recording blocker forwards the resolver's block, which logged it"
    )]
    fn block(&mut self, peer: Self::Name) -> Feedback {
        if let Some(record) = &self.record {
            let (node, participants, clock) = &**record;
            super::coding_disrupter::record_resolver_block(
                *node,
                participants.iter().position(|key| *key == peer),
                clock.current().epoch(),
            );
        }
        self.inner.block(peer)
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::Name> {
        self.inner.blocked()
    }
}

/// Builds one coding validator's marshal actor, resolver, and shard engine.
///
/// Mirrors [`super::twins::stack::setup_validator`] except that the block
/// channel carries shards rather than buffered blocks. With honest replica
/// `tap`, the backfill and shard receivers sit behind its marshal gate and the
/// resolver's and shard engine's blockers are recorded by it; without one the
/// wrappers only forward. The marshal actor starts from `start`, reports to
/// what `reporter` makes of the validator's delivery reporter, and its finalized
/// stores record their writes into `log`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_validator_coding<P: Simplex, R>(
    context: deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    start: CodingStart<P>,
    max_pending_acks: NonZeroUsize,
    pending_ack_invariant_limit: Option<NonZeroUsize>,
    validator_idx: usize,
    stack: Arc<str>,
    shards_mailbox_size: NonZeroUsize,
    tap: Option<&Arc<ReplicaTap<P>>>,
    reporter: impl FnOnce(DeliveryReporter<CodingB<P>>) -> R,
    log: &FinalizedLog,
) -> CodingValidator<P>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    R: Reporter<Activity = commonware_consensus::simplex::marshal::Update<CodingB<P>>>,
{
    setup_validator_coding_reporting(
        context,
        oracle,
        validator,
        provider,
        start,
        max_pending_acks,
        pending_ack_invariant_limit,
        validator_idx,
        stack,
        shards_mailbox_size,
        tap,
        None,
        None,
        Duration::ZERO,
        reporter,
        log,
        None,
    )
    .await
}

/// [`setup_validator_coding`] whose marshal actor starts from `start`, whose
/// resolver blocks are also recorded into the extended poison records when
/// `participants` is given. A restart passes the
/// node's `application`, so that its sink keeps every delivery; without one the
/// node gets a new sink. `ack_delay` paces its acknowledgements as
/// [`spawn_acknowledger`] does. Its stores are under `prefix`, else under the
/// validator's own Marshal prefix.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_validator_coding_recorded<P: Simplex>(
    context: deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    start: CodingStart<P>,
    max_pending_acks: NonZeroUsize,
    pending_ack_invariant_limit: Option<NonZeroUsize>,
    validator_idx: usize,
    stack: Arc<str>,
    shards_mailbox_size: NonZeroUsize,
    tap: Option<&Arc<ReplicaTap<P>>>,
    participants: Option<Vec<PublicKeyOf<P>>>,
    application: Option<Application<CodingB<P>>>,
    ack_delay: Duration,
    log: &FinalizedLog,
    prefix: Option<String>,
) -> CodingValidator<P>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    setup_validator_coding_reporting(
        context,
        oracle,
        validator,
        provider,
        start,
        max_pending_acks,
        pending_ack_invariant_limit,
        validator_idx,
        stack,
        shards_mailbox_size,
        tap,
        participants,
        application,
        ack_delay,
        |reporter| reporter,
        log,
        prefix,
    )
    .await
}

/// [`setup_validator_coding_recorded`] whose marshal actor reports to what
/// `reporter` makes of the validator's delivery reporter.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_validator_coding_reporting<P: Simplex, R>(
    context: deterministic::Context,
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    validator: PublicKeyOf<P>,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    start: CodingStart<P>,
    max_pending_acks: NonZeroUsize,
    pending_ack_invariant_limit: Option<NonZeroUsize>,
    validator_idx: usize,
    stack: Arc<str>,
    shards_mailbox_size: NonZeroUsize,
    tap: Option<&Arc<ReplicaTap<P>>>,
    participants: Option<Vec<PublicKeyOf<P>>>,
    application: Option<Application<CodingB<P>>>,
    ack_delay: Duration,
    reporter: impl FnOnce(DeliveryReporter<CodingB<P>>) -> R,
    log: &FinalizedLog,
    prefix: Option<String>,
) -> CodingValidator<P>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    R: Reporter<Activity = commonware_consensus::simplex::marshal::Update<CodingB<P>>>,
{
    let application = application.unwrap_or_else(Application::<CodingB<P>>::manual_ack);
    spawn_acknowledger(&context, &application, ack_delay);
    let delivery_reporter = DeliveryReporter::new(
        validator_idx,
        application.clone(),
        pending_ack_invariant_limit,
        stack,
    );
    let config = Config {
        provider: provider.clone(),
        epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        start,
        mailbox_size: sizes::mailbox(NZUsize!(100)),
        view_retention: ViewDelta::new(10),
        max_repair: sizes::max_repair(NZUsize!(10)),
        max_pending_acks,
        block_codec_config: (),
        partition_prefix: prefix.unwrap_or_else(|| super::storage_io::marshal_prefix(&validator)),
        prunable_items_per_section: sizes::items_per_section(NZU64!(10)),
        replay_buffer: NZUsize!(1024),
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
        strategy: Sequential,
    };

    let control = oracle.control(validator.clone());
    let (backfill_sender, backfill_receiver) = control.register(1, TEST_QUOTA).await.unwrap();
    let backfill_receiver = channel_cut::wrap(
        &validator,
        CutChannel::MarshalBackfill,
        clog::wrap(&context, &validator, backfill_receiver),
    );
    let backfill = (
        backfill_sender,
        marshal_gate(tap, backfill_receiver, MarshalChannel::Backfill),
    );
    let production = knobs::armed().production;
    let resolver = resolver::init(
        context.child("resolver"),
        knobs::resolver_config(resolver::Config {
            name: validator.clone(),
            peer_provider: oracle.manager(),
            blocker: ResolverBlockRecorder {
                inner: tap_blocker(tap, oracle.control(validator.clone())),
                record: participants.map(|participants| {
                    Arc::new((
                        validator_idx,
                        participants,
                        context.child("resolver_blocks"),
                    ))
                }),
            },
            mailbox_size: config.mailbox_size,
            fetch_timeout: NonZeroDuration::new_panic(production.fetch_timeout()),
            fetch_retry_delay: production.fetch_retry_delay(),
            priority_requests: production.priority_requests(),
            priority_responses: production.priority_responses(),
        }),
        backfill,
    );

    // Coding disseminates shards on the block channel instead of whole blocks.
    let shard_config: shards::Config<_, _, _, _, _, _> = shards::Config {
        verifier_provider: provider.clone(),
        blocker: tap_blocker(tap, oracle.control(validator.clone())),
        block_codec_config: (),
        strategy: Sequential,
        mailbox_size: shards_mailbox_size,
        peer_buffer_size: production.peer_buffer_size(),
        records: knobs::shard_records(),
        peer_provider: oracle.manager(),
    };
    let (shard_engine, shard_mailbox) =
        shards::Engine::new(context.child("shards"), knobs::shards_config(shard_config));
    let (shard_sender, shard_receiver) = control.register(2, TEST_QUOTA).await.unwrap();
    let shard_receiver = channel_cut::wrap(
        &validator,
        CutChannel::BlockRelay,
        clog::wrap(&context, &validator, shard_receiver),
    );
    let shard_task = shard_engine.start((
        shard_sender,
        ingress::counted(
            &validator,
            marshal_gate(tap, shard_receiver, MarshalChannel::Broadcast),
        ),
    ));

    let finalizations_by_height = immutable::Archive::init(
        storage_io::wrap_context(
            context.child("finalizations_by_height"),
            &config.partition_prefix,
        ),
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
            items_per_section: sizes::items_per_section(NZU64!(10)),
            codec_config: SchemeOf::<P>::certificate_codec_config_unbounded(),
            replay_buffer: config.replay_buffer,
            freezer_key_write_buffer: config.key_write_buffer,
            freezer_value_write_buffer: config.value_write_buffer,
            ordinal_write_buffer: config.key_write_buffer,
        },
    )
    .await
    .expect("failed to initialize finalizations by height archive");
    let finalized_blocks = immutable::Archive::init(
        storage_io::wrap_context(context.child("finalized_blocks"), &config.partition_prefix),
        immutable::Config {
            metadata_partition: format!("{}-finalized-blocks-metadata", config.partition_prefix),
            freezer_table_partition: format!(
                "{}-finalized-blocks-freezer-table",
                config.partition_prefix
            ),
            freezer_table_initial_size: 64,
            freezer_table_resize_frequency: NZU8!(10),
            freezer_table_resize_chunk_size: NZU32!(10),
            freezer_key_partition: format!(
                "{}-finalized-blocks-freezer-key",
                config.partition_prefix
            ),
            freezer_key_page_cache: config.page_cache.clone(),
            freezer_value_partition: format!(
                "{}-finalized-blocks-freezer-value",
                config.partition_prefix
            ),
            freezer_value_target_size: 1024,
            freezer_value_compression: None,
            ordinal_partition: format!("{}-finalized-blocks-ordinal", config.partition_prefix),
            items_per_section: sizes::items_per_section(NZU64!(10)),
            codec_config: config.block_codec_config,
            replay_buffer: config.replay_buffer,
            freezer_key_write_buffer: config.key_write_buffer,
            freezer_value_write_buffer: config.value_write_buffer,
            ordinal_write_buffer: config.key_write_buffer,
        },
    )
    .await
    .expect("failed to initialize finalized blocks archive");

    let processed = ProcessedTap::default();
    let (actor, mailbox, floor) = Actor::init(
        storage_io::wrap_context(
            TappedContext::new(context.child("actor"), processed.clone()),
            &config.partition_prefix,
        ),
        log.certificates(finalizations_by_height, provider),
        log.blocks(finalized_blocks),
        config,
    )
    .await;
    let actor_task = actor.start(reporter(delivery_reporter), shard_mailbox.clone(), resolver);

    CodingValidator {
        mailbox,
        application,
        shards: shard_mailbox,
        dispatch_from: floor
            .processed()
            .map_or(Height::zero(), |processed| processed.height().next()),
        tasks: [actor_task, shard_task],
        processed,
    }
}

pub(crate) fn coding_marshaled<P: Simplex, A>(
    context: &deterministic::Context,
    provider: ConstantProvider<SchemeOf<P>, Epoch>,
    application: A,
    marshal_mailbox: Mailbox<SchemeOf<P>, CodingVariant<P>>,
    shards: ShardsMailbox<P>,
) -> CodingMarshaled<P, A>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    A: commonware_consensus::Application<
            deterministic::Context,
            Verifier = SchemeOf<P>,
            Context = CodingCtx<P>,
            Block = CodingB<P>,
            Input = (),
        >,
{
    Marshaled::new(
        context.child("marshaled"),
        MarshaledConfig {
            application,
            marshal: marshal_mailbox,
            shards,
            verifier_provider: provider,
            strategy: Sequential,
            epocher: FixedEpocher::new(BLOCKS_PER_EPOCH),
        },
    )
}

/// Longest wait for a digest subscription to resolve before it is abandoned.
const DIGEST_SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(2);

/// Application wrapper issuing the digest-keyed marshal lookups the coding
/// wrapper never makes itself.
///
/// `Marshaled` keys every lookup by commitment, so the digest index of the
/// shard engine is only reachable through the public mailbox API. Each
/// proposal subscribes to its own digest before marshal can know the block and
/// looks its parent up by digest; each verification looks the candidate up by
/// digest. A lookup that returns a block must return the block asked for.
pub(crate) struct DigestLookups<P: Simplex, A> {
    inner: A,
    /// Marshal mailbox to probe; `None` passes every call straight through.
    mailbox: Option<Mailbox<SchemeOf<P>, CodingVariant<P>>>,
}

impl<P: Simplex, A> DigestLookups<P, A> {
    pub(crate) const fn new(
        inner: A,
        mailbox: Option<Mailbox<SchemeOf<P>, CodingVariant<P>>>,
    ) -> Self {
        Self { inner, mailbox }
    }

    fn subscribe(&self, runtime: &deterministic::Context, digest: Sha256Digest) {
        let Some(mailbox) = &self.mailbox else {
            return;
        };
        let subscription = mailbox.subscribe_by_digest(digest, DigestFallback::Wait);
        runtime
            .child("digest_subscription")
            .spawn(move |runtime| async move {
                select! {
                    result = subscription => {
                        if let Ok(block) = result {
                            assert_eq!(
                                block.inner().digest(),
                                digest,
                                "digest subscription served another block"
                            );
                        }
                    },
                    _ = runtime.sleep(DIGEST_SUBSCRIPTION_TIMEOUT) => {},
                }
            });
    }

    fn lookup(&self, digest: Sha256Digest) -> impl Future<Output = ()> + Send + 'static {
        let mailbox = self.mailbox.clone();
        async move {
            let Some(mailbox) = mailbox else {
                return;
            };
            if let Some(block) = mailbox.get_block(&digest).await {
                assert_eq!(
                    block.inner().digest(),
                    digest,
                    "digest lookup returned another block"
                );
            }
        }
    }
}

impl<P: Simplex, A: Clone> Clone for DigestLookups<P, A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            mailbox: self.mailbox.clone(),
        }
    }
}

impl<P, A> commonware_consensus::Application<deterministic::Context> for DigestLookups<P, A>
where
    P: Simplex,
    A: commonware_consensus::Application<
            deterministic::Context,
            Verifier = SchemeOf<P>,
            Context = CodingCtx<P>,
            Block = CodingB<P>,
            Input = (),
        >,
{
    type Verifier = SchemeOf<P>;
    type Context = CodingCtx<P>;
    type Block = CodingB<P>;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let runtime = context.0.child("digest_lookups");
        let prepared = self.inner.prepare(context, ancestry, input).await;
        if let Handoff::Vote(block) | Handoff::Stage(block) = &prepared {
            self.subscribe(&runtime, block.digest());
            self.lookup(block.parent()).await;
        }
        prepared
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let runtime = context.0.child("digest_lookups");
        let block = self.inner.propose(context, ancestry, input).await?;
        self.subscribe(&runtime, block.digest());
        self.lookup(block.parent()).await;
        Some(block)
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let runtime = context.0.child("digest_lookups");
        let candidate = ancestry.peek().map(|block| block.inner().digest());
        let verdict = self.inner.verify(context, ancestry).await;
        if let Some(digest) = candidate {
            self.subscribe(&runtime, digest);
            self.lookup(digest).await;
        }
        verdict
    }
}

/// How a Byzantine proposer's block departs from the one its application built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProposalFault {
    /// Embeds the previous view's context, so the commitment's context digest
    /// does not bind the round it is proposed in.
    StaleContext,
    /// Links to a digest no block has.
    WrongParent,
    /// Skips a height above its parent.
    SkippedHeight,
}

impl ProposalFault {
    /// Decodes bits 6-7 of a stack selector byte; zero selects an honest proposer.
    pub(crate) const fn from_selector(selector: u8) -> Option<Self> {
        match (selector >> 6) & 0b11 {
            1 => Some(Self::StaleContext),
            2 => Some(Self::WrongParent),
            3 => Some(Self::SkippedHeight),
            _ => None,
        }
    }
}

/// Which of a compromised proposer's blocks its fault corrupts.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultScope {
    /// Every block of its term.
    Term,
    /// Only the block at the last view of its term, so the earlier views
    /// certify and the corrupted block is the next term's handoff parent.
    TermEnd,
}

/// Application of a Byzantine identity whose proposals carry a header fault.
///
/// `Marshaled` encodes whatever block the application returns, so the fault
/// reaches the honest verifiers as a well-formed coded block: a stale context
/// fails their proposal check, a wrong parent or a skipped height fails the
/// reconstructed block's validation. Honest applications never wrap.
pub(crate) struct FaultyProposer<P: Simplex, A> {
    inner: A,
    /// `None` proposes exactly what the inner application built.
    fault: Option<ProposalFault>,
    scope: FaultScope,
    term_length: TermLength,
    block_contexts: BlockContextRegistry<CodingCtx<P>>,
}

impl<P: Simplex, A> FaultyProposer<P, A> {
    pub(crate) const fn new(
        inner: A,
        fault: Option<ProposalFault>,
        scope: FaultScope,
        term_length: TermLength,
        block_contexts: BlockContextRegistry<CodingCtx<P>>,
    ) -> Self {
        Self {
            inner,
            fault,
            scope,
            term_length,
            block_contexts,
        }
    }

    /// The block the fault turns `block`, built for `consensus_context`, into.
    fn corrupt(
        &self,
        consensus_context: CodingCtx<P>,
        block: Digested<CodingB<P>>,
    ) -> Digested<CodingB<P>> {
        let Some(fault) = self.fault else {
            return block;
        };
        if self.scope == FaultScope::TermEnd
            && !is_term_end(consensus_context.round.view(), self.term_length)
        {
            return block;
        }
        let (block_context, parent, height) = match fault {
            ProposalFault::StaleContext => {
                let round = consensus_context.round;
                let stale = CodingCtx::<P> {
                    round: Round::new(
                        round.epoch(),
                        View::new(round.view().get().saturating_sub(1)),
                    ),
                    leader: consensus_context.leader,
                    parent: consensus_context.parent,
                };
                (stale, block.parent(), block.height())
            }
            ProposalFault::WrongParent => (
                consensus_context,
                Sha256::hash(&[b"coding-wrong-parent", block.parent().as_ref()]),
                block.height(),
            ),
            ProposalFault::SkippedHeight => {
                (consensus_context, block.parent(), block.height().next())
            }
        };
        let block = CodingB::<P>::build(block_context, parent, height, height.get());
        self.block_contexts.record_block(&block);
        self.block_contexts.record_corrupted(block.digest());
        ready(block)
    }
}

impl<P: Simplex, A: Clone> Clone for FaultyProposer<P, A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            fault: self.fault,
            scope: self.scope,
            term_length: self.term_length,
            block_contexts: self.block_contexts.clone(),
        }
    }
}

impl<P, A> commonware_consensus::Application<deterministic::Context> for FaultyProposer<P, A>
where
    P: Simplex,
    A: commonware_consensus::Application<
            deterministic::Context,
            Verifier = SchemeOf<P>,
            Context = CodingCtx<P>,
            Block = CodingB<P>,
            Input = (),
        >,
{
    type Verifier = SchemeOf<P>;
    type Context = CodingCtx<P>;
    type Block = CodingB<P>;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let consensus_context = context.1.clone();
        self.inner
            .prepare(context, ancestry, input)
            .await
            .map(|block| self.corrupt(consensus_context, block))
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let consensus_context = context.1.clone();
        let block = self.inner.propose(context, ancestry, input).await?;
        Some(self.corrupt(consensus_context, block))
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        self.inner.verify(context, ancestry).await
    }
}

/// Starts a coding Simplex engine from `floor` on caller-supplied network
/// channels, with `blocker`, and its timers, view retention, skip policy and
/// vote tracking from `knobs`; returns the engine's task.
///
/// Twins uses this entry point after splitting the compromised validator's
/// vote, certificate, and resolver channels.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_engine_coding_with_networks<P: Simplex, EC, A, R, X>(
    context: deterministic::Context,
    blocker: X,
    validator: PublicKeyOf<P>,
    scheme: SchemeOf<P>,
    elector: EC,
    automaton: A,
    relay: R,
    reporter: impl Reporter<Activity = Activity<SchemeOf<P>, CommitmentOf<P>>>,
    floor: Floor<SchemeOf<P>, CommitmentOf<P>>,
    forwarding: ForwardPolicy,
    knobs: &KnobPlan,
    vote: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
) -> Handle<()>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    EC: ElectorConfig<SchemeOf<P>>,
    A: CertifiableAutomaton<Context = CodingCtx<P>, Digest = CommitmentOf<P>>,
    R: Relay<Digest = CommitmentOf<P>, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    X: Blocker<Name = PublicKeyOf<P>>,
{
    let partition = format!("engine-{validator}");
    start_engine_coding_with_partition::<P, _, _, _, _>(
        context,
        blocker,
        partition,
        scheme,
        elector,
        automaton,
        relay,
        reporter,
        floor,
        forwarding,
        knobs,
        vote,
        certificate,
        resolver,
    )
}

/// [`start_engine_coding_with_networks`] whose engine stores its consensus
/// state in the storage partition `partition`. Inside a
/// [`late_timers::scope`] the engine's timers take the delays of the scope's
/// controller.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_engine_coding_with_partition<P: Simplex, EC, A, R, X>(
    context: deterministic::Context,
    blocker: X,
    partition: String,
    scheme: SchemeOf<P>,
    elector: EC,
    automaton: A,
    relay: R,
    reporter: impl Reporter<Activity = Activity<SchemeOf<P>, CommitmentOf<P>>>,
    floor: Floor<SchemeOf<P>, CommitmentOf<P>>,
    forwarding: ForwardPolicy,
    knobs: &KnobPlan,
    vote: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    certificate: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
    resolver: (
        impl Sender<Name = PublicKeyOf<P>>,
        impl Receiver<Name = PublicKeyOf<P>>,
    ),
) -> Handle<()>
where
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
    EC: ElectorConfig<SchemeOf<P>>,
    A: CertifiableAutomaton<Context = CodingCtx<P>, Digest = CommitmentOf<P>>,
    R: Relay<Digest = CommitmentOf<P>, Name = PublicKeyOf<P>, Plan = Plan<PublicKeyOf<P>>>,
    X: Blocker<Name = PublicKeyOf<P>>,
{
    let settings = EngineSettings::from_knobs(knobs);
    let engine = Engine::new(
        LateTimerContext::new(
            storage_io::wrap_context(context.child("engine"), &partition),
            late_timers::current(),
        ),
        config::Config {
            blocker,
            scheme,
            elector,
            automaton,
            relay,
            reporter,
            partition,
            mailbox_size: sizes::mailbox(NZUsize!(1024)),
            epoch: Epoch::zero(),
            floor,
            leader_timeout: knobs::leader_timeout(NonZeroDuration::new_panic(
                knobs.leader_timeout(),
            )),
            certification_timeout: knobs.certification_timeout(),
            timeout_retry: NonZeroDuration::new_panic(settings.timeout_retry),
            fetch_timeout: settings.fetch_timeout,
            fetch_retry_delay: settings.fetch_retry_delay,
            view_retention: settings.view_retention,
            skip: settings.skip,
            views_per_section: settings.views_per_section,
            replay_buffer: settings.replay_buffer,
            write_buffer: settings.write_buffer,
            page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
            strategy: Sequential,
            forward: forwarding,
            track_historical_votes: settings.track_historical_votes,
        },
    );
    engine.start(vote, certificate, resolver)
}

/// Genesis coded block shared by every coding validator and by the consensus
/// floor, so view-1 proposals link to the block marshal already holds.
pub(crate) fn coding_genesis<P: Simplex>(leader: PublicKeyOf<P>) -> CodingCoded<P> {
    let genesis_parent = CommitmentOf::<P>::from((
        Sha256Digest::EMPTY,
        Sha256Digest::EMPTY,
        Sha256Digest::EMPTY,
        GENESIS_CODING_CONFIG,
    ));
    let context = CodingCtx::<P> {
        round: Round::zero(),
        leader,
        parent: (View::zero(), genesis_parent),
    };
    let inner = CodingB::<P>::build(context, Sha256::hash(&[b""]), Height::zero(), 0);
    let commitment = CommitmentOf::<P>::from((
        inner.digest(),
        inner.digest(),
        hash_context::<Sha256, _>(&inner.context()),
        GENESIS_CODING_CONFIG,
    ));
    CodedBlock::precomputed(ready(inner), commitment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_coding::Scheme as _;
    use commonware_consensus::simplex::marshal::coding::types::coding_config_for_participants;

    fn blob() -> Vec<u8> {
        (0..=255u8).cycle().take(777).collect()
    }

    #[test]
    fn observed_coding_matches_reed_solomon_and_counts() {
        reset_encode_ledger();
        let config = coding_config_for_participants(4);
        let data = blob();
        let before = encode_count();
        let (observed_commitment, observed_shards) =
            CodingSchemeOf::encode(&config, data.as_slice(), &Sequential).unwrap();
        assert_eq!(encode_count(), before + 1);
        let (commitment, shards) =
            ReedSolomon::<Sha256>::encode(&config, data.as_slice(), &Sequential).unwrap();
        assert_eq!(encode_count(), before + 1);
        assert_eq!(observed_commitment, commitment);
        assert_eq!(observed_shards, shards);
    }

    #[test]
    fn observed_coding_panics_on_forbidden_bytes_until_reset() {
        reset_encode_ledger();
        let config = coding_config_for_participants(4);
        let data = blob();
        forbid_encode(Sha256::hash(&[data.as_slice()]));
        let panic = std::panic::catch_unwind(|| {
            let _ = CodingSchemeOf::encode(&config, data.as_slice(), &Sequential);
        })
        .expect_err("encoding forbidden bytes must panic");
        let message = panic.downcast_ref::<String>().expect("formatted panic");
        assert!(message.starts_with("CC-1 violated:"), "{message}");

        reset_encode_ledger();
        assert_eq!(encode_count(), 0);
        assert!(CodingSchemeOf::encode(&config, data.as_slice(), &Sequential).is_ok());
        assert_eq!(encode_count(), 1);
    }
}

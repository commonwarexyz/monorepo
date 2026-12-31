//! The marshal variants an engine may run, and the type erasure that keeps
//! consensus monomorphized once per variant.
//!
//! A [`Marshal`] fixes what differs between the standard and the coding
//! marshal: the payload votes and certificates name (a block digest, or a
//! coding commitment), how blocks are disseminated (buffered broadcast, or
//! shards), the wrapper that turns the stateful mailbox into the Simplex
//! automaton (`Deferred`, or `Marshaled`), and how the twins split classifies
//! the dissemination channel. The block type is generic over the variant and
//! over nothing else, so every backend and every application share one block
//! type per variant.
//!
//! Simplex, marshal, and the wrapper are generic over the application they
//! drive and the reporter they notify. Left as they are, each database backend
//! and each application would instantiate the whole consensus stack again.
//! [`ErasedApplication`] and [`ErasedReporter`] erase those two types at the
//! boundary between consensus and the stateful actor, so consensus is compiled
//! once per variant and only the stateful actor and the adapter it manages
//! vary with the backend. The erasure adds one boxed future per prepare,
//! proposal, and verification on the consensus side of the boundary; the
//! stateful actor, which is the system under test, is reached exactly as before.

use super::{Ctx, Digest, PublicKey, Scheme, app::Block, backend::Runtime, stack::ChannelReceiver};
use commonware_actor::Feedback;
use commonware_codec::Read;
use commonware_consensus::{
    Application as ConsensusApplication, CertifiableAutomaton, Handoff, Relay, Reporter,
    simplex::{
        Plan,
        marshal::{
            Update,
            ancestry::{Ancestry, BoxedAncestry},
            core::{Buffer, CheckPayload, Mailbox as MarshalMailbox, Variant},
        },
        types::Activity,
    },
    types::{Epoch, EpochInfo, Epocher, FixedEpocher, Height, View},
};
use commonware_cryptography::{Digest as DigestTrait, Digested, certificate::ConstantProvider};
use commonware_p2p::{Sender as SenderTrait, simulated::Oracle};
use commonware_runtime::{Handle, deterministic};
use futures::future::BoxFuture;
use std::cmp::Ordering;

/// The epoch-scoped scheme provider every marshal wrapper is built with.
pub(super) type Provider = ConstantProvider<Scheme, Epoch>;

/// The heights of the last epoch of a [`FuzzEpocher::TailOpen`]: more than
/// any run applies, and few enough that the epoch's last height, the height
/// after it and its length stay far below `u64::MAX`.
pub(super) const TAIL_EPOCH_LENGTH: u64 = u32::MAX as u64;

/// The epocher every marshal and wrapper of an engine places heights in
/// epochs by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FuzzEpocher {
    /// Every epoch spans the heights the [`FixedEpocher`] gives it.
    Fixed(FixedEpocher),
    /// Every epoch below `last` spans the heights `fixed` gives it, and
    /// `last` spans [`TAIL_EPOCH_LENGTH`] heights from the first height
    /// `fixed` gives it, so no run reaches its last height. No epoch above
    /// `last` exists.
    TailOpen { fixed: FixedEpocher, last: Epoch },
}

impl FuzzEpocher {
    /// The first and last heights of epoch `last` of a tail-open epocher over
    /// `fixed`.
    fn tail(fixed: &FixedEpocher, last: Epoch) -> Option<(Height, Height)> {
        let first = fixed.first(last)?;
        let end = first.get().checked_add(TAIL_EPOCH_LENGTH - 1)?;
        Some((first, Height::new(end)))
    }
}

impl Epocher for FuzzEpocher {
    fn containing(&self, height: Height) -> Option<EpochInfo> {
        match self {
            Self::Fixed(fixed) => fixed.containing(height),
            Self::TailOpen { fixed, last } => {
                let info = fixed.containing(height)?;
                if info.epoch() < *last {
                    return Some(info);
                }
                let (first, end) = Self::tail(fixed, *last)?;
                (height <= end).then(|| EpochInfo::new(*last, height, first, end))
            }
        }
    }

    fn first(&self, epoch: Epoch) -> Option<Height> {
        match self {
            Self::Fixed(fixed) => fixed.first(epoch),
            Self::TailOpen { fixed, last } => {
                if epoch <= *last {
                    fixed.first(epoch)
                } else {
                    None
                }
            }
        }
    }

    fn last(&self, epoch: Epoch) -> Option<Height> {
        match self {
            Self::Fixed(fixed) => fixed.last(epoch),
            Self::TailOpen { fixed, last } => match epoch.cmp(last) {
                Ordering::Less => fixed.last(epoch),
                Ordering::Equal => Self::tail(fixed, *last).map(|(_, end)| end),
                Ordering::Greater => None,
            },
        }
    }
}

/// One marshal variant.
pub(super) trait Marshal: Clone + Send + Sync + 'static {
    /// Label this variant reports under.
    const NAME: &'static str;

    /// What votes and certificates name, and what a block's embedded context
    /// carries as its parent.
    type Payload: DigestTrait;

    /// The marshal variant this payload belongs to.
    type Variant: Variant<ApplicationBlock = Block<Self>, Commitment = Self::Payload>
        + CheckPayload<Scheme>;

    /// The dissemination mailbox the marshal actor reads blocks from.
    type Buffer: Buffer<Self::Variant, Name = PublicKey>;

    /// The wrapper Simplex drives as its automaton, relay, and reporter, built over the
    /// erased stateful mailbox.
    type Automaton: CertifiableAutomaton<Context = Ctx<Self>, Digest = Self::Payload>
        + Relay<Digest = Self::Payload, Name = PublicKey, Plan = Plan<PublicKey>>
        + Reporter<Activity = Activity<Scheme, Self::Payload>>;

    /// What one message on the dissemination channel decodes to.
    type Wire: Read;

    /// The payload the genesis block's context names as its parent.
    fn genesis_parent() -> Self::Payload;

    /// The block digest a payload names.
    fn payload_block(payload: &Self::Payload) -> Digest;

    /// The payload consensus starts from.
    fn genesis_payload(genesis: &Block<Self>) -> Self::Payload;

    /// The genesis block as marshal stores it.
    fn stored_genesis(genesis: &Block<Self>) -> <Self::Variant as Variant>::Block;

    /// Start block dissemination on the broadcast channel: the mailbox marshal
    /// reads blocks from, and the task of the engine that serves it.
    fn start_dissemination(
        context: deterministic::Context,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        identity: PublicKey,
        provider: Provider,
        channel: (impl SenderTrait<Name = PublicKey>, ChannelReceiver),
    ) -> (Self::Buffer, Handle<()>);

    /// Wrap the erased stateful mailbox into the Simplex automaton, relay, and
    /// reporter, which place heights in epochs by `epocher`.
    fn automaton(
        context: Runtime,
        application: ErasedApplication<Self>,
        marshal: MarshalMailbox<Scheme, Self::Variant>,
        buffer: Self::Buffer,
        provider: Provider,
        epocher: FuzzEpocher,
    ) -> Self::Automaton;

    /// Codec configuration for decoding dissemination messages off the wire.
    fn wire_cfg() -> <Self::Wire as Read>::Cfg;

    /// The view a dissemination message belongs to, if it names one.
    fn wire_view(wire: &Self::Wire) -> Option<View>;
}

/// The consensus-facing application, erased over the stateful actor's
/// application type.
pub(super) struct ErasedApplication<M: Marshal>(Box<dyn DynApplication<M>>);

impl<M: Marshal> ErasedApplication<M> {
    /// Erase `application`, which is the stateful actor's mailbox.
    pub(super) fn new(
        application: impl ConsensusApplication<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Input = (),
        >,
    ) -> Self {
        Self(Box::new(application))
    }
}

impl<M: Marshal> Clone for ErasedApplication<M> {
    fn clone(&self) -> Self {
        Self(self.0.clone_box())
    }
}

impl<M: Marshal> ConsensusApplication<Runtime> for ErasedApplication<M> {
    type Verifier = Scheme;
    type Context = Ctx<M>;
    type Block = Block<M>;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        self.0.prepare(context, BoxedAncestry::new(ancestry)).await
    }

    async fn propose(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        self.0.propose(context, BoxedAncestry::new(ancestry)).await
    }

    async fn verify(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        self.0.verify(context, BoxedAncestry::new(ancestry)).await
    }
}

/// Object-safe form of the consensus application.
trait DynApplication<M: Marshal>: Send {
    fn prepare(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, Handoff<Digested<Block<M>>>>;

    fn propose(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, Option<Digested<Block<M>>>>;

    fn verify(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, bool>;

    fn clone_box(&self) -> Box<dyn DynApplication<M>>;
}

impl<M, A> DynApplication<M> for A
where
    M: Marshal,
    A: ConsensusApplication<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Input = (),
        >,
{
    // Each call runs on its own clone so the future owns everything it
    // touches. The stateful mailbox is a channel handle, so the clone is what
    // consensus would have made anyway.
    fn prepare(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, Handoff<Digested<Block<M>>>> {
        let mut application = self.clone();
        Box::pin(async move { application.prepare(context, ancestry, ()).await })
    }

    fn propose(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, Option<Digested<Block<M>>>> {
        let mut application = self.clone();
        Box::pin(async move { application.propose(context, ancestry, ()).await })
    }

    fn verify(
        &mut self,
        context: (Runtime, Ctx<M>),
        ancestry: BoxedAncestry<Block<M>>,
    ) -> BoxFuture<'static, bool> {
        let mut application = self.clone();
        Box::pin(async move { application.verify(context, ancestry).await })
    }

    fn clone_box(&self) -> Box<dyn DynApplication<M>> {
        Box::new(self.clone())
    }
}

/// The reporter marshal delivers finalized blocks to, erased over the stateful
/// actor's application type.
pub(super) struct ErasedReporter<M: Marshal>(Box<dyn DynReporter<M>>);

impl<M: Marshal> ErasedReporter<M> {
    /// Erase `reporter`, which is the stateful actor's mailbox.
    pub(super) fn new(reporter: impl Reporter<Activity = Update<Block<M>>>) -> Self {
        Self(Box::new(reporter))
    }
}

impl<M: Marshal> Clone for ErasedReporter<M> {
    fn clone(&self) -> Self {
        Self(self.0.clone_box())
    }
}

impl<M: Marshal> Reporter for ErasedReporter<M> {
    type Activity = Update<Block<M>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.0.report(activity)
    }
}

/// Object-safe form of the reporter.
trait DynReporter<M: Marshal>: Send {
    fn report(&mut self, activity: Update<Block<M>>) -> Feedback;

    fn clone_box(&self) -> Box<dyn DynReporter<M>>;
}

impl<M, R> DynReporter<M> for R
where
    M: Marshal,
    R: Reporter<Activity = Update<Block<M>>>,
{
    fn report(&mut self, activity: Update<Block<M>>) -> Feedback {
        Reporter::report(self, activity)
    }

    fn clone_box(&self) -> Box<dyn DynReporter<M>> {
        Box::new(self.clone())
    }
}

#[cfg(any(
    test,
    feature = "stateful-cert-mock-restarts",
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-cert-mock-state-sync",
    feature = "stateful-cert-mock-twins",
    feature = "stateful-probe"
))]
pub(super) use standard::Standard;
#[cfg(any(
    test,
    feature = "stateful-cert-mock-restarts",
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-cert-mock-state-sync",
    feature = "stateful-cert-mock-twins",
    feature = "stateful-probe"
))]
mod standard {
    //! The standard marshal: whole blocks over buffered broadcast, wrapped by
    //! `Deferred`.

    use super::*;
    use commonware_broadcast::buffered;
    use commonware_consensus::simplex::marshal::standard::{Deferred, Standard as StandardVariant};
    use commonware_cryptography::Digestible;
    use commonware_parallel::Sequential;

    /// The standard marshal variant.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct Standard;

    impl Marshal for Standard {
        const NAME: &'static str = "standard";
        type Payload = Digest;
        type Variant = StandardVariant<Block<Self>>;
        type Buffer = buffered::Mailbox<PublicKey, Block<Self>>;
        type Automaton =
            Deferred<Runtime, Scheme, ErasedApplication<Self>, Block<Self>, FuzzEpocher>;
        type Wire = Block<Self>;

        fn genesis_parent() -> Self::Payload {
            Digest::EMPTY
        }

        fn payload_block(payload: &Self::Payload) -> Digest {
            *payload
        }

        fn genesis_payload(genesis: &Block<Self>) -> Self::Payload {
            genesis.digest()
        }

        fn stored_genesis(genesis: &Block<Self>) -> <Self::Variant as Variant>::Block {
            Digested::precomputed(genesis.clone(), genesis.digest())
        }

        fn start_dissemination(
            context: deterministic::Context,
            oracle: &Oracle<PublicKey, deterministic::Context>,
            identity: PublicKey,
            _provider: Provider,
            channel: (impl SenderTrait<Name = PublicKey>, ChannelReceiver),
        ) -> (Self::Buffer, Handle<()>) {
            let (engine, buffer) = buffered::Engine::new(
                context,
                buffered::Config {
                    name: identity.clone(),
                    mailbox_size: crate::stateful::sizes::mailbox(),
                    deque_size: 10,
                    priority: false,
                    codec_config: (),
                    peer_provider: oracle.manager(),
                    blocker: oracle.control(identity),
                    strategy: Sequential,
                },
            );
            (buffer, engine.start(channel))
        }

        fn automaton(
            context: Runtime,
            application: ErasedApplication<Self>,
            marshal: MarshalMailbox<Scheme, Self::Variant>,
            _buffer: Self::Buffer,
            _provider: Provider,
            epocher: FuzzEpocher,
        ) -> Self::Automaton {
            Deferred::new(context, application, marshal, epocher)
        }

        fn wire_cfg() -> <Self::Wire as Read>::Cfg {}

        /// A broadcast payload is a bare block, whose embedded consensus
        /// context names its round.
        fn wire_view(wire: &Self::Wire) -> Option<View> {
            Some(wire.context.round.view())
        }
    }
}

#[cfg(feature = "stateful-cert-mock-twins-coding")]
pub(super) use coding::Coding;
#[cfg(all(test, feature = "stateful-cert-mock-twins-coding"))]
pub(super) use coding::RECORDS as CODING_RECORDS;
#[cfg(feature = "stateful-cert-mock-twins-coding")]
mod coding {
    //! The coding marshal: erasure-coded shards over the shard engine, wrapped
    //! by `Marshaled`.

    use super::*;
    use commonware_coding::ReedSolomon;
    use commonware_consensus::{
        BoundedBlock, CertifiableBlock,
        simplex::marshal::coding::{
            Coding as CodingVariant, Marshaled, MarshaledConfig, shards,
            types::{CodedBlock, Shard, hash_context},
        },
        types::coding::Commitment,
    };
    use commonware_cryptography::{Digestible, Sha256};
    use commonware_parallel::Sequential;
    use commonware_utils::{NZU16, NZUsize};
    use std::{num::NonZeroUsize, sync::Arc};

    /// The coding marshal variant.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct Coding;

    /// The erasure coding scheme every block is disseminated under.
    type Erasure = ReedSolomon<Sha256>;

    /// The commitment votes and certificates name.
    type Payload = Commitment<Block<Coding>, Erasure, Sha256>;

    /// The coding configuration genesis carries. Genesis is never encoded, so
    /// it names the smallest configuration the commitment can express.
    const GENESIS_CODING_CONFIG: commonware_coding::Config = commonware_coding::Config {
        minimum_shards: NZU16!(1),
        extra_shards: NZU16!(1),
    };

    /// Commitment records the shard engine retains.
    pub(in super::super) const RECORDS: NonZeroUsize = NZUsize!(16);

    impl Marshal for Coding {
        const NAME: &'static str = "coding";
        type Payload = Payload;
        type Variant = CodingVariant<Block<Self>, Erasure, Sha256, PublicKey>;
        type Buffer = shards::Mailbox<Block<Self>, Erasure, Sha256>;
        type Automaton = Marshaled<
            Runtime,
            ErasedApplication<Self>,
            Block<Self>,
            Erasure,
            Sha256,
            Provider,
            Sequential,
            FuzzEpocher,
        >;
        type Wire = Shard<Block<Self>, Erasure, Sha256>;

        fn genesis_parent() -> Self::Payload {
            Payload::from((
                Digest::EMPTY,
                Digest::EMPTY,
                Digest::EMPTY,
                GENESIS_CODING_CONFIG,
            ))
        }

        fn payload_block(payload: &Self::Payload) -> Digest {
            payload.block()
        }

        fn genesis_payload(genesis: &Block<Self>) -> Self::Payload {
            <Self::Variant as Variant>::commitment(&Self::stored_genesis(genesis))
        }

        /// Genesis is trusted rather than encoded, so its commitment names
        /// the block digest in place of a coding root.
        fn stored_genesis(genesis: &Block<Self>) -> <Self::Variant as Variant>::Block {
            let commitment = Payload::from((
                genesis.digest(),
                genesis.digest(),
                hash_context::<Sha256, _>(&genesis.context()),
                GENESIS_CODING_CONFIG,
            ));
            Arc::new(CodedBlock::precomputed(
                Digested::precomputed(genesis.clone(), genesis.digest()),
                commitment,
            ))
        }

        fn start_dissemination(
            context: deterministic::Context,
            oracle: &Oracle<PublicKey, deterministic::Context>,
            identity: PublicKey,
            provider: Provider,
            channel: (impl SenderTrait<Name = PublicKey>, ChannelReceiver),
        ) -> (Self::Buffer, Handle<()>) {
            let (engine, shards) = shards::Engine::new(
                context,
                shards::Config {
                    verifier_provider: provider,
                    blocker: oracle.control(identity),
                    block_codec_config: (),
                    strategy: Sequential,
                    mailbox_size: crate::stateful::sizes::mailbox(),
                    peer_buffer_size: NZUsize!(64),
                    records: RECORDS,
                    peer_provider: oracle.manager(),
                },
            );
            (shards, engine.start(channel))
        }

        fn automaton(
            context: Runtime,
            application: ErasedApplication<Self>,
            marshal: MarshalMailbox<Scheme, Self::Variant>,
            buffer: Self::Buffer,
            provider: Provider,
            epocher: FuzzEpocher,
        ) -> Self::Automaton {
            Marshaled::new(
                context,
                MarshaledConfig {
                    application,
                    marshal,
                    shards: buffer,
                    verifier_provider: provider,
                    strategy: Sequential,
                    epocher,
                },
            )
        }

        /// The shard engine bounds shard data by the block bound of its codec configuration.
        fn wire_cfg() -> <Self::Wire as Read>::Cfg {
            Block::<Self>::max_encode_size(&())
        }

        /// A shard names the commitment it belongs to, which hashes the
        /// context rather than carrying it, so no view can be read off it.
        fn wire_view(_wire: &Self::Wire) -> Option<View> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::EPOCH_LENGTH;
    use commonware_utils::NZU64;

    /// The epoch of a tail-open epocher with no successor, as the multi-epoch
    /// target's last epoch with a scheme.
    const LAST: Epoch = Epoch::new(4);

    /// The tail-open epocher over epochs of `length` heights, and the fixed
    /// one it agrees with below its last epoch.
    fn epochers(length: u64) -> (FuzzEpocher, FixedEpocher) {
        let fixed = FixedEpocher::new(NZU64!(length));
        (
            FuzzEpocher::TailOpen {
                fixed: fixed.clone(),
                last: LAST,
            },
            fixed,
        )
    }

    /// Below its last epoch, a tail-open epocher places every height and
    /// bounds every epoch exactly as the fixed epocher of its length does.
    #[test]
    fn a_tail_open_epocher_agrees_with_the_fixed_one_below_its_last_epoch() {
        for length in 2..=4u64 {
            let (tail, fixed) = epochers(length);
            for epoch in (0..LAST.get()).map(Epoch::new) {
                assert_eq!(tail.first(epoch), fixed.first(epoch), "{length} {epoch}");
                assert_eq!(tail.last(epoch), fixed.last(epoch), "{length} {epoch}");
            }
            for height in (0..LAST.get() * length).map(Height::new) {
                assert_eq!(
                    tail.containing(height),
                    fixed.containing(height),
                    "{length} {height}"
                );
            }
        }
    }

    /// The last epoch of a tail-open epocher starts where the fixed epocher
    /// starts it and spans `TAIL_EPOCH_LENGTH` heights, whose length the
    /// epoch information computes without overflow; no epoch past it exists,
    /// and no height past its last height has one.
    #[test]
    fn the_last_epoch_is_open_and_nothing_lies_past_it() {
        for length in 2..=4u64 {
            let (tail, fixed) = epochers(length);
            let first = fixed
                .first(LAST)
                .expect("the fixed epocher bounds the last epoch");
            let end = Height::new(first.get() + TAIL_EPOCH_LENGTH - 1);
            assert_eq!(tail.first(LAST), Some(first));
            assert_eq!(tail.last(LAST), Some(end));
            let heights = (first.get()..=1_000)
                .chain([u64::from(u16::MAX), end.get() - 1, end.get()])
                .map(Height::new);
            for height in heights {
                let info = tail.containing(height).expect("the last epoch is open");
                assert_eq!(
                    (info.epoch(), info.height(), info.first(), info.last()),
                    (LAST, height, first, end),
                    "{length} {height}"
                );
                assert_eq!(info.length().get(), TAIL_EPOCH_LENGTH);
                assert_eq!(info.relative().get(), height.get() - first.get());
            }
            for height in [end.get() + 1, u64::MAX / 2, u64::MAX] {
                assert_eq!(tail.containing(Height::new(height)), None, "{length}");
            }
            for epoch in [
                LAST.next(),
                Epoch::new(LAST.get() + 2),
                Epoch::new(u64::MAX),
            ] {
                assert_eq!(tail.first(epoch), None, "{length} {epoch}");
                assert_eq!(tail.last(epoch), None, "{length} {epoch}");
            }
        }
    }

    /// A fixed epocher places heights and bounds epochs as the
    /// `FixedEpocher` it wraps, up to the largest heights.
    #[test]
    fn a_fixed_epocher_is_the_one_it_wraps() {
        let fixed = FixedEpocher::new(EPOCH_LENGTH);
        let wrapped = FuzzEpocher::Fixed(fixed.clone());
        for height in [0, 1, 2, u64::MAX / 2, u64::MAX - 1, u64::MAX].map(Height::new) {
            assert_eq!(wrapped.containing(height), fixed.containing(height));
        }
        for epoch in [0, 1, 2, u64::MAX].map(Epoch::new) {
            assert_eq!(wrapped.first(epoch), fixed.first(epoch));
            assert_eq!(wrapped.last(epoch), fixed.last(epoch));
        }
    }
}

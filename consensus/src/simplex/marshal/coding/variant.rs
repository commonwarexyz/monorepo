use crate::{
    CertifiableBlock, Heightable,
    simplex::{
        marshal::{
            ancestry::{AncestorStream, BlockProvider},
            coding::{
                shards,
                types::{
                    CodedBlock, Shard, StoredCodedBlock, coding_config_for_participants,
                    try_coding_config_for_participants,
                },
            },
            core::{
                Buffer, CheckPayload, CommitmentFallback, ExpectedCommitment, Mailbox, Variant,
            },
        },
        types::Context,
    },
    types::{Epoch, Round, coding::Commitment},
};
use commonware_codec::{Codec, Decode as _, Error as CodecError, Input, Read};
use commonware_coding::{Config as CodingConfig, Scheme as CodingScheme};
use commonware_cryptography::{
    Committable, Digested, Digestible, Hasher,
    certificate::{Provider, Roster, Scoped, Verifier},
};
use commonware_p2p::Recipients;
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, telemetry::metrics::histogram::Timed};
use commonware_utils::{Array, channel::oneshot};
use std::{future::Future, sync::Arc};

/// The coding variant of Marshal, which uses erasure coding for block dissemination.
///
/// This variant distributes blocks as erasure-coded shards, allowing reconstruction
/// from a subset of shards. This reduces bandwidth requirements for block propagation.
#[derive(Default)]
pub struct Coding<B, C, H, N>(std::marker::PhantomData<(B, C, H, N)>)
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array;

impl<B, C, H, N> Clone for Coding<B, C, H, N>
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<B, C, H, N> Copy for Coding<B, C, H, N>
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
}

impl<B, C, H, N> Variant for Coding<B, C, H, N>
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    type ApplicationBlock = B;
    type Block = Arc<CodedBlock<B, C, H>>;
    type StoredBlock = StoredCodedBlock<B, C, H>;
    type Commitment = Commitment<B, C, H>;

    fn commitment(block: &Self::Block) -> Self::Commitment {
        block.commitment()
    }

    fn commitment_to_inner(commitment: Self::Commitment) -> <Self::Block as Digestible>::Digest {
        // The inner digest is embedded in the coding commitment.
        commitment.block()
    }

    fn parent_commitment(block: &Self::Block) -> Self::Commitment {
        // Parent commitment is embedded in the consensus context.
        block.context().parent.1
    }

    fn stored_parent_commitment(block: &Self::StoredBlock) -> Self::Commitment {
        block.context().parent.1
    }

    fn decode_block(
        buf: impl Input,
        block_cfg: &<Self::ApplicationBlock as Read>::Cfg,
        expected: ExpectedCommitment<Self::Commitment>,
        strategy: &impl Strategy,
    ) -> impl Future<Output = Result<Self::Block, CodecError>> + Send {
        let decoded = <(B, CodingConfig)>::decode_cfg(buf, &(block_cfg.clone(), ()))
            .map(|(inner, config)| CodedBlock::from_decoded(inner, config, expected, strategy));
        async move { decoded?.await.map(Arc::new) }
    }

    fn restore(
        stored: Self::StoredBlock,
        digest: <Self::Block as Digestible>::Digest,
    ) -> Self::Block {
        assert_eq!(
            stored.digest(),
            digest,
            "stored block was keyed by another digest"
        );
        stored.into()
    }

    fn restore_across(
        stored: Self::StoredBlock,
        _strategy: &impl Strategy,
    ) -> impl Future<Output = Self::Block> + Send {
        // The stored commitment carries the block's identity, so nothing is computed.
        std::future::ready(stored.into())
    }

    fn into_shared(block: Self::Block) -> Digested<Self::ApplicationBlock> {
        block.inner_digested()
    }

    fn from_application_block(
        block: Digested<Self::ApplicationBlock>,
        payload: Self::Commitment,
    ) -> Self::Block {
        Arc::new(CodedBlock::precomputed(block, payload))
    }

    fn max_backfill_block_size(application: usize) -> usize {
        CodedBlock::<B, C, H>::max_encode_size(application)
    }

    /// Returns an upper bound on the encoded size of any shard a committee of 4 to `participants`
    /// members codes from a block of at most `application` bytes.
    ///
    /// # Panics
    ///
    /// Panics if `participants` is below 4 or above `u16::MAX`.
    fn max_buffer_payload_size(participants: u32, application: usize) -> usize {
        // The shards engine sends shards coded from the block with its coding configuration.
        let block = CodedBlock::<B, C, H>::max_encode_size(application);

        // A larger committee can split a block into more data shards or prove each shard with a
        // deeper tree, so shard width can shrink or grow with the committee. Take the widest over
        // every committee size that coding supports, up to `participants`.
        let participants =
            u16::try_from(participants).expect("committee must have at most u16::MAX members");
        let widest = (1..=participants)
            .filter_map(try_coding_config_for_participants)
            .map(|config| C::max_shard_size(&config, block))
            .max()
            .expect("committee must have at least 4 members");

        Shard::<B, C, H>::max_encode_size(widest)
    }
}

/// The payload of a coding certificate names its coding configuration, which must be the one
/// of the committee size. The check reads the participants, so the verifier is a [Roster].
impl<B, C, H, N, S> CheckPayload<S> for Coding<B, C, H, N>
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
    S: Roster,
{
    type PayloadConfig = CodingConfig;

    fn payload_config(
        provider: &impl Provider<Scope = Epoch, Verifier = S>,
        epoch: Epoch,
    ) -> Option<(Scoped<S>, Self::PayloadConfig)> {
        let roster = provider.verifier(epoch)?;
        let n_participants = u16::try_from(roster.participants().len())
            .expect("roster must have at most 2^16-1 participants");
        let config = coding_config_for_participants(n_participants);
        Some((Scoped::full(roster), config))
    }

    fn check_payload(config: Self::PayloadConfig, payload: Self::Commitment) -> bool {
        payload.config() == config
    }
}

impl<B, C, H, N> Buffer<Coding<B, C, H, N>> for shards::Mailbox<B, C, H>
where
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    type Name = N;

    async fn find_by_digest(
        &self,
        digest: <CodedBlock<B, C, H> as Digestible>::Digest,
    ) -> Option<Arc<CodedBlock<B, C, H>>> {
        self.get_by_digest(digest).await
    }

    async fn find_by_commitment(
        &self,
        commitment: Commitment<B, C, H>,
    ) -> Option<Arc<CodedBlock<B, C, H>>> {
        self.get(commitment).await
    }

    fn subscribe_by_digest(
        &self,
        digest: <CodedBlock<B, C, H> as Digestible>::Digest,
    ) -> Option<oneshot::Receiver<Arc<CodedBlock<B, C, H>>>> {
        Some(self.subscribe_by_digest(digest))
    }

    fn subscribe_by_commitment(
        &self,
        commitment: Commitment<B, C, H>,
    ) -> Option<oneshot::Receiver<Arc<CodedBlock<B, C, H>>>> {
        Some(self.subscribe(commitment))
    }

    fn send(&self, round: Round, block: Arc<CodedBlock<B, C, H>>, _recipients: Recipients<N>) {
        // Targeted forwarding is not supported by the coding variant.
        self.disperse_shared(round, block);
    }
}

impl<S, B, C, H, N> BlockProvider for Mailbox<S, Coding<B, C, H, N>, N>
where
    S: Verifier,
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    type Block = B;

    fn subscribe_parent(
        &self,
        block: &Digested<Self::Block>,
        _bound: Option<Round>,
    ) -> impl Future<Output = Option<Digested<Self::Block>>> + Send + 'static {
        // The provider bounds the request by the parent round in the block's consensus context,
        // because the commitment binds that context and voters compare it with their own. The
        // height by itself is not a safe bound, because a validator can vote for a coded block
        // before it holds the block, and so before it has checked the height against the
        // parent. The caller's bound is never earlier than the parent round, so it adds nothing
        // and is ignored.
        let receiver = block.height().previous().map(|parent_height| {
            let context = block.context();
            self.subscribe_by_commitment(
                context.parent.1,
                CommitmentFallback::FetchByCommitment {
                    height: parent_height,
                    round: Some(Round::new(context.round.epoch(), context.parent.0)),
                },
            )
        });
        async move { receiver?.await.ok().map(|block| block.inner_digested()) }
    }
}

impl<S, B, C, H, N> Mailbox<S, Coding<B, C, H, N>, N>
where
    S: Verifier,
    B: CertifiableBlock<Context = Context<Commitment<B, C, H>, N>> + Codec,
    C: CodingScheme,
    H: Hasher,
    N: Array,
{
    /// Returns a stream over the ancestry of `initial` (see [`AncestorStream::new`]).
    ///
    /// The stream passes no bound because the coding provider bounds each parent request by the
    /// parent round in the child's consensus context.
    pub(super) fn unbounded_ancestry<E: Clock>(
        &self,
        clock: Arc<E>,
        initial: impl IntoIterator<Item = Digested<B>>,
        fetch_duration: Timed,
    ) -> AncestorStream<Self, E> {
        AncestorStream::new(clock, self.clone(), initial, None, fetch_duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::marshal::{
            coding::types::StoredCodedBlock,
            mocks::block::{Block, encode_block},
        },
        types::{Epoch, Height, View},
    };
    use bytes::BufMut;
    use commonware_codec::{Buf, Encode, EncodeSize, Error, Read, Write};
    use commonware_coding::{Config as CodingConfig, ReedSolomon};
    use commonware_cryptography::{
        Digest as _, Digestible, Signer as _,
        ed25519::{PrivateKey, PublicKey},
        sha256::{Digest as Sha256Digest, Sha256},
    };
    use commonware_math::algebra::Random;
    use commonware_parallel::{Sequential, mocks::explore};
    use commonware_utils::{NZU16, test_rng};

    type TestCommitment = Commitment<NoCloneBlock, ReedSolomon<Sha256>, Sha256>;
    type TestContext = Context<TestCommitment, PublicKey>;
    type InnerBlock = Block<Sha256Digest, TestContext>;
    type TestScheme = ReedSolomon<Sha256>;
    type TestVariant = Coding<NoCloneBlock, TestScheme, Sha256, PublicKey>;

    /// Coding configuration for the coded blocks built by these tests.
    const CONFIG: CodingConfig = CodingConfig {
        minimum_shards: NZU16!(1),
        extra_shards: NZU16!(2),
    };

    struct NoCloneBlock {
        inner: InnerBlock,
    }

    impl Clone for NoCloneBlock {
        fn clone(&self) -> Self {
            panic!("shared block operations must not clone the inner block");
        }
    }

    impl Write for NoCloneBlock {
        fn write(&self, writer: &mut impl BufMut) {
            self.inner.write(writer);
        }
    }

    impl Read for NoCloneBlock {
        type Cfg = ();

        fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
            Ok(Self {
                inner: InnerBlock::read_cfg(reader, cfg)?,
            })
        }
    }

    impl EncodeSize for NoCloneBlock {
        fn encode_size(&self) -> usize {
            self.inner.encode_size()
        }
    }

    impl Digestible for NoCloneBlock {
        type Digest = Sha256Digest;

        fn digest(&self) -> Self::Digest {
            self.inner.digest()
        }
    }

    impl crate::Heightable for NoCloneBlock {
        fn height(&self) -> Height {
            self.inner.height
        }
    }

    impl crate::Block for NoCloneBlock {
        fn parent(&self) -> Self::Digest {
            self.inner.parent
        }
    }

    impl CertifiableBlock for NoCloneBlock {
        type Context = TestContext;

        fn context(&self) -> Self::Context {
            self.inner.context.clone()
        }
    }

    fn no_clone_block(config: CodingConfig) -> NoCloneBlock {
        let mut rng = test_rng();
        let leader = PrivateKey::random(&mut rng).public_key();
        let parent_commitment = TestCommitment::from((
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            config,
        ));
        let context = Context {
            round: Round::new(Epoch::new(1), View::new(2)),
            leader,
            parent: (View::new(1), parent_commitment),
        };
        let inner = InnerBlock::new::<Sha256>(
            context,
            Sha256::hash(&[b"parent"]),
            Height::new(7),
            1_234_567,
        );
        NoCloneBlock { inner }
    }

    #[test]
    fn max_backfill_block_size_matches_encoding() {
        // Encoding the block with its coding configuration yields what `max_backfill_block_size`
        // reports.
        let block = no_clone_block(CONFIG);
        let size = block.encode_size();
        let coded = encode_block::<NoCloneBlock, TestScheme, Sha256>(block, CONFIG);
        assert_eq!(
            TestVariant::max_backfill_block_size(size),
            coded.encode().len()
        );
    }

    #[test]
    fn storage_conversion_shares_coding_block() {
        let block = no_clone_block(CONFIG);
        let coded = Arc::new(encode_block::<NoCloneBlock, TestScheme, Sha256>(
            block, CONFIG,
        ));
        let expected = coded.commitment();
        let stored: StoredCodedBlock<_, _, _> = coded.clone().into();

        assert_eq!(stored.commitment(), expected);
        assert!(std::ptr::eq(stored.inner(), coded.inner()));

        let recovered = stored.into();
        assert_eq!(TestVariant::commitment(&recovered), expected);
        assert!(Arc::ptr_eq(
            &TestVariant::into_shared(recovered).inner_shared(),
            &coded.inner_shared()
        ));
    }

    #[test]
    fn decode_block_recomputes_untrusted_root() {
        let block = no_clone_block(CONFIG);
        let coded = encode_block::<NoCloneBlock, TestScheme, Sha256>(block, CONFIG);
        let expected = coded.commitment();
        let encoded = coded.encode();
        explore(|strategy| {
            // An untrusted commitment is recomputed, so the decoded block already holds its shards.
            let decoded = strategy
                .block_on(TestVariant::decode_block(
                    encoded.clone(),
                    &(),
                    ExpectedCommitment::Untrusted(expected),
                    strategy,
                ))
                .unwrap();
            assert_eq!(TestVariant::commitment(&decoded), expected);
            assert!(decoded.shard(0).is_some());

            // A root that does not encode the block is rejected unless it is trusted.
            let other = TestCommitment::from((
                expected.block(),
                Sha256::hash(&[b"other root"]),
                expected.context(),
                CONFIG,
            ));
            assert!(
                strategy
                    .block_on(TestVariant::decode_block(
                        encoded.clone(),
                        &(),
                        ExpectedCommitment::Untrusted(other),
                        strategy,
                    ))
                    .is_err()
            );
            let trusted = strategy
                .block_on(TestVariant::decode_block(
                    encoded.clone(),
                    &(),
                    ExpectedCommitment::Trusted(other),
                    strategy,
                ))
                .unwrap();
            assert_eq!(TestVariant::commitment(&trusted), other);
            assert!(trusted.shard(0).is_none());

            // Bytes after the block are rejected.
            let mut extended = encoded.to_vec();
            extended.push(0);
            assert!(
                strategy
                    .block_on(TestVariant::decode_block(
                        extended,
                        &(),
                        ExpectedCommitment::Untrusted(expected),
                        strategy,
                    ))
                    .is_err()
            );

            // Every shape must decode to the same commitments.
            (
                TestVariant::commitment(&decoded),
                TestVariant::commitment(&trusted),
            )
        });
    }

    #[test]
    fn decode_block_binds_context_digest() {
        let block = no_clone_block(CONFIG);
        let coded = encode_block::<NoCloneBlock, TestScheme, Sha256>(block, CONFIG);
        let expected = coded.commitment();
        let encoded = coded.encode();

        // Only the context digest differs, which only the full-commitment comparison can see.
        let other = TestCommitment::from((
            expected.block(),
            expected.root(),
            Sha256::hash(&[b"other context"]),
            CONFIG,
        ));
        for expected in [
            ExpectedCommitment::Trusted(other),
            ExpectedCommitment::Untrusted(other),
        ] {
            assert!(
                Sequential
                    .block_on(TestVariant::decode_block(
                        encoded.clone(),
                        &(),
                        expected,
                        &Sequential
                    ))
                    .is_err()
            );
        }
    }
}

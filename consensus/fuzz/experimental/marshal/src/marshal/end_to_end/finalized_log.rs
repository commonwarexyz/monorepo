//! What the marshals of a run wrote to their finalized stores, kept for the
//! delivery tie of [`super::invariants::check_finalized_delivery`].
//!
//! Each marshal's finalized-block and finalization stores are wrapped, so a
//! write is recorded when the actor makes it, before a prune or a restart can
//! take it away. A block is recorded under the digest its contents hash to,
//! with its height and parent, so a recorded link holds whichever node stored
//! the block. A finalization is recorded, as its round and the block it
//! finalizes, only when its certificate verifies under the run's scheme, so a
//! recorded finalization holds whichever node stored it.

use super::{
    coding_stack::{CodingB, CodingSchemeOf},
    invariants::ConsensusParentDigest,
};
use commonware_codec::Codec;
use commonware_consensus::{
    Epochable as _,
    simplex::{
        marshal::{
            coding::types::StoredCodedBlock,
            mocks::block::Block as MockBlock,
            store::{BlockReader, Blocks, Certificates},
        },
        scheme::CertificateVerifier,
        types::Finalization,
    },
    types::{Epoch, Height, Round},
};
use commonware_consensus_fuzz_core::simplex::Simplex;
use commonware_cryptography::{
    Digestible, Sha256, certificate::Provider, sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_runtime::Handle;
use commonware_storage::archive::{Identifier, Lookup};
use commonware_utils::{sync::Mutex, test_rng};
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    sync::Arc,
};

/// A block's height and parent.
pub(crate) type Link = (Height, Sha256Digest);

/// The writes every marshal of a run made to its finalized stores, shared by
/// all of them and by every incarnation of each.
#[derive(Clone, Default)]
pub(crate) struct FinalizedLog(Arc<Mutex<Written>>);

#[derive(Default)]
struct Written {
    /// The height and parent of every stored block, by the digest its contents
    /// hash to.
    links: HashMap<Sha256Digest, Link>,
    /// Every stored finalization that verifies, as its round and the digest of
    /// the block it finalizes.
    certified: BTreeSet<(Round, Sha256Digest)>,
}

impl FinalizedLog {
    /// Wraps `inner`, a marshal's finalized-block store.
    pub(crate) fn blocks<T: Blocks>(&self, inner: T) -> LoggedBlocks<T> {
        LoggedBlocks {
            inner,
            log: self.clone(),
        }
    }

    /// Wraps `inner`, a marshal's finalization store. A finalization is
    /// verified with the verifier `provider` gives for its epoch, as marshal
    /// verifies one it fetches.
    pub(crate) fn certificates<T, R>(&self, inner: T, provider: R) -> LoggedCertificates<T>
    where
        T: Certificates,
        T::Commitment: ConsensusParentDigest,
        T::Verifier: CertificateVerifier<T::Commitment>,
        R: Provider<Scope = Epoch, Verifier = T::Verifier>,
    {
        let log = self.clone();
        LoggedCertificates {
            inner,
            record: Arc::new(move |finalization| log.certify(&provider, finalization)),
            #[cfg(test)]
            failed_read: super::storage_io::seams::take_failed_read(),
        }
    }

    /// Records `finalization` when it verifies under the verifier `provider`
    /// gives for its epoch.
    fn certify<S, D, R>(&self, provider: &R, finalization: &Finalization<S, D>)
    where
        S: CertificateVerifier<D>,
        D: ConsensusParentDigest,
        R: Provider<Scope = Epoch, Verifier = S>,
    {
        let verified = provider
            .scoped(finalization.epoch())
            .is_some_and(|scoped| finalization.verify(&mut test_rng(), &scoped, &Sequential));
        if verified {
            self.0.lock().certified.insert((
                finalization.round(),
                finalization.proposal.payload.block_digest(),
            ));
        }
    }

    fn link(&self, block: &impl Linked) {
        if let Some((digest, link)) = block.link() {
            self.0.lock().links.insert(digest, link);
        }
    }

    /// The height and parent of the stored block whose contents hash to
    /// `digest`.
    pub(crate) fn link_of(&self, digest: &Sha256Digest) -> Option<Link> {
        self.0.lock().links.get(digest).copied()
    }

    /// Every stored finalization that verifies, as its round and the digest of
    /// the block it finalizes.
    pub(crate) fn certified(&self) -> BTreeSet<(Round, Sha256Digest)> {
        self.0.lock().certified.clone()
    }

    /// Whether every stored block is at most `height` high and every stored
    /// finalization finalizes a stored block at most `height` high.
    pub(crate) fn holds_nothing_above(&self, height: Height) -> bool {
        let written = self.0.lock();
        written.links.values().all(|(at, _)| *at <= height)
            && written.certified.iter().all(|(_, digest)| {
                written
                    .links
                    .get(digest)
                    .is_some_and(|(at, _)| *at <= height)
            })
    }
}

/// A stored finalized block whose digest the harness recomputes from its
/// contents.
pub(crate) trait Linked {
    /// The block's digest with its height and parent, or none when the digest
    /// it carries is not the one its contents hash to.
    fn link(&self) -> Option<(Sha256Digest, Link)>;
}

/// [`Linked::link`] of a mock block, which carries its digest as a field.
fn mock_link<C>(block: &MockBlock<Sha256Digest, C>) -> Option<(Sha256Digest, Link)>
where
    C: Codec + Clone + Send + Sync + 'static,
{
    let digest = block.digest();
    let rebuilt = MockBlock::<Sha256Digest, C>::new::<Sha256>(
        block.context.clone(),
        block.parent,
        block.height,
        block.timestamp,
    );
    (rebuilt.digest() == digest).then_some((digest, (block.height, block.parent)))
}

impl<C> Linked for Arc<MockBlock<Sha256Digest, C>>
where
    C: Codec + Clone + Send + Sync + 'static,
{
    fn link(&self) -> Option<(Sha256Digest, Link)> {
        mock_link(self)
    }
}

impl<P: Simplex> Linked for StoredCodedBlock<CodingB<P>, CodingSchemeOf, Sha256> {
    fn link(&self) -> Option<(Sha256Digest, Link)> {
        mock_link(&self.inner().0).filter(|(digest, _)| *digest == self.digest())
    }
}

/// A marshal's finalized-block store that records the link of every block the
/// actor stores.
pub(crate) struct LoggedBlocks<T> {
    inner: T,
    log: FinalizedLog,
}

impl<T> Blocks for LoggedBlocks<T>
where
    T: Blocks,
    T::Block: Linked,
{
    type Block = T::Block;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    fn prepare_read_by_digest(
        &self,
        digest: <Self::Block as Digestible>::Digest,
    ) -> Lookup<
        impl Future<Output = Result<Option<Self::Block>, <Self::Reader as BlockReader>::Error>>
        + Send
        + 'static,
    > {
        self.inner.prepare_read_by_digest(digest)
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.log.link(block);
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

/// Records a finalization a marshal stores when it verifies.
type Record<T> = Arc<
    dyn Fn(&Finalization<<T as Certificates>::Verifier, <T as Certificates>::Commitment>)
        + Send
        + Sync,
>;

/// A marshal's finalization store that records every finalization the actor
/// stores whose certificate verifies.
pub(crate) struct LoggedCertificates<T: Certificates> {
    inner: T,
    record: Record<T>,
    /// The read a planted test failure ends the actor on.
    #[cfg(test)]
    failed_read: Option<super::storage_io::seams::FailedRead>,
}

impl<T: Certificates> Certificates for LoggedCertificates<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        (self.record)(finalization);
        self.inner = self.inner.put(height, digest, finalization).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        #[cfg(test)]
        if let (Some(failed_read), Identifier::Index(index)) = (&self.failed_read, &id) {
            failed_read.check(*index);
        }
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        self.inner.ranges_from(from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_consensus::{
        simplex::types::{Finalize, Proposal},
        types::View,
    };
    use commonware_consensus_fuzz_core::simplex::SimplexCertificateMock;
    use commonware_cryptography::{Hasher as _, certificate::ConstantProvider};
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::non_empty;

    /// A finalization is recorded only when its certificate verifies under the
    /// run's scheme: one whose proposal was changed after signing is not.
    #[test]
    fn only_a_finalization_that_verifies_is_recorded() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = SimplexCertificateMock::setup(&mut context, b"finalized_log", 4);
            let provider = ConstantProvider::<_, Epoch>::new(schemes[0].clone());
            let block = Sha256::hash(&[b"block"]);
            let proposal =
                Proposal::new(Round::new(Epoch::zero(), View::new(3)), View::new(2), block);
            let finalizes: Vec<_> = schemes[..3]
                .iter()
                .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
                .collect();
            let finalization =
                Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential)
                    .unwrap();
            let mut changed = finalization.clone();
            changed.proposal.payload = Sha256::hash(&[b"other"]);
            let log = FinalizedLog::default();
            log.certify(&provider, &changed);
            assert!(log.certified().is_empty());
            log.certify(&provider, &finalization);
            assert_eq!(log.certified(), BTreeSet::from([(proposal.round, block)]));
        });
    }

    /// Nothing is above a height while every stored block is at most that high
    /// and every stored finalization finalizes a stored block at most that
    /// high; a finalization of a block no store holds is above every height.
    #[test]
    fn nothing_is_above_the_highest_stored_block() {
        deterministic::Runner::default().start(|mut context| async move {
            let (_, schemes) = SimplexCertificateMock::setup(&mut context, b"finalized_log", 4);
            let provider = ConstantProvider::<_, Epoch>::new(schemes[0].clone());
            let log = FinalizedLog::default();
            assert!(log.holds_nothing_above(Height::zero()));
            let block = Arc::new(MockBlock::<Sha256Digest, u64>::new::<Sha256>(
                7,
                Sha256::hash(&[b"parent"]),
                Height::new(2),
                9,
            ));
            log.link(&block);
            assert!(log.holds_nothing_above(Height::new(2)));
            assert!(!log.holds_nothing_above(Height::new(1)));
            let finalize = |payload| {
                let proposal = Proposal::new(
                    Round::new(Epoch::zero(), View::new(3)),
                    View::new(2),
                    payload,
                );
                let finalizes: Vec<_> = schemes[..3]
                    .iter()
                    .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
                    .collect();
                Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential)
                    .unwrap()
            };
            log.certify(&provider, &finalize(block.digest()));
            assert!(log.holds_nothing_above(Height::new(2)));
            log.certify(&provider, &finalize(Sha256::hash(&[b"unstored"])));
            assert!(!log.holds_nothing_above(Height::new(u64::MAX)));
        });
    }

    /// A block is linked under its digest only when its contents hash to the
    /// digest it carries.
    #[test]
    fn only_a_block_whose_contents_hash_to_its_digest_is_linked() {
        let parent = Sha256::hash(&[b"parent"]);
        let block = Arc::new(MockBlock::<Sha256Digest, u64>::new::<Sha256>(
            7,
            parent,
            Height::new(2),
            9,
        ));
        assert_eq!(
            block.link(),
            Some((block.digest(), (Height::new(2), parent)))
        );
        // The digest is encoded last: decoding a changed one keeps the rest.
        let mut bytes = block.encode().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let forged =
            Arc::new(MockBlock::<Sha256Digest, u64>::decode(bytes::Bytes::from(bytes)).unwrap());
        assert_eq!(forged.parent, parent);
        assert_eq!(forged.link(), None);
    }
}

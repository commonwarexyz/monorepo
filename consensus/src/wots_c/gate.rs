//! Resolve missing roots from the authenticated sender before a synchronous
//! verifier can classify a missing local dependency as a bad signature.

use super::{Certificate, Error, ForestId, Mailbox, Signature};
use commonware_cryptography::{
    PublicKey,
    certificate::{Attestation, Scheme},
};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_macros::select;
use commonware_p2p::{Message, Receiver};
use commonware_runtime::IoBuf;
use commonware_utils::{Participant, futures::Pool};
use futures::{StreamExt as _, TryStreamExt as _, stream};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroUsize,
};

/// The distinct authenticated roots needed to verify one object.
#[derive(Default, Debug, Clone)]
pub struct References(BTreeSet<(Participant, ForestId)>);

impl References {
    /// Include one signer in a transcript.
    pub fn insert(&mut self, signer: Participant, id: ForestId) {
        self.0.insert((signer, id));
    }

    /// Include a single signature.
    pub fn attestation<E: EpochConfig, V: Variant, S: Scheme<Signature = Signature<E, V>>>(
        &mut self,
        a: &Attestation<S>,
    ) -> Result<(), Error> {
        let signature = a.signature.get().ok_or(Error::Invalid)?;
        self.insert(a.signer, signature.forest);
        Ok(())
    }

    /// Include the complete signer bitmap and list, possibly spanning generations.
    pub fn certificate<E: EpochConfig, V: Variant>(
        &mut self,
        c: &Certificate<E, V>,
    ) -> Result<(), Error> {
        if c.signers.count() != c.signatures.len() {
            return Err(Error::Invalid);
        }
        for (owner, vote) in c.signers.iter().zip(&c.signatures) {
            self.insert(owner, vote.forest);
        }
        Ok(())
    }

    /// Stable order for archival export.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Participant, ForestId)> + '_ {
        self.0.iter().copied()
    }
}

/// A matched resolver response may need evidence from the same supplier.
/// Pass to `commonware_resolver::p2p::Engine::with_preflight`.
pub type Preflight<P, K> = Box<
    dyn Fn(&P, &K, &bytes::Bytes) -> Option<futures::future::BoxFuture<'static, bool>>
        + Send
        + Sync,
>;

/// Resolves both halves of a proof spanning two refreshed committees.
pub fn both<P: PublicKey, K: 'static>(
    left: Preflight<P, K>,
    right: Preflight<P, K>,
) -> Preflight<P, K> {
    Box::new(
        move |peer, key, bytes| match (left(peer, key, bytes), right(peer, key, bytes)) {
            (Some(a), Some(b)) => Some(Box::pin(async move { a.await && b.await })),
            (a, b) => a.or(b),
        },
    )
}

type Inspect = Box<dyn Fn(IoBuf) -> Result<References, Error> + Send + Sync>;

/// A bounded input stage. Unresolved jobs survive cancellation of `recv`.
/// A cold frame cannot block unrelated warm traffic. A dropped pull leaves
/// the normal protocol retry in charge of retransmission.
pub struct Gate<R: Receiver, E: EpochConfig, V: Variant = super::DefaultVariant>
where
    R::Name: PublicKey,
{
    inner: R,
    mailbox: Mailbox<R::Name, E, V>,
    inspect: Inspect,
    pending: Pool<'static, (Message<R::Name>, bool)>,
    by_peer: BTreeMap<R::Name, usize>,
}

impl<R: Receiver, E: EpochConfig, V: Variant> fmt::Debug for Gate<R, E, V>
where
    R::Name: PublicKey,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate")
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Mailbox<P, E, V> {
    /// Attaches a typed dependency collector to a network plane. The collector
    /// must apply the plane's normal byte limits before decoding.
    pub fn gate<R: Receiver<Name = P>>(
        &self,
        inner: R,
        inspect: impl Fn(IoBuf) -> Result<References, Error> + Send + Sync + 'static,
    ) -> Gate<R, E, V> {
        Gate {
            inner,
            mailbox: self.clone(),
            inspect: Box::new(inspect),
            pending: Pool::default(),
            by_peer: BTreeMap::new(),
        }
    }

    /// Prepares a response already matched to its request by the resolver.
    /// The consumer retains responsibility for malformed proofs.
    pub(crate) fn preflight(
        &self,
        source: &P,
        refs: References,
    ) -> Option<futures::future::BoxFuture<'static, bool>> {
        if refs
            .iter()
            .all(|(issuer, id)| self.catalog.contains(issuer, id))
        {
            return None;
        }
        let mailbox = self.clone();
        let peer = source.clone();
        Some(Box::pin(async move {
            mailbox.resolve(&peer, &refs).await.is_ok()
        }))
    }

    /// Resolves a complete dependency set. Already-local material requires no messages.
    pub async fn resolve(&self, source: &P, refs: &References) -> Result<(), Error> {
        stream::iter(refs.iter())
            .filter(|&(issuer, id)| std::future::ready(!self.catalog.contains(issuer, id)))
            .map(|(issuer, id)| self.ensure(source.clone(), issuer, id))
            .buffer_unordered(self.parallelism)
            .try_for_each(|()| std::future::ready(Ok(())))
            .await
    }
}

impl<R: Receiver, E: EpochConfig, V: Variant> Receiver for Gate<R, E, V>
where
    R::Name: PublicKey,
{
    type Name = R::Name;
    type Error = R::Error;

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        loop {
            let input = if self.pending.is_empty() {
                self.inner.recv().await?
            } else {
                select! {
                    (message, ready) = self.pending.next_completed() => {
                        let count = self.by_peer.get_mut(&message.0).expect("pending peer");
                        *count -= 1;
                        if *count == 0 {
                            self.by_peer.remove(&message.0);
                        }
                        if ready {
                            return Ok(message);
                        }
                        continue;
                    },
                    received = self.inner.recv() => received?,
                }
            };
            let Ok(mut refs) = (self.inspect)(input.1.clone()) else {
                // The protocol decoder owns attribution for malformed objects.
                return Ok(input);
            };
            refs.0
                .retain(|&(issuer, id)| !self.mailbox.catalog.contains(issuer, id));
            if refs.0.is_empty() {
                return Ok(input);
            }
            let bound = self.inner.capacity().get();
            // Keep one slot per authenticated member beyond the shared
            // backlog. A withholding source cannot occupy another's slot.
            if self.pending.len() >= bound
                && (self.by_peer.contains_key(&input.0)
                    || self.mailbox.catalog.members.position(&input.0).is_none())
            {
                continue;
            }
            let count = self.by_peer.entry(input.0.clone()).or_default();
            if *count >= bound.div_ceil(2) {
                continue;
            }
            *count += 1;
            let mailbox = self.mailbox.clone();
            self.pending.push(async move {
                let ready = mailbox.resolve(&input.0, &refs).await.is_ok();
                (input, ready)
            });
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

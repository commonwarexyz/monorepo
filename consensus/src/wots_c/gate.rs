//! Input staging and resolver preflight for missing forest manifests.
//!
//! Synchronous signature verification treats a missing manifest the same as an
//! invalid signature. [`Gate`] wraps a P2P [`Receiver`] to inspect incoming
//! frames, pass warm or malformed frames straight through, and park cold frames
//! while requesting their missing manifests from the authenticated sender.
//! [`Preflight`] provides the same repair boundary for matched resolver replies.

use super::{
    Certificate, Error, ForestId, Mailbox, Preflight, RepairCheck, RepairStatus, Signature,
};
use commonware_cryptography::{
    PublicKey,
    certificate::{Attestation, Attester},
};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_macros::select;
use commonware_p2p::{Message, Receiver};
use commonware_runtime::IoBuf;
use commonware_utils::{Participant, futures::Pool};
use futures::{StreamExt as _, TryStreamExt as _, stream};
use std::{collections::BTreeMap, fmt, num::NonZeroUsize};

/// Forests needed to verify an object, each with the participant that signed under it.
#[derive(Default, Debug, Clone)]
pub struct References(BTreeMap<ForestId, Participant>);

impl References {
    /// Records a dependency on `id` signed by `signer`.
    ///
    /// Returns [`Error::Invalid`] if another signer already depends on `id`. A
    /// forest has one issuer, so no manifest can make the object valid.
    pub fn insert(&mut self, signer: Participant, id: ForestId) -> Result<(), Error> {
        if *self.0.entry(id).or_insert(signer) != signer {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Records the forest referenced by a single [`Attestation`].
    ///
    /// Returns [`Error::Invalid`] if the attestation's signature is malformed or
    /// another signer already depends on its forest.
    pub fn attestation<E: EpochConfig, V: Variant, S: Attester<Signature = Signature<E, V>>>(
        &mut self,
        attestation: &Attestation<S>,
    ) -> Result<(), Error> {
        let signature = attestation.signature.get().ok_or(Error::Invalid)?;
        self.insert(attestation.signer, signature.forest)
    }

    /// Records every signer's forest from a [`Certificate`], possibly spanning generations.
    ///
    /// Returns [`Error::Invalid`] if `certificate.signers.count()` does not
    /// match `certificate.signatures.len()` or two signers name one forest.
    pub fn certificate<E: EpochConfig, V: Variant>(
        &mut self,
        certificate: &Certificate<E, V>,
    ) -> Result<(), Error> {
        if certificate.signers.count() != certificate.signatures.len() {
            return Err(Error::Invalid);
        }
        for (owner, vote) in certificate.signers.iter().zip(&certificate.signatures) {
            self.insert(owner, vote.forest)?;
        }
        Ok(())
    }

    /// Iterates over all recorded `(Participant, ForestId)` pairs in [`ForestId`] order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Participant, ForestId)> + '_ {
        self.0.iter().map(|(&id, &signer)| (signer, id))
    }
}

/// Combines two [`Preflight`] callbacks so both halves of a cross-epoch proof repair.
///
/// The consumer judges the pair as one proof. A proven mismatch on either
/// side takes precedence over missing material on the other.
pub fn both<P: PublicKey, K: 'static>(
    left: Preflight<P, K>,
    right: Preflight<P, K>,
) -> Preflight<P, K> {
    Box::new(
        move |peer, key, bytes| match (left(peer, key, bytes), right(peer, key, bytes)) {
            (Some(RepairCheck::Invalid), _) | (_, Some(RepairCheck::Invalid)) => {
                Some(RepairCheck::Invalid)
            }
            (Some(RepairCheck::Pending(mut a)), Some(RepairCheck::Pending(mut b))) => {
                Some(RepairCheck::Pending(Box::pin(async move {
                    let (first, remaining) = select! {
                        status = &mut a => (status, b),
                        status = &mut b => (status, a),
                    };
                    match first {
                        RepairStatus::Invalid => RepairStatus::Invalid,
                        RepairStatus::Ready => remaining.await,
                        RepairStatus::Unavailable => match remaining.await {
                            RepairStatus::Invalid => RepairStatus::Invalid,
                            _ => RepairStatus::Unavailable,
                        },
                    }
                })))
            }
            (a, b) => a.or(b),
        },
    )
}

// Each entry is verified independently. A proposal may include its parent.
type Inspect<P> = Box<dyn Fn(&P, IoBuf) -> Result<[References; 2], Error> + Send + Sync>;

/// Bounded [`Receiver`] wrapper that repairs missing manifests before delivery.
///
/// Warm frames (whose referenced forests are already local) and frames that
/// fail dependency inspection pass through immediately so the protocol retains
/// responsibility for malformed-message attribution. Cold frames are parked in
/// a bounded pool without blocking unrelated warm traffic. If repair fails or
/// the backlog is full, the cold frame is dropped and normal protocol retries
/// handle retransmission.
///
/// [`Receiver::recv`] is cancellation-safe: dropping a pending `recv` future
/// leaves in-flight repair jobs running inside the gate.
pub struct Gate<R: Receiver, E: EpochConfig, V: Variant = super::DefaultVariant>
where
    R::Name: PublicKey,
{
    inner: R,
    mailbox: Mailbox<R::Name, E, V>,
    inspect: Inspect<R::Name>,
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

impl<R: Receiver, E: EpochConfig, V: Variant> Gate<R, E, V>
where
    R::Name: PublicKey,
{
    /// Admits one cold frame from `source` within the gate's shared and per-peer bounds.
    ///
    /// Keeps one reserved slot per authenticated committee member even when the
    /// shared backlog is saturated, and caps any single peer at half the
    /// channel capacity so one withholding peer cannot crowd out others.
    fn try_admit(&mut self, source: &R::Name) -> bool {
        let bound = self.inner.capacity().get();
        let current = self.by_peer.get(source).copied().unwrap_or(0);
        if self.pending.len() >= bound
            && (current > 0 || self.mailbox.catalog.members.position(source).is_none())
        {
            return false;
        }
        if current >= bound.div_ceil(2) {
            return false;
        }
        *self.by_peer.entry(source.clone()).or_default() += 1;
        true
    }

    fn release(&mut self, source: &R::Name) {
        let count = self.by_peer.get_mut(source).expect("pending peer");
        *count -= 1;
        if *count == 0 {
            self.by_peer.remove(source);
        }
    }
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Mailbox<P, E, V> {
    /// Wraps `inner` in a [`Gate`] using `inspect` to extract [`References`].
    ///
    /// `inspect` receives the authenticated sender and must enforce the
    /// channel's byte and codec limits before decoding. Returning `Err` passes
    /// the frame through so the protocol can attribute malformed messages.
    pub fn gate<R: Receiver<Name = P>>(
        &self,
        inner: R,
        inspect: impl Fn(&P, IoBuf) -> Result<References, Error> + Send + Sync + 'static,
    ) -> Gate<R, E, V> {
        self.gate_grouped(inner, move |sender, bytes| {
            Ok([inspect(sender, bytes)?, References::default()])
        })
    }

    /// Gate a frame with up to two independently judged artifacts. A bad
    /// reference in one must never bypass repair of its sibling.
    pub(crate) fn gate_grouped<R: Receiver<Name = P>>(
        &self,
        inner: R,
        inspect: impl Fn(&P, IoBuf) -> Result<[References; 2], Error> + Send + Sync + 'static,
    ) -> Gate<R, E, V> {
        Gate {
            inner,
            mailbox: self.clone(),
            inspect: Box::new(inspect),
            pending: Pool::default(),
            by_peer: BTreeMap::new(),
        }
    }

    /// Builds a resolver preflight future for a matched response from `source`.
    ///
    /// A resolver response has a single verdict. A known owner mismatch
    /// suffices to reject the whole proof, even if other roots are missing.
    pub(crate) fn preflight(&self, source: &P, mut refs: References) -> Option<RepairCheck> {
        match self.classify(&mut refs) {
            RepairStatus::Ready => None,
            RepairStatus::Invalid => Some(RepairCheck::Invalid),
            RepairStatus::Unavailable => {
                let mailbox = self.clone();
                let peer = source.clone();
                Some(RepairCheck::Pending(Box::pin(async move {
                    mailbox.repair(&peer, refs).await
                })))
            }
        }
    }

    async fn repair(&self, source: &P, mut refs: References) -> RepairStatus {
        if self.resolve(source, &refs).await.is_ok() {
            return RepairStatus::Ready;
        }
        // Another fetch may have established ownership while we waited.
        self.classify(&mut refs)
    }

    /// Classify one independently verified object and retain only cold references.
    fn classify(&self, refs: &mut References) -> RepairStatus {
        let mut invalid = false;
        refs.0
            .retain(|&id, &mut issuer| match self.catalog.check_reference(issuer, id) {
                Ok(()) => false,
                Err(Error::Invalid) => {
                    invalid = true;
                    false
                }
                Err(_) => true,
            });
        if invalid {
            RepairStatus::Invalid
        } else if refs.0.is_empty() {
            RepairStatus::Ready
        } else {
            RepairStatus::Unavailable
        }
    }

    /// Resolves every missing manifest in `refs` from `source` with bounded parallelism.
    ///
    /// Already-local entries require no network messages. Stops and returns the
    /// first error if any required manifest cannot be obtained.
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
                        self.release(&message.0);
                        if ready {
                            return Ok(message);
                        }
                        continue;
                    },
                    received = self.inner.recv() => received?,
                }
            };
            let Ok(groups) = (self.inspect)(&input.0, input.1.clone()) else {
                // The protocol decoder owns attribution for malformed objects.
                return Ok(input);
            };
            let repairs = groups.map(|mut refs| {
                (self.mailbox.classify(&mut refs) == RepairStatus::Unavailable).then_some(refs)
            });
            if repairs.iter().all(Option::is_none) {
                return Ok(input);
            }
            if !self.try_admit(&input.0) {
                continue;
            }
            let mailbox = self.mailbox.clone();
            self.pending.push(async move {
                for refs in repairs.into_iter().flatten() {
                    if mailbox.repair(&input.0, refs).await == RepairStatus::Unavailable {
                        return (input, false);
                    }
                }
                (input, true)
            });
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

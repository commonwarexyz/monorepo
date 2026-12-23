//! Input staging and resolver preflight for missing forest manifests.
//!
//! Synchronous signature verification treats a missing manifest the same as an
//! invalid signature. [`Gate`] wraps a P2P [`Receiver`] to inspect incoming
//! frames, pass warm or malformed frames straight through, and park cold frames
//! while requesting their missing manifests from the authenticated sender.
//! [`super::Preflight`] provides the same repair boundary for matched resolver replies.

use super::{Catalog, Certificate, Error, ForestId, Mailbox, RepairCheck, RepairStatus, Signature};
use commonware_cryptography::{
    PublicKey,
    certificate::{Attestation, Attester},
};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_macros::select;
use commonware_p2p::{Message, Receiver};
use commonware_runtime::IoBuf;
use commonware_utils::{
    Array, Faults, Participant,
    futures::Pool,
    ordered::{Quorum, Set},
};
use futures::{
    StreamExt as _, TryStreamExt as _,
    future::{self, BoxFuture},
    stream,
};
use std::{collections::BTreeMap, fmt, future::pending, num::NonZeroUsize};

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
    /// Returns [`Error::Invalid`] if the numbers of signers and signatures differ,
    /// a signature is malformed or two signers name one forest.
    pub fn certificate<E: EpochConfig, V: Variant>(
        &mut self,
        certificate: &Certificate<E, V>,
    ) -> Result<(), Error> {
        if certificate.signers().count() != certificate.signatures().len() {
            return Err(Error::Invalid);
        }
        for (owner, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            self.insert(owner, signature.get().ok_or(Error::Invalid)?.forest)?;
        }
        Ok(())
    }

    /// Records every signer's forest from a [`Certificate`] after checking
    /// committee bitmap width, signature count and quorum threshold.
    pub(crate) fn valid_certificate<F: Faults, P: Array, E: EpochConfig, V: Variant>(
        &mut self,
        participants: &Set<P>,
        certificate: &Certificate<E, V>,
    ) -> Result<(), Error> {
        if !valid_certificate_shape::<F, P, E, V>(participants, certificate) {
            return Err(Error::Invalid);
        }
        self.certificate(certificate)
    }

    /// Iterates over all recorded `(Participant, ForestId)` pairs in [`ForestId`] order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Participant, ForestId)> + '_ {
        self.0.iter().map(|(&id, &signer)| (signer, id))
    }
}

/// Returns whether `certificate` has exact committee bitmap width, matching
/// signature count and at least a quorum of signers under `F`.
pub(crate) fn valid_certificate_shape<F: Faults, P: Array, E: EpochConfig, V: Variant>(
    participants: &Set<P>,
    certificate: &Certificate<E, V>,
) -> bool {
    certificate.signers().len() == participants.len()
        && certificate.signers().count() == certificate.signatures().len()
        && certificate.signatures().len() >= participants.quorum::<F>() as usize
}

/// Combines the repairs of two halves that the consumer judges as one proof.
///
/// A proven mismatch in either half takes precedence over missing material in the other.
pub(crate) fn join(left: Option<RepairCheck>, right: Option<RepairCheck>) -> Option<RepairCheck> {
    match (left, right) {
        (Some(RepairCheck::Invalid), _) | (_, Some(RepairCheck::Invalid)) => {
            Some(RepairCheck::Invalid)
        }
        (Some(RepairCheck::Pending(left)), Some(RepairCheck::Pending(right))) => {
            Some(RepairCheck::Pending(Box::pin(async move {
                match future::join(left, right).await {
                    (RepairStatus::Invalid, _) | (_, RepairStatus::Invalid) => {
                        RepairStatus::Invalid
                    }
                    (RepairStatus::Ready, RepairStatus::Ready) => RepairStatus::Ready,
                    _ => RepairStatus::Unavailable,
                }
            })))
        }
        (left, right) => left.or(right),
    }
}

type Inspect<P> = Box<dyn Fn(&P, IoBuf) -> Result<References, Error> + Send + Sync>;

/// A pending repair of the manifests one message needs.
pub(crate) type Pending = BoxFuture<'static, RepairStatus>;

/// Bounded pool of messages waiting for manifests from their senders.
///
/// Keeps one reserved slot per committee member even when the shared backlog
/// is saturated, and caps any single peer at half the shared bound so one
/// withholding peer cannot crowd out others.
pub(crate) struct Parked<P, T> {
    pending: Pool<'static, (P, Option<T>)>,
    by_peer: BTreeMap<P, usize>,
    bound: usize,
}

impl<P: Array, T: Send + 'static> Parked<P, T> {
    pub(crate) fn new(bound: NonZeroUsize) -> Self {
        Self {
            pending: Pool::default(),
            by_peer: BTreeMap::new(),
            bound: bound.get(),
        }
    }

    /// Holds `message` until `repair` finishes, or drops it if `source` has no slot left.
    pub(crate) fn park(&mut self, source: P, member: bool, message: T, repair: Pending) {
        let current = self.by_peer.get(&source).copied().unwrap_or(0);
        if self.pending.len() >= self.bound && (current > 0 || !member) {
            return;
        }
        if current >= self.bound.div_ceil(2) {
            return;
        }
        self.by_peer.insert(source.clone(), current + 1);
        self.pending.push(async move {
            let status = repair.await;
            (
                source,
                (status != RepairStatus::Unavailable).then_some(message),
            )
        });
    }

    /// Returns the next message whose repair finished, dropping those that stay unavailable.
    ///
    /// Never resolves while the pool is empty. Cancellation loses no message.
    pub(crate) async fn next(&mut self) -> T {
        // Polling an empty pool would still wake the task once.
        while !self.pending.is_empty() {
            let (source, message) = self.pending.next_completed().await;
            let count = self.by_peer.get_mut(&source).expect("pending peer");
            *count -= 1;
            if *count == 0 {
                self.by_peer.remove(&source);
            }
            if let Some(message) = message {
                return message;
            }
        }
        pending().await
    }
}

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
    parked: Parked<R::Name, Message<R::Name>>,
}

impl<R: Receiver, E: EpochConfig, V: Variant> fmt::Debug for Gate<R, E, V>
where
    R::Name: PublicKey,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate")
            .field("parked", &self.parked.pending.len())
            .finish_non_exhaustive()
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
        Gate {
            parked: Parked::new(inner.capacity()),
            inner,
            mailbox: self.clone(),
            inspect: Box::new(inspect),
        }
    }

    /// Builds the repair of one object received from `source`.
    ///
    /// The object has a single verdict. A known owner mismatch
    /// suffices to reject the whole proof, even if other roots are missing.
    pub(crate) fn preflight(&self, source: &P, mut refs: References) -> Option<RepairCheck> {
        match self.catalog.classify(&mut refs) {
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
        self.catalog.classify(&mut refs)
    }

    /// Resolves every missing manifest in `refs` from `source` with bounded parallelism.
    ///
    /// Already-local entries require no network messages. Stops and returns the
    /// first error if any required manifest cannot be obtained.
    pub async fn resolve(&self, source: &P, refs: &References) -> Result<(), Error> {
        stream::iter(refs.iter())
            .map(|(issuer, id)| self.ensure(source.clone(), issuer, id))
            .buffer_unordered(self.parallelism)
            .try_for_each(|()| std::future::ready(Ok(())))
            .await
    }
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Catalog<P, E, V> {
    /// Classify one independently verified object and retain only cold references.
    pub(crate) fn classify(&self, refs: &mut References) -> RepairStatus {
        let mut invalid = false;
        refs.0
            .retain(|&id, &mut issuer| match self.check_reference(issuer, id) {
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
}

impl<R: Receiver, E: EpochConfig, V: Variant> Receiver for Gate<R, E, V>
where
    R::Name: PublicKey,
{
    type Name = R::Name;
    type Error = R::Error;

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        loop {
            let input = select! {
                message = self.parked.next() => return Ok(message),
                received = self.inner.recv() => received?,
            };
            let Ok(refs) = (self.inspect)(&input.0, input.1.clone()) else {
                // The protocol decoder owns attribution for malformed objects.
                return Ok(input);
            };
            let Some(RepairCheck::Pending(repair)) = self.mailbox.preflight(&input.0, refs) else {
                return Ok(input);
            };
            let source = input.0.clone();
            let member = self.mailbox.catalog.members.position(&source).is_some();
            self.parked.park(source, member, input, repair);
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

//! Native proof verification for a Marshal that outlives any one committee.
//!
//! The leading signed epoch of each encoding selects its decoder. The same
//! route handles original peer bytes and records reopened after a restart. A
//! live engine can keep using its concrete scheme and typed reporter.

use super::{Mailbox, handoff::Handoff, service::ordering_commitment};
use crate::{
    Epochable,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, CandidateVerifier, Error, Selected},
        scheme::{Generic, Scheme},
        types::{
            Artifact, Body, CertificateId, ChainId, Lqc, SignedTransactionBlock,
            TransactionBlockHeader, genesis_history,
        },
    },
    types::{Epoch, Round},
};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt, Encode, ReadExt};
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use commonware_storage::Context;
use futures::future::BoxFuture;
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc};

/// A verified native L-QC that can cross a scheme boundary without re-encoding.
#[derive(Debug, Clone)]
pub struct Proof<D: Digest> {
    id: CertificateId<D>,
    round: Round,
    bytes: Bytes,
}

impl<D: Digest> Proof<D> {
    /// Original certificate bytes.
    pub const fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// Canonical identifier under the native protocol.
    pub const fn id(&self) -> CertificateId<D> {
        self.id
    }

    /// Signed epoch and view.
    pub const fn round(&self) -> Round {
        self.round
    }
}

/// The protocol and committee of one registered epoch, under its own signature suite.
struct Native<S: Scheme, D: Digest> {
    protocol: Protocol<D>,
    scheme: Generic<S>,
}

// The live stores retain native types. Only the cold, cross-epoch interface
// erases the signature suite and copies the original certificate encoding.
trait Source<D: Digest>: Send + Sync {
    fn certificate(
        &self,
        id: CertificateId<D>,
        fetch: bool,
    ) -> BoxFuture<'_, Result<Option<Bytes>, super::Error>>;
}

impl<H: Hasher, S: Scheme, B: Body<H>> Source<H::Digest> for Mailbox<H, S, B> {
    fn certificate(
        &self,
        id: CertificateId<H::Digest>,
        fetch: bool,
    ) -> BoxFuture<'_, Result<Option<Bytes>, super::Error>> {
        Box::pin(async move {
            if fetch {
                Ok(Some(self.fetch_certificate(id).await?.encode()))
            } else {
                Ok(self.get_certificate(id).await?.map(|proof| proof.encode()))
            }
        })
    }
}

/// Archive operations dispatch once per historical read. Keep all cryptographic
/// operations, including nested evidence verification, on the native type.
trait Reader<H: Hasher, T>: Send + Sync {
    fn protocol(&self) -> &Protocol<H::Digest>;
    fn producer_identity(&self, chain: ChainId) -> Option<Bytes>;
    fn rebind(&mut self, active: Protocol<H::Digest>);
    fn read(
        &self,
        bytes: Bytes,
        rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error>;
    fn close(
        &self,
        bytes: Bytes,
        rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<CandidateVerifier<H>, Error>;
    fn select(
        &self,
        bytes: Bytes,
        rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<Selected<H::Digest>, Error>;
    fn producer(
        &self,
        bytes: Bytes,
        rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error>;
}

impl<S: Scheme, D: Digest> Native<S, D> {
    fn decode(&self, bytes: Bytes) -> Result<Lqc<S, D>, Error> {
        let config = self.protocol.codec_config();
        let bound = config.max_artifact_bytes::<S, D>().ok_or(Error::Overflow)?;
        if bytes.len() > bound.get() {
            return Err(Error::Proof);
        }
        Lqc::decode_cfg(bytes, &config).map_err(|_| Error::Proof)
    }
}

impl<H: Hasher, T: Strategy, S: Scheme> Reader<H, T> for Native<S, H::Digest> {
    fn protocol(&self) -> &Protocol<H::Digest> {
        &self.protocol
    }

    fn producer_identity(&self, chain: ChainId) -> Option<Bytes> {
        let participant = self.protocol.producer(chain)?;
        let identity = self.scheme.participants().get(usize::from(participant))?;
        Some(Bytes::copy_from_slice(identity.as_ref()))
    }

    fn rebind(&mut self, active: Protocol<H::Digest>) {
        debug_assert_eq!(self.scheme.parameters(), active.parameters());
        self.protocol = active;
    }

    fn read(
        &self,
        bytes: Bytes,
        mut rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error> {
        let proof = self.decode(bytes.clone())?;
        let unverified = Error::unverified::<H, S>(&self.scheme, || Artifact::Lqc(proof.clone()));
        let id = self
            .scheme
            .verify_standalone_lqc::<H>(&mut rng, &proof, strategy)
            .ok_or(unverified)?;
        if proof.leader().predecessor() != self.protocol.predecessor() {
            return Err(Error::Conflict);
        }
        Ok(Proof {
            id,
            round: proof.leader().round(),
            bytes,
        })
    }

    fn close(
        &self,
        bytes: Bytes,
        mut rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<CandidateVerifier<H>, Error> {
        Candidate::verify::<H, S>(
            &self.protocol,
            &self.scheme,
            &self.decode(bytes)?,
            &mut rng,
            strategy,
        )
    }

    fn select(
        &self,
        bytes: Bytes,
        mut rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<Selected<H::Digest>, Error> {
        Selected::verify::<H, S>(
            &self.protocol,
            &self.scheme,
            &self.decode(bytes)?,
            &mut rng,
            strategy,
        )
    }

    fn producer(
        &self,
        bytes: Bytes,
        mut rng: &mut dyn CryptoRng,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error> {
        let block =
            SignedTransactionBlock::<S, H::Digest>::decode(bytes).map_err(|_| Error::Proof)?;
        if block.header().context().origin().is_some()
            || self.protocol.payment_chain(block.header().chain())
            || self.protocol.producer(block.header().chain()) != Some(block.attestation().signer)
        {
            return Err(Error::Proof);
        }
        let unverified =
            Error::unverified::<H, S>(&self.scheme, || Artifact::TransactionBlock(block.clone()));
        if !self
            .scheme
            .verify_transaction_block(&mut rng, &block, strategy)
        {
            return Err(unverified);
        }
        Ok(block.header().clone())
    }
}

struct Route<H: Hasher, T> {
    reader: Box<dyn Reader<H, T>>,
    source: Option<Box<dyn Source<H::Digest>>>,
}

/// A write-once epoch index for historical proofs. Rebuild it from authenticated
/// committee descriptors before reopening a stream. Any number of epochs may
/// share one suite, each with its own keys and limits.
pub struct Epochs<H: Hasher, T = commonware_parallel::Sequential> {
    routes: BTreeMap<Epoch, Route<H, T>>,
}

impl<H: Hasher, T: Strategy> Default for Epochs<H, T> {
    fn default() -> Self {
        Self {
            routes: BTreeMap::new(),
        }
    }
}

impl<H: Hasher, T: Strategy> Epochs<H, T> {
    /// Register a trusted verifier. Fails if the scheme does not match the
    /// protocol's committee or the epoch is already registered, even under
    /// the same suite.
    pub fn register<S: Scheme>(
        &mut self,
        protocol: Protocol<H::Digest>,
        scheme: Generic<S>,
    ) -> Result<(), Error> {
        if !protocol.matches_committee(&scheme) {
            return Err(Error::Configuration);
        }
        let std::collections::btree_map::Entry::Vacant(entry) = self.routes.entry(protocol.epoch())
        else {
            return Err(Error::Configuration);
        };
        entry.insert(Route {
            reader: Box::new(Native { protocol, scheme }),
            source: None,
        });
        Ok(())
    }

    /// Evict a historical epoch verifier and its attached Marshal source, if registered.
    ///
    /// Returns `true` if an entry was removed. Later operations requiring this epoch return
    /// retryable [`Error::Missing`] until the application re-registers its verified committee
    /// descriptor.
    pub fn retire(&mut self, epoch: Epoch) -> bool {
        self.routes.remove(&epoch).is_some()
    }

    fn reader(&self, epoch: Epoch) -> Result<&dyn Reader<H, T>, Error> {
        self.routes
            .get(&epoch)
            .map(|route| route.reader.as_ref())
            .ok_or(Error::Missing)
    }

    /// Acquire additional boundary data for a registered opening epoch.
    /// Reopen the same signing journal with the returned protocol. Keys,
    /// suite, and slot assignment remain those registered for this epoch.
    pub fn acquire(
        &mut self,
        epoch: Epoch,
        candidates: &[Arc<Candidate<H::Digest>>],
        holds: impl FnMut(&Candidate<H::Digest>) -> bool,
    ) -> Result<Protocol<H::Digest>, Error> {
        let reader = &mut self.routes.get_mut(&epoch).ok_or(Error::Missing)?.reader;
        let opening = reader.protocol().clone().acquire(candidates, holds)?;
        reader.rebind(opening.clone());
        Ok(opening)
    }

    /// Apply an acknowledged boundary to an opening verifier. Its committee
    /// and signature suite stay bound to the original registry entry.
    pub fn activate<E: Context>(
        &mut self,
        epoch: Epoch,
        handoff: &Handoff<E, H::Digest>,
    ) -> Result<Protocol<H::Digest>, Error> {
        let reader = &mut self.routes.get_mut(&epoch).ok_or(Error::Missing)?.reader;
        let active = handoff.activate(reader.protocol().clone())?;
        reader.rebind(active.clone());
        Ok(active)
    }

    /// Connect a live or reopened Marshal segment. Its durable ordering
    /// commitment must match the registered epoch. Reconnecting replaces the
    /// transport handle without changing the verification keys.
    pub fn connect<S: Scheme, B: Body<H>>(
        &mut self,
        epoch: Epoch,
        mailbox: Mailbox<H, S, B>,
    ) -> Result<(), Error> {
        let route = self.routes.get_mut(&epoch).ok_or(Error::Missing)?;
        let protocol = route.reader.protocol();
        if protocol.opening()
            || ordering_commitment::<H>(protocol, genesis_history::<H>(protocol.genesis()))
                != mailbox.ordering
        {
            return Err(Error::Configuration);
        }
        route.source = Some(Box::new(mailbox));
        Ok(())
    }

    fn source(&self, epoch: Epoch) -> Result<&dyn Source<H::Digest>, super::Error> {
        self.routes
            .get(&epoch)
            .and_then(|route| route.source.as_deref())
            .ok_or(super::Error::Rejected("no Marshal segment for epoch"))
    }

    /// Read a local certificate under its original encoding. The segment
    /// supplies the same authenticated bytes as its typed mailbox.
    pub async fn get_certificate(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
    ) -> Result<Option<Bytes>, super::Error> {
        self.source(epoch)?.certificate(id, false).await
    }

    /// Ask the owning segment to retrieve a missing certificate from its
    /// peers, using that epoch's decoder, limits and verification policy.
    pub async fn fetch_certificate(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
    ) -> Result<Bytes, super::Error> {
        self.source(epoch)?
            .certificate(id, true)
            .await?
            .ok_or(super::Error::Closed)
    }

    /// Authenticate a peer response or archived L-QC against an exact request.
    pub fn verify(
        &self,
        epoch: Epoch,
        id: CertificateId<H::Digest>,
        bytes: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        if round.epoch() != epoch {
            return Err(Error::Proof);
        }
        let proof = self.reader(epoch)?.read(bytes, rng, strategy)?;
        if proof.id != id {
            return Err(Error::Proof);
        }
        Ok(proof)
    }

    /// Begin reconstructing a closing candidate from the original record.
    ///
    /// Supply any missing certified ancestors via the returned [`CandidateVerifier`]
    /// before calling [`CandidateVerifier::finish`].
    pub fn close(
        &self,
        bytes: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<CandidateVerifier<H>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(round.epoch())?.close(bytes, rng, strategy)
    }

    /// Resolve selection through the successor's native verifier and held candidate set.
    pub fn select(
        &self,
        bytes: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<Selected<H::Digest>, Error> {
        let round = Round::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(round.epoch())?.select(bytes, rng, strategy)
    }

    /// Authenticate the exact L-QC referenced by a signed payment header.
    /// The application executes the returned proof's prefix and checks the
    /// full payment path above it before accepting the transaction.
    pub fn payment_reference(
        &self,
        header: &TransactionBlockHeader<H::Digest>,
        bytes: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<Proof<H::Digest>, Error> {
        let protocol = self.reader(header.epoch())?.protocol();
        let reference = header.context().reference().ok_or(Error::Proof)?;
        let cut = protocol
            .genesis()
            .tip(header.chain())
            .ok_or(Error::Configuration)?;
        if protocol.opening()
            || !protocol.payment_chain(header.chain())
            || header.height() <= cut.height()
            || (header.parent_ref().height() == cut.height() && header.parent_ref() != *cut)
        {
            return Err(Error::Proof);
        }
        self.verify(header.epoch(), reference, bytes, rng, strategy)
    }

    /// Authenticate a carried block against its original producer. The producer must have held
    /// the chain without interruption (`since <= origin_epoch < active`). The original block
    /// must verify under the origin epoch's verifier, match the carried header, and come from a
    /// producer with the same stable identity.
    ///
    /// Returns retryable [`Error::Missing`] if either the active epoch or `origin_epoch`
    /// is not currently registered (for example after [`Self::retire`]), or
    /// the origin's public signature evidence still needs to be installed.
    pub fn verify_carried(
        &self,
        header: &TransactionBlockHeader<H::Digest>,
        original: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<(), Error> {
        let active = self.reader(header.epoch())?;
        let protocol = active.protocol();
        let (origin_epoch, origin_chain) = header.context().origin().ok_or(Error::Proof)?;
        if protocol.opening() || protocol.payment_chain(header.chain()) {
            return Err(Error::Proof);
        }
        let since = protocol
            .producer_since(header.chain())
            .ok_or(Error::Proof)?;
        if origin_epoch < since || origin_epoch >= header.epoch() {
            return Err(Error::Proof);
        }
        let source = self.reader(origin_epoch)?;
        let active_producer = active
            .producer_identity(header.chain())
            .ok_or(Error::Proof)?;
        let origin_producer = source.producer_identity(origin_chain).ok_or(Error::Proof)?;
        if origin_producer != active_producer {
            return Err(Error::Proof);
        }
        let encoded_epoch = Epoch::read(&mut original.clone()).map_err(|_| Error::Proof)?;
        if encoded_epoch != origin_epoch {
            return Err(Error::Proof);
        }
        if source.producer(original, rng, strategy)? != header.original() {
            return Err(Error::Proof);
        }
        Ok(())
    }

    /// Check the producer's original signature using its original epoch and slot.
    pub fn ordinary(
        &self,
        bytes: Bytes,
        rng: &mut impl CryptoRng,
        strategy: &T,
    ) -> Result<TransactionBlockHeader<H::Digest>, Error> {
        let epoch = Epoch::read(&mut bytes.clone()).map_err(|_| Error::Proof)?;
        self.reader(epoch)?.producer(bytes, rng, strategy)
    }
}

//! Local signing authority. Transfer only after the old engine has joined.
//!
//! The old safety journal is the source of truth, including reservations whose
//! signature was lost in a crash. A sealed partition can be read again on retry,
//! but can never be opened for signing. Keep it until the imported choices and
//! the corresponding application data are durably reconstructible.

use super::{Candidate, Error};
use crate::{
    Epochable,
    multimmit::{
        config::{EpochState, Profile, Protocol, Role, Tuning},
        machine::{Change, Cursor, SignRequest},
        scheme::{Generic, Scheme},
        storage::{JournalConfig, OpenError, SafetyJournal, partitions, valid_partition_prefix},
        types::{Artifact, ChainId, TransactionBlockHeader},
    },
    types::{Epoch, Height},
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::Unit;
use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroUsize,
    sync::Arc,
};

// Identity of the local journal owner, adopted predecessor, final cursor.
// A sealed cursor can be zero if this validator never started.
type Authority<E, D> = Metadata<E, Unit, (D, Option<D>, Option<Cursor>)>;

async fn marker<E: Context, D: Digest>(
    context: E,
    prefix: &str,
) -> Result<Authority<E, D>, OpenError> {
    Ok(Metadata::init(
        context,
        metadata::Config {
            partition: format!("{prefix}_multimmit_seal"),
            codec_config: ((), (), ()),
        },
    )
    .await?)
}

/// Bind a partition before it can authorize any signing. Opening preferences
/// may change on restart, but an active checkpoint or sealed owner cannot roll back.
pub(crate) async fn bind<E: Context, H: Hasher, S: Scheme>(
    context: E,
    prefix: &str,
    protocol: &Protocol<H::Digest>,
    scheme: &Generic<S>,
) -> Result<(), OpenError> {
    let marker = marker(context, prefix).await?;
    let binding = protocol
        .authority_binding::<H, S>(scheme)
        .map_err(|_| OpenError::InvalidArtifact)?;
    let owner = binding.owner;
    let selection = binding.checkpoint;
    if let Some(&(prior, chosen, cursor)) = marker.get(&Unit) {
        if cursor.is_some() {
            return Err(OpenError::Sealed);
        }
        if prior != owner || (chosen.is_some() && chosen != selection) {
            return Err(OpenError::InvalidArtifact);
        }
        if chosen == selection {
            return Ok(());
        }
    }
    marker.put_sync(Unit, (owner, selection, None)).await?;
    Ok(())
}

/// A returning signer's private choices, in the source epoch's coordinates.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Sealed<D: Digest> {
    pub(crate) epoch: Epoch,
    pub(crate) signer: Bytes,
    /// Stable producer identities indexed by exporter chain slot.
    pub(crate) producers: Vec<Bytes>,
    pub(crate) choices: BTreeMap<(ChainId, Height), D>,
    pub(crate) produced: BTreeMap<(ChainId, Height), TransactionBlockHeader<D>>,
    pub(super) signed: BTreeMap<(ChainId, Height), Bytes>,
}

impl<D: Digest> Sealed<D> {
    fn check_bound(&self, limit: NonZeroUsize) -> Result<(), OpenError> {
        if self.choices.len() + self.produced.len() > limit.get() {
            return Err(OpenError::TransferLimit);
        }
        Ok(())
    }

    // A returning validator may have taken no actions in this epoch. Keep
    // every earlier lock above the new prefix, including unsigned reservations.
    fn inherit(
        &mut self,
        prior: &Self,
        ending: &Candidate<D>,
        limit: NonZeroUsize,
    ) -> Result<(), OpenError> {
        for (&key, &digest) in &prior.choices {
            if key.1 > ending.frozen()[key.0.index()].height() {
                self.choices.insert(key, digest);
                self.check_bound(limit)?;
            }
        }
        for (&key, header) in &prior.produced {
            if key.1 > ending.frozen()[key.0.index()].height() {
                self.produced.insert(key, header.clone());
                self.signed.insert(key, prior.signed[&key].clone());
                self.check_bound(limit)?;
            }
        }
        Ok(())
    }

    fn observe<H: Hasher<Digest = D>, S: Scheme>(
        &mut self,
        change: &Change<S, D>,
        protocol: &Protocol<D>,
        ending: &Candidate<D>,
        limit: NonZeroUsize,
    ) -> Result<(), OpenError> {
        match change {
            Change::OutboxQueued { effect, .. } => {
                for request in effect.sign_requests().unwrap_or_default() {
                    let (header, producer) = match request {
                        SignRequest::TransactionBlock(header) => (header, true),
                        SignRequest::DaVote(block) => (block.header(), false),
                        _ => continue,
                    };
                    let key = (header.chain(), header.height());
                    let tip = ending
                        .frozen()
                        .get(key.0.index())
                        .ok_or(OpenError::InvalidArtifact)?;
                    if protocol.payment_chain(key.0) || key.1 <= tip.height() {
                        continue;
                    }
                    if producer {
                        if self
                            .produced
                            .insert(key, header.clone())
                            .is_some_and(|old| old != *header)
                        {
                            return Err(OpenError::InvalidArtifact);
                        }
                    } else {
                        let digest = header.digest::<H>();
                        if self
                            .choices
                            .insert(key, digest)
                            .is_some_and(|old| old != digest)
                        {
                            return Err(OpenError::InvalidArtifact);
                        }
                    }
                    self.check_bound(limit)?;
                }
            }
            Change::SignedArtifacts { artifacts, .. } => {
                for item in artifacts.iter() {
                    if let Artifact::TransactionBlock(block) = item.as_ref() {
                        let key = (block.header().chain(), block.header().height());
                        if block.header().context().origin().is_none()
                            && self.produced.get(&key) == Some(block.header())
                        {
                            self.signed.insert(key, block.encode());
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Original producer signatures to redistribute with the retained bodies.
    /// Transfer these bytes through the application data path before requesting
    /// fresh votes. Receivers verify them with `marshal::epochs::Epochs::verify_carried`.
    pub fn signed_blocks(&self) -> impl Iterator<Item = &Bytes> {
        self.signed.values()
    }
}

/// Local inputs for recovering a stopped validator's signing history.
pub struct SealConfig<'a, S: Scheme, D: Digest> {
    /// The stopped engine's exclusive storage prefix.
    pub prefix: &'a str,
    /// The same protocol, including any imported locks.
    pub protocol: &'a Protocol<D>,
    /// The old signing key, needed to finish a lost producer signature.
    pub scheme: &'a Generic<S>,
    /// The old journal's resource bounds.
    pub tuning: Tuning,
    /// Cache used when replaying the old journal.
    pub page_cache: CacheRef,
    /// Maximum combined number of unplaced producer and voting choices.
    pub max_choices: NonZeroUsize,
}

/// Seal the old partition and read the ordinary suffix into bounded local
/// memory. Supply the same profile inputs and exclusive storage access used by
/// the stopped engine. On overflow retry with more room. Never start a second
/// engine concurrently on the same partition. As on first startup, an empty
/// partition is valid only for a never-used signing key in this epoch.
pub async fn seal<E: Context, H: Hasher, S: Scheme>(
    context: E,
    config: SealConfig<'_, S, H::Digest>,
    ending: &Candidate<H::Digest>,
) -> Result<Sealed<H::Digest>, OpenError> {
    let SealConfig {
        prefix,
        protocol,
        scheme,
        tuning,
        page_cache,
        max_choices,
    } = config;
    let me = scheme.me().ok_or(OpenError::InvalidArtifact)?;
    if !valid_partition_prefix(prefix)
        || !protocol.matches_committee(scheme)
        || protocol.opening()
        || ending.frozen().len() != protocol.codec_config().chains()
        || ending.epoch() != protocol.epoch()
        || ending.predecessor != protocol.predecessor()
        || protocol.codec_config().closing_view().is_none()
    {
        return Err(OpenError::InvalidArtifact);
    }
    let profile = Profile::new::<S>(protocol.clone(), Role::Validator(me), tuning)?;
    let config = JournalConfig::from_profile(&profile, partitions(prefix).journal, page_cache);
    let mut journal =
        SafetyJournal::<_, S, H::Digest>::open(context.child("journal"), config, Cursor::zero())
            .await?;
    let producers = protocol
        .producers()
        .iter()
        .map(|&i| {
            scheme
                .participants()
                .get(usize::from(i))
                .map(|identity| Bytes::copy_from_slice(identity.as_ref()))
                .ok_or(OpenError::InvalidArtifact)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut sealed = Sealed {
        epoch: protocol.epoch(),
        signer: Bytes::copy_from_slice(
            scheme
                .participants()
                .get(usize::from(me))
                .ok_or(OpenError::InvalidArtifact)?
                .as_ref(),
        ),
        producers,
        choices: BTreeMap::new(),
        produced: BTreeMap::new(),
        signed: BTreeMap::new(),
    };
    if let Some(previous) = protocol.transfer_for(&sealed.signer)? {
        sealed.inherit(previous, ending, max_choices)?;
    }
    let mut cursor = Cursor::zero();
    while let Some(record) = journal.next().await? {
        cursor = record.end_cursor();
        for event in record.events() {
            sealed.observe::<H, S>(event.change(), protocol, ending, max_choices)?;
        }
    }
    let seal = marker(context.child("seal"), prefix).await?;
    let binding = protocol
        .authority_binding::<H, S>(scheme)
        .map_err(|_| OpenError::InvalidArtifact)?;
    let id = binding.owner;
    let selected = binding.checkpoint;
    match seal.get(&Unit) {
        Some(&(prior, selection, sealed)) => {
            // The first L-QC may both select a predecessor and close this
            // epoch. The opening engine need never restart after selection.
            if prior != id || (selection.is_some() && selection != selected) {
                return Err(OpenError::InvalidArtifact);
            }
            if let Some(previous) = sealed
                && (previous != cursor || selection != selected)
            {
                return Err(OpenError::InvalidArtifact);
            }
        }
        None if cursor != Cursor::zero() => return Err(OpenError::InvalidArtifact),
        None => {}
    }
    seal.put_sync(Unit, (id, selected, Some(cursor))).await?;
    // Finish lost producer signatures only after sealing the durable choices.
    for (&key, header) in &sealed.produced {
        if let std::collections::btree_map::Entry::Vacant(entry) = sealed.signed.entry(key) {
            let block = scheme
                .sign_transaction_block(header.clone())
                .map_err(|_| OpenError::InvalidArtifact)?;
            entry.insert(block.encode());
        }
    }
    Ok(sealed)
}

impl<D: Digest> Protocol<D> {
    /// Require the last epoch this identity signed in, even across a gap in membership.
    pub(crate) fn transfer_for(&self, signer: &[u8]) -> Result<Option<&Sealed<D>>, OpenError> {
        let EpochState::Adopted(adopted) = &self.state else {
            return Ok(None);
        };
        if adopted.checkpoint.predecessor().is_none() {
            return Ok(None);
        }
        let participant = adopted
            .checkpoint
            .identity_index(signer)
            .ok_or(OpenError::InvalidArtifact)?;
        let prior = adopted
            .checkpoint
            .prior_participation(participant)
            .ok_or(OpenError::InvalidArtifact)?;
        match (prior, adopted.imported.as_deref()) {
            (Some(epoch), Some(seal)) if seal.epoch == epoch && seal.signer.as_ref() == signer => {
                Ok(Some(seal))
            }
            (None, None) => Ok(None),
            _ => Err(OpenError::InvalidArtifact),
        }
    }

    /// Import this validator's sealed choices before starting the adopted epoch, remapping locks
    /// by stable producer identity and uninterrupted `since` continuity across slot changes and
    /// signer absences. Repeat the import on recovery.
    pub fn import(mut self, sealed: &Sealed<D>) -> Result<Self, Error> {
        let epoch = self.epoch();
        let parameters = self.parameters().clone();
        let mut unique_producers = HashSet::with_capacity(sealed.producers.len());
        for identity in &sealed.producers {
            if identity.is_empty() || !unique_producers.insert(identity.as_ref()) {
                return Err(Error::Configuration);
            }
        }
        match &self.state {
            EpochState::Root => return Err(Error::Configuration),
            EpochState::Opening(opening) => {
                if opening.imported.is_some() {
                    return Err(Error::Configuration);
                }
                let prior = &opening.prepared[&opening.preferred].0;
                let in_prev = prior
                    .participants
                    .iter()
                    .any(|p| p.as_ref() == sealed.signer.as_ref());
                if in_prev {
                    if sealed.epoch != prior.epoch() {
                        return Err(Error::Configuration);
                    }
                } else if sealed.epoch >= prior.epoch()
                    || !opening.last_participation.contains(&Some(sealed.epoch))
                {
                    return Err(Error::Configuration);
                }
            }
            EpochState::Adopted(adopted) => {
                if adopted.imported.is_some() || adopted.checkpoint.predecessor().is_none() {
                    return Err(Error::Configuration);
                }
                let participant = adopted
                    .checkpoint
                    .identity_index(&sealed.signer)
                    .ok_or(Error::Configuration)?;
                if adopted.checkpoint.prior_participation(participant) != Some(Some(sealed.epoch)) {
                    return Err(Error::Configuration);
                }
            }
        }
        let mut remapped_producers = Vec::with_capacity(parameters.codec_config().chains());
        let mut imported = Sealed {
            signer: sealed.signer.clone(),
            epoch: sealed.epoch,
            producers: Vec::new(),
            choices: BTreeMap::new(),
            produced: BTreeMap::new(),
            signed: BTreeMap::new(),
        };
        for chain in parameters.codec_config().chain_ids() {
            let active_id = self.continuous_producer_identity(chain);
            remapped_producers.push(active_id.map(Bytes::copy_from_slice).unwrap_or_default());
            let since = parameters.chain_since(chain);
            if parameters.payment_chain(chain) || sealed.epoch < since || sealed.epoch >= epoch {
                continue;
            }
            let identity = active_id.ok_or(Error::Configuration)?;
            let old_index = sealed
                .producers
                .iter()
                .position(|entry| entry.as_ref() == identity)
                .ok_or(Error::Configuration)?;
            let old = ChainId::new(u32::try_from(old_index).map_err(|_| Error::Configuration)?);
            for (&(_, height), &digest) in sealed
                .choices
                .range((old, Height::zero())..=(old, Height::new(u64::MAX)))
            {
                imported.choices.insert((chain, height), digest);
            }
            for (&(_, height), header) in sealed
                .produced
                .range((old, Height::zero())..=(old, Height::new(u64::MAX)))
            {
                let block = header
                    .carry(epoch, chain)
                    .map_err(|_| Error::Configuration)?;
                imported.produced.insert((chain, height), block);
                let signed = sealed
                    .signed
                    .get(&(old, height))
                    .ok_or(Error::Configuration)?;
                imported.signed.insert((chain, height), signed.clone());
            }
        }
        imported.producers = remapped_producers;
        match &mut self.state {
            EpochState::Opening(opening) => {
                Arc::make_mut(opening).imported = Some(Arc::new(imported));
            }
            EpochState::Adopted(adopted) => {
                Arc::make_mut(adopted).imported = Some(Arc::new(imported));
            }
            EpochState::Root => unreachable!("root state rejected above"),
        }
        Ok(self)
    }
}

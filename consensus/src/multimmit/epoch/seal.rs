//! Durable signing authority and self-contained ordinary-choice transfer across epochs.
//!
//! Each finite or successor epoch owns one versioned [`AuthorityRecord`] in a dedicated
//! `Metadata` partition. [`bind`] loads and validates it before final profile construction,
//! recovery, or actor startup; persists active checkpoint adoption and any remapped imported
//! transfer atomically before data signing begins; and hydrates `Protocol` on restart without
//! predecessor access.
//!
//! [`seal`] loads the final durable snapshot (newest checkpoint + remaining journal suffix) via
//! `storage::load_final_snapshot`, merges native ordinary carry with any inherited transfer above
//! the closing candidate's frozen prefix, fences the old partition before completing
//! any lost native producer signatures, and durably commits the cumulative [`Sealed`] export so
//! [`Sealed::load`] can recover it later without the old signing key or journal.

mod record;

use super::{Candidate, Error};
use crate::{
    Epochable,
    multimmit::{
        config::{EpochState, Profile, Protocol, Role, Tuning},
        machine::{Cursor, ProducedCarry, Snapshot},
        scheme::{Generic, OrdinarySignature, Scheme},
        storage::{OpenError, load_final_snapshot, valid_partition_prefix},
        types::{ChainId, TransactionBlockHeader},
    },
    types::{Height, Participant},
};
use bytes::Bytes;
use commonware_codec::{Encode, EncodeSize, FixedSize};
use commonware_cryptography::{Digest, Hasher};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_storage::Context;
use commonware_utils::sequence::Unit;
use rand_core::CryptoRng;
#[cfg(test)]
pub(crate) use record::authority_partition;
use record::open_authority;
pub(crate) use record::{AuthorityRecord, SealState, Transfer};
pub use record::{SealLimits, Sealed};
use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc};

/// Domain tag for binding the closing candidate's frozen prefix.
const AUTHORITY_FROZEN_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_AUTHORITY_FROZEN";

/// Domain tag for committing to an imported remapped transfer inside a completed seal record.
const AUTHORITY_IMPORT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_AUTHORITY_IMPORT";

/// Configuration for sealing a stopped epoch partition.
pub struct SealConfig<'a, H: Hasher, S: Scheme> {
    /// Storage partition prefix of the stopped epoch.
    pub prefix: &'a str,
    /// Protocol descriptor of the epoch being sealed (imported transfer hydrates if already
    /// durable).
    pub protocol: &'a Protocol<H::Digest>,
    /// Signing scheme of the validator sealing its partition.
    pub scheme: &'a Generic<S>,
    /// Tuning used to decode the epoch's checkpoint and journal suffix.
    pub tuning: Tuning,
    /// Page cache used to read the journal suffix.
    pub page_cache: CacheRef,
    /// Maximum combined number of unplaced ordinary voting and producer choices in the export.
    pub max_choices: NonZeroUsize,
    /// Maximum encoded byte length of the exported [`Sealed`] transfer.
    pub max_bytes: NonZeroUsize,
}

/// Computes the canonical commitment to `ending`'s exact frozen prefix.
pub(crate) fn frozen_digest<H: Hasher>(ending: &Candidate<H::Digest>) -> H::Digest {
    let mut hasher = H::default();
    hasher
        .update(AUTHORITY_FROZEN_DOMAIN)
        .update(&ending.epoch().get().to_be_bytes())
        .update(ending.checkpoint.as_ref())
        .update(&(ending.frozen().len() as u64).to_be_bytes());
    for tip in ending.frozen() {
        hasher.update(&tip.encode());
    }
    hasher.finalize().1
}

/// Computes the canonical commitment to a remapped imported transfer.
fn transfer_digest<H: Hasher>(transfer: &Transfer<H::Digest>) -> H::Digest {
    let mut hasher = H::default();
    hasher
        .update(AUTHORITY_IMPORT_DOMAIN)
        .update(&transfer.encode());
    hasher.finalize().1
}

/// Returns the identity bytes for committee member `participant`.
fn participant_identity<S: Scheme>(
    scheme: &Generic<S>,
    participant: Participant,
) -> Result<Bytes, OpenError> {
    let identity = scheme
        .participants()
        .get(usize::from(participant))
        .ok_or(OpenError::InvalidArtifact)?;
    let bytes = Bytes::copy_from_slice(identity.as_ref());
    if bytes.is_empty() {
        return Err(OpenError::InvalidArtifact);
    }
    Ok(bytes)
}

/// Returns the ordered producer identity bytes indexed by `protocol`'s chain slots.
fn producer_identities<S: Scheme, D: Digest>(
    protocol: &Protocol<D>,
    scheme: &Generic<S>,
) -> Result<Vec<Bytes>, OpenError> {
    protocol
        .producers()
        .iter()
        .map(|&participant| participant_identity(scheme, participant))
        .collect()
}

/// Validates that a remapped imported transfer is consistent with `protocol` and `scheme`.
fn validate_imported_for_protocol<S: Scheme, D: Digest>(
    transfer: &Transfer<D>,
    protocol: &Protocol<D>,
    scheme: &Generic<S>,
) -> Result<(), OpenError> {
    if !protocol.codec_config().successor || matches!(protocol.state, EpochState::Root) {
        return Err(OpenError::InvalidArtifact);
    }
    let me = scheme.me().ok_or(OpenError::InvalidArtifact)?;
    let my_id = participant_identity(scheme, me)?;
    if transfer.signer != my_id || transfer.epoch >= protocol.epoch() {
        return Err(OpenError::InvalidArtifact);
    }
    let expected = protocol
        .prior_participation(me)
        .map_err(|_| OpenError::InvalidArtifact)?;
    if expected != Some(transfer.epoch) {
        return Err(OpenError::InvalidArtifact);
    }
    let chains = protocol.codec_config().chains();
    for &(chain, height) in transfer.choices.keys() {
        if chain.index() >= chains
            || protocol.payment_chain(chain)
            || height.is_zero()
            || !protocol
                .producer_since(chain)
                .is_some_and(|since| since <= transfer.epoch)
        {
            return Err(OpenError::InvalidArtifact);
        }
    }
    let my_chain = protocol.producer_chain(me);
    for (&(chain, height), (header, envelope)) in &transfer.produced {
        if my_chain != Some(chain)
            || protocol.payment_chain(chain)
            || !protocol
                .producer_since(chain)
                .is_some_and(|since| since <= transfer.epoch)
            || header.epoch() != protocol.epoch()
            || header.chain() != chain
            || header.height() != height
            || header.context().reference().is_some()
        {
            return Err(OpenError::InvalidArtifact);
        }
        let Some((orig_epoch, _)) = header.context().origin() else {
            return Err(OpenError::InvalidArtifact);
        };
        if orig_epoch > transfer.epoch
            || envelope.is_empty()
            || height.is_zero()
            || protocol
                .producer_since(chain)
                .is_none_or(|since| orig_epoch < since)
        {
            return Err(OpenError::InvalidArtifact);
        }
    }
    Ok(())
}

/// Resolves the effective remapped imported transfer from durable storage and any caller-staged
/// import, rejecting conflicting second imports.
fn resolve_imported<S: Scheme, D: Digest>(
    existing: Option<&Transfer<D>>,
    staged: Option<&Transfer<D>>,
    protocol: &Protocol<D>,
    scheme: &Generic<S>,
) -> Result<Option<Transfer<D>>, OpenError> {
    if let (Some(old), Some(new)) = (existing, staged)
        && old != new
    {
        return Err(OpenError::InvalidArtifact);
    }
    if let Some(transfer) = existing.or(staged) {
        validate_imported_for_protocol(transfer, protocol, scheme)?;
        return Ok(Some(transfer.clone()));
    }
    // An opener can vote before importing. Adoption is the first time it can sign data.
    if !protocol.opening()
        && let Some(me) = scheme.me()
        && protocol
            .prior_participation(me)
            .map_err(|_| OpenError::InvalidArtifact)?
            .is_some()
    {
        return Err(OpenError::InvalidArtifact);
    }
    Ok(None)
}

/// Hydrates `protocol` with a validated remapped imported transfer, preserving both `Opening` and
/// `Adopted` (including `Protocol::resume`) states.
fn hydrate_protocol<D: Digest>(
    mut protocol: Protocol<D>,
    imported: Option<Transfer<D>>,
) -> Protocol<D> {
    let Some(transfer) = imported else {
        return protocol;
    };
    let arc = Arc::new(transfer);
    match &mut protocol.state {
        EpochState::Opening(opening) => {
            Arc::make_mut(opening).imported = Some(arc);
        }
        EpochState::Adopted(adopted) => {
            Arc::make_mut(adopted).imported = Some(arc);
        }
        EpochState::Root => {}
    }
    protocol
}

/// Binds a finite or successor epoch partition to its durable signing authority before any data
/// signing, recovery, or actor startup.
///
/// Persist the checkpoint and remapped transfer together on adoption. On restart,
/// the same record supplies the transfer even after the previous journal is retired.
pub(crate) async fn bind<E: Context, H: Hasher, S: Scheme>(
    context: E,
    prefix: &str,
    protocol: Protocol<H::Digest>,
    scheme: &Generic<S>,
    limits: SealLimits,
) -> Result<Protocol<H::Digest>, OpenError> {
    if !valid_partition_prefix(prefix) {
        return Err(OpenError::InvalidArtifact);
    }
    let binding = protocol
        .authority_binding::<H, S>(scheme)
        .map_err(|_| OpenError::InvalidArtifact)?;
    let staged = protocol.imported();

    let store = open_authority::<_, H::Digest>(context, prefix, limits).await?;
    let existing = store.get(&Unit);
    if let Some(record) = existing {
        if record.seal.is_sealed() {
            return Err(OpenError::Sealed);
        }
        if record.owner != binding.owner {
            return Err(OpenError::InvalidArtifact);
        }
        if let Some(prior_cp) = record.checkpoint
            && binding.checkpoint != Some(prior_cp)
        {
            return Err(OpenError::InvalidArtifact);
        }
    }

    let effective_imported = resolve_imported(
        existing.and_then(AuthorityRecord::imported),
        staged.as_deref(),
        &protocol,
        scheme,
    )?;
    if let Some(transfer) = effective_imported.as_ref() {
        transfer.check_limits(limits)?;
    }

    let target = AuthorityRecord {
        owner: binding.owner,
        checkpoint: binding.checkpoint,
        seal: SealState::Open {
            imported: effective_imported.clone(),
        },
    };
    if existing != Some(&target) {
        let _store = store.put_sync(Unit, target).await?;
    }

    Ok(hydrate_protocol(protocol, effective_imported))
}

/// Merge a verified replay cut into the remapped locks from the prior epoch.
/// A carried reservation must already have its original envelope. Only a native
/// reservation can need a signature after a crash.
fn collect_carry<S: Scheme, D: Digest>(
    ending: &Candidate<D>,
    imported: Option<&Transfer<D>>,
    snapshot: Option<&Snapshot<S, D>>,
    signer: Bytes,
    producers: Vec<Bytes>,
) -> Result<(Sealed<D>, Vec<TransactionBlockHeader<D>>), OpenError> {
    let mut transfer = Transfer {
        epoch: ending.epoch(),
        signer,
        choices: BTreeMap::new(),
        produced: BTreeMap::new(),
    };
    let outstanding =
        |chain: ChainId, height: Height| height > ending.frozen()[chain.index()].height();
    if let Some(prior) = imported {
        for (&(chain, height), &digest) in &prior.choices {
            if outstanding(chain, height) {
                transfer.choices.insert((chain, height), digest);
            }
        }
        for (&(chain, height), block) in &prior.produced {
            if outstanding(chain, height) {
                transfer.produced.insert((chain, height), block.clone());
            }
        }
    }
    let mut missing = Vec::new();
    if let Some(snapshot) = snapshot {
        let carry = snapshot.ordinary_carry();
        for ((chain, height), digest) in carry.choices() {
            if outstanding(chain, height)
                && transfer
                    .choices
                    .insert((chain, height), digest)
                    .is_some_and(|old| old != digest)
            {
                return Err(OpenError::InvalidArtifact);
            }
        }
        for (height, entry) in carry.produced() {
            let header = entry.header();
            let key = (header.chain(), height);
            if !outstanding(header.chain(), height) {
                continue;
            }
            if let Some((prior, _)) = transfer.produced.get(&key) {
                if prior != header {
                    return Err(OpenError::InvalidArtifact);
                }
                continue;
            }
            if header.context().origin().is_some() || header.context().reference().is_some() {
                return Err(OpenError::InvalidArtifact);
            }
            match entry {
                ProducedCarry::Signed(block) => {
                    transfer
                        .produced
                        .insert(key, (header.clone(), block.encode()));
                }
                ProducedCarry::Reserved(header) => missing.push(header.clone()),
            }
        }
    }
    Ok((
        Sealed {
            producers,
            transfer,
        },
        missing,
    ))
}

/// Check the exact export size before fencing. Each missing signature has a fixed
/// width, so a budget error leaves the caller free to retry with a larger limit.
fn check_export_size<S: Scheme, D: Digest>(
    export: &Sealed<D>,
    missing: &[TransactionBlockHeader<D>],
    me: Participant,
    limits: SealLimits,
) -> Result<(), OpenError> {
    let transfer = &export.transfer;
    let produced = transfer
        .produced
        .len()
        .checked_add(missing.len())
        .ok_or(OpenError::TransferLimit)?;
    if produced.saturating_add(transfer.choices.len()) > limits.max_choices.get() {
        return Err(OpenError::TransferLimit);
    }
    let mut size =
        export.encode_size() - transfer.produced.len().encode_size() + produced.encode_size();
    for header in missing {
        let len = header.encode_size() + me.encode_size() + OrdinarySignature::<S>::SIZE;
        let entry = (header.chain(), header.height()).encode_size()
            + header.encode_size()
            + len.encode_size()
            + len;
        size = size.checked_add(entry).ok_or(OpenError::TransferLimit)?;
    }
    if size > limits.max_bytes.get() {
        return Err(OpenError::TransferLimit);
    }
    Ok(())
}

/// Seal one stopped epoch partition and export its unplaced ordinary choices.
///
/// Stop and join the engine before calling this. Reopening a fenced or sealed partition fails
/// closed with [`OpenError::Sealed`].
///
/// - Permanently fences the old partition before completing any lost native producer signatures.
/// - Preserves unchanged original signed envelopes across multiple rotations (never re-signing
///   carried headers under the new epoch's key).
/// - Persists the cumulative [`Sealed`] export durably so [`Sealed::load`] can recover it later
///   without the old key, protocol descriptor, or safety journal.
/// - Supports idempotent retries with the exact same transition (even after the old journal is
///   deleted), while failing closed on conflicting frozen prefixes, owners, checkpoints, or
///   imports.
pub async fn seal<E: Context + CryptoRng, H: Hasher, S: Scheme>(
    context: E,
    config: SealConfig<'_, H, S>,
    ending: &Candidate<H::Digest>,
) -> Result<Sealed<H::Digest>, OpenError> {
    let SealConfig {
        prefix,
        protocol,
        scheme,
        tuning,
        page_cache,
        max_choices,
        max_bytes,
    } = config;
    let me = scheme.me().ok_or(OpenError::InvalidArtifact)?;
    if !valid_partition_prefix(prefix)
        || protocol.opening()
        || ending.frozen().len() != protocol.codec_config().chains()
        || ending.epoch() != protocol.epoch()
        || ending.predecessor != protocol.predecessor()
        || protocol.codec_config().closing_view().is_none()
    {
        return Err(OpenError::InvalidArtifact);
    }

    let binding = protocol
        .authority_binding::<H, S>(scheme)
        .map_err(|_| OpenError::InvalidArtifact)?;
    if binding.checkpoint != Some(ending.checkpoint) {
        return Err(OpenError::InvalidArtifact);
    }
    let producers = producer_identities(protocol, scheme)?;
    let signer = participant_identity(scheme, me)?;
    let max_producers = NonZeroUsize::new(producers.len()).ok_or(OpenError::InvalidArtifact)?;
    let limits = SealLimits::new(max_producers, max_choices, max_bytes);
    let frozen = frozen_digest::<H>(ending);
    let staged = protocol.imported();

    let base_profile = Profile::new::<S>(protocol.clone(), Role::Validator(me), tuning)?;
    let read_limits = SealLimits::from_profile(&base_profile, scheme)?.max(limits);
    let store = open_authority::<_, H::Digest>(context.child("seal"), prefix, read_limits).await?;
    let existing = store.get(&Unit).cloned();
    if let Some(record) = existing.as_ref() {
        if record.owner != binding.owner {
            return Err(OpenError::InvalidArtifact);
        }
        // The first L-QC may both select a predecessor and close this epoch before restart,
        // so `None -> Some(checkpoint)` is permitted while open; once adopted or sealed,
        // the checkpoint commitment cannot change.
        if let Some(prior_cp) = record.checkpoint
            && binding.checkpoint != Some(prior_cp)
        {
            return Err(OpenError::InvalidArtifact);
        }
        if record.seal.is_sealed() && record.checkpoint != binding.checkpoint {
            return Err(OpenError::InvalidArtifact);
        }
    }

    // Idempotent retry after durable completion: verify exact transition and return stored export
    // without touching the old journal, re-signing, or rewriting metadata.
    if let Some(AuthorityRecord {
        seal:
            SealState::Complete {
                imported_digest,
                frozen: stored_frozen,
                export,
                ..
            },
        ..
    }) = existing.as_ref()
    {
        if *stored_frozen != frozen {
            return Err(OpenError::InvalidArtifact);
        }
        if let Some(staged) = staged.as_deref() {
            validate_imported_for_protocol(staged, protocol, scheme)?;
            if *imported_digest != Some(transfer_digest::<H>(staged)) {
                return Err(OpenError::InvalidArtifact);
            }
        }
        export.validate(limits)?;
        return Ok(export.clone());
    }

    if let Some(AuthorityRecord {
        seal: SealState::Fenced {
            frozen: fenced_frozen,
            ..
        },
        ..
    }) = existing.as_ref()
        && *fenced_frozen != frozen
    {
        return Err(OpenError::InvalidArtifact);
    }

    let effective_imported = resolve_imported(
        existing.as_ref().and_then(AuthorityRecord::imported),
        staged.as_deref(),
        protocol,
        scheme,
    )?;

    let hydrated = hydrate_protocol(protocol.clone(), effective_imported.clone());
    let profile = Profile::new::<S>(hydrated, Role::Validator(me), tuning)?;
    let mut replay_context = context.child("replay");
    let snapshot =
        load_final_snapshot::<_, H, S>(&mut replay_context, profile, prefix, scheme, page_cache)
            .await?;
    let cursor = snapshot.as_ref().map_or(Cursor::zero(), Snapshot::cursor);

    let already_fenced = match existing.as_ref() {
        Some(AuthorityRecord {
            seal: SealState::Open { .. },
            ..
        }) => false,
        Some(AuthorityRecord {
            seal:
                SealState::Fenced {
                    cursor: fenced_cursor,
                    frozen: fenced_frozen,
                    ..
                },
            ..
        }) => {
            if *fenced_cursor != cursor || *fenced_frozen != frozen {
                return Err(OpenError::InvalidArtifact);
            }
            true
        }
        Some(AuthorityRecord {
            seal: SealState::Complete { .. },
            ..
        }) => unreachable!("handled above"),
        None if cursor != Cursor::zero() => return Err(OpenError::InvalidArtifact),
        None => false,
    };

    let (mut sealed, missing) = collect_carry(
        ending,
        effective_imported.as_ref(),
        snapshot.as_ref(),
        signer,
        producers,
    )?;
    check_export_size::<S, _>(&sealed, &missing, me, limits)?;

    // Phase 1: permanently fence the old partition before completing any lost producer signature.
    let store = if !missing.is_empty() && !already_fenced {
        let fenced = AuthorityRecord {
            owner: binding.owner,
            checkpoint: binding.checkpoint,
            seal: SealState::Fenced {
                imported: effective_imported.clone(),
                cursor,
                frozen,
            },
        };
        store.put_sync(Unit, fenced).await?
    } else {
        store
    };

    // Complete lost native producer signatures only after the partition is durably fenced.
    for header in missing {
        let block = scheme
            .sign_transaction_block(header.clone())
            .map_err(|_| OpenError::InvalidArtifact)?;
        sealed
            .transfer
            .produced
            .insert((header.chain(), header.height()), (header, block.encode()));
    }
    sealed.validate(limits)?;

    // Phase 2: durably commit the permanent tombstone and cumulative export.
    let imported_digest = effective_imported.as_ref().map(transfer_digest::<H>);
    let complete = AuthorityRecord {
        owner: binding.owner,
        checkpoint: binding.checkpoint,
        seal: SealState::Complete {
            imported_digest,
            cursor,
            frozen,
            export: sealed.clone(),
        },
    };
    let _store = store.put_sync(Unit, complete).await?;
    Ok(sealed)
}

impl<D: Digest> Protocol<D> {
    /// Require the last epoch this identity signed in, even across a gap in membership.
    pub(crate) fn transfer_for(&self, signer: &[u8]) -> Result<Option<&Transfer<D>>, OpenError> {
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

    /// Import this validator's sealed choices before starting the epoch, remapping locks by
    /// stable producer identity and uninterrupted `since` continuity across slot changes and
    /// signer absences.
    ///
    /// Once persisted by `Engine::open`, restarts hydrate the durable transfer automatically
    /// without re-importing or retaining predecessor proofs.
    pub fn import(mut self, sealed: &Sealed<D>) -> Result<Self, Error> {
        sealed
            .validate_structure()
            .map_err(|_| Error::Configuration)?;
        let epoch = self.epoch();
        if sealed.epoch() >= epoch {
            return Err(Error::Configuration);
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
                    .any(|p| p.as_ref() == sealed.signer().as_ref());
                if in_prev {
                    if sealed.epoch() != prior.epoch() {
                        return Err(Error::Configuration);
                    }
                } else if sealed.epoch() >= prior.epoch()
                    || !opening.last_participation.contains(&Some(sealed.epoch()))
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
                    .identity_index(sealed.signer())
                    .ok_or(Error::Configuration)?;
                if adopted.checkpoint.prior_participation(participant) != Some(Some(sealed.epoch()))
                {
                    return Err(Error::Configuration);
                }
            }
        }

        let parameters = self.parameters().clone();
        let mut imported = Transfer {
            signer: sealed.signer().clone(),
            epoch: sealed.epoch(),
            choices: BTreeMap::new(),
            produced: BTreeMap::new(),
        };
        let slots = sealed
            .producers
            .iter()
            .enumerate()
            .map(|(slot, id)| (id.as_ref(), slot))
            .collect::<BTreeMap<_, _>>();
        for chain in parameters.codec_config().chain_ids() {
            let since = parameters.chain_since(chain);
            if parameters.payment_chain(chain) || sealed.epoch() < since || sealed.epoch() >= epoch
            {
                continue;
            }
            let identity = self
                .continuous_producer_identity(chain)
                .ok_or(Error::Configuration)?;
            let &old_index = slots.get(identity).ok_or(Error::Configuration)?;
            let old = ChainId::new(u32::try_from(old_index).map_err(|_| Error::Configuration)?);
            for (&(_, height), &digest) in sealed
                .transfer
                .choices
                .range((old, Height::zero())..=(old, Height::new(u64::MAX)))
            {
                imported.choices.insert((chain, height), digest);
            }
            for (&(_, height), (header, envelope)) in sealed
                .transfer
                .produced
                .range((old, Height::zero())..=(old, Height::new(u64::MAX)))
            {
                let block = header
                    .carry(epoch, chain)
                    .map_err(|_| Error::Configuration)?;
                imported
                    .produced
                    .insert((chain, height), (block, envelope.clone()));
            }
        }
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

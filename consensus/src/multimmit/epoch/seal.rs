//! Durable signing authority of one validator in one epoch.
//!
//! [`bind`] commits the selected checkpoint and imported choices together before
//! data signing. Restart reads both from the same local record.
//!
//! [`seal`] merges those choices with the final verified journal cut and keeps the
//! obligations above the frozen prefix. If a producer signature is missing, the
//! validator durably fences the partition before signing it. Once the export is
//! complete, [`Sealed::load`] needs only the authority record.

mod record;

use super::{Candidate, Error};
use crate::{
    Epochable,
    multimmit::{
        config::{EpochState, Profile, Protocol, Role, Tuning},
        machine::{Cursor, ProducedCarry, Snapshot},
        scheme::{Error as SchemeError, Generic, OrdinarySignature, Scheme},
        storage::{OpenError, load_final_snapshot, valid_partition_prefix},
        types::{ChainId, TransactionBlockHeader},
    },
    types::{Epoch, Height, Participant},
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

/// Domain tag for sealing at the validator's local ordered floor.
const AUTHORITY_LOCAL_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_AUTHORITY_LOCAL";

/// Domain tag for committing to an imported remapped transfer inside a completed seal record.
const AUTHORITY_IMPORT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_AUTHORITY_IMPORT";

/// Configuration for sealing a stopped epoch partition.
pub struct SealConfig<'a, H: Hasher, S: Scheme> {
    /// Storage partition prefix of the stopped epoch.
    pub prefix: &'a str,
    /// Active protocol for this epoch. The local record supplies any previously bound import.
    pub protocol: &'a Protocol<H::Digest>,
    /// Epoch signer, or its public verifier when using [`seal_for`].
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

/// Checks that a remapped imported transfer comes from `me` in its prior participation epoch
/// and that every lock lies on a continuing ordinary chain of `protocol`.
fn validate_imported_for_protocol<S: Scheme, D: Digest>(
    transfer: &Transfer<D>,
    protocol: &Protocol<D>,
    scheme: &Generic<S>,
    me: Participant,
) -> Result<(), OpenError> {
    if !protocol.codec_config().successor || matches!(protocol.state, EpochState::Root) {
        return Err(OpenError::InvalidArtifact);
    }

    // The transfer comes from `me` in the last epoch it participated in.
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

    // Each DA choice lies on an ordinary chain whose producer has served without interruption
    // since the transfer's epoch or earlier.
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

    // Each produced block is a carried header on `me`'s own ordinary chain. Its original epoch
    // lies between the producer's continuity epoch and the transfer's epoch.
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

/// Returns the remapped import from durable storage or from the caller's staged import.
///
/// Returns [`OpenError::InvalidArtifact`] if the two differ, if the import is invalid for
/// `protocol`, or if an adopted returning validator has no import.
fn resolve_imported<S: Scheme, D: Digest>(
    existing: Option<&Transfer<D>>,
    staged: Option<&Transfer<D>>,
    protocol: &Protocol<D>,
    scheme: &Generic<S>,
    participant: Option<Participant>,
) -> Result<Option<Transfer<D>>, OpenError> {
    if let (Some(old), Some(new)) = (existing, staged)
        && old != new
    {
        return Err(OpenError::InvalidArtifact);
    }
    if let Some(transfer) = existing.or(staged) {
        validate_imported_for_protocol(
            transfer,
            protocol,
            scheme,
            participant.ok_or(OpenError::InvalidArtifact)?,
        )?;
        return Ok(Some(transfer.clone()));
    }

    // An opener can vote before importing. Adoption is the first time it can sign data, so a
    // returning validator must have imported by then.
    if !protocol.opening()
        && let Some(me) = participant
        && protocol
            .prior_participation(me)
            .map_err(|_| OpenError::InvalidArtifact)?
            .is_some()
    {
        return Err(OpenError::InvalidArtifact);
    }
    Ok(None)
}

/// Binds a finite or successor epoch partition to its durable signing authority before any data
/// signing, recovery, or actor startup.
///
/// The record stores the checkpoint and the remapped transfer together. On restart, it supplies
/// the transfer even after the previous journal is retired. Returns [`OpenError::Sealed`] if
/// the partition is fenced or sealed.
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

    // An existing open record must have the same owner and, once bound, the same checkpoint.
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
        scheme.me(),
    )?;
    if let Some(transfer) = effective_imported.as_ref() {
        transfer.check_limits(limits)?;
    }

    // Persist the record only when it changes.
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

    Ok(protocol.with_transfer(effective_imported.map(Arc::new)))
}

/// Merges a verified replay cut with the remapped locks imported from the prior epoch.
///
/// Keeps only locks above `floor` and returns the export with the native headers that still
/// need a signature. A carried reservation already has its original envelope, so only a native
/// reservation can need a signature after a crash.
fn collect_carry<S: Scheme, D: Digest>(
    epoch: Epoch,
    floor: &[Height],
    imported: Option<&Transfer<D>>,
    snapshot: Option<&Snapshot<S, D>>,
    signer: Bytes,
    producers: Vec<Bytes>,
) -> Result<(Sealed<D>, Vec<TransactionBlockHeader<D>>), OpenError> {
    let mut transfer = Transfer {
        epoch,
        signer,
        choices: BTreeMap::new(),
        produced: BTreeMap::new(),
    };

    // Keep imported locks above the floor.
    let outstanding = |chain: ChainId, height: Height| height > floor[chain.index()];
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

    // Add native locks above the floor. A native choice must agree with any imported one, and
    // a produced header that was not imported must be native.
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

/// Checks the exact export size, including missing signatures, against `limits` before fencing.
///
/// Each missing signature has a fixed width, so the size is known before signing. A limit
/// error leaves the partition open, so the caller can retry with larger limits.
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

/// Seals one stopped epoch partition and exports its unplaced ordinary choices.
///
/// Stop and join the engine before calling this. Reopening a fenced or sealed partition fails
/// closed with [`OpenError::Sealed`].
///
/// With refreshable WOTS+C keys, keep the signing service running until sealing completes.
/// If the service stops first, sealing returns [`OpenError::Signing`]. Reopen the service with
/// [`crate::wots_c::Actor::start_local`] and retry. A signer that has spent every key of the epoch
/// cannot complete a lost signature. Sealing then returns the same error before fencing. Export
/// the [manifests](crate::multimmit::scheme::Generic::sealed_manifests) named by the carried
/// blocks while their origin catalogs are still available.
///
/// Sealing permanently fences the partition before completing any lost native producer
/// signature. Carried headers keep their original signed envelopes and are never re-signed under
/// a later epoch's key. The cumulative [`Sealed`] export is persisted so [`Sealed::load`] can
/// recover it without the old key, protocol descriptor, or safety journal.
///
/// A retry with the same transition returns the same export, even after the old journal is
/// deleted. A conflicting frozen prefix, owner, checkpoint, or import fails closed.
pub async fn seal<E: Context + CryptoRng, H: Hasher, S: Scheme>(
    context: E,
    config: SealConfig<'_, H, S>,
    ending: &Candidate<H::Digest>,
) -> Result<Sealed<H::Digest>, OpenError> {
    let me = config.scheme.me().ok_or(OpenError::InvalidArtifact)?;
    seal_for(context, config, Some(ending), me).await
}

/// Seals the stopped partition of `me`, using the epoch's public verifier when the scheme has
/// no signer.
///
/// Pass the closing candidate when available. After state sync beyond retention, pass `None` to
/// retire the signer using only its durable ordered heights. That mode can keep extra choices
/// and original envelopes for blocks already ordered, and it never establishes epoch finality.
/// Retries must use the same mode.
///
/// Use this when walking through a missed epoch. The authority record binds `me` exactly as a
/// signer's open does. If replay finds an unsigned native producer reservation, this returns
/// [`OpenError::SignerRequired`], and the caller retries with `me`'s signer. As with
/// [`seal`], an empty partition seals with no choices, so it must be one this validator never
/// used.
pub async fn seal_for<E: Context + CryptoRng, H: Hasher, S: Scheme>(
    context: E,
    config: SealConfig<'_, H, S>,
    ending: Option<&Candidate<H::Digest>>,
    me: Participant,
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
    if !valid_partition_prefix(prefix)
        || protocol.opening()
        || protocol.codec_config().closing_view().is_none()
    {
        return Err(OpenError::InvalidArtifact);
    }

    let binding = protocol
        .binding_for::<H, S>(scheme, Some(me))
        .map_err(|_| OpenError::InvalidArtifact)?;
    let checkpoint = binding.checkpoint.ok_or(OpenError::InvalidArtifact)?;
    let frozen = if let Some(ending) = ending {
        if ending.checkpoint != checkpoint
            || ending.epoch() != protocol.epoch()
            || ending.predecessor != protocol.predecessor()
            || ending.frozen().len() != protocol.codec_config().chains()
        {
            return Err(OpenError::InvalidArtifact);
        }
        frozen_digest::<H>(ending)
    } else {
        // Without a candidate, the checkpoint and fenced cursor fix the local floor. A separate
        // domain keeps this mode distinct from any frozen prefix, even after a completed seal's
        // journal is retired.
        let mut hasher = H::default();
        hasher
            .update(AUTHORITY_LOCAL_DOMAIN)
            .update(checkpoint.as_ref());
        hasher.finalize().1
    };

    // Read the authority record with limits that cover any record this profile can write.
    let producers = producer_identities(protocol, scheme)?;
    let signer = participant_identity(scheme, me)?;
    let max_producers = NonZeroUsize::new(producers.len()).ok_or(OpenError::InvalidArtifact)?;
    let limits = SealLimits::new(max_producers, max_choices, max_bytes);
    let staged = protocol.imported();

    let base_profile = Profile::new::<S>(protocol.clone(), Role::Validator(me), tuning)?;
    let read_limits = SealLimits::from_profile(&base_profile, scheme)?.max(limits);
    let store = open_authority::<_, H::Digest>(context.child("seal"), prefix, read_limits).await?;
    let existing = store.get(&Unit);

    // A single L-QC may select the predecessor and close this epoch. An opening
    // record therefore has no checkpoint yet. Once bound, it cannot change.
    if let Some(record) = existing
        && (record.owner != binding.owner
            || (record.checkpoint.is_some() && record.checkpoint != binding.checkpoint))
    {
        return Err(OpenError::InvalidArtifact);
    }

    // A fenced or completed seal must have the same frozen commitment. A completed seal returns
    // its stored export.
    let (prior, fenced_cursor) = match existing.map(|record| &record.seal) {
        None => (None, None),
        Some(SealState::Open { imported }) => (imported.as_ref(), None),
        Some(SealState::Fenced {
            imported,
            frozen: stored,
            cursor,
        }) => {
            if *stored != frozen {
                return Err(OpenError::InvalidArtifact);
            }
            (imported.as_ref(), Some(*cursor))
        }
        Some(SealState::Complete {
            imported_digest,
            frozen: stored,
            export,
            ..
        }) => {
            if *stored != frozen {
                return Err(OpenError::InvalidArtifact);
            }
            if let Some(staged) = staged.as_deref() {
                validate_imported_for_protocol(staged, protocol, scheme, me)?;
                if *imported_digest != Some(transfer_digest::<H>(staged)) {
                    return Err(OpenError::InvalidArtifact);
                }
            }
            export.validate(limits)?;
            return Ok(export.clone());
        }
    };

    // Replay the journal. A partition without a record must be empty, and a fenced one must end
    // at its fenced cursor.
    let effective_imported =
        resolve_imported(prior, staged.as_deref(), protocol, scheme, Some(me))?;
    let profile = base_profile.with_transfer(effective_imported.clone().map(Arc::new));
    let mut replay_context = context.child("replay");
    let snapshot = load_final_snapshot::<_, H, S>(
        &mut replay_context,
        profile.clone(),
        prefix,
        scheme,
        page_cache,
    )
    .await?;
    let cursor = snapshot.as_ref().map_or(Cursor::zero(), Snapshot::cursor);
    if (existing.is_none() && cursor != Cursor::zero())
        || fenced_cursor.is_some_and(|expected| expected != cursor)
    {
        return Err(OpenError::InvalidArtifact);
    }

    // Trim imported choices with the same floor as native ones, since both share one carry
    // horizon.
    let floor = match (ending, &snapshot) {
        (Some(ending), _) => ending.frozen().iter().map(|tip| tip.height()).collect(),
        (None, Some(snapshot)) => snapshot
            .safe_ordered_heights::<H>(&profile)
            .ok_or(OpenError::InvalidArtifact)?,
        (None, None) => protocol
            .genesis()
            .tips()
            .iter()
            .map(|tip| tip.height())
            .collect(),
    };
    let (mut sealed, missing) = collect_carry(
        protocol.epoch(),
        &floor,
        effective_imported.as_ref(),
        snapshot.as_ref(),
        signer,
        producers,
    )?;

    // A missing signature needs the signer. Check the export size before anything durable
    // changes.
    if !missing.is_empty() && scheme.me().is_none() {
        return Err(OpenError::SignerRequired);
    }
    check_export_size::<S, _>(&sealed, &missing, me, limits)?;

    // A fenced partition never reopens for live signing, so do not fence it to wait for keys that
    // cannot come.
    if !missing.is_empty() && !S::can_reserve(scheme, missing.len()) {
        return Err(OpenError::Signing(SchemeError::Exhausted));
    }

    // Phase 1: permanently fence the old partition before completing any lost producer signature.
    let store = if !missing.is_empty() && fenced_cursor.is_none() {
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

    // Once fenced, the epoch can use its control reserve to finish lost producer signatures.
    for header in missing {
        let reservation = match S::reserve(scheme, 1, true) {
            Some(keys) => Some(keys.await.map_err(OpenError::Signing)?),
            None => None,
        };
        let block = reservation
            .as_ref()
            .unwrap_or(scheme)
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
    /// Returns the import from the last epoch `signer` participated in, even across a gap in
    /// membership.
    ///
    /// Returns `None` for a root, opening, or first-time member. Returns
    /// [`OpenError::InvalidArtifact`] if the import does not match that prior participation.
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

    /// Imports this validator's sealed choices before the epoch starts.
    ///
    /// Locks move to each chain's current slot by stable producer identity, for producers whose
    /// uninterrupted `since` continuity covers the sealed epoch. This holds across slot changes
    /// and absences of the signer. Once `Engine::open` persists the import, restarts load it
    /// without importing again or keeping predecessor proofs.
    pub fn import(self, sealed: &Sealed<D>) -> Result<Self, Error> {
        sealed
            .validate_structure()
            .map_err(|_| Error::Configuration)?;

        // The seal must come from this validator's last participation epoch.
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

        // Remap each continuing ordinary chain's locks from its old slot to its current one,
        // carrying produced headers into this epoch.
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
            if parameters.payment_chain(chain) || sealed.epoch() < since {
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
        Ok(self.with_transfer(Some(Arc::new(imported))))
    }

    /// Attaches a checked local import without changing public epoch parameters.
    pub(crate) fn with_transfer(mut self, transfer: Option<Arc<Transfer<D>>>) -> Self {
        if transfer.is_some() {
            match &mut self.state {
                EpochState::Opening(opening) => Arc::make_mut(opening).imported = transfer,
                EpochState::Adopted(active) => Arc::make_mut(active).imported = transfer,
                EpochState::Root => unreachable!("a root epoch must not receive an import"),
            }
        }
        self
    }
}

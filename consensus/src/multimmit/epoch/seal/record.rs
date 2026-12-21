//! Versioned storage record and bounded codecs for durable signing authority.

use crate::{
    Epochable,
    multimmit::{
        config::Profile,
        machine::Cursor,
        scheme::{Generic, Scheme},
        storage::{OpenError, valid_partition_prefix},
        types::{ChainId, TransactionBlockHeader},
    },
    types::{Epoch, Height},
};
use bytes::{Buf as _, BufMut, Bytes};
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize as _, MaxEncodeSize as _, RangeCfg, Read,
    ReadExt as _, Write, varint::UInt,
};
use commonware_cryptography::Digest;
use commonware_storage::{
    Context,
    metadata::{self, Metadata},
};
use commonware_utils::sequence::Unit;
use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroUsize,
};

/// Format version of the durable [`AuthorityRecord`].
pub(crate) const AUTHORITY_RECORD_VERSION: u8 = 1;

/// Returns the metadata partition name for `prefix`'s signing authority record.
pub(crate) fn authority_partition(prefix: &str) -> String {
    format!("{prefix}_multimmit_seal")
}

/// Independent count and encoded-byte bounds for a [`Sealed`] export or persisted authority record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealLimits {
    /// Maximum number of origin-epoch producer identities.
    pub max_producers: NonZeroUsize,
    /// Maximum combined number of unplaced ordinary voting and producer choices.
    pub max_choices: NonZeroUsize,
    /// Maximum total encoded byte length of one sealed export.
    pub max_bytes: NonZeroUsize,
}

impl SealLimits {
    /// Creates explicit independent limits on producer count, choice count, and encoded bytes.
    pub const fn new(
        max_producers: NonZeroUsize,
        max_choices: NonZeroUsize,
        max_bytes: NonZeroUsize,
    ) -> Self {
        Self {
            max_producers,
            max_choices,
            max_bytes,
        }
    }

    /// Derives limits that cover any record `profile` can write.
    ///
    /// Each height within the carry horizon holds one DA choice per ordinary chain and one
    /// locally produced block. An original envelope can use a different suite, so the configured
    /// artifact budget bounds it whatever the current signature width.
    pub(crate) fn from_profile<D: Digest, S: Scheme>(
        profile: &Profile<D>,
        _scheme: &Generic<S>,
    ) -> Result<Self, OpenError> {
        // Bound a collection length by its widest prefix and a choice key by its chain and height.
        const PREFIX: usize = UInt::<u32>::MAX_ENCODE_SIZE;
        const KEY: usize = PREFIX + Height::MAX_ENCODE_SIZE;

        let chains = profile.codec().chains();
        let ordinary = profile
            .codec()
            .chain_ids()
            .filter(|chain| !profile.protocol().payment_chain(*chain))
            .count();
        let horizon = profile.tuning().carry_horizon.get();
        let max_choices = (ordinary + 1)
            .checked_mul(horizon)
            .and_then(NonZeroUsize::new)
            .ok_or(OpenError::TransferLimit)?;

        // Three collection prefixes, one epoch, the signer and the producer roster.
        let fixed = 3 * PREFIX + Epoch::MAX_ENCODE_SIZE;
        let identities = (chains + 1).checked_mul(PREFIX + S::Name::SIZE);
        let choices = ordinary
            .checked_mul(horizon)
            .and_then(|count| count.checked_mul(KEY + D::SIZE));

        // A carried header and its original signed block each fit one artifact.
        let produced = profile
            .resources()
            .max_artifact_bytes()
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(KEY + PREFIX))
            .and_then(|bytes| bytes.checked_mul(horizon));
        let max_bytes = [identities, choices, produced]
            .into_iter()
            .try_fold(fixed, |size, field| size.checked_add(field?))
            .and_then(NonZeroUsize::new)
            .ok_or(OpenError::TransferLimit)?;
        Ok(Self::new(
            NonZeroUsize::new(chains).ok_or(OpenError::InvalidArtifact)?,
            max_choices,
            max_bytes,
        ))
    }

    /// Returns the element-wise maximum of `self` and `other`.
    pub(crate) fn max(self, other: Self) -> Self {
        Self {
            max_producers: self.max_producers.max(other.max_producers),
            max_choices: self.max_choices.max(other.max_choices),
            max_bytes: self.max_bytes.max(other.max_bytes),
        }
    }
}

/// Private decisions in the slot coordinates of the epoch that will consume them.
/// Producer envelopes always contain the original block and signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Transfer<D: Digest> {
    /// Epoch in which the signer made these decisions.
    pub(crate) epoch: Epoch,
    /// Identity of the validator that made these decisions.
    pub(crate) signer: Bytes,
    /// DA choice digest at each chain slot and height.
    pub(crate) choices: BTreeMap<(ChainId, Height), D>,
    /// Header and original signed envelope of each locally produced block.
    pub(crate) produced: BTreeMap<(ChainId, Height), (TransactionBlockHeader<D>, Bytes)>,
}

impl<D: Digest> Transfer<D> {
    pub(super) fn check_limits(&self, limits: SealLimits) -> Result<(), OpenError> {
        if self.choices.len().saturating_add(self.produced.len()) > limits.max_choices.get()
            || self.encode_size() > limits.max_bytes.get()
        {
            return Err(OpenError::TransferLimit);
        }
        Ok(())
    }
}

impl<D: Digest> Write for Transfer<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.write(buf);
        self.signer.write(buf);
        self.choices.write(buf);
        self.produced.write(buf);
    }
}

impl<D: Digest> EncodeSize for Transfer<D> {
    fn encode_size(&self) -> usize {
        self.epoch.encode_size()
            + self.signer.encode_size()
            + self.choices.encode_size()
            + self.produced.encode_size()
    }
}

impl<D: Digest> Read for Transfer<D> {
    type Cfg = SealLimits;

    fn read_cfg(buf: &mut impl Buf, limits: &Self::Cfg) -> Result<Self, CodecError> {
        let mut buf = buf.take(limits.max_bytes.get());
        let bytes = RangeCfg::from(1..=limits.max_bytes.get());
        let epoch = Epoch::read(&mut buf)?;
        let signer = Bytes::read_cfg(&mut buf, &bytes)?;
        let count = limits.max_choices.get();
        let choices = BTreeMap::read_cfg(&mut buf, &((..=count).into(), (((), ()), ())))?;
        let remaining = count - choices.len();
        let produced =
            BTreeMap::read_cfg(&mut buf, &((..=remaining).into(), (((), ()), ((), bytes))))?;
        Ok(Self {
            epoch,
            signer,
            choices,
            produced,
        })
    }
}

/// Private decisions exported by a stopped validator, with its producer roster
/// for remapping chain slots. Protect this record like the signing journal.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Sealed<D: Digest> {
    pub(crate) producers: Vec<Bytes>,
    pub(crate) transfer: Transfer<D>,
}

impl<D: Digest> Sealed<D> {
    /// Epoch in which the validator sealed these decisions.
    pub const fn epoch(&self) -> Epoch {
        self.transfer.epoch
    }

    /// Stable identity of the signer that owns these decisions.
    pub const fn signer(&self) -> &Bytes {
        &self.transfer.signer
    }

    /// Original producer envelopes to redistribute alongside retained bodies.
    /// Receivers verify them with `marshal::epochs::Epochs::verify_carried`.
    pub fn signed_blocks(&self) -> impl Iterator<Item = &Bytes> {
        self.transfer
            .produced
            .values()
            .map(|(_, envelope)| envelope)
    }

    pub(super) fn validate_structure(&self) -> Result<(), OpenError> {
        let mut seen = HashSet::with_capacity(self.producers.len());
        if self.signer().is_empty()
            || self.producers.is_empty()
            || self
                .producers
                .iter()
                .any(|id| id.is_empty() || !seen.insert(id))
        {
            return Err(OpenError::InvalidArtifact);
        }
        for &(chain, height) in self.transfer.choices.keys() {
            if chain.index() >= self.producers.len() || height.is_zero() {
                return Err(OpenError::InvalidArtifact);
            }
        }
        for (&(chain, height), (header, envelope)) in &self.transfer.produced {
            if self.producers.get(chain.index()) != Some(self.signer())
                || height.is_zero()
                || header.epoch() != self.epoch()
                || header.chain() != chain
                || header.height() != height
                || header.context().reference().is_some()
                || header
                    .context()
                    .origin()
                    .is_some_and(|(epoch, _)| epoch >= self.epoch())
                || envelope.is_empty()
            {
                return Err(OpenError::InvalidArtifact);
            }
        }
        Ok(())
    }

    pub(super) fn validate(&self, limits: SealLimits) -> Result<(), OpenError> {
        self.validate_structure()?;
        self.transfer.check_limits(limits)?;
        if self.producers.len() > limits.max_producers.get()
            || self.encode_size() > limits.max_bytes.get()
        {
            return Err(OpenError::TransferLimit);
        }
        Ok(())
    }

    /// Loads a completed export using only the stopped partition's authority record.
    /// Returns `None` for an absent, open, or fenced partition.
    ///
    /// Recovery reads both metadata copies. `limits` must cover the original import as well
    /// as the export, even after ordering has retired some of its choices.
    pub async fn load<E: Context>(
        context: E,
        prefix: &str,
        limits: SealLimits,
    ) -> Result<Option<Self>, OpenError> {
        if !valid_partition_prefix(prefix) {
            return Err(OpenError::InvalidArtifact);
        }

        // Probe before opening, so loading for a signer that never ran creates no authority
        // partition.
        match context.scan(&authority_partition(prefix)).await {
            Err(commonware_runtime::Error::PartitionMissing(_)) => return Ok(None),
            Err(error) => return Err(metadata::Error::from(error).into()),
            Ok(_) => {}
        }
        let store = open_authority::<_, D>(context, prefix, limits).await?;
        Ok(match store.get(&Unit).map(|record| &record.seal) {
            Some(SealState::Complete { export, .. }) => Some(export.clone()),
            _ => None,
        })
    }
}

impl<D: Digest> Write for Sealed<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.producers.write(buf);
        self.transfer.write(buf);
    }
}

impl<D: Digest> EncodeSize for Sealed<D> {
    fn encode_size(&self) -> usize {
        self.producers.encode_size() + self.transfer.encode_size()
    }
}

impl<D: Digest> Read for Sealed<D> {
    type Cfg = SealLimits;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let mut buf = buf.take(cfg.max_bytes.get());
        let producers = Vec::<Bytes>::read_cfg(
            &mut buf,
            &(
                (1..=cfg.max_producers.get()).into(),
                (1..=cfg.max_bytes.get()).into(),
            ),
        )?;
        let transfer = Transfer::read_cfg(&mut buf, cfg)?;
        let export = Self {
            producers,
            transfer,
        };
        export
            .validate_structure()
            .map_err(|_| CodecError::Invalid("Sealed", "inconsistent signing history"))?;
        Ok(export)
    }
}

/// Sealing lifecycle state inside [`AuthorityRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SealState<D: Digest> {
    /// Active or opening epoch. It may sign and restart until sealed.
    Open {
        /// Remapped imported transfer persisted atomically before data signing.
        imported: Option<Transfer<D>>,
    },
    /// Permanently fenced before lost native producer signatures are completed.
    ///
    /// Reopening the epoch fails closed with [`OpenError::Sealed`]. Retrying
    /// [`seal`](super::seal) with the same frozen commitment and cursor completes the export.
    Fenced {
        /// Remapped imported transfer retained until export completion.
        imported: Option<Transfer<D>>,
        /// Journal cursor at fencing. A retry must replay to the same cursor.
        cursor: Cursor,
        /// Commitment to the closing candidate's frozen prefix, or to the local floor when
        /// sealing without a candidate.
        frozen: D,
    },
    /// Permanently sealed with the complete cumulative export stored durably.
    Complete {
        /// Digest of the remapped imported transfer committed into this epoch, if any.
        imported_digest: Option<D>,
        /// Journal cursor the export was built from.
        cursor: Cursor,
        /// Frozen commitment the export was sealed under.
        frozen: D,
        /// Cumulative export returned to every retry.
        export: Sealed<D>,
    },
}

impl<D: Digest> SealState<D> {
    /// Returns whether this partition is permanently fenced or completed.
    pub(crate) const fn is_sealed(&self) -> bool {
        !matches!(self, Self::Open { .. })
    }
}

/// Single versioned durable signing-authority record persisted in `Metadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthorityRecord<D: Digest> {
    /// Immutable `AuthorityBinding::owner` of this partition.
    pub(crate) owner: D,
    /// `AuthorityBinding::checkpoint` once predecessor selection is fixed, or `None` while
    /// opening. It never changes once set.
    pub(crate) checkpoint: Option<D>,
    /// Sealing lifecycle and durable transfer/export state.
    pub(crate) seal: SealState<D>,
}

impl<D: Digest> AuthorityRecord<D> {
    /// Returns the durable remapped imported transfer when still open or fenced.
    pub(crate) const fn imported(&self) -> Option<&Transfer<D>> {
        match &self.seal {
            SealState::Open { imported } | SealState::Fenced { imported, .. } => imported.as_ref(),
            SealState::Complete { .. } => None,
        }
    }
}

impl<D: Digest> Write for AuthorityRecord<D> {
    fn write(&self, buf: &mut impl BufMut) {
        AUTHORITY_RECORD_VERSION.write(buf);
        self.owner.write(buf);
        self.checkpoint.write(buf);
        match &self.seal {
            SealState::Open { imported } => {
                0u8.write(buf);
                imported.write(buf);
            }
            SealState::Fenced {
                imported,
                cursor,
                frozen,
            } => {
                1u8.write(buf);
                imported.write(buf);
                cursor.write(buf);
                frozen.write(buf);
            }
            SealState::Complete {
                imported_digest,
                cursor,
                frozen,
                export,
            } => {
                2u8.write(buf);
                imported_digest.write(buf);
                cursor.write(buf);
                frozen.write(buf);
                export.write(buf);
            }
        }
    }
}

impl<D: Digest> EncodeSize for AuthorityRecord<D> {
    fn encode_size(&self) -> usize {
        AUTHORITY_RECORD_VERSION.encode_size()
            + self.owner.encode_size()
            + self.checkpoint.encode_size()
            + 1
            + match &self.seal {
                SealState::Open { imported } => imported.encode_size(),
                SealState::Fenced {
                    imported,
                    cursor,
                    frozen,
                } => imported.encode_size() + cursor.encode_size() + frozen.encode_size(),
                SealState::Complete {
                    imported_digest,
                    cursor,
                    frozen,
                    export,
                } => {
                    imported_digest.encode_size()
                        + cursor.encode_size()
                        + frozen.encode_size()
                        + export.encode_size()
                }
            }
    }
}

impl<D: Digest> Read for AuthorityRecord<D> {
    type Cfg = SealLimits;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        if version != AUTHORITY_RECORD_VERSION {
            return Err(CodecError::Invalid(
                "AuthorityRecord",
                "unsupported authority record version",
            ));
        }
        let owner = D::read(buf)?;
        let checkpoint = Option::<D>::read(buf)?;
        let seal = match u8::read(buf)? {
            0 => SealState::Open {
                imported: Option::<Transfer<D>>::read_cfg(buf, cfg)?,
            },
            1 => {
                if checkpoint.is_none() {
                    return Err(CodecError::Invalid(
                        "AuthorityRecord",
                        "fenced seal missing active checkpoint binding",
                    ));
                }
                let imported = Option::<Transfer<D>>::read_cfg(buf, cfg)?;
                let cursor = Cursor::read(buf)?;
                let frozen = D::read(buf)?;
                SealState::Fenced {
                    imported,
                    cursor,
                    frozen,
                }
            }
            2 => {
                if checkpoint.is_none() {
                    return Err(CodecError::Invalid(
                        "AuthorityRecord",
                        "completed seal missing active checkpoint binding",
                    ));
                }
                let imported_digest = Option::<D>::read(buf)?;
                let cursor = Cursor::read(buf)?;
                let frozen = D::read(buf)?;
                let export = Sealed::<D>::read_cfg(buf, cfg)?;
                SealState::Complete {
                    imported_digest,
                    cursor,
                    frozen,
                    export,
                }
            }
            _ => {
                return Err(CodecError::Invalid(
                    "AuthorityRecord",
                    "unknown seal state tag",
                ));
            }
        };
        Ok(Self {
            owner,
            checkpoint,
            seal,
        })
    }
}

/// Opens the CRC-checked authority metadata store for `prefix` and decodes it within
/// `limits`.
pub(crate) async fn open_authority<E: Context, D: Digest>(
    context: E,
    prefix: &str,
    limits: SealLimits,
) -> Result<Metadata<E, Unit, AuthorityRecord<D>>, OpenError> {
    Metadata::init(
        context,
        metadata::Config {
            partition: authority_partition(prefix),
            codec_config: limits,
        },
    )
    .await
    .map_err(OpenError::from)
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use crate::multimmit::types::Context as BlockContext;
    use arbitrary::{Arbitrary, Unstructured};
    use commonware_codec::{Decode, Encode, conformance::generate_value};
    use commonware_conformance::Conformance;
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_utils::NZUsize;

    // Every generated value fits within these limits.
    const MAX_ARB_PRODUCERS: usize = 4;
    const MAX_ARB_CHOICES: usize = 8;
    const MAX_ARB_BYTES: usize = 16 * 1024;

    fn arbitrary_bytes(
        u: &mut Unstructured<'_>,
        range: std::ops::RangeInclusive<usize>,
    ) -> arbitrary::Result<Bytes> {
        let len = u.int_in_range(range)?;
        let mut bytes = vec![0u8; len];
        u.fill_buffer(&mut bytes)?;
        Ok(Bytes::from(bytes))
    }

    fn arbitrary_remapped(u: &mut Unstructured<'_>) -> arbitrary::Result<Transfer<Sha256Digest>> {
        let source_epoch = Epoch::new(u.int_in_range(0..=50)?);
        let current_epoch = Epoch::new(source_epoch.get() + u.int_in_range(1..=10)?);
        let signer = arbitrary_bytes(u, 1..=32)?;
        let mut choices = BTreeMap::new();
        let choice_count = u.int_in_range(0..=3)?;
        for _ in 0..choice_count {
            let chain = ChainId::new(u.int_in_range(0..=3)?);
            let height = Height::new(u.int_in_range(1..=100)?);
            choices.insert((chain, height), Sha256Digest::arbitrary(u)?);
        }
        let mut produced = BTreeMap::new();
        let produced_count = u.int_in_range(0..=2)?;
        for idx in 0..produced_count {
            let chain = ChainId::new(0);
            let height = Height::new(idx as u64 + 1);
            let orig_epoch = Epoch::new(u.int_in_range(0..=source_epoch.get())?);
            let header = BlockContext::new(
                orig_epoch,
                ChainId::new(idx as u32),
                height,
                Sha256Digest::arbitrary(u)?,
            )
            .expect("height must be non-zero")
            .header(Sha256Digest::arbitrary(u)?)
            .carry(current_epoch, chain)
            .unwrap();
            let envelope = arbitrary_bytes(u, 1..=48)?;
            produced.insert((chain, height), (header, envelope));
        }
        Ok(Transfer {
            epoch: source_epoch,
            signer,
            choices,
            produced,
        })
    }

    impl<'a> Arbitrary<'a> for Sealed<Sha256Digest> {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            let epoch = Epoch::new(u.int_in_range(1..=100)?);
            let producer_count = u.int_in_range(1..=MAX_ARB_PRODUCERS)?;

            // A slot-byte prefix keeps producer identities distinct.
            let mut producers = Vec::with_capacity(producer_count);
            for slot in 0..producer_count {
                let mut id = vec![slot as u8];
                let suffix = arbitrary_bytes(u, 1..=16)?;
                id.extend_from_slice(&suffix);
                producers.push(Bytes::from(id));
            }
            let signer_slot = u.int_in_range(0..=(producer_count - 1))?;
            let signer = producers[signer_slot].clone();
            let mut choices = BTreeMap::new();
            let choice_count = u.int_in_range(0..=3)?;
            for _ in 0..choice_count {
                let chain = ChainId::new(u.int_in_range(0..=(producer_count as u32 - 1))?);
                let height = Height::new(u.int_in_range(1..=100)?);
                choices.insert((chain, height), Sha256Digest::arbitrary(u)?);
            }
            let mut produced = BTreeMap::new();
            let produced_count = u.int_in_range(0..=2)?;
            for idx in 0..produced_count {
                let chain = ChainId::new(signer_slot as u32);
                let height = Height::new(idx as u64 + 1);
                let origin = if bool::arbitrary(u)? {
                    Epoch::new(u.int_in_range(0..=(epoch.get() - 1))?)
                } else {
                    epoch
                };
                let mut header =
                    BlockContext::new(origin, chain, height, Sha256Digest::arbitrary(u)?)
                        .expect("height must be non-zero")
                        .header(Sha256Digest::arbitrary(u)?);
                if origin != epoch {
                    header = header.carry(epoch, chain).unwrap();
                }
                let envelope = arbitrary_bytes(u, 1..=64)?;
                produced.insert((chain, height), (header, envelope));
            }
            Ok(Self {
                producers,
                transfer: Transfer {
                    epoch,
                    signer,
                    choices,
                    produced,
                },
            })
        }
    }

    impl<'a> Arbitrary<'a> for AuthorityRecord<Sha256Digest> {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            let owner = Sha256Digest::arbitrary(u)?;
            let seal_kind = u.int_in_range(0..=2u8)?;
            let checkpoint = if seal_kind == 0 {
                Option::<Sha256Digest>::arbitrary(u)?
            } else {
                Some(Sha256Digest::arbitrary(u)?)
            };
            let seal = match seal_kind {
                0 => SealState::Open {
                    imported: if bool::arbitrary(u)? {
                        Some(arbitrary_remapped(u)?)
                    } else {
                        None
                    },
                },
                1 => SealState::Fenced {
                    imported: if bool::arbitrary(u)? {
                        Some(arbitrary_remapped(u)?)
                    } else {
                        None
                    },
                    cursor: Cursor::new(u64::arbitrary(u)?),
                    frozen: Sha256Digest::arbitrary(u)?,
                },
                _ => SealState::Complete {
                    imported_digest: Option::<Sha256Digest>::arbitrary(u)?,
                    cursor: Cursor::new(u64::arbitrary(u)?),
                    frozen: Sha256Digest::arbitrary(u)?,
                    export: Sealed::<Sha256Digest>::arbitrary(u)?,
                },
            };
            Ok(Self {
                owner,
                checkpoint,
                seal,
            })
        }
    }

    struct SealedConformance;
    impl Conformance for SealedConformance {
        async fn commit(seed: u64) -> Vec<u8> {
            let limits = SealLimits::new(
                NZUsize!(MAX_ARB_PRODUCERS),
                NZUsize!(MAX_ARB_CHOICES),
                NZUsize!(MAX_ARB_BYTES),
            );
            let value = generate_value::<Sealed<Sha256Digest>>(seed);
            let encoded = value.encode();
            let decoded = Sealed::<Sha256Digest>::decode_cfg(encoded.clone(), &limits)
                .expect("generated Sealed must round-trip");
            assert_eq!(decoded, value);
            encoded.to_vec()
        }
    }

    struct AuthorityRecordConformance;
    impl Conformance for AuthorityRecordConformance {
        async fn commit(seed: u64) -> Vec<u8> {
            let limits = SealLimits::new(
                NZUsize!(MAX_ARB_PRODUCERS),
                NZUsize!(MAX_ARB_CHOICES),
                NZUsize!(MAX_ARB_BYTES),
            );
            let value = generate_value::<AuthorityRecord<Sha256Digest>>(seed);
            let encoded = value.encode();
            let decoded = AuthorityRecord::<Sha256Digest>::decode_cfg(encoded.clone(), &limits)
                .expect("generated AuthorityRecord must round-trip");
            assert_eq!(decoded, value);
            encoded.to_vec()
        }
    }

    commonware_conformance::conformance_tests! {
        SealedConformance => 64,
        AuthorityRecordConformance => 64,
    }
}

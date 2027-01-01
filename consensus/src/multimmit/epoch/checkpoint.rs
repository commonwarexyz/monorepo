//! Public, application-authenticated checkpoints of active Multimmit epochs.
//!
//! A [`Checkpoint`] holds the cross-epoch state needed to resume an active epoch in
//! `O(roster + chains)` space without replaying earlier epoch proofs:
//!
//! - the epoch, deployment namespace (configuration manifest), profile commitment, ordered
//!   participant identities, and suite/keys commitment
//! - the adopted predecessor's closing proof identifier, the inherited genesis, and the
//!   cumulative output index, including blocks of departed chains
//! - for each active chain, the first epoch of its producer's uninterrupted run (`since`)
//! - for each current roster member, the authenticated epoch of its previous participation
//!
//! Checkpoints are application-authenticated inputs, in the same trust class as committee
//! descriptors. Never trust an unauthenticated checkpoint received from a peer.

use super::Error;
use crate::{
    Epochable,
    multimmit::{
        config::{Parameters, Protocol},
        scheme::{Generic, RoleDigest, Scheme},
        types::{CertificateId, CodecConfig, EpochGenesis},
    },
    types::{Epoch, Participant},
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_cryptography::{Digest, Hasher};
use std::{collections::HashSet, sync::Arc};

/// Domain separator for canonical checkpoint commitments.
const CHECKPOINT_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_EPOCH_CHECKPOINT";

/// Domain separator for epoch signing-authority owner commitments.
#[cfg(not(target_arch = "wasm32"))]
const AUTHORITY_OWNER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_SIGNING_AUTHORITY";

/// Version byte leading every encoded [`Checkpoint`].
const VERSION: u8 = 1;

/// Bounded decode configuration for [`Checkpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointConfig {
    /// Epoch codec configuration supplying exact participant and chain counts.
    pub codec: CodecConfig,
    /// Maximum encoded length of the deployment namespace in bytes.
    pub max_namespace_bytes: usize,
    /// Maximum encoded length of one participant identity in bytes.
    pub max_identity_bytes: usize,
}

impl CheckpointConfig {
    /// Derives exact decode bounds for an epoch configured by `parameters` with fixed-size
    /// participant identity type `N`.
    pub fn for_parameters<N: FixedSize>(parameters: &Parameters) -> Self {
        Self {
            codec: parameters.codec_config(),
            max_namespace_bytes: parameters.namespace().len(),
            max_identity_bytes: N::SIZE,
        }
    }
}

/// Values that bind persisted signing authority to one epoch and signer slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct AuthorityBinding<D: Digest> {
    /// Commitment to the epoch, namespace, profile, suite/keys, ordered identities, each roster
    /// member's prior participation, and the local signer slot. It stays the same from
    /// `Opening` through `acquire` to `Adopted`, and after [`Protocol::resume`].
    pub owner: D,
    /// `checkpoint.digest::<H>()` once the epoch is active (root, adopted, or resumed), or
    /// `None` while it is opening and predecessor selection is not fixed.
    pub checkpoint: Option<D>,
}

/// Versioned, trusted checkpoint of one active epoch in `O(roster + chains)` space.
///
/// Resuming from it with [`Protocol::resume`] yields the same active [`Protocol`], Marshal
/// ordering commitment, and signing-authority binding as replaying the full epoch history, without
/// earlier proofs or orphan candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint<D: Digest> {
    namespace: Bytes,
    profile: RoleDigest,
    suite_keys: RoleDigest,
    identities: Vec<Bytes>,
    predecessor: Option<CertificateId<D>>,
    genesis: EpochGenesis<D>,
    start_index: u64,
    since: Vec<Epoch>,
    last_participation: Vec<Option<Epoch>>,
}

impl<D: Digest> Checkpoint<D> {
    /// Encoding version byte for this checkpoint format.
    pub const VERSION: u8 = VERSION;

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_checked(
        namespace: Bytes,
        profile: RoleDigest,
        suite_keys: RoleDigest,
        identities: Vec<Bytes>,
        predecessor: Option<CertificateId<D>>,
        genesis: EpochGenesis<D>,
        start_index: u64,
        since: Vec<Epoch>,
        last_participation: Vec<Option<Epoch>>,
    ) -> Result<Self, Error> {
        let checkpoint = Self {
            namespace,
            profile,
            suite_keys,
            identities,
            predecessor,
            genesis,
            start_index,
            since,
            last_participation,
        };
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    /// Exports a trusted checkpoint for an active (root, adopted, or resumed) epoch.
    ///
    /// Returns [`Error::Configuration`] if `protocol` is still opening or does not match
    /// `scheme`.
    pub fn from_active<S: Scheme>(
        protocol: &Protocol<D>,
        scheme: &Generic<S>,
    ) -> Result<Self, Error> {
        if protocol.opening() || !protocol.matches_committee(scheme) {
            return Err(Error::Configuration);
        }
        if let Some(existing) = protocol.checkpoint() {
            return Ok(existing.clone());
        }

        // Only a root epoch started from its parameters lacks a stored checkpoint. Build one from
        // its genesis and committee.
        let epoch = protocol.epoch();
        let codec = protocol.codec_config();
        let identities = scheme
            .participants()
            .iter()
            .map(|identity| Bytes::copy_from_slice(identity.as_ref()))
            .collect();
        let since = vec![epoch; codec.chains()];
        let last_participation = vec![None; codec.participants()];
        Self::new_checked(
            Bytes::copy_from_slice(protocol.namespace()),
            protocol.parameters().profile_commitment(),
            scheme.suite_keys_commitment(),
            identities,
            None,
            protocol.genesis().clone(),
            0,
            since,
            last_participation,
        )
    }

    /// Checks that the fields agree with each other.
    ///
    /// Returns [`Error::Overflow`] if the inherited tip heights overflow a `u64`, and
    /// [`Error::Configuration`] for any other inconsistency.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let epoch = self.genesis.epoch();
        let participants = self.identities.len();
        let chains = self.genesis.tips().len();
        if participants == 0
            || u32::try_from(participants).is_err()
            || chains == 0
            || u32::try_from(chains).is_err()
            || self.since.len() != chains
            || self.last_participation.len() != participants
        {
            return Err(Error::Configuration);
        }

        // Identities are non-empty and distinct, and tips are ordered by chain index.
        let mut seen = HashSet::with_capacity(participants);
        for identity in &self.identities {
            if identity.is_empty() || !seen.insert(identity.as_ref()) {
                return Err(Error::Configuration);
            }
        }

        for (index, tip) in self.genesis.tips().iter().enumerate() {
            if tip.chain().index() != index {
                return Err(Error::Configuration);
            }
        }

        // A successor's genesis names its predecessor as both V-QC and L-QC. Each chain with an
        // inherited block started production before this epoch, the inherited heights fit within
        // the start index, and every prior participation precedes this epoch. A root epoch starts
        // every chain empty in this epoch, with no prior participation.
        match self.predecessor {
            Some(id) => {
                if epoch.get() == 0 || self.genesis.vqc() != id || self.genesis.lqc() != id {
                    return Err(Error::Configuration);
                }
                let mut height_sum = 0u64;
                for (tip, &since) in self.genesis.tips().iter().zip(&self.since) {
                    if since > epoch {
                        return Err(Error::Configuration);
                    }
                    if !tip.height().is_zero() && since >= epoch {
                        return Err(Error::Configuration);
                    }
                    height_sum = height_sum
                        .checked_add(tip.height().get())
                        .ok_or(Error::Overflow)?;
                }
                if height_sum > self.start_index {
                    return Err(Error::Configuration);
                }
                if self
                    .last_participation
                    .iter()
                    .flatten()
                    .any(|&prev| prev >= epoch)
                {
                    return Err(Error::Configuration);
                }
            }
            None => {
                if self.start_index != 0
                    || self
                        .genesis
                        .tips()
                        .iter()
                        .any(|tip| !tip.height().is_zero())
                    || self.since.iter().any(|&since| since != epoch)
                    || self.last_participation.iter().any(Option::is_some)
                {
                    return Err(Error::Configuration);
                }
            }
        }
        Ok(())
    }

    /// Returns the domain-separated digest of the canonical encoding, version included.
    pub fn digest<H: Hasher<Digest = D>>(&self) -> D {
        let mut hasher = H::default();
        hasher.update(CHECKPOINT_DOMAIN).update(&self.encode());
        hasher.finalize().1
    }

    /// Returns whether `scheme` matches this checkpoint's epoch, namespace, profile commitment,
    /// suite/keys commitment, and ordered participant identities.
    pub fn matches_scheme<S: Scheme>(&self, scheme: &Generic<S>) -> bool {
        if scheme.epoch() != self.epoch()
            || scheme.parameters().namespace() != self.namespace.as_ref()
            || scheme.parameters().profile_commitment() != self.profile
            || scheme.suite_keys_commitment() != self.suite_keys
            || scheme.participants().len() != self.identities.len()
        {
            return false;
        }
        scheme
            .participants()
            .iter()
            .zip(&self.identities)
            .all(|(actual, expected)| actual.as_ref() == expected.as_ref())
    }

    /// Active epoch represented by this checkpoint.
    pub const fn epoch(&self) -> Epoch {
        self.genesis.epoch()
    }

    /// Deployment namespace (authenticated configuration manifest).
    pub const fn namespace(&self) -> &Bytes {
        &self.namespace
    }

    /// Commitment to the epoch parameters and per-chain continuity epochs.
    pub const fn profile(&self) -> RoleDigest {
        self.profile
    }

    /// Commitment to the cryptographic suite identifier and ordered committee public keys.
    pub const fn suite_keys(&self) -> RoleDigest {
        self.suite_keys
    }

    /// Ordered participant identities matching the epoch committee roster.
    pub fn identities(&self) -> &[Bytes] {
        &self.identities
    }

    /// Adopted predecessor closing L-QC identifier, or `None` for a root epoch.
    pub const fn predecessor(&self) -> Option<CertificateId<D>> {
        self.predecessor
    }

    /// Active epoch genesis, including inherited tips for a successor epoch.
    pub const fn genesis(&self) -> &EpochGenesis<D> {
        &self.genesis
    }

    /// Cumulative number of ordered blocks before this epoch, including departed chains.
    pub const fn start_index(&self) -> u64 {
        self.start_index
    }

    /// Earliest epoch of uninterrupted production by each active chain producer.
    pub fn since(&self) -> &[Epoch] {
        &self.since
    }

    /// Previous participation epoch for each current roster member, in roster order.
    pub fn last_participation(&self) -> &[Option<Epoch>] {
        &self.last_participation
    }

    /// Previous participation epoch of `participant`, or `None` if `participant` is out of range.
    pub fn prior_participation(&self, participant: Participant) -> Option<Option<Epoch>> {
        self.last_participation
            .get(usize::from(participant))
            .copied()
    }

    /// Returns the roster index of `identity`, if present.
    pub fn identity_index(&self, identity: &[u8]) -> Option<Participant> {
        self.identities
            .iter()
            .position(|entry| entry.as_ref() == identity)
            .map(Participant::from_usize)
    }
}

impl<D: Digest> Epochable for Checkpoint<D> {
    fn epoch(&self) -> Epoch {
        self.genesis.epoch()
    }
}

impl<D: Digest> Write for Checkpoint<D> {
    fn write(&self, buf: &mut impl BufMut) {
        VERSION.write(buf);
        self.namespace.write(buf);
        self.profile.write(buf);
        self.suite_keys.write(buf);
        self.identities.write(buf);
        self.predecessor.write(buf);
        self.genesis.write(buf);
        self.start_index.write(buf);
        self.since.write(buf);
        self.last_participation.write(buf);
    }
}

impl<D: Digest> EncodeSize for Checkpoint<D> {
    fn encode_size(&self) -> usize {
        VERSION.encode_size()
            + self.namespace.encode_size()
            + self.profile.encode_size()
            + self.suite_keys.encode_size()
            + self.identities.encode_size()
            + self.predecessor.encode_size()
            + self.genesis.encode_size()
            + self.start_index.encode_size()
            + self.since.encode_size()
            + self.last_participation.encode_size()
    }
}

impl<D: Digest> Read for Checkpoint<D> {
    type Cfg = CheckpointConfig;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        if version != VERSION {
            return Err(CodecError::Invalid("Checkpoint", "unsupported version"));
        }
        let namespace = Bytes::read_cfg(buf, &RangeCfg::from(0..=cfg.max_namespace_bytes))?;
        let profile = RoleDigest::read(buf)?;
        let suite_keys = RoleDigest::read(buf)?;
        let identities = Vec::<Bytes>::read_cfg(
            buf,
            &(
                RangeCfg::exact(cfg.codec.participants()),
                RangeCfg::from(1..=cfg.max_identity_bytes),
            ),
        )?;
        let predecessor = Option::<CertificateId<D>>::read(buf)?;
        let mut genesis_cfg = cfg.codec;
        genesis_cfg.successor = predecessor.is_some();
        let genesis = EpochGenesis::read_cfg(buf, &genesis_cfg)?;
        let start_index = u64::read(buf)?;
        let since = Vec::<Epoch>::read_cfg(buf, &(RangeCfg::exact(cfg.codec.chains()), ()))?;
        let last_participation =
            Vec::<Option<Epoch>>::read_cfg(buf, &(RangeCfg::exact(cfg.codec.participants()), ()))?;
        Self::new_checked(
            namespace,
            profile,
            suite_keys,
            identities,
            predecessor,
            genesis,
            start_index,
            since,
            last_participation,
        )
        .map_err(|error| CodecError::Wrapped("Checkpoint", error.into()))
    }
}

impl<D: Digest> Protocol<D> {
    /// Resumes an active epoch directly from application-authenticated `parameters` and
    /// `checkpoint`, requiring no earlier epoch proofs, candidates, or selection witness.
    ///
    /// Construct the epoch's [`Generic`] scheme from the returned [`Protocol::parameters`].
    /// Engines, verifiers, and archive boundaries check [`Protocol::matches_committee`] to bind
    /// the scheme's suite, public keys, and ordered identities to `checkpoint`.
    pub fn resume(parameters: Arc<Parameters>, checkpoint: Checkpoint<D>) -> Result<Self, Error> {
        checkpoint.validate()?;
        let codec = parameters.codec_config();
        if checkpoint.epoch() != parameters.epoch()
            || checkpoint.namespace().as_ref() != parameters.namespace()
            || checkpoint.identities().len() != codec.participants()
            || checkpoint.since().len() != codec.chains()
            || (codec.successor && checkpoint.predecessor().is_none())
        {
            return Err(Error::Configuration);
        }

        let mut active_params = parameters.as_ref().clone();
        let successor = checkpoint.predecessor().is_some();
        active_params.set_checkpoint_state(successor, checkpoint.since());
        if active_params.profile_commitment() != checkpoint.profile() {
            return Err(Error::Configuration);
        }

        Ok(Self::from_checkpoint(Arc::new(active_params), checkpoint))
    }

    /// Computes the stable signing-authority binding for this protocol and scheme.
    ///
    /// Returns `Err(Error::Configuration)` if `scheme` does not match `self`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn authority_binding<H: Hasher<Digest = D>, S: Scheme>(
        &self,
        scheme: &Generic<S>,
    ) -> Result<AuthorityBinding<D>, Error> {
        self.binding_for::<H, S>(scheme, scheme.me())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn binding_for<H: Hasher<Digest = D>, S: Scheme>(
        &self,
        scheme: &Generic<S>,
        participant: Option<Participant>,
    ) -> Result<AuthorityBinding<D>, Error> {
        if !self.matches_committee(scheme) || scheme.me().is_some_and(|me| Some(me) != participant)
        {
            return Err(Error::Configuration);
        }

        /// Version of the owner commitment layout.
        const OWNER_VERSION: u8 = 1;

        // Length-prefix every variable field so distinct owners never share a hash input.
        let mut hasher = H::default();
        hasher
            .update(AUTHORITY_OWNER_DOMAIN)
            .update(&[OWNER_VERSION])
            .update(&self.epoch().get().to_be_bytes())
            .update(&(self.namespace().len() as u64).to_be_bytes())
            .update(self.namespace())
            .update(self.parameters().profile_commitment().as_ref())
            .update(scheme.suite_keys_commitment().as_ref())
            .update(&participant.encode())
            .update(&(scheme.participants().len() as u64).to_be_bytes());
        for (index, identity) in scheme.participants().iter().enumerate() {
            let prior = self.prior_participation(Participant::from_usize(index))?;
            hasher
                .update(&(identity.as_ref().len() as u64).to_be_bytes())
                .update(identity.as_ref())
                .update(&prior.encode());
        }
        let owner = hasher.finalize().1;

        // An opening epoch has no checkpoint until predecessor selection is fixed.
        let checkpoint = if self.opening() {
            None
        } else {
            Some(Checkpoint::from_active(self, scheme)?.digest::<H>())
        };

        Ok(AuthorityBinding { owner, checkpoint })
    }
}

#[cfg(feature = "arbitrary")]
mod arbitrary_impl {
    use super::*;
    use crate::{
        multimmit::types::{BlockRef, ChainId, PathLimits},
        types::Height,
    };
    use ::arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};

    /// Longest namespace the checkpoint generator can produce, in bytes.
    pub(super) const MAX_NAMESPACE_BYTES: usize = 64;

    /// Longest identity the checkpoint generator can produce, including its index.
    pub(super) const MAX_IDENTITY_BYTES: usize = 32;

    fn codec_config() -> CodecConfig {
        CodecConfig::new(6, 6, PathLimits::new(2, 2)).expect("arbitrary codec config must be valid")
    }

    #[cfg(test)]
    pub(super) fn arbitrary_config() -> CheckpointConfig {
        CheckpointConfig {
            codec: codec_config(),
            max_namespace_bytes: MAX_NAMESPACE_BYTES,
            max_identity_bytes: MAX_IDENTITY_BYTES,
        }
    }

    impl<'a, D> Arbitrary<'a> for Checkpoint<D>
    where
        D: Digest + Arbitrary<'a>,
    {
        fn arbitrary(u: &mut Unstructured<'a>) -> ArbitraryResult<Self> {
            let codec = codec_config();
            let participants = codec.participants();
            let chains = codec.chains();

            let ns_len = u.int_in_range(0..=MAX_NAMESPACE_BYTES)?;
            let mut ns = vec![0u8; ns_len];
            u.fill_buffer(&mut ns)?;
            let namespace = Bytes::from(ns);

            let profile: RoleDigest = u.arbitrary()?;
            let suite_keys: RoleDigest = u.arbitrary()?;

            // A big-endian index prefix keeps every identity non-empty and distinct.
            let mut identities = Vec::with_capacity(participants);
            for idx in 0..participants {
                let tail_len = u.int_in_range(0..=(MAX_IDENTITY_BYTES - 4))?;
                let mut bytes = Vec::with_capacity(4 + tail_len);
                bytes.extend_from_slice(&(idx as u32).to_be_bytes());
                let start = bytes.len();
                bytes.resize(start + tail_len, 0);
                u.fill_buffer(&mut bytes[start..])?;
                identities.push(Bytes::from(bytes));
            }

            let is_successor: bool = u.arbitrary()?;
            let epoch = if is_successor {
                Epoch::new(u.int_in_range(1..=u64::MAX)?)
            } else {
                Epoch::new(u.arbitrary()?)
            };
            let leader: D = u.arbitrary()?;

            if !is_successor {
                let vqc = CertificateId::new(u.arbitrary()?);
                let lqc = CertificateId::new(u.arbitrary()?);
                let tips = (0..chains)
                    .map(|c| {
                        Ok(BlockRef::new(
                            ChainId::new(c as u32),
                            Height::zero(),
                            u.arbitrary()?,
                        ))
                    })
                    .collect::<ArbitraryResult<Vec<_>>>()?;
                let genesis = EpochGenesis::new(epoch, leader, vqc, lqc, tips)
                    .expect("root genesis must be valid");
                let since = vec![epoch; chains];
                let last_participation = vec![None; participants];
                return Ok(Self::new_checked(
                    namespace,
                    profile,
                    suite_keys,
                    identities,
                    None,
                    genesis,
                    0,
                    since,
                    last_participation,
                )
                .expect("root checkpoint must be valid"));
            }

            let pred = CertificateId::new(u.arbitrary()?);

            // Cap each inherited height so their sum, and the start index above it, fit in a `u64`.
            let max_per_chain = u64::MAX / (chains as u64).max(1) / 2;
            let mut tips = Vec::with_capacity(chains);
            let mut since = Vec::with_capacity(chains);
            let mut height_sum = 0u64;
            for c in 0..chains {
                let continued: bool = u.arbitrary()?;
                let (chain_since, height) = if continued {
                    let s = Epoch::new(u.int_in_range(0..=(epoch.get() - 1))?);
                    let h = Height::new(u.int_in_range(0..=max_per_chain)?);
                    (s, h)
                } else {
                    (epoch, Height::zero())
                };
                height_sum += height.get();
                since.push(chain_since);
                tips.push(BlockRef::new(
                    ChainId::new(c as u32),
                    height,
                    u.arbitrary()?,
                ));
            }
            let extra = u.int_in_range(0..=(u64::MAX - height_sum))?;
            let start_index = height_sum + extra;

            let base_tips = (0..chains)
                .map(|c| {
                    Ok(BlockRef::new(
                        ChainId::new(c as u32),
                        Height::zero(),
                        u.arbitrary()?,
                    ))
                })
                .collect::<ArbitraryResult<Vec<_>>>()?;
            let genesis = EpochGenesis::new(epoch, leader, pred, pred, base_tips)
                .expect("base genesis must be valid")
                .inherit(pred, tips);

            let mut last_participation = Vec::with_capacity(participants);
            for _ in 0..participants {
                let has_prev: bool = u.arbitrary()?;
                if has_prev {
                    let prev = Epoch::new(u.int_in_range(0..=(epoch.get() - 1))?);
                    last_participation.push(Some(prev));
                } else {
                    last_participation.push(None);
                }
            }

            Ok(Self::new_checked(
                namespace,
                profile,
                suite_keys,
                identities,
                Some(pred),
                genesis,
                start_index,
                since,
                last_participation,
            )
            .expect("successor checkpoint must be valid"))
        }
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::{Checkpoint, arbitrary_impl::arbitrary_config};
    use commonware_codec::{
        Decode, Encode,
        conformance::{CodecConformance, generate_value},
    };
    use commonware_cryptography::sha256::Digest as Sha256Digest;

    #[test]
    fn generated_checkpoints_round_trip() {
        let cfg = arbitrary_config();
        for seed in 0..128 {
            let value = generate_value::<Checkpoint<Sha256Digest>>(seed);
            let encoded = value.encode();
            let decoded = Checkpoint::<Sha256Digest>::decode_cfg(encoded.clone(), &cfg)
                .expect("generated checkpoint must decode");
            assert_eq!(decoded, value);
            assert!(
                Checkpoint::<Sha256Digest>::decode_cfg(encoded.slice(..encoded.len() - 1), &cfg)
                    .is_err()
            );
        }
    }

    commonware_conformance::conformance_tests! {
        CodecConformance<Checkpoint<Sha256Digest>> => 128,
    }
}

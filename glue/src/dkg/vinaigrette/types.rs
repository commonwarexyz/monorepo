//! On-chain epoch boundary artifacts, completion certificates, and role descriptors
//! for Classic UOV Vinaigrette resharing.

use crate::dkg::{
    network::Directory,
    types::{EpochOutcome, max_participants},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read, ReadExt as _,
    Write, varint::MAX_U32_VARINT_SIZE,
};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    Hasher as _, PublicKey, Signature,
    blake3::Blake3,
    vinaigrette::{Params, distributed::DistributedKeyShare},
};
use commonware_p2p::TrackedPeers;
use commonware_utils::{Faults, Widen, ordered::Set, sequence::Unit};
use std::num::NonZeroU32;

const CPK_HASH_DOMAIN: &[u8] = b"_COMMONWARE_GLUE_VINAIGRETTE_CPK_HASH";
const RESHARE_ACK_DOMAIN: &[u8] = b"_COMMONWARE_GLUE_VINAIGRETTE_RESHARE_ACK";

/// Computes the domain-separated 32-byte BLAKE3 commitment to a constant Classic UOV
/// compact public key (`cpk`).
pub fn cpk_hash(cpk: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3::default();
    hasher.update(CPK_HASH_DOMAIN);
    hasher.update(&(cpk.len() as u64).to_le_bytes());
    hasher.update(cpk);
    let digest = hasher.finalize().1;
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Computes the domain-separated 32-byte digest signed by each new-committee player once it
/// completes proactive resharing, verifies `p3_pub == cpk`, and durably stores its share.
pub fn reshare_ack_payload<Pk: PublicKey>(
    namespace: &[u8],
    epoch: Epoch,
    cpk_digest: &[u8; 32],
    players: &Set<Pk>,
    dealer_mask: &[u8],
) -> [u8; 32] {
    let mut hasher = Blake3::default();
    hasher.update(RESHARE_ACK_DOMAIN);
    hasher.update(&(namespace.len() as u64).to_le_bytes());
    hasher.update(namespace);
    hasher.update(&epoch.get().to_le_bytes());
    hasher.update(cpk_digest);
    hasher.update(&(players.len() as u32).to_le_bytes());
    for pk in players.iter() {
        let encoded = pk.encode();
        hasher.update(&(encoded.len() as u32).to_le_bytes());
        hasher.update(&encoded);
    }
    hasher.update(&(dealer_mask.len() as u32).to_le_bytes());
    hasher.update(dealer_mask);
    let digest = hasher.finalize().1;
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Validates a dealer bitmask against an old committee of size `n_old` and fault model `F`.
///
/// Rejects wrong byte lengths, non-zero trailing bits past `n_old`, or fewer than
/// `F::max_faults(n_old) + 1` contributing old dealers.
pub fn validate_dealer_mask<F: Faults>(n_old: usize, dealer_mask: &[u8]) -> bool {
    if n_old == 0 || dealer_mask.len() != n_old.div_ceil(8) {
        return false;
    }
    let rem = n_old % 8;
    if rem != 0 {
        let invalid_bits = !((1u8 << rem) - 1);
        if dealer_mask[dealer_mask.len() - 1] & invalid_bits != 0 {
            return false;
        }
    }
    let count: usize = dealer_mask.iter().map(|b| b.count_ones() as usize).sum();
    let old_deg = F::max_faults(n_old) as usize;
    count > old_deg && count <= n_old
}

/// Material for an epoch-scoped Vinaigrette consensus scheme and this node's role in it.
///
/// Mirrors [`crate::dkg::types::SchemeInfo`] for Classic UOV Vinaigrette.
#[derive(Clone)]
pub enum SchemeInfo<P: Params, Pk: PublicKey> {
    /// Material for a verifier outside the active committee.
    Verifier {
        /// Active committee for this epoch.
        participants: Set<Pk>,
        /// Constant Classic UOV compact public key (`P::CPK_BYTES`).
        cpk: Vec<u8>,
    },
    /// Material for a committee member without a local signing share (for example, an
    /// offline player that missed the proactive resharing ceremony).
    Member {
        /// Active committee for this epoch.
        participants: Set<Pk>,
        /// Constant Classic UOV compact public key (`P::CPK_BYTES`).
        cpk: Vec<u8>,
        /// This node's identity key, one of `participants`.
        public_key: Pk,
    },
    /// Material for a committee member holding an active signing share for this epoch.
    Signer {
        /// Active committee for this epoch.
        participants: Set<Pk>,
        /// Constant Classic UOV compact public key (`P::CPK_BYTES`).
        cpk: Vec<u8>,
        /// This node's secret distributed key share for this epoch.
        key_share: Box<DistributedKeyShare<P>>,
    },
}

impl<P: Params, Pk: PublicKey> std::fmt::Debug for SchemeInfo<P, Pk> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verifier { participants, cpk } => f
                .debug_struct("SchemeInfo::Verifier")
                .field("participants", &participants.len())
                .field("cpk_len", &cpk.len())
                .finish(),
            Self::Member {
                participants,
                cpk,
                public_key,
            } => f
                .debug_struct("SchemeInfo::Member")
                .field("participants", &participants.len())
                .field("cpk_len", &cpk.len())
                .field("public_key", public_key)
                .finish(),
            Self::Signer {
                participants, cpk, ..
            } => f
                .debug_struct("SchemeInfo::Signer")
                .field("participants", &participants.len())
                .field("cpk_len", &cpk.len())
                .field("key_share", &"<redacted>")
                .finish(),
        }
    }
}

impl<P: Params, Pk: PublicKey> SchemeInfo<P, Pk> {
    /// Describes the scheme for `public_key`: a signer when it holds `key_share`, a member
    /// when it is in `participants` without a share, and a verifier otherwise.
    pub fn new(
        public_key: &Pk,
        participants: Set<Pk>,
        cpk: Vec<u8>,
        key_share: Option<DistributedKeyShare<P>>,
    ) -> Self {
        match key_share {
            Some(key_share) => Self::Signer {
                participants,
                cpk,
                key_share: Box::new(key_share),
            },
            None if participants.position(public_key).is_some() => Self::Member {
                participants,
                cpk,
                public_key: public_key.clone(),
            },
            None => Self::Verifier { participants, cpk },
        }
    }
}

/// Quorum certificate from the new committee proving that at least `F::quorum(players.len())`
/// players completed proactive resharing, verified `p3_pub == cpk`, and durably persisted
/// their new-epoch key shares for the committed `dealer_mask`.
///
/// Carried in the final block of an epoch whenever `EpochOutcome::Success` is finalized,
/// allowing disjoint old committees, observers, and state-syncing nodes to verify handoffs
/// without participating in the off-chain P2P reshare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshareCertificate<Sig: Signature> {
    /// Strictly sorted, unique `(player_index, signature)` pairs from the new committee.
    signatures: Vec<(u32, Sig)>,
}

impl<Sig: Signature> ReshareCertificate<Sig> {
    /// Constructs a certificate from `(player_index, signature)` pairs, sorting by player
    /// index and rejecting duplicates.
    pub fn new(mut signatures: Vec<(u32, Sig)>) -> Option<Self> {
        signatures.sort_by_key(|(idx, _)| *idx);
        for w in signatures.windows(2) {
            if w[0].0 == w[1].0 {
                return None;
            }
        }
        Some(Self { signatures })
    }

    /// Returns the sorted `(player_index, signature)` entries.
    pub fn signatures(&self) -> &[(u32, Sig)] {
        &self.signatures
    }

    /// Verifies that this certificate contains at least `F::quorum(players.len())` distinct,
    /// valid signatures from members of `players` over `(epoch, cpk_digest, players, dealer_mask)`.
    pub fn verify<Pk, F>(
        &self,
        namespace: &[u8],
        epoch: Epoch,
        cpk_digest: &[u8; 32],
        players: &Set<Pk>,
        dealer_mask: &[u8],
    ) -> bool
    where
        Pk: PublicKey<Signature = Sig>,
        F: Faults,
    {
        let n = players.len();
        if n == 0 || self.signatures.len() < (F::quorum(n) as usize) || self.signatures.len() > n {
            return false;
        }
        let payload = reshare_ack_payload(namespace, epoch, cpk_digest, players, dealer_mask);
        let mut prev_idx: Option<u32> = None;
        for (idx, sig) in &self.signatures {
            if prev_idx.is_some_and(|p| *idx <= p) {
                return false;
            }
            prev_idx = Some(*idx);
            let Some(pk) = players.get(*idx as usize) else {
                return false;
            };
            if !pk.verify(namespace, &payload, sig) {
                return false;
            }
        }
        true
    }

    /// Upper bound on encoded size for committees of at most `max_participants` members.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        let max: usize = Widen::widen(max_participants.get());
        MAX_U32_VARINT_SIZE + max * (u32::MAX_ENCODE_SIZE + Sig::MAX_ENCODE_SIZE)
    }
}

impl<Sig: Signature> Write for ReshareCertificate<Sig> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signatures.write(writer);
    }
}

impl<Sig: Signature> EncodeSize for ReshareCertificate<Sig> {
    fn encode_size(&self) -> usize {
        self.signatures.encode_size()
    }
}

impl<Sig: Signature> Read for ReshareCertificate<Sig> {
    /// Maximum number of participants allowed in a committee.
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        let cfg = (RangeCfg::new(0..=max.get() as usize), ((), ()));
        let signatures = Vec::<(u32, Sig)>::read_cfg(reader, &cfg)?;
        for w in signatures.windows(2) {
            if w[0].0 >= w[1].0 {
                return Err(CodecError::Invalid(
                    "ReshareCertificate",
                    "signatures must be strictly ordered by player index",
                ));
            }
        }
        Ok(Self { signatures })
    }
}

/// Compact public description of a Vinaigrette epoch carried in genesis (Epoch 0) and in the
/// final block of every subsequent epoch.
///
/// Mirrors [`crate::dkg::types::EpochInfo`] with Vinaigrette's constant-`cpk` design:
/// instead of publishing multi-kilobyte polynomial commitments and midpoint dealer logs,
/// each boundary block commits to the immutable `cpk_hash`, the 3-epoch committee lookahead
/// (`participants`, `players`, `next_players`), the compact `dealer_mask`, a quorum
/// [`ReshareCertificate`] on `EpochOutcome::Success`, and the epoch's transport [`Directory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochInfo<
    Pk: PublicKey,
    Sig: Signature = <Pk as commonware_cryptography::Verifier>::Signature,
    D: Directory<Pk> = Unit,
> {
    /// Outcome of the reshare ceremony that produced this artifact (`Failure` carries the
    /// previous `participants` and key shares forward).
    pub outcome: EpochOutcome,
    /// Epoch this artifact describes.
    pub epoch: Epoch,
    /// BLAKE3 digest of the chain's immutable Classic UOV compact public key (`cpk`).
    pub cpk_hash: [u8; 32],
    /// Active committee holding shares for `epoch` (and acting as dealers for `epoch + 1`).
    pub participants: Set<Pk>,
    /// Target committee receiving new shares during `epoch`.
    pub players: Set<Pk>,
    /// Lookahead committee for `epoch + 1`, announced one epoch early for peer activation
    /// and state sync.
    pub next_players: Set<Pk>,
    /// Bitmask of verified old dealers that produced `epoch`'s shares (empty at Epoch 0 or
    /// on `EpochOutcome::Failure`).
    pub dealer_mask: Vec<u8>,
    /// Quorum completion certificate from `participants` proving proactive resharing
    /// succeeded (`Some` for `epoch > 0` with `EpochOutcome::Success`, `None` otherwise).
    pub certificate: Option<ReshareCertificate<Sig>>,
    /// Transport directory containing exactly the union of `participants`, `players`, and
    /// `next_players`.
    pub directory: D,
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> EpochInfo<Pk, Sig, D> {
    /// Builds the genesis (Epoch 0) [`EpochInfo`] from the initial constant `cpk` and
    /// committee lookahead.
    pub fn genesis(
        cpk: &[u8],
        participants: Set<Pk>,
        players: Set<Pk>,
        next_players: Set<Pk>,
        directory: D,
    ) -> Self {
        Self {
            outcome: EpochOutcome::Success,
            epoch: Epoch::zero(),
            cpk_hash: cpk_hash(cpk),
            participants,
            players,
            next_players,
            dealer_mask: Vec::new(),
            certificate: None,
            directory,
        }
    }

    /// Returns the union of `participants`, `players`, and `next_players`.
    pub fn all_peers(&self) -> Set<Pk> {
        Set::from_iter_dedup(
            self.participants
                .iter()
                .chain(self.players.iter())
                .chain(self.next_players.iter())
                .cloned(),
        )
    }

    /// Returns the peers to activate for this epoch: `participants` as primary peers, and
    /// `players` + `next_players` as secondary peers.
    pub fn tracked_peers(&self) -> TrackedPeers<Pk> {
        TrackedPeers::new(
            self.participants.clone(),
            Set::from_iter_dedup(self.players.iter().chain(self.next_players.iter()).cloned()),
        )
    }

    /// Upper bound on encoded size for committees of at most `max_participants` members.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        let max: usize = Widen::widen(max_participants.get());
        let set = Set::<Pk>::max_encode_size(max);
        let mask_bytes = max.div_ceil(8);
        let mask_max = MAX_U32_VARINT_SIZE + mask_bytes;
        let cert_max =
            u8::MAX_ENCODE_SIZE + ReshareCertificate::<Sig>::max_encode_size(max_participants);
        let dir_max = D::max_encode_size(3 * max);
        EpochOutcome::MAX_ENCODE_SIZE
            + Epoch::MAX_ENCODE_SIZE
            + 32
            + set * 3
            + mask_max
            + cert_max
            + dir_max
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> Write for EpochInfo<Pk, Sig, D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.outcome.write(writer);
        self.epoch.write(writer);
        self.cpk_hash.write(writer);
        self.participants.write(writer);
        self.players.write(writer);
        self.next_players.write(writer);
        self.dealer_mask.write(writer);
        self.certificate.write(writer);
        self.directory.write(writer);
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> EncodeSize for EpochInfo<Pk, Sig, D> {
    fn encode_size(&self) -> usize {
        self.outcome.encode_size()
            + self.epoch.encode_size()
            + self.cpk_hash.encode_size()
            + self.participants.encode_size()
            + self.players.encode_size()
            + self.next_players.encode_size()
            + self.dealer_mask.encode_size()
            + self.certificate.encode_size()
            + self.directory.encode_size()
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> Read for EpochInfo<Pk, Sig, D> {
    /// Maximum number of participants accepted in any committee set.
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        let max_len = max.get() as usize;
        let set_cfg = (RangeCfg::new(0..=max_len), ());
        let outcome = EpochOutcome::read(reader)?;
        let epoch = Epoch::read(reader)?;
        let cpk_hash = <[u8; 32]>::read(reader)?;
        let participants = Set::<Pk>::read_cfg(reader, &set_cfg)?;
        if participants.is_empty() {
            return Err(CodecError::Invalid(
                "EpochInfo",
                "participants must not be empty",
            ));
        }
        let players = Set::<Pk>::read_cfg(reader, &set_cfg)?;
        if players.is_empty() {
            return Err(CodecError::Invalid(
                "EpochInfo",
                "players must not be empty",
            ));
        }
        let next_players = Set::<Pk>::read_cfg(reader, &set_cfg)?;
        let mask_cfg = (RangeCfg::new(0..=max_len.div_ceil(8)), ());
        let dealer_mask = Vec::<u8>::read_cfg(reader, &mask_cfg)?;
        let certificate = Option::<ReshareCertificate<Sig>>::read_cfg(reader, max)?;
        let peers = Set::from_iter_dedup(
            participants
                .iter()
                .chain(players.iter())
                .chain(next_players.iter())
                .cloned(),
        );
        let directory = D::read_cfg(reader, &D::codec_config(&peers))?;
        if !directory.matches(&peers) {
            return Err(CodecError::Invalid(
                "EpochInfo",
                "directory must match the epoch's peer set",
            ));
        }
        Ok(Self {
            outcome,
            epoch,
            cpk_hash,
            participants,
            players,
            next_players,
            dealer_mask,
            certificate,
            directory,
        })
    }
}

/// Reshare payload carried by an application block.
///
/// For Vinaigrette, non-final blocks carry `None` and only the final block of each epoch
/// carries `Some(Payload::EpochInfo(...))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload<
    Pk: PublicKey,
    Sig: Signature = <Pk as commonware_cryptography::Verifier>::Signature,
    D: Directory<Pk> = Unit,
> {
    /// Next epoch's boundary artifact carried in the final block of an epoch.
    EpochInfo(EpochInfo<Pk, Sig, D>),
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> Payload<Pk, Sig, D> {
    /// Upper bound on encoded payload size for committees of at most `max_participants` members.
    pub fn max_encode_size(max_participants: NonZeroU32) -> usize {
        u8::MAX_ENCODE_SIZE + EpochInfo::<Pk, Sig, D>::max_encode_size(max_participants)
    }

    /// Returns the inner [`EpochInfo`] reference.
    pub const fn epoch_info(&self) -> &EpochInfo<Pk, Sig, D> {
        match self {
            Self::EpochInfo(info) => info,
        }
    }

    /// Consumes the payload and returns the inner [`EpochInfo`].
    pub fn into_epoch_info(self) -> EpochInfo<Pk, Sig, D> {
        match self {
            Self::EpochInfo(info) => info,
        }
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> Write for Payload<Pk, Sig, D> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::EpochInfo(info) => {
                0u8.write(writer);
                info.write(writer);
            }
        }
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> EncodeSize for Payload<Pk, Sig, D> {
    fn encode_size(&self) -> usize {
        match self {
            Self::EpochInfo(info) => u8::SIZE + info.encode_size(),
        }
    }
}

impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> Read for Payload<Pk, Sig, D> {
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::EpochInfo(EpochInfo::read_cfg(reader, max)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// Returns an upper bound on the encoded P2P payload size sent on the Vinaigrette reshare
/// acknowledgement/certificate subchannel for committees of at most `max_participants` members.
pub fn max_ack_payload_size<Sig: Signature>(max_participants: NonZeroU32) -> usize {
    let max: usize = Widen::widen(max_participants.get());
    let mask_max = MAX_U32_VARINT_SIZE + max.div_ceil(8);
    let ack_max = u8::MAX_ENCODE_SIZE + u32::MAX_ENCODE_SIZE + mask_max + Sig::MAX_ENCODE_SIZE;
    let cert_max = u8::MAX_ENCODE_SIZE
        + mask_max
        + ReshareCertificate::<Sig>::max_encode_size(max_participants);
    commonware_p2p::utils::mux::prefixed(ack_max.max(cert_max))
}

#[cfg(feature = "arbitrary")]
impl<Sig: Signature> arbitrary::Arbitrary<'_> for ReshareCertificate<Sig>
where
    Sig: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut pairs: Vec<(u32, Sig)> = u.arbitrary()?;
        pairs.sort_by_key(|(idx, _)| *idx);
        pairs.dedup_by_key(|(idx, _)| *idx);
        Ok(Self { signatures: pairs })
    }
}

#[cfg(feature = "arbitrary")]
impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> arbitrary::Arbitrary<'_>
    for EpochInfo<Pk, Sig, D>
where
    Pk: for<'a> arbitrary::Arbitrary<'a>,
    Sig: for<'a> arbitrary::Arbitrary<'a>,
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            outcome: u.arbitrary()?,
            epoch: u.arbitrary()?,
            cpk_hash: u.arbitrary()?,
            participants: u.arbitrary()?,
            players: u.arbitrary()?,
            next_players: u.arbitrary()?,
            dealer_mask: u.arbitrary()?,
            certificate: u.arbitrary()?,
            directory: u.arbitrary()?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<Pk: PublicKey, Sig: Signature, D: Directory<Pk>> arbitrary::Arbitrary<'_>
    for Payload<Pk, Sig, D>
where
    EpochInfo<Pk, Sig, D>: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::EpochInfo(u.arbitrary()?))
    }
}

/// Validates that a participant set is non-empty and within `max_participants_bound`.
pub(crate) fn validate_participants_set<Pk: PublicKey>(
    participants: &Set<Pk>,
    max_participants_bound: NonZeroU32,
) {
    assert!(
        !participants.is_empty(),
        "participants set must not be empty"
    );
    let max = max_participants_bound.get() as usize;
    assert!(
        participants.len() <= max,
        "participants set exceeds max_participants ({} > {max})",
        participants.len()
    );
    let _ = max_participants(participants.len());
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use crate::dkg::network::Addresses;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography::ed25519;

    commonware_conformance::conformance_tests! {
        CodecConformance<ReshareCertificate<ed25519::Signature>> => 8192,
        CodecConformance<EpochInfo<ed25519::PublicKey>> => 8192,
        CodecConformance<EpochInfo<ed25519::PublicKey, ed25519::Signature, Addresses<ed25519::PublicKey>>> => 8192,
        CodecConformance<Payload<ed25519::PublicKey>> => 8192,
        CodecConformance<Payload<ed25519::PublicKey, ed25519::Signature, Addresses<ed25519::PublicKey>>> => 8192,
    }
}

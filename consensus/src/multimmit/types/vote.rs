//! Raw vote and view-message protocol objects.

use super::{
    Attestation, DigestedLeader, Error, LeaderBlock, NullifyAttestation, Position,
    bounds::{
        MAX_U64_VARINT_SIZE, checked_product, checked_sum, encoded_len, encoded_vec,
        max_index_width,
    },
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        scheme::{NullifySignature, OrdinarySignature, Scheme},
        types::{ChainLimits, CodecConfig},
    },
    types::{Attributable, Epoch, Participant, Round, View},
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize as _, MaxEncodeSize as _, RangeCfg, Read,
    ReadExt, Write,
};
use commonware_cryptography::Digest;
use core::fmt;
use std::sync::{Arc, LazyLock};

/// Empty report transcript shared by the ordinary-round ballots of an epoch with closing views.
static EMPTY_REPORT: LazyLock<Arc<Bytes>> = LazyLock::new(Arc::default);

/// A bounded sequence of application commitments extending one voted position.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extension<D: Digest> {
    payloads: Vec<D>,
}

impl<D: Digest> fmt::Debug for Extension<D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Extension")
            .field("payload_count", &self.payloads.len())
            .finish()
    }
}

impl<D: Digest> Extension<D> {
    /// Creates an extension within `extension_bound`.
    pub fn new(payloads: Vec<D>, extension_bound: usize) -> Result<Self, Error> {
        if payloads.len() > extension_bound {
            return Err(Error::ExtensionLength);
        }

        Ok(Self { payloads })
    }

    /// Creates an empty extension.
    pub const fn empty() -> Self {
        Self {
            payloads: Vec::new(),
        }
    }

    /// Returns the extension's application commitments in path order.
    pub fn payloads(&self) -> &[D] {
        &self.payloads
    }

    /// Returns the number of commitments in the extension.
    pub const fn len(&self) -> usize {
        self.payloads.len()
    }

    /// Returns whether the extension is empty.
    pub const fn is_empty(&self) -> bool {
        self.payloads.is_empty()
    }

    /// Returns the largest encoding of an extension under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        encoded_vec(codec.extension_bound(), D::SIZE)
    }
}

impl<D: Digest> Write for Extension<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.payloads.write(buf);
    }
}

impl<D: Digest> Read for Extension<D> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, extension_bound: &usize) -> Result<Self, CodecError> {
        let payloads = Vec::<D>::read_cfg(buf, &(RangeCfg::from(0..=*extension_bound), ()))?;

        Self::new(payloads, *extension_bound)
            .map_err(|error| CodecError::Wrapped("Extension", error.into()))
    }
}

impl<D: Digest> EncodeSize for Extension<D> {
    fn encode_size(&self) -> usize {
        self.payloads.encode_size()
    }
}

/// One voter's choice for a leader block: its digest plus one position and one extension per
/// producer chain.
///
/// A ballot is always within the epoch's codec limits. [`VoteBody::for_leader`] and
/// [`VoteBody::valid_for`] check that its positions fit a particular leader block's proposals.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ballot<D: Digest> {
    leader: D,
    positions: Arc<[Position]>,
    extensions: Arc<[Extension<D>]>,
    // Present only for epochs with closing views. The bytes are native DA evidence and headers in
    // payment-chain order, preserved verbatim in a quorum.
    reports: Option<Arc<Bytes>>,
}

impl<D: Digest> Ballot<D> {
    /// Creates a ballot spanning every producer chain within `limits`.
    pub fn new(
        leader: D,
        positions: Vec<Position>,
        extensions: Vec<Extension<D>>,
        limits: CodecConfig,
    ) -> Result<Self, Error> {
        let ballot = Self {
            leader,
            positions: positions.into(),
            extensions: extensions.into(),
            reports: limits.report_limit().map(|_| Arc::clone(&EMPTY_REPORT)),
        };
        ballot.validate(limits)?;
        Ok(ballot)
    }

    /// Returns the voted-for leader-block digest.
    pub const fn leader(&self) -> D {
        self.leader
    }

    /// Returns one position per producer chain in chain order.
    pub fn positions(&self) -> &[Position] {
        &self.positions
    }

    /// Returns one extension per producer chain in chain order.
    pub fn extensions(&self) -> &[Extension<D>] {
        &self.extensions
    }

    /// Checks the chain count, positions, and extensions against `limits`.
    pub(super) fn validate(&self, limits: CodecConfig) -> Result<(), Error> {
        if self.positions.len() != limits.chains() || self.extensions.len() != limits.chains() {
            return Err(Error::ChainCount);
        }
        if self
            .positions
            .iter()
            .any(|position| position.get() as usize > limits.pipeline_depth())
        {
            return Err(Error::Position);
        }
        if self
            .extensions
            .iter()
            .any(|extension| extension.len() > limits.extension_bound())
        {
            return Err(Error::ExtensionLength);
        }
        Ok(())
    }

    /// Checks each chain's position and extension against that chain's own path limits.
    ///
    /// [`Self::validate`] bounds every chain by the largest limits of any chain.
    pub(super) fn validate_chain_limits(&self, limits: &ChainLimits) -> Result<(), Error> {
        if self.positions.len() != limits.len() || self.extensions.len() != limits.len() {
            return Err(Error::ChainCount);
        }
        let chains = self.positions.len();
        if chains <= crate::multimmit::simd::LANE_WIDTH {
            let mut pos_limits = [0u32; crate::multimmit::simd::LANE_WIDTH];
            for (i, limit) in limits.iter().enumerate() {
                pos_limits[i] = limit.pipeline_depth();
            }
            if !crate::multimmit::simd::positions_within_u32_limits(
                &self.positions,
                &pos_limits[..chains],
            ) {
                return Err(Error::Position);
            }
            for (extension, limit) in self.extensions.iter().zip(limits.iter()) {
                if extension.len() > limit.extension_bound() as usize {
                    return Err(Error::ExtensionLength);
                }
            }
            return Ok(());
        }
        for ((position, extension), limits) in self
            .positions
            .iter()
            .zip(self.extensions.iter())
            .zip(limits.iter())
        {
            if position.get() > limits.pipeline_depth() {
                return Err(Error::Position);
            }
            if extension.len() > limits.extension_bound() as usize {
                return Err(Error::ExtensionLength);
            }
        }
        Ok(())
    }

    /// Returns whether every position and extension fits `leader`'s proposals.
    fn fits<S: Scheme>(&self, leader: &LeaderBlock<S, D>) -> bool {
        paths_valid_for(leader, &self.positions, &self.extensions)
    }

    /// Returns the largest encoding of a ballot under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        let chains = codec.chains();
        checked_sum(&[
            D::SIZE,
            encoded_vec(chains, encoded_len(codec.pipeline_depth())?)?,
            encoded_vec(chains, Extension::<D>::max_encode_size(codec)?)?,
            codec.report_size()?,
        ])
    }
}

impl<D: Digest> Write for Ballot<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.leader.write(buf);
        self.positions().write(buf);
        self.extensions().write(buf);
        if let Some(reports) = &self.reports {
            reports.write(buf);
        }
    }
}

impl<D: Digest> Read for Ballot<D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, limits: &Self::Cfg) -> Result<Self, CodecError> {
        let leader = D::read(buf)?;
        let exact_chains = RangeCfg::exact(limits.chains());
        let positions = Vec::<Position>::read_cfg(buf, &(exact_chains, ()))?;
        let extensions =
            Vec::<Extension<D>>::read_cfg(buf, &(exact_chains, limits.extension_bound()))?;
        let mut ballot = Self::new(leader, positions, extensions, *limits)
            .map_err(|error| CodecError::Wrapped("Ballot", error.into()))?;
        if let Some(limit) = limits.report_limit() {
            let report = Bytes::read_cfg(buf, &RangeCfg::from(0..=limit))?;
            if !report.is_empty() {
                ballot.reports = Some(Arc::new(report));
            }
        }
        Ok(ballot)
    }
}

impl<D: Digest> EncodeSize for Ballot<D> {
    fn encode_size(&self) -> usize {
        self.leader.encode_size()
            + self.positions().encode_size()
            + self.extensions().encode_size()
            + self.reports.as_ref().map_or(0, |r| r.encode_size())
    }
}

/// The subject of one Multimmit participation vote: a ballot cast in a live round.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VoteBody<D: Digest> {
    round: Round,
    ballot: Ballot<D>,
}

impl<D: Digest> VoteBody<D> {
    /// Creates a structurally bounded vote body spanning every producer chain.
    ///
    /// Use [`Self::for_leader`] when the leader block is available so positions are also checked
    /// against their corresponding proposal lengths.
    pub fn new(
        round: Round,
        leader: D,
        positions: Vec<Position>,
        extensions: Vec<Extension<D>>,
        limits: CodecConfig,
    ) -> Result<Self, Error> {
        let body = Self {
            round,
            ballot: Ballot {
                leader,
                positions: positions.into(),
                extensions: extensions.into(),
                reports: limits.report_limit().map(|_| Arc::clone(&EMPTY_REPORT)),
            },
        };
        body.validate(limits)?;
        Ok(body)
    }

    /// Casts an already bounded `ballot` in `round`.
    pub(crate) fn from_ballot(round: Round, ballot: Ballot<D>) -> Result<Self, Error> {
        if round.view().is_zero() {
            return Err(Error::GenesisView);
        }
        Ok(Self { round, ballot })
    }

    /// Creates a vote body for `leader` and checks every proposal-relative position.
    pub fn for_leader<S: Scheme>(
        leader: DigestedLeader<'_, S, D>,
        positions: Vec<Position>,
        extensions: Vec<Extension<D>>,
        limits: CodecConfig,
    ) -> Result<Self, Error> {
        let block = leader.block();
        let body = Self::new(
            block.round(),
            leader.digest(),
            positions,
            extensions,
            limits,
        )?;
        if !body.ballot.fits(block) {
            return Err(Error::Position);
        }
        Ok(body)
    }

    /// Returns whether this body votes for `leader` in its round and all positions fit its
    /// proposals.
    pub fn valid_for<S: Scheme>(&self, leader: DigestedLeader<'_, S, D>) -> bool {
        self.round == leader.block().round()
            && self.ballot.leader == leader.digest()
            && self.ballot.fits(leader.block())
    }

    /// Returns the vote's round.
    pub const fn round(&self) -> Round {
        self.round
    }

    /// Returns the signed closing transcript in payment-chain order, or `None` when the vote
    /// carries no report.
    pub fn reports(&self) -> Option<&Bytes> {
        self.ballot.reports.as_deref().filter(|r| !r.is_empty())
    }

    pub(crate) fn with_reports(mut self, reports: Bytes) -> Self {
        self.ballot.reports = Some(Arc::new(reports));
        self
    }

    /// Returns whether the vote matches its phase under `codec`.
    ///
    /// A vote in a closing view carries a nonempty report within the limit, every position at
    /// zero, and no extensions. Any other vote carries no report.
    pub(crate) fn valid_phase(&self, codec: CodecConfig) -> bool {
        if self.ballot.reports.is_some() != codec.report_limit().is_some() {
            return false;
        }
        if !codec.closing(self.view()) {
            return self.reports().is_none();
        }
        self.reports()
            .is_some_and(|r| r.len() <= codec.report_limit().unwrap_or_default())
            && self.positions().iter().all(|p| p.get() == 0)
            && self.extensions().iter().all(Extension::is_empty)
    }

    /// Returns the ballot cast by this vote.
    pub const fn ballot(&self) -> &Ballot<D> {
        &self.ballot
    }

    /// Returns the voted-for leader-block digest.
    pub const fn leader(&self) -> D {
        self.ballot.leader
    }

    /// Returns one position per producer chain in chain order.
    pub fn positions(&self) -> &[Position] {
        self.ballot.positions()
    }

    /// Returns one extension per producer chain in chain order.
    pub fn extensions(&self) -> &[Extension<D>] {
        self.ballot.extensions()
    }

    pub(crate) fn validate(&self, limits: CodecConfig) -> Result<(), Error> {
        if self.round.view().is_zero() {
            return Err(Error::GenesisView);
        }
        self.ballot.validate(limits)
    }

    /// Checks each chain's position and extension against that chain's own path limits.
    pub(crate) fn validate_chain_limits(&self, limits: &ChainLimits) -> Result<(), Error> {
        self.ballot.validate_chain_limits(limits)
    }

    /// Returns the largest encoding of a vote body under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        checked_sum(&[
            checked_product(2, MAX_U64_VARINT_SIZE)?,
            Ballot::<D>::max_encode_size(codec)?,
        ])
    }
}

/// Returns whether `positions` and `extensions` cover every chain of `leader`, each position stays
/// within its proposal, and no path overflows the chain height.
pub(super) fn paths_valid_for<S: Scheme, D: Digest>(
    leader: &LeaderBlock<S, D>,
    positions: &[Position],
    extensions: &[Extension<D>],
) -> bool {
    if positions.len() != leader.proposals().len() || positions.len() != extensions.len() {
        return false;
    }

    positions
        .iter()
        .zip(extensions)
        .zip(leader.proposals())
        .all(|((position, extension), proposal)| {
            if position.get() as usize > proposal.len() {
                return false;
            }

            proposal
                .anchor()
                .height()
                .get()
                .checked_add(u64::from(position.get()))
                .and_then(|height| height.checked_add(extension.len() as u64))
                .is_some()
        })
}

impl<D: Digest> Epochable for VoteBody<D> {
    fn epoch(&self) -> Epoch {
        self.round.epoch()
    }
}

impl<D: Digest> Viewable for VoteBody<D> {
    fn view(&self) -> View {
        self.round.view()
    }
}

impl<D: Digest> Write for VoteBody<D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.round.write(buf);
        self.ballot.write(buf);
    }
}

impl<D: Digest> Read for VoteBody<D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, limits: &Self::Cfg) -> Result<Self, CodecError> {
        let round = Round::read(buf)?;
        let ballot = Ballot::read_cfg(buf, limits)?;
        Self::from_ballot(round, ballot)
            .map_err(|error| CodecError::Wrapped("VoteBody", error.into()))
    }
}

impl<D: Digest> EncodeSize for VoteBody<D> {
    fn encode_size(&self) -> usize {
        self.round.encode_size() + self.ballot.encode_size()
    }
}

/// One attributed vote over a complete vote body.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Vote<S: Scheme, D: Digest> {
    body: VoteBody<D>,
    attestation: Attestation<S>,
}

impl<S: Scheme, D: Digest> Vote<S, D> {
    /// Creates an unverified attributed vote.
    pub const fn new(body: VoteBody<D>, attestation: Attestation<S>) -> Self {
        Self { body, attestation }
    }

    /// Returns the complete participation subject.
    pub const fn body(&self) -> &VoteBody<D> {
        &self.body
    }

    /// Returns the vote attestation.
    pub const fn attestation(&self) -> &Attestation<S> {
        &self.attestation
    }

    /// Returns the largest encoding of a vote under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        checked_sum(&[
            VoteBody::<D>::max_encode_size(codec)?,
            max_index_width(codec.participants())?,
            OrdinarySignature::<S>::SIZE,
        ])
    }
}

impl<S: Scheme, D: Digest> Epochable for Vote<S, D> {
    fn epoch(&self) -> Epoch {
        self.body.epoch()
    }
}

impl<S: Scheme, D: Digest> Attributable for Vote<S, D> {
    fn signer(&self) -> Participant {
        self.attestation.signer
    }
}

impl<S: Scheme, D: Digest> Viewable for Vote<S, D> {
    fn view(&self) -> View {
        self.body.view()
    }
}

impl<S: Scheme, D: Digest> Write for Vote<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.body.write(buf);
        self.attestation.write(buf);
    }
}

impl<S: Scheme, D: Digest> Read for Vote<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, limits: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self::new(
            VoteBody::read_cfg(buf, limits)?,
            ReadExt::read(buf)?,
        ))
    }
}

impl<S: Scheme, D: Digest> EncodeSize for Vote<S, D> {
    fn encode_size(&self) -> usize {
        self.body.encode_size() + self.attestation.encode_size()
    }
}

/// A signed abstention that counts toward a V-QC's accounted-message quorum.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NoVote<S: Scheme> {
    round: Round,
    attestation: Attestation<S>,
}

impl<S: Scheme> NoVote<S> {
    /// Creates an attributed abstention for a live round.
    ///
    /// This constructor does not verify the signature.
    pub fn new(round: Round, attestation: Attestation<S>) -> Result<Self, Error> {
        if round.view().is_zero() {
            return Err(Error::GenesisView);
        }

        Ok(Self { round, attestation })
    }

    /// Returns the abstention's round.
    pub const fn round(&self) -> Round {
        self.round
    }

    /// Returns the abstention attestation.
    pub const fn attestation(&self) -> &Attestation<S> {
        &self.attestation
    }

    /// Returns the largest encoding of a novote under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        checked_sum(&[
            checked_product(2, MAX_U64_VARINT_SIZE)?,
            max_index_width(codec.participants())?,
            OrdinarySignature::<S>::SIZE,
        ])
    }
}

impl<S: Scheme> Epochable for NoVote<S> {
    fn epoch(&self) -> Epoch {
        self.round.epoch()
    }
}

impl<S: Scheme> Attributable for NoVote<S> {
    fn signer(&self) -> Participant {
        self.attestation.signer
    }
}

impl<S: Scheme> Viewable for NoVote<S> {
    fn view(&self) -> View {
        self.round.view()
    }
}

impl<S: Scheme> Write for NoVote<S> {
    fn write(&self, buf: &mut impl BufMut) {
        self.round.write(buf);
        self.attestation.write(buf);
    }
}

impl<S: Scheme> Read for NoVote<S> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Self::new(Round::read(buf)?, ReadExt::read(buf)?)
            .map_err(|error| CodecError::Wrapped("NoVote", error.into()))
    }
}

impl<S: Scheme> EncodeSize for NoVote<S> {
    fn encode_size(&self) -> usize {
        self.round.encode_size() + self.attestation.encode_size()
    }
}

/// A signed request to nullify a live round.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nullify<S: Scheme> {
    round: Round,
    attestation: NullifyAttestation<S>,
}

impl<S: Scheme> Nullify<S> {
    /// Creates an attributed nullification request for a live round.
    ///
    /// This constructor does not verify the signature.
    pub fn new(round: Round, attestation: NullifyAttestation<S>) -> Result<Self, Error> {
        if round.view().is_zero() {
            return Err(Error::GenesisView);
        }

        Ok(Self { round, attestation })
    }

    /// Returns the nullification request's round.
    pub const fn round(&self) -> Round {
        self.round
    }

    /// Returns the nullification attestation.
    pub const fn attestation(&self) -> &NullifyAttestation<S> {
        &self.attestation
    }

    /// Returns the largest encoding of a nullify share under `codec`.
    pub(super) fn max_encode_size(codec: CodecConfig) -> Option<usize> {
        checked_sum(&[
            checked_product(2, MAX_U64_VARINT_SIZE)?,
            max_index_width(codec.participants())?,
            NullifySignature::<S>::MAX_ENCODE_SIZE,
        ])
    }
}

impl<S: Scheme> Epochable for Nullify<S> {
    fn epoch(&self) -> Epoch {
        self.round.epoch()
    }
}

impl<S: Scheme> Attributable for Nullify<S> {
    fn signer(&self) -> Participant {
        self.attestation.signer
    }
}

impl<S: Scheme> Viewable for Nullify<S> {
    fn view(&self) -> View {
        self.round.view()
    }
}

impl<S: Scheme> Write for Nullify<S> {
    fn write(&self, buf: &mut impl BufMut) {
        self.round.write(buf);
        self.attestation.write(buf);
    }
}

impl<S: Scheme> Read for Nullify<S> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Self::new(Round::read(buf)?, ReadExt::read(buf)?)
            .map_err(|error| CodecError::Wrapped("Nullify", error.into()))
    }
}

impl<S: Scheme> EncodeSize for Nullify<S> {
    fn encode_size(&self) -> usize {
        self.round.encode_size() + self.attestation.encode_size()
    }
}

/// A fully attributed but cryptographically unverified vote or abstention.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ViewMessage<S: Scheme, D: Digest> {
    /// A complete vote.
    Vote(Vote<S, D>),
    /// A complete signed abstention.
    NoVote(NoVote<S>),
}

impl<S: Scheme, D: Digest> Epochable for ViewMessage<S, D> {
    fn epoch(&self) -> Epoch {
        match self {
            Self::Vote(vote) => vote.epoch(),
            Self::NoVote(no_vote) => no_vote.epoch(),
        }
    }
}

impl<S: Scheme, D: Digest> Attributable for ViewMessage<S, D> {
    fn signer(&self) -> Participant {
        match self {
            Self::Vote(vote) => vote.signer(),
            Self::NoVote(no_vote) => no_vote.signer(),
        }
    }
}

impl<S: Scheme, D: Digest> Viewable for ViewMessage<S, D> {
    fn view(&self) -> View {
        match self {
            Self::Vote(vote) => vote.view(),
            Self::NoVote(no_vote) => no_vote.view(),
        }
    }
}

impl<S: Scheme, D: Digest> Write for ViewMessage<S, D> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Vote(vote) => {
                0u8.write(buf);
                vote.write(buf);
            }
            Self::NoVote(no_vote) => {
                1u8.write(buf);
                no_vote.write(buf);
            }
        }
    }
}

impl<S: Scheme, D: Digest> Read for ViewMessage<S, D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, limits: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Vote(Vote::read_cfg(buf, limits)?)),
            1 => Ok(Self::NoVote(NoVote::read(buf)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl<S: Scheme, D: Digest> EncodeSize for ViewMessage<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Vote(vote) => vote.encode_size(),
            Self::NoVote(no_vote) => no_vote.encode_size(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            mocks::FnDsa,
            types::{Anchor, BlockRef, CertificateId, ChainId, ChainProposal, PathLimits},
        },
        types::Height,
    };
    use commonware_codec::{Decode, Encode};
    use commonware_cryptography::{Hasher, Sha256, sha256};
    use commonware_cryptography_fn_dsa::FnDsa1024;

    fn digest(label: &[u8]) -> sha256::Digest {
        Sha256::hash(&[label])
    }

    fn codec_config() -> CodecConfig {
        CodecConfig::new(2, 2, PathLimits::new(2, 1)).unwrap()
    }

    fn leader() -> LeaderBlock<FnDsa<FnDsa1024>, sha256::Digest> {
        let limits = codec_config();
        let proposals = [2usize, 1]
            .into_iter()
            .enumerate()
            .map(|(index, payload_count)| {
                let chain = ChainId::new(index as u32);
                let anchor = Anchor::Tip(BlockRef::new(chain, Height::zero(), digest(b"anchor")));
                let payloads = (0..payload_count)
                    .map(|payload| digest(&payload.to_be_bytes()))
                    .collect();
                ChainProposal::new(chain, anchor, payloads, limits.pipeline_depth()).unwrap()
            })
            .collect();

        LeaderBlock::new(
            Round::new(Epoch::new(7), View::new(1)),
            CertificateId::new(digest(b"parent")),
            digest(b"history"),
            proposals,
            limits,
        )
        .unwrap()
    }

    #[test]
    fn extension_codec_enforces_bound() {
        let extension = Extension::new(vec![digest(b"payload")], 1).unwrap();
        assert_eq!(
            Extension::<sha256::Digest>::decode_cfg(extension.encode(), &1).unwrap(),
            extension
        );
        assert_eq!(
            Extension::new(vec![digest(b"1"), digest(b"2")], 1).unwrap_err(),
            Error::ExtensionLength
        );
    }

    #[test]
    fn vote_body_checks_positions_against_leader() {
        let leader = leader();
        let limits = codec_config();
        let extensions = vec![Extension::empty(), Extension::empty()];

        let valid = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&leader),
            vec![Position::new(2), Position::new(1)],
            extensions.clone(),
            limits,
        )
        .unwrap();
        assert!(valid.valid_for(DigestedLeader::new::<Sha256>(&leader)));

        assert_eq!(
            VoteBody::for_leader(
                DigestedLeader::new::<Sha256>(&leader),
                vec![Position::new(3), Position::new(1)],
                extensions,
                limits
            )
            .unwrap_err(),
            Error::Position
        );

        assert_eq!(
            VoteBody::new(
                leader.round(),
                leader.digest::<Sha256>(),
                vec![Position::new(3), Position::new(0)],
                vec![Extension::empty(), Extension::empty()],
                limits,
            )
            .unwrap_err(),
            Error::Position
        );
    }

    #[test]
    fn decode_errors_keep_the_protocol_source() {
        let encoded = (
            Epoch::new(7),
            View::new(1),
            digest(b"leader"),
            vec![Position::new(3), Position::new(0)],
            vec![Extension::<sha256::Digest>::empty(), Extension::empty()],
        )
            .encode();
        let error = VoteBody::<sha256::Digest>::decode_cfg(encoded, &codec_config()).unwrap_err();
        let CodecError::Wrapped(context, source) = error else {
            panic!("decode error must wrap a protocol error, got {error:?}");
        };
        assert_eq!(context, "Ballot");
        assert_eq!(source.downcast_ref::<Error>(), Some(&Error::Position));
    }

    #[test]
    fn ballot_checks_codec_limits_and_encodes_after_the_round() {
        let limits = codec_config();
        let leader = digest(b"leader");

        // Construction rejects a wrong chain count, a deep position, and a long extension.
        assert_eq!(
            Ballot::new(
                leader,
                vec![Position::new(0)],
                vec![Extension::empty()],
                limits
            )
            .unwrap_err(),
            Error::ChainCount
        );
        assert_eq!(
            Ballot::new(
                leader,
                vec![Position::new(3), Position::new(0)],
                vec![Extension::empty(); 2],
                limits,
            )
            .unwrap_err(),
            Error::Position
        );
        let long = Extension::new(vec![digest(b"1"), digest(b"2")], 2).unwrap();
        assert_eq!(
            Ballot::new(
                leader,
                vec![Position::new(0); 2],
                vec![long, Extension::empty()],
                limits,
            )
            .unwrap_err(),
            Error::ExtensionLength
        );

        // A valid ballot round-trips and encodes after the round in a vote body.
        let ballot = Ballot::new(
            leader,
            vec![Position::new(1), Position::new(0)],
            vec![Extension::empty(); 2],
            limits,
        )
        .unwrap();
        assert_eq!(
            Ballot::<sha256::Digest>::decode_cfg(ballot.encode(), &limits).unwrap(),
            ballot
        );
        let round = Round::new(Epoch::new(7), View::new(1));
        let body = VoteBody::from_ballot(round, ballot.clone()).unwrap();
        let mut expected = round.encode().to_vec();
        expected.extend_from_slice(&ballot.encode());
        assert_eq!(body.encode().as_ref(), expected.as_slice());

        // Casting in view zero is rejected.
        assert_eq!(
            VoteBody::from_ballot(Round::new(Epoch::new(7), View::zero()), ballot).unwrap_err(),
            Error::GenesisView
        );
    }

    #[test]
    fn digested_leader_binds_the_voted_digest() {
        let leader = leader();
        let digested = DigestedLeader::new::<Sha256>(&leader);
        assert_eq!(digested.digest(), leader.digest::<Sha256>());
        let body = VoteBody::for_leader(
            digested,
            vec![Position::new(2), Position::new(1)],
            vec![Extension::empty(), Extension::empty()],
            codec_config(),
        )
        .unwrap();
        assert_eq!(body.leader(), digested.digest());
        assert!(body.valid_for(digested));
        assert!(!body.valid_for(DigestedLeader::with_digest(&leader, digest(b"other"))));
    }

    #[test]
    fn vote_body_rejects_wrong_chain_count() {
        let leader = leader();
        assert_eq!(
            VoteBody::new(
                leader.round(),
                leader.digest::<Sha256>(),
                vec![Position::new(0)],
                vec![Extension::empty()],
                codec_config(),
            )
            .unwrap_err(),
            Error::ChainCount
        );
    }

    #[test]
    fn vote_body_rejects_extension_height_overflow() {
        let limits = codec_config();
        let proposals = (0..limits.chains())
            .map(|index| {
                let chain = ChainId::new(index as u32);
                ChainProposal::<FnDsa<FnDsa1024>, _>::new(
                    chain,
                    Anchor::Tip(BlockRef::new(
                        chain,
                        Height::new(u64::MAX),
                        digest(b"anchor"),
                    )),
                    Vec::new(),
                    limits.pipeline_depth(),
                )
                .unwrap()
            })
            .collect();
        let leader = LeaderBlock::new(
            Round::new(Epoch::new(7), View::new(1)),
            CertificateId::new(digest(b"parent")),
            digest(b"history"),
            proposals,
            limits,
        )
        .unwrap();
        let extensions = vec![
            Extension::new(vec![digest(b"next")], limits.extension_bound()).unwrap(),
            Extension::empty(),
        ];

        assert_eq!(
            VoteBody::for_leader(
                DigestedLeader::new::<Sha256>(&leader),
                vec![Position::new(0); limits.chains()],
                extensions,
                limits
            )
            .unwrap_err(),
            Error::Position
        );
    }

    #[test]
    fn vote_body_codec_round_trips_structural_bounds() {
        let leader = leader();
        let limits = codec_config();
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&leader),
            vec![Position::new(1), Position::new(0)],
            vec![
                Extension::new(vec![digest(b"extension")], 1).unwrap(),
                Extension::empty(),
            ],
            limits,
        )
        .unwrap();

        // The body round-trips and stays valid for its leader.
        let decoded = VoteBody::<sha256::Digest>::decode_cfg(body.encode(), &limits).unwrap();
        assert_eq!(decoded, body);
        assert!(decoded.valid_for(DigestedLeader::new::<Sha256>(&leader)));

        // The encoding is the round followed by the leader, positions, and extensions.
        let encoded_vectors = (
            body.epoch(),
            body.view(),
            body.leader(),
            body.positions().to_vec(),
            body.extensions().to_vec(),
        )
            .encode();
        assert_eq!(body.encode(), encoded_vectors);

        // Clones share the position and extension storage.
        let cloned = body.clone();
        assert!(core::ptr::eq(body.positions(), cloned.positions()));
        assert!(core::ptr::eq(body.extensions(), cloned.extensions()));
        drop(body);
        assert_eq!(cloned.encode(), decoded.encode());
    }
}

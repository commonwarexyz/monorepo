//! Core types, wire statement batches, and journal records for signature-free Simplex.

#[cfg(feature = "arbitrary")]
use crate::simplex::unsigned::scheme::ArbitrarySignature;
use crate::{
    Epochable, Viewable,
    simplex::{
        types::{Finalization, Proposal},
        unsigned::scheme::{
            Certificate, FinalizeSignature, Finalizer, Never, Scheme, Signature, Unsigned,
        },
    },
    types::{Epoch, Round, View},
};
#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary as _;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, RangeCfg, Read, ReadExt, Write,
    util::max_items_size,
};
use commonware_cryptography::{
    Digest, Hasher as _, PublicKey, Sha256, sha256::Digest as Sha256Digest,
};
use commonware_utils::bitmap::BitMap;
use core::fmt::{self, Display, Formatter};

/// Domain separator for hash-chained candidate identifiers.
const CANDIDATE_ID_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_CANDIDATE_ID";

/// Maximum number of future views above the current view in which a peer's volatile votes are
/// tracked. First `Notarize` votes that replay restored from own `Echo` and `Fast` records are
/// kept outside this budget.
pub const FUTURE_VIEW_BUDGET: usize = 16;

/// Maximum number of statements carried in a single wire [`Batch`].
pub const MAX_BATCH_SIZE: usize = 64;

/// Maximum distinct `Echo` candidates accepted per sender in a single view.
pub const MAX_ECHO_PER_SENDER: usize = 3;

/// Maximum distinct `Notarized` candidates accepted per sender in a single view.
pub const MAX_NOTARIZED_PER_SENDER: usize = 8;

/// Maximum number of views covered by a single [`NullifiedBitmap`] statement.
pub const MAX_NULLIFIED_BITMAP_VIEWS: usize = 4096;

/// Maximum number of recent `Finalized` statements retained per sender.
pub const FINALIZED_STATEMENTS_PER_SENDER: usize = 4;

/// Maximum number of summary batches sent to each peer in one emission (a `t_s` tick or a view
/// timeout).
pub const MAX_SUMMARY_BATCHES_PER_TICK: usize = 4;

/// Fixed-width SHA-256 identifier of a [`Candidate`].
///
/// Identifiers hash-chain through `parent_id`, pinning a candidate and its entire ancestry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Id(Sha256Digest);

impl Default for Id {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Id {
    /// The 32-byte all-zero identifier used as the `parent_id` of genesis.
    pub const ZERO: Self = Self(Sha256Digest::EMPTY);

    /// Wraps a raw SHA-256 digest as a candidate identifier.
    pub const fn new(digest: Sha256Digest) -> Self {
        Self(digest)
    }

    /// Returns the 32-byte domain-separated SHA-256 candidate hash.
    pub const fn digest(&self) -> Sha256Digest {
        self.0
    }
}

impl AsRef<[u8]> for Id {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Display for Id {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

impl FixedSize for Id {
    const SIZE: usize = Sha256Digest::SIZE;
}

impl Write for Id {
    fn write(&self, writer: &mut impl BufMut) {
        self.0.write(writer);
    }
}

impl Read for Id {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        Ok(Self(Sha256Digest::read(reader)?))
    }
}

/// A candidate value voted on in a view.
///
/// Unlike signed Simplex proposals, a view in signature-free Simplex can have more than one
/// notarized candidate. Carrying `parent_id` alongside `parent_view` uniquely pins the chosen
/// parent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Candidate<D: Digest> {
    /// Round (epoch and view) of this candidate.
    pub round: Round,
    /// View of the parent candidate.
    pub parent_view: View,
    /// Hash-chained identifier of the parent candidate.
    pub parent_id: Id,
    /// Application payload digest.
    pub payload: D,
}

impl<D: Digest> Candidate<D> {
    /// Constructs a candidate. R2 checks that a proposal names an earlier parent view.
    pub const fn new(round: Round, parent_view: View, parent_id: Id, payload: D) -> Self {
        Self {
            round,
            parent_view,
            parent_id,
            payload,
        }
    }

    /// Constructs the genesis candidate for `epoch` and `payload`.
    ///
    /// Genesis occupies view 0 with `parent_view = 0` and `parent_id = Id::ZERO`. No other valid
    /// candidate can occupy view 0 because notarization requires `parent_view < view`.
    pub const fn genesis(epoch: Epoch, payload: D) -> Self {
        Self {
            round: Round::new(epoch, View::zero()),
            parent_view: View::zero(),
            parent_id: Id::ZERO,
            payload,
        }
    }

    /// Computes the fixed-width, domain-separated SHA-256 identifier of this candidate.
    ///
    /// Layout: `CANDIDATE_ID_DOMAIN || epoch_be || view_be || parent_view_be || parent_id || payload`.
    pub fn id(&self) -> Id {
        let epoch = self.round.epoch().get().to_be_bytes();
        let view = self.round.view().get().to_be_bytes();
        let parent_view = self.parent_view.get().to_be_bytes();
        Id(Sha256::hash(&[
            CANDIDATE_ID_DOMAIN,
            &epoch,
            &view,
            &parent_view,
            self.parent_id.as_ref(),
            self.payload.as_ref(),
        ]))
    }

    /// Converts this candidate to the shared [`Proposal`] representation used by `Activity`.
    pub const fn proposal(&self) -> Proposal<D> {
        Proposal::new(self.round, self.parent_view, self.payload)
    }
}

impl<D: Digest> Epochable for Candidate<D> {
    fn epoch(&self) -> Epoch {
        self.round.epoch()
    }
}

impl<D: Digest> Viewable for Candidate<D> {
    fn view(&self) -> View {
        self.round.view()
    }
}

impl<D: Digest> Write for Candidate<D> {
    fn write(&self, writer: &mut impl BufMut) {
        self.round.write(writer);
        self.parent_view.write(writer);
        self.parent_id.write(writer);
        self.payload.write(writer);
    }
}

impl<D: Digest> EncodeSize for Candidate<D> {
    fn encode_size(&self) -> usize {
        self.round.encode_size()
            + self.parent_view.encode_size()
            + self.parent_id.encode_size()
            + self.payload.encode_size()
    }
}

impl<D: Digest> MaxEncodeSize for Candidate<D> {
    const MAX_ENCODE_SIZE: usize =
        Round::MAX_ENCODE_SIZE + View::MAX_ENCODE_SIZE + Id::SIZE + D::SIZE;
}

impl<D: Digest> Read for Candidate<D> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let round = Round::read(reader)?;
        if round.view().get() == u64::MAX {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::Candidate",
                "view cannot be u64::MAX",
            ));
        }
        let parent_view = View::read(reader)?;
        if parent_view.get() == u64::MAX {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::Candidate",
                "parent view cannot be u64::MAX",
            ));
        }
        let parent_id = Id::read(reader)?;
        let payload = D::read(reader)?;
        Ok(Self {
            round,
            parent_view,
            parent_id,
            payload,
        })
    }
}

#[cfg(feature = "arbitrary")]
fn arbitrary_valid_view(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<View> {
    let raw = u.arbitrary::<u64>()?;
    Ok(View::new(if raw == u64::MAX { u64::MAX - 1 } else { raw }))
}

#[cfg(feature = "arbitrary")]
fn arbitrary_valid_round(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Round> {
    Ok(Round::new(Epoch::arbitrary(u)?, arbitrary_valid_view(u)?))
}

#[cfg(feature = "arbitrary")]
impl<D: Digest> arbitrary::Arbitrary<'_> for Candidate<D>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            round: arbitrary_valid_round(u)?,
            parent_view: arbitrary_valid_view(u)?,
            parent_id: Id::arbitrary(u)?,
            payload: D::arbitrary(u)?,
        })
    }
}

/// Consensus vote cast by a participant (six vote kinds, journaled before sending).
///
/// Attribution comes from the authenticated peer channel. In the pure variant (`S = Signature`)
/// every vote carries zero signature bytes. In the signed-finalize variant `Finalize` carries
/// the sender's signature over `c.id()`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Vote<D: Digest, S = Signature> {
    /// Grade-1 vote endorsing a candidate. The leader's own `Notarize` is its proposal.
    Notarize(Candidate<D>),
    /// Grade-2 amplification vote for a candidate.
    Echo(Candidate<D>),
    /// Grade-3 vote confirming a candidate reached grade-2 quorum or weak grade-3 support.
    Notarized(Candidate<D>),
    /// Grade-2 bottom vote cast on a local timeout trigger in the current view.
    Nullify(Round),
    /// Grade-3 bottom vote confirming a view reached nullification support.
    Nullified(Round),
    /// Finality lock vote for a certified candidate with `fast` or `notarized` support.
    Finalize(Candidate<D>, S),
}

impl<D: Digest, S> Vote<D, S> {
    /// Returns the round of this vote, whose view selects its journal section.
    pub const fn round(&self) -> Round {
        match self {
            Self::Notarize(c) | Self::Echo(c) | Self::Notarized(c) | Self::Finalize(c, _) => {
                c.round
            }
            Self::Nullify(r) | Self::Nullified(r) => *r,
        }
    }

    /// Returns the candidate carried by this vote, or `None` for bottom votes.
    pub const fn candidate(&self) -> Option<&Candidate<D>> {
        match self {
            Self::Notarize(c) | Self::Echo(c) | Self::Notarized(c) | Self::Finalize(c, _) => {
                Some(c)
            }
            Self::Nullify(_) | Self::Nullified(_) => None,
        }
    }
}

impl<D: Digest, S> Epochable for Vote<D, S> {
    fn epoch(&self) -> Epoch {
        self.round().epoch()
    }
}

impl<D: Digest, S> Viewable for Vote<D, S> {
    fn view(&self) -> View {
        self.round().view()
    }
}

impl<D: Digest, S: Write> Write for Vote<D, S> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Notarize(c) => {
                0u8.write(writer);
                c.write(writer);
            }
            Self::Echo(c) => {
                1u8.write(writer);
                c.write(writer);
            }
            Self::Notarized(c) => {
                2u8.write(writer);
                c.write(writer);
            }
            Self::Nullify(r) => {
                3u8.write(writer);
                r.write(writer);
            }
            Self::Nullified(r) => {
                4u8.write(writer);
                r.write(writer);
            }
            Self::Finalize(c, sig) => {
                5u8.write(writer);
                c.write(writer);
                sig.write(writer);
            }
        }
    }
}

impl<D: Digest, S: EncodeSize> EncodeSize for Vote<D, S> {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Notarize(c) | Self::Echo(c) | Self::Notarized(c) => c.encode_size(),
                Self::Finalize(c, sig) => c.encode_size() + sig.encode_size(),
                Self::Nullify(r) | Self::Nullified(r) => r.encode_size(),
            }
    }
}

impl<D: Digest, S: FinalizeSignature> MaxEncodeSize for Vote<D, S> {
    const MAX_ENCODE_SIZE: usize = u8::SIZE + Candidate::<D>::MAX_ENCODE_SIZE + S::SIZE;
}

impl<D: Digest, S: Read<Cfg = ()>> Read for Vote<D, S> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let tag = u8::read(reader)?;
        match tag {
            0 => Ok(Self::Notarize(Candidate::read(reader)?)),
            1 => Ok(Self::Echo(Candidate::read(reader)?)),
            2 => Ok(Self::Notarized(Candidate::read(reader)?)),
            3 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Vote",
                        "view cannot be u64::MAX",
                    ));
                }
                Ok(Self::Nullify(round))
            }
            4 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Vote",
                        "view cannot be u64::MAX",
                    ));
                }
                Ok(Self::Nullified(round))
            }
            5 => {
                let candidate = Candidate::read(reader)?;
                let signature = S::read(reader)?;
                Ok(Self::Finalize(candidate, signature))
            }
            _ => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest, S> arbitrary::Arbitrary<'_> for Vote<D, S>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    S: ArbitrarySignature,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=5)? {
            0 => Ok(Self::Notarize(Candidate::arbitrary(u)?)),
            1 => Ok(Self::Echo(Candidate::arbitrary(u)?)),
            2 => Ok(Self::Notarized(Candidate::arbitrary(u)?)),
            3 => Ok(Self::Nullify(arbitrary_valid_round(u)?)),
            4 => Ok(Self::Nullified(arbitrary_valid_round(u)?)),
            _ => Ok(Self::Finalize(
                Candidate::arbitrary(u)?,
                S::arbitrary_signature(u)?,
            )),
        }
    }
}

/// Compact bitmap of own `Nullified` votes sent in periodic summaries.
///
/// Bit `i` set means the sender holds `Nullified(Round::new(epoch, base + i))`.
/// Each bitmap covers `1..=MAX_NULLIFIED_BITMAP_VIEWS` non-zero views and has at least one bit set.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NullifiedBitmap {
    /// Epoch of the nullified views.
    epoch: Epoch,
    /// First non-zero view represented by bit 0.
    base: View,
    /// Bitmap of set offsets from `base`.
    bits: BitMap<1>,
}

impl NullifiedBitmap {
    /// Constructs a validated `NullifiedBitmap`.
    ///
    /// Returns `None` if `base` is zero, `bits` has length outside
    /// `1..=MAX_NULLIFIED_BITMAP_VIEWS`, `bits` has no set bits, or the covered range reaches or
    /// overflows `u64::MAX`.
    pub fn new(epoch: Epoch, base: View, bits: BitMap<1>) -> Option<Self> {
        if base.is_zero() {
            return None;
        }
        let len = bits.len();
        if len == 0 || len > MAX_NULLIFIED_BITMAP_VIEWS as u64 {
            return None;
        }
        if bits.count_ones() == 0 {
            return None;
        }
        let max_view = base.get().checked_add(len - 1)?;
        if max_view == u64::MAX {
            return None;
        }
        Some(Self { epoch, base, bits })
    }

    /// Packs a sorted list of views into bitmaps. It ignores zero views, duplicates and `u64::MAX`.
    /// A view that lies `MAX_NULLIFIED_BITMAP_VIEWS` or more above the base of the current bitmap
    /// starts a new bitmap.
    #[cfg(test)]
    pub(crate) fn from_views(epoch: Epoch, views: &[View]) -> Vec<Self> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < views.len() {
            let base = views[i];
            if base.is_zero() || base.get() == u64::MAX {
                i += 1;
                continue;
            }
            let limit = base
                .get()
                .saturating_add(MAX_NULLIFIED_BITMAP_VIEWS as u64 - 1)
                .min(u64::MAX - 1);
            let mut j = i + 1;
            while j < views.len() && views[j].get() >= base.get() && views[j].get() <= limit {
                j += 1;
            }
            let last = views[j - 1];
            let len = last.get() - base.get() + 1;
            let mut bits = BitMap::zeroes(len);
            for v in &views[i..j] {
                bits.set(v.get() - base.get(), true);
            }
            out.push(Self { epoch, base, bits });
            i = j;
        }
        out
    }

    /// Returns the first non-zero view represented by bit 0.
    pub const fn base(&self) -> View {
        self.base
    }

    /// Returns the underlying bitmap of set offsets from `base`.
    pub const fn bits(&self) -> &BitMap<1> {
        &self.bits
    }

    /// Iterates over every nullified view represented in this bitmap in ascending order.
    pub fn views(&self) -> impl Iterator<Item = View> + '_ {
        let base = self.base.get();
        self.bits.ones_iter().filter_map(move |offset| {
            base.checked_add(offset)
                .filter(|&v| v < u64::MAX)
                .map(View::new)
        })
    }

    /// Returns the highest view slot covered by this bitmap.
    ///
    /// Guaranteed exact and non-panicking because its constructors and [`Read`] enforce a
    /// non-empty bitmap with `base + len - 1 < u64::MAX`.
    pub const fn end_view(&self) -> View {
        View::new(
            self.base
                .get()
                .saturating_add(self.bits.len().saturating_sub(1)),
        )
    }

    /// Sets `view` in this bitmap when `view` is within `MAX_NULLIFIED_BITMAP_VIEWS` of
    /// `self.base` and below `u64::MAX`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_set_view(&mut self, view: View) -> bool {
        let base = self.base.get();
        let v = view.get();
        if v < base || v == u64::MAX {
            return false;
        }
        let offset = v - base;
        if offset >= MAX_NULLIFIED_BITMAP_VIEWS as u64 {
            return false;
        }
        if offset >= self.bits.len() {
            self.bits.extend_to(offset + 1);
        }
        self.bits.set(offset, true);
        true
    }
}

impl MaxEncodeSize for NullifiedBitmap {
    const MAX_ENCODE_SIZE: usize = Epoch::MAX_ENCODE_SIZE
        + View::MAX_ENCODE_SIZE
        + u64::SIZE
        + MAX_NULLIFIED_BITMAP_VIEWS.div_ceil(8);
}

impl Epochable for NullifiedBitmap {
    fn epoch(&self) -> Epoch {
        self.epoch
    }
}

impl Write for NullifiedBitmap {
    fn write(&self, writer: &mut impl BufMut) {
        self.epoch.write(writer);
        self.base.write(writer);
        self.bits.write(writer);
    }
}

impl EncodeSize for NullifiedBitmap {
    fn encode_size(&self) -> usize {
        self.epoch.encode_size() + self.base.encode_size() + self.bits.encode_size()
    }
}

impl Read for NullifiedBitmap {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let epoch = Epoch::read(reader)?;
        let base = View::read(reader)?;
        if base.is_zero() {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::NullifiedBitmap",
                "base view must be non-zero",
            ));
        }
        let bits = BitMap::<1>::read_cfg(
            reader,
            &RangeCfg::from(1u64..=MAX_NULLIFIED_BITMAP_VIEWS as u64),
        )?;
        if bits.count_ones() == 0 {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::NullifiedBitmap",
                "bitmap contains no set bits",
            ));
        }
        let Some(max_view) = base.get().checked_add(bits.len() - 1) else {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::NullifiedBitmap",
                "bitmap view range overflows u64",
            ));
        };
        if max_view == u64::MAX {
            return Err(Error::Invalid(
                "consensus::simplex::unsigned::types::NullifiedBitmap",
                "bitmap view cannot be u64::MAX",
            ));
        }
        Ok(Self { epoch, base, bits })
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for NullifiedBitmap {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let epoch = Epoch::arbitrary(u)?;
        let len = u.int_in_range(1u64..=32)?;
        let base = View::new(u.int_in_range(1u64..=(u64::MAX - len))?);
        let mut bits = BitMap::zeroes(len);
        // Ensure at least one bit is set.
        let first = u.int_in_range(0u64..=(len - 1))?;
        bits.set(first, true);
        for i in 0..len {
            if u.arbitrary()? {
                bits.set(i, true);
            }
        }
        Ok(Self { epoch, base, bits })
    }
}

/// Protocol statement carried on the single wire channel.
///
/// Covers the six vote kinds, `Finalized(c)` statements, and compact `NullifiedBitmap` summaries.
/// In the signed-finalize variant, `Finalize` carries the sender's signature over `c.id()`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Statement<D: Digest, S = Signature> {
    /// Grade-1 vote endorsing a candidate.
    Notarize(Candidate<D>),
    /// Grade-2 amplification vote for a candidate.
    Echo(Candidate<D>),
    /// Grade-3 vote confirming a candidate reached grade-2 quorum or weak grade-3 support.
    Notarized(Candidate<D>),
    /// Grade-2 bottom vote seeking to nullify a view.
    Nullify(Round),
    /// Grade-3 bottom vote confirming a view reached nullification support.
    Nullified(Round),
    /// Finality lock vote for a certified candidate with `fast` or `notarized` support.
    Finalize(Candidate<D>, S),
    /// Statement that the sender knows `c` is final (supports `c` and every ancestor reachable
    /// via held `parent_id` links).
    Finalized(Candidate<D>),
    /// Compact bitmap of own `Nullified` votes sent in summaries.
    NullifiedBitmap(NullifiedBitmap),
}

impl<D: Digest, S: FinalizeSignature> MaxEncodeSize for Statement<D, S> {
    const MAX_ENCODE_SIZE: usize = u8::SIZE
        + if Candidate::<D>::MAX_ENCODE_SIZE + S::SIZE > NullifiedBitmap::MAX_ENCODE_SIZE {
            Candidate::<D>::MAX_ENCODE_SIZE + S::SIZE
        } else {
            NullifiedBitmap::MAX_ENCODE_SIZE
        };
}

impl<D: Digest, S> From<Vote<D, S>> for Statement<D, S> {
    fn from(vote: Vote<D, S>) -> Self {
        match vote {
            Vote::Notarize(c) => Self::Notarize(c),
            Vote::Echo(c) => Self::Echo(c),
            Vote::Notarized(c) => Self::Notarized(c),
            Vote::Nullify(r) => Self::Nullify(r),
            Vote::Nullified(r) => Self::Nullified(r),
            Vote::Finalize(c, sig) => Self::Finalize(c, sig),
        }
    }
}

impl<D: Digest, S> Epochable for Statement<D, S> {
    fn epoch(&self) -> Epoch {
        match self {
            Self::Notarize(c)
            | Self::Echo(c)
            | Self::Notarized(c)
            | Self::Finalize(c, _)
            | Self::Finalized(c) => c.epoch(),
            Self::Nullify(r) | Self::Nullified(r) => r.epoch(),
            Self::NullifiedBitmap(bm) => bm.epoch(),
        }
    }
}

impl<D: Digest, S: Write> Write for Statement<D, S> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Notarize(c) => {
                0u8.write(writer);
                c.write(writer);
            }
            Self::Echo(c) => {
                1u8.write(writer);
                c.write(writer);
            }
            Self::Notarized(c) => {
                2u8.write(writer);
                c.write(writer);
            }
            Self::Nullify(r) => {
                3u8.write(writer);
                r.write(writer);
            }
            Self::Nullified(r) => {
                4u8.write(writer);
                r.write(writer);
            }
            Self::Finalize(c, sig) => {
                5u8.write(writer);
                c.write(writer);
                sig.write(writer);
            }
            Self::Finalized(c) => {
                6u8.write(writer);
                c.write(writer);
            }
            Self::NullifiedBitmap(bm) => {
                7u8.write(writer);
                bm.write(writer);
            }
        }
    }
}

impl<D: Digest, S: EncodeSize> EncodeSize for Statement<D, S> {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Notarize(c) | Self::Echo(c) | Self::Notarized(c) | Self::Finalized(c) => {
                    c.encode_size()
                }
                Self::Finalize(c, sig) => c.encode_size() + sig.encode_size(),
                Self::Nullify(r) | Self::Nullified(r) => r.encode_size(),
                Self::NullifiedBitmap(bm) => bm.encode_size(),
            }
    }
}

impl<D: Digest, S: Read<Cfg = ()>> Read for Statement<D, S> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let tag = u8::read(reader)?;
        match tag {
            0 => Ok(Self::Notarize(Candidate::read(reader)?)),
            1 => Ok(Self::Echo(Candidate::read(reader)?)),
            2 => Ok(Self::Notarized(Candidate::read(reader)?)),
            3 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Statement",
                        "view cannot be u64::MAX",
                    ));
                }
                Ok(Self::Nullify(round))
            }
            4 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Statement",
                        "view cannot be u64::MAX",
                    ));
                }
                Ok(Self::Nullified(round))
            }
            5 => {
                let candidate = Candidate::read(reader)?;
                let signature = S::read(reader)?;
                Ok(Self::Finalize(candidate, signature))
            }
            6 => Ok(Self::Finalized(Candidate::read(reader)?)),
            7 => Ok(Self::NullifiedBitmap(NullifiedBitmap::read(reader)?)),
            _ => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest, S> arbitrary::Arbitrary<'_> for Statement<D, S>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    S: ArbitrarySignature,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=7)? {
            0 => Ok(Self::Notarize(Candidate::arbitrary(u)?)),
            1 => Ok(Self::Echo(Candidate::arbitrary(u)?)),
            2 => Ok(Self::Notarized(Candidate::arbitrary(u)?)),
            3 => Ok(Self::Nullify(arbitrary_valid_round(u)?)),
            4 => Ok(Self::Nullified(arbitrary_valid_round(u)?)),
            5 => Ok(Self::Finalize(
                Candidate::arbitrary(u)?,
                S::arbitrary_signature(u)?,
            )),
            6 => Ok(Self::Finalized(Candidate::arbitrary(u)?)),
            _ => Ok(Self::NullifiedBitmap(NullifiedBitmap::arbitrary(u)?)),
        }
    }
}

/// Bounded batch of statements: the whole wire message under [`Unsigned`], and the batch kind of
/// the tagged wire message under [`Signed`](super::Signed).
///
/// Decoding rejects empty batches and batches exceeding the configured maximum count.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Batch<D: Digest, S = Signature> {
    /// Non-empty list of statements in this wire message.
    statements: Vec<Statement<D, S>>,
}

impl<D: Digest, S> Batch<D, S> {
    /// Creates a statement batch if `statements` is non-empty.
    pub fn new(statements: Vec<Statement<D, S>>) -> Option<Self> {
        (!statements.is_empty()).then_some(Self { statements })
    }

    /// Returns the statements carried in this batch.
    pub fn statements(&self) -> &[Statement<D, S>] {
        &self.statements
    }

    /// Consumes the batch and returns its statements.
    pub fn into_statements(self) -> Vec<Statement<D, S>> {
        self.statements
    }

    /// Returns the number of statements in this batch.
    pub const fn len(&self) -> usize {
        self.statements.len()
    }

    /// Returns whether this batch holds no statements (always `false` for valid batches).
    pub const fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }
}

impl<D: Digest, S: FinalizeSignature> Batch<D, S> {
    /// Returns an upper bound on the encoded size of a batch holding at most `max_statements`
    /// statements.
    pub fn max_encode_size(max_statements: usize) -> usize {
        max_items_size(max_statements, Statement::<D, S>::MAX_ENCODE_SIZE)
    }
}

impl<D: Digest, S: Write> Write for Batch<D, S> {
    fn write(&self, writer: &mut impl BufMut) {
        self.statements.write(writer);
    }
}

impl<D: Digest, S: EncodeSize> EncodeSize for Batch<D, S> {
    fn encode_size(&self) -> usize {
        self.statements.encode_size()
    }
}

impl<D: Digest, S: Read<Cfg = ()>> Read for Batch<D, S> {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, max_statements: &usize) -> Result<Self, Error> {
        let statements =
            Vec::<Statement<D, S>>::read_cfg(reader, &(RangeCfg::from(1..=*max_statements), ()))?;
        // Reject duplicate or overlapping NullifiedBitmap ranges in the same epoch and cap
        // total set bitmap views per batch to MAX_NULLIFIED_BITMAP_VIEWS.
        let mut seen_ranges: Vec<(Epoch, View, View)> = Vec::new();
        let mut total_bitmap_views = 0u64;
        for stmt in &statements {
            if let Statement::NullifiedBitmap(bm) = stmt {
                let end = bm.end_view();
                for &(prev_epoch, prev_base, prev_end) in &seen_ranges {
                    if prev_epoch == bm.epoch && bm.base <= prev_end && prev_base <= end {
                        return Err(Error::Invalid(
                            "consensus::simplex::unsigned::types::Batch",
                            "duplicate or overlapping nullified bitmap ranges",
                        ));
                    }
                }
                seen_ranges.push((bm.epoch, bm.base, end));
                total_bitmap_views = total_bitmap_views.saturating_add(bm.bits.count_ones());
                if total_bitmap_views > MAX_NULLIFIED_BITMAP_VIEWS as u64 {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Batch",
                        "nullified bitmaps exceed per-batch view budget",
                    ));
                }
            }
        }
        Ok(Self { statements })
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest, S> arbitrary::Arbitrary<'_> for Batch<D, S>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    S: ArbitrarySignature,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(1usize..=8)?;
        let mut statements = Vec::with_capacity(len);
        let mut seen_ranges: Vec<(Epoch, View, View)> = Vec::new();
        let mut total_bitmap_views = 0u64;
        for _ in 0..len {
            let stmt = Statement::arbitrary(u)?;
            if let Statement::NullifiedBitmap(ref bm) = stmt {
                let end = bm.end_view();
                let overlaps = seen_ranges
                    .iter()
                    .any(|&(pe, pb, pend)| pe == bm.epoch && bm.base <= pend && pb <= end);
                let next_total = total_bitmap_views.saturating_add(bm.bits.count_ones());
                if overlaps || next_total > MAX_NULLIFIED_BITMAP_VIEWS as u64 {
                    statements.push(Statement::Nullified(arbitrary_valid_round(u)?));
                    continue;
                }
                seen_ranges.push((bm.epoch, bm.base, end));
                total_bitmap_views = next_total;
            }
            statements.push(stmt);
        }
        Ok(Self { statements })
    }
}

/// Finalized root from which an unsigned or signed-finalize Simplex instance starts.
///
/// The effective floor is the higher (by view) of this configured floor and the highest
/// `Finalized` or `Floor` record in the node's own journal. It never moves down.
///
/// - **Pure unsigned (`A = Candidate<D>`)**: `Floor::Finalized` carries a bare candidate trusted by
///   both this node and the network. Honest nodes must agree on the trusted starting chain. If the
///   configured floor is above the highest finalized view in the journal, the node writes
///   `Record::Floor` before any other effect. It does not report the configured candidate as a
///   finalization. Give Marshal the same trusted floor, and restore application state through the
///   preceding height.
/// - **Signed finalize (`A = Finalization<Scheme<P, Signed<I>>, D>`)**: the node verifies the
///   configured certificate at startup and builds its candidate from the proposal and the
///   certificate's `parent_id`. If the configured floor is above the highest finalized view in the
///   journal, the node writes `Record::Finalized` with its certificate. At each start, the node
///   reports the certificate of an effective floor above genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Floor<D: Digest, A = Candidate<D>> {
    /// Start from the epoch genesis payload at view 0.
    Genesis(D),
    /// Start from a finalized anchor strictly above view 0.
    Finalized(A),
}

impl<D: Digest, A> Floor<D, A> {
    /// Validates this floor under `finalizer` and extracts its [`Candidate`] and optional
    /// transferable [`Certificate`].
    ///
    /// # Panics
    ///
    /// Panics if the floor violates epoch, view ordering, or certificate verification invariants.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn resolve<
        P: commonware_cryptography::PublicKey,
        F: Finalizer<FloorAnchor<P, D> = A>,
    >(
        &self,
        epoch: Epoch,
        finalizer: &F,
    ) -> (Candidate<D>, Option<Certificate<F::Certificate>>) {
        match self {
            Self::Genesis(payload) => (Candidate::genesis(epoch, *payload), None),
            Self::Finalized(anchor) => finalizer.resolve_floor_anchor::<P, D>(epoch, anchor),
        }
    }
}

/// Wire message carried on the engine's single p2p channel.
///
/// Under [`Unsigned`], [`Self::Batch`] encodes without a tag byte, byte for byte as [`Batch`],
/// and decoding produces only [`Self::Batch`]. When finalizations transfer, every message starts
/// with a tag byte: `0` [`Self::Batch`], `1` [`Self::Have`], `2` [`Self::Finalization`].
///
/// # Panics
///
/// Encoding or measuring [`Self::Have`] or [`Self::Finalization`] under [`Unsigned`] panics,
/// because the pure wire format carries only untagged batches.
#[derive(Clone, Debug)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub(super) enum Message<P: PublicKey, D: Digest, F: Finalizer = Unsigned> {
    /// Bounded batch of consensus statements.
    Batch(Batch<D, F::WireSignature>),
    /// Round whose view is the floor view of the sender at its last periodic tick.
    Have(Round),
    /// Finalization certificate sent to one peer.
    Finalization(Finalization<Scheme<P, F>, D>),
}

impl<P: PublicKey, D: Digest, F: Finalizer> PartialEq for Message<P, D, F> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Batch(a), Self::Batch(b)) => a == b,
            (Self::Have(a), Self::Have(b)) => a == b,
            (Self::Finalization(a), Self::Finalization(b)) => a == b,
            _ => false,
        }
    }
}

impl<P: PublicKey, D: Digest, F: Finalizer> Eq for Message<P, D, F> {}

impl<P: PublicKey, D: Digest, F: Finalizer> Write for Message<P, D, F> {
    fn write(&self, writer: &mut impl BufMut) {
        if !F::TRANSFER.finalizations() {
            match self {
                Self::Batch(batch) => batch.write(writer),
                Self::Have(_) | Self::Finalization(_) => {
                    panic!("only batches travel when finalizations do not transfer");
                }
            }
            return;
        }
        match self {
            Self::Batch(batch) => {
                0u8.write(writer);
                batch.write(writer);
            }
            Self::Have(round) => {
                1u8.write(writer);
                round.write(writer);
            }
            Self::Finalization(finalization) => {
                2u8.write(writer);
                finalization.write(writer);
            }
        }
    }
}

impl<P: PublicKey, D: Digest, F: Finalizer> EncodeSize for Message<P, D, F> {
    fn encode_size(&self) -> usize {
        if !F::TRANSFER.finalizations() {
            return match self {
                Self::Batch(batch) => batch.encode_size(),
                Self::Have(_) | Self::Finalization(_) => {
                    panic!("only batches travel when finalizations do not transfer");
                }
            };
        }
        u8::SIZE
            + match self {
                Self::Batch(batch) => batch.encode_size(),
                Self::Have(round) => round.encode_size(),
                Self::Finalization(finalization) => finalization.encode_size(),
            }
    }
}

impl<P: PublicKey, D: Digest, F: Finalizer> Read for Message<P, D, F> {
    type Cfg = (usize, <Certificate<F::Certificate> as Read>::Cfg);

    fn read_cfg(
        reader: &mut impl Buf,
        (max_statements, certificate_cfg): &Self::Cfg,
    ) -> Result<Self, Error> {
        if !F::TRANSFER.finalizations() {
            return Ok(Self::Batch(Batch::read_cfg(reader, max_statements)?));
        }
        let tag = u8::read(reader)?;
        match tag {
            0 => Ok(Self::Batch(Batch::read_cfg(reader, max_statements)?)),
            1 => Ok(Self::Have(Round::read(reader)?)),
            2 => Ok(Self::Finalization(Finalization::read_cfg(
                reader,
                certificate_cfg,
            )?)),
            _ => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<P: PublicKey, D: Digest, F: Finalizer> arbitrary::Arbitrary<'_> for Message<P, D, F>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    F::WireSignature: ArbitrarySignature,
    F::Certificate: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        if !F::TRANSFER.finalizations() {
            return Ok(Self::Batch(Batch::arbitrary(u)?));
        }
        match u.int_in_range(0u8..=2)? {
            0 => Ok(Self::Batch(Batch::arbitrary(u)?)),
            1 => Ok(Self::Have(arbitrary_valid_round(u)?)),
            _ => Ok(Self::Finalization(Finalization::arbitrary(u)?)),
        }
    }
}

/// Returns an upper bound on the encoded wire payload size sent by the engine for finalizer `F`
/// and a committee of at most `participants` validators.
///
/// Under [`Unsigned`] this is the bound of an untagged [`Batch`], whatever `participants` is.
/// When finalizations transfer, it covers one tag byte and the largest of a full [`Batch`], a
/// `Have` round, and a [`Finalization`] certificate for `participants` validators.
pub fn max_payload_size<D: Digest, F: Finalizer>(participants: u32) -> usize {
    let batch = Batch::<D, F::WireSignature>::max_encode_size(MAX_BATCH_SIZE);
    if !F::TRANSFER.finalizations() {
        return batch;
    }
    let have = Round::MAX_ENCODE_SIZE;
    let finalization = Proposal::<D>::MAX_ENCODE_SIZE
        + Certificate::<F::Certificate>::max_encode_size_with_inner(
            participants,
            F::max_certificate_size(participants),
        );
    u8::SIZE + batch.max(have).max(finalization)
}

/// Durable journal record persisted by the consensus state machine.
///
/// Every record is synced before any externally visible effect that depends on it (sending a
/// vote, reporting a quorum fact, entering a view, or pruning).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Record<D: Digest, S = Signature, C = Never> {
    /// Own vote other than `Echo`. An `Echo` uses the separate record with its triggering voters.
    Vote(Vote<D, S>),
    /// Local receipt that a candidate reached a grade-3 quorum (`|N(c)| >= Q`).
    Notarized {
        /// Candidate that reached notarized quorum.
        candidate: Candidate<D>,
        /// Bitmap of distinct `N(c)` senders counted for this quorum (including `Finalized`
        /// statement supporters).
        signers: Certificate<Never>,
    },
    /// Local receipt that a view reached a nullified quorum (`|Nullified(v)| >= Q`).
    Nullified {
        /// Round that reached nullified quorum.
        round: Round,
        /// Bitmap of distinct senders counted for this quorum.
        signers: Certificate<Never>,
    },
    /// Durable finality record.
    ///
    /// In the pure variant it carries a [`Certificate::Receipt`] of the `FV(c)` senders that
    /// decided `c` (`|FV(c)| >= Q` or `|F(c)| >= W`). In the signed-finalize variant it always
    /// carries the [`Certificate::Finalization`] that finalized `c`.
    Finalized {
        /// Candidate that reached finality.
        candidate: Candidate<D>,
        /// Local signer receipt or finalization certificate.
        signers: Certificate<C>,
    },
    /// Application certification verdict for `(round, payload)`.
    Certified {
        /// Round of the certified candidate.
        round: Round,
        /// Payload digest passed to `certify`.
        payload: D,
        /// Whether certification succeeded.
        success: bool,
    },
    /// Own `Echo(c)` and the senders whose `Notarize(c)` votes triggered it.
    ///
    /// Restoring the triggering `Notarize` senders on replay prevents a restarting node from
    /// reusing a sender across candidates and exceeding the per-view `Echo` bound. Eviction
    /// from a future view keeps these restored votes until the view is compacted below the
    /// current view, so the bound also holds after a restart below the record's view.
    Echo {
        /// Candidate being echoed.
        candidate: Candidate<D>,
        /// Bitmap of senders whose `Notarize(candidate)` triggered this own `Echo`.
        triggers: Certificate<Never>,
    },
    /// Configured starting floor persisted on first start so a lower configured floor on a later
    /// restart cannot roll back. Written only by the pure variant and never reported as a
    /// finalization.
    Floor(Candidate<D>),
    /// Local receipt that a candidate reached `Q1(c)` (`|Notarize(c)| >= Q`) while its view was
    /// the current view.
    ///
    /// Replay restores the latch and the first `Notarize` of each sender, with the leader
    /// proposal when the leader is a sender. Eviction from a future view keeps these restored
    /// votes until the view is compacted below the current view, as for the triggers of
    /// [`Record::Echo`], so a restored sender cannot replace that vote after a restart. The
    /// record alone is not an exit: the node leaves the view on it only while the candidate is
    /// certified and sits directly on the node's finalized floor.
    Fast {
        /// Candidate that reached `Q1` in the current view.
        candidate: Candidate<D>,
        /// Bitmap of distinct senders counted for `Q1`.
        signers: Certificate<Never>,
    },
}

impl<D: Digest> Record<D, Signature, Never> {
    /// Returns an upper bound on the encoded size of a pure journal record for at most
    /// `participants` committee members.
    pub fn max_encode_size(participants: u32) -> usize {
        Self::max_encode_size_with_inner(participants, 0)
    }
}

impl<D: Digest, S: FinalizeSignature, C: 'static> Record<D, S, C> {
    /// Returns an upper bound on the encoded size of a journal record for at most `participants`
    /// committee members and an inner finalization certificate bounded by `inner_cert_max_size`.
    fn max_encode_size_with_inner(participants: u32, inner_cert_max_size: usize) -> usize {
        let receipt = Certificate::<Never>::max_encode_size(participants);
        let fin_cert =
            Certificate::<C>::max_encode_size_with_inner(participants, inner_cert_max_size);
        let vote = Vote::<D, S>::MAX_ENCODE_SIZE;
        let cand_receipt = Candidate::<D>::MAX_ENCODE_SIZE + receipt;
        let cand_fin = Candidate::<D>::MAX_ENCODE_SIZE + fin_cert;
        let certified = Round::MAX_ENCODE_SIZE + D::SIZE + bool::SIZE;
        u8::SIZE + vote.max(cand_receipt).max(cand_fin).max(certified)
    }
}

impl<D: Digest, S, C> Record<D, S, C> {
    /// Returns the round of this journal record, whose view selects its journal section.
    pub const fn round(&self) -> Round {
        match self {
            Self::Vote(v) => v.round(),
            Self::Notarized { candidate, .. }
            | Self::Finalized { candidate, .. }
            | Self::Echo { candidate, .. }
            | Self::Floor(candidate)
            | Self::Fast { candidate, .. } => candidate.round,
            Self::Nullified { round, .. } | Self::Certified { round, .. } => *round,
        }
    }
}

impl<D: Digest, S, C> Epochable for Record<D, S, C> {
    fn epoch(&self) -> Epoch {
        self.round().epoch()
    }
}

impl<D: Digest, S, C> Viewable for Record<D, S, C> {
    fn view(&self) -> View {
        self.round().view()
    }
}

impl<D: Digest, S: Write, C: Write + 'static> Write for Record<D, S, C> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Vote(v) => {
                0u8.write(writer);
                v.write(writer);
            }
            Self::Notarized { candidate, signers } => {
                1u8.write(writer);
                candidate.write(writer);
                signers.write(writer);
            }
            Self::Nullified { round, signers } => {
                2u8.write(writer);
                round.write(writer);
                signers.write(writer);
            }
            Self::Finalized { candidate, signers } => {
                3u8.write(writer);
                candidate.write(writer);
                signers.write(writer);
            }
            Self::Certified {
                round,
                payload,
                success,
            } => {
                4u8.write(writer);
                round.write(writer);
                payload.write(writer);
                success.write(writer);
            }
            Self::Echo {
                candidate,
                triggers,
            } => {
                5u8.write(writer);
                candidate.write(writer);
                triggers.write(writer);
            }
            Self::Floor(candidate) => {
                6u8.write(writer);
                candidate.write(writer);
            }
            Self::Fast { candidate, signers } => {
                7u8.write(writer);
                candidate.write(writer);
                signers.write(writer);
            }
        }
    }
}

impl<D: Digest, S: EncodeSize, C: EncodeSize + 'static> EncodeSize for Record<D, S, C> {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Vote(v) => v.encode_size(),
                Self::Notarized { candidate, signers }
                | Self::Echo {
                    candidate,
                    triggers: signers,
                }
                | Self::Fast { candidate, signers } => {
                    candidate.encode_size() + signers.encode_size()
                }
                Self::Finalized { candidate, signers } => {
                    candidate.encode_size() + signers.encode_size()
                }
                Self::Nullified { round, signers } => round.encode_size() + signers.encode_size(),
                Self::Certified {
                    round,
                    payload,
                    success,
                } => round.encode_size() + payload.encode_size() + success.encode_size(),
                Self::Floor(candidate) => candidate.encode_size(),
            }
    }
}

impl<D: Digest, S: Read<Cfg = ()>, C: Read + 'static> Read for Record<D, S, C> {
    type Cfg = (usize, C::Cfg);

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        let (max_participants, _) = cfg;
        let receipt_cfg = (*max_participants, ());
        let tag = u8::read(reader)?;
        match tag {
            0 => Ok(Self::Vote(Vote::read(reader)?)),
            1 => {
                let candidate = Candidate::read(reader)?;
                let signers = Certificate::<Never>::read_cfg(reader, &receipt_cfg)?;
                Ok(Self::Notarized { candidate, signers })
            }
            2 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Record",
                        "view cannot be u64::MAX",
                    ));
                }
                let signers = Certificate::<Never>::read_cfg(reader, &receipt_cfg)?;
                Ok(Self::Nullified { round, signers })
            }
            3 => {
                let candidate = Candidate::read(reader)?;
                let signers = Certificate::<C>::read_cfg(reader, cfg)?;
                Ok(Self::Finalized { candidate, signers })
            }
            4 => {
                let round = Round::read(reader)?;
                if round.view().get() == u64::MAX {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Record",
                        "view cannot be u64::MAX",
                    ));
                }
                let payload = D::read(reader)?;
                let success = bool::read(reader)?;
                Ok(Self::Certified {
                    round,
                    payload,
                    success,
                })
            }
            5 => {
                let candidate = Candidate::read(reader)?;
                let triggers = Certificate::<Never>::read_cfg(reader, &receipt_cfg)?;
                Ok(Self::Echo {
                    candidate,
                    triggers,
                })
            }
            6 => {
                let candidate = Candidate::read(reader)?;
                if candidate.view().is_zero() {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Record",
                        "floor record view must be non-zero",
                    ));
                }
                Ok(Self::Floor(candidate))
            }
            7 => {
                let candidate = Candidate::read(reader)?;
                if candidate.view().is_zero() {
                    return Err(Error::Invalid(
                        "consensus::simplex::unsigned::types::Record",
                        "fast record view must be non-zero",
                    ));
                }
                let signers = Certificate::<Never>::read_cfg(reader, &receipt_cfg)?;
                Ok(Self::Fast { candidate, signers })
            }
            _ => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<D: Digest, S, C> arbitrary::Arbitrary<'_> for Record<D, S, C>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
    S: ArbitrarySignature,
    C: for<'a> arbitrary::Arbitrary<'a> + 'static,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        match u.int_in_range(0u8..=7)? {
            0 => Ok(Self::Vote(Vote::arbitrary(u)?)),
            1 => Ok(Self::Notarized {
                candidate: Candidate::arbitrary(u)?,
                signers: Certificate::<Never>::arbitrary(u)?,
            }),
            2 => Ok(Self::Nullified {
                round: arbitrary_valid_round(u)?,
                signers: Certificate::<Never>::arbitrary(u)?,
            }),
            3 => Ok(Self::Finalized {
                candidate: Candidate::arbitrary(u)?,
                signers: Certificate::<C>::arbitrary(u)?,
            }),
            4 => Ok(Self::Certified {
                round: arbitrary_valid_round(u)?,
                payload: D::arbitrary(u)?,
                success: bool::arbitrary(u)?,
            }),
            5 => Ok(Self::Echo {
                candidate: Candidate::arbitrary(u)?,
                triggers: Certificate::<Never>::arbitrary(u)?,
            }),
            6 => {
                let mut cand = Candidate::arbitrary(u)?;
                if cand.view().is_zero() {
                    cand.round = Round::new(cand.epoch(), View::new(1));
                }
                Ok(Self::Floor(cand))
            }
            _ => {
                let mut cand = Candidate::arbitrary(u)?;
                if cand.view().is_zero() {
                    cand.round = Round::new(cand.epoch(), View::new(1));
                }
                Ok(Self::Fast {
                    candidate: cand,
                    signers: Certificate::<Never>::arbitrary(u)?,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::scheme::{
            FinalizeSubject, Scheme, Signed, bls12381_multisig, bls12381_threshold,
            ed25519 as u_ed25519, secp256r1 as u_secp256r1,
        },
        *,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode, types::lazy::Lazy};
    use commonware_cryptography::{
        bls12381::primitives::variant::{MinPk, MinSig},
        certificate::{Scheme as CertificateScheme, Verifier as CertVerifier},
        ed25519::PublicKey as Ed25519PublicKey,
    };
    use commonware_utils::{N3f1, Participant, test_rng};

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from([byte; 32])
    }

    fn sample_candidate() -> Candidate<Sha256Digest> {
        let genesis = Candidate::genesis(Epoch::new(2), digest(1));
        Candidate::new(
            Round::new(Epoch::new(2), View::new(5)),
            View::zero(),
            genesis.id(),
            digest(9),
        )
    }

    #[test]
    fn test_genesis_candidate_and_id() {
        let g1 = Candidate::genesis(Epoch::new(0), digest(1));
        assert_eq!(g1.round, Round::new(Epoch::new(0), View::zero()));
        assert_eq!(g1.parent_view, View::zero());
        assert_eq!(g1.parent_id, Id::ZERO);
        assert_ne!(g1.id(), Id::ZERO);

        let g2 = Candidate::genesis(Epoch::new(1), digest(1));
        let g3 = Candidate::genesis(Epoch::new(0), digest(2));
        assert_ne!(g1.id(), g2.id());
        assert_ne!(g1.id(), g3.id());

        let child = Candidate::new(
            Round::new(Epoch::new(0), View::new(1)),
            View::zero(),
            Id::ZERO,
            digest(1),
        );
        assert_ne!(g1.id(), child.id());
    }

    #[test]
    fn test_candidate_id_commits_to_each_field() {
        let base = sample_candidate();
        let base_id = base.id();

        let mut diff_epoch = base.clone();
        diff_epoch.round = Round::new(Epoch::new(3), base.view());
        assert_ne!(base_id, diff_epoch.id());

        let mut diff_view = base.clone();
        diff_view.round = Round::new(base.epoch(), View::new(6));
        assert_ne!(base_id, diff_view.id());

        let mut diff_parent_view = base.clone();
        diff_parent_view.parent_view = View::new(1);
        assert_ne!(base_id, diff_parent_view.id());

        let mut diff_parent_id = base.clone();
        diff_parent_id.parent_id = Id::new(digest(42));
        assert_ne!(base_id, diff_parent_id.id());

        let mut diff_payload = base;
        diff_payload.payload = digest(10);
        assert_ne!(base_id, diff_payload.id());

        // SHA-256 of the documented layout, computed outside this crate.
        assert_eq!(
            base_id.to_string(),
            "6339776156a592a8838f3febe4ffc3e75429a321850d90e538c554491bec984b"
        );
    }

    #[test]
    fn test_candidate_vote_and_statement_codec_round_trips() {
        let cand = sample_candidate();
        let encoded = cand.encode();
        assert!(encoded.len() <= Candidate::<Sha256Digest>::MAX_ENCODE_SIZE);
        assert_eq!(Candidate::<Sha256Digest>::decode(encoded).unwrap(), cand);

        let round = cand.round;
        let votes = [
            Vote::Notarize(cand.clone()),
            Vote::Echo(cand.clone()),
            Vote::Notarized(cand.clone()),
            Vote::Nullify(round),
            Vote::Nullified(round),
            Vote::Finalize(cand.clone(), Signature),
        ];
        for vote in votes {
            let bytes = vote.encode();
            assert!(bytes.len() <= Vote::<Sha256Digest>::MAX_ENCODE_SIZE);
            assert_eq!(Vote::<Sha256Digest>::decode(bytes).unwrap(), vote);
        }
        assert!(Vote::<Sha256Digest>::decode(Bytes::from_static(&[6u8])).is_err());

        let bm = NullifiedBitmap::from_views(Epoch::new(2), &[View::new(3), View::new(7)])
            .pop()
            .unwrap();
        let stmts = [
            Statement::Notarize(cand.clone()),
            Statement::Echo(cand.clone()),
            Statement::Notarized(cand.clone()),
            Statement::Nullify(round),
            Statement::Nullified(round),
            Statement::Finalize(cand.clone(), Signature),
            Statement::Finalized(cand),
            Statement::NullifiedBitmap(bm),
        ];
        for stmt in stmts {
            let bytes = stmt.encode();
            assert!(bytes.len() <= Statement::<Sha256Digest>::MAX_ENCODE_SIZE);
            assert_eq!(Statement::<Sha256Digest>::decode(bytes).unwrap(), stmt);
        }
        assert!(Statement::<Sha256Digest>::decode(Bytes::from_static(&[8u8])).is_err());
    }

    #[test]
    fn test_nullified_bitmap_packing_and_validation() {
        let epoch = Epoch::new(1);
        let views = vec![View::new(5), View::new(6), View::new(10), View::new(5000)];
        let bms = NullifiedBitmap::from_views(epoch, &views);
        assert_eq!(bms.len(), 2);
        let unpacked: Vec<View> = bms.iter().flat_map(NullifiedBitmap::views).collect();
        assert_eq!(unpacked, views);
        assert_eq!(
            NullifiedBitmap::MAX_ENCODE_SIZE,
            Epoch::MAX_ENCODE_SIZE
                + View::MAX_ENCODE_SIZE
                + BitMap::<1>::max_encode_size(MAX_NULLIFIED_BITMAP_VIEWS as u64)
        );
        for bm in &bms {
            let bytes = bm.encode();
            assert!(bytes.len() <= NullifiedBitmap::MAX_ENCODE_SIZE);
            assert_eq!(NullifiedBitmap::decode(bytes).unwrap(), *bm);
        }

        // Constructor enforces every invariant and never panics on empty or overflowing input.
        assert!(NullifiedBitmap::new(epoch, View::zero(), BitMap::ones(1)).is_none());
        assert!(NullifiedBitmap::new(epoch, View::new(1), BitMap::new()).is_none());
        assert!(NullifiedBitmap::new(epoch, View::new(1), BitMap::zeroes(4)).is_none());
        assert!(
            NullifiedBitmap::new(
                epoch,
                View::new(1),
                BitMap::ones(MAX_NULLIFIED_BITMAP_VIEWS as u64 + 1)
            )
            .is_none()
        );
        assert!(NullifiedBitmap::new(epoch, View::new(u64::MAX), BitMap::ones(1)).is_none());
        assert!(NullifiedBitmap::new(epoch, View::new(u64::MAX - 1), BitMap::ones(2)).is_none());
        let valid = NullifiedBitmap::new(epoch, View::new(u64::MAX - 2), BitMap::ones(2))
            .expect("valid boundary bitmap");
        assert_eq!(valid.base(), View::new(u64::MAX - 2));
        assert_eq!(valid.end_view(), View::new(u64::MAX - 1));
        assert_eq!(valid.bits().count_ones(), 2);

        // Reject base view 0.
        let mut bad_zero = NullifiedBitmap {
            epoch,
            base: View::zero(),
            bits: BitMap::ones(1),
        };
        assert!(NullifiedBitmap::decode(bad_zero.encode()).is_err());

        // Reject all-zero bits.
        bad_zero.base = View::new(1);
        bad_zero.bits = BitMap::zeroes(4);
        assert!(NullifiedBitmap::decode(bad_zero.encode()).is_err());

        // Reject oversize bitmap (> 4096 views).
        let oversized = NullifiedBitmap {
            epoch,
            base: View::new(1),
            bits: BitMap::ones(MAX_NULLIFIED_BITMAP_VIEWS as u64 + 1),
        };
        assert!(NullifiedBitmap::decode(oversized.encode()).is_err());

        // Reject u64 overflow in view range.
        let overflow = NullifiedBitmap {
            epoch,
            base: View::new(u64::MAX),
            bits: BitMap::ones(2),
        };
        assert!(NullifiedBitmap::decode(overflow.encode()).is_err());
    }

    #[test]
    fn test_reject_view_max_at_decode() {
        let epoch = Epoch::new(1);
        let max_round = Round::new(epoch, View::new(u64::MAX));
        let c_max = Candidate::new(max_round, View::zero(), Id::ZERO, digest(1));
        assert!(Candidate::<Sha256Digest>::decode(c_max.encode()).is_err());

        let c_parent_max = Candidate::new(
            Round::new(epoch, View::new(1)),
            View::new(u64::MAX),
            Id::ZERO,
            digest(1),
        );
        assert!(Candidate::<Sha256Digest>::decode(c_parent_max.encode()).is_err());

        assert!(
            Vote::<Sha256Digest>::decode(Vote::<Sha256Digest>::Nullify(max_round).encode())
                .is_err()
        );
        assert!(
            Vote::<Sha256Digest>::decode(Vote::<Sha256Digest>::Nullified(max_round).encode())
                .is_err()
        );
        assert!(
            Statement::<Sha256Digest>::decode(
                Statement::<Sha256Digest>::Nullify(max_round).encode()
            )
            .is_err()
        );
        assert!(
            Statement::<Sha256Digest>::decode(
                Statement::<Sha256Digest>::Nullified(max_round).encode()
            )
            .is_err()
        );
        assert!(
            Statement::<Sha256Digest>::decode(Statement::<Sha256Digest>::Finalized(c_max).encode())
                .is_err()
        );

        let bm_max = NullifiedBitmap {
            epoch,
            base: View::new(u64::MAX),
            bits: BitMap::ones(1),
        };
        assert!(NullifiedBitmap::decode(bm_max.encode()).is_err());

        let bm_reach_max = NullifiedBitmap {
            epoch,
            base: View::new(u64::MAX - 1),
            bits: BitMap::ones(2),
        };
        assert!(NullifiedBitmap::decode(bm_reach_max.encode()).is_err());

        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        assert!(
            Record::<Sha256Digest>::decode_cfg(
                Record::<Sha256Digest>::Nullified {
                    round: max_round,
                    signers: cert,
                }
                .encode(),
                &(4, ())
            )
            .is_err()
        );
        assert!(
            Record::<Sha256Digest>::decode_cfg(
                Record::<Sha256Digest>::Certified {
                    round: max_round,
                    payload: digest(1),
                    success: true,
                }
                .encode(),
                &(4, ())
            )
            .is_err()
        );
    }

    #[test]
    fn test_batch_codec_bounds_and_max_payload_size() {
        let cand = sample_candidate();
        let batch = Batch::new(vec![
            Statement::Notarize(cand.clone()),
            Statement::Nullify(cand.round),
            Statement::Finalized(cand),
        ])
        .unwrap();

        let bytes = batch.encode();
        assert!(bytes.len() <= Batch::<Sha256Digest>::max_encode_size(3));
        assert_eq!(
            Batch::<Sha256Digest>::decode_cfg(bytes.clone(), &3).unwrap(),
            batch
        );
        assert!(Batch::<Sha256Digest>::decode_cfg(bytes.clone(), &4).is_ok());
        assert!(Batch::<Sha256Digest>::decode_cfg(bytes, &2).is_err());

        let empty = Vec::<Statement<Sha256Digest>>::new().encode();
        assert!(Batch::<Sha256Digest>::decode_cfg(empty, &MAX_BATCH_SIZE).is_err());
        assert!(Batch::<Sha256Digest>::new(Vec::new()).is_none());

        // The widest batch that decodes: 64 disjoint full-width bitmaps with high bases at the
        // u64::MAX epoch, one set bit each. It fits max_payload_size.
        let width = MAX_NULLIFIED_BITMAP_VIEWS as u64;
        let wide: Vec<Statement<Sha256Digest>> = (1..=MAX_BATCH_SIZE as u64)
            .map(|i| {
                let mut bits = BitMap::zeroes(width);
                bits.set(0, true);
                Statement::NullifiedBitmap(NullifiedBitmap {
                    epoch: Epoch::new(u64::MAX),
                    base: View::new(u64::MAX - i * width),
                    bits,
                })
            })
            .collect();
        let full_batch = Batch::new(wide).unwrap();
        let bytes = full_batch.encode();
        assert!(bytes.len() <= max_payload_size::<Sha256Digest, Unsigned>(4));
        assert_eq!(
            Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE).unwrap(),
            full_batch
        );
    }

    #[test]
    fn test_batch_rejects_duplicate_overlapping_and_excess_nullified_bitmaps() {
        let epoch = Epoch::new(1);
        let bm1 =
            NullifiedBitmap::from_views(epoch, &[View::new(10), View::new(15), View::new(20)])
                .pop()
                .unwrap();
        let bm_overlap = NullifiedBitmap::from_views(epoch, &[View::new(18), View::new(25)])
            .pop()
            .unwrap();
        let bm_disjoint = NullifiedBitmap::from_views(epoch, &[View::new(21), View::new(30)])
            .pop()
            .unwrap();

        // Duplicate bitmap range must be rejected at decode.
        let dup = Batch::new(vec![
            Statement::<Sha256Digest>::NullifiedBitmap(bm1.clone()),
            Statement::<Sha256Digest>::NullifiedBitmap(bm1.clone()),
        ])
        .unwrap();
        assert!(
            Batch::<Sha256Digest>::decode_cfg(dup.encode(), &MAX_BATCH_SIZE).is_err(),
            "duplicate NullifiedBitmap ranges in one batch must be rejected"
        );

        // Overlapping bitmap range must be rejected at decode.
        let overlap = Batch::new(vec![
            Statement::<Sha256Digest>::NullifiedBitmap(bm1.clone()),
            Statement::<Sha256Digest>::NullifiedBitmap(bm_overlap),
        ])
        .unwrap();
        assert!(
            Batch::<Sha256Digest>::decode_cfg(overlap.encode(), &MAX_BATCH_SIZE).is_err(),
            "overlapping NullifiedBitmap ranges in one batch must be rejected"
        );

        // Disjoint bitmaps within the 4096-view total budget must decode.
        let ok = Batch::new(vec![
            Statement::<Sha256Digest>::NullifiedBitmap(bm1),
            Statement::<Sha256Digest>::NullifiedBitmap(bm_disjoint),
        ])
        .unwrap();
        assert_eq!(
            Batch::<Sha256Digest>::decode_cfg(ok.encode(), &MAX_BATCH_SIZE).unwrap(),
            ok
        );

        // Disjoint bitmaps exceeding 4096 total set views in one batch must be rejected.
        let full_a = NullifiedBitmap {
            epoch,
            base: View::new(1),
            bits: BitMap::ones(MAX_NULLIFIED_BITMAP_VIEWS as u64),
        };
        let full_b = NullifiedBitmap {
            epoch,
            base: View::new(1 + MAX_NULLIFIED_BITMAP_VIEWS as u64),
            bits: BitMap::ones(1),
        };
        let too_many = Batch::new(vec![
            Statement::<Sha256Digest>::NullifiedBitmap(full_a),
            Statement::<Sha256Digest>::NullifiedBitmap(full_b),
        ])
        .unwrap();
        assert!(
            Batch::<Sha256Digest>::decode_cfg(too_many.encode(), &MAX_BATCH_SIZE).is_err(),
            "batch exceeding MAX_NULLIFIED_BITMAP_VIEWS total set bits must be rejected"
        );
    }

    #[test]
    fn test_record_codec_round_trips_and_bounds() {
        let cand = sample_candidate();
        let cert = Certificate::new(5, [0, 2, 4].map(Participant::new)).unwrap();
        let records = [
            Record::Vote(Vote::Notarize(cand.clone())),
            Record::Notarized {
                candidate: cand.clone(),
                signers: cert.clone(),
            },
            Record::Nullified {
                round: cand.round,
                signers: cert.clone(),
            },
            Record::Finalized {
                candidate: cand.clone(),
                signers: cert.clone(),
            },
            Record::Certified {
                round: cand.round,
                payload: cand.payload,
                success: true,
            },
            Record::Echo {
                candidate: cand.clone(),
                triggers: cert.clone(),
            },
            Record::Floor(cand.clone()),
            Record::Fast {
                candidate: cand.clone(),
                signers: cert.clone(),
            },
        ];

        let max_size = Record::<Sha256Digest>::max_encode_size(5);
        for rec in records {
            let bytes = rec.encode();
            assert!(bytes.len() <= max_size);
            assert_eq!(
                Record::<Sha256Digest>::decode_cfg(bytes.clone(), &(5, ())).unwrap(),
                rec
            );
            if matches!(
                rec,
                Record::Notarized { .. }
                    | Record::Nullified { .. }
                    | Record::Finalized { .. }
                    | Record::Echo { .. }
                    | Record::Fast { .. }
            ) {
                assert!(Record::<Sha256Digest>::decode_cfg(bytes, &(4, ())).is_err());
            }
        }

        let zero_fast: Record<Sha256Digest> = Record::Fast {
            candidate: Candidate::genesis(cand.epoch(), cand.payload),
            signers: cert,
        };
        assert!(Record::<Sha256Digest>::decode_cfg(zero_fast.encode(), &(5, ())).is_err());
        assert!(matches!(
            Record::<Sha256Digest>::decode_cfg(Bytes::from_static(&[8u8]), &(5, ())),
            Err(Error::InvalidEnum(8))
        ));
    }

    #[test]
    fn test_signed_record_and_payload_size_bounds_and_cross_variant_batch_rejection() {
        fn check_signed_bounds<I>(
            schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
            verifier: Scheme<I::PublicKey, Signed<I>>,
        ) where
            I: CertificateScheme
                + for<'a> CertVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
            I::Certificate: 'static,
        {
            let n = u32::try_from(verifier.participants().len()).unwrap();
            let cand = Candidate::new(
                Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
                View::new(u64::MAX - 2),
                Id::new(digest(33)),
                digest(44),
            );
            let id = cand.id();
            let votes: Vec<_> = schemes
                .iter()
                .enumerate()
                .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()))
                .collect();
            let sig0 = votes[0].1.clone();
            let inner = verifier.finalizer().assemble(votes.into_iter()).unwrap();
            let fin_cert = Certificate::finalization(cand.parent_id, inner);
            let receipt = verifier.receipt((0..n).map(Participant::new)).unwrap();
            let receipt_never = verifier
                .receipt_never((0..n).map(Participant::new))
                .unwrap();

            let records: Vec<Record<Sha256Digest, Lazy<I::Signature>, I::Certificate>> = vec![
                Record::Vote(Vote::Notarize(cand.clone())),
                Record::Vote(Vote::Finalize(cand.clone(), sig0.clone())),
                Record::Notarized {
                    candidate: cand.clone(),
                    signers: receipt_never.clone(),
                },
                Record::Nullified {
                    round: cand.round,
                    signers: receipt_never.clone(),
                },
                Record::Finalized {
                    candidate: cand.clone(),
                    signers: receipt,
                },
                Record::Finalized {
                    candidate: cand.clone(),
                    signers: fin_cert,
                },
                Record::Certified {
                    round: cand.round,
                    payload: cand.payload,
                    success: true,
                },
                Record::Echo {
                    candidate: cand.clone(),
                    triggers: receipt_never.clone(),
                },
                Record::Floor(cand.clone()),
                Record::Fast {
                    candidate: cand.clone(),
                    signers: receipt_never,
                },
            ];

            let max_rec =
                Record::<Sha256Digest, Lazy<I::Signature>, I::Certificate>::max_encode_size_with_inner(
                    n,
                    Signed::<I>::max_certificate_size(n),
                );
            let cfg = verifier.certificate_codec_config();
            for rec in records {
                let bytes = rec.encode();
                assert!(
                    bytes.len() <= max_rec,
                    "record size {} exceeded bound {}",
                    bytes.len(),
                    max_rec
                );
                let decoded =
                    Record::<Sha256Digest, Lazy<I::Signature>, I::Certificate>::decode_cfg(
                        bytes, &cfg,
                    )
                    .expect("signed record decodes");
                assert_eq!(decoded, rec);
            }

            // A full batch of 64 signed Finalize statements fits
            // max_payload_size::<Sha256Digest, Signed<I>>(n).
            let full_fin_batch =
                Batch::new(vec![Statement::Finalize(cand, sig0); MAX_BATCH_SIZE]).unwrap();
            let max_payload = max_payload_size::<Sha256Digest, Signed<I>>(n);
            let fin_bytes = full_fin_batch.encode();
            assert!(fin_bytes.len() <= max_payload);
            assert_eq!(
                Batch::<Sha256Digest, Lazy<I::Signature>>::decode_cfg(fin_bytes, &MAX_BATCH_SIZE)
                    .unwrap(),
                full_fin_batch
            );
        }

        let mut rng = test_rng();
        let ns = b"types_signed_bounds";

        let fx_ed = u_ed25519::fixture(&mut rng, ns, 4);
        let ed_sig = fx_ed.schemes[0]
            .sign::<Sha256Digest>(FinalizeSubject {
                id: &sample_candidate().id(),
            })
            .unwrap()
            .signature;
        check_signed_bounds(
            fx_ed.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_ed.verifier),
        );

        let fx_secp = u_secp256r1::fixture(&mut rng, ns, 4);
        check_signed_bounds(
            fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_secp.verifier),
        );

        let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, ns, 4);
        check_signed_bounds(
            fx_mpk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_mpk.verifier),
        );

        let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, ns, 4);
        check_signed_bounds(
            fx_msig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_msig.verifier),
        );

        let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, ns, 4);
        check_signed_bounds(
            fx_tpk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_tpk.verifier),
        );

        let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, ns, 4);
        check_signed_bounds(
            fx_tsig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_tsig.verifier),
        );

        // Cross-variant Batch rejection: pure Finalize bytes fail signed decode and signed
        // Finalize bytes fail pure decode.
        let cand = sample_candidate();
        let pure_batch = Batch::new(vec![Statement::Finalize(cand.clone(), Signature)]).unwrap();
        assert!(
            Batch::<Sha256Digest, Lazy<commonware_cryptography::ed25519::Signature>>::decode_cfg(
                pure_batch.encode(),
                &MAX_BATCH_SIZE,
            )
            .is_err(),
            "pure Finalize batch must fail signed decode"
        );
        let signed_batch = Batch::new(vec![Statement::Finalize(cand, ed_sig)]).unwrap();
        assert!(
            Batch::<Sha256Digest, Signature>::decode_cfg(signed_batch.encode(), &MAX_BATCH_SIZE)
                .is_err(),
            "signed Finalize batch must fail pure decode"
        );
    }

    #[test]
    fn test_message_wire_format_and_bounds() {
        // Under Unsigned a message is the untagged batch, byte for byte.
        let cand = sample_candidate();
        let pure_batch = Batch::new(vec![
            Statement::Notarize(cand.clone()),
            Statement::Finalize(cand.clone(), Signature),
            Statement::Finalized(cand),
        ])
        .unwrap();
        let batch_bytes = pure_batch.encode();
        let pure_msg: Message<Ed25519PublicKey, Sha256Digest, Unsigned> =
            Message::Batch(pure_batch);
        assert_eq!(pure_msg.encode(), batch_bytes);
        let pure_cfg = (MAX_BATCH_SIZE, (4usize, ()));
        assert_eq!(
            Message::<Ed25519PublicKey, Sha256Digest, Unsigned>::decode_cfg(batch_bytes, &pure_cfg)
                .unwrap(),
            pure_msg
        );
        assert_eq!(
            max_payload_size::<Sha256Digest, Unsigned>(50),
            Batch::<Sha256Digest, Signature>::max_encode_size(MAX_BATCH_SIZE)
        );

        fn check_signed_message<I>(
            schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
            verifier: Scheme<I::PublicKey, Signed<I>>,
        ) where
            I: CertificateScheme
                + for<'a> CertVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
            I::Certificate: 'static,
        {
            let n = u32::try_from(verifier.participants().len()).unwrap();
            let cand = Candidate::new(
                Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
                View::new(u64::MAX - 2),
                Id::new(digest(33)),
                digest(44),
            );
            let id = cand.id();
            let votes: Vec<_> = schemes
                .iter()
                .enumerate()
                .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()))
                .collect();
            let sig0 = votes[0].1.clone();
            let inner = verifier.finalizer().assemble(votes.into_iter()).unwrap();
            let finalization = Finalization {
                proposal: cand.proposal(),
                certificate: Certificate::finalization(cand.parent_id, inner),
            };

            let cfg = (MAX_BATCH_SIZE, verifier.certificate_codec_config());
            let max_payload = max_payload_size::<Sha256Digest, Signed<I>>(n);
            let full_batch =
                Batch::new(vec![Statement::Finalize(cand, sig0); MAX_BATCH_SIZE]).unwrap();
            let messages: Vec<Message<I::PublicKey, Sha256Digest, Signed<I>>> = vec![
                Message::Batch(full_batch.clone()),
                Message::Have(Round::new(Epoch::new(7), View::zero())),
                Message::Have(Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1))),
                Message::Finalization(finalization),
            ];
            for (message, tag) in messages.into_iter().zip([0u8, 1, 1, 2]) {
                let bytes = message.encode();
                assert_eq!(bytes[0], tag);
                assert!(bytes.len() <= max_payload);
                let decoded =
                    Message::<I::PublicKey, Sha256Digest, Signed<I>>::decode_cfg(bytes, &cfg)
                        .expect("signed message decodes");
                assert_eq!(decoded, message);
            }

            // A signed batch carries a tag byte in front of the batch bytes.
            let tagged =
                Message::<I::PublicKey, Sha256Digest, Signed<I>>::Batch(full_batch.clone())
                    .encode();
            assert_eq!(tagged[0], 0);
            assert_eq!(&tagged[1..], full_batch.encode().as_ref());

            // An untagged batch and an unknown tag are rejected.
            assert!(
                Message::<I::PublicKey, Sha256Digest, Signed<I>>::decode_cfg(
                    full_batch.encode(),
                    &cfg
                )
                .is_err()
            );
            assert!(
                Message::<I::PublicKey, Sha256Digest, Signed<I>>::decode_cfg(
                    Bytes::from_static(&[3u8]),
                    &cfg
                )
                .is_err()
            );

            // Have at u64::MAX decodes. The state drops it, because no held view lies above it.
            let last_have: Message<I::PublicKey, Sha256Digest, Signed<I>> =
                Message::Have(Round::new(Epoch::new(1), View::new(u64::MAX)));
            assert_eq!(
                Message::<I::PublicKey, Sha256Digest, Signed<I>>::decode_cfg(
                    last_have.encode(),
                    &cfg
                )
                .unwrap(),
                last_have
            );

            // A batch above MAX_BATCH_SIZE statements is rejected.
            let oversized = Message::<I::PublicKey, Sha256Digest, Signed<I>>::Batch(
                Batch::new(vec![
                    Statement::Nullify(Round::new(
                        Epoch::new(1),
                        View::new(1)
                    ));
                    MAX_BATCH_SIZE + 1
                ])
                .unwrap(),
            );
            assert!(
                Message::<I::PublicKey, Sha256Digest, Signed<I>>::decode_cfg(
                    oversized.encode(),
                    &cfg
                )
                .is_err()
            );
        }

        let mut rng = test_rng();
        let ns = b"types_message_bounds";
        let fx_ed = u_ed25519::fixture(&mut rng, ns, 4);
        check_signed_message(
            fx_ed.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_ed.verifier),
        );
        let fx_secp = u_secp256r1::fixture(&mut rng, ns, 4);
        check_signed_message(
            fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_secp.verifier),
        );
        let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, ns, 4);
        check_signed_message(
            fx_mpk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_mpk.verifier),
        );
        let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, ns, 4);
        check_signed_message(
            fx_msig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_msig.verifier),
        );
        let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, ns, 4);
        check_signed_message(
            fx_tpk.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_tpk.verifier),
        );
        let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, ns, 4);
        check_signed_message(
            fx_tsig.schemes.into_iter().map(Scheme::signed).collect(),
            Scheme::signed(fx_tsig.verifier),
        );

        // The bound grows with the committee for certificates that list their signers.
        assert!(
            max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(1000)
                > max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(4)
        );

        // With 600 signers the widest certificate exceeds the full batch bound, so the
        // finalization term sets the payload limit, and the limit is tight for it.
        let n = 600u32;
        let cand = Candidate::new(
            Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
            View::new(u64::MAX - 2),
            Id::new(digest(33)),
            digest(44),
        );
        let inner = commonware_cryptography::ed25519::certificate::Certificate {
            signers: commonware_cryptography::certificate::Signers::new(
                n,
                (0..n).map(Participant::new),
            )
            .unwrap(),
            signatures: (0..n)
                .map(|_| Lazy::deferred(&mut Bytes::from(vec![7u8; 64]), ()))
                .collect(),
        };
        let wide: Message<Ed25519PublicKey, Sha256Digest, Signed<u_ed25519::Scheme>> =
            Message::Finalization(Finalization {
                proposal: cand.proposal(),
                certificate: Certificate::finalization(cand.parent_id, inner),
            });
        let bytes = wide.encode();
        let bound = max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(n);
        assert!(bytes.len() > Batch::<Sha256Digest, Signature>::max_encode_size(MAX_BATCH_SIZE));
        assert!(bytes.len() <= bound && bound - bytes.len() < 20);
        let cfg = (MAX_BATCH_SIZE, (n as usize, n as usize));
        assert_eq!(
            Message::<Ed25519PublicKey, Sha256Digest, Signed<u_ed25519::Scheme>>::decode_cfg(
                bytes, &cfg
            )
            .unwrap(),
            wide
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_cryptography::ed25519::{
            Signature as Ed25519Signature, certificate::Certificate as Ed25519Certificate,
        };

        type SignedVote = Vote<Sha256Digest, Lazy<Ed25519Signature>>;
        type SignedStatement = Statement<Sha256Digest, Lazy<Ed25519Signature>>;
        type SignedBatch = Batch<Sha256Digest, Lazy<Ed25519Signature>>;
        type SignedRecord = Record<Sha256Digest, Lazy<Ed25519Signature>, Ed25519Certificate>;
        type PureMessage = Message<Ed25519PublicKey, Sha256Digest, Unsigned>;
        type SignedMessage = Message<Ed25519PublicKey, Sha256Digest, Signed<u_ed25519::Scheme>>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Id>,
            CodecConformance<Candidate<Sha256Digest>>,
            CodecConformance<Vote<Sha256Digest>>,
            CodecConformance<NullifiedBitmap>,
            CodecConformance<Statement<Sha256Digest>>,
            CodecConformance<Batch<Sha256Digest>>,
            CodecConformance<Record<Sha256Digest>>,
            CodecConformance<SignedVote>,
            CodecConformance<SignedStatement>,
            CodecConformance<SignedBatch>,
            CodecConformance<SignedRecord>,
            CodecConformance<PureMessage>,
            CodecConformance<SignedMessage>,
        }
    }
}

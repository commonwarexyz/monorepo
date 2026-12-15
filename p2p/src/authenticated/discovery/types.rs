use super::{Records, Upgrader};
use crate::{Ingress, authenticated::data::Data};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt, Write,
    config::RangeCfg,
    varint::{MAX_U32_VARINT_SIZE, MAX_U64_VARINT_SIZE, UInt},
};
#[cfg(test)]
use commonware_codec::{Copying, DecodeExt as _};
#[cfg(test)]
use commonware_cryptography::Signer;
#[cfg(test)]
use commonware_cryptography::Verifier;
use commonware_runtime::{BufMut, Clock, IoBuf};
use commonware_utils::{Array, NonEmptyBytes, SystemTimeExt, sync::RwLock, union};
use std::{collections::HashMap, fmt, sync::Arc, time::Duration};
use thiserror::Error;

/// Suffix appended to the discovery IP namespace for named address records.
const NAMED_SUFFIX: &[u8] = b"_NAMED";

const fn record_namespace(bytes: &[u8]) -> NonEmptyBytes<'_> {
    NonEmptyBytes::new(bytes).expect("discovery appends a nonempty suffix to the namespace prefix")
}

/// Returns the signing namespace for named address records derived from `ip_namespace`.
pub fn named_namespace(ip_namespace: &[u8]) -> Vec<u8> {
    union(ip_namespace, NAMED_SUFFIX)
}

/// Errors that can occur when interacting with [crate::authenticated::discovery::types].
#[derive(Error, Debug)]
pub enum Error {
    #[error("too many peers: {0}")]
    TooManyPeers(usize),
    #[error("received self")]
    ReceivedSelf,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("synchrony bound violated")]
    SynchronyBound,
    #[error("message or record not covered by the peer set of the message")]
    Uncovered,
}

/// Prefix byte used to identify a [Payload] with variant Data.
const DATA_PREFIX: u8 = crate::authenticated::data::DATA_PREFIX; // 0
/// Prefix byte used to identify a [Payload] with variant Greeting.
const GREETING_PREFIX: u8 = 1;
/// Prefix byte used to identify a [Payload] with variant BitVec.
const BIT_VEC_PREFIX: u8 = 2;
/// Prefix byte used to identify a [Payload] with variant Peers.
const PEERS_PREFIX: u8 = 3;
/// Prefix byte used to identify a [Payload] with variant NamedPeers.
const NAMED_PEERS_PREFIX: u8 = 4;
/// Prefix byte used to identify a [Payload] with variant NamedGreeting.
const NAMED_GREETING_PREFIX: u8 = 5;

/// Kind of a gossip [Payload] that the receiver rate limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GossipKind {
    /// [Payload::BitVec].
    BitVec,
    /// [Payload::Peers].
    Peers,
    /// [Payload::NamedPeers].
    NamedPeers,
}

/// Returns the kind of the gossip [Payload] that `frame` encodes, read from its tag. Does not
/// consume `frame` or check its body.
///
/// Returns `None` for an empty frame, for a tag of any other variant or of no variant, and for
/// `Peers` when `cfg` has no `keyed` configuration, as [Payload::read_cfg] rejects it then.
pub(crate) fn gossip_kind<R>(frame: &impl Buf, cfg: &PayloadConfig<R>) -> Option<GossipKind> {
    match *frame.chunk().first()? {
        BIT_VEC_PREFIX => Some(GossipKind::BitVec),
        PEERS_PREFIX if cfg.keyed.is_some() => Some(GossipKind::Peers),
        NAMED_PEERS_PREFIX => Some(GossipKind::NamedPeers),
        _ => None,
    }
}

// Use chunk size of 1 to minimize encoded size.
type BitMap = commonware_utils::bitmap::BitMap<1>;

/// The suite each tracked peer set registers for each of its names, keyed by the set's index.
///
/// Holds every tracked set, primary and secondary names alike, the local node included. The
/// tracker directory inserts a set when it tracks it and removes it when it evicts it. Peer
/// actors read it to verify the [NamedInfo] records of a [NamedPeers] message under the suites
/// of its set.
pub type KnownSuites<N, S> = Arc<RwLock<HashMap<u64, Arc<HashMap<N, S>>>>>;

/// Unprefixed encoded signature bytes carried by legacy [Info] records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSignature(pub IoBuf);

impl Write for RawSignature {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_ref());
    }
}

impl EncodeSize for RawSignature {
    fn encode_size(&self) -> usize {
        self.0.len()
    }
}

impl Read for RawSignature {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, width: &usize) -> Result<Self, CodecError> {
        let signature = buf
            .try_take_owned(*width)
            .map_err(|_| CodecError::EndOfBuffer)?;
        Ok(Self(signature))
    }
}

/// Configuration for deserializing [Payload].
///
/// Legacy `Greeting` (tag 1) and `Peers` (tag 3) records carry fixed-width signatures read with
/// `keyed`. Named records in `NamedPeers` (tag 4) and `NamedGreeting` (tag 5) carry a scheme byte
/// and a length-prefixed signature bounded by `max_signature_size`, so decoding needs no peer-set
/// lookup.
#[derive(Clone)]
pub struct PayloadConfig<R> {
    /// The maximum number of bits that can be sent in a `BitVec` message.
    pub max_bit_vec: u64,

    /// The maximum number of peers that can be sent in a `Peers` or `NamedPeers` message.
    pub max_peers: usize,

    /// The maximum length of the data that can be sent in a `Data` message.
    pub max_data_length: usize,

    /// Maximum encoded signature width accepted in a `NamedPeers` or `NamedGreeting` record.
    pub max_signature_size: usize,

    /// Configuration to read the signature of a legacy `Greeting` or `Peers` entry (signed by the
    /// key its name is), or `None` when peer names are not signing keys.
    pub keyed: Option<R>,
}

/// Payload is the only allowed message format that can be sent between peers.
///
/// `G` is the signature of a legacy [Info].
#[derive(Clone, Debug)]
pub enum Payload<N: Array, G = RawSignature> {
    /// Arbitrary data sent between peers.
    Data(Data),

    /// A legacy greeting message containing the peer's own information, signed by the key its
    /// name is.
    ///
    /// Either `Greeting` or `NamedGreeting` must be the first message sent after connection
    /// establishment. The connection is terminated if neither is received first or if a second
    /// greeting arrives.
    Greeting(Info<N, G>),

    /// Bit vector that represents the peers a peer knows about.
    ///
    /// Also used as a ping message to keep the connection alive.
    BitVec(BitVec),

    /// A vector of verifiable peer information, each [Info] signed by the key its name is.
    Peers(Vec<Info<N, G>>),

    /// A batch of self-delimited named peer records of one peer set.
    NamedPeers(NamedPeers<N>),

    /// A named greeting message containing the peer's own self-delimited [NamedInfo].
    NamedGreeting(NamedInfo<N>),
}

/// Returns an upper bound on the encoded size of any [Payload::Greeting], [Payload::BitVec],
/// [Payload::Peers], [Payload::NamedPeers], or [Payload::NamedGreeting] that [Payload::read_cfg]
/// admits under `max_bit_vec` and `max_peers`, with signatures of the upgrader of at most
/// `max_signature_size` encoded bytes.
///
/// Gossip shares its stream with application data, so the stream's frame limit must admit this
/// size.
///
/// # Panics
///
/// Panics if the bound overflows a `usize`.
pub fn max_gossip_size<N: Array>(
    max_bit_vec: u64,
    max_peers: usize,
    max_signature_size: usize,
) -> usize {
    let named_info = NamedInfo::<N>::max_encode_size(max_signature_size);
    let bit_vec = BitMap::max_encode_size(max_bit_vec)
        .checked_add(MAX_U64_VARINT_SIZE)
        .expect("bit vector size overflow");
    let named_peers = max_peers
        .checked_mul(named_info)
        .and_then(|size| size.checked_add(MAX_U64_VARINT_SIZE))
        .and_then(|size| size.checked_add(MAX_U32_VARINT_SIZE))
        .expect("peers size overflow");
    named_info
        .max(bit_vec)
        .max(named_peers)
        .checked_add(u8::SIZE)
        .expect("gossip size overflow")
}

impl<N: Array, G: EncodeSize> EncodeSize for Payload<N, G> {
    fn encode_size(&self) -> usize {
        (match self {
            Self::Data(data) => data.encode_size(),
            Self::Greeting(info) => info.encode_size(),
            Self::BitVec(bit_vec) => bit_vec.encode_size(),
            Self::Peers(peers) => peers.encode_size(),
            Self::NamedPeers(peers) => peers.encode_size(),
            Self::NamedGreeting(info) => info.encode_size(),
        }) + 1
    }
}

impl<N: Array, G: Write> Write for Payload<N, G> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Data(data) => {
                DATA_PREFIX.write(buf);
                data.write(buf);
            }
            Self::Greeting(info) => {
                GREETING_PREFIX.write(buf);
                info.write(buf);
            }
            Self::BitVec(bit_vec) => {
                BIT_VEC_PREFIX.write(buf);
                bit_vec.write(buf);
            }
            Self::Peers(peers) => {
                PEERS_PREFIX.write(buf);
                peers.write(buf);
            }
            Self::NamedPeers(peers) => {
                NAMED_PEERS_PREFIX.write(buf);
                peers.write(buf);
            }
            Self::NamedGreeting(info) => {
                NAMED_GREETING_PREFIX.write(buf);
                info.write(buf);
            }
        }
    }
}

impl<N: Array, G: Read> Read for Payload<N, G> {
    type Cfg = PayloadConfig<G::Cfg>;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let PayloadConfig {
            max_bit_vec,
            max_peers,
            max_data_length,
            max_signature_size,
            keyed,
        } = cfg;

        let payload_type = <u8>::read(buf)?;
        match payload_type {
            DATA_PREFIX => {
                let data = Data::read_cfg(buf, &(..=*max_data_length).into())?;
                Ok(Self::Data(data))
            }
            GREETING_PREFIX => {
                let signature = keyed.as_ref().ok_or(CodecError::Invalid(
                    "Greeting",
                    "peer names are not signing keys",
                ))?;
                let info = Info::<N, G>::read_cfg(buf, signature)?;
                Ok(Self::Greeting(info))
            }
            BIT_VEC_PREFIX => {
                let bit_vec = BitVec::read_cfg(buf, max_bit_vec)?;
                Ok(Self::BitVec(bit_vec))
            }
            PEERS_PREFIX => {
                let signature = keyed.as_ref().ok_or(CodecError::Invalid(
                    "Peers",
                    "peer names are not signing keys",
                ))?;
                let peers = Vec::<Info<N, G>>::read_cfg(
                    buf,
                    &(RangeCfg::new(..=*max_peers), signature.clone()),
                )?;
                Ok(Self::Peers(peers))
            }
            NAMED_PEERS_PREFIX => {
                let index = UInt::read(buf)?.into();
                let named = Vec::<NamedInfo<N>>::read_cfg(
                    buf,
                    &(RangeCfg::new(..=*max_peers), *max_signature_size),
                )?;
                Ok(Self::NamedPeers(NamedPeers { index, named }))
            }
            NAMED_GREETING_PREFIX => {
                let info = NamedInfo::<N>::read_cfg(buf, max_signature_size)?;
                Ok(Self::NamedGreeting(info))
            }
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

// [Payload::NamedPeers] and [Payload::NamedGreeting] are not generated here. The conformance
// tests of [NamedPeers] and [NamedInfo] pin their bodies, and the conformance fixture of
// [Payload] pins the legacy cases 0..=3.
#[cfg(feature = "arbitrary")]
impl<N: Array, G> arbitrary::Arbitrary<'_> for Payload<N, G>
where
    N: for<'a> arbitrary::Arbitrary<'a>,
    G: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let choice = u.int_in_range(0..=3)?;
        match choice {
            0 => Ok(Self::Data(u.arbitrary()?)),
            1 => Ok(Self::Greeting(u.arbitrary()?)),
            2 => Ok(Self::BitVec(u.arbitrary()?)),
            3 => Ok(Self::Peers(u.arbitrary()?)),
            _ => unreachable!(),
        }
    }
}

/// BitVec is a bit vector that represents the peers a peer knows about at a given index.
///
/// A peer should respond with a `Peers` or `NamedPeers` message if they know of any peers that the
/// sender does not.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct BitVec {
    /// The index that the bit vector applies to.
    pub index: u64,

    /// The bit vector itself.
    pub bits: BitMap,
}

impl EncodeSize for BitVec {
    fn encode_size(&self) -> usize {
        UInt(self.index).encode_size() + self.bits.encode_size()
    }
}

impl Write for BitVec {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.index).write(buf);
        self.bits.write(buf);
    }
}

impl Read for BitVec {
    type Cfg = u64;

    fn read_cfg(buf: &mut impl Buf, max_bits: &u64) -> Result<Self, CodecError> {
        let index = UInt::read(buf)?.into();
        let bits = BitMap::read_cfg(buf, &(..=*max_bits).into())?;
        Ok(Self { index, bits })
    }
}

/// A self-delimited signed message from a peer attesting to its own ingress address under a
/// named suite.
///
/// Unlike legacy [Info], the wire record carries the suite's scheme byte and a length-prefixed
/// signature, and the signature covers `(name, ingress, timestamp, scheme)` in the named
/// discovery namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedInfo<N: Array> {
    /// The ingress address of the peer (how to dial them).
    pub ingress: Ingress,

    /// The timestamp (epoch milliseconds) at which the ingress was signed over.
    pub timestamp: u64,

    /// The name of the peer.
    pub name: N,

    /// Application-chosen byte identifying the registry entry. The signature covers this byte.
    pub scheme: u8,

    /// Length-prefixed encoded signature over `(name, ingress, timestamp, scheme)`.
    pub signature: IoBuf,
}

impl<N: Array> NamedInfo<N> {
    /// Returns an upper bound on the encoded size of any [NamedInfo] whose signature encodes to
    /// at most `max_signature_size` bytes.
    ///
    /// # Panics
    ///
    /// Panics if the bound overflows a `usize`.
    pub const fn max_encode_size(max_signature_size: usize) -> usize {
        let Some(fields) = (Ingress::MAX_ENCODE_SIZE + MAX_U64_VARINT_SIZE).checked_add(N::SIZE)
        else {
            panic!("record size overflow");
        };
        let Some(fields) = fields.checked_add(u8::SIZE + MAX_U32_VARINT_SIZE) else {
            panic!("record size overflow");
        };
        fields
            .checked_add(max_signature_size)
            .expect("record size overflow")
    }

    /// Returns the encoded payload signed by a [NamedInfo].
    pub fn payload(name: &N, ingress: &Ingress, timestamp: u64, scheme: u8) -> IoBuf {
        (name.clone(), ingress.clone(), timestamp, scheme)
            .encode()
            .into()
    }

    /// Sign a [NamedInfo] with the supplied signing function under the named namespace derived
    /// from `ip_namespace`.
    #[cfg(test)]
    pub fn sign<G: Encode>(
        name: N,
        ip_namespace: &[u8],
        ingress: impl Into<Ingress>,
        timestamp: u64,
        scheme: u8,
        sign: impl FnOnce(&[u8], &[u8]) -> G,
    ) -> Self {
        let ingress = ingress.into();
        let message = Self::payload(&name, &ingress, timestamp, scheme);
        let signature = sign(&named_namespace(ip_namespace), message.as_ref())
            .encode()
            .into();
        Self {
            ingress,
            timestamp,
            name,
            scheme,
            signature,
        }
    }
}

impl<N: Array> EncodeSize for NamedInfo<N> {
    fn encode_size(&self) -> usize {
        self.ingress.encode_size()
            + UInt(self.timestamp).encode_size()
            + self.name.encode_size()
            + u8::SIZE
            + self.signature.encode_size()
    }
}

impl<N: Array> Write for NamedInfo<N> {
    fn write(&self, buf: &mut impl BufMut) {
        self.ingress.write(buf);
        UInt(self.timestamp).write(buf);
        self.name.write(buf);
        self.scheme.write(buf);
        self.signature.write(buf);
    }
}

impl<N: Array> Read for NamedInfo<N> {
    /// Maximum encoded signature length in bytes.
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_signature_size: &usize) -> Result<Self, CodecError> {
        let ingress = Ingress::read(buf)?;
        let timestamp = UInt::read(buf)?.into();
        let name = N::read(buf)?;
        let scheme = u8::read(buf)?;
        let signature = IoBuf::read_cfg(buf, &(..=*max_signature_size).into())?;
        Ok(Self {
            ingress,
            timestamp,
            name,
            scheme,
            signature,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<N: Array> arbitrary::Arbitrary<'_> for NamedInfo<N>
where
    N: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let ingress = u.arbitrary()?;
        let timestamp = u.arbitrary()?;
        let name = u.arbitrary()?;
        let scheme = u.arbitrary()?;
        let signature = u.arbitrary()?;
        Ok(Self {
            ingress,
            timestamp,
            name,
            scheme,
            signature,
        })
    }
}

/// A batch of self-delimited named peer records of one peer set.
///
/// ```text
///   index (varint u64) | count (varint) | NamedInfo | NamedInfo | ..
/// ```
///
/// Sent as the reply to a [BitVec] for a peer set whose protocol makes named records. A peer set
/// has one protocol, so every record of a reply is of one format: a set of a legacy protocol is
/// answered with [Payload::Peers]. Decoding needs no peer set. The receiver verifies each record
/// under the suite that set `index` registers for its peer.
#[derive(Clone, Debug)]
pub struct NamedPeers<N: Array> {
    /// The index of the peer set this message answers, as in the [BitVec] it replies to. It is
    /// not signed. A record attached to a set that registers another suite for its peer fails
    /// to verify.
    pub index: u64,

    /// Self-delimited named records carrying their scheme byte and length-prefixed signature.
    pub named: Vec<NamedInfo<N>>,
}

impl<N: Array> EncodeSize for NamedPeers<N> {
    fn encode_size(&self) -> usize {
        UInt(self.index).encode_size() + self.named.encode_size()
    }
}

impl<N: Array> Write for NamedPeers<N> {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.index).write(buf);
        self.named.write(buf);
    }
}

#[cfg(feature = "arbitrary")]
impl<N: Array> arbitrary::Arbitrary<'_> for NamedPeers<N>
where
    N: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let index = u.arbitrary()?;
        let named = u.arbitrary()?;
        Ok(Self { index, named })
    }
}

/// A signed peer address record: either legacy keyed [Info] or self-delimited [NamedInfo].
#[derive(Clone, Debug)]
pub enum Signed<N: Array> {
    /// Legacy record signed by the key that identifies the peer.
    Keyed(Info<N>),

    /// Named record carrying its scheme byte and length-prefixed signature.
    Named(NamedInfo<N>),
}

impl<N: Array> Signed<N> {
    /// Returns the peer's ingress address.
    pub const fn ingress(&self) -> &Ingress {
        match self {
            Self::Keyed(info) => &info.ingress,
            Self::Named(info) => &info.ingress,
        }
    }

    /// Returns the record's timestamp in epoch milliseconds.
    pub const fn timestamp(&self) -> u64 {
        match self {
            Self::Keyed(info) => info.timestamp,
            Self::Named(info) => info.timestamp,
        }
    }

    /// Returns the peer's name.
    pub const fn name(&self) -> &N {
        match self {
            Self::Keyed(info) => &info.name,
            Self::Named(info) => &info.name,
        }
    }

    /// Copies the signature into its own compact buffer so caching this record does not retain a
    /// larger received gossip frame.
    pub fn detach_signature(&mut self) {
        match self {
            Self::Keyed(info) => {
                info.signature.0 = IoBuf::copy_from_slice(info.signature.0.as_ref());
            }
            Self::Named(info) => {
                info.signature = IoBuf::copy_from_slice(info.signature.as_ref());
            }
        }
    }
}

/// A signed message from a peer attesting to its own ingress address at a given time.
///
/// This is used to share the peer's ingress address with other peers in a verified manner. The
/// signature covers the address and the time. The name travels beside them. The signature must
/// verify under the key the name encodes. `G` is the signature.
#[derive(Clone, Debug)]
pub struct Info<N: Array, G = RawSignature> {
    /// The ingress address of the peer (how to dial them).
    pub ingress: Ingress,

    /// The timestamp (epoch milliseconds) at which the ingress was signed over.
    pub timestamp: u64,

    /// The name of the peer.
    pub name: N,

    /// The peer's signature over the ingress and timestamp.
    pub signature: G,
}

impl<N: Array, G> Info<N, G> {
    /// Returns an upper bound on the encoded size of any [Info] whose signature encodes to at
    /// most `max_signature_size` bytes.
    ///
    /// # Panics
    ///
    /// Panics if the bound overflows a `usize`.
    #[cfg(test)]
    pub const fn max_encode_size(max_signature_size: usize) -> usize {
        let fields = (Ingress::MAX_ENCODE_SIZE + MAX_U64_VARINT_SIZE)
            .checked_add(N::SIZE)
            .expect("record size overflow");
        fields
            .checked_add(max_signature_size)
            .expect("record size overflow")
    }
}

impl<N: Array> Info<N> {
    /// Sign the [Info] message with the supplied identity and signing function.
    #[cfg(test)]
    pub fn sign<G: Encode>(
        name: N,
        namespace: &[u8],
        ingress: impl Into<Ingress>,
        timestamp: u64,
        sign: impl FnOnce(&[u8], &[u8]) -> G,
    ) -> Self {
        let ingress = ingress.into();
        let signature = RawSignature(
            sign(namespace, &(ingress.clone(), timestamp).encode())
                .encode()
                .into(),
        );
        Self {
            ingress,
            timestamp,
            name,
            signature,
        }
    }
}

impl<N: Array, G: EncodeSize> EncodeSize for Info<N, G> {
    fn encode_size(&self) -> usize {
        self.ingress.encode_size()
            + UInt(self.timestamp).encode_size()
            + self.name.encode_size()
            + self.signature.encode_size()
    }
}

impl<N: Array, G: Write> Write for Info<N, G> {
    fn write(&self, buf: &mut impl BufMut) {
        self.ingress.write(buf);
        UInt(self.timestamp).write(buf);
        self.name.write(buf);
        self.signature.write(buf);
    }
}

impl<N: Array, G: Read> Read for Info<N, G> {
    type Cfg = G::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let ingress = Ingress::read(buf)?;
        let timestamp = UInt::read(buf)?.into();
        let name = N::read(buf)?;
        let signature = G::read_cfg(buf, cfg)?;
        Ok(Self {
            ingress,
            timestamp,
            name,
            signature,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<N: Array, G> arbitrary::Arbitrary<'_> for Info<N, G>
where
    N: for<'a> arbitrary::Arbitrary<'a>,
    G: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let ingress = u.arbitrary()?;
        let timestamp = u.arbitrary()?;
        let name = u.arbitrary()?;
        let signature = u.arbitrary()?;

        Ok(Self {
            ingress,
            timestamp,
            name,
            signature,
        })
    }
}

/// The local node's address, attested once and signed for an own suite on demand.
pub struct Myself<N: Array, S> {
    /// The local name.
    pub name: N,

    /// The address other peers dial the local node at.
    pub ingress: Ingress,

    /// When the address was attested, in milliseconds since the Unix epoch.
    pub timestamp: u64,

    /// Namespace of address records.
    pub namespace: Vec<u8>,

    /// Signs and verifies the record.
    pub keys: Arc<dyn Records<N, S>>,
}

impl<N: Array, S: 'static> Myself<N, S> {
    /// Signs a legacy keyed [Info] with the key the own suite `suite` names.
    fn sign_keyed(&self, suite: &S) -> Option<Info<N>> {
        let message = (self.ingress.clone(), self.timestamp).encode();
        let signature = RawSignature(self.keys.sign(
            suite,
            record_namespace(&self.namespace),
            &message,
        )?);
        Some(Info {
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            name: self.name.clone(),
            signature,
        })
    }

    /// Signs a named [NamedInfo] with the key the own suite `suite` names.
    fn sign_named(&self, suite: &S, scheme: u8) -> Option<NamedInfo<N>> {
        let namespace = named_namespace(&self.namespace);
        let message = NamedInfo::payload(&self.name, &self.ingress, self.timestamp, scheme);
        let signature = self
            .keys
            .sign(suite, record_namespace(&namespace), message.as_ref())?;
        Some(NamedInfo {
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            name: self.name.clone(),
            scheme,
            signature,
        })
    }

    /// Returns the local record signed with the key the own suite `suite` names, or `None` if the
    /// local node does not hold that key.
    pub fn sign(&self, suite: &S) -> Option<Signed<N>> {
        self.keys.scheme(suite).map_or_else(
            || self.sign_keyed(suite).map(Signed::Keyed),
            |scheme| self.sign_named(suite, scheme).map(Signed::Named),
        )
    }

    /// Returns the address of the holder of `signer`, named by its key, attested at `timestamp`.
    #[cfg(test)]
    pub(crate) fn keyed<P: Signer<PublicKey = N>>(
        signer: P,
        namespace: &[u8],
        ingress: impl Into<Ingress>,
        timestamp: u64,
    ) -> Self {
        Self {
            name: signer.public_key(),
            ingress: ingress.into(),
            timestamp,
            namespace: namespace.to_vec(),
            keys: Arc::new(Keyed(signer)),
        }
    }
}

impl<N: Array, S> Clone for Myself<N, S> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            namespace: self.namespace.clone(),
            keys: self.keys.clone(),
        }
    }
}

impl<N: Array, S> fmt::Debug for Myself<N, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Myself")
            .field("name", &self.name)
            .field("ingress", &self.ingress)
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// Signs with one signer whatever the suite, and verifies under the key a peer is named by.
#[cfg(test)]
pub(crate) struct Keyed<P>(pub P);

#[cfg(test)]
impl<P: Signer, S> Records<P::PublicKey, S> for Keyed<P> {
    fn max_signature_size(&self) -> usize {
        <P::Signature as FixedSize>::SIZE
    }

    fn sign(&self, _: &S, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf> {
        Some(self.0.sign(namespace.get(), message).encode().into())
    }

    fn verify(
        &self,
        name: &P::PublicKey,
        _: &S,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        <Self as Records<P::PublicKey, S>>::verify_keyed(self, name, namespace, message, signature)
    }

    fn scheme(&self, _: &S) -> Option<u8> {
        None
    }

    fn keyed_signature_size(&self) -> Option<usize> {
        Some(<P::Signature as FixedSize>::SIZE)
    }

    fn verify_keyed(
        &self,
        name: &P::PublicKey,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        P::Signature::decode(Copying(signature))
            .is_ok_and(|sig| name.verify(namespace.get(), message, &sig))
    }
}

/// Signs and verifies as [Keyed] does, with `u8` suites of which the even ones alone name a peer
/// by its key.
#[cfg(test)]
pub(crate) struct Parity<P>(pub Keyed<P>);

#[cfg(test)]
impl<P: Signer> Records<P::PublicKey, u8> for Parity<P> {
    fn max_signature_size(&self) -> usize {
        <P::Signature as FixedSize>::SIZE
    }

    fn sign(&self, suite: &u8, namespace: NonEmptyBytes<'_>, message: &[u8]) -> Option<IoBuf> {
        self.0.sign(suite, namespace, message)
    }

    fn verify(
        &self,
        name: &P::PublicKey,
        suite: &u8,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.0.verify(name, suite, namespace, message, signature)
    }

    fn scheme(&self, suite: &u8) -> Option<u8> {
        (!suite.is_multiple_of(2)).then_some(*suite)
    }

    fn keyed_signature_size(&self) -> Option<usize> {
        <Keyed<P> as Records<P::PublicKey, u8>>::keyed_signature_size(&self.0)
    }

    fn verify_keyed(
        &self,
        name: &P::PublicKey,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        <Keyed<P> as Records<P::PublicKey, u8>>::verify_keyed(
            &self.0, name, namespace, message, signature,
        )
    }
}

/// Validate peer gossip payloads against configurability and basic safety checks.
#[derive(Clone)]
pub struct InfoVerifier<U: Upgrader> {
    /// The name of the verifier.
    me: U::Name,

    /// Reads and verifies signatures under the key a suite gives a peer.
    identity: Arc<U::Identity>,

    /// The suites of every tracked peer set, updated by the tracker directory.
    known: KnownSuites<U::Name, U::Suite>,

    /// The maximum number of records allowable in a single gossip message.
    peer_gossip_max_count: usize,

    /// The time bound for synchrony. Messages with timestamps greater than this far into the
    /// future will be considered malformed.
    synchrony_bound: Duration,

    /// The namespace used to sign and verify legacy [Info] messages.
    ip_namespace: Vec<u8>,

    /// The namespace used to sign and verify [NamedInfo] messages.
    named_namespace: Vec<u8>,
}

impl<U: Upgrader> InfoVerifier<U> {
    /// Verifies records with the identity of `handshake`.
    #[cfg(test)]
    pub fn new(
        handshake: U,
        peer_gossip_max_count: usize,
        synchrony_bound: Duration,
        ip_namespace: Vec<u8>,
    ) -> Self {
        Self::from_arc(
            handshake.name(),
            Arc::new(handshake.identity().clone()),
            peer_gossip_max_count,
            synchrony_bound,
            ip_namespace,
        )
    }

    /// Shares the local identity with the record signer.
    pub fn from_arc(
        me: U::Name,
        identity: Arc<U::Identity>,
        peer_gossip_max_count: usize,
        synchrony_bound: Duration,
        ip_namespace: Vec<u8>,
    ) -> Self {
        let named_namespace = named_namespace(&ip_namespace);
        Self {
            me,
            identity,
            known: KnownSuites::default(),
            peer_gossip_max_count,
            synchrony_bound,
            ip_namespace,
            named_namespace,
        }
    }

    /// Returns the shared map of tracked peer sets updated by the tracker directory.
    pub fn known(&self) -> KnownSuites<U::Name, U::Suite> {
        self.known.clone()
    }

    /// Returns an upper bound on the encoded width of any signature of the identity.
    pub fn max_signature_size(&self) -> usize {
        self.identity.max_signature_size()
    }

    /// Returns the encoded width of a legacy `Greeting` or `Peers` signature, or `None` when
    /// peer names are not signing keys.
    pub fn keyed_signature_size(&self) -> Option<usize> {
        self.identity.keyed_signature_size()
    }

    /// Validate the peer information of a `Peers` message: each entry must verify under the key
    /// its name is.
    ///
    /// Returns an error if the list itself or any entry can be considered malformed.
    pub fn validate_peers(&self, clock: &impl Clock, infos: &[Info<U::Name>]) -> Result<(), Error> {
        // Ensure there aren't too many peers sent
        if infos.len() > self.peer_gossip_max_count {
            return Err(Error::TooManyPeers(infos.len()));
        }

        // We allow peers to be sent in any order when responding to a bit vector (allows
        // for selecting a random subset of peers when there are too many) and allow
        // for duplicates (no need to create an additional set to check this)
        for info in infos {
            self.check(clock, &info.name, info.timestamp)?;
            self.verify_keyed_info(info)?;
        }
        Ok(())
    }

    /// Validate a `NamedPeers` message.
    ///
    /// A message for a set this node does not track is skipped as a whole. A message for a
    /// tracked set that registers a legacy suite is rejected, even with no records.
    /// Otherwise each record is checked, after self and synchrony
    /// checks, against the suite that set `peers.index` registers for its peer. The set must
    /// name the peer, and the record must carry that suite's scheme byte and verify under it,
    /// or the whole message is rejected.
    ///
    /// ```text
    ///   set `peers.index`          message
    ///   not tracked              skipped as a whole
    ///   tracked, no members      only an empty reply is accepted
    ///   tracked, legacy suite    rejected, even with no records
    ///   tracked, named entry     every record checked, one failure rejects the message
    /// ```
    #[allow(clippy::type_complexity)]
    pub fn validate_named_peers(
        &self,
        clock: &impl Clock,
        peers: NamedPeers<U::Name>,
    ) -> Result<Vec<(Signed<U::Name>, U::Suite)>, Error>
    where
        U::Suite: Clone,
    {
        if peers.named.len() > self.peer_gossip_max_count {
            return Err(Error::TooManyPeers(peers.named.len()));
        }

        // The tracker inserts and evicts a set as a whole, so the set read here holds every
        // name it registers. A message for a set this node does not track is skipped before any
        // of its entries is looked at.
        let Some(set) = self.known.read().get(&peers.index).cloned() else {
            return Ok(Vec::new());
        };

        // A set has one entry, so any of its suites tells whether it is a legacy one. Such a
        // set is answered with legacy records, never with this message.
        if set
            .values()
            .next()
            .is_some_and(|suite| self.identity.scheme(suite).is_none())
        {
            return Err(Error::Uncovered);
        }

        let namespace = record_namespace(&self.named_namespace);
        let mut verified = Vec::new();
        for info in peers.named {
            self.check(clock, &info.name, info.timestamp)?;

            // The set covers a record only if it names its peer under a suite of the record's
            // scheme byte.
            let Some(suite) = set.get(&info.name) else {
                return Err(Error::Uncovered);
            };
            if self.identity.scheme(suite) != Some(info.scheme) {
                return Err(Error::InvalidSignature);
            }
            let message =
                NamedInfo::payload(&info.name, &info.ingress, info.timestamp, info.scheme);
            if !self.identity.verify(
                &info.name,
                suite,
                namespace,
                message.as_ref(),
                info.signature.as_ref(),
            ) {
                return Err(Error::InvalidSignature);
            }
            verified.push((Signed::Named(info), suite.clone()));
        }
        Ok(verified)
    }

    /// Validate a legacy `Greeting` under the connection's `suite`.
    ///
    /// Rejects the greeting unless `suite` uses legacy keyed records and the signature verifies
    /// under the key `info.name` encodes.
    pub fn validate_keyed_greeting(
        &self,
        clock: &impl Clock,
        info: &Info<U::Name>,
        suite: &U::Suite,
    ) -> Result<(), Error> {
        self.check(clock, &info.name, info.timestamp)?;
        if self.identity.scheme(suite).is_some() {
            return Err(Error::InvalidSignature);
        }
        self.verify_keyed_info(info)
    }

    /// Verify a legacy [Info] signature under the key its name is.
    fn verify_keyed_info(&self, info: &Info<U::Name>) -> Result<(), Error> {
        let message = (info.ingress.clone(), info.timestamp).encode();
        if !self.identity.verify_keyed(
            &info.name,
            record_namespace(&self.ip_namespace),
            &message,
            info.signature.0.as_ref(),
        ) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    /// Validate a `NamedGreeting` under the connection's `suite`.
    ///
    /// Rejects the greeting unless `suite` is named with matching scheme byte and verifies the
    /// signature.
    pub fn validate_named_greeting(
        &self,
        clock: &impl Clock,
        info: &NamedInfo<U::Name>,
        suite: &U::Suite,
    ) -> Result<(), Error> {
        self.check(clock, &info.name, info.timestamp)?;
        if self.identity.scheme(suite) != Some(info.scheme) {
            return Err(Error::InvalidSignature);
        }
        let message = NamedInfo::payload(&info.name, &info.ingress, info.timestamp, info.scheme);
        if !self.identity.verify(
            &info.name,
            suite,
            record_namespace(&self.named_namespace),
            message.as_ref(),
            info.signature.as_ref(),
        ) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    /// Checks that the information is not about the verifier and is not from the future.
    fn check(&self, clock: &impl Clock, name: &U::Name, timestamp: u64) -> Result<(), Error> {
        // Check if peer is us
        if *name == self.me {
            return Err(Error::ReceivedSelf);
        }

        // Check if timestamp is too far into the future
        if Duration::from_millis(timestamp)
            > clock.current().epoch().saturating_add(self.synchrony_bound)
        {
            return Err(Error::SynchronyBound);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::{
        MAX_PAYLOAD_OVERHEAD,
        data::allocations::{allocation_calls_during, frame},
        discovery::HasIdentity as _,
        stream::test_upgrader,
    };
    use commonware_codec::Decode;
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer, ed25519,
        secp256r1::standard::{PrivateKey, PublicKey, Signature},
    };
    use commonware_cryptography_ml_dsa as ml_dsa;
    use commonware_math::algebra::Random;
    use commonware_runtime::{Clock, IoBuf, IoBufs, Runner, deterministic};
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader as _,
        cups::{self, Cups},
        sake::{self, Identity, Sake, X25519},
    };
    use commonware_utils::{hostname, sequence::FixedBytes, test_rng};
    use std::{net::SocketAddr, time::Duration};

    const NAMESPACE: &[u8] = b"test";

    /// Handshake of a peer named by its key.
    type TestUpgrader = SakeCups<PublicKey, ChaCha20Poly1305>;

    /// Returns the handshake of the holder of `signer`, named by its key.
    fn upgrader(signer: PrivateKey) -> TestUpgrader {
        test_upgrader(signer, Duration::from_secs(5), Duration::from_secs(10))
    }

    /// Returns the keyed secp256r1 suite for [TestUpgrader].
    fn keyed_suite() -> SakeCupsSuite {
        SakeCupsSuite::keyed::<PublicKey, _>(X25519, sake::Legacy::V1, cups::Version::V1)
    }

    /// Validates `infos` as the records of a `Peers` message.
    fn validate(
        validator: &InfoVerifier<TestUpgrader>,
        clock: &impl Clock,
        infos: Vec<Info<PublicKey>>,
    ) -> Result<(), Error> {
        validator.validate_peers(clock, &infos)
    }

    /// Returns whether `info` verifies under the key its name is.
    fn verify_keyed(upgrader: &TestUpgrader, info: &Info<PublicKey>) -> bool {
        let message = (info.ingress.clone(), info.timestamp).encode();
        Records::verify_keyed(
            upgrader.identity(),
            &info.name,
            NonEmptyBytes!(NAMESPACE),
            &message,
            info.signature.0.as_ref(),
        )
    }

    fn signed_peer_info(rng: &mut impl rand_core::CryptoRng) -> Info<PublicKey, Signature> {
        let signer = PrivateKey::random(rng);
        Info {
            ingress: Ingress::Socket(SocketAddr::from(([127, 0, 0, 1], 8080))),
            timestamp: 1234567890,
            name: signer.public_key(),
            signature: signer.sign(NAMESPACE, &[1, 2, 3, 4, 5]),
        }
    }

    fn signed_named_peer_info(
        rng: &mut impl rand_core::CryptoRng,
        scheme: u8,
    ) -> NamedInfo<PublicKey> {
        let signer = PrivateKey::random(rng);
        NamedInfo::sign(
            signer.public_key(),
            NAMESPACE,
            Ingress::Socket(SocketAddr::from(([127, 0, 0, 1], 8080))),
            1234567890,
            scheme,
            |namespace, message| signer.sign(namespace, message),
        )
    }

    #[test]
    fn test_data_prefix_value() {
        assert_eq!(DATA_PREFIX, 0);
    }

    #[test]
    fn test_bit_vec_codec() {
        let original = BitVec {
            index: 1234,
            bits: BitMap::ones(71),
        };
        let decoded = BitVec::decode_cfg(original.encode(), &71).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_signed_peer_info_codec() {
        let mut rng = test_rng();
        let original = vec![
            signed_peer_info(&mut rng),
            signed_peer_info(&mut rng),
            signed_peer_info(&mut rng),
        ];
        let encoded = original.encode();
        let decoded =
            Vec::<Info<PublicKey, Signature>>::decode_cfg(encoded, &(RangeCfg::new(3..=3), ()))
                .unwrap();
        for (original, decoded) in original.iter().zip(decoded.iter()) {
            assert_eq!(original.ingress, decoded.ingress);
            assert_eq!(original.timestamp, decoded.timestamp);
            assert_eq!(original.name, decoded.name);
            assert_eq!(original.signature, decoded.signature);
        }

        let too_short = Vec::<Info<PublicKey, Signature>>::decode_cfg(
            original.encode(),
            &(RangeCfg::new(..3), ()),
        );
        assert!(matches!(too_short, Err(CodecError::InvalidLength(3))));

        let too_long = Vec::<Info<PublicKey, Signature>>::decode_cfg(
            original.encode(),
            &(RangeCfg::new(4..), ()),
        );
        assert!(matches!(too_long, Err(CodecError::InvalidLength(3))));
    }

    #[test]
    fn test_payload_codec() {
        let mut rng = test_rng();

        // Config for the codec
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 100,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };

        // Test Greeting
        let original = signed_peer_info(&mut rng);
        let encoded = Payload::Greeting(original.clone()).encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::Greeting(info)) => info,
            _ => panic!("Expected Greeting payload"),
        };
        assert_eq!(original.ingress, decoded.ingress);
        assert_eq!(original.timestamp, decoded.timestamp);
        assert_eq!(original.name, decoded.name);
        assert_eq!(original.signature, decoded.signature);

        // Test NamedGreeting
        let named_greeting = signed_named_peer_info(&mut rng, 3);
        let encoded =
            Payload::<PublicKey, Signature>::NamedGreeting(named_greeting.clone()).encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::NamedGreeting(info)) => info,
            _ => panic!("Expected NamedGreeting payload"),
        };
        assert_eq!(named_greeting, decoded);

        // Test BitVec
        let original = BitVec {
            index: 1234,
            bits: BitMap::ones(100),
        };
        let encoded = Payload::<PublicKey, Signature>::BitVec(original.clone()).encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::BitVec(b)) => b,
            _ => panic!(),
        };
        assert_eq!(original, decoded);

        // Test Peers
        let original = vec![signed_peer_info(&mut rng), signed_peer_info(&mut rng)];
        let encoded = Payload::<PublicKey, Signature>::Peers(original.clone()).encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::Peers(p)) => p,
            _ => panic!(),
        };
        assert_eq!(original.len(), decoded.len());
        for (a, b) in original.iter().zip(decoded.iter()) {
            assert_eq!(a.ingress, b.ingress);
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!(a.name, b.name);
            assert_eq!(a.signature, b.signature);
        }

        // Test NamedPeers
        let named = vec![
            signed_named_peer_info(&mut rng, 1),
            signed_named_peer_info(&mut rng, 2),
        ];
        let encoded = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: u64::MAX,
            named: named.clone(),
        })
        .encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::NamedPeers(p)) => p,
            _ => panic!(),
        };
        assert_eq!(decoded.index, u64::MAX);
        assert_eq!(named, decoded.named);

        // Test Data
        let original = Data {
            channel: 12345,
            message: IoBuf::from(b"Hello, world!"),
        };
        let encoded = Payload::<PublicKey, Signature>::Data(original.clone()).encode();
        let decoded = match Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey, Signature>::Data(d)) => d,
            _ => panic!(),
        };
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_payload_decode_invalid_type() {
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 100,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        // Type byte 6 is invalid (Data=0, Greeting=1, BitVec=2, Peers=3, NamedPeers=4, NamedGreeting=5)
        let invalid_payload = [6, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let result = Payload::<PublicKey, Signature>::decode_cfg(Copying(&invalid_payload), &cfg);
        assert!(result.is_err());
    }

    /// Checks that [gossip_kind] agrees with the decoder on every variant, with and without a
    /// `keyed` configuration, and finds no kind in an empty frame or an unknown tag.
    #[test]
    fn test_gossip_kind_agrees_with_decode() {
        let mut rng = test_rng();
        let keyed = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 100,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let unkeyed = PayloadConfig {
            keyed: None,
            ..keyed
        };
        let payloads = [
            Payload::<PublicKey, Signature>::Data(Data {
                channel: 0,
                message: IoBuf::from(b"data"),
            }),
            Payload::Greeting(signed_peer_info(&mut rng)),
            Payload::BitVec(BitVec {
                index: 0,
                bits: BitMap::ones(10),
            }),
            Payload::Peers(vec![signed_peer_info(&mut rng)]),
            Payload::NamedPeers(NamedPeers {
                index: 0,
                named: vec![signed_named_peer_info(&mut rng, 1)],
            }),
            Payload::NamedGreeting(signed_named_peer_info(&mut rng, 1)),
        ];
        for payload in payloads {
            // The tag is alone in the first chunk of the frame.
            let encoded = payload.encode();
            let frame = IoBufs::from([
                IoBuf::from(encoded.slice(..1)),
                IoBuf::from(encoded.slice(1..)),
            ]);
            for cfg in [&keyed, &unkeyed] {
                let decoded = Payload::<PublicKey, Signature>::decode_cfg(frame.clone(), cfg);
                let expected = match decoded {
                    Ok(Payload::BitVec(_)) => Some(GossipKind::BitVec),
                    Ok(Payload::Peers(_)) => Some(GossipKind::Peers),
                    Ok(Payload::NamedPeers(_)) => Some(GossipKind::NamedPeers),
                    _ => None,
                };
                assert_eq!(gossip_kind(&frame, cfg), expected);
            }
        }

        // An empty frame and an unknown tag have no kind.
        assert_eq!(gossip_kind(&IoBufs::default(), &keyed), None);
        assert_eq!(gossip_kind(&IoBufs::from(vec![6u8]), &keyed), None);
    }

    #[test]
    fn test_payload_bitvec_respects_limit() {
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 10,
            max_data_length: 32,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let encoded = Payload::<PublicKey, Signature>::BitVec(BitVec {
            index: 5,
            bits: BitMap::ones(9),
        })
        .encode();
        let err = Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(9)));
    }

    #[test]
    fn test_payload_peers_respects_limit() {
        let mut rng = test_rng();
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 1,
            max_data_length: 32,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let peers = vec![signed_peer_info(&mut rng), signed_peer_info(&mut rng)];
        let encoded = Payload::<PublicKey, Signature>::Peers(peers).encode();
        let err = Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(2)));

        // The count of records in NamedPeers is bounded by max_peers.
        let encoded = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: 0,
            named: vec![
                signed_named_peer_info(&mut rng, 1),
                signed_named_peer_info(&mut rng, 1),
            ],
        })
        .encode();
        let err = Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(2)));
    }

    /// Checks the bytes of `NamedPeers` and `NamedGreeting` messages and signature bounds: a
    /// `NamedPeers` is its tag, the set index and the named records, and nothing else.
    #[test]
    fn test_named_payload_layout_and_bounds() {
        let mut rng = test_rng();
        let empty = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: 0,
            named: Vec::new(),
        });
        assert_eq!(empty.encode().as_ref(), [4, 0, 0]);

        // The set index comes first, as a varint, then the count and each record.
        let indexed = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: 300,
            named: Vec::new(),
        });
        assert_eq!(indexed.encode().as_ref(), [4, 0xac, 0x02, 0]);
        let first = signed_named_peer_info(&mut rng, 1);
        let second = signed_named_peer_info(&mut rng, 2);
        let mut expected = vec![4, 0xac, 0x02, 2];
        expected.extend_from_slice(first.encode().as_ref());
        expected.extend_from_slice(second.encode().as_ref());
        let two = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: 300,
            named: vec![first, second],
        });
        let encoded = two.encode();
        assert_eq!(encoded.as_ref(), expected.as_slice());

        // Truncated and trailing bytes fail to decode.
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 4,
            max_data_length: 0,
            max_signature_size: Signature::SIZE,
            keyed: None,
        };
        for len in 1..expected.len() {
            assert!(
                Payload::<PublicKey, Signature>::decode_cfg(Copying(&expected[..len]), &cfg)
                    .is_err(),
                "a prefix of {len} bytes must not decode"
            );
        }
        let mut trailing = expected.clone();
        trailing.push(0);
        assert!(Payload::<PublicKey, Signature>::decode_cfg(Copying(&trailing), &cfg).is_err());

        // Signature longer than max_signature_size is rejected on decode.
        let info = signed_named_peer_info(&mut rng, 5);
        let greeting = Payload::<PublicKey, Signature>::NamedGreeting(info.clone()).encode();
        assert_eq!(greeting[0], 5);
        let tight = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 4,
            max_data_length: 0,
            max_signature_size: Signature::SIZE - 1,
            keyed: None,
        };
        assert!(matches!(
            Payload::<PublicKey, Signature>::decode_cfg(greeting, &tight),
            Err(CodecError::InvalidLength(len)) if len == Signature::SIZE
        ));

        // NamedPeers decodes without a keyed signature configuration.
        let named_only = Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
            index: 0,
            named: vec![info],
        })
        .encode();
        assert!(Payload::<PublicKey, Signature>::decode_cfg(named_only, &cfg).is_ok());
    }

    /// Checks that legacy `Peers` is its tag, the count and each legacy record, with no set
    /// index, as peers that know no suites read it.
    #[test]
    fn test_legacy_peers_layout() {
        let mut rng = test_rng();
        let (first, second) = (signed_peer_info(&mut rng), signed_peer_info(&mut rng));
        let mut expected = vec![3, 2];
        expected.extend_from_slice(first.encode().as_ref());
        expected.extend_from_slice(second.encode().as_ref());
        let peers = Payload::<PublicKey, Signature>::Peers(vec![first, second]);
        assert_eq!(peers.encode().as_ref(), expected.as_slice());
    }

    #[test]
    fn test_payload_data_respects_limit() {
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 4,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let encoded = Payload::<PublicKey, Signature>::Data(Data {
            channel: 1,
            message: IoBuf::from(b"hello"),
        })
        .encode();
        let err = Payload::<PublicKey, Signature>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(5)));
    }

    #[test]
    fn test_max_payload_data_overhead() {
        let message = IoBuf::from(vec![0; 1 << 29]);
        let message_len = message.len();
        let payload = Payload::<PublicKey, Signature>::Data(Data {
            channel: u64::MAX,
            message,
        });
        assert_eq!(
            payload.encode_size(),
            message_len + MAX_PAYLOAD_OVERHEAD as usize
        );
    }

    #[test]
    fn test_max_gossip_size_bounds_payloads() {
        let mut rng = test_rng();
        let signer = PrivateKey::random(&mut rng);

        // A maximum-length hostname and timestamp give the largest possible info. Its bound also
        // reserves the hostname length prefix at its type's maximum width.
        let host = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let info = Info::sign(
            signer.public_key(),
            NAMESPACE,
            Ingress::Dns {
                host: hostname!(&host),
                port: u16::MAX,
            },
            u64::MAX,
            |namespace, message| signer.sign(namespace, message),
        );
        let ingress_slack = Ingress::MAX_ENCODE_SIZE - info.ingress.encode_size();
        assert_eq!(
            info.encode_size() + ingress_slack,
            Info::<PublicKey>::max_encode_size(Signature::SIZE)
        );

        let (max_bit_vec, max_peers) = (1_000, 32);
        let bound = max_gossip_size::<PublicKey>(max_bit_vec, max_peers, Signature::SIZE);
        let greeting = Payload::Greeting(info.clone());
        let bit_vec = Payload::<PublicKey>::BitVec(BitVec {
            index: u64::MAX,
            bits: BitMap::ones(max_bit_vec),
        });
        let named_info = NamedInfo::sign(
            signer.public_key(),
            NAMESPACE,
            Ingress::Dns {
                host: hostname!(host),
                port: u16::MAX,
            },
            u64::MAX,
            u8::MAX,
            |namespace, message| signer.sign(namespace, message),
        );
        let sig_len_slack = MAX_U32_VARINT_SIZE - named_info.signature.len().encode_size();
        assert_eq!(
            named_info.encode_size() + ingress_slack + sig_len_slack,
            NamedInfo::<PublicKey>::max_encode_size(Signature::SIZE)
        );
        let named_greeting = Payload::<PublicKey>::NamedGreeting(named_info.clone());
        let peers = Payload::<PublicKey>::Peers(vec![info; max_peers]);
        let named_peers = Payload::<PublicKey>::NamedPeers(NamedPeers {
            index: u64::MAX,
            named: vec![named_info; max_peers],
        });
        assert!(greeting.encode_size() <= bound);
        assert!(named_greeting.encode_size() <= bound);
        assert!(bit_vec.encode_size() <= bound);
        assert!(peers.encode_size() <= bound);
        assert!(named_peers.encode_size() <= bound);

        // The peer-list bound reserves the set index, the count prefix, and each record's
        // length prefixes at their types' maximum widths.
        let named_count_slack = MAX_U32_VARINT_SIZE - max_peers.encode_size();
        assert_eq!(
            bound,
            named_peers.encode_size()
                + named_count_slack
                + max_peers * (ingress_slack + sig_len_slack)
        );

        // Without peer gossip, the largest bit vector determines the bound exactly.
        let max_bit_vec = 100_000;
        let bit_vec = Payload::<PublicKey, Signature>::BitVec(BitVec {
            index: u64::MAX,
            bits: BitMap::ones(max_bit_vec),
        });
        assert_eq!(
            max_gossip_size::<PublicKey>(max_bit_vec, 0, Signature::SIZE),
            bit_vec.encode_size()
        );
    }

    #[test]
    fn info_verifier_accepts_valid_peer() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let timestamp = context.current().epoch().as_millis() as u64;
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                SocketAddr::from(([8, 8, 8, 8], 8080)),
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            assert!(validate(&validator, &context, vec![peer]).is_ok());
        });
    }

    #[test]
    fn info_verifier_rejects_too_many_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let signer = PrivateKey::random(&mut context);
            let synchrony_bound = Duration::from_secs(30);
            let timestamp = context.current().epoch().as_millis() as u64;
            let peers = {
                let addr_a = SocketAddr::from(([8, 8, 8, 8], 9000));
                let addr_b = SocketAddr::from(([8, 8, 4, 4], 9001));
                let signer_a = PrivateKey::random(&mut context);
                let peer_a = Info::sign(
                    signer_a.public_key(),
                    NAMESPACE,
                    addr_a,
                    timestamp,
                    |namespace, message| signer_a.sign(namespace, message),
                );
                let signer_b = PrivateKey::random(&mut context);
                let peer_b = Info::sign(
                    signer_b.public_key(),
                    NAMESPACE,
                    addr_b,
                    timestamp,
                    |namespace, message| signer_b.sign(namespace, message),
                );
                vec![peer_a, peer_b]
            };
            let validator =
                InfoVerifier::new(upgrader(signer), 1, synchrony_bound, NAMESPACE.to_vec());
            let err = validate(&validator, &context, peers).unwrap_err();
            assert!(matches!(err, Error::TooManyPeers(count) if count == 2));
        });
    }

    #[test]
    fn info_verifier_rejects_self() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let signer = PrivateKey::random(&mut context);
            let validator = InfoVerifier::new(
                upgrader(signer.clone()),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let timestamp = context.current().epoch().as_millis() as u64;
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                SocketAddr::from(([203, 0, 113, 1], 8080)),
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            let err = validate(&validator, &context, vec![peer]).unwrap_err();
            assert!(matches!(err, Error::ReceivedSelf));
        });
    }

    #[test]
    fn info_verifier_rejects_future_timestamp() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let synchrony_bound = Duration::from_secs(30);
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                4,
                synchrony_bound,
                NAMESPACE.to_vec(),
            );
            let future_timestamp =
                (context.current().epoch() + synchrony_bound + Duration::from_secs(1)).as_millis()
                    as u64;
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                SocketAddr::from(([198, 51, 100, 1], 8080)),
                future_timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            let err = validate(&validator, &context, vec![peer]).unwrap_err();
            assert!(matches!(err, Error::SynchronyBound));
        });
    }

    #[test]
    fn info_verifier_allows_past_timestamp() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let synchrony_bound = Duration::from_secs(30);
            let validator = InfoVerifier::new(
                upgrader(validator_signer.clone()),
                4,
                synchrony_bound,
                NAMESPACE.to_vec(),
            );

            // Advance current time
            context.sleep(synchrony_bound * 2).await;

            // Create a peer whose timestamp is older than the synchrony bound allows
            let past_timestamp =
                (context.current().epoch() - synchrony_bound - Duration::from_secs(1)).as_millis()
                    as u64;
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                SocketAddr::from(([198, 51, 100, 1], 8080)),
                past_timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            assert!(validate(&validator, &context, vec![peer]).is_ok());
        });
    }

    #[test]
    fn info_verifier_rejects_invalid_signature() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let timestamp = context.current().epoch().as_millis() as u64;
            let peer = Info::sign(
                signer.public_key(),
                b"wrong-namespace",
                SocketAddr::from(([8, 8, 4, 4], 8080)),
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            let err = validate(&validator, &context, vec![peer]).unwrap_err();
            assert!(matches!(err, Error::InvalidSignature));
        });
    }

    #[test]
    fn info_with_dns_ingress_sign_and_verify() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let signer = PrivateKey::random(&mut context);
            let timestamp = context.current().epoch().as_millis() as u64;
            let dns_ingress = Ingress::Dns {
                host: hostname!("node.example.com"),
                port: 8080,
            };
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                dns_ingress.clone(),
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );

            assert_eq!(peer.ingress, dns_ingress);
            assert_eq!(peer.timestamp, timestamp);
            assert_eq!(peer.name, signer.public_key());
            assert!(verify_keyed(&upgrader(signer), &peer));
        });
    }

    #[test]
    fn info_with_dns_ingress_codec() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let signer = PrivateKey::random(&mut context);
            let timestamp = context.current().epoch().as_millis() as u64;
            let dns_ingress = Ingress::Dns {
                host: hostname!("validator-1.network.io"),
                port: 9090,
            };
            let original = Info::sign(
                signer.public_key(),
                NAMESPACE,
                dns_ingress.clone(),
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            let encoded = original.encode();
            let decoded = Info::<PublicKey>::decode_cfg(encoded, &Signature::SIZE).unwrap();

            assert_eq!(decoded.ingress, dns_ingress);
            assert_eq!(decoded.timestamp, timestamp);
            assert_eq!(decoded.name, original.name);
            assert_eq!(decoded.signature, original.signature);
            assert!(verify_keyed(&upgrader(signer), &decoded));
        });
    }

    #[test]
    fn info_verifier_accepts_dns_ingress() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let timestamp = context.current().epoch().as_millis() as u64;
            let dns_ingress = Ingress::Dns {
                host: hostname!("peer.network.com"),
                port: 8080,
            };
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                dns_ingress,
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            assert!(validate(&validator, &context, vec![peer]).is_ok());
        });
    }

    #[test]
    fn info_verifier_accepts_dns_ingress_with_internal_hostname() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let timestamp = context.current().epoch().as_millis() as u64;
            let dns_ingress = Ingress::Dns {
                host: hostname!("internal.local"),
                port: 8080,
            };
            let peer = Info::sign(
                signer.public_key(),
                NAMESPACE,
                dns_ingress,
                timestamp,
                |namespace, message| signer.sign(namespace, message),
            );
            assert!(
                validate(&validator, &context, vec![peer]).is_ok(),
                "DNS ingress should be accepted"
            );
        });
    }

    #[test]
    fn info_verifier_validates_greeting_without_gossip_limit() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let validator_signer = PrivateKey::random(&mut context);
            let signer = PrivateKey::random(&mut context);

            // A gossip limit of zero disables peer gossip, but every connection still starts
            // with one self-signed greeting.
            let validator = InfoVerifier::new(
                upgrader(validator_signer),
                0,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let greeting = Info::sign(
                signer.public_key(),
                NAMESPACE,
                SocketAddr::from(([8, 8, 8, 8], 8080)),
                context.current().epoch_millis(),
                |namespace, message| signer.sign(namespace, message),
            );
            assert!(
                validator
                    .validate_keyed_greeting(&context, &greeting, &keyed_suite())
                    .is_ok()
            );
            assert!(matches!(
                validate(&validator, &context, vec![greeting]),
                Err(Error::TooManyPeers(1))
            ));
        });
    }

    /// Checks that a `Peers`, `NamedPeers`, or `NamedGreeting` message whose count is in range
    /// but whose records are cut short fails to decode.
    #[test]
    fn test_truncated_peers_fail_to_decode() {
        let mut rng = test_rng();
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 10,
            max_data_length: 0,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let peers = vec![signed_peer_info(&mut rng)];
        let named = vec![signed_named_peer_info(&mut rng, 1)];
        for encoded in [
            Payload::<PublicKey, Signature>::Peers(peers).encode(),
            Payload::<PublicKey, Signature>::NamedPeers(NamedPeers {
                index: 0,
                named: named.clone(),
            })
            .encode(),
            Payload::<PublicKey, Signature>::NamedGreeting(named[0].clone()).encode(),
        ] {
            let truncated = &encoded.as_ref()[..encoded.len() - 1];
            assert!(Payload::<PublicKey, Signature>::decode_cfg(Copying(truncated), &cfg).is_err());
        }

        // A frame that claims the most records and holds none fails before it reserves room for
        // any of them.
        for empty in [&[PEERS_PREFIX, 10][..], &[NAMED_PEERS_PREFIX, 0, 10]] {
            let (result, calls) = allocation_calls_during(|| {
                Payload::<PublicKey, Signature>::decode_cfg(Copying(empty), &cfg)
            });
            assert!(matches!(result, Err(CodecError::EndOfBuffer)));
            assert_eq!(calls, 0);
        }
    }

    /// Checks that a `NamedPeers` set index that is cut short or longer than a `u64` varint
    /// fails to decode.
    #[test]
    fn test_named_peers_malformed_index_fails_to_decode() {
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 10,
            max_data_length: 0,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        for truncated in [&[NAMED_PEERS_PREFIX][..], &[NAMED_PEERS_PREFIX, 0x80]] {
            assert!(matches!(
                Payload::<PublicKey, Signature>::decode_cfg(Copying(truncated), &cfg),
                Err(CodecError::EndOfBuffer)
            ));
        }
        let mut overlong = vec![NAMED_PEERS_PREFIX];
        overlong.extend([0xff; 10]);
        overlong.extend([0x01, 0]);
        assert!(Payload::<PublicKey, Signature>::decode_cfg(Copying(&overlong), &cfg).is_err());
    }

    /// Checks that a signature bound too large for a `usize` panics instead of wrapping.
    #[test]
    #[should_panic(expected = "record size overflow")]
    fn test_record_bound_overflow_panics() {
        NamedInfo::<PublicKey>::max_encode_size(usize::MAX);
    }

    /// Checks that a gossip bound too large for a `usize` panics instead of wrapping.
    #[test]
    #[should_panic(expected = "peers size overflow")]
    fn test_gossip_bound_overflow_panics() {
        max_gossip_size::<PublicKey>(0, usize::MAX, Signature::SIZE);
    }

    /// Checks that a `NamedPeers` message decodes statelessly, that its named ML-DSA-65 record
    /// verifies under the suite its set registers, that a record of a peer its set does not name
    /// is rejected, and that tampered name or scheme bytes are rejected.
    #[test]
    fn test_named_peers_stateless_decode_and_verification() {
        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        type MultiUpgrader = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            let upgrader = |ed25519: ed25519::PrivateKey, ml_dsa: MlDsa| -> MultiUpgrader {
                let handshake = Sake::new(
                    Identity::new(ed25519.public_key())
                        .with(ed25519, X25519)
                        .with(ml_dsa, X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                );
                Cups::new(handshake)
            };
            let keyed_suite = SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                X25519,
                sake::Legacy::V1,
                cups::Version::V1,
            );
            let named_suite = |key: &MlDsa, scheme: u8| {
                SakeCupsSuite::named(key.public_key(), X25519, scheme, cups::Version::V1)
            };

            let (ed25519_1, ml_dsa_1) = (ed25519::PrivateKey::from_seed(1), MlDsa::from_seed(1));
            let (ed25519_2, ml_dsa_2) = (ed25519::PrivateKey::from_seed(2), MlDsa::from_seed(2));
            let (name_1, name_2) = (ed25519_1.public_key(), ed25519_2.public_key());
            let timestamp = context.current().epoch_millis();
            let make = |keys: MultiUpgrader, suite| {
                Myself {
                    name: keys.name(),
                    ingress: SocketAddr::from(([8, 8, 8, 8], 8080)).into(),
                    timestamp,
                    namespace: NAMESPACE.to_vec(),
                    keys: Arc::new(keys.identity().clone()),
                }
                .sign(suite)
                .unwrap()
            };
            let Signed::Keyed(first) = make(upgrader(ed25519_1, ml_dsa_1), &keyed_suite) else {
                panic!("expected legacy keyed record");
            };
            let Signed::Named(second) = make(
                upgrader(ed25519_2, ml_dsa_2.clone()),
                &named_suite(&ml_dsa_2, 1),
            ) else {
                panic!("expected named record");
            };
            assert_ne!(first.signature.encode_size(), second.signature.len());

            let message = Payload::<ed25519::PublicKey>::NamedPeers(NamedPeers {
                index: 0,
                named: vec![second.clone()],
            })
            .encode();

            let verifier = InfoVerifier::new(
                upgrader(ed25519::PrivateKey::from_seed(9), MlDsa::from_seed(9)),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let cfg = PayloadConfig {
                max_bit_vec: 8,
                max_peers: 4,
                max_data_length: 0,
                max_signature_size: verifier.max_signature_size(),
                keyed: verifier.keyed_signature_size(),
            };

            // Before set 0 is tracked, the message still decodes and is skipped as a whole.
            let Payload::NamedPeers(decoded) =
                Payload::<ed25519::PublicKey>::decode_cfg(message.clone(), &cfg).unwrap()
            else {
                panic!("expected NamedPeers");
            };
            let named = verifier.validate_named_peers(&context, decoded).unwrap();
            assert!(named.is_empty());

            // Once set 0 names name_2 under scheme 1, the record verifies.
            let track = |set: Vec<(ed25519::PublicKey, SakeCupsSuite)>| {
                verifier
                    .known()
                    .write()
                    .insert(0, Arc::new(set.into_iter().collect()));
            };
            track(vec![(name_2.clone(), named_suite(&ml_dsa_2, 1))]);
            let Payload::NamedPeers(decoded) =
                Payload::<ed25519::PublicKey>::decode_cfg(message, &cfg).unwrap()
            else {
                panic!("expected NamedPeers");
            };
            let named = verifier.validate_named_peers(&context, decoded).unwrap();
            assert_eq!(named.len(), 1);

            // A record of name_1, which set 0 does not name, is not covered by the set. The
            // message is rejected, also with the covered record in it.
            let legacy = NamedInfo::sign(
                name_1.clone(),
                NAMESPACE,
                SocketAddr::from(([8, 8, 8, 8], 8080)),
                timestamp,
                1,
                |namespace, message| ed25519::PrivateKey::from_seed(1).sign(namespace, message),
            );
            let err = verifier
                .validate_named_peers(
                    &context,
                    NamedPeers {
                        index: 0,
                        named: vec![second.clone(), legacy],
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Error::Uncovered));

            // Transplanting second's signature onto name_1 (even with the same key registered!)
            // fails because the signature binds the name.
            track(vec![
                (name_1.clone(), named_suite(&ml_dsa_2, 1)),
                (name_2.clone(), named_suite(&ml_dsa_2, 1)),
            ]);
            let mut transplanted = second.clone();
            transplanted.name = name_1;
            let err = verifier
                .validate_named_peers(
                    &context,
                    NamedPeers {
                        index: 0,
                        named: vec![transplanted],
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Error::InvalidSignature));

            // A record whose scheme byte is not the byte of the suite its set registers fails.
            track(vec![(name_2, named_suite(&ml_dsa_2, 2))]);
            let err = verifier
                .validate_named_peers(
                    &context,
                    NamedPeers {
                        index: 0,
                        named: vec![second.clone()],
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Error::InvalidSignature));

            // Changing the scheme byte to match fails because the signature binds scheme.
            let mut wrong_scheme = second;
            wrong_scheme.scheme = 2;
            let err = verifier
                .validate_named_peers(
                    &context,
                    NamedPeers {
                        index: 0,
                        named: vec![wrong_scheme],
                    },
                )
                .unwrap_err();
            assert!(matches!(err, Error::InvalidSignature));
        });
    }

    /// Checks that a peer may hold two keys under one scheme byte in two tracked sets, and that
    /// each named record verifies only under the suite the set of its message registers.
    #[test]
    fn test_named_peers_verify_under_the_suite_of_their_set() {
        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        type MultiUpgrader = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            let upgrader = |seed: u64, ml_dsa: MlDsa| -> MultiUpgrader {
                let ed25519 = ed25519::PrivateKey::from_seed(seed);
                let handshake = Sake::new(
                    Identity::new(ed25519.public_key())
                        .with(ed25519, X25519)
                        .with(ml_dsa, X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                );
                Cups::new(handshake)
            };
            let named_suite =
                |key: &MlDsa| SakeCupsSuite::named(key.public_key(), X25519, 1, cups::Version::V1);
            let timestamp = context.current().epoch_millis();
            let sign = |keys: MultiUpgrader, suite| {
                let signed = Myself {
                    name: keys.name(),
                    ingress: SocketAddr::from(([8, 8, 8, 8], 8080)).into(),
                    timestamp,
                    namespace: NAMESPACE.to_vec(),
                    keys: Arc::new(keys.identity().clone()),
                }
                .sign(suite)
                .unwrap();
                let Signed::Named(info) = signed else {
                    panic!("expected named record");
                };
                info
            };

            // Sets 5 and 6 register the peer under two keys that share scheme byte 1.
            let (old_key, new_key) = (MlDsa::from_seed(1), MlDsa::from_seed(2));
            let (old_suite, new_suite) = (named_suite(&old_key), named_suite(&new_key));
            let old = sign(upgrader(1, old_key), &old_suite);
            let new = sign(upgrader(1, new_key), &new_suite);
            let verifier = InfoVerifier::new(
                upgrader(9, MlDsa::from_seed(9)),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let peer = ed25519::PrivateKey::from_seed(1).public_key();
            for (index, suite) in [(5, &old_suite), (6, &new_suite)] {
                let set = HashMap::from([(peer.clone(), suite.clone())]);
                verifier.known().write().insert(index, Arc::new(set));
            }
            let validate =
                |index, named| verifier.validate_named_peers(&context, NamedPeers { index, named });

            // Each record verifies under the suite of its own set.
            let verified = validate(5, vec![old.clone()]).unwrap();
            assert!(matches!(
                &verified[..],
                [(Signed::Named(info), suite)] if *info == old && *suite == old_suite
            ));
            let verified = validate(6, vec![new.clone()]).unwrap();
            assert!(matches!(
                &verified[..],
                [(Signed::Named(info), suite)] if *info == new && *suite == new_suite
            ));

            // The record of the older key fails in a message for the set of the newer one.
            assert!(matches!(
                validate(6, vec![old.clone()]),
                Err(Error::InvalidSignature)
            ));

            // A message for a set this node does not track is skipped.
            let verified = validate(7, vec![old]).unwrap();
            assert!(verified.is_empty());
        });
    }

    /// The set a verifier tracks at the index of a `NamedPeers` message.
    #[derive(Clone, Copy, Debug)]
    enum Tracked {
        /// No set at the index. Another index holds a set that names the record's peer.
        Nothing,
        /// The set exists but registers no suites.
        Empty,
        /// A set of a named entry that names only the verifier.
        OnlyVerifier,
        /// A set of a legacy entry that names the record's peer.
        Legacy,
    }

    /// What validating a `NamedPeers` message returns.
    #[derive(Clone, Copy, Debug)]
    enum Outcome {
        /// Accepted with no record to store.
        Empty,
        TooMany,
        Uncovered,
    }

    /// Checks which sets a `NamedPeers` message is checked against. A message for an index the
    /// verifier does not track is skipped as a whole, also when it holds a forged record, as long
    /// as it holds no more records than the gossip bound. A message over the bound
    /// is rejected before the index is looked up. A tracked set of a named entry checks every
    /// record, also a set that names only the verifier (a record of a stranger is uncovered),
    /// and accepts a message without records. A set registering a legacy suite rejects both.
    #[rstest::rstest]
    #[case::untracked(Tracked::Nothing, 2, Outcome::Empty)]
    #[case::untracked_over_the_bound(Tracked::Nothing, 5, Outcome::TooMany)]
    #[case::empty_set(Tracked::Empty, 1, Outcome::Uncovered)]
    #[case::empty_set_without_records(Tracked::Empty, 0, Outcome::Empty)]
    #[case::only_the_verifier(Tracked::OnlyVerifier, 1, Outcome::Uncovered)]
    #[case::only_the_verifier_without_records(Tracked::OnlyVerifier, 0, Outcome::Empty)]
    #[case::legacy(Tracked::Legacy, 1, Outcome::Uncovered)]
    #[case::legacy_without_records(Tracked::Legacy, 0, Outcome::Uncovered)]
    fn test_named_peers_checked_against_every_tracked_set(
        #[case] tracked: Tracked,
        #[case] count: usize,
        #[case] expected: Outcome,
    ) {
        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        type MultiUpgrader = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            // The verifier holds an ML-DSA key and allows at most 4 records per message.
            let (ed25519, ml_dsa) = (ed25519::PrivateKey::from_seed(9), MlDsa::from_seed(9));
            let me = ed25519.public_key();
            let handshake = Sake::new(
                Identity::new(me.clone())
                    .with(ed25519, X25519)
                    .with(ml_dsa.clone(), X25519),
                Duration::from_secs(5),
                Duration::from_secs(10),
            );
            let handshake: MultiUpgrader = Cups::new(handshake);
            let verifier =
                InfoVerifier::new(handshake, 4, Duration::from_secs(30), NAMESPACE.to_vec());
            let named_suite =
                |key: &MlDsa| SakeCupsSuite::named(key.public_key(), X25519, 1, cups::Version::V1);
            let keyed_suite = SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                X25519,
                sake::Legacy::V1,
                cups::Version::V1,
            );

            // A peer signs a valid record under its ML-DSA key and scheme 1.
            let peer_key = MlDsa::from_seed(1);
            let peer = ed25519::PrivateKey::from_seed(1).public_key();
            let record = NamedInfo::sign(
                peer.clone(),
                NAMESPACE,
                SocketAddr::from(([8, 8, 8, 8], 8080)),
                context.current().epoch_millis(),
                1,
                |namespace, message| peer_key.sign(namespace, message),
            );

            // Track the set of the case at index 0, or the peer's set at index 1 only.
            let (index, set) = match tracked {
                Tracked::Nothing => (1, HashMap::from([(peer, named_suite(&peer_key))])),
                Tracked::Empty => (0, HashMap::new()),
                Tracked::OnlyVerifier => (0, HashMap::from([(me, named_suite(&ml_dsa))])),
                Tracked::Legacy => (0, HashMap::from([(peer, keyed_suite)])),
            };
            verifier.known().write().insert(index, Arc::new(set));

            // Send `count` records for set 0. Beyond the first, each fails its signature.
            let mut forged = record.clone();
            forged.timestamp += 1;
            let mut named = vec![record];
            named.resize(count, forged);
            let result = verifier.validate_named_peers(&context, NamedPeers { index: 0, named });

            // The message is skipped or rejected as the case expects.
            match expected {
                Outcome::Empty => assert!(result.unwrap().is_empty()),
                Outcome::TooMany => assert!(matches!(result, Err(Error::TooManyPeers(5)))),
                Outcome::Uncovered => assert!(matches!(result, Err(Error::Uncovered))),
            }
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        type Payload<C> = super::Payload<C, <C as Verifier>::Signature>;
        type Info<C> = super::Info<C, <C as Verifier>::Signature>;
        type NamedPeers<C> = super::NamedPeers<C>;

        commonware_conformance::conformance_tests! {
            CodecConformance<Payload<PublicKey>> => 1024,
            CodecConformance<BitVec>,
            CodecConformance<Info<PublicKey>> => 1024,
            CodecConformance<NamedInfo<PublicKey>> => 1024,
            CodecConformance<NamedPeers<PublicKey>> => 1024,
        }
    }

    /// Namespace of address records in the tests of the signed bytes.
    const ADDRESS_NAMESPACE: &[u8] = b"app_TRACKER_IP";

    /// Encoding of the address 1.2.3.4:5678 in an address record: the tags of a socket and of
    /// an IPv4 address, the address, and the port.
    const SIGNED_INGRESS: [u8; 8] = [0x00, 0x04, 1, 2, 3, 4, 0x16, 0x2e];

    /// Encoding of the timestamp 0x01020304 in an address record.
    const SIGNED_TIMESTAMP: [u8; 8] = [0, 0, 0, 0, 1, 2, 3, 4];

    /// Checks, against literal bytes, what a named address record signs and under which
    /// namespace. The codec conformance fixtures fix how a record is encoded on the wire. This
    /// fixes what its signature covers, so the suffix of the namespace and the order and
    /// encoding of the signed fields cannot change unnoticed.
    ///
    /// ```text
    ///   namespace   address namespace | "_NAMED"
    ///   signed      name | ingress | timestamp | scheme byte
    /// ```
    ///
    /// The record a node signs for itself verifies over those bytes, and a record signed over
    /// those bytes is accepted.
    #[test]
    fn test_named_record_signs_fixed_bytes() {
        type Name = FixedBytes<4>;
        type Labeled = SakeCups<Name, ChaCha20Poly1305>;
        const SIGNED_NAMESPACE: &[u8] = b"app_TRACKER_IP_NAMED";
        const SCHEME: u8 = 7;

        deterministic::Runner::default().start(|context| async move {
            // The signed bytes of the record of the peer named "peer" at 1.2.3.4:5678.
            let name = Name::new(*b"peer");
            let ingress = Ingress::from(SocketAddr::from(([1, 2, 3, 4], 5678)));
            let timestamp = 0x0102_0304;
            let signed = [
                b"peer".as_slice(),
                &SIGNED_INGRESS,
                &SIGNED_TIMESTAMP,
                &[SCHEME],
            ]
            .concat();
            assert_eq!(named_namespace(ADDRESS_NAMESPACE), SIGNED_NAMESPACE);
            assert_eq!(
                NamedInfo::payload(&name, &ingress, timestamp, SCHEME).as_ref(),
                signed
            );

            // The record the peer signs for itself verifies over those bytes.
            let key = ed25519::PrivateKey::from_seed(1);
            let suite = SakeCupsSuite::named(key.public_key(), X25519, SCHEME, cups::Version::V1);
            let handshake = |name: Name| -> Labeled {
                Cups::new(Sake::new(
                    Identity::new(name).with(key.clone(), X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                ))
            };
            let record = Myself {
                name: name.clone(),
                ingress: ingress.clone(),
                timestamp,
                namespace: ADDRESS_NAMESPACE.to_vec(),
                keys: Arc::new(handshake(name.clone()).identity().clone()),
            }
            .sign(&suite);
            let Some(Signed::Named(record)) = record else {
                panic!("expected a named record");
            };
            let signature = ed25519::Signature::decode(record.signature).unwrap();
            assert!(
                key.public_key()
                    .verify(SIGNED_NAMESPACE, &signed, &signature)
            );

            // A record signed over those bytes is accepted.
            let literal = NamedInfo {
                ingress,
                timestamp,
                name,
                scheme: SCHEME,
                signature: key.sign(SIGNED_NAMESPACE, &signed).encode().into(),
            };
            let verifier = InfoVerifier::new(
                handshake(Name::new(*b"self")),
                4,
                Duration::from_secs(24 * 60 * 60),
                ADDRESS_NAMESPACE.to_vec(),
            );
            verifier
                .validate_named_greeting(&context, &literal, &suite)
                .expect("a record signed over the fixed bytes must verify");
        });
    }

    /// Checks, against literal bytes, that a legacy address record signs the address and the
    /// timestamp under the address namespace itself, with no suffix and without the name.
    ///
    /// ```text
    ///   namespace   address namespace
    ///   signed      ingress | timestamp
    /// ```
    #[test]
    fn test_legacy_record_signs_fixed_bytes() {
        type Legacy = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            // The signed bytes of the record of a peer at 1.2.3.4:5678.
            let ingress = Ingress::from(SocketAddr::from(([1, 2, 3, 4], 5678)));
            let timestamp = 0x0102_0304;
            let signed = [SIGNED_INGRESS, SIGNED_TIMESTAMP].concat();

            // The record the peer signs for itself verifies over those bytes.
            let key = ed25519::PrivateKey::from_seed(1);
            let suite = SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                X25519,
                sake::Legacy::V1,
                cups::Version::V1,
            );
            let handshake = |key: ed25519::PrivateKey| -> Legacy {
                Cups::new(Sake::new(
                    Identity::new(key.public_key()).with(key, X25519),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                ))
            };
            let record = Myself {
                name: key.public_key(),
                ingress: ingress.clone(),
                timestamp,
                namespace: ADDRESS_NAMESPACE.to_vec(),
                keys: Arc::new(handshake(key.clone()).identity().clone()),
            }
            .sign(&suite);
            let Some(Signed::Keyed(record)) = record else {
                panic!("expected a legacy record");
            };
            let signature = ed25519::Signature::decode(record.signature.0).unwrap();
            assert!(
                key.public_key()
                    .verify(ADDRESS_NAMESPACE, &signed, &signature)
            );

            // A record signed over those bytes is accepted.
            let literal = Info {
                ingress,
                timestamp,
                name: key.public_key(),
                signature: RawSignature(key.sign(ADDRESS_NAMESPACE, &signed).encode().into()),
            };
            let verifier = InfoVerifier::new(
                handshake(ed25519::PrivateKey::from_seed(9)),
                4,
                Duration::from_secs(24 * 60 * 60),
                ADDRESS_NAMESPACE.to_vec(),
            );
            verifier
                .validate_peers(&context, &[literal])
                .expect("a record signed over the fixed bytes must verify");
        });
    }

    /// Decoding a data frame through the payload type the peer actor uses neither copies the
    /// message nor allocates owner records for it.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn test_decode_does_not_allocate() {
        let original = Data {
            channel: 12345,
            message: IoBuf::from(b"Hello, world!"),
        };
        let (frame, bytes) =
            frame(&Payload::<PublicKey, Signature>::Data(original.clone()).encode());
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 8,
            max_data_length: 1024,
            max_signature_size: Signature::SIZE,
            keyed: Some(()),
        };
        let (decoded, calls) = allocation_calls_during(|| {
            Payload::<PublicKey, Signature>::decode_cfg(frame, &cfg).unwrap()
        });
        assert_eq!(calls, 0);
        let Payload::Data(decoded) = decoded else {
            panic!("expected a data frame");
        };
        assert_eq!(decoded, original);
        assert!(bytes.contains(&decoded.message.as_ptr()));
    }
}

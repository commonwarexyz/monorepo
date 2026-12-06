use super::Upgrader;
use crate::{Ingress, authenticated::data::Data};
use commonware_codec::{
    Buf, Copying, Decode, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize,
    MaxEncodeSize, Read, ReadExt, Write,
    config::RangeCfg,
    varint::{MAX_U32_VARINT_SIZE, MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{PublicKey, Verifier};
use commonware_runtime::{BufMut, Clock};
use commonware_utils::{SystemTimeExt, ordered::Map};
use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};
use thiserror::Error;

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
    #[error("peers for a peer set that is not held")]
    UnknownSet,
    #[error("peer not in the requested peer set")]
    NotRequested,
    #[error("no signature configuration for the suite of the peer")]
    UnsupportedSuite,
}

/// Prefix byte used to identify a [Payload] with variant Data.
const DATA_PREFIX: u8 = crate::authenticated::data::DATA_PREFIX; // 0
/// Prefix byte used to identify a [Payload] with variant Greeting.
const GREETING_PREFIX: u8 = 1;
/// Prefix byte used to identify a [Payload] with variant BitVec.
const BIT_VEC_PREFIX: u8 = 2;
/// Prefix byte used to identify a [Payload] with variant Peers.
const PEERS_PREFIX: u8 = 3;
/// Prefix byte used to identify a [Payload] with variant PeersAt.
const PEERS_AT_PREFIX: u8 = 4;

// Use chunk size of 1 to minimize encoded size.
type BitMap = commonware_utils::bitmap::BitMap<1>;

/// Gives the configuration to read the signature of an [Info] from the name it carries, or the
/// error that refuses a record naming that peer.
pub type Signatures<C, R> = Arc<dyn Fn(&C) -> Result<R, Error> + Send + Sync>;

/// Primary peers of each tracked peer set by set index, with the suite the set registers for
/// each.
pub type Sets<C, S> = BTreeMap<u64, Arc<Map<C, S>>>;

/// Configuration for deserializing [Payload].
///
/// This is used to limit the size of the messages received from peers. A signature of the
/// upgrader carries no length, so an [Info] under a suite is read with the configuration of that
/// suite, `R`: the suite of the connection for a greeting, and for each record of a `PeersAt`
/// message the suite its peer set registers for the peer it names. A record of a `Peers`
/// message is signed by the key its name is, and is read as a signature of that key.
#[derive(Clone)]
pub struct PayloadConfig<C, R> {
    /// The maximum number of bits that can be sent in a `BitVec` message.
    pub max_bit_vec: u64,

    /// The maximum number of peers that can be sent in a `Peers` message.
    pub max_peers: usize,

    /// The maximum length of the data that can be sent in a `Data` message.
    pub max_data_length: usize,

    /// Configuration to read the signature of a greeting, or `None` if the suite of the
    /// connection has none.
    pub greeting: Option<R>,

    /// Index of the peer set of a `PeersAt` message and the configuration to read the signature
    /// of each of its records, from the name the record carries. `None` if the message is another
    /// payload or names a peer set that is not held.
    pub peers_at: Option<(u64, Signatures<C, R>)>,
}

/// Payload is the only allowed message format that can be sent between peers.
///
/// `G` is the signature of an [Info].
#[derive(Clone, Debug)]
pub enum Payload<C: PublicKey, G = <C as Verifier>::Signature> {
    /// Arbitrary data sent between peers.
    Data(Data),

    /// A greeting message containing the peer's own information.
    ///
    /// This must be the first message sent after connection establishment.
    /// The connection will be terminated if this message is not received first
    /// or if it is received more than once.
    Greeting(Info<C, G>),

    /// Bit vector that represents the peers a peer knows about.
    ///
    /// Also used as a ping message to keep the connection alive.
    BitVec(BitVec),

    /// A vector of verifiable peer information, each [Info] signed by the key its name is.
    Peers(Vec<Info<C>>),

    /// A vector of verifiable peer information for one peer set, each [Info] signed by the key
    /// that set gives the peer it names.
    PeersAt(PeersAt<C, G>),
}

/// Returns an upper bound on the encoded size of any [Payload::Greeting], [Payload::BitVec],
/// [Payload::Peers], or [Payload::PeersAt] that [Payload::read_cfg] admits under `max_bit_vec`
/// and `max_peers`, with signatures of the upgrader of at most `max_signature_size` encoded
/// bytes.
///
/// Gossip shares its stream with application data, so the stream's frame limit must admit this
/// size.
///
/// # Panics
///
/// Panics if the bound overflows a `usize`.
pub fn max_gossip_size<C: PublicKey>(
    max_bit_vec: u64,
    max_peers: usize,
    max_signature_size: usize,
) -> usize {
    let info = Info::<C>::max_encode_size(max_signature_size);
    let bit_vec = BitMap::max_encode_size(max_bit_vec)
        .checked_add(MAX_U64_VARINT_SIZE)
        .expect("bit vector size overflow");
    let batch = |info: usize| {
        max_peers
            .checked_mul(info)
            .and_then(|size| size.checked_add(MAX_U32_VARINT_SIZE))
            .expect("peers size overflow")
    };
    let peers = batch(Info::<C>::max_encode_size(C::Signature::SIZE));
    let peers_at = batch(info)
        .checked_add(MAX_U64_VARINT_SIZE)
        .expect("peers size overflow");
    info.max(bit_vec)
        .max(peers)
        .max(peers_at)
        .checked_add(u8::SIZE)
        .expect("gossip size overflow")
}

/// Returns the index of the peer set a [Payload::PeersAt] message names, or `None` if `message`
/// is another payload or its index does not read.
pub fn peers_at(message: &(impl Buf + Clone)) -> Option<u64> {
    if message.chunk().first() != Some(&PEERS_AT_PREFIX) {
        return None;
    }
    let mut message = message.clone();
    u8::read(&mut message).ok()?;
    UInt::read(&mut message).ok().map(Into::into)
}

impl<C: PublicKey, G: EncodeSize> EncodeSize for Payload<C, G> {
    fn encode_size(&self) -> usize {
        (match self {
            Self::Data(data) => data.encode_size(),
            Self::Greeting(info) => info.encode_size(),
            Self::BitVec(bit_vec) => bit_vec.encode_size(),
            Self::Peers(peers) => peers.encode_size(),
            Self::PeersAt(peers) => peers.encode_size(),
        }) + 1
    }
}

impl<C: PublicKey, G: Write> Write for Payload<C, G> {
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
            Self::PeersAt(peers) => {
                PEERS_AT_PREFIX.write(buf);
                peers.write(buf);
            }
        }
    }
}

impl<C: PublicKey, G: Read> Read for Payload<C, G> {
    type Cfg = PayloadConfig<C, G::Cfg>;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let PayloadConfig {
            max_bit_vec,
            max_peers,
            max_data_length,
            greeting,
            peers_at,
        } = cfg;

        let payload_type = <u8>::read(buf)?;
        match payload_type {
            DATA_PREFIX => {
                let data = Data::read_cfg(buf, &(..=*max_data_length).into())?;
                Ok(Self::Data(data))
            }
            GREETING_PREFIX => {
                let signature = greeting.as_ref().ok_or(CodecError::Invalid(
                    "Greeting",
                    "no signature configuration for the suite of the connection",
                ))?;
                let info = Info::<C, G>::read_cfg(buf, signature)?;
                Ok(Self::Greeting(info))
            }
            BIT_VEC_PREFIX => {
                let bit_vec = BitVec::read_cfg(buf, max_bit_vec)?;
                Ok(Self::BitVec(bit_vec))
            }
            PEERS_PREFIX => {
                let peers = Vec::<Info<C>>::read_cfg(buf, &(RangeCfg::new(..=*max_peers), ()))?;
                Ok(Self::Peers(peers))
            }
            PEERS_AT_PREFIX => {
                // The records are read under the peer set the message names, so the
                // configuration must be the one of that set.
                let wrap = |err| CodecError::Wrapped("PeersAt", Box::new(err));
                let index: u64 = UInt::read(buf)?.into();
                let signatures = match peers_at {
                    Some((held, signatures)) if *held == index => signatures,
                    _ => return Err(wrap(Error::UnknownSet)),
                };

                // Bound the count before reading any record.
                let count = usize::read_cfg(buf, &RangeCfg::new(..=*max_peers))?;
                let mut peers = Vec::with_capacity(count.min(buf.remaining()));
                for _ in 0..count {
                    peers.push(Info::read_named(buf, |name| {
                        signatures(name).map_err(wrap)
                    })?);
                }
                Ok(Self::PeersAt(PeersAt { index, peers }))
            }
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

// [Payload::PeersAt] is not generated: [PeersAt] is generated by itself, and the conformance
// fixture of [Payload] pins the cases generated here.
#[cfg(feature = "arbitrary")]
impl<C: PublicKey, G> arbitrary::Arbitrary<'_> for Payload<C, G>
where
    C: for<'a> arbitrary::Arbitrary<'a>,
    C::Signature: for<'a> arbitrary::Arbitrary<'a>,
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
/// A peer should respond with a `Peers` or `PeersAt` message if they know of any peers that the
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

/// Peer information for primary peers of the peer set at one index.
///
/// A peer answers a [BitVec] with it when an [Info] of the answer does not verify under its name
/// alone. The receiver reads and verifies each [Info] under the suite its own peer set at `index`
/// registers for the peer the [Info] names.
#[derive(Clone, Debug)]
pub struct PeersAt<C: PublicKey, G = <C as Verifier>::Signature> {
    /// The index of the peer set the peers are of.
    pub index: u64,

    /// The peer information.
    pub peers: Vec<Info<C, G>>,
}

impl<C: PublicKey, G: EncodeSize> EncodeSize for PeersAt<C, G> {
    fn encode_size(&self) -> usize {
        UInt(self.index).encode_size() + self.peers.encode_size()
    }
}

impl<C: PublicKey, G: Write> Write for PeersAt<C, G> {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.index).write(buf);
        self.peers.write(buf);
    }
}

#[cfg(feature = "arbitrary")]
impl<C: PublicKey, G> arbitrary::Arbitrary<'_> for PeersAt<C, G>
where
    C: for<'a> arbitrary::Arbitrary<'a>,
    G: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let index = u.arbitrary()?;
        let peers = u.arbitrary()?;
        Ok(Self { index, peers })
    }
}

/// A signed message from a peer attesting to its own ingress address at a given time.
///
/// This is used to share the peer's ingress address with other peers in a verified manner. The
/// signature covers the address and the time. The name travels beside them. A record is valid
/// relative to a suite: its signature must verify under the key that suite gives the peer named
/// `public_key` ([Self::verify]). `G` is the signature.
#[derive(Clone, Debug)]
pub struct Info<C: PublicKey, G = <C as Verifier>::Signature> {
    /// The ingress address of the peer (how to dial them).
    pub ingress: Ingress,

    /// The timestamp (epoch milliseconds) at which the ingress was signed over.
    pub timestamp: u64,

    /// The public key of the peer.
    pub public_key: C,

    /// The peer's signature over the ingress and timestamp.
    pub signature: G,
}

impl<C: PublicKey, G> Info<C, G> {
    /// Returns an upper bound on the encoded size of any [Info] whose signature encodes to at
    /// most `max_signature_size` bytes.
    ///
    /// # Panics
    ///
    /// Panics if the bound overflows a `usize`.
    pub const fn max_encode_size(max_signature_size: usize) -> usize {
        let fields = (Ingress::MAX_ENCODE_SIZE + MAX_U64_VARINT_SIZE)
            .checked_add(C::SIZE)
            .expect("record size overflow");
        fields
            .checked_add(max_signature_size)
            .expect("record size overflow")
    }

    /// Returns whether the signature verifies under the key `suite` gives the peer named
    /// `public_key`.
    pub fn verify<S, K: Keys<C, S, G> + ?Sized>(
        &self,
        keys: &K,
        suite: &S,
        namespace: &[u8],
    ) -> bool {
        keys.verify(
            &self.public_key,
            suite,
            namespace,
            &(self.ingress.clone(), self.timestamp).encode(),
            &self.signature,
        )
    }

    /// Returns the record with its signature read as one of the key its name is, or `None` if
    /// the signature is not the encoding of one.
    pub fn named(&self) -> Option<Info<C>>
    where
        G: Encode,
    {
        let signature = C::Signature::decode(self.signature.encode()).ok()?;
        Some(Info {
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            public_key: self.public_key.clone(),
            signature,
        })
    }

    /// Sign the [Info] message with the supplied identity and signing function.
    #[cfg(test)]
    pub fn sign(
        public_key: C,
        namespace: &[u8],
        ingress: impl Into<Ingress>,
        timestamp: u64,
        sign: impl FnOnce(&[u8], &[u8]) -> G,
    ) -> Self {
        let ingress = ingress.into();
        let signature = sign(namespace, &(ingress.clone(), timestamp).encode());
        Self {
            ingress,
            timestamp,
            public_key,
            signature,
        }
    }
}

impl<C: PublicKey> Info<C> {
    /// Returns whether the signature verifies under the key the name is.
    pub fn verify_named(&self, namespace: &[u8]) -> bool {
        self.public_key.verify(
            namespace,
            &(self.ingress.clone(), self.timestamp).encode(),
            &self.signature,
        )
    }
}

impl<C: PublicKey, G: EncodeSize> EncodeSize for Info<C, G> {
    fn encode_size(&self) -> usize {
        self.ingress.encode_size()
            + UInt(self.timestamp).encode_size()
            + self.public_key.encode_size()
            + self.signature.encode_size()
    }
}

impl<C: PublicKey, G: Write> Write for Info<C, G> {
    fn write(&self, buf: &mut impl BufMut) {
        self.ingress.write(buf);
        UInt(self.timestamp).write(buf);
        self.public_key.write(buf);
        self.signature.write(buf);
    }
}

impl<C: PublicKey, G: Read> Info<C, G> {
    /// Reads an [Info] whose signature is read with the configuration `cfg` gives for the name
    /// it carries.
    fn read_named(
        buf: &mut impl Buf,
        cfg: impl FnOnce(&C) -> Result<G::Cfg, CodecError>,
    ) -> Result<Self, CodecError> {
        let ingress = Ingress::read(buf)?;
        let timestamp = UInt::read(buf)?.into();
        let public_key = C::read(buf)?;
        let signature = G::read_cfg(buf, &cfg(&public_key)?)?;
        Ok(Self {
            ingress,
            timestamp,
            public_key,
            signature,
        })
    }
}

impl<C: PublicKey, G: Read> Read for Info<C, G> {
    type Cfg = G::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Self::read_named(buf, |_| Ok(cfg.clone()))
    }
}

#[cfg(feature = "arbitrary")]
impl<C: PublicKey, G> arbitrary::Arbitrary<'_> for Info<C, G>
where
    C: for<'a> arbitrary::Arbitrary<'a>,
    G: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let ingress = u.arbitrary()?;
        let timestamp = u.arbitrary()?;
        let public_key = u.arbitrary()?;
        let signature = u.arbitrary()?;

        Ok(Self {
            ingress,
            timestamp,
            public_key,
            signature,
        })
    }
}

/// Signs and verifies address records under the key a suite gives a peer.
///
/// Every discovery [Upgrader] does, for its names `C`, suites `S` and signatures `G`.
pub trait Keys<C, S, G>: Send + Sync + 'static {
    /// Signs `message` in `namespace` with the local key of the configuration `suite` selects,
    /// or returns `None` if there is none.
    fn sign(&self, suite: &S, namespace: &[u8], message: &[u8]) -> Option<G>;

    /// Returns whether `signature` verifies `message` in `namespace` under the key `suite`
    /// gives the peer named `name`.
    fn verify(&self, name: &C, suite: &S, namespace: &[u8], message: &[u8], signature: &G) -> bool;

    /// Returns whether a signature made under `suite` can be read, that is whether the handshake
    /// has a configuration for it ([Upgrader::signature_cfg]).
    fn supports(&self, suite: &S) -> bool;

    /// Returns whether the key `suite` gives the peer named `name` is `name` itself
    /// ([Upgrader::keyed]).
    fn keyed(&self, name: &C, suite: &S) -> bool;

    /// Reads a signature made under `suite` from its encoding, or returns `None` if `signature`
    /// is not the encoding of one or the handshake has no configuration for the suite.
    fn read(&self, suite: &S, signature: &[u8]) -> Option<G>;
}

impl<U: Upgrader> Keys<U::Name, U::Suite, U::Signature> for U {
    fn sign(&self, suite: &U::Suite, namespace: &[u8], message: &[u8]) -> Option<U::Signature> {
        Upgrader::sign(self, suite, namespace, message)
    }

    fn verify(
        &self,
        name: &U::Name,
        suite: &U::Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &U::Signature,
    ) -> bool {
        Upgrader::verify(self, name, suite, namespace, message, signature)
    }

    fn supports(&self, suite: &U::Suite) -> bool {
        Upgrader::signature_cfg(self, suite).is_some()
    }

    fn keyed(&self, name: &U::Name, suite: &U::Suite) -> bool {
        Upgrader::keyed(self, name, suite)
    }

    fn read(&self, suite: &U::Suite, signature: &[u8]) -> Option<U::Signature> {
        let cfg = Upgrader::signature_cfg(self, suite)?;
        U::Signature::decode_cfg(Copying(signature), &cfg).ok()
    }
}

/// The local node's address, attested once and signed for a suite on demand.
pub struct Myself<C: PublicKey, S, G> {
    /// The local name.
    pub public_key: C,

    /// The address other peers dial the local node at.
    pub ingress: Ingress,

    /// When the address was attested, in milliseconds since the Unix epoch.
    pub timestamp: u64,

    /// Namespace of address records.
    pub namespace: Vec<u8>,

    /// Signs and verifies the record.
    pub keys: Arc<dyn Keys<C, S, G>>,
}

impl<C: PublicKey, S: 'static, G: 'static> Myself<C, S, G> {
    /// Returns the local record signed with the local key of the configuration `suite` selects,
    /// or `None` if the handshake holds none.
    pub fn sign(&self, suite: &S) -> Option<Info<C, G>> {
        let message = (self.ingress.clone(), self.timestamp).encode();
        let signature = self.keys.sign(suite, &self.namespace, &message)?;
        Some(Info {
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            public_key: self.public_key.clone(),
            signature,
        })
    }

    /// Returns the local record signed for `suite` if it verifies under the key `suite` gives the
    /// local name, as every peer that registers `suite` for the local node checks.
    pub fn attest(&self, suite: &S) -> Option<Info<C, G>> {
        self.sign(suite)
            .filter(|info| info.verify(self.keys.as_ref(), suite, &self.namespace))
    }
}

impl<C: PublicKey, S, G> Clone for Myself<C, S, G> {
    fn clone(&self) -> Self {
        Self {
            public_key: self.public_key.clone(),
            ingress: self.ingress.clone(),
            timestamp: self.timestamp,
            namespace: self.namespace.clone(),
            keys: self.keys.clone(),
        }
    }
}

impl<C: PublicKey, S, G> fmt::Debug for Myself<C, S, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Myself")
            .field("public_key", &self.public_key)
            .field("ingress", &self.ingress)
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// Signs with one signer whatever the suite, and verifies under the key a peer is named by.
#[cfg(test)]
pub(crate) struct Keyed<P>(pub P);

#[cfg(test)]
impl<P: commonware_cryptography::Signer, S> Keys<P::PublicKey, S, P::Signature> for Keyed<P> {
    fn sign(&self, _: &S, namespace: &[u8], message: &[u8]) -> Option<P::Signature> {
        Some(self.0.sign(namespace, message))
    }

    fn verify(
        &self,
        name: &P::PublicKey,
        _: &S,
        namespace: &[u8],
        message: &[u8],
        signature: &P::Signature,
    ) -> bool {
        name.verify(namespace, message, signature)
    }

    fn supports(&self, _: &S) -> bool {
        true
    }

    fn keyed(&self, _: &P::PublicKey, _: &S) -> bool {
        true
    }

    fn read(&self, _: &S, signature: &[u8]) -> Option<P::Signature> {
        P::Signature::decode(Copying(signature)).ok()
    }
}

/// Signs and verifies as [Keyed] does, with `u8` suites of which the even ones alone name a peer
/// by its key.
#[cfg(test)]
pub(crate) struct Parity<P>(pub Keyed<P>);

#[cfg(test)]
impl<P: commonware_cryptography::Signer> Keys<P::PublicKey, u8, P::Signature> for Parity<P> {
    fn sign(&self, suite: &u8, namespace: &[u8], message: &[u8]) -> Option<P::Signature> {
        self.0.sign(suite, namespace, message)
    }

    fn verify(
        &self,
        name: &P::PublicKey,
        suite: &u8,
        namespace: &[u8],
        message: &[u8],
        signature: &P::Signature,
    ) -> bool {
        self.0.verify(name, suite, namespace, message, signature)
    }

    fn supports(&self, _: &u8) -> bool {
        true
    }

    fn keyed(&self, _: &P::PublicKey, suite: &u8) -> bool {
        suite.is_multiple_of(2)
    }

    fn read(&self, suite: &u8, signature: &[u8]) -> Option<P::Signature> {
        self.0.read(suite, signature)
    }
}

#[cfg(test)]
impl<C: PublicKey, S: 'static, G: 'static> Myself<C, S, G> {
    /// Returns the address of the holder of `signer`, named by its key, attested at `timestamp`.
    pub(crate) fn keyed<P: commonware_cryptography::Signer<PublicKey = C, Signature = G>>(
        signer: P,
        namespace: &[u8],
        ingress: impl Into<Ingress>,
        timestamp: u64,
    ) -> Self {
        Self {
            public_key: signer.public_key(),
            ingress: ingress.into(),
            timestamp,
            namespace: namespace.to_vec(),
            keys: Arc::new(Keyed(signer)),
        }
    }
}

/// Validate peer gossip payloads against configurability and basic safety checks.
#[derive(Clone)]
pub struct InfoVerifier<U: Upgrader> {
    /// The [PublicKey] of the verifier.
    me: U::Name,

    /// Reads and verifies signatures under the key a suite gives a peer.
    handshake: Arc<U>,

    /// The maximum number of [Info] allowable in a single message.
    peer_gossip_max_count: usize,

    /// The time bound for synchrony. Messages with timestamps greater than this far into the
    /// future will be considered malformed.
    synchrony_bound: Duration,

    /// The namespace used to sign and verify [Info] messages.
    ip_namespace: Vec<u8>,
}

impl<U: Upgrader> InfoVerifier<U> {
    /// Create a new [InfoVerifier] that verifies records with `handshake`.
    pub fn new(
        handshake: U,
        peer_gossip_max_count: usize,
        synchrony_bound: Duration,
        ip_namespace: Vec<u8>,
    ) -> Self {
        Self {
            me: handshake.name(),
            handshake: Arc::new(handshake),
            peer_gossip_max_count,
            synchrony_bound,
            ip_namespace,
        }
    }

    /// Returns the configuration to read the signature of an [Info] made under `suite`, or
    /// `None` if the handshake has none.
    pub fn signature_cfg(&self, suite: &U::Suite) -> Option<<U::Signature as Read>::Cfg> {
        self.handshake.signature_cfg(suite)
    }

    /// Returns the configuration to read the records of a `PeersAt` message for the peer set
    /// `set`: the signature of each record is read at the configuration of the suite `set`
    /// registers for the peer it names.
    pub fn signatures(
        &self,
        set: Arc<Map<U::Name, U::Suite>>,
    ) -> Signatures<U::Name, <U::Signature as Read>::Cfg>
    where
        U::Suite: Send + Sync + 'static,
    {
        let handshake = self.handshake.clone();
        Arc::new(move |name| {
            let suite = set.get_value(name).ok_or(Error::NotRequested)?;
            handshake
                .signature_cfg(suite)
                .ok_or(Error::UnsupportedSuite)
        })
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
            self.check(clock, info)?;
            if !info.verify_named(&self.ip_namespace) {
                return Err(Error::InvalidSignature);
            }
        }
        Ok(())
    }

    /// Validate the peer information of a `PeersAt` message for the peer set `set`, which holds
    /// the primary peers of that set with the suite it registers for each. Each entry must name
    /// one of them and verify under its suite.
    ///
    /// Returns each entry with the suite it was verified under, or an error if the list itself or
    /// any entry can be considered malformed.
    #[allow(clippy::type_complexity)]
    pub fn validate_peers_at(
        &self,
        clock: &impl Clock,
        infos: Vec<Info<U::Name, U::Signature>>,
        set: &Map<U::Name, U::Suite>,
    ) -> Result<Vec<(Info<U::Name, U::Signature>, U::Suite)>, Error>
    where
        U::Suite: Clone,
    {
        // Ensure there aren't too many peers sent
        if infos.len() > self.peer_gossip_max_count {
            return Err(Error::TooManyPeers(infos.len()));
        }

        // As in a `Peers` message, entries come in any order and may repeat.
        infos
            .into_iter()
            .map(|info| {
                self.check(clock, &info)?;
                let suite = set.get_value(&info.public_key).ok_or(Error::NotRequested)?;
                self.check_signature(&info, suite)?;
                Ok((info, suite.clone()))
            })
            .collect()
    }

    /// Validate one peer's self-signed information, such as a connection greeting, under the
    /// suite `suite`.
    ///
    /// Returns an error if the information can be considered malformed.
    pub fn validate_info(
        &self,
        clock: &impl Clock,
        info: &Info<U::Name, U::Signature>,
        suite: &U::Suite,
    ) -> Result<(), Error> {
        self.check(clock, info)?;
        self.check_signature(info, suite)
    }

    /// Checks that the information is not about the verifier and is not from the future.
    fn check<G>(&self, clock: &impl Clock, info: &Info<U::Name, G>) -> Result<(), Error> {
        // Check if peer is us
        if info.public_key == self.me {
            return Err(Error::ReceivedSelf);
        }

        // Check if timestamp is too far into the future
        if Duration::from_millis(info.timestamp)
            > clock.current().epoch().saturating_add(self.synchrony_bound)
        {
            return Err(Error::SynchronyBound);
        }
        Ok(())
    }

    /// Checks that the signature verifies under the key `suite` gives the peer.
    fn check_signature(
        &self,
        info: &Info<U::Name, U::Signature>,
        suite: &U::Suite,
    ) -> Result<(), Error> {
        if !info.verify(self.handshake.as_ref(), suite, &self.ip_namespace) {
            return Err(Error::InvalidSignature);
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
    };
    use commonware_codec::{Decode, DecodeExt};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer,
        secp256r1::standard::{PrivateKey, PublicKey, Signature},
    };
    use commonware_math::algebra::Random;
    use commonware_runtime::{Clock, IoBuf, IoBufs, Runner, deterministic};
    use commonware_stream::{
        SakeCups, SakeCupsSuite,
        cups::{self, Cups},
        sake::{self, Sake},
    };
    use commonware_utils::{hostname, test_rng};
    use std::{net::SocketAddr, time::Duration};

    const NAMESPACE: &[u8] = b"test";

    /// Handshake of a peer named by its key.
    type TestUpgrader = SakeCups<PrivateKey, ChaCha20Poly1305>;

    /// Returns the handshake of the holder of `signer`, named by its key.
    fn upgrader(signer: PrivateKey) -> TestUpgrader {
        Cups::new(
            Sake {
                name: signer.public_key(),
                signer,
                kem: sake::X25519,
                synchrony_bound: Duration::from_secs(5),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        )
    }

    /// Reads the signature of a record naming any peer, for the peer set at `index`.
    fn any_name(index: u64) -> Option<(u64, Signatures<PublicKey, ()>)> {
        Some((index, Arc::new(|_: &PublicKey| Ok(()))))
    }

    /// Validates `infos` as the records of a `Peers` message.
    fn validate(
        validator: &InfoVerifier<TestUpgrader>,
        clock: &impl Clock,
        infos: Vec<Info<PublicKey>>,
    ) -> Result<(), Error> {
        validator.validate_peers(clock, &infos)
    }

    fn signed_peer_info(rng: &mut impl rand_core::CryptoRng) -> Info<PublicKey> {
        let signer = PrivateKey::random(rng);
        Info {
            ingress: Ingress::Socket(SocketAddr::from(([127, 0, 0, 1], 8080))),
            timestamp: 1234567890,
            public_key: signer.public_key(),
            signature: signer.sign(NAMESPACE, &[1, 2, 3, 4, 5]),
        }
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
            Vec::<Info<PublicKey>>::decode_cfg(encoded, &(RangeCfg::new(3..=3), ())).unwrap();
        for (original, decoded) in original.iter().zip(decoded.iter()) {
            assert_eq!(original.ingress, decoded.ingress);
            assert_eq!(original.timestamp, decoded.timestamp);
            assert_eq!(original.public_key, decoded.public_key);
            assert_eq!(original.signature, decoded.signature);
        }

        let too_short =
            Vec::<Info<PublicKey>>::decode_cfg(original.encode(), &(RangeCfg::new(..3), ()));
        assert!(matches!(too_short, Err(CodecError::InvalidLength(3))));

        let too_long =
            Vec::<Info<PublicKey>>::decode_cfg(original.encode(), &(RangeCfg::new(4..), ()));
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
            greeting: Some(()),
            peers_at: any_name(7),
        };

        // Test Greeting
        let original = signed_peer_info(&mut rng);
        let encoded = Payload::Greeting(original.clone()).encode();
        let decoded = match Payload::<PublicKey>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey>::Greeting(info)) => info,
            _ => panic!("Expected Greeting payload"),
        };
        assert_eq!(original.ingress, decoded.ingress);
        assert_eq!(original.timestamp, decoded.timestamp);
        assert_eq!(original.public_key, decoded.public_key);
        assert_eq!(original.signature, decoded.signature);

        // Test BitVec
        let original = BitVec {
            index: 1234,
            bits: BitMap::ones(100),
        };
        let encoded = Payload::<PublicKey>::BitVec(original.clone()).encode();
        let decoded = match Payload::<PublicKey>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey>::BitVec(b)) => b,
            _ => panic!(),
        };
        assert_eq!(original, decoded);

        // Test Peers
        let original = vec![signed_peer_info(&mut rng), signed_peer_info(&mut rng)];
        let encoded = Payload::<PublicKey>::Peers(original.clone()).encode();
        let decoded = match Payload::<PublicKey>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey>::Peers(p)) => p,
            _ => panic!(),
        };
        assert_eq!(original.len(), decoded.len());
        for (a, b) in original.iter().zip(decoded.iter()) {
            assert_eq!(a.ingress, b.ingress);
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!(a.public_key, b.public_key);
            assert_eq!(a.signature, b.signature);
        }

        // Test PeersAt
        let encoded = Payload::<PublicKey>::PeersAt(PeersAt {
            index: 7,
            peers: original.clone(),
        })
        .encode();
        let decoded = match Payload::<PublicKey>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey>::PeersAt(p)) => p,
            _ => panic!(),
        };
        assert_eq!(decoded.index, 7);
        assert_eq!(original.len(), decoded.peers.len());
        for (a, b) in original.iter().zip(decoded.peers.iter()) {
            assert_eq!(a.ingress, b.ingress);
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!(a.public_key, b.public_key);
            assert_eq!(a.signature, b.signature);
        }

        // Test Data
        let original = Data {
            channel: 12345,
            message: IoBuf::from(b"Hello, world!"),
        };
        let encoded = Payload::<PublicKey>::Data(original.clone()).encode();
        let decoded = match Payload::<PublicKey>::decode_cfg(encoded, &cfg) {
            Ok(Payload::<PublicKey>::Data(d)) => d,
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
            greeting: Some(()),
            peers_at: None,
        };
        // Type byte 5 is invalid (Data=0, Greeting=1, BitVec=2, Peers=3, PeersAt=4)
        let invalid_payload = [5, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let result =
            Payload::<PublicKey>::decode_cfg(commonware_codec::Copying(&invalid_payload), &cfg);
        assert!(result.is_err());
    }

    #[test]
    fn test_payload_bitvec_respects_limit() {
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 10,
            max_data_length: 32,
            greeting: Some(()),
            peers_at: None,
        };
        let encoded = Payload::<PublicKey>::BitVec(BitVec {
            index: 5,
            bits: BitMap::ones(9),
        })
        .encode();
        let err = Payload::<PublicKey>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(9)));
    }

    #[test]
    fn test_payload_peers_respects_limit() {
        let mut rng = test_rng();
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 1,
            max_data_length: 32,
            greeting: Some(()),
            peers_at: any_name(7),
        };
        let peers = vec![signed_peer_info(&mut rng), signed_peer_info(&mut rng)];
        let encoded = Payload::<PublicKey>::Peers(peers.clone()).encode();
        let err = Payload::<PublicKey>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(2)));
        let encoded = Payload::<PublicKey>::PeersAt(PeersAt { index: 7, peers }).encode();
        let err = Payload::<PublicKey>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(2)));
    }

    /// Checks the bytes of a `PeersAt` message: its prefix, the index of its peer set, then the
    /// count and the records as a `Peers` message holds them.
    #[test]
    fn test_peers_at_layout() {
        let mut rng = test_rng();
        let empty = Payload::<PublicKey>::PeersAt(PeersAt {
            index: 7,
            peers: Vec::new(),
        });
        assert_eq!(empty.encode().as_ref(), [4, 7, 0]);
        let peers = vec![signed_peer_info(&mut rng)];
        let base = Payload::<PublicKey>::Peers(peers.clone()).encode();
        let named = Payload::<PublicKey>::PeersAt(PeersAt { index: 7, peers }).encode();
        assert_eq!(base[0], 3);
        assert_eq!(named.as_ref(), [&[4, 7], &base[1..]].concat());
    }

    /// Checks that a `PeersAt` message is read only with the configuration of the peer set it
    /// names: not with that of another set, and not without one.
    #[test]
    fn test_peers_at_reads_under_the_set_it_names() {
        let mut rng = test_rng();
        let cfg = |peers_at| PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 32,
            greeting: Some(()),
            peers_at,
        };
        let encoded = Payload::<PublicKey>::PeersAt(PeersAt {
            index: 7,
            peers: vec![signed_peer_info(&mut rng)],
        })
        .encode();
        assert!(Payload::<PublicKey>::decode_cfg(encoded.clone(), &cfg(any_name(7))).is_ok());
        for peers_at in [any_name(8), None] {
            assert!(matches!(
                Payload::<PublicKey>::decode_cfg(encoded.clone(), &cfg(peers_at)),
                Err(CodecError::Wrapped("PeersAt", err))
                    if matches!(err.downcast_ref::<Error>(), Some(Error::UnknownSet))
            ));
        }
    }

    /// Checks that the index of a `PeersAt` message is found without reading the message, whether
    /// the message is one buffer or several, and that no index is found in another payload or in
    /// a `PeersAt` message cut inside its index.
    #[test]
    fn test_peers_at_finds_the_index() {
        let mut rng = test_rng();
        let peers = vec![signed_peer_info(&mut rng)];
        let encoded = Payload::<PublicKey>::PeersAt(PeersAt {
            index: u64::MAX,
            peers: peers.clone(),
        })
        .encode();
        let whole = IoBufs::from(encoded.clone());
        assert_eq!(peers_at(&whole), Some(u64::MAX));

        // The index spans the two buffers, and the message is left whole.
        let mut split = IoBufs::from(encoded.slice(..3));
        split.append(IoBuf::from(encoded.slice(3..)));
        assert_eq!(peers_at(&split), Some(u64::MAX));
        assert_eq!(split.len(), encoded.len());

        // Another payload, and an index that ends early.
        let other = IoBufs::from(Payload::<PublicKey>::Peers(peers).encode());
        assert_eq!(peers_at(&other), None);
        let cut = IoBufs::from(encoded.slice(..3));
        assert_eq!(peers_at(&cut), None);
    }

    #[test]
    fn test_payload_data_respects_limit() {
        let cfg = PayloadConfig {
            max_bit_vec: 1024,
            max_peers: 10,
            max_data_length: 4,
            greeting: Some(()),
            peers_at: None,
        };
        let encoded = Payload::<PublicKey>::Data(Data {
            channel: 1,
            message: IoBuf::from(b"hello"),
        })
        .encode();
        let err = Payload::<PublicKey>::decode_cfg(encoded, &cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength(5)));
    }

    #[test]
    fn test_max_payload_data_overhead() {
        let message = IoBuf::from(vec![0; 1 << 29]);
        let message_len = message.len();
        let payload = Payload::<PublicKey>::Data(Data {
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
                host: hostname!(host),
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
        let peers = Payload::<PublicKey>::Peers(vec![info.clone(); max_peers]);
        let peers_at = Payload::<PublicKey>::PeersAt(PeersAt {
            index: u64::MAX,
            peers: vec![info; max_peers],
        });
        assert!(greeting.encode_size() <= bound);
        assert!(bit_vec.encode_size() <= bound);
        assert!(peers.encode_size() <= bound);
        assert!(peers_at.encode_size() <= bound);

        // The peer-list bound reserves each length prefix at its type's maximum width. A list
        // that names its peer set is the larger one.
        let count_slack = MAX_U32_VARINT_SIZE - max_peers.encode_size();
        assert_eq!(
            bound,
            peers_at.encode_size() + count_slack + max_peers * ingress_slack
        );

        // Without peer gossip, the largest bit vector determines the bound exactly.
        let max_bit_vec = 100_000;
        let bit_vec = Payload::<PublicKey>::BitVec(BitVec {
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
            assert_eq!(peer.public_key, signer.public_key());
            assert!(peer.verify(&upgrader(signer), &SakeCupsSuite::keyed(), NAMESPACE));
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
            let decoded = Info::<PublicKey>::decode(encoded).unwrap();

            assert_eq!(decoded.ingress, dns_ingress);
            assert_eq!(decoded.timestamp, timestamp);
            assert_eq!(decoded.public_key, original.public_key);
            assert_eq!(decoded.signature, original.signature);
            assert!(decoded.verify(&upgrader(signer), &SakeCupsSuite::keyed(), NAMESPACE));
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
                    .validate_info(&context, &greeting, &SakeCupsSuite::keyed())
                    .is_ok()
            );
            assert!(matches!(
                validate(&validator, &context, vec![greeting]),
                Err(Error::TooManyPeers(1))
            ));
        });
    }

    /// Checks that a `Peers` or `PeersAt` message whose count is in range but whose records are
    /// cut short fails to decode.
    #[test]
    fn test_truncated_peers_fail_to_decode() {
        let mut rng = test_rng();
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 10,
            max_data_length: 0,
            greeting: Some(()),
            peers_at: any_name(7),
        };
        let peers = vec![signed_peer_info(&mut rng)];
        for encoded in [
            Payload::<PublicKey>::Peers(peers.clone()).encode(),
            Payload::<PublicKey>::PeersAt(PeersAt { index: 7, peers }).encode(),
        ] {
            let truncated = &encoded.as_ref()[..encoded.len() - 1];
            assert!(
                Payload::<PublicKey>::decode_cfg(commonware_codec::Copying(truncated), &cfg)
                    .is_err()
            );
        }

        // A frame that claims the most records and holds none fails before it reserves room for
        // any of them.
        for empty in [&[PEERS_PREFIX, 10][..], &[PEERS_AT_PREFIX, 7, 10]] {
            let (result, calls) = allocation_calls_during(|| {
                Payload::<PublicKey>::decode_cfg(commonware_codec::Copying(empty), &cfg)
            });
            assert!(matches!(result, Err(CodecError::EndOfBuffer)));
            assert_eq!(calls, 0);
        }
    }

    /// Checks that a signature bound too large for a `usize` panics instead of wrapping.
    #[test]
    #[should_panic(expected = "record size overflow")]
    fn test_record_bound_overflow_panics() {
        Info::<PublicKey>::max_encode_size(usize::MAX);
    }

    /// Checks that a gossip bound too large for a `usize` panics instead of wrapping.
    #[test]
    #[should_panic(expected = "peers size overflow")]
    fn test_gossip_bound_overflow_panics() {
        max_gossip_size::<PublicKey>(0, usize::MAX, Signature::SIZE);
    }

    /// Checks that a `PeersAt` message mixing records of two schemes whose signatures differ in
    /// width reads and verifies against a set that registers the suites of both, and fails
    /// against a set that registers the other scheme for one of the names.
    #[test]
    fn test_peers_at_reads_each_signature_at_its_suite_width() {
        use commonware_cryptography::{ChaCha20Poly1305, ed25519, ml_dsa};
        use commonware_stream::{
            Upgrader as _,
            sake::{Multi, X25519, multi},
        };

        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        type MultiUpgrader = Cups<Multi<ed25519::PublicKey>, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            let upgrader = |ed25519: ed25519::PrivateKey, ml_dsa: MlDsa| -> MultiUpgrader {
                let handshake = Multi::new(
                    ed25519.public_key(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(ed25519, X25519, sake::Version::V1)
                .with(ml_dsa, X25519, sake::Version::V1);
                Cups::new(handshake, cups::Version::V1)
            };
            let suite = |handshake| cups::Suite {
                handshake,
                version: None,
            };
            let keyed = suite(multi::Suite::keyed::<ed25519::PublicKey, _>(&X25519, None));
            let labeled = |key: &MlDsa| suite(multi::Suite::labeled(key.public_key(), &X25519, 1));

            // The first peer is named by its Ed25519 key. The name of the second is a label for
            // its ML-DSA-65 key.
            let (ed25519_1, ml_dsa_1) = (ed25519::PrivateKey::from_seed(1), MlDsa::from_seed(1));
            let (ed25519_2, ml_dsa_2) = (ed25519::PrivateKey::from_seed(2), MlDsa::from_seed(2));
            let (name_1, name_2) = (ed25519_1.public_key(), ed25519_2.public_key());
            let timestamp = context.current().epoch_millis();
            let record = |keys: MultiUpgrader, suite| {
                Myself {
                    public_key: keys.name(),
                    ingress: SocketAddr::from(([8, 8, 8, 8], 8080)).into(),
                    timestamp,
                    namespace: NAMESPACE.to_vec(),
                    keys: Arc::new(keys),
                }
                .sign(suite)
                .unwrap()
            };
            let first = record(upgrader(ed25519_1, ml_dsa_1.clone()), &keyed);
            let second = record(upgrader(ed25519_2, ml_dsa_2.clone()), &labeled(&ml_dsa_2));
            assert_ne!(
                first.signature.encode_size(),
                second.signature.encode_size()
            );
            let message = Payload::<_, multi::Signature>::PeersAt(PeersAt {
                index: 3,
                peers: vec![first, second],
            })
            .encode();

            // Reads the message against the peer set `asked` and verifies it.
            let verifier = InfoVerifier::new(
                upgrader(ed25519::PrivateKey::from_seed(9), MlDsa::from_seed(9)),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let read = |asked: Map<ed25519::PublicKey, _>| {
                let asked = Arc::new(asked);
                let cfg = PayloadConfig {
                    max_bit_vec: 8,
                    max_peers: 4,
                    max_data_length: 0,
                    greeting: None,
                    peers_at: Some((3, verifier.signatures(asked.clone()))),
                };
                let Ok(Payload::PeersAt(peers)) = Payload::decode_cfg(message.clone(), &cfg) else {
                    return None;
                };
                verifier
                    .validate_peers_at(&context, peers.peers, &asked)
                    .ok()
            };

            // A set that registers the suites both were signed for reads and verifies both.
            let both = Map::try_from([
                (name_1.clone(), keyed),
                (name_2.clone(), labeled(&ml_dsa_2)),
            ])
            .unwrap();
            assert_eq!(read(both.clone()).unwrap().len(), 2);

            // A verifier without the ML-DSA-65 configuration refuses the second record for its
            // suite.
            let ed25519_only = Multi::new(
                verifier.me.clone(),
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .with(ed25519::PrivateKey::from_seed(9), X25519, sake::Version::V1);
            let partial = InfoVerifier::new(
                Cups::<_, ChaCha20Poly1305>::new(ed25519_only, cups::Version::V1),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            let cfg = PayloadConfig {
                max_bit_vec: 8,
                max_peers: 4,
                max_data_length: 0,
                greeting: None,
                peers_at: Some((3, partial.signatures(Arc::new(both)))),
            };
            assert!(matches!(
                Payload::<_, multi::Signature>::decode_cfg(message.clone(), &cfg),
                Err(CodecError::Wrapped("PeersAt", err))
                    if matches!(err.downcast_ref::<Error>(), Some(Error::UnsupportedSuite))
            ));

            // A set that registers the ML-DSA-65 scheme for the first name fails.
            let other = Map::try_from([(name_1, labeled(&ml_dsa_1)), (name_2, labeled(&ml_dsa_2))])
                .unwrap();
            assert!(read(other).is_none());
        });
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Payload<PublicKey>> => 1024,
            CodecConformance<BitVec>,
            CodecConformance<Info<PublicKey>> => 1024,
            CodecConformance<PeersAt<PublicKey>> => 1024,
        }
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
        let (frame, bytes) = frame(&Payload::<PublicKey>::Data(original.clone()).encode());
        let cfg = PayloadConfig {
            max_bit_vec: 8,
            max_peers: 8,
            max_data_length: 1024,
            greeting: Some(()),
            peers_at: None,
        };
        let (decoded, calls) =
            allocation_calls_during(|| Payload::<PublicKey>::decode_cfg(frame, &cfg).unwrap());
        assert_eq!(calls, 0);
        let Payload::Data(decoded) = decoded else {
            panic!("expected a data frame");
        };
        assert_eq!(decoded, original);
        assert!(bytes.contains(&decoded.message.as_ptr()));
    }
}

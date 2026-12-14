use crate::{
    ChainSigner, ChainVerifier, ChainedSignature, Error as WotsError, HashFamily, LABEL_LEN, Label,
    PublicKey, SEED_LEN, Variant, WotsCBlake3W256Balanced,
};
use commonware_codec::{
    Buf as CodecBuf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
    varint::{MAX_U32_VARINT_SIZE, UInt},
};
use commonware_cryptography::{
    Blake3, Hasher as _, PublicKey as IdentityPublicKey, Signer as IdentitySigner, Verifier as _,
};
use commonware_runtime::{
    Buf as _, BufMut, Clock, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Sink, Stream,
};
use commonware_stream::{
    Admission, Receiver as StreamReceiver, Sender as StreamSender, Upgrader,
    utils::codec::{Error as FrameError, recv_frame},
};
use commonware_utils::time::{DurationExt as _, SystemTimeExt as _};
use rand_core::CryptoRng;
use std::{marker::PhantomData, time::Duration};
use thiserror::Error;
use zeroize::Zeroizing;

const HANDSHAKE_SYN_NS: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_SYN";
const HANDSHAKE_SYNACK_NS: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_SYNACK";
const HANDSHAKE_ACK_NS: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_ACK";
const SESSION_ID_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_SESSION";
const DIR_D2L_PREFIX: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_D2L";
const DIR_L2D_PREFIX: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_L2D";

fn validate_frame_len(len: usize, max_message_size: u32) -> Result<u32, Error> {
    u32::try_from(len)
        .ok()
        .filter(|len| *len <= max_message_size)
        .ok_or(Error::SendTooLarge(len))
}

const fn max_plaintext_size<V: Variant>() -> u32 {
    let overhead = ChainedSignature::<V>::SIZE + MAX_U32_VARINT_SIZE;
    assert!(overhead < u32::MAX as usize);
    u32::MAX - overhead as u32
}

/// Encoded size of one `varint(len) || msg` entry inside a record body.
fn entry_size(msg_len: u32) -> usize {
    UInt(msg_len).encode_size() + msg_len as usize
}

/// Maximum record body size accepted for a configured `max_message_size`.
///
/// A single message of `max_message_size` always fits in one record, and any packed batch of
/// smaller messages whose encoded entries total at most this bound shares the same frame limit.
fn max_body_size(max_message_size: u32) -> usize {
    entry_size(max_message_size)
}

#[inline]
fn encode_u32_varint(v: u32) -> ([u8; MAX_U32_VARINT_SIZE], usize) {
    let mut buf = [0u8; MAX_U32_VARINT_SIZE];
    let mut cursor: &mut [u8] = &mut buf;
    UInt(v).write(&mut cursor);
    let len = MAX_U32_VARINT_SIZE - cursor.len();
    (buf, len)
}

const fn suite_id<V: Variant>() -> [u8; 9] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::W <= u16::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    let w = (V::W as u16).to_le_bytes();
    let s = V::TARGET_SUM.to_le_bytes();
    [
        V::Hash::ID,
        V::N as u8,
        w[0],
        w[1],
        V::L as u8,
        s[0],
        s[1],
        s[2],
        s[3],
    ]
}

/// Configuration for a [`WotsCStream`] upgrader.
#[derive(Clone, Debug)]
pub struct Config {
    /// Maximum allowed clock skew between dialer and listener handshake timestamps.
    pub synchrony_bound: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            synchrony_bound: Duration::from_secs(60),
        }
    }
}

/// Errors that can occur during a WOTS+C stream handshake or record exchange.
#[derive(Debug, Error)]
pub enum Error {
    #[error("bouncer rejected peer")]
    PeerRejected,
    #[error("handshake timestamp outside synchrony bound")]
    InvalidTimestamp,
    #[error("invalid handshake signature")]
    InvalidHandshakeSignature,
    #[error("invalid handshake frame")]
    InvalidHandshakeFrame,
    #[error("record authentication failed")]
    AuthenticationFailed,
    #[error("malformed record body")]
    MalformedRecord,
    #[error("WOTS+C chain counter exhausted")]
    CounterExhausted,
    #[error("recv failed: {0}")]
    RecvFailed(RuntimeError),
    #[error("recv too large: {0} bytes")]
    RecvTooLarge(usize),
    #[error("invalid varint length prefix")]
    InvalidVarint,
    #[error("send failed: {0}")]
    SendFailed(RuntimeError),
    #[error("send too large: {0} bytes")]
    SendTooLarge(usize),
    #[error("stream closed after an earlier failure")]
    StreamClosed,
}

impl From<FrameError> for Error {
    fn from(value: FrameError) -> Self {
        match value {
            FrameError::RecvFailed(err) => Self::RecvFailed(err),
            FrameError::RecvTooLarge(len) => Self::RecvTooLarge(len),
            FrameError::InvalidVarint => Self::InvalidVarint,
            FrameError::SendFailed(err) => Self::SendFailed(err),
            FrameError::SendTooLarge(len) => Self::SendTooLarge(len),
        }
    }
}

impl From<WotsError> for Error {
    fn from(value: WotsError) -> Self {
        match value {
            WotsError::CounterExhausted => Self::CounterExhausted,
        }
    }
}

/// Dialer-to-listener `Syn` handshake frame.
struct Syn<P: IdentityPublicKey, V: Variant> {
    pk: P,
    timestamp_ms: u64,
    max_message_size: u32,
    label: Label,
    initial_pk: PublicKey<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for Syn<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.pk.write(buf);
        self.timestamp_ms.write(buf);
        self.max_message_size.write(buf);
        buf.put_slice(&self.label);
        self.initial_pk.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for Syn<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let pk = P::read(buf)?;
        let timestamp_ms = u64::read(buf)?;
        let max_message_size = u32::read(buf)?;
        let label = Label::read(buf)?;
        let initial_pk = PublicKey::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            pk,
            timestamp_ms,
            max_message_size,
            label,
            initial_pk,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for Syn<P, V> {
    const SIZE: usize =
        P::SIZE + u64::SIZE + u32::SIZE + LABEL_LEN + PublicKey::<V>::SIZE + P::Signature::SIZE;
}

/// Listener-to-dialer `SynAck` handshake frame. Omits the listener's identity key because the
/// dialer already holds it and verifies `signature` against it.
struct SynAck<P: IdentityPublicKey, V: Variant> {
    timestamp_ms: u64,
    max_message_size: u32,
    label: Label,
    initial_pk: PublicKey<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for SynAck<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.timestamp_ms.write(buf);
        self.max_message_size.write(buf);
        buf.put_slice(&self.label);
        self.initial_pk.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for SynAck<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let timestamp_ms = u64::read(buf)?;
        let max_message_size = u32::read(buf)?;
        let label = Label::read(buf)?;
        let initial_pk = PublicKey::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            timestamp_ms,
            max_message_size,
            label,
            initial_pk,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for SynAck<P, V> {
    const SIZE: usize =
        u64::SIZE + u32::SIZE + LABEL_LEN + PublicKey::<V>::SIZE + P::Signature::SIZE;
}

fn timestamp_within_bound(now_ms: u64, peer_ms: u64, bound: Duration) -> bool {
    now_ms.abs_diff(peer_ms) <= bound.as_millis_u64()
}

fn syn_transcript<P: IdentityPublicKey, V: Variant>(
    namespace: &[u8],
    dialer_pk: &P,
    listener_pk: &P,
    timestamp_ms: u64,
    max_message_size: u32,
    label: &Label,
    initial_pk: &PublicKey<V>,
) -> Vec<u8> {
    let suite = const { suite_id::<V>() };
    let mut out = Vec::with_capacity(
        suite.len() + 8 + namespace.len() + 2 * P::SIZE + 8 + 4 + LABEL_LEN + PublicKey::<V>::SIZE,
    );
    out.extend_from_slice(&suite);
    out.extend_from_slice(&(namespace.len() as u64).to_le_bytes());
    out.extend_from_slice(namespace);
    dialer_pk.write(&mut out);
    listener_pk.write(&mut out);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&max_message_size.to_le_bytes());
    out.extend_from_slice(label);
    out.extend_from_slice(initial_pk.as_ref());
    out
}

fn synack_transcript<V: Variant>(
    syn_bytes: &[u8],
    timestamp_ms: u64,
    max_message_size: u32,
    label: &Label,
    initial_pk: &PublicKey<V>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(syn_bytes.len() + 8 + 4 + LABEL_LEN + PublicKey::<V>::SIZE);
    out.extend_from_slice(syn_bytes);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&max_message_size.to_le_bytes());
    out.extend_from_slice(label);
    out.extend_from_slice(initial_pk.as_ref());
    out
}

fn derive_direction_namespaces(synack_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut h = Blake3::default();
    h.update(SESSION_ID_DOMAIN);
    h.update(synack_bytes);
    let (_, session_id) = h.finalize();

    let mut d2l = Vec::with_capacity(DIR_D2L_PREFIX.len() + 32);
    d2l.extend_from_slice(DIR_D2L_PREFIX);
    d2l.extend_from_slice(session_id.as_ref());

    let mut l2d = Vec::with_capacity(DIR_L2D_PREFIX.len() + 32);
    l2d.extend_from_slice(DIR_L2D_PREFIX);
    l2d.extend_from_slice(session_id.as_ref());

    (d2l, l2d)
}

/// [`Upgrader`] that authenticates peers with stateless identity signer `S` and upgrades the
/// connection to a hash-only WOTS+C ordered message stream (no shared secret, no encryption).
#[derive(Clone)]
pub struct WotsCStream<S, V = WotsCBlake3W256Balanced> {
    signer: S,
    config: Config,
    _variant: PhantomData<fn() -> V>,
}

impl<S, V> WotsCStream<S, V> {
    /// Creates an upgrader with the given identity signer and configuration.
    pub const fn new(signer: S, config: Config) -> Self {
        Self {
            signer,
            config,
            _variant: PhantomData,
        }
    }
}

impl<S, V> Upgrader for WotsCStream<S, V>
where
    S: IdentitySigner,
    V: Variant,
{
    const MAX_SIZE: u32 = max_plaintext_size::<V>();

    type Name = S::PublicKey;
    type Suite = ();
    type Error = Error;
    type Sender<I: Stream, O: Sink> = Sender<O, V>;
    type Receiver<I: Stream, O: Sink> = Receiver<I, V>;

    fn name(&self) -> Self::Name {
        self.signer.public_key()
    }

    fn pairs(_own: &Self::Suite, _peer: &Self::Suite) -> bool {
        true
    }

    async fn dial<C, I, O>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::Name,
        _suite: Self::Suite,
        _own: Option<Self::Suite>,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "max_message_size must not exceed WotsCStream::MAX_SIZE"
        );

        let dialer_pk = self.signer.public_key();
        let mut label_d = [0u8; LABEL_LEN];
        let mut seed_d = Zeroizing::new([0u8; SEED_LEN]);
        context.fill_bytes(&mut label_d);
        context.fill_bytes(&mut *seed_d);

        let mut d_chain = ChainSigner::<V>::new(*seed_d, label_d);
        drop(seed_d);
        let k0_d = d_chain.public_key();
        let t_d = context.current().epoch_millis();

        // 1. Send Syn
        let syn_t = syn_transcript(
            namespace,
            &dialer_pk,
            &peer,
            t_d,
            max_message_size,
            &label_d,
            &k0_d,
        );
        let sig_d = self.signer.sign(HANDSHAKE_SYN_NS, &syn_t);
        let syn = Syn::<S::PublicKey, V> {
            pk: dialer_pk,
            timestamp_ms: t_d,
            max_message_size,
            label: label_d,
            initial_pk: k0_d,
            signature: sig_d,
        };
        sink.send(IoBufs::from(syn.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // 2. Receive and verify SynAck
        let raw_synack = stream
            .recv(SynAck::<S::PublicKey, V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let synack = SynAck::<S::PublicKey, V>::decode(raw_synack)
            .map_err(|_| Error::InvalidHandshakeFrame)?;
        let now_ms = context.current().epoch_millis();
        if !timestamp_within_bound(now_ms, synack.timestamp_ms, self.config.synchrony_bound) {
            return Err(Error::InvalidTimestamp);
        }
        let synack_t = synack_transcript(
            &syn_t,
            synack.timestamp_ms,
            synack.max_message_size,
            &synack.label,
            &synack.initial_pk,
        );
        if !peer.verify(HANDSHAKE_SYNACK_NS, &synack_t, &synack.signature) {
            return Err(Error::InvalidHandshakeSignature);
        }

        // 3. Send WOTS+C Ack (consumes counter 0 of dialer's chain, advancing dialer to counter 1)
        let ack = d_chain.sign_deferred(HANDSHAKE_ACK_NS, &synack_t)?;
        sink.send(IoBufs::from(ack.encode()))
            .await
            .map_err(Error::SendFailed)?;
        d_chain.prepare_next();

        let (d2l_ns, l2d_ns) = derive_direction_namespaces(&synack_t);
        let sender = Sender::new(
            sink,
            d_chain,
            d2l_ns,
            max_message_size,
            synack.max_message_size,
        );
        let receiver = Receiver::new(
            stream,
            ChainVerifier::new(synack.label, synack.initial_pk),
            l2d_ns,
            max_message_size,
        );
        Ok(((), sender, receiver))
    }

    async fn listen<C, I, O, B, F>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        mut sink: O,
    ) -> Result<
        (
            Self::Name,
            Self::Suite,
            Self::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: std::future::Future<Output = Admission<Self::Suite>> + Send,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "max_message_size must not exceed WotsCStream::MAX_SIZE"
        );

        let listener_pk = self.signer.public_key();

        // 1. Receive Syn and consult bouncer before verifying signature or signing SynAck
        let raw_syn = stream
            .recv(Syn::<S::PublicKey, V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let syn =
            Syn::<S::PublicKey, V>::decode(raw_syn).map_err(|_| Error::InvalidHandshakeFrame)?;
        // Capture arrival time before awaiting bouncer so bouncer latency does not expire Syn.
        let syn_received_ms = context.current().epoch_millis();
        if bouncer(syn.pk.clone()).await.pairs.is_empty() {
            return Err(Error::PeerRejected);
        }
        if !timestamp_within_bound(
            syn_received_ms,
            syn.timestamp_ms,
            self.config.synchrony_bound,
        ) {
            return Err(Error::InvalidTimestamp);
        }
        let syn_t = syn_transcript(
            namespace,
            &syn.pk,
            &listener_pk,
            syn.timestamp_ms,
            syn.max_message_size,
            &syn.label,
            &syn.initial_pk,
        );
        if !syn.pk.verify(HANDSHAKE_SYN_NS, &syn_t, &syn.signature) {
            return Err(Error::InvalidHandshakeSignature);
        }

        // 2. Generate listener WOTS+C chain and send SynAck
        let mut label_l = [0u8; LABEL_LEN];
        let mut seed_l = Zeroizing::new([0u8; SEED_LEN]);
        context.fill_bytes(&mut label_l);
        context.fill_bytes(&mut *seed_l);

        let l_chain = ChainSigner::<V>::new(*seed_l, label_l);
        drop(seed_l);
        let k0_l = l_chain.public_key();
        let t_l = context.current().epoch_millis();
        let synack_t = synack_transcript(&syn_t, t_l, max_message_size, &label_l, &k0_l);
        let sig_l = self.signer.sign(HANDSHAKE_SYNACK_NS, &synack_t);
        let synack = SynAck::<S::PublicKey, V> {
            timestamp_ms: t_l,
            max_message_size,
            label: label_l,
            initial_pk: k0_l,
            signature: sig_l,
        };
        sink.send(IoBufs::from(synack.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // 3. Receive and verify dialer's WOTS+C Ack (proves dialer liveness and advances to K_1_D)
        let raw_ack = stream
            .recv(ChainedSignature::<V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let ack =
            ChainedSignature::<V>::decode(raw_ack).map_err(|_| Error::InvalidHandshakeFrame)?;
        let mut d_verifier = ChainVerifier::<V>::new(syn.label, syn.initial_pk);
        if !d_verifier.verify(HANDSHAKE_ACK_NS, &synack_t, &ack) {
            return Err(Error::InvalidHandshakeSignature);
        }

        let (d2l_ns, l2d_ns) = derive_direction_namespaces(&synack_t);
        let sender = Sender::new(
            sink,
            l_chain,
            l2d_ns,
            max_message_size,
            syn.max_message_size,
        );
        let receiver = Receiver::new(stream, d_verifier, d2l_ns, max_message_size);
        Ok((syn.pk, (), (), sender, receiver))
    }
}

/// Encodes and signs a single-message record without copying `payload`.
fn encode_single_frame<V: Variant>(
    chain: &mut ChainSigner<V>,
    namespace: &[u8],
    payload: IoBuf,
    out: &mut IoBufs,
) -> Result<(), Error> {
    let sig_len = ChainedSignature::<V>::SIZE;
    let (len_buf, len_size) = encode_u32_varint(payload.len() as u32);
    let sig = chain.sign_deferred_parts(namespace, &[&len_buf[..len_size], payload.as_ref()])?;
    let frame_len = (sig_len + len_size + payload.len()) as u32;
    let mut header = IoBufMut::with_capacity(UInt(frame_len).encode_size() + sig_len + len_size);
    UInt(frame_len).write(&mut header);
    sig.write(&mut header);
    header.put_slice(&len_buf[..len_size]);
    out.append(header.freeze());
    out.append(payload);
    Ok(())
}

/// Packs multiple messages into one contiguous signed record body and appends the wire frame.
fn encode_batch_frame<V: Variant>(
    chain: &mut ChainSigner<V>,
    namespace: &[u8],
    batch: &[IoBufs],
    body_len: usize,
    out: &mut IoBufs,
) -> Result<(), Error> {
    let sig_len = ChainedSignature::<V>::SIZE;
    let frame_len = (sig_len + body_len) as u32;
    let body_start = UInt(frame_len).encode_size() + sig_len;
    let mut frame = IoBufMut::with_capacity(body_start + body_len);
    frame.put_bytes(0, body_start);
    for bufs in batch {
        UInt(bufs.len() as u32).write(&mut frame);
        bufs.for_each_chunk(|chunk| frame.put_slice(chunk));
    }
    debug_assert_eq!(frame.len(), body_start + body_len);

    let sig = chain.sign_deferred(namespace, &frame.as_ref()[body_start..])?;
    let mut hdr: &mut [u8] = &mut frame.as_mut()[..body_start];
    UInt(frame_len).write(&mut hdr);
    sig.write(&mut hdr);
    debug_assert!(hdr.is_empty());

    out.append(frame.freeze());
    Ok(())
}

/// Validates that a verified record body holds one or more complete `varint(len) || msg` entries
/// with every message within `max_message_size`.
fn validate_record_body(bytes: &[u8], max_message_size: u32) -> Result<(), Error> {
    if bytes.is_empty() {
        return Err(Error::MalformedRecord);
    }
    let mut cursor = Copying(bytes);
    while cursor.has_remaining() {
        let len: u32 = UInt::read(&mut cursor)
            .map_err(|_| Error::MalformedRecord)?
            .into();
        if len > max_message_size {
            return Err(Error::RecvTooLarge(len as usize));
        }
        let len = len as usize;
        if cursor.remaining() < len {
            return Err(Error::MalformedRecord);
        }
        cursor.advance(len);
    }
    Ok(())
}

/// Pops the next message from a record body already validated by [`validate_record_body`].
fn pop_pending_message(pending: &mut IoBuf) -> IoBuf {
    let mut cursor = Copying(pending.as_ref());
    let start = cursor.remaining();
    let msg_len: u32 = UInt::read(&mut cursor)
        .expect("validated record body must decode varint")
        .into();
    let prefix_len = start - cursor.remaining();
    pending.advance(prefix_len);
    pending.split_to(msg_len as usize)
}

/// Sending half of an authenticated WOTS+C stream.
pub struct Sender<O: Sink, V: Variant = WotsCBlake3W256Balanced> {
    sink: O,
    chain: Option<ChainSigner<V>>,
    namespace: Vec<u8>,
    max_message_size: u32,
    max_pack_body: usize,
}

impl<O: Sink, V: Variant> Sender<O, V> {
    fn new(
        sink: O,
        chain: ChainSigner<V>,
        namespace: Vec<u8>,
        max_message_size: u32,
        peer_max_message_size: u32,
    ) -> Self {
        let pack_limit = if max_message_size < peer_max_message_size {
            max_message_size
        } else {
            peer_max_message_size
        };
        Self {
            sink,
            chain: Some(chain),
            namespace,
            max_message_size,
            max_pack_body: max_body_size(pack_limit),
        }
    }
}

impl<O: Sink, V: Variant> StreamSender for Sender<O, V> {
    type Error = Error;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }
        let bufs = message.into();
        validate_frame_len(bufs.len(), self.max_message_size)?;
        let Some(mut chain) = self.chain.take() else {
            return Err(Error::StreamClosed);
        };
        let mut out = IoBufs::default();
        encode_single_frame(&mut chain, &self.namespace, bufs.coalesce(), &mut out)?;
        self.sink.send(out).await.map_err(Error::SendFailed)?;
        chain.prepare_next();
        self.chain = Some(chain);
        Ok(())
    }

    /// Sends messages in order, greedily packing consecutive messages into one signed record
    /// while they fit within the peer's single-record bound without splitting across frames.
    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        let mut iter = messages.into_iter();
        let Some(first) = iter.next() else {
            return Ok(());
        };
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }
        let mut payloads = Vec::with_capacity(iter.size_hint().0.min(64) + 1);
        for msg in std::iter::once(first).chain(iter) {
            let bufs = msg.into();
            validate_frame_len(bufs.len(), self.max_message_size)?;
            payloads.push(bufs);
        }

        let Some(mut chain) = self.chain.take() else {
            return Err(Error::StreamClosed);
        };
        let mut out = IoBufs::default();
        let mut idx = 0;
        while idx < payloads.len() {
            let mut batch_body = entry_size(payloads[idx].len() as u32);
            let mut end = idx + 1;
            while end < payloads.len() {
                let next_len = entry_size(payloads[end].len() as u32);
                if batch_body.saturating_add(next_len) > self.max_pack_body {
                    break;
                }
                batch_body += next_len;
                end += 1;
            }
            if end - idx == 1 {
                let payload = std::mem::take(&mut payloads[idx]).coalesce();
                encode_single_frame(&mut chain, &self.namespace, payload, &mut out)?;
            } else {
                encode_batch_frame(
                    &mut chain,
                    &self.namespace,
                    &payloads[idx..end],
                    batch_body,
                    &mut out,
                )?;
            }
            idx = end;
        }
        self.sink.send(out).await.map_err(Error::SendFailed)?;
        chain.prepare_next();
        self.chain = Some(chain);
        Ok(())
    }
}

/// Receiving half of an authenticated WOTS+C stream.
pub struct Receiver<I: Stream, V: Variant = WotsCBlake3W256Balanced> {
    stream: I,
    verifier: Option<ChainVerifier<V>>,
    pending: IoBuf,
    namespace: Vec<u8>,
    max_message_size: u32,
}

impl<I: Stream, V: Variant> Receiver<I, V> {
    fn new(
        stream: I,
        verifier: ChainVerifier<V>,
        namespace: Vec<u8>,
        max_message_size: u32,
    ) -> Self {
        Self {
            stream,
            verifier: Some(verifier),
            pending: IoBuf::default(),
            namespace,
            max_message_size,
        }
    }

    fn max_frame_size(&self) -> u32 {
        (ChainedSignature::<V>::SIZE + max_body_size(self.max_message_size)) as u32
    }
}

impl<I: Stream, V: Variant> StreamReceiver for Receiver<I, V> {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        let mut verifier = self.verifier.take().ok_or(Error::StreamClosed)?;
        if !self.pending.is_empty() {
            let msg = pop_pending_message(&mut self.pending);
            if self.pending.is_empty() {
                self.pending = IoBuf::default();
            }
            self.verifier = Some(verifier);
            return Ok(IoBufs::from(msg));
        }

        let sig_len = ChainedSignature::<V>::SIZE;
        let max_frame_size = self.max_frame_size();
        let frame = recv_frame(&mut self.stream, max_frame_size)
            .await
            .map_err(|err| match err {
                // Exclude the fixed signature size from the reported record body length.
                FrameError::RecvTooLarge(len) => Error::RecvTooLarge(len - sig_len),
                err => err.into(),
            })?
            .coalesce();
        if frame.len() < sig_len {
            return Err(Error::MalformedRecord);
        }

        let sig = ChainedSignature::<V>::decode(Copying(&frame.as_ref()[..sig_len]))
            .map_err(|_| Error::MalformedRecord)?;
        let mut body = frame.slice(sig_len..);
        if !verifier.verify(&self.namespace, body.as_ref(), &sig) {
            return Err(Error::AuthenticationFailed);
        }
        validate_record_body(body.as_ref(), self.max_message_size)?;

        let msg = pop_pending_message(&mut body);
        if !body.is_empty() {
            self.pending = body;
        }
        self.verifier = Some(verifier);
        Ok(IoBufs::from(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WotsCBlake3W16, WotsCBlake3W256, WotsCSha256W16};
    use commonware_cryptography::ed25519;
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128s};
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{
        IoBuf, Runner as _, Spawner as _, Supervisor as _, deterministic, mocks,
    };
    use commonware_stream::utils::codec::send_frame;
    use futures::join;
    use rand_core::Rng as _;

    const NS: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_TEST";

    fn admit(ok: bool) -> Admission<()> {
        if ok {
            Admission::from(vec![()])
        } else {
            Admission::new(vec![])
        }
    }

    #[test]
    fn all_blake3_pq_stream_end_to_end() {
        // Full hash-only PQ stack: SLH-DSA-B-128s identity + default WOTS+C<Blake3, W256Balanced> stream.
        let runner = deterministic::Runner::seeded(7);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(1_000_000)).await;
            let dialer_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let listener_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let dialer_pk = dialer_key.public_key();
            let listener_pk = listener_key.public_key();

            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let dialer: WotsCStream<_> = WotsCStream::new(dialer_key, Config::default());
            let listener: WotsCStream<_> = WotsCStream::new(listener_key, Config::default());

            let expected_d = dialer_pk.clone();
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("dialer"),
                    NS,
                    4096,
                    listener_pk.clone(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("listener"),
                    NS,
                    4096,
                    move |pk| async move { admit(pk == expected_d) },
                    l_stream,
                    l_sink,
                ),
            );

            let ((), mut d_tx, mut d_rx) = d_res.unwrap();
            let (authed_d, (), (), mut l_tx, mut l_rx) = l_res.unwrap();
            assert_eq!(authed_d, dialer_pk);

            d_tx.send(b"".as_slice()).await.unwrap();
            assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), b"");

            d_tx.send(b"hello from dialer".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from dialer"
            );

            l_tx.send(b"hello from listener".as_slice()).await.unwrap();
            assert_eq!(
                d_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from listener"
            );

            let batch: Vec<&[u8]> = vec![b"one", b"", b"two", b"three", b"four"];
            d_tx.send_many(batch.clone()).await.unwrap();
            for expected in batch {
                assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
            }

            d_tx.send_many(Vec::<&[u8]>::new()).await.unwrap();
            d_tx.send(b"after-empty-batch".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"after-empty-batch"
            );
        });
    }

    #[test]
    fn rejects_bouncer_wrong_peer_skew_and_namespace() {
        let runner = deterministic::Runner::seeded(11);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(10_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let wrong_key = ed25519::PrivateKey::random(&mut ctx);

            // 1. Bouncer rejection
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer =
                    WotsCStream::<_, WotsCBlake3W16>::new(d_key.clone(), Config::default());
                let listener =
                    WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d1"),
                        NS,
                        1024,
                        l_key.public_key(),
                        (),
                        None,
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l1"),
                        NS,
                        1024,
                        |_| async { admit(false) },
                        l_stream,
                        l_sink,
                    ),
                );
                assert!(matches!(l_res, Err(Error::PeerRejected)));
                assert!(d_res.is_err());
            }

            // 2. Wrong expected listener key
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer =
                    WotsCStream::<_, WotsCBlake3W16>::new(d_key.clone(), Config::default());
                let listener =
                    WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d2"),
                        NS,
                        1024,
                        wrong_key.public_key(),
                        (),
                        None,
                        d_stream,
                        d_sink,
                    ),
                    listener.listen(
                        ctx.child("l2"),
                        NS,
                        1024,
                        |_| async { admit(true) },
                        l_stream,
                        l_sink,
                    ),
                );
                assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
                assert!(d_res.is_err());
            }

            // 3. Mismatched namespace
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer =
                    WotsCStream::<_, WotsCSha256W16>::new(d_key.clone(), Config::default());
                let listener =
                    WotsCStream::<_, WotsCSha256W16>::new(l_key.clone(), Config::default());
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d3"),
                        b"ns-a",
                        1024,
                        l_key.public_key(),
                        (),
                        None,
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l3"),
                        b"ns-b",
                        1024,
                        |_| async { admit(true) },
                        l_stream,
                        l_sink,
                    ),
                );
                assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
                assert!(d_res.is_err());
            }

            // 4. Clock skew exceeds synchrony_bound
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let cfg = Config {
                    synchrony_bound: Duration::from_secs(5),
                };
                let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key.clone(), cfg.clone());
                let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), cfg);
                let d_ctx = ctx.child("d4");
                let l_ctx = ctx.child("l4");
                let (d_res, l_res) = join!(
                    dialer.dial(
                        d_ctx,
                        NS,
                        1024,
                        l_key.public_key(),
                        (),
                        None,
                        d_stream,
                        d_sink
                    ),
                    async {
                        // Advance the shared deterministic clock after Syn is sent.
                        l_ctx.sleep(Duration::from_secs(10)).await;
                        listener
                            .listen(l_ctx, NS, 1024, |_| async { admit(true) }, l_stream, l_sink)
                            .await
                    },
                );
                assert!(matches!(l_res, Err(Error::InvalidTimestamp)));
                assert!(d_res.is_err());
            }
        });
    }

    #[test]
    fn enforces_max_message_size_and_send_many() {
        let runner = deterministic::Runner::seeded(23);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);

            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    64,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    64,
                    |_| async { admit(true) },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();

            let oversized = vec![0xAAu8; 65];
            assert!(matches!(
                d_tx.send(oversized).await,
                Err(Error::SendTooLarge(65))
            ));

            let exact = vec![0xBBu8; 64];
            d_tx.send(exact.clone()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                exact.as_slice()
            );

            let big_batch = vec![vec![1u8; 40], vec![2u8; 40], vec![3u8; 40]];
            d_tx.send_many(big_batch.clone()).await.unwrap();
            for expected in big_batch {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }

            // Lazy iterator reporting usize::MAX items rejects oversized first item without panic.
            assert!(matches!(
                d_tx.send_many(std::iter::repeat_n([0xAAu8; 65].as_slice(), usize::MAX))
                    .await,
                Err(Error::SendTooLarge(65))
            ));

            // Multi-chunk oversized batch item fails preflight without poisoning or writing.
            let multi_chunk_oversized = IoBufs::from(vec![
                IoBuf::from(vec![0xCCu8; 40]),
                IoBuf::from(vec![0xDDu8; 40]),
            ]);
            assert!(matches!(
                d_tx.send_many([IoBufs::from(vec![0x11u8; 10]), multi_chunk_oversized])
                    .await,
                Err(Error::SendTooLarge(80))
            ));
            d_tx.send(b"still-usable".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"still-usable"
            );

            // Poisoning a sender makes subsequent non-empty sends fail with StreamClosed even if
            // oversized, while an empty batch remains a no-op.
            drop(l_rx);
            assert!(matches!(
                d_tx.send(b"after-close".as_slice()).await,
                Err(Error::SendFailed(_))
            ));
            assert!(matches!(
                d_tx.send(vec![0xFFu8; 65]).await,
                Err(Error::StreamClosed)
            ));
            assert!(matches!(
                d_tx.send_many([vec![0xFFu8; 65]]).await,
                Err(Error::StreamClosed)
            ));
            assert!(d_tx.send_many(std::iter::empty::<&[u8]>()).await.is_ok());

            // Receiver reports payload length excluding signature on RecvTooLarge and poisons.
            let (d_sink2, l_stream2) = mocks::Channel::init();
            let (l_sink2, d_stream2) = mocks::Channel::init();
            let dialer2 = WotsCStream::<_, WotsCBlake3W16>::new(
                ed25519::PrivateKey::random(&mut ctx),
                Config::default(),
            );
            let l_key2 = ed25519::PrivateKey::random(&mut ctx);
            let listener2 =
                WotsCStream::<_, WotsCBlake3W16>::new(l_key2.clone(), Config::default());
            let (d_res2, l_res2) = join!(
                dialer2.dial(
                    ctx.child("d2"),
                    NS,
                    128,
                    l_key2.public_key(),
                    (),
                    None,
                    d_stream2,
                    d_sink2,
                ),
                listener2.listen(
                    ctx.child("l2"),
                    NS,
                    64,
                    |_| async { admit(true) },
                    l_stream2,
                    l_sink2,
                ),
            );
            let ((), mut d_tx2, _) = d_res2.unwrap();
            let (_, (), (), _, mut l_rx2) = l_res2.unwrap();
            d_tx2.send(vec![0xEEu8; 65]).await.unwrap();
            assert!(matches!(l_rx2.recv().await, Err(Error::RecvTooLarge(66))));
            assert!(matches!(l_rx2.recv().await, Err(Error::StreamClosed)));

            // Short frame (< ChainedSignature::SIZE) returns MalformedRecord and poisons.
            let (mut raw_tx3, l_stream3) = mocks::Channel::init();
            let (l_sink3, d_stream3) = mocks::Channel::init();
            let (d_sink3, mut intercept_rx3) = mocks::Channel::init();
            let dialer3 = WotsCStream::<_, WotsCBlake3W16>::new(
                ed25519::PrivateKey::random(&mut ctx),
                Config::default(),
            );
            let l_key3 = ed25519::PrivateKey::random(&mut ctx);
            let listener3 =
                WotsCStream::<_, WotsCBlake3W16>::new(l_key3.clone(), Config::default());
            let fwd3 = ctx.child("fwd3").spawn(move |_| async move {
                let syn = intercept_rx3
                    .recv(Syn::<ed25519::PublicKey, WotsCBlake3W16>::SIZE)
                    .await
                    .unwrap();
                raw_tx3.send(syn).await.unwrap();
                let ack = intercept_rx3
                    .recv(ChainedSignature::<WotsCBlake3W16>::SIZE)
                    .await
                    .unwrap();
                raw_tx3.send(ack).await.unwrap();
                send_frame(&mut raw_tx3, vec![0x01u8; 8], 1024)
                    .await
                    .unwrap();
            });
            let (d_res3, l_res3) = join!(
                dialer3.dial(
                    ctx.child("d3"),
                    NS,
                    64,
                    l_key3.public_key(),
                    (),
                    None,
                    d_stream3,
                    d_sink3,
                ),
                listener3.listen(
                    ctx.child("l3"),
                    NS,
                    64,
                    |_| async { admit(true) },
                    l_stream3,
                    l_sink3,
                ),
            );
            let ((), _d_tx3, _) = d_res3.unwrap();
            let (_, (), (), _, mut l_rx3) = l_res3.unwrap();
            fwd3.await.unwrap();
            assert!(matches!(l_rx3.recv().await, Err(Error::MalformedRecord)));
            assert!(matches!(l_rx3.recv().await, Err(Error::StreamClosed)));
        });
    }

    #[test]
    fn tamper_fails_authentication_and_poisons_receiver() {
        let runner = deterministic::Runner::seeded(31);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);

            let (mut raw_tx, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let (d_sink, mut intercept_rx) = mocks::Channel::init();

            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

            let mitm = ctx.child("mitm").spawn(move |_| async move {
                let syn = intercept_rx
                    .recv(Syn::<ed25519::PublicKey, WotsCBlake3W16>::SIZE)
                    .await
                    .unwrap();
                raw_tx.send(syn).await.unwrap();
                let ack = intercept_rx
                    .recv(ChainedSignature::<WotsCBlake3W16>::SIZE)
                    .await
                    .unwrap();
                raw_tx.send(ack).await.unwrap();

                let frame = recv_frame(&mut intercept_rx, 1024).await.unwrap();
                let mut tampered = frame.coalesce().as_ref().to_vec();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                send_frame(&mut raw_tx, tampered, 1024).await.unwrap();
            });

            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    256,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    256,
                    |_| async { admit(true) },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();

            d_tx.send(b"tamper-me".as_slice()).await.unwrap();
            mitm.await.unwrap();

            assert!(matches!(
                l_rx.recv().await,
                Err(Error::AuthenticationFailed)
            ));
            assert!(matches!(l_rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    #[test]
    fn random_seed_exercises_timestamp_window() {
        let runner = deterministic::Runner::seeded(99);
        runner.start(|mut ctx| async move {
            let now = ctx.next_u64() % 1_000_000 + 100_000;
            assert!(timestamp_within_bound(
                now,
                now + 50,
                Duration::from_millis(60)
            ));
            assert!(timestamp_within_bound(
                now,
                now - 60,
                Duration::from_millis(60)
            ));
            assert!(!timestamp_within_bound(
                now,
                now + 61,
                Duration::from_millis(60)
            ));
            assert!(!timestamp_within_bound(
                now,
                now - 61,
                Duration::from_millis(60)
            ));
        });
    }

    #[test]
    fn asymmetric_max_message_size_send_many_delivers_all() {
        for (dial_limit, listen_limit) in [(128u32, 64u32), (64u32, 128u32)] {
            let runner = deterministic::Runner::seeded(103);
            runner.start(move |mut ctx| async move {
                ctx.sleep(Duration::from_secs(5_000)).await;
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();

                let d_key = ed25519::PrivateKey::random(&mut ctx);
                let l_key = ed25519::PrivateKey::random(&mut ctx);
                let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, Config::default());
                let listener =
                    WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d"),
                        NS,
                        dial_limit,
                        l_key.public_key(),
                        (),
                        None,
                        d_stream,
                        d_sink,
                    ),
                    listener.listen(
                        ctx.child("l"),
                        NS,
                        listen_limit,
                        |_| async { admit(true) },
                        l_stream,
                        l_sink,
                    ),
                );
                let ((), mut d_tx, mut d_rx) = d_res.unwrap();
                let (_pk, (), (), mut l_tx, mut l_rx) = l_res.unwrap();

                let m1 = vec![0xAAu8; 40];
                let m2 = vec![0xBBu8; 40];
                d_tx.send_many([IoBuf::from(m1.clone()), IoBuf::from(m2.clone())])
                    .await
                    .unwrap();
                assert_eq!(l_rx.recv().await.unwrap().coalesce(), m1.as_slice());
                assert_eq!(l_rx.recv().await.unwrap().coalesce(), m2.as_slice());

                l_tx.send_many([IoBuf::from(m2.clone()), IoBuf::from(m1.clone())])
                    .await
                    .unwrap();
                assert_eq!(d_rx.recv().await.unwrap().coalesce(), m2.as_slice());
                assert_eq!(d_rx.recv().await.unwrap().coalesce(), m1.as_slice());
            });
        }
    }

    #[test]
    fn cross_profile_syn_rejected_before_synack() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct CountingSink {
            inner: mocks::Sink,
            writes: Arc<AtomicUsize>,
        }

        impl Sink for CountingSink {
            async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                self.inner.send(bufs).await
            }
        }

        let runner = deterministic::Runner::seeded(137);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let listener_writes = Arc::new(AtomicUsize::new(0));
            let counted_l_sink = CountingSink {
                inner: l_sink,
                writes: listener_writes.clone(),
            };

            let dialer = WotsCStream::<_, WotsCBlake3W256Balanced>::new(d_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W256>::new(l_key.clone(), Config::default());

            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    1024,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink,
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    1024,
                    |_| async { admit(true) },
                    l_stream,
                    counted_l_sink,
                ),
            );
            assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
            assert_eq!(listener_writes.load(Ordering::SeqCst), 0);
            assert!(d_res.is_err());
        });
    }

    #[test]
    fn dropped_pending_recv_poisons_receiver() {
        use futures::FutureExt as _;
        let runner = deterministic::Runner::seeded(149);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let dialer: WotsCStream<_> = WotsCStream::new(d_key, Config::default());
            let listener: WotsCStream<_> = WotsCStream::new(l_key.clone(), Config::default());
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    256,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    256,
                    |_| async { admit(true) },
                    l_stream,
                    l_sink
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();

            // Poll recv once while no data is queued, then drop the pending future.
            assert!(l_rx.recv().now_or_never().is_none());

            // Receiver is permanently poisoned even if the peer later sends a valid frame.
            d_tx.send(b"too-late".as_slice()).await.unwrap();
            assert!(matches!(l_rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    #[test]
    fn send_many_packs_into_single_signed_frame_and_splits_at_limit() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        // Count outer wire frames written after the 2-write dialer handshake (Syn, Ack).
        struct FrameTap {
            inner: mocks::Sink,
            bytes_written: Arc<AtomicUsize>,
        }

        impl Sink for FrameTap {
            async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
                let bufs = bufs.into();
                self.bytes_written.fetch_add(bufs.len(), Ordering::SeqCst);
                self.inner.send(bufs).await
            }
        }

        let runner = deterministic::Runner::seeded(163);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let d_bytes = Arc::new(AtomicUsize::new(0));
            let d_tap = FrameTap {
                inner: d_sink,
                bytes_written: d_bytes.clone(),
            };

            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    64,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_tap
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    64,
                    |_| async { admit(true) },
                    l_stream,
                    l_sink
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();

            // max_body_size(64) = 65: four 15 B messages = 4 * (1 + 15) = 64 B -> 1 signed frame.
            let before = d_bytes.load(Ordering::SeqCst);
            let packed = vec![vec![1u8; 15], vec![2u8; 15], vec![3u8; 15], vec![4u8; 15]];
            d_tx.send_many(packed.clone()).await.unwrap();
            let sent = d_bytes.load(Ordering::SeqCst) - before;
            let sig_len = ChainedSignature::<WotsCBlake3W16>::SIZE;
            let expected_one_frame = UInt((sig_len + 64) as u32).encode_size() + sig_len + 64;
            assert_eq!(sent, expected_one_frame);
            for expected in &packed {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }

            // Five 15 B messages = 80 B > 65 B -> splits into 2 frames (4 packed + 1 single) without
            // splitting any message across frames.
            let before_split = d_bytes.load(Ordering::SeqCst);
            let split_batch = vec![
                vec![10u8; 15],
                vec![20u8; 15],
                vec![30u8; 15],
                vec![40u8; 15],
                vec![50u8; 15],
            ];
            d_tx.send_many(split_batch.clone()).await.unwrap();
            let sent_split = d_bytes.load(Ordering::SeqCst) - before_split;
            let expected_two_frames = (UInt((sig_len + 64) as u32).encode_size() + sig_len + 64)
                + (UInt((sig_len + 16) as u32).encode_size() + sig_len + 16);
            assert_eq!(sent_split, expected_two_frames);
            for expected in &split_batch {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }
        });
    }

    #[test]
    fn rejects_empty_truncated_and_malformed_record_bodies() {
        let cases: &[&[u8]] = &[
            b"",                             // empty body (0 messages)
            &[0x80],                         // incomplete varint
            &[0x05, 1, 2, 3],                // truncated single message
            &[0x02, b'o', b'k', 0x05, 1, 2], // valid first message, truncated second
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // overflowing varint
        ];
        for (idx, bad_body) in cases.iter().enumerate() {
            let runner = deterministic::Runner::seeded(170 + idx as u64);
            runner.start(move |ctx| async move {
                ctx.sleep(Duration::from_secs(5_000)).await;
                let (mut raw_tx, l_stream) = mocks::Channel::init();
                let mut signer =
                    ChainSigner::<WotsCBlake3W16>::new([0x11; SEED_LEN], [0x22; LABEL_LEN]);
                let verifier =
                    ChainVerifier::<WotsCBlake3W16>::new(signer.label(), signer.public_key());
                let mut rx = Receiver::new(l_stream, verifier, NS.to_vec(), 64);

                let sig = signer.sign(NS, bad_body).unwrap();
                let mut frame = IoBufMut::with_capacity(
                    ChainedSignature::<WotsCBlake3W16>::SIZE + bad_body.len(),
                );
                sig.write(&mut frame);
                frame.put_slice(bad_body);
                send_frame(&mut raw_tx, frame.freeze(), 1024).await.unwrap();

                assert!(matches!(rx.recv().await, Err(Error::MalformedRecord)));
                assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
            });
        }
    }

    #[test]
    fn slow_bouncer_does_not_reject_fresh_syn() {
        let runner = deterministic::Runner::seeded(191);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let cfg = Config {
                synchrony_bound: Duration::from_secs(5),
            };
            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, cfg.clone());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), cfg);
            let bouncer_ctx = ctx.child("bouncer");
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    256,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    256,
                    move |_| async move {
                        bouncer_ctx.sleep(Duration::from_secs(10)).await;
                        admit(true)
                    },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();
            d_tx.send(b"after-slow-bouncer".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"after-slow-bouncer"
            );
        });
    }

    #[test]
    fn draining_batch_with_trailing_empty_message_releases_backing_buffer() {
        let runner = deterministic::Runner::seeded(211);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    1024,
                    l_key.public_key(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    1024,
                    |_| async { admit(true) },
                    l_stream,
                    l_sink,
                ),
            );
            let ((), mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, (), (), _l_tx, mut l_rx) = l_res.unwrap();

            // Pack a non-empty payload followed by a trailing empty message in one record.
            d_tx.send_many([b"payload".as_slice(), b"".as_slice()])
                .await
                .unwrap();
            let first = l_rx.recv().await.unwrap().coalesce();
            let second = l_rx.recv().await.unwrap().coalesce();
            assert_eq!(first.as_ref(), b"payload");
            assert!(second.is_empty());
            drop(second);

            // Receiver's drained pending buffer must be reset to an unbacked default IoBuf
            // rather than keeping a zero-length slice pinned to the received record's backing.
            assert!(l_rx.pending.is_empty());
            assert!(std::mem::take(&mut l_rx.pending).try_into_mut().is_ok());
        });
    }
}

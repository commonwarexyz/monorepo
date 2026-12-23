use commonware_codec::{
    Buf as CodecBuf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
    varint::{MAX_U32_VARINT_SIZE, UInt},
};
use commonware_cryptography::{
    PublicKey as IdentityPublicKey, Signer as IdentitySigner, handshake, transcript::Transcript,
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::{
    ChainSigner, ChainVerifier, ChainedSignature, Error as WotsError, LABEL_LEN, Label, PublicKey,
    SEED_LEN, Variant, WotsCBlake3W256Balanced,
};
use commonware_runtime::{
    Buf, BufMut, Clock, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Sink, Stream,
};
use commonware_stream::{
    Admission, Receiver as StreamReceiver, Sender as StreamSender, Upgrader,
    utils::codec::{Error as FrameError, recv_frame},
};
use commonware_utils::{
    time::{DurationExt as _, SystemTimeExt as _},
    union,
};
use rand_core::CryptoRng;
use std::{io::Cursor, marker::PhantomData, time::Duration};
use thiserror::Error;
use zeroize::Zeroizing;

/// Separates this handshake from other protocols using the same identity.
const PROTOCOL: &[u8] = b"_COMMONWARE_STREAM_WOTS_C";

/// Transcript fork signed by the dialer.
const SYN_LABEL: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SYN";

/// Transcript fork signed by the listener.
const SYN_ACK_LABEL: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SYNACK";

/// Signing namespace for the dialer's proof under its first one-time key.
const HANDSHAKE_ACK_NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_ACK";

/// Transcript fork that derives the session identifier.
const SESSION_ID_DOMAIN: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SESSION";

/// Prefix for records from the dialer to the listener.
const DIR_D2L_PREFIX: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_D2L";

/// Prefix for records from the listener to the dialer.
const DIR_L2D_PREFIX: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_L2D";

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

/// Bounds the encoded body of any record by one maximum-size message with its length prefix.
fn max_body_size(max_message_size: u32) -> usize {
    entry_size(max_message_size)
}

/// Encodes the chain parameters in little-endian order.
const fn chain_parameters<V: Variant>() -> [u8; 8] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::W <= u16::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    let w = (V::W as u16).to_le_bytes();
    let s = V::TARGET_SUM.to_le_bytes();
    [V::N as u8, w[0], w[1], V::L as u8, s[0], s[1], s[2], s[3]]
}

/// Configuration for a [`WotsC`] upgrader.
#[derive(Clone, Debug)]
pub struct Config {
    /// Largest absolute difference between an offer's timestamp and the local receive time.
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

/// A peer's receive limit and the starting key for its outgoing records.
struct Offer<V: Variant> {
    timestamp_ms: u64,
    max_message_size: u32,
    label: Label,
    initial_pk: PublicKey<V>,
}

impl<V: Variant> Offer<V> {
    fn fresh(
        context: &mut (impl Clock + CryptoRng),
        max_message_size: u32,
    ) -> (Self, ChainSigner<V>) {
        // Draw a new label and seed for every connection attempt.
        let mut label = [0u8; LABEL_LEN];
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        context.fill_bytes(&mut label);
        context.fill_bytes(&mut *seed);
        let chain = ChainSigner::new(*seed, label);

        // Exclude key preparation time from the age of the offer.
        let offer = Self {
            timestamp_ms: context.current().epoch_millis(),
            max_message_size,
            label,
            initial_pk: chain.public_key(),
        };
        (offer, chain)
    }

    /// The handshake commits the timestamp separately. The remaining bytes form one packet.
    fn payload(&self) -> impl Buf + '_ {
        Cursor::new(self.max_message_size.to_be_bytes())
            .chain(self.label.as_slice())
            .chain(self.initial_pk.as_ref())
    }

    fn syn_transcript<P: IdentityPublicKey>(
        &self,
        namespace: &[u8],
        dialer: &P,
        listener: &P,
    ) -> Transcript<Blake3> {
        // Equal-width profiles can still have different target sums.
        let params = const { chain_parameters::<V>() };
        let mut transcript = handshake::start_transcript(namespace, PROTOCOL, params.as_slice());
        handshake::commit_syn(
            &mut transcript,
            self.timestamp_ms,
            dialer,
            listener,
            self.payload(),
        );
        transcript
    }
}

impl<V: Variant> Write for Offer<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.timestamp_ms.write(buf);
        buf.put(self.payload());
    }
}

impl<V: Variant> Read for Offer<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            timestamp_ms: u64::read(buf)?,
            max_message_size: u32::read(buf)?,
            label: Label::read(buf)?,
            initial_pk: PublicKey::read(buf)?,
        })
    }
}

impl<V: Variant> FixedSize for Offer<V> {
    const SIZE: usize = u64::SIZE + u32::SIZE + LABEL_LEN + PublicKey::<V>::SIZE;
}

/// The dialer supplies its identity for admission before the listener verifies the offer.
struct Syn<P: IdentityPublicKey, V: Variant> {
    pk: P,
    offer: Offer<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for Syn<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.pk.write(buf);
        self.offer.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for Syn<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            pk: P::read(buf)?,
            offer: Offer::read(buf)?,
            signature: P::Signature::read(buf)?,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for Syn<P, V> {
    const SIZE: usize = P::SIZE + Offer::<V>::SIZE + P::Signature::SIZE;
}

/// The dialer already knows the listener's identity.
struct SynAck<P: IdentityPublicKey, V: Variant> {
    offer: Offer<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for SynAck<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.offer.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for SynAck<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            offer: Offer::read(buf)?,
            signature: P::Signature::read(buf)?,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for SynAck<P, V> {
    const SIZE: usize = Offer::<V>::SIZE + P::Signature::SIZE;
}

fn timestamp_within_bound(now_ms: u64, peer_ms: u64, bound: Duration) -> bool {
    now_ms.abs_diff(peer_ms) <= bound.as_millis_u64()
}

fn derive_direction_namespaces(transcript: &Transcript<Blake3>) -> (Vec<u8>, Vec<u8>) {
    let session = transcript.fork(SESSION_ID_DOMAIN).summarize();
    (
        union(DIR_D2L_PREFIX, session.as_ref()),
        union(DIR_L2D_PREFIX, session.as_ref()),
    )
}

/// An [`Upgrader`] that authenticates peers with identity signatures and protects ordered records
/// with WOTS+C. Messages travel in cleartext.
#[derive(Clone)]
pub struct WotsC<S, V = WotsCBlake3W256Balanced> {
    signer: S,
    config: Config,
    _variant: PhantomData<fn() -> V>,
}

impl<S, V> WotsC<S, V> {
    /// Creates an upgrader with the given identity and configuration. Read [Sharing an identity
    /// key](crate#sharing-an-identity-key) before signing application messages with this
    /// identity.
    pub const fn new(signer: S, config: Config) -> Self {
        Self {
            signer,
            config,
            _variant: PhantomData,
        }
    }
}

impl<S, V> Upgrader for WotsC<S, V>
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
            "max_message_size must not exceed WotsC::MAX_SIZE"
        );

        // Bind both identities and the dialer's fresh chain before signing Syn.
        let dialer_pk = self.signer.public_key();
        let (offer, mut d_chain) = Offer::<V>::fresh(&mut context, max_message_size);
        let mut transcript = offer.syn_transcript(namespace, &dialer_pk, &peer);
        let syn = Syn::<S::PublicKey, V> {
            pk: dialer_pk,
            offer,
            signature: transcript.fork(SYN_LABEL).sign(&self.signer),
        };
        sink.send(IoBufs::from(syn.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // Verify the response under the listener key we dialed.
        let raw_synack = stream
            .recv(SynAck::<S::PublicKey, V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let synack = SynAck::<S::PublicKey, V>::decode(raw_synack)
            .map_err(|_| Error::InvalidHandshakeFrame)?;
        let now_ms = context.current().epoch_millis();
        if !timestamp_within_bound(
            now_ms,
            synack.offer.timestamp_ms,
            self.config.synchrony_bound,
        ) {
            return Err(Error::InvalidTimestamp);
        }

        // Verify the listener's fork while keeping the full transcript for Ack.
        handshake::commit_syn_ack(
            &mut transcript,
            synack.offer.timestamp_ms,
            synack.offer.payload(),
        );
        if !transcript
            .fork(SYN_ACK_LABEL)
            .verify(&peer, &synack.signature)
        {
            return Err(Error::InvalidHandshakeSignature);
        }

        // Ack consumes counter zero. The first dialer record uses counter one.
        let ack = d_chain.sign_deferred(HANDSHAKE_ACK_NS, transcript.summarize().as_ref())?;
        sink.send(IoBufs::from(ack.encode()))
            .await
            .map_err(Error::SendFailed)?;
        d_chain.prepare_next();

        // Bind both record directions to this exchange.
        let (d2l_ns, l2d_ns) = derive_direction_namespaces(&transcript);
        let sender = Sender::new(
            sink,
            d_chain,
            d2l_ns,
            max_message_size,
            synack.offer.max_message_size,
        );
        let receiver = Receiver::new(
            stream,
            ChainVerifier::new(synack.offer.label, synack.offer.initial_pk),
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
            "max_message_size must not exceed WotsC::MAX_SIZE"
        );

        // Read the fixed-size offer before consulting the bouncer.
        let raw_syn = stream
            .recv(Syn::<S::PublicKey, V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let syn =
            Syn::<S::PublicKey, V>::decode(raw_syn).map_err(|_| Error::InvalidHandshakeFrame)?;

        // Measure freshness at receipt even if admission takes time.
        let syn_received_ms = context.current().epoch_millis();
        if bouncer(syn.pk.clone()).await.pairs.is_empty() {
            return Err(Error::PeerRejected);
        }
        if !timestamp_within_bound(
            syn_received_ms,
            syn.offer.timestamp_ms,
            self.config.synchrony_bound,
        ) {
            return Err(Error::InvalidTimestamp);
        }

        // Verify the admitted dialer before generating a chain or sending a response.
        let mut transcript =
            syn.offer
                .syn_transcript(namespace, &syn.pk, &self.signer.public_key());
        if !transcript.fork(SYN_LABEL).verify(&syn.pk, &syn.signature) {
            return Err(Error::InvalidHandshakeSignature);
        }

        // Bind the listener's offer to the authenticated dialer and its chain.
        let (offer, l_chain) = Offer::<V>::fresh(&mut context, max_message_size);
        handshake::commit_syn_ack(&mut transcript, offer.timestamp_ms, offer.payload());
        let synack = SynAck::<S::PublicKey, V> {
            offer,
            signature: transcript.fork(SYN_ACK_LABEL).sign(&self.signer),
        };
        sink.send(IoBufs::from(synack.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // Require a fresh proof under the dialer's first chain key before accepting records.
        let raw_ack = stream
            .recv(ChainedSignature::<V>::SIZE)
            .await
            .map_err(Error::RecvFailed)?;
        let ack =
            ChainedSignature::<V>::decode(raw_ack).map_err(|_| Error::InvalidHandshakeFrame)?;
        let mut d_verifier = ChainVerifier::<V>::new(syn.offer.label, syn.offer.initial_pk);
        if !d_verifier.verify(HANDSHAKE_ACK_NS, transcript.summarize().as_ref(), &ack) {
            return Err(Error::InvalidHandshakeSignature);
        }

        // Bind both record directions to this exchange.
        let (d2l_ns, l2d_ns) = derive_direction_namespaces(&transcript);
        let sender = Sender::new(
            sink,
            l_chain,
            l2d_ns,
            max_message_size,
            syn.offer.max_message_size,
        );
        let receiver = Receiver::new(stream, d_verifier, d2l_ns, max_message_size);
        Ok((syn.pk, (), (), sender, receiver))
    }
}

/// Signs one record without copying any message buffers.
///
/// ```text
/// framing   [frame length | signature | len A | len B]
/// signed                              [len A | A | len B | B]
/// wire      [frame length | signature | len A | A | len B | B]
/// ```
fn encode_frame<V: Variant>(
    chain: &mut ChainSigner<V>,
    namespace: &[u8],
    batch: &mut [IoBufs],
    body_len: usize,
    out: &mut IoBufs,
) -> Result<(), Error> {
    // Allocate just the frame header and the entry lengths.
    let sig_len = ChainedSignature::<V>::SIZE;
    let frame_len = UInt((sig_len + body_len) as u32);
    let header_len = frame_len.encode_size() + sig_len;
    let prefix_len = body_len - batch.iter().map(IoBufs::len).sum::<usize>();
    let mut framing = IoBufMut::with_capacity(header_len + prefix_len);
    frame_len.write(&mut framing);
    framing.put_bytes(0, sig_len);
    let mut count = 0;
    for message in batch.iter() {
        UInt(message.len() as u32).write(&mut framing);
        count += 1 + message.chunk_count();
    }

    // Three slices cover a length, a P2P channel header and a contiguous payload.
    let mut inline = [&[][..]; 3];
    let mut spill;
    let parts = if count <= inline.len() {
        &mut inline[..count]
    } else {
        spill = vec![&[][..]; count];
        &mut spill[..]
    };

    // Hash the lengths and borrowed chunks in wire order.
    let mut prefixes = &framing.as_ref()[header_len..];
    let mut index = 0;
    for message in batch.iter() {
        (parts[index], prefixes) = prefixes.split_at(UInt(message.len() as u32).encode_size());
        index += 1;
        for i in 0..message.chunk_count() {
            parts[index] = message.chunk_at(i).unwrap();
            index += 1;
        }
    }
    let signature = chain.sign_deferred_parts(namespace, parts)?;
    let mut slot = &mut framing.as_mut()[frame_len.encode_size()..header_len];
    signature.write(&mut slot);

    // Keep the first length with the signature and move each payload chunk into the write.
    let mut framing = framing.freeze();
    for (i, message) in batch.iter_mut().enumerate() {
        let len = UInt(message.len() as u32).encode_size();
        out.append(framing.split_to(if i == 0 { header_len + len } else { len }));
        while message.has_remaining() {
            out.append(message.take_owned(message.chunk().len()));
        }
    }
    Ok(())
}

/// Checks that the body contains at least one complete entry and every message fits the local
/// limit.
fn validate_record_body(bytes: &[u8], max_message_size: u32) -> Result<(), Error> {
    // An empty message has a length byte. An empty body has no entries.
    if bytes.is_empty() {
        return Err(Error::MalformedRecord);
    }

    // Check every length, including the tail, before releasing any message.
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
        // Keep a packed record within both receive limits, including the entry length prefixes.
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
        // Reject oversized input while the chain is still available for another send.
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }
        let bufs = message.into();
        let len = validate_frame_len(bufs.len(), self.max_message_size)?;

        // Keep the chain out of the sender until the write succeeds. Cancellation or failure must
        // never let a later send reuse a key.
        let Some(mut chain) = self.chain.take() else {
            return Err(Error::StreamClosed);
        };
        let mut out = IoBufs::default();
        encode_frame(
            &mut chain,
            &self.namespace,
            &mut [bufs],
            entry_size(len),
            &mut out,
        )?;
        self.sink.send(out).await.map_err(Error::SendFailed)?;
        chain.prepare_next();
        self.chain = Some(chain);
        Ok(())
    }

    /// Sends whole messages in order. Each record holds as many consecutive entries as `limit` and
    /// the limits of both peers allow, with at least one message per record.
    async fn send_many<I>(&mut self, messages: I, limit: u32) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        // An empty batch is a no-op even after the sender has closed.
        let mut iter = messages.into_iter();
        let Some(first) = iter.next() else {
            return Ok(());
        };
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }

        // Check all local limits before spending any keys. An iterator can advertise an arbitrarily
        // large lower bound.
        let mut payloads = Vec::with_capacity(iter.size_hint().0.min(64) + 1);
        for msg in std::iter::once(first).chain(iter) {
            let bufs = msg.into();
            validate_frame_len(bufs.len(), self.max_message_size)?;
            payloads.push(bufs);
        }

        // Take the chain for the whole batch. Only a successful write restores it.
        let Some(mut chain) = self.chain.take() else {
            return Err(Error::StreamClosed);
        };
        let mut out = IoBufs::default();
        let max_pack_body = self.max_pack_body.min(max_body_size(limit));
        let mut idx = 0;
        while idx < payloads.len() {
            // Send the first message even if it exceeds the packing limit.
            let mut batch_body = entry_size(payloads[idx].len() as u32);
            let mut end = idx + 1;
            while end < payloads.len() {
                let next_len = entry_size(payloads[end].len() as u32);
                if batch_body.saturating_add(next_len) > max_pack_body {
                    break;
                }
                batch_body += next_len;
                end += 1;
            }

            encode_frame(
                &mut chain,
                &self.namespace,
                &mut payloads[idx..end],
                batch_body,
                &mut out,
            )?;
            idx = end;
        }

        // Refill the key cache only after the whole batch has been written.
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
        // Taking the verifier closes this half if a pending read is cancelled or fails.
        let mut verifier = self.verifier.take().ok_or(Error::StreamClosed)?;
        if !self.pending.is_empty() {
            // Pending entries came from a packed record, so each one leaves as a copy.
            let msg = IoBuf::copy_from_slice(pop_pending_message(&mut self.pending).as_ref());
            if self.pending.is_empty() {
                self.pending = IoBuf::default();
            }
            self.verifier = Some(verifier);
            return Ok(IoBufs::from(msg));
        }

        // Reject oversized records before buffering their bodies.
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

        // A malformed tail invalidates the whole record, even with a valid signature.
        let sig = ChainedSignature::<V>::decode(Copying(&frame.as_ref()[..sig_len]))
            .map_err(|_| Error::MalformedRecord)?;
        let mut body = frame.slice(sig_len..);
        if !verifier.verify(&self.namespace, body.as_ref(), &sig) {
            return Err(Error::AuthenticationFailed);
        }
        validate_record_body(body.as_ref(), self.max_message_size)?;

        // Return one message and keep only the unread entries. A message alone in its record stays a
        // view of the frame. A view into a packed record would keep the other messages alive.
        let mut msg = pop_pending_message(&mut body);
        if !body.is_empty() {
            msg = IoBuf::copy_from_slice(msg.as_ref());
            self.pending = body;
        }
        self.verifier = Some(verifier);
        Ok(IoBufs::from(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ed25519;
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128s};
    use commonware_cryptography_wots_c::{WotsCBlake3W16, WotsCBlake3W256, WotsCSha256W16};
    use commonware_math::algebra::Random;
    use commonware_runtime::{
        IoBuf, Runner as _, Spawner as _, Supervisor as _, deterministic, mocks,
    };
    use commonware_stream::{
        Entry as _, Handshake as _,
        sake::{Identity, KeyedVersion, Sake, X25519},
        utils::codec::send_frame,
    };
    use commonware_utils::NonEmptyBytes;
    use futures::{FutureExt as _, join};
    use rand_core::Rng as _;
    use std::{
        iter, mem, ptr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    /// Connection namespace shared by the test peers.
    const NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_TEST";

    fn admit(ok: bool) -> Admission<()> {
        if ok {
            Admission::from(vec![()])
        } else {
            Admission::new(vec![])
        }
    }

    /// An application can request signatures through the identity API without holding the key.
    #[derive(Clone)]
    struct ApplicationSigner(Sake<ed25519::PublicKey>);

    impl Random for ApplicationSigner {
        fn random(rng: impl CryptoRng) -> Self {
            let key = ed25519::PrivateKey::random(rng);
            let bound = Duration::from_secs(30);
            let identity = Identity::new(key.public_key()).with::<Blake3>(key, X25519);
            Self(Sake::new(identity, bound, bound))
        }
    }

    impl IdentitySigner for ApplicationSigner {
        type PublicKey = ed25519::PublicKey;
        type Signature = ed25519::Signature;

        fn public_key(&self) -> Self::PublicKey {
            self.0.name()
        }

        fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
            // Keep the handshake message and change the namespace only if the API requires it.
            let namespace = NonEmptyBytes::new(namespace).unwrap_or(NonEmptyBytes!(NS));
            let suite = self
                .0
                .keyed::<ed25519::PublicKey, _, Blake3>(X25519, KeyedVersion::V1)
                .suite(&());
            let signature = self.0.identity().sign(&suite, namespace, msg).unwrap();
            ed25519::Signature::decode(signature).unwrap()
        }
    }

    fn handshake_errors(
        dialer: impl IdentitySigner<PublicKey = ed25519::PublicKey>,
        listener: impl IdentitySigner<PublicKey = ed25519::PublicKey>,
    ) -> (Option<Error>, Option<Error>) {
        deterministic::Runner::seeded(61).start(|ctx| async move {
            // Both peers use the empty connection namespace.
            let expected = dialer.public_key();
            let dialer = WotsC::<_, WotsCBlake3W16>::new(dialer, Config::default());
            let listener = WotsC::<_, WotsCBlake3W16>::new(listener, Config::default());
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Observe the error at the peer checking each identity signature.
            let (dialed, listened) = join!(
                dialer.dial(
                    ctx.child("dialer"),
                    b"",
                    4096,
                    listener.name(),
                    (),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("listener"),
                    b"",
                    4096,
                    move |peer| async move { admit(peer == expected) },
                    l_stream,
                    l_sink
                ),
            );
            (dialed.err(), listened.err())
        })
    }

    #[test]
    fn application_signatures_cannot_authenticate_either_role() {
        // The same identity keys complete the handshake with direct signing access.
        let dialer = ed25519::PrivateKey::from_seed(1);
        let listener = ed25519::PrivateKey::from_seed(2);
        assert!(matches!(
            handshake_errors(dialer.clone(), listener.clone()),
            (None, None)
        ));

        // Restrict each role to the application API in turn.
        let (_, listened) = handshake_errors(ApplicationSigner::from_seed(1), listener);
        let (dialed, _) = handshake_errors(dialer, ApplicationSigner::from_seed(2));

        // Both peers require the empty signing namespace that the application API excludes.
        assert!(matches!(listened, Some(Error::InvalidHandshakeSignature)));
        assert!(matches!(dialed, Some(Error::InvalidHandshakeSignature)));
    }

    #[test]
    fn all_blake3_pq_stream_end_to_end() {
        // Use BLAKE3 for both the SLH-DSA-128s identity and the WOTS+C record chain.
        let runner = deterministic::Runner::seeded(7);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(1_000_000)).await;
            let dialer_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let listener_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let dialer_pk = dialer_key.public_key();
            let listener_pk = listener_key.public_key();

            // Connect the peers with a separate channel in each direction.
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // The identity keys authenticate the initial WOTS+C keys in the handshake.
            let dialer: WotsC<_> = WotsC::new(dialer_key, Config::default());
            let listener: WotsC<_> = WotsC::new(listener_key, Config::default());

            // Admit only the expected dialer and authenticate the listener by its public key.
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

            // The listener must return the identity it admitted.
            let ((), mut d_tx, mut d_rx) = d_res.unwrap();
            let (authed_d, (), (), mut l_tx, mut l_rx) = l_res.unwrap();
            assert_eq!(authed_d, dialer_pk);

            // An empty message still occupies one position in the chain.
            d_tx.send(b"".as_slice()).await.unwrap();
            assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), b"");

            // The next record must verify under the key advertised by the empty record.
            d_tx.send(b"hello from dialer".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from dialer"
            );

            // The listener can reply on its independent chain.
            l_tx.send(b"hello from listener".as_slice()).await.unwrap();
            assert_eq!(
                d_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from listener"
            );

            // Packing must preserve order and empty entries.
            let batch: Vec<&[u8]> = vec![b"one", b"", b"two", b"three", b"four"];
            d_tx.send_many(batch.clone(), u32::MAX).await.unwrap();
            for expected in batch {
                assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
            }

            // An empty batch must add no message to the stream.
            d_tx.send_many(Vec::<&[u8]>::new(), u32::MAX).await.unwrap();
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
            // Keep both identities fixed and use a third key for the wrong-peer case.
            ctx.sleep(Duration::from_secs(10_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let wrong_key = ed25519::PrivateKey::random(&mut ctx);

            // A rejected dialer cannot complete the handshake.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key.clone(), Config::default());
                let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

                // Refuse admission even though the dialer has the expected listener key.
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

                // Admission must fail on the listener and leave the dialer without a session.
                assert!(matches!(l_res, Err(Error::PeerRejected)));
                assert!(d_res.is_err());
            }

            // The dialer expects a different listener key.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key.clone(), Config::default());
                let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

                // Let the dialer sign Syn for the third key and deliver it to the real listener.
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

                // The listener rebuilds the transcript with its own key, so the signature fails.
                assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
                assert!(d_res.is_err());
            }

            // Different connection namespaces produce different transcripts.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let dialer = WotsC::<_, WotsCSha256W16>::new(d_key.clone(), Config::default());
                let listener = WotsC::<_, WotsCSha256W16>::new(l_key.clone(), Config::default());

                // Allow admission and keep both peers on the same WOTS+C profile.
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

                // Syn commits to ns-a. The listener rebuilds the transcript with ns-b.
                assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
                assert!(d_res.is_err());
            }

            // A delayed offer falls outside the listener's timestamp window.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let cfg = Config {
                    synchrony_bound: Duration::from_secs(5),
                };
                let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key.clone(), cfg.clone());
                let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), cfg);
                let d_ctx = ctx.child("d4");
                let l_ctx = ctx.child("l4");

                // Delay receipt of Syn for twice the allowed skew.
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

                // The offer is already stale when the listener reads it.
                assert!(matches!(l_res, Err(Error::InvalidTimestamp)));
                assert!(d_res.is_err());
            }
        });
    }

    #[test]
    fn enforces_max_message_size_and_send_many() {
        let runner = deterministic::Runner::seeded(23);
        runner.start(|mut ctx| async move {
            // Connect the peers with the same 64-byte message limit.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

            // Both sides must authenticate the limit before sending any records.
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

            // A local size error must leave the chain usable at the exact limit.
            let oversized = vec![0xAAu8; 65];
            assert!(matches!(
                d_tx.send(oversized).await,
                Err(Error::SendTooLarge(65))
            ));

            // The receiver still expects the first record key after the local rejection.
            let exact = vec![0xBBu8; 64];
            d_tx.send(exact.clone()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                exact.as_slice()
            );

            // A batch can span records when the individual messages fit.
            let big_batch = vec![vec![1u8; 40], vec![2u8; 40], vec![3u8; 40]];
            d_tx.send_many(big_batch.clone(), u32::MAX).await.unwrap();
            for expected in big_batch {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }

            // An oversized first item must fail before the iterator's size hint can cause a large
            // allocation.
            assert!(matches!(
                d_tx.send_many(
                    iter::repeat_n([0xAAu8; 65].as_slice(), usize::MAX),
                    u32::MAX
                )
                .await,
                Err(Error::SendTooLarge(65))
            ));

            // Reject the oversized multi-chunk item before sending anything in the batch.
            let multi_chunk_oversized = IoBufs::from(vec![
                IoBuf::from(vec![0xCCu8; 40]),
                IoBuf::from(vec![0xDDu8; 40]),
            ]);
            assert!(matches!(
                d_tx.send_many(
                    [IoBufs::from(vec![0x11u8; 10]), multi_chunk_oversized],
                    u32::MAX
                )
                .await,
                Err(Error::SendTooLarge(80))
            ));

            // If the sender wrote the first entry, it would arrive before this message.
            d_tx.send(b"still-usable".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"still-usable"
            );

            // Drop the receiver so the write fails after the sender signs the record.
            drop(l_rx);
            assert!(matches!(
                d_tx.send(b"after-close".as_slice()).await,
                Err(Error::SendFailed(_))
            ));

            // A closed sender reports StreamClosed before checking the message length.
            assert!(matches!(
                d_tx.send(vec![0xFFu8; 65]).await,
                Err(Error::StreamClosed)
            ));
            assert!(matches!(
                d_tx.send_many([vec![0xFFu8; 65]], u32::MAX).await,
                Err(Error::StreamClosed)
            ));

            // An empty batch needs no signing key, even after the sender closes.
            assert!(
                d_tx.send_many(iter::empty::<&[u8]>(), u32::MAX)
                    .await
                    .is_ok()
            );

            // Open a fresh connection to test a size error on the receiving side.
            let (d_sink2, l_stream2) = mocks::Channel::init();
            let (l_sink2, d_stream2) = mocks::Channel::init();
            let dialer2 = WotsC::<_, WotsCBlake3W16>::new(
                ed25519::PrivateKey::random(&mut ctx),
                Config::default(),
            );
            let l_key2 = ed25519::PrivateKey::random(&mut ctx);
            let listener2 = WotsC::<_, WotsCBlake3W16>::new(l_key2.clone(), Config::default());

            // The 65-byte message fits the dialer's limit of 128 bytes. The listener allows 64.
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

            // Report the body length once, then reject further reads with StreamClosed.
            //   1-byte length prefix + 65-byte payload = 66 bytes
            d_tx2.send(vec![0xEEu8; 65]).await.unwrap();
            assert!(matches!(l_rx2.recv().await, Err(Error::RecvTooLarge(66))));
            assert!(matches!(l_rx2.recv().await, Err(Error::StreamClosed)));

            // A frame shorter than its signature must close the receiver.
            let (mut raw_tx3, l_stream3) = mocks::Channel::init();
            let (l_sink3, d_stream3) = mocks::Channel::init();
            let (d_sink3, mut intercept_rx3) = mocks::Channel::init();
            let dialer3 = WotsC::<_, WotsCBlake3W16>::new(
                ed25519::PrivateKey::random(&mut ctx),
                Config::default(),
            );
            let l_key3 = ed25519::PrivateKey::random(&mut ctx);
            let listener3 = WotsC::<_, WotsCBlake3W16>::new(l_key3.clone(), Config::default());

            // Forward Syn and Ack unchanged. SynAck travels directly to the dialer.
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

                // Inject a complete frame whose eight bytes cannot hold the signature.
                send_frame(&mut raw_tx3, vec![0x01u8; 8], 1024)
                    .await
                    .unwrap();
            });

            // Establish a valid session so the short frame reaches the record decoder.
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

            // Report the malformed record once, then refuse further reads.
            assert!(matches!(l_rx3.recv().await, Err(Error::MalformedRecord)));
            assert!(matches!(l_rx3.recv().await, Err(Error::StreamClosed)));
        });
    }

    #[test]
    fn tamper_fails_authentication_and_poisons_receiver() {
        let runner = deterministic::Runner::seeded(31);
        runner.start(|mut ctx| async move {
            // Use fresh identities on either side of the intercepted connection.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);

            // Intercept only traffic from the dialer to the listener.
            let (mut raw_tx, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let (d_sink, mut intercept_rx) = mocks::Channel::init();
            let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

            // Forward the handshake unchanged so the peers agree on the initial keys.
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

                // Corrupt the last payload byte after signing.
                let frame = recv_frame(&mut intercept_rx, 1024).await.unwrap();
                let mut tampered = frame.coalesce().as_ref().to_vec();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                send_frame(&mut raw_tx, tampered, 1024).await.unwrap();
            });

            // Complete the handshake through the interceptor before sending the first record.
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

            // Wait for the interceptor to forward the altered record.
            d_tx.send(b"tamper-me".as_slice()).await.unwrap();
            mitm.await.unwrap();

            // The first receive detects tampering. The next one must observe a closed stream.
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
            // Check both directions of clock skew, including the lower boundary.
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

            // One millisecond outside either end of the window must fail.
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
        // Exercise each direction with the smaller receive limit.
        for (dial_limit, listen_limit) in [(128u32, 64u32), (64u32, 128u32)] {
            let runner = deterministic::Runner::seeded(103);
            runner.start(move |mut ctx| async move {
                // Start a fresh session for each assignment of the two limits.
                ctx.sleep(Duration::from_secs(5_000)).await;
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let d_key = ed25519::PrivateKey::random(&mut ctx);
                let l_key = ed25519::PrivateKey::random(&mut ctx);
                let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, Config::default());
                let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());

                // Each peer advertises its own receive limit in the handshake.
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

                // Each message fits both limits, but packing the pair would exceed the smaller one.
                let m1 = vec![0xAAu8; 40];
                let m2 = vec![0xBBu8; 40];

                // The two length prefixes bring the pair to 82 bytes. Only 65 fit per record.
                d_tx.send_many([IoBuf::from(m1.clone()), IoBuf::from(m2.clone())], u32::MAX)
                    .await
                    .unwrap();
                assert_eq!(l_rx.recv().await.unwrap().coalesce(), m1.as_slice());
                assert_eq!(l_rx.recv().await.unwrap().coalesce(), m2.as_slice());

                // Reverse the order to check the return path independently.
                l_tx.send_many([IoBuf::from(m2.clone()), IoBuf::from(m1.clone())], u32::MAX)
                    .await
                    .unwrap();
                assert_eq!(d_rx.recv().await.unwrap().coalesce(), m2.as_slice());
                assert_eq!(d_rx.recv().await.unwrap().coalesce(), m1.as_slice());
            });
        }
    }

    #[test]
    fn cross_profile_syn_rejected_before_synack() {
        // Count every write so even a partial response is observable after rejection.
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

        // Observe the listener output without changing how the dialer receives it.
        let runner = deterministic::Runner::seeded(137);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Retain the counter so a failed handshake cannot hide an attempted write.
            let listener_writes = Arc::new(AtomicUsize::new(0));
            let counted_l_sink = CountingSink {
                inner: l_sink,
                writes: listener_writes.clone(),
            };

            // Both profiles encode the same size offer but commit different target sums.
            let dialer = WotsC::<_, WotsCBlake3W256Balanced>::new(d_key, Config::default());
            let listener = WotsC::<_, WotsCBlake3W256>::new(l_key.clone(), Config::default());

            // Admit the dialer so the listener reaches signature verification.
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

            // The listener must reject the signature before writing SynAck.
            assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
            assert_eq!(listener_writes.load(Ordering::SeqCst), 0);
            assert!(d_res.is_err());
        });
    }

    #[test]
    fn dropped_pending_recv_poisons_receiver() {
        let runner = deterministic::Runner::seeded(149);
        runner.start(|mut ctx| async move {
            // Keep the sender alive so an empty channel leaves the receive pending.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Complete both sides of the handshake before polling the receiver.
            let dialer: WotsC<_> = WotsC::new(d_key, Config::default());
            let listener: WotsC<_> = WotsC::new(l_key.clone(), Config::default());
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

            // Poll once with no data queued. Dropping the pending read also drops its verifier.
            assert!(l_rx.recv().now_or_never().is_none());

            // A later valid frame cannot reopen the receiver.
            d_tx.send(b"too-late".as_slice()).await.unwrap();
            assert!(matches!(l_rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    struct FrameTap {
        inner: mocks::Sink,
        last: IoBufs,
    }

    impl Sink for FrameTap {
        async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
            self.last = bufs.into();
            self.inner.send(self.last.clone()).await
        }
    }

    /// Gives each read its own allocation and shares the last one with the test.
    struct RecordTap {
        inner: mocks::Stream,
        last: IoBuf,
    }

    impl Stream for RecordTap {
        async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
            let read = self.inner.recv(len).await?.coalesce();
            self.last = IoBuf::copy_from_slice(read.as_ref());
            Ok(self.last.clone().into())
        }

        fn peek(&self, max_len: usize) -> &[u8] {
            self.inner.peek(max_len)
        }
    }

    /// Connects a sender to a receiver whose records the test can observe.
    fn tapped_records() -> (
        Sender<mocks::Sink, WotsCBlake3W16>,
        Receiver<RecordTap, WotsCBlake3W16>,
    ) {
        let (sink, inner) = mocks::Channel::init();
        let tap = RecordTap {
            inner,
            last: IoBuf::default(),
        };
        let chain = ChainSigner::new([5; SEED_LEN], [6; LABEL_LEN]);
        let verifier = ChainVerifier::new(chain.label(), chain.public_key());
        (
            Sender::new(sink, chain, NS.to_vec(), 4096, 4096),
            Receiver::new(tap, verifier, NS.to_vec(), 4096),
        )
    }

    #[test]
    fn fanout_preserves_payload_chunks_on_each_stream() {
        deterministic::Runner::seeded(162).start(|_| async move {
            // P2P prepends a channel header to the shared message before routing it.
            let header = IoBuf::from(vec![1, 2, 3]);
            let payload = IoBuf::from(vec![4; 1024]);
            let message = IoBufs::from([header.clone(), payload.clone()]);

            // Match the original slices by address and length to catch copies of either chunk.
            let shares_message = |wire: &IoBufs| {
                [&header, &payload].into_iter().all(|chunk| {
                    (0..wire.chunk_count())
                        .any(|i| ptr::eq(wire.chunk_at(i).unwrap(), chunk.as_ref()))
                })
            };

            // Each connection authenticates the same buffers with its own chain.
            for peer in [1, 2] {
                let (inner, stream) = mocks::Channel::init();
                let tap = FrameTap {
                    inner,
                    last: IoBufs::default(),
                };
                let chain = ChainSigner::<WotsCBlake3W16>::new([peer; SEED_LEN], [peer; LABEL_LEN]);
                let verifier = ChainVerifier::new(chain.label(), chain.public_key());
                let mut tx = Sender::new(tap, chain, NS.to_vec(), 4096, 4096);
                let mut rx = Receiver::new(stream, verifier, NS.to_vec(), 4096);

                // The same payload can travel alone or between two other entries.
                tx.send(message.clone()).await.unwrap();
                assert!(shares_message(&tx.sink.last));

                // Packing an empty entry and a fragmented tail must preserve both slices.
                let tail = IoBufs::from([1, 2, 3, 4].map(|byte| IoBuf::from(vec![byte])));
                tx.send_many([IoBufs::default(), message.clone(), tail], u32::MAX)
                    .await
                    .unwrap();
                assert!(shares_message(&tx.sink.last));

                // Check the authenticated bytes and message boundaries at the receiver.
                let expected = message.clone().coalesce();
                assert_eq!(rx.recv().await.unwrap().coalesce(), expected);
                assert!(rx.recv().await.unwrap().is_empty());
                assert_eq!(rx.recv().await.unwrap().coalesce(), expected);
                assert_eq!(rx.recv().await.unwrap().coalesce(), &[1, 2, 3, 4][..]);
            }
        });
    }

    #[test]
    fn send_many_packs_into_single_signed_frame_and_splits_at_limit() {
        let runner = deterministic::Runner::seeded(163);
        runner.start(|mut ctx| async move {
            // Use separate channels so the listener's replies bypass the dialer's tap.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Each send_many call writes every signed frame to the sink in one batch.
            let d_tap = FrameTap {
                inner: d_sink,
                last: IoBufs::default(),
            };

            // Set a 64-byte limit on both peers to exercise the packing boundary.
            let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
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

            // With a 64-byte message limit, the body can hold 65 bytes. Four 15-byte messages and
            // their prefixes occupy 64 bytes.
            let packed = vec![vec![1u8; 15], vec![2u8; 15], vec![3u8; 15], vec![4u8; 15]];
            d_tx.send_many(packed.clone(), u32::MAX).await.unwrap();

            // All four entries share one outer length prefix and one signature.
            let sent = d_tx.sink.last.len();
            let sig_len = ChainedSignature::<WotsCBlake3W16>::SIZE;
            let expected_one_frame = UInt((sig_len + 64) as u32).encode_size() + sig_len + 64;
            assert_eq!(sent, expected_one_frame);

            // The receiver must still return one message per call.
            for expected in &packed {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }

            // A fifth entry crosses the body limit. It must travel intact in a second frame.
            let split_batch = vec![
                vec![10u8; 15],
                vec![20u8; 15],
                vec![30u8; 15],
                vec![40u8; 15],
                vec![50u8; 15],
            ];
            d_tx.send_many(split_batch.clone(), u32::MAX).await.unwrap();

            // The second batch needs two frames, each with its own length and signature.
            //   [length | signature | 4 entries] [length | signature | 1 entry]
            let sent_split = d_tx.sink.last.len();
            let expected_two_frames = (UInt((sig_len + 64) as u32).encode_size() + sig_len + 64)
                + (UInt((sig_len + 16) as u32).encode_size() + sig_len + 16);
            assert_eq!(sent_split, expected_two_frames);

            // Crossing the frame boundary must preserve message order.
            for expected in &split_batch {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }

            // A lower limit from the caller splits a batch that both peers could pack.
            d_tx.send_many(packed[..2].to_vec(), 15).await.unwrap();
            assert_eq!(
                d_tx.sink.last.len(),
                2 * (UInt((sig_len + 16) as u32).encode_size() + sig_len + 16)
            );
            for expected in &packed[..2] {
                assert_eq!(
                    l_rx.recv().await.unwrap().coalesce().as_ref(),
                    expected.as_slice()
                );
            }
        });
    }

    #[test]
    fn rejects_empty_truncated_and_malformed_record_bodies() {
        // Cover missing entries, malformed lengths, and truncation after a valid entry.
        let cases: &[&[u8]] = &[
            b"",                             // empty body (0 messages)
            &[0x80],                         // incomplete varint
            &[0x05, 1, 2, 3],                // truncated single message
            &[0x02, b'o', b'k', 0x05, 1, 2], // valid first message, truncated second
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // overflowing varint
        ];

        // Even a correctly signed record must fail if any entry is malformed.
        for (idx, bad_body) in cases.iter().enumerate() {
            let runner = deterministic::Runner::seeded(170 + idx as u64);
            runner.start(move |ctx| async move {
                // Give each malformed body a fresh receiver because the first error closes it.
                ctx.sleep(Duration::from_secs(5_000)).await;
                let (mut raw_tx, l_stream) = mocks::Channel::init();
                let mut signer =
                    ChainSigner::<WotsCBlake3W16>::new([0x11; SEED_LEN], [0x22; LABEL_LEN]);
                let verifier =
                    ChainVerifier::<WotsCBlake3W16>::new(signer.label(), signer.public_key());
                let mut rx = Receiver::new(l_stream, verifier, NS.to_vec(), 64);

                // Sign the raw bytes so the receiver reaches the record parser.
                let sig = signer.sign(NS, bad_body).unwrap();
                let mut frame = IoBufMut::with_capacity(
                    ChainedSignature::<WotsCBlake3W16>::SIZE + bad_body.len(),
                );
                sig.write(&mut frame);
                frame.put_slice(bad_body);
                send_frame(&mut raw_tx, frame.freeze(), 1024).await.unwrap();

                // Reject the entire record and prevent any prefix from being delivered later.
                assert!(matches!(rx.recv().await, Err(Error::MalformedRecord)));
                assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
            });
        }
    }

    #[test]
    fn slow_bouncer_does_not_reject_fresh_syn() {
        let runner = deterministic::Runner::seeded(191);
        runner.start(|mut ctx| async move {
            // Start the peers on the same clock so only admission introduces a delay.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Delay admission for twice the clock tolerance.
            let cfg = Config {
                synchrony_bound: Duration::from_secs(5),
            };
            let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, cfg.clone());
            let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), cfg);
            let bouncer_ctx = ctx.child("bouncer");

            // Syn arrives on time. Only the bouncer waits past the freshness window.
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

            // The listener uses the saved arrival time, so the peers can still exchange data.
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
            // Use a fresh connection to isolate the backing buffer of a single record.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Allow enough room for both messages to share one signed record.
            let dialer = WotsC::<_, WotsCBlake3W16>::new(d_key, Config::default());
            let listener = WotsC::<_, WotsCBlake3W16>::new(l_key.clone(), Config::default());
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
            d_tx.send_many([b"payload".as_slice(), b"".as_slice()], u32::MAX)
                .await
                .unwrap();

            // Drain the empty entry while retaining the first payload.
            let first = l_rx.recv().await.unwrap().coalesce();
            let second = l_rx.recv().await.unwrap().coalesce();
            assert_eq!(first.as_ref(), b"payload");
            assert!(second.is_empty());
            drop(second);

            // The drained buffer must release the record even when the last entry is empty.
            // An empty slice still holding the record could not become mutable.
            assert!(l_rx.pending.is_empty());
            assert!(mem::take(&mut l_rx.pending).try_into_mut().is_ok());
        });
    }

    /// Keeping a small message must not keep the large message packed with it.
    #[test]
    fn retained_packed_message_releases_its_record() {
        // Place the small message first, then last.
        for position in [0, 1] {
            deterministic::Runner::seeded(212).start(|_| async move {
                let (mut tx, mut rx) = tapped_records();
                let mut batch = vec![IoBuf::from(vec![2; 2048])];
                batch.insert(position, IoBuf::from(vec![1; 16]));
                tx.send_many(batch.clone(), u32::MAX).await.unwrap();

                // Drain the batch and check that a single read carried both messages.
                let mut received = Vec::new();
                for _ in &batch {
                    received.push(rx.recv().await.unwrap().coalesce());
                }
                assert_eq!(received, batch);
                let record = mem::take(&mut rx.stream.last);
                assert!(record.len() > 2048 + 16);

                // Keep only the small message.
                let small = received.swap_remove(position);
                drop(received);
                assert!(rx.pending.is_empty());

                // The record becomes mutable only when no other handle shares its allocation.
                assert!(
                    record.try_into_mut().is_ok(),
                    "the small message at position {position} must not hold the record"
                );
                assert_eq!(small, batch[position]);
            });
        }
    }

    /// Messages packed in one record arrive in order, each in an allocation of its own.
    #[test]
    fn packed_messages_do_not_share_allocations() {
        deterministic::Runner::seeded(213).start(|_| async move {
            // Mix sizes and empty entries, and end the record with an empty entry.
            let (mut tx, mut rx) = tapped_records();
            let batch = [(1, 16), (2, 0), (3, 2048), (4, 16), (5, 0)]
                .map(|(byte, len)| IoBuf::from(vec![byte; len]));
            tx.send_many(batch.clone(), u32::MAX).await.unwrap();

            // Hold every message until the end of the test.
            let mut received = Vec::new();
            for _ in &batch {
                received.push(rx.recv().await.unwrap().coalesce());
            }
            assert_eq!(received, batch);

            // No message may hold the record.
            let record = mem::take(&mut rx.stream.last);
            assert!(record.len() > batch.iter().map(IoBuf::len).sum());
            assert!(record.try_into_mut().is_ok());

            // No two messages may share a copy of the record either.
            let owned: Vec<_> = received
                .into_iter()
                .map(|message| {
                    message
                        .try_into_mut()
                        .expect("message shares its allocation")
                })
                .collect();
            assert_eq!(owned.len(), batch.len());
        });
    }

    /// A message alone in its record is a view of the received bytes.
    #[test]
    fn single_message_record_is_not_copied() {
        deterministic::Runner::seeded(214).start(|_| async move {
            let (mut tx, mut rx) = tapped_records();
            let payload = IoBuf::from(vec![7; 1024]);

            // A single send and a batch of one both produce a record with one entry.
            for batched in [false, true] {
                if batched {
                    tx.send_many([payload.clone()], u32::MAX).await.unwrap();
                } else {
                    tx.send(payload.clone()).await.unwrap();
                }
                let message = rx.recv().await.unwrap().coalesce();
                assert_eq!(message, payload);

                // The message must be the tail of the record at the same address.
                let record = rx.stream.last.as_ref();
                let tail = &record[record.len() - payload.len()..];
                assert!(ptr::eq(message.as_ref(), tail));
            }
        });
    }

    /// A canceled batch may already be on the wire. No later send can reuse its chain.
    #[test]
    fn dropped_pending_send_poisons_sender() {
        deterministic::Runner::seeded(163).start(|_| async move {
            // The sink writes the record, then waits for the peer to drain its one-byte buffer.
            let (sink, stream) = mocks::Channel::init_with_buffer_size(1);
            let chain = ChainSigner::<WotsCBlake3W16>::new([3; SEED_LEN], [4; LABEL_LEN]);
            let verifier = ChainVerifier::new(chain.label(), chain.public_key());
            let mut sender = Sender::new(sink, chain, NS.to_vec(), 256, 256);
            let mut receiver = Receiver::new(stream, verifier, NS.to_vec(), 256);

            // Drop the pending write and verify exactly what the peer could receive.
            let batch = [b"first".as_slice(), b"second".as_slice()];
            assert!(sender.send_many(batch, u32::MAX).now_or_never().is_none());
            for message in batch {
                assert_eq!(receiver.recv().await.unwrap().coalesce(), message);
            }

            // Neither entry point may submit another record.
            assert!(matches!(
                sender.send(b"again").await,
                Err(Error::StreamClosed)
            ));
            assert!(matches!(
                sender.send_many(batch, u32::MAX).await,
                Err(Error::StreamClosed)
            ));
        });
    }
}

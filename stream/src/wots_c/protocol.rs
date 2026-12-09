use crate::{
    Receiver as StreamReceiver, Sender as StreamSender, Upgrader,
    utils::codec::{Error as FrameError, recv_frame, send_frame, validate_frame_len},
};
use commonware_codec::{
    Buf as CodecBuf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError,
    FixedSize, Read, ReadExt, Write, varint::UInt,
};
use commonware_cryptography::{
    Blake3, Hasher as _, PublicKey as IdentityPublicKey, Signer as IdentitySigner, Verifier as _,
};
use commonware_cryptography_wots_c::{
    ChainSigner, ChainVerifier, ChainedSignature, Error as WotsError, LABEL_LEN, Label, PublicKey,
    SEED_LEN, Variant, WotsCBlake3W16,
};
use commonware_runtime::{
    Buf, BufMut, Clock, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Sink, Stream,
};
use commonware_utils::Widen;
use rand_core::CryptoRng;
use std::{
    collections::VecDeque,
    marker::PhantomData,
    time::{Duration, SystemTime},
};
use thiserror::Error;

const HANDSHAKE_SYN_NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SYN";
const HANDSHAKE_SYNACK_NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SYNACK";
const HANDSHAKE_ACK_NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_ACK";
const SESSION_ID_DOMAIN: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_SESSION";
const DIR_D2L_PREFIX: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_D2L";
const DIR_L2D_PREFIX: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_L2D";

const NONCE_LEN: usize = 32;
const KIND_SINGLE: u8 = 0;
const KIND_BATCH: u8 = 1;

/// Extra framing overhead for a single-message record (`ChainedSignature + kind byte`).
const fn single_overhead<V: Variant>() -> usize {
    ChainedSignature::<V>::SIZE + 1
}

/// Extra framing overhead for a coalesced batch header (`ChainedSignature + kind + count + len`).
///
/// The receiver bounds every inbound frame to `max_message_size + frame_overhead::<V>()`,
/// which accommodates both a single `max_message_size` payload and any coalesced batch whose
/// encoded body does not exceed `max_message_size + 1 + 2 * MAX_U32_VARINT_SIZE`.
const fn frame_overhead<V: Variant>() -> usize {
    ChainedSignature::<V>::SIZE + 1 + 2 * commonware_codec::varint::MAX_U32_VARINT_SIZE
}

const fn max_plaintext_size<V: Variant>() -> u32 {
    let overhead = frame_overhead::<V>();
    assert!(overhead < u32::MAX as usize);
    u32::MAX - overhead as u32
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
    #[error("unexpected listener identity")]
    UnexpectedPeer,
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

struct Syn<P: IdentityPublicKey, V: Variant> {
    dialer_pk: P,
    timestamp_ms: u64,
    nonce: [u8; NONCE_LEN],
    label: Label,
    initial_pk: PublicKey<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for Syn<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.dialer_pk.write(buf);
        self.timestamp_ms.write(buf);
        buf.put_slice(&self.nonce);
        buf.put_slice(&self.label);
        self.initial_pk.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for Syn<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let dialer_pk = P::read(buf)?;
        let timestamp_ms = u64::read(buf)?;
        let nonce = <[u8; NONCE_LEN]>::read(buf)?;
        let label = Label::read(buf)?;
        let initial_pk = PublicKey::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            dialer_pk,
            timestamp_ms,
            nonce,
            label,
            initial_pk,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for Syn<P, V> {
    const SIZE: usize =
        P::SIZE + u64::SIZE + NONCE_LEN + LABEL_LEN + PublicKey::<V>::SIZE + P::Signature::SIZE;
}

struct SynAck<P: IdentityPublicKey, V: Variant> {
    listener_pk: P,
    timestamp_ms: u64,
    nonce: [u8; NONCE_LEN],
    label: Label,
    initial_pk: PublicKey<V>,
    signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant> Write for SynAck<P, V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.listener_pk.write(buf);
        self.timestamp_ms.write(buf);
        buf.put_slice(&self.nonce);
        buf.put_slice(&self.label);
        self.initial_pk.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant> Read for SynAck<P, V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        let listener_pk = P::read(buf)?;
        let timestamp_ms = u64::read(buf)?;
        let nonce = <[u8; NONCE_LEN]>::read(buf)?;
        let label = Label::read(buf)?;
        let initial_pk = PublicKey::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            listener_pk,
            timestamp_ms,
            nonce,
            label,
            initial_pk,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant> FixedSize for SynAck<P, V> {
    const SIZE: usize =
        P::SIZE + u64::SIZE + NONCE_LEN + LABEL_LEN + PublicKey::<V>::SIZE + P::Signature::SIZE;
}

fn current_time_ms(clock: &impl Clock) -> u64 {
    clock
        .current()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn timestamp_within_bound(now_ms: u64, peer_ms: u64, bound: Duration) -> bool {
    let bound_ms = bound.as_millis().min(u128::from(u64::MAX)) as u64;
    now_ms.abs_diff(peer_ms) <= bound_ms
}

fn syn_transcript<P: IdentityPublicKey, V: Variant>(
    namespace: &[u8],
    dialer_pk: &P,
    listener_pk: &P,
    timestamp_ms: u64,
    nonce: &[u8; NONCE_LEN],
    label: &Label,
    initial_pk: &PublicKey<V>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        8 + namespace.len() + 2 * P::SIZE + 8 + NONCE_LEN + LABEL_LEN + PublicKey::<V>::SIZE,
    );
    out.extend_from_slice(&(namespace.len() as u64).to_le_bytes());
    out.extend_from_slice(namespace);
    out.extend_from_slice(&dialer_pk.encode());
    out.extend_from_slice(&listener_pk.encode());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(label);
    out.extend_from_slice(initial_pk.as_ref());
    out
}

fn synack_transcript<P: IdentityPublicKey, V: Variant>(
    syn_bytes: &[u8],
    listener_pk: &P,
    timestamp_ms: u64,
    nonce: &[u8; NONCE_LEN],
    label: &Label,
    initial_pk: &PublicKey<V>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        syn_bytes.len() + P::SIZE + 8 + NONCE_LEN + LABEL_LEN + PublicKey::<V>::SIZE,
    );
    out.extend_from_slice(syn_bytes);
    out.extend_from_slice(&listener_pk.encode());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(nonce);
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

async fn recv_exact_bytes<I: Stream>(stream: &mut I, len: usize) -> Result<Vec<u8>, Error> {
    let bufs = stream.recv(len).await.map_err(Error::RecvFailed)?;
    let mut out = vec![0u8; len];
    let mut reader = bufs;
    reader.copy_to_slice(&mut out);
    Ok(out)
}

/// [`Upgrader`] that authenticates peers with stateless identity signer `S` and upgrades the
/// connection to a hash-only WOTS+C ordered message stream (no shared secret, no encryption).
pub struct WotsCStream<S, V = WotsCBlake3W16> {
    signer: S,
    config: Config,
    _variant: PhantomData<fn() -> V>,
}

impl<S: Clone, V> Clone for WotsCStream<S, V> {
    fn clone(&self) -> Self {
        Self {
            signer: self.signer.clone(),
            config: self.config.clone(),
            _variant: PhantomData,
        }
    }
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
    S: IdentitySigner + Clone + Send + Sync + 'static,
    S::PublicKey: IdentityPublicKey<Signature = S::Signature>,
    V: Variant,
{
    const MAX_SIZE: u32 = max_plaintext_size::<V>();

    type PublicKey = S::PublicKey;
    type Error = Error;
    type Sender<I: Stream, O: Sink> = Sender<O, V>;
    type Receiver<I: Stream, O: Sink> = Receiver<I, V>;

    fn public_key(&self) -> Self::PublicKey {
        self.signer.public_key()
    }

    async fn dial<C, I, O>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::PublicKey,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "max_message_size exceeds WotsCStream::MAX_SIZE"
        );

        let dialer_pk = self.signer.public_key();
        let t_d = current_time_ms(&context);
        let mut nonce_d = [0u8; NONCE_LEN];
        let mut label_d = [0u8; LABEL_LEN];
        let mut seed_d = [0u8; SEED_LEN];
        context.fill_bytes(&mut nonce_d);
        context.fill_bytes(&mut label_d);
        context.fill_bytes(&mut seed_d);

        let mut d_chain = ChainSigner::<V>::new(seed_d, label_d);
        let k0_d = d_chain.public_key();

        // 1. Send Syn
        let syn_t = syn_transcript(namespace, &dialer_pk, &peer, t_d, &nonce_d, &label_d, &k0_d);
        let sig_d = self.signer.sign(HANDSHAKE_SYN_NS, &syn_t);
        let syn = Syn::<S::PublicKey, V> {
            dialer_pk: dialer_pk.clone(),
            timestamp_ms: t_d,
            nonce: nonce_d,
            label: label_d,
            initial_pk: k0_d,
            signature: sig_d,
        };
        sink.send(IoBufs::from(syn.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // 2. Receive and verify SynAck
        let raw_synack = recv_exact_bytes(&mut stream, SynAck::<S::PublicKey, V>::SIZE).await?;
        let synack = SynAck::<S::PublicKey, V>::decode(Copying(raw_synack.as_slice()))
            .map_err(|_| Error::InvalidHandshakeFrame)?;
        if synack.listener_pk != peer {
            return Err(Error::UnexpectedPeer);
        }
        let now_ms = current_time_ms(&context);
        if !timestamp_within_bound(now_ms, synack.timestamp_ms, self.config.synchrony_bound) {
            return Err(Error::InvalidTimestamp);
        }
        let synack_t = synack_transcript(
            &syn_t,
            &synack.listener_pk,
            synack.timestamp_ms,
            &synack.nonce,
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
        let sender = Sender::new(sink, d_chain, d2l_ns, max_message_size);
        let receiver = Receiver::new(
            stream,
            ChainVerifier::new(synack.label, synack.initial_pk),
            l2d_ns,
            max_message_size,
        );
        Ok((sender, receiver))
    }

    async fn listen<C, I, O, B, F>(
        self,
        mut context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        mut sink: O,
    ) -> Result<(Self::PublicKey, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::PublicKey) -> F + Send,
        F: std::future::Future<Output = bool> + Send,
    {
        assert!(
            max_message_size <= Self::MAX_SIZE,
            "max_message_size exceeds WotsCStream::MAX_SIZE"
        );

        let listener_pk = self.signer.public_key();

        // 1. Receive Syn and consult bouncer BEFORE verifying signature or signing SynAck
        let raw_syn = recv_exact_bytes(&mut stream, Syn::<S::PublicKey, V>::SIZE).await?;
        let syn = Syn::<S::PublicKey, V>::decode(Copying(raw_syn.as_slice()))
            .map_err(|_| Error::InvalidHandshakeFrame)?;
        if !bouncer(syn.dialer_pk.clone()).await {
            return Err(Error::PeerRejected);
        }
        let now_ms = current_time_ms(&context);
        if !timestamp_within_bound(now_ms, syn.timestamp_ms, self.config.synchrony_bound) {
            return Err(Error::InvalidTimestamp);
        }
        let syn_t = syn_transcript(
            namespace,
            &syn.dialer_pk,
            &listener_pk,
            syn.timestamp_ms,
            &syn.nonce,
            &syn.label,
            &syn.initial_pk,
        );
        if !syn
            .dialer_pk
            .verify(HANDSHAKE_SYN_NS, &syn_t, &syn.signature)
        {
            return Err(Error::InvalidHandshakeSignature);
        }

        // 2. Generate listener WOTS+C chain and send SynAck
        let t_l = current_time_ms(&context);
        let mut nonce_l = [0u8; NONCE_LEN];
        let mut label_l = [0u8; LABEL_LEN];
        let mut seed_l = [0u8; SEED_LEN];
        context.fill_bytes(&mut nonce_l);
        context.fill_bytes(&mut label_l);
        context.fill_bytes(&mut seed_l);

        let l_chain = ChainSigner::<V>::new(seed_l, label_l);
        let k0_l = l_chain.public_key();
        let synack_t = synack_transcript(&syn_t, &listener_pk, t_l, &nonce_l, &label_l, &k0_l);
        let sig_l = self.signer.sign(HANDSHAKE_SYNACK_NS, &synack_t);
        let synack = SynAck::<S::PublicKey, V> {
            listener_pk: listener_pk.clone(),
            timestamp_ms: t_l,
            nonce: nonce_l,
            label: label_l,
            initial_pk: k0_l,
            signature: sig_l,
        };
        sink.send(IoBufs::from(synack.encode()))
            .await
            .map_err(Error::SendFailed)?;

        // 3. Receive and verify dialer's WOTS+C Ack (proves dialer liveness and advances to K_1_D)
        let raw_ack = recv_exact_bytes(&mut stream, ChainedSignature::<V>::SIZE).await?;
        let ack = ChainedSignature::<V>::decode(Copying(raw_ack.as_slice()))
            .map_err(|_| Error::InvalidHandshakeFrame)?;
        let mut d_verifier = ChainVerifier::<V>::new(syn.label, syn.initial_pk);
        if !d_verifier.verify(HANDSHAKE_ACK_NS, &synack_t, &ack) {
            return Err(Error::InvalidHandshakeSignature);
        }

        let (d2l_ns, l2d_ns) = derive_direction_namespaces(&synack_t);
        let sender = Sender::new(sink, l_chain, l2d_ns, max_message_size);
        let receiver = Receiver::new(stream, d_verifier, d2l_ns, max_message_size);
        Ok((syn.dialer_pk, sender, receiver))
    }
}

/// Sending half of an authenticated WOTS+C stream.
pub struct Sender<O: Sink, V: Variant = WotsCBlake3W16> {
    sink: O,
    chain: Option<ChainSigner<V>>,
    namespace: Vec<u8>,
    max_message_size: u32,
}

impl<O: Sink, V: Variant> Sender<O, V> {
    const fn new(
        sink: O,
        chain: ChainSigner<V>,
        namespace: Vec<u8>,
        max_message_size: u32,
    ) -> Self {
        Self {
            sink,
            chain: Some(chain),
            namespace,
            max_message_size,
        }
    }

    const fn max_frame_size(&self) -> u32 {
        self.max_message_size + frame_overhead::<V>() as u32
    }

    async fn send_body(&mut self, body: IoBuf) -> Result<(), Error> {
        let mut chain = self.chain.take().ok_or(Error::StreamClosed)?;
        let sig = chain.sign_deferred(&self.namespace, body.as_ref())?;

        let mut frame = IoBufMut::with_capacity(ChainedSignature::<V>::SIZE + body.len());
        frame.put_slice(&sig.encode());
        frame.put_slice(body.as_ref());

        let max_frame_size = self.max_frame_size();
        let send_res = send_frame(&mut self.sink, frame.freeze(), max_frame_size).await;
        if let Err(err) = send_res {
            return Err(err.into());
        }

        // Hide next-key precomputation behind the completed write.
        chain.prepare_next();
        self.chain = Some(chain);
        Ok(())
    }
}

impl<O: Sink, V: Variant> StreamSender for Sender<O, V> {
    type Error = Error;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }
        let bufs = message.into();
        let len = validate_frame_len(bufs.len(), self.max_message_size)?;
        let mut body = IoBufMut::with_capacity(1 + Widen::<usize>::widen(len));
        body.put_u8(KIND_SINGLE);
        bufs.for_each_chunk(|chunk| body.put_slice(chunk));
        self.send_body(body.freeze()).await
    }

    /// Sends messages in order, coalescing multiple messages into a single WOTS+C-signed frame
    /// whenever they fit within the connection's message limit.
    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        if self.chain.is_none() {
            return Err(Error::StreamClosed);
        }
        let mut collected: Vec<IoBufs> = Vec::new();
        for msg in messages {
            let bufs = msg.into();
            validate_frame_len(bufs.len(), self.max_message_size)?;
            collected.push(bufs);
        }
        if collected.is_empty() {
            return Ok(());
        }
        if collected.len() == 1 {
            return self.send(collected.pop().unwrap()).await;
        }

        // Pack into coalesced batch frames whose total body fits inside the receiver's frame
        // allocation bound.
        let max_body = Widen::<usize>::widen(self.max_message_size)
            + 1
            + 2 * commonware_codec::varint::MAX_U32_VARINT_SIZE;

        let mut idx = 0;
        while idx < collected.len() {
            let mut end = idx;
            let mut entries_bytes = 0usize;
            while end < collected.len() {
                let mlen = collected[end].len();
                let entry_size = UInt(mlen as u32).encode_size() + mlen;
                let count = (end - idx + 1) as u32;
                let total = 1 + UInt(count).encode_size() + entries_bytes + entry_size;
                if total > max_body && end > idx {
                    break;
                }
                entries_bytes += entry_size;
                end += 1;
            }

            if end - idx == 1 {
                let single = std::mem::take(&mut collected[idx]);
                self.send(single).await?;
                idx += 1;
                continue;
            }

            let count = (end - idx) as u32;
            let mut body = IoBufMut::with_capacity(1 + UInt(count).encode_size() + entries_bytes);
            body.put_u8(KIND_BATCH);
            UInt(count).write(&mut body);
            for msg in &collected[idx..end] {
                UInt(msg.len() as u32).write(&mut body);
                msg.for_each_chunk(|chunk| body.put_slice(chunk));
            }
            self.send_body(body.freeze()).await?;
            idx = end;
        }
        Ok(())
    }
}

/// Receiving half of an authenticated WOTS+C stream.
pub struct Receiver<I: Stream, V: Variant = WotsCBlake3W16> {
    stream: I,
    verifier: Option<ChainVerifier<V>>,
    namespace: Vec<u8>,
    max_message_size: u32,
    queued: VecDeque<IoBufs>,
}

impl<I: Stream, V: Variant> Receiver<I, V> {
    const fn new(
        stream: I,
        verifier: ChainVerifier<V>,
        namespace: Vec<u8>,
        max_message_size: u32,
    ) -> Self {
        Self {
            stream,
            verifier: Some(verifier),
            namespace,
            max_message_size,
            queued: VecDeque::new(),
        }
    }

    const fn max_frame_size(&self) -> u32 {
        self.max_message_size + frame_overhead::<V>() as u32
    }
}

impl<I: Stream, V: Variant> StreamReceiver for Receiver<I, V> {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        if let Some(msg) = self.queued.pop_front() {
            return Ok(msg);
        }
        let mut verifier = self.verifier.take().ok_or(Error::StreamClosed)?;

        let max_frame_size = self.max_frame_size();
        let frame_bufs = match recv_frame(&mut self.stream, max_frame_size).await {
            Ok(b) => b,
            Err(err) => return Err(err.into()),
        };
        let frame = frame_bufs.coalesce();
        if frame.len() < single_overhead::<V>() {
            return Err(Error::MalformedRecord);
        }

        let sig_len = ChainedSignature::<V>::SIZE;
        let sig = ChainedSignature::<V>::decode(Copying(&frame.as_ref()[..sig_len]))
            .map_err(|_| Error::MalformedRecord)?;
        let body = frame.slice(sig_len..);

        if !verifier.verify(&self.namespace, body.as_ref(), &sig) {
            return Err(Error::AuthenticationFailed);
        }

        let raw_body = body.as_ref();
        match raw_body[0] {
            KIND_SINGLE => {
                let payload_len = raw_body.len() - 1;
                if payload_len > Widen::<usize>::widen(self.max_message_size) {
                    return Err(Error::RecvTooLarge(payload_len));
                }
                self.verifier = Some(verifier);
                Ok(IoBufs::from(body.slice(1..)))
            }
            KIND_BATCH => {
                let mut cursor = Copying(&raw_body[1..]);
                let count: u32 = UInt::read(&mut cursor)
                    .map_err(|_| Error::MalformedRecord)?
                    .into();
                if count == 0 {
                    return Err(Error::MalformedRecord);
                }
                let max_msg = Widen::<usize>::widen(self.max_message_size);
                let mut msgs = VecDeque::with_capacity(count as usize);
                for _ in 0..count {
                    let msg_len: u32 = UInt::read(&mut cursor)
                        .map_err(|_| Error::MalformedRecord)?
                        .into();
                    let msg_len = Widen::<usize>::widen(msg_len);
                    if msg_len > max_msg {
                        return Err(Error::RecvTooLarge(msg_len));
                    }
                    if cursor.remaining() < msg_len {
                        return Err(Error::MalformedRecord);
                    }
                    let start = raw_body.len() - cursor.remaining();
                    let end = start + msg_len;
                    cursor.advance(msg_len);
                    msgs.push_back(IoBufs::from(body.slice(start..end)));
                }
                if cursor.remaining() != 0 {
                    return Err(Error::MalformedRecord);
                }
                let first = msgs.pop_front().ok_or(Error::MalformedRecord)?;
                self.queued = msgs;
                self.verifier = Some(verifier);
                Ok(first)
            }
            _ => Err(Error::MalformedRecord),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::ed25519;
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128s};
    use commonware_cryptography_wots_c::WotsCSha256W16;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use futures::join;
    use rand_core::Rng as _;

    const NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_TEST";

    #[test]
    fn all_blake3_pq_stream_end_to_end() {
        // Full hash-only PQ stack: SLH-DSA-B-128s identity + WOTS+C<Blake3, W16> stream.
        let runner = deterministic::Runner::seeded(7);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(1_000_000)).await;
            let dialer_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let listener_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let dialer_pk = dialer_key.public_key();
            let listener_pk = listener_key.public_key();

            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            let dialer = WotsCStream::<_, WotsCBlake3W16>::new(dialer_key, Config::default());
            let listener = WotsCStream::<_, WotsCBlake3W16>::new(listener_key, Config::default());

            let expected_d = dialer_pk.clone();
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("dialer"),
                    NS,
                    4096,
                    listener_pk.clone(),
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("listener"),
                    NS,
                    4096,
                    move |pk| async move { pk == expected_d },
                    l_stream,
                    l_sink,
                ),
            );

            let (mut d_tx, mut d_rx) = d_res.unwrap();
            let (authed_d, mut l_tx, mut l_rx) = l_res.unwrap();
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
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l1"),
                        NS,
                        1024,
                        |_| async { false },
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
                        d_stream,
                        d_sink,
                    ),
                    listener.listen(
                        ctx.child("l2"),
                        NS,
                        1024,
                        |_| async { true },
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
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l3"),
                        b"ns-b",
                        1024,
                        |_| async { true },
                        l_stream,
                        l_sink,
                    ),
                );
                assert!(matches!(l_res, Err(Error::InvalidHandshakeSignature)));
                assert!(d_res.is_err());
            }
        });
    }

    #[test]
    fn enforces_max_message_size_and_coalescing_splits() {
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
                dialer.dial(ctx.child("d"), NS, 64, l_key.public_key(), d_stream, d_sink),
                listener.listen(ctx.child("l"), NS, 64, |_| async { true }, l_stream, l_sink,),
            );
            let (mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, _l_tx, mut l_rx) = l_res.unwrap();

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
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    256,
                    |_| async { true },
                    l_stream,
                    l_sink,
                ),
            );
            let (mut d_tx, _d_rx) = d_res.unwrap();
            let (_pk, _l_tx, mut l_rx) = l_res.unwrap();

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
}

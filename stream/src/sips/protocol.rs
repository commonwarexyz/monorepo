use crate::{
    Role,
    utils::codec::{Error as FrameError, recv_frame, validate_frame_len},
};
use commonware_codec::{
    Buf as _, Copying, DecodeExt as _, EncodeSize, FixedSize, ReadExt as _, Write,
    varint::{MAX_U32_VARINT_SIZE, UInt},
};
use commonware_cryptography::handshake::sake::signing::{Keys, Session};
use commonware_runtime::{
    Buf, BufMut, Error as RuntimeError, IoBuf, IoBufMut, IoBufs, Sink, Stream,
};
use commonware_utils::{Widen, union};
use thiserror::Error;

/// Prefix of the namespace of records from the dialer to the listener.
const NAMESPACE_D2L: &[u8] = b"_COMMONWARE_STREAM_SIPS_D2L";

/// Prefix of the namespace of records from the listener to the dialer.
const NAMESPACE_L2D: &[u8] = b"_COMMONWARE_STREAM_SIPS_L2D";

/// Errors that can occur when sending or receiving records.
#[derive(Error, Debug)]
pub enum Error {
    #[error("sign failed")]
    SignFailed,
    #[error("verify failed")]
    VerifyFailed,
    #[error("malformed record")]
    MalformedRecord,
    #[error("recv failed")]
    RecvFailed(RuntimeError),
    #[error("recv too large: {0} bytes")]
    RecvTooLarge(usize),
    #[error("invalid varint length prefix")]
    InvalidVarint,
    #[error("send failed")]
    SendFailed(RuntimeError),
    #[error("send too large: {0} bytes")]
    SendTooLarge(usize),
    #[error("stream closed")]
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

/// Returns the largest supported plaintext message under `K`, in bytes.
///
/// The frame length counts the signature and the message with its length prefix, so all three must
/// fit in a `u32`.
pub const fn max_size<K: Keys>() -> u32 {
    let overhead = K::Signature::SIZE + MAX_U32_VARINT_SIZE;
    assert!(overhead < u32::MAX as usize);
    u32::MAX - overhead as u32
}

/// Encoded size of one `varint(len) || message` entry inside a record body.
fn entry_size(len: u32) -> usize {
    UInt(len).encode_size() + Widen::<usize>::widen(len)
}

/// Binds the two directions of `session` to separate namespaces and returns the local halves.
pub(super) fn split<K: Keys, I: Stream, O: Sink>(
    session: Session<K>,
    role: Role,
    stream: I,
    sink: O,
    max_message_size: u32,
) -> (Sender<K, O>, Receiver<K, I>) {
    let d2l = union(NAMESPACE_D2L, session.id.as_ref());
    let l2d = union(NAMESPACE_L2D, session.id.as_ref());
    let (send, recv) = match role {
        Role::Dialer => (d2l, l2d),
        Role::Listener => (l2d, d2l),
    };
    (
        Sender {
            sink,
            signer: Some(session.signer),
            namespace: send,
            max_message_size,
        },
        Receiver {
            stream,
            verifier: Some(session.verifier),
            pending: IoBuf::default(),
            namespace: recv,
            max_message_size,
        },
    )
}

/// Signs one record without copying any message buffers and returns the advanced signer.
///
/// ```text
/// framing   [frame length | signature | len A | len B]
/// signed                              [len A | A | len B | B]
/// wire      [frame length | signature | len A | A | len B | B]
/// ```
fn encode_frame<K: Keys>(
    signer: K::Signer,
    namespace: &[u8],
    batch: &mut [IoBufs],
    body_len: usize,
    out: &mut IoBufs,
) -> Result<K::Signer, Error> {
    // Allocate just the frame header and the entry lengths.
    let sig_len = K::Signature::SIZE;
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

    // Sign the lengths and borrowed chunks in wire order.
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
    let (signer, signature) = K::sign(signer, namespace, parts).ok_or(Error::SignFailed)?;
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
    Ok(signer)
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
            return Err(Error::RecvTooLarge(Widen::<usize>::widen(len)));
        }
        let len = Widen::<usize>::widen(len);
        if cursor.remaining() < len {
            return Err(Error::MalformedRecord);
        }
        cursor.advance(len);
    }
    Ok(())
}

/// Pops the next message from a record body already validated by [validate_record_body].
fn pop_pending_message(pending: &mut IoBuf) -> IoBuf {
    let mut cursor = Copying(pending.as_ref());
    let start = cursor.remaining();
    let len: u32 = UInt::read(&mut cursor)
        .expect("validated record body must decode varint")
        .into();
    let prefix_len = start - cursor.remaining();
    pending.advance(prefix_len);
    pending.split_to(Widen::<usize>::widen(len))
}

/// Sends SIPS records to a peer.
pub struct Sender<K: Keys, O> {
    sink: O,
    signer: Option<K::Signer>,
    namespace: Vec<u8>,
    max_message_size: u32,
}

impl<K: Keys, O: Sink> crate::Sender for Sender<K, O> {
    type Error = Error;

    async fn send(&mut self, message: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        // Reject oversized input while the signer is still available for another send.
        if self.signer.is_none() {
            return Err(Error::StreamClosed);
        }
        let bufs = message.into();
        let len = validate_frame_len(bufs.len(), self.max_message_size)?;

        // Keep the signer out of the sender until the write succeeds. Cancellation or failure must
        // never let a later send reuse its position.
        let signer = self.signer.take().ok_or(Error::StreamClosed)?;
        let mut out = IoBufs::default();
        let mut signer = encode_frame::<K>(
            signer,
            &self.namespace,
            &mut [bufs],
            entry_size(len),
            &mut out,
        )?;
        self.sink.send(out).await.map_err(Error::SendFailed)?;
        K::prepare(&mut signer);
        self.signer = Some(signer);
        Ok(())
    }

    /// Sends whole messages in order. Each record holds as many consecutive entries as `limit` and
    /// the local limit allow, with at least one message per record.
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
        if self.signer.is_none() {
            return Err(Error::StreamClosed);
        }

        // Check all local limits before signing anything. An iterator can advertise an arbitrarily
        // large lower bound.
        let mut payloads = Vec::with_capacity(iter.size_hint().0.min(64) + 1);
        for message in std::iter::once(first).chain(iter) {
            let bufs = message.into();
            validate_frame_len(bufs.len(), self.max_message_size)?;
            payloads.push(bufs);
        }

        // Take the signer for the whole batch. Only a successful write restores it.
        let mut signer = self.signer.take().ok_or(Error::StreamClosed)?;
        let mut out = IoBufs::default();
        let max_body = entry_size(self.max_message_size.min(limit));
        let mut start = 0;
        while start < payloads.len() {
            // Pack whole entries up to the smaller limit.
            let mut body = entry_size(payloads[start].len() as u32);
            let mut end = start + 1;
            while end < payloads.len() {
                let next = entry_size(payloads[end].len() as u32);
                if body.saturating_add(next) > max_body {
                    break;
                }
                body += next;
                end += 1;
            }
            signer = encode_frame::<K>(
                signer,
                &self.namespace,
                &mut payloads[start..end],
                body,
                &mut out,
            )?;
            start = end;
        }

        // Prepare the next signature only after the whole batch has been written.
        self.sink.send(out).await.map_err(Error::SendFailed)?;
        K::prepare(&mut signer);
        self.signer = Some(signer);
        Ok(())
    }
}

/// Receives SIPS records from a peer.
pub struct Receiver<K: Keys, I> {
    stream: I,
    verifier: Option<K::Verifier>,

    /// Entries of the last record not yet returned.
    pending: IoBuf,
    namespace: Vec<u8>,
    max_message_size: u32,
}

impl<K: Keys, I> Receiver<K, I> {
    /// Returns the largest frame this receiver reads: a signature and one entry at the limit.
    fn max_frame_size(&self) -> u32 {
        (K::Signature::SIZE + entry_size(self.max_message_size)) as u32
    }
}

impl<K: Keys, I: Stream> crate::Receiver for Receiver<K, I> {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        // Taking the verifier closes this half if a pending read is cancelled or fails.
        let verifier = self.verifier.take().ok_or(Error::StreamClosed)?;
        if !self.pending.is_empty() {
            // Pending entries came from a packed record, so each one leaves as a copy.
            let message = IoBuf::copy_from_slice(pop_pending_message(&mut self.pending).as_ref());
            if self.pending.is_empty() {
                self.pending = IoBuf::default();
            }
            self.verifier = Some(verifier);
            return Ok(IoBufs::from(message));
        }

        // Reject oversized records before buffering their bodies.
        let sig_len = K::Signature::SIZE;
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
        let signature = K::Signature::decode(Copying(&frame.as_ref()[..sig_len]))
            .map_err(|_| Error::MalformedRecord)?;
        let mut body = frame.slice(sig_len..);
        let verifier = K::verify(verifier, &self.namespace, body.as_ref(), &signature)
            .ok_or(Error::VerifyFailed)?;
        validate_record_body(body.as_ref(), self.max_message_size)?;

        // Return one message and keep only the unread entries. A message alone in its record stays a
        // view of the frame. A view into a packed record would keep the other messages alive.
        let mut message = pop_pending_message(&mut body);
        if !body.is_empty() {
            message = IoBuf::copy_from_slice(message.as_ref());
            self.pending = body;
        }
        self.verifier = Some(verifier);
        Ok(IoBufs::from(message))
    }
}

#[cfg(test)]
mod tests {
    use super::{super::mocks::Counted, *};
    use crate::{Receiver as _, Sender as _, utils::codec::send_frame};
    use commonware_cryptography::transcript::Summary;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, deterministic, mocks};
    use commonware_utils::{TestRng, test_rng};
    use futures::FutureExt as _;
    use rstest::rstest;
    use std::{future::Future, iter, mem, ptr};

    type Signature = <Counted as Keys>::Signature;

    /// Returns the two ends of one session.
    fn sessions() -> [Session<Counted>; 2] {
        let mut rng = test_rng();
        let id = Summary::random(&mut rng);
        let [(a, a_key), (b, b_key)] = [(); 2].map(|_| Counted::generate(&mut rng));
        [(a, b_key), (b, a_key)].map(|(signer, key)| Session {
            signer,
            verifier: Counted::verifier(key),
            id,
        })
    }

    /// Connects a dialer's sender to a listener's receiver, each with its own limit.
    fn connect<I: Stream, O: Sink>(
        (sink, send_limit): (O, u32),
        (stream, recv_limit): (I, u32),
    ) -> (Sender<Counted, O>, Receiver<Counted, I>) {
        let [dialer, listener] = sessions();
        let (_, idle) = mocks::Channel::init();
        let (tx, _) = split(dialer, Role::Dialer, idle, sink, send_limit);
        let (idle, _) = mocks::Channel::init();
        let (_, rx) = split(listener, Role::Listener, stream, idle, recv_limit);
        (tx, rx)
    }

    fn channel(
        limit: u32,
    ) -> (
        Sender<Counted, mocks::Sink>,
        Receiver<Counted, mocks::Stream>,
    ) {
        let (sink, stream) = mocks::Channel::init();
        connect((sink, limit), (stream, limit))
    }

    fn run<F: Future<Output = ()>>(test: impl FnOnce() -> F) {
        deterministic::Runner::default().start(|_| test());
    }

    /// Records the bytes of the last write.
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

    fn tapped(limit: u32) -> (Sender<Counted, FrameTap>, Receiver<Counted, mocks::Stream>) {
        let (inner, stream) = mocks::Channel::init();
        let tap = FrameTap {
            inner,
            last: IoBufs::default(),
        };
        connect((tap, limit), (stream, limit))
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
    fn tapped_records() -> (Sender<Counted, mocks::Sink>, Receiver<Counted, RecordTap>) {
        let (sink, inner) = mocks::Channel::init();
        let tap = RecordTap {
            inner,
            last: IoBuf::default(),
        };
        connect((sink, 4096), (tap, 4096))
    }

    async fn assert_next(rx: &mut Receiver<Counted, impl Stream>, expected: &[u8]) {
        assert_eq!(rx.recv().await.unwrap().coalesce().as_ref(), expected);
    }

    #[test]
    fn largest_record_fills_the_frame_length() {
        let (_, rx) = channel(max_size::<Counted>());
        assert_eq!(rx.max_frame_size(), u32::MAX);
    }

    #[test]
    fn oversized_messages_leave_the_sender_usable() {
        run(|| async {
            // Reject one message, a batch before its size hint can cause a large allocation, and a
            // batch whose second message has several chunks.
            let (mut tx, mut rx) = channel(64);
            let chunks = IoBufs::from([40, 40].map(|len| IoBuf::from(vec![0xCC; len])));
            assert!(matches!(
                tx.send(vec![0xAA; 65]).await,
                Err(Error::SendTooLarge(65))
            ));
            assert!(matches!(
                tx.send_many(iter::repeat_n([0xAA; 65].as_slice(), usize::MAX), u32::MAX)
                    .await,
                Err(Error::SendTooLarge(65))
            ));
            assert!(matches!(
                tx.send_many([IoBufs::from(vec![0x11; 10]), chunks], u32::MAX)
                    .await,
                Err(Error::SendTooLarge(80))
            ));

            // Nothing from the rejected batches arrives before a message at the exact limit.
            tx.send(vec![0xBB; 64]).await.unwrap();
            assert_next(&mut rx, &[0xBB; 64]).await;
        });
    }

    #[test]
    fn a_failed_write_closes_the_sender() {
        run(|| async {
            let (mut tx, rx) = channel(64);
            drop(rx);
            assert!(matches!(
                tx.send(b"lost".as_slice()).await,
                Err(Error::SendFailed(_))
            ));

            // A closed sender reports it before checking lengths. An empty batch still succeeds.
            assert!(matches!(
                tx.send(vec![0; 65]).await,
                Err(Error::StreamClosed)
            ));
            assert!(matches!(
                tx.send_many([vec![0; 65]], u32::MAX).await,
                Err(Error::StreamClosed)
            ));
            tx.send_many(iter::empty::<&[u8]>(), u32::MAX)
                .await
                .unwrap();
        });
    }

    #[test]
    fn an_exhausted_signer_closes_the_sender() {
        run(|| async {
            let (mut tx, mut rx) = channel(64);
            tx.signer.as_mut().unwrap().next = u64::MAX - 1;
            rx.verifier.as_mut().unwrap().next = u64::MAX - 1;
            tx.send(b"last".as_slice()).await.unwrap();
            assert_next(&mut rx, b"last").await;
            assert!(matches!(
                tx.send(b"none".as_slice()).await,
                Err(Error::SignFailed)
            ));
            assert!(matches!(
                tx.send(b"none".as_slice()).await,
                Err(Error::StreamClosed)
            ));
        });
    }

    /// A canceled batch may already be on the wire. No later send can reuse its positions.
    #[test]
    fn a_dropped_send_closes_the_sender() {
        run(|| async {
            // The sink writes the record, then waits for the peer to drain its one-byte buffer.
            let (sink, stream) = mocks::Channel::init_with_buffer_size(1);
            let (mut tx, mut rx) = connect((sink, 256), (stream, 256));
            let batch = [b"first".as_slice(), b"second".as_slice()];
            assert!(tx.send_many(batch, u32::MAX).now_or_never().is_none());
            for message in batch {
                assert_next(&mut rx, message).await;
            }

            // Neither entry point may submit another record.
            assert!(matches!(tx.send(b"again").await, Err(Error::StreamClosed)));
            assert!(matches!(
                tx.send_many(batch, u32::MAX).await,
                Err(Error::StreamClosed)
            ));
        });
    }

    #[test]
    fn a_dropped_receive_closes_the_receiver() {
        run(|| async {
            let (mut tx, mut rx) = channel(256);
            assert!(rx.recv().now_or_never().is_none());

            // A later valid record cannot reopen the receiver.
            tx.send(b"too-late".as_slice()).await.unwrap();
            assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    /// Each receiver applies its own limit to the whole record.
    ///
    /// ```text
    ///   send budget 129     [1 + 40 | 1 + 40]     receive budget 65
    /// ```
    #[test]
    fn a_smaller_receive_limit_rejects_a_packed_record() {
        run(|| async {
            let (sink, stream) = mocks::Channel::init();
            let (mut tx, mut rx) = connect((sink, 128), (stream, 64));
            tx.send_many([vec![0xAA; 40], vec![0xBB; 40]], u32::MAX)
                .await
                .unwrap();
            assert!(matches!(rx.recv().await, Err(Error::RecvTooLarge(82))));
            assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    /// The caller can know a lower limit than its own stream has. Batches then fit a receiver at
    /// that limit, and a larger message travels alone.
    ///
    /// ```text
    ///   limit 64, budget 65     [1 + 40]  [1 + 40 | 1 + 23]  [2 + 128]  [1 + 10]
    /// ```
    #[test]
    fn a_lower_batch_limit_packs_for_the_receiver() {
        run(|| async {
            let batch = [40, 40, 23, 128, 10].map(|len| vec![len as u8; len]);
            let (mut tx, mut rx) = tapped(128);
            tx.send_many(batch.clone(), 64).await.unwrap();
            let expected: usize = [41, 65, 130, 11]
                .map(|body| {
                    let len = Signature::SIZE + body;
                    UInt(len as u32).encode_size() + len
                })
                .iter()
                .sum();
            assert_eq!(tx.sink.last.len(), expected);
            for message in &batch {
                assert_next(&mut rx, message).await;
            }

            // Without the message over the limit, a receiver at the limit accepts every record.
            let (sink, stream) = mocks::Channel::init();
            let (mut tx, mut rx) = connect((sink, 128), (stream, 64));
            tx.send_many(batch[..3].to_vec(), 64).await.unwrap();
            for message in &batch[..3] {
                assert_next(&mut rx, message).await;
            }
        });
    }

    /// How a party on the path changes the first two records of a direction.
    #[derive(Clone, Copy, Debug)]
    enum Attack {
        Flip,
        Drop,
        Swap,
        Replay,
    }

    #[rstest]
    fn changed_records_close_the_receiver(
        #[values(Attack::Flip, Attack::Drop, Attack::Swap, Attack::Replay)] attack: Attack,
    ) {
        run(|| async move {
            // Capture two records.
            let (mut tx, _rx) = tapped(256);
            let mut records = Vec::new();
            for message in [b"first".as_slice(), b"second"] {
                tx.send(message).await.unwrap();
                records.push(tx.sink.last.clone().coalesce().as_ref().to_vec());
            }

            // Deliver them as the attack would.
            let (first, second) = (records[0].clone(), records[1].clone());
            let (delivered, valid) = match attack {
                Attack::Flip => {
                    let mut flipped = first;
                    *flipped.last_mut().unwrap() ^= 1;
                    (vec![flipped], 0)
                }
                Attack::Drop => (vec![second], 0),
                Attack::Swap => (vec![second, first], 0),
                Attack::Replay => (vec![first.clone(), first], 1),
            };
            let (mut wire, stream) = mocks::Channel::init();
            let (idle, _) = mocks::Channel::init();
            let (_, mut rx) = connect((idle, 256), (stream, 256));
            for record in delivered {
                wire.send(record).await.unwrap();
            }

            // Only records at their own position arrive.
            if valid == 1 {
                assert_next(&mut rx, b"first").await;
            }
            assert!(matches!(rx.recv().await, Err(Error::VerifyFailed)));
            assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    /// The same keys and position do not verify in the other direction or in another session.
    #[rstest]
    #[case::direction(Role::Listener, false)]
    #[case::session(Role::Dialer, true)]
    fn records_belong_to_one_direction_of_one_session(#[case] role: Role, #[case] rename: bool) {
        run(|| async move {
            let [mut sender, receiver] = sessions();
            if rename {
                sender.id = Summary::random(TestRng::new(1));
            }
            let (sink, stream) = mocks::Channel::init();
            let (idle_sink, idle_stream) = mocks::Channel::init();
            let (mut tx, _) = split(sender, role, idle_stream, sink, 256);
            let (_, mut rx) = split(receiver, Role::Listener, stream, idle_sink, 256);
            tx.send(b"misplaced".as_slice()).await.unwrap();
            assert!(matches!(rx.recv().await, Err(Error::VerifyFailed)));
        });
    }

    /// Even a correctly signed record must fail if any entry is malformed.
    #[rstest]
    #[case::empty(b"")]
    #[case::incomplete_length(&[0x80])]
    #[case::truncated(&[0x05, 1, 2, 3])]
    #[case::truncated_second(&[0x02, b'o', b'k', 0x05, 1, 2])]
    #[case::overflowing_length(&[0xFF; 5])]
    fn malformed_bodies_close_the_receiver(#[case] body: &'static [u8]) {
        run(|| async move {
            // Sign the raw bytes so the receiver reaches the record parser.
            let (mut wire, stream) = mocks::Channel::init();
            let (idle, _) = mocks::Channel::init();
            let (mut tx, mut rx) = connect((idle, 64), (stream, 64));
            let signer = tx.signer.take().unwrap();
            let (_, signature) = Counted::sign(signer, &tx.namespace, &[body]).unwrap();
            let mut frame = IoBufMut::with_capacity(Signature::SIZE + body.len());
            signature.write(&mut frame);
            frame.put_slice(body);
            send_frame(&mut wire, frame.freeze(), 1024).await.unwrap();

            // Reject the entire record and prevent any prefix from being delivered later.
            assert!(matches!(rx.recv().await, Err(Error::MalformedRecord)));
            assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    #[test]
    fn a_frame_shorter_than_its_signature_closes_the_receiver() {
        run(|| async {
            let (mut wire, stream) = mocks::Channel::init();
            let (idle, _) = mocks::Channel::init();
            let (_, mut rx) = connect((idle, 64), (stream, 64));
            send_frame(&mut wire, vec![1; 8], 1024).await.unwrap();
            assert!(matches!(rx.recv().await, Err(Error::MalformedRecord)));
            assert!(matches!(rx.recv().await, Err(Error::StreamClosed)));
        });
    }

    /// With a 64-byte message limit, a body can hold 65 bytes. Four 15-byte messages and their
    /// lengths take 64. A fifth travels in a second record.
    #[rstest]
    #[case::one_record(4, &[64])]
    #[case::two_records(5, &[64, 16])]
    fn batches_pack_up_to_the_limit(#[case] count: u8, #[case] bodies: &'static [usize]) {
        run(|| async move {
            let (mut tx, mut rx) = tapped(64);
            let batch: Vec<_> = (0..count).map(|byte| vec![byte; 15]).collect();
            tx.send_many(batch.clone(), u32::MAX).await.unwrap();

            // Each record has one length and one signature.
            let expected: usize = bodies
                .iter()
                .map(|body| {
                    let len = Signature::SIZE + body;
                    UInt(len as u32).encode_size() + len
                })
                .sum();
            assert_eq!(tx.sink.last.len(), expected);
            for message in &batch {
                assert_next(&mut rx, message).await;
            }
        });
    }

    #[test]
    fn fanout_preserves_payload_chunks_on_each_stream() {
        run(|| async {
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
            for _ in 0..2 {
                // The same payload can travel alone or between two other entries.
                let (mut tx, mut rx) = tapped(4096);
                tx.send(message.clone()).await.unwrap();
                assert!(shares_message(&tx.sink.last));
                let tail = IoBufs::from([1, 2, 3, 4].map(|byte| IoBuf::from(vec![byte])));
                tx.send_many([IoBufs::default(), message.clone(), tail], u32::MAX)
                    .await
                    .unwrap();
                assert!(shares_message(&tx.sink.last));

                // Check the authenticated bytes and message boundaries at the receiver.
                let expected = message.clone().coalesce();
                assert_next(&mut rx, expected.as_ref()).await;
                assert_next(&mut rx, b"").await;
                assert_next(&mut rx, expected.as_ref()).await;
                assert_next(&mut rx, &[1, 2, 3, 4]).await;
            }
        });
    }

    #[test]
    fn a_drained_batch_releases_its_record() {
        run(|| async {
            // End the record with an empty entry while retaining the first payload.
            let (mut tx, mut rx) = channel(1024);
            tx.send_many([b"payload".as_slice(), b""], u32::MAX)
                .await
                .unwrap();
            let _first = rx.recv().await.unwrap();
            assert_next(&mut rx, b"").await;

            // An empty slice still holding the record could not become mutable.
            assert!(rx.pending.is_empty());
            assert!(mem::take(&mut rx.pending).try_into_mut().is_ok());
        });
    }

    /// Keeping a small message must not keep the large message packed with it.
    #[rstest]
    fn a_retained_packed_message_releases_its_record(#[values(0, 1)] position: usize) {
        run(|| async move {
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

            // The record becomes mutable only when no other handle shares its allocation.
            let small = received.swap_remove(position);
            drop(received);
            assert!(record.try_into_mut().is_ok());
            assert_eq!(small, batch[position]);
        });
    }

    /// Messages packed in one record arrive in order, each in an allocation of its own.
    #[test]
    fn packed_messages_do_not_share_allocations() {
        run(|| async {
            // Mix sizes and empty entries, and end the record with an empty entry.
            let (mut tx, mut rx) = tapped_records();
            let batch = [(1, 16), (2, 0), (3, 2048), (4, 16), (5, 0)]
                .map(|(byte, len)| IoBuf::from(vec![byte; len]));
            tx.send_many(batch.clone(), u32::MAX).await.unwrap();
            let mut received = Vec::new();
            for _ in &batch {
                received.push(rx.recv().await.unwrap().coalesce());
            }
            assert_eq!(received, batch);

            // No message may hold the record, and no two may share a copy of it.
            assert!(mem::take(&mut rx.stream.last).try_into_mut().is_ok());
            let owned: Vec<_> = received.into_iter().map(IoBuf::try_into_mut).collect();
            assert!(owned.iter().all(Result::is_ok));
        });
    }

    /// A message alone in its record is a view of the received bytes.
    #[rstest]
    fn a_single_message_record_is_not_copied(#[values(false, true)] batched: bool) {
        run(|| async move {
            let (mut tx, mut rx) = tapped_records();
            let payload = IoBuf::from(vec![7; 1024]);
            if batched {
                tx.send_many([payload.clone()], u32::MAX).await.unwrap();
            } else {
                tx.send(payload.clone()).await.unwrap();
            }
            let message = rx.recv().await.unwrap().coalesce();
            assert_eq!(message, payload);

            // The message must be the tail of the record at the same address.
            let record = rx.stream.last.as_ref();
            assert!(ptr::eq(message.as_ref(), &record[record.len() - 1024..]));
        });
    }
}

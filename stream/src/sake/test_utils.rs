//! Runs SAKE handshakes between two peers over in-memory channels.

use super::Error;
use crate::{
    Handshake, Upgrader as _,
    cups::{self, Cups},
    utils::codec::{recv_frame, send_frame},
};
use commonware_cryptography::{ChaCha20Poly1305, transcript::Transcript};
use commonware_runtime::{
    Error as RuntimeError, IoBuf, IoBufs, Runner as _, Spawner as _, Stream, Supervisor as _,
    deterministic, mocks,
};
use commonware_utils::{Array, vec::NonEmptyVec};
use std::time::Duration;

/// Namespace both peers bind.
const NAMESPACE: &[u8] = b"sake";

/// Largest record payload of an upgraded connection, in bytes.
const MAX_MESSAGE_SIZE: u32 = 1024;

/// Results of the dialer and the listener of one handshake. `S` is the suite type of the
/// listener and `N` names the peers.
pub(super) type Outcome<S, N> = (Result<Transcript, Error>, Result<(N, S, Transcript), Error>);

/// Runs one handshake in which `dialer` dials `peer` under `dialed` and `listener` accepts
/// any claimed name under `accepted`. Returns the result of each side.
pub(super) fn handshake<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
) -> Outcome<L::Suite, D::Name>
where
    D: Handshake<Error = Error>,
    D::Name: Array,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Send + 'static,
{
    run(dialer, peer, dialed, listener, accepted, |_| {}).0
}

/// Runs [handshake] through a relay. The relay passes the bytes of the first frame the dialer
/// sends to `rewrite`, which may change or resize them, and forwards every other frame unchanged:
///
/// ```text
///   dialer --- prelude, Syn, Ack ---> relay --- rewritten prelude, Syn, Ack ---> listener
///   dialer <------------------------- SynAck ----------------------------------- listener
/// ```
pub(super) fn relayed<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
    rewrite: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Outcome<L::Suite, D::Name>
where
    D: Handshake<Error = Error>,
    D::Name: Array,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Send + 'static,
{
    run(dialer, peer, dialed, listener, accepted, rewrite).0
}

/// Runs [handshake] and also returns the number of bytes the listener read from its stream.
pub(super) fn counted<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
) -> (Outcome<L::Suite, D::Name>, usize)
where
    D: Handshake<Error = Error>,
    D::Name: Array,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Send + 'static,
{
    run(dialer, peer, dialed, listener, accepted, |_| {})
}

/// Counts the bytes received from a stream.
struct Counted<S> {
    inner: S,
    read: usize,
}

impl<S: Stream> Stream for Counted<S> {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        self.read += len;
        self.inner.recv(len).await
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        self.inner.peek(max_len)
    }
}

/// Runs a handshake through the relay [relayed] describes. Returns its outcome and the number of
/// bytes the listener read from its stream.
fn run<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
    rewrite: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> (Outcome<L::Suite, D::Name>, usize)
where
    D: Handshake<Error = Error>,
    D::Name: Array,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Send + 'static,
{
    deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
        let (mut dialer_sink, mut relay_stream) = mocks::Channel::init();
        let (mut relay_sink, listener_stream) = mocks::Channel::init();
        let (mut listener_sink, mut dialer_stream) = mocks::Channel::init();
        let mut listener_stream = Counted {
            inner: listener_stream,
            read: 0,
        };

        // Forward the three frames the dialer sends, rewriting the first. The relay stops when
        // either side fails and closes its end.
        let relay = context.child("relay").spawn(move |_| async move {
            const MAX_FRAME: u32 = 1 << 16;
            let mut rewrite = Some(rewrite);
            for _ in 0..3 {
                let Ok(frame) = recv_frame(&mut relay_stream, MAX_FRAME).await else {
                    return;
                };
                let frame = match rewrite.take() {
                    Some(rewrite) => {
                        let mut bytes = frame.coalesce().as_ref().to_vec();
                        rewrite(&mut bytes);
                        IoBuf::from(bytes).into()
                    }
                    None => frame,
                };
                if send_frame(&mut relay_sink, frame, MAX_FRAME).await.is_err() {
                    return;
                }
            }
        });
        let accepted = NonEmptyVec::try_from(accepted)
            .ok()
            .map(|suites| suites.map_into(|suite| (suite, ())));
        let listening = context.child("listener").spawn(move |context| async move {
            let listened = listener
                .listen(
                    context,
                    NAMESPACE,
                    |_| async move { accepted },
                    &mut listener_stream,
                    &mut listener_sink,
                )
                .await
                .map(|(name, suite, (), transcript)| (name, suite, transcript));
            (listened, listener_stream.read)
        });
        let dialing = context.child("dialer").spawn(move |context| async move {
            dialer
                .dial(
                    context,
                    NAMESPACE,
                    peer,
                    dialed,
                    &mut dialer_stream,
                    &mut dialer_sink,
                )
                .await
        });
        let (listened, read) = listening.await.unwrap();
        let outcome = (dialing.await.unwrap(), listened);
        relay.abort();
        (outcome, read)
    })
}

/// Upgrades one connection with [Cups] over the handshake `H`. `dialer` dials `peer` under
/// `dialed`, and the listener's bouncer returns `accepted`. Both handshakes must complete.
///
/// Returns the name and the suite the listener returns and the outcome of sending one record each
/// way. The dialer sends first, and the listener sends only once the dialer's record has opened.
pub(super) fn upgrade<H>(
    dialer: Cups<H, ChaCha20Poly1305>,
    peer: H::Name,
    dialed: cups::Suite<H::Suite>,
    listener: Cups<H, ChaCha20Poly1305>,
    accepted: Vec<cups::Suite<H::Suite>>,
) -> (H::Name, cups::Suite<H::Suite>, Result<(), cups::Error>)
where
    H: Handshake,
    H::Name: 'static,
    H::Suite: Send + 'static,
{
    deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();

        // Run both sides of the handshake.
        let listening = context.child("listener").spawn(move |context| async move {
            listener
                .listen(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |_| async move { NonEmptyVec::try_from(accepted).ok() },
                    listener_stream,
                    listener_sink,
                )
                .await
        });
        let (mut dialer_sender, mut dialer_receiver) = dialer
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                peer,
                dialed,
                dialer_stream,
                dialer_sink,
            )
            .await
            .expect("the dialer must complete the handshake");
        let (name, used, mut listener_sender, mut listener_receiver) = listening
            .await
            .unwrap()
            .expect("the listener must complete the handshake");

        // Send one record each way. A record that opens must carry what was sent.
        dialer_sender.send(&b"hello"[..]).await.unwrap();
        let delivered = async {
            assert_eq!(listener_receiver.recv().await?.coalesce(), b"hello");
            listener_sender.send(&b"world"[..]).await?;
            assert_eq!(dialer_receiver.recv().await?.coalesce(), b"world");
            Ok::<_, cups::Error>(())
        }
        .await;
        (name, used, delivered)
    })
}

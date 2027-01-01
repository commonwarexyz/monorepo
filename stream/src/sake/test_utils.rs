//! Runs SAKE handshakes between two peers over in-memory channels.

use super::Error;
use crate::{
    Admission, Handshake, Secret, Upgrader as _,
    cups::{self, Cups},
    utils::codec::{recv_frame, send_frame},
};
use commonware_cryptography::ChaCha20Poly1305;
use commonware_runtime::{
    Error as RuntimeError, IoBuf, IoBufs, Runner as _, Spawner as _, Stream, Supervisor as _,
    deterministic, mocks,
};
use std::time::Duration;

/// Namespace both peers bind.
const NAMESPACE: &[u8] = b"sake";

/// Largest record payload of an upgraded connection, in bytes.
const MAX_MESSAGE_SIZE: u32 = 1024;

/// Results of the dialer and the listener of one handshake. `S` is the suite type of the
/// listener and `N` names the peers.
pub(super) type Outcome<S, N> = (Result<Secret, Error>, Result<(N, S, Secret), Error>);

/// Results of the dialer and the listener of one handshake with the own suite each reports. The
/// dialer returns its own suite. The listener returns the name and the suite of the dialer, then
/// its own suite. `D` and `L` are the suite types of the dialer and the listener.
pub(super) type Paired<D, L, N> = (Result<(D, Secret), Error>, Result<(N, L, L, Secret), Error>);

/// Drops the own suites from the results of [paired].
fn unpaired<D, L, N>((dialed, listened): Paired<D, L, N>) -> Outcome<L, N> {
    (
        dialed.map(|(_, transcript)| transcript),
        listened.map(|(name, suite, _, transcript)| (name, suite, transcript)),
    )
}

/// Runs one handshake in which `dialer` dials `peer` under `dialed` with the own suite `own`,
/// and the bouncer of `listener` accepts any claimed name under `accepted` and lists `listed`
/// as its own suites. Returns the result of each side.
pub(super) fn paired<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    own: Option<D::Suite>,
    listener: L,
    accepted: Vec<L::Suite>,
    listed: Vec<L::Suite>,
) -> Paired<D::Suite, L::Suite, D::Name>
where
    D: Handshake<Error = Error>,
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    run(
        dialer,
        peer,
        dialed,
        own,
        listener,
        admit(accepted, listed, L::pairs),
        0,
        |_| {},
    )
    .0
}

/// Runs one handshake in which `dialer` dials `peer` under `dialed` with the own suite `own`,
/// and the bouncer of `listener` admits exactly `pairs` for any claimed name. Returns the result
/// of each side and the number of bytes the listener read from its stream.
#[allow(clippy::type_complexity)]
pub(super) fn admitted<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    own: Option<D::Suite>,
    listener: L,
    pairs: Vec<(L::Suite, Option<L::Suite>)>,
) -> (Paired<D::Suite, L::Suite, D::Name>, usize)
where
    D: Handshake<Error = Error>,
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    run(dialer, peer, dialed, own, listener, pairs, 0, |_| {})
}

/// Runs [paired] with no own suite on either side and drops the own suites each side reports.
pub(super) fn handshake<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
) -> Outcome<L::Suite, D::Name>
where
    D: Handshake<Error = Error>,
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    unpaired(
        run(
            dialer,
            peer,
            dialed,
            None,
            listener,
            admit(accepted, Vec::new(), L::pairs),
            0,
            |_| {},
        )
        .0,
    )
}

/// Runs [handshake] through a relay. The dialer sends three frames. The relay passes the bytes of
/// the one at position `at` to `rewrite`, which may change or resize them, and forwards the others
/// unchanged:
///
/// ```text
///   at             0        1    2
///   dialer --- prelude ,  Syn ,  Ack ---> relay --- one rewritten ---> listener
///   dialer <------------------------- SynAck ------------------------- listener
/// ```
pub(super) fn relayed<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    listener: L,
    accepted: Vec<L::Suite>,
    at: usize,
    rewrite: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> Outcome<L::Suite, D::Name>
where
    D: Handshake<Error = Error>,
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    unpaired(
        run(
            dialer,
            peer,
            dialed,
            None,
            listener,
            admit(accepted, Vec::new(), L::pairs),
            at,
            rewrite,
        )
        .0,
    )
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
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    let (outcome, read) = run(
        dialer,
        peer,
        dialed,
        None,
        listener,
        admit(accepted, Vec::new(), L::pairs),
        0,
        |_| {},
    );
    (unpaired(outcome), read)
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

/// Runs a handshake through the relay [relayed] describes, in which the bouncer of `listener`
/// admits exactly `pairs`. Returns its outcome and the number of bytes the listener read from
/// its stream.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn run<D, L>(
    dialer: D,
    peer: D::Name,
    dialed: D::Suite,
    own: Option<D::Suite>,
    listener: L,
    pairs: Vec<(L::Suite, Option<L::Suite>)>,
    at: usize,
    rewrite: impl FnOnce(&mut Vec<u8>) + Send + 'static,
) -> (Paired<D::Suite, L::Suite, D::Name>, usize)
where
    D: Handshake<Error = Error>,
    D::Name: 'static,
    D::Suite: Send + 'static,
    L: Handshake<Name = D::Name, Error = Error>,
    L::Suite: Clone + Send + 'static,
{
    deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
        let (mut dialer_sink, mut relay_stream) = mocks::Channel::init();
        let (mut relay_sink, listener_stream) = mocks::Channel::init();
        let (mut listener_sink, mut dialer_stream) = mocks::Channel::init();
        let mut listener_stream = Counted {
            inner: listener_stream,
            read: 0,
        };

        // Forward the three frames the dialer sends, rewriting one. The relay stops when either
        // side fails and closes its end.
        let relay = context.child("relay").spawn(move |_| async move {
            const MAX_FRAME: u32 = 1 << 16;
            let mut rewrite = Some(rewrite);
            for position in 0..3 {
                let Ok(frame) = recv_frame(&mut relay_stream, MAX_FRAME).await else {
                    return;
                };
                let frame = match rewrite.take_if(|_| position == at) {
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
        let admission = Admission::new(
            pairs
                .into_iter()
                .map(|(suite, own)| ((suite, ()), own))
                .collect(),
        );
        let listening = context.child("listener").spawn(move |context| async move {
            let listened = listener
                .listen(
                    context,
                    NAMESPACE,
                    |_| async move { admission },
                    &mut listener_stream,
                    &mut listener_sink,
                )
                .await
                .map(|(name, suite, (), own, transcript)| (name, suite, own, transcript));
            (listened, listener_stream.read)
        });
        let dialing = context.child("dialer").spawn(move |context| async move {
            dialer
                .dial(
                    context,
                    NAMESPACE,
                    peer,
                    dialed,
                    own,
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
    H::Suite: Clone + Send + 'static,
{
    let (name, used, _, delivered) =
        upgrade_paired(dialer, peer, dialed, None, listener, accepted, Vec::new());
    (name, used, delivered)
}

/// Returns the pairs a listener admits when it accepts a peer under `accepted` and lists the own
/// suites `listed`: each accepted suite with each listed own suite it pairs with, and with any
/// held key if it pairs with none.
pub(super) fn admit<S: Clone>(
    accepted: Vec<S>,
    listed: Vec<S>,
    pairs: fn(&S, &S) -> bool,
) -> Vec<(S, Option<S>)> {
    let mut admitted = Vec::new();
    for suite in accepted {
        let before = admitted.len();
        for own in &listed {
            if pairs(own, &suite) {
                admitted.push((suite.clone(), Some(own.clone())));
            }
        }
        if admitted.len() == before {
            admitted.push((suite, None));
        }
    }
    admitted
}

/// Runs [upgrade] with the own suite `own` on the dialer and the own suites `listed` on the
/// listener.
///
/// Returns the name and the suite the listener returns, the own suites the dialer and the
/// listener report in that order, and the outcome of sending one record each way.
#[allow(clippy::type_complexity)]
pub(super) fn upgrade_paired<H>(
    dialer: Cups<H, ChaCha20Poly1305>,
    peer: H::Name,
    dialed: cups::Suite<H::Suite>,
    own: Option<cups::Suite<H::Suite>>,
    listener: Cups<H, ChaCha20Poly1305>,
    accepted: Vec<cups::Suite<H::Suite>>,
    listed: Vec<cups::Suite<H::Suite>>,
) -> (
    H::Name,
    cups::Suite<H::Suite>,
    [cups::Suite<H::Suite>; 2],
    Result<(), cups::Error>,
)
where
    H: Handshake,
    H::Name: 'static,
    H::Suite: Clone + Send + 'static,
{
    deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();

        // Run both sides of the handshake.
        let admission = Admission::new(admit(
            accepted,
            listed,
            <Cups<H, ChaCha20Poly1305> as crate::Upgrader>::pairs,
        ));
        let listening = context.child("listener").spawn(move |context| async move {
            listener
                .listen(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |_| async move { admission },
                    listener_stream,
                    listener_sink,
                )
                .await
        });
        let (dialer_own, mut dialer_sender, mut dialer_receiver) = dialer
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                peer,
                dialed,
                own,
                dialer_stream,
                dialer_sink,
            )
            .await
            .expect("the dialer must complete the handshake");
        let (name, used, listener_own, mut listener_sender, mut listener_receiver) = listening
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
        (name, used, [dialer_own, listener_own], delivered)
    })
}

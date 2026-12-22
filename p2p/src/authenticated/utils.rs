//! Peer fixtures and connection probes shared by lookup and discovery tests.

use crate::{
    Receiver as _, Recipients, Sender,
    authenticated::{channels, data::EncodedData, stream::test_upgrader},
};
use commonware_codec::{Encode, FixedSize, varint::UInt};
use commonware_cryptography::{Blake3, ChaCha20Poly1305, Cipher, ed25519};
use commonware_macros::select;
use commonware_runtime::{
    Clock, Error, Handle, IoBuf, IoBufs, Listener as _, ListenerOf, Metrics, Network as _,
    Sink as _, SinkOf, Spawner, Stream as _, StreamOf, Supervisor as _,
    deterministic::{Context, Host, network::Oracle as NetOracle},
    reschedule,
    telemetry::metrics::{count_running_tasks, metric_samples, metric_sum, raw::Counter},
};
use commonware_stream::{
    Receiver as StreamReceiver, SakeCups, SakeCupsSuite, Sender as StreamSender, Upgrader, cups,
    sake,
};
use commonware_utils::{channel::mpsc, sync::Mutex, union};
use std::{
    collections::HashSet,
    convert::Infallible,
    iter,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

/// Records each submitted batch and waits for permission to finish the write.
pub(super) struct GatedSender {
    started: mpsc::UnboundedSender<Vec<IoBuf>>,
    release: mpsc::UnboundedReceiver<()>,
    pub(super) completed: Counter,
}

impl GatedSender {
    pub(super) fn new() -> (
        Self,
        mpsc::UnboundedReceiver<Vec<IoBuf>>,
        mpsc::UnboundedSender<()>,
    ) {
        let (started, batches) = mpsc::unbounded_channel();
        let (resume, release) = mpsc::unbounded_channel();
        let sender = Self {
            started,
            release,
            completed: Counter::default(),
        };
        (sender, batches, resume)
    }
}

impl StreamSender for GatedSender {
    type Error = Infallible;

    async fn send(&mut self, msg: impl Into<IoBufs> + Send) -> Result<(), Self::Error> {
        self.send_many(iter::once(msg)).await
    }

    async fn send_many<I>(&mut self, messages: I) -> Result<(), Self::Error>
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<IoBuf> = messages.into_iter().map(|m| m.into().coalesce()).collect();
        let _ = self.started.send(batch);
        let _ = self.release.recv().await;
        self.completed.inc();
        Ok(())
    }
}

/// Feeds frames from a test channel into the peer actor.
pub(super) struct ChannelReceiver(pub(super) mpsc::UnboundedReceiver<IoBufs>);

impl StreamReceiver for ChannelReceiver {
    type Error = Error;

    async fn recv(&mut self) -> Result<IoBufs, Self::Error> {
        self.0.recv().await.ok_or(Error::Closed)
    }
}

type SendHalf = cups::Sender<ChaCha20Poly1305, SinkOf<Context>>;
type ReceiveHalf = cups::Receiver<ChaCha20Poly1305, StreamOf<Context>>;

/// Build a stream upgrader for a peer controlled by the test.
fn upgrader(signer: ed25519::PrivateKey) -> SakeCups<ed25519::PublicKey, ChaCha20Poly1305> {
    test_upgrader(signer, Duration::from_secs(5), Duration::from_secs(10))
}

/// Use the same handshake and framing versions on both ends of the connection.
fn suite() -> SakeCupsSuite {
    SakeCupsSuite::keyed::<ed25519::PublicKey, _, Blake3>(
        sake::X25519,
        sake::KeyedVersion::V1,
        cups::Version::V1,
    )
}

/// Match each payload to its authenticated sender and record only probes from the chosen phase.
pub(super) fn spawn_probe_reader(
    ctx: Context,
    mut receiver: channels::Receiver<ed25519::PublicKey>,
    peers: Vec<ed25519::PublicKey>,
    tag: u8,
    seen: Arc<Mutex<HashSet<usize>>>,
) {
    ctx.child("reader").spawn(move |_| async move {
        while let Ok((from, payload)) = receiver.recv().await {
            // Every message carries the sender's index after the traffic tag.
            let index = peers
                .iter()
                .position(|key| key == &from)
                .expect("unknown sender");
            let bytes = payload.as_ref();
            assert!(bytes.len() >= 2, "short peer payload");
            assert_eq!(bytes[1] as usize, index, "sender and payload disagree");

            // Traffic from before recovery cannot satisfy the mesh check.
            if bytes[0] == tag {
                seen.lock().insert(index);
            }
        }
    });
}

/// Each phase reserves a tag for authenticated probes between the selected peers.
pub(super) async fn assert_mesh<S: Sender>(
    clock: &impl Clock,
    senders: &mut [S],
    seen: &[Arc<Mutex<HashSet<usize>>>],
    (tag, recipients): (u8, Recipients<S::Name>),
    interval: Duration,
    timeout: Duration,
    case: &str,
) {
    assert_eq!(senders.len(), seen.len());
    let deadline = clock.current() + timeout;
    loop {
        // Retry every direction while connections and peer discovery recover.
        for (i, sender) in senders.iter_mut().enumerate() {
            let _ = sender.send(recipients.clone(), vec![tag, i as u8], true);
        }
        clock.sleep(interval).await;

        // A single missing direction prevents the mesh from passing.
        let missing = seen.iter().enumerate().find_map(|(to, received)| {
            let received = received.lock();
            (0..senders.len())
                .find(|&from| from != to && !received.contains(&from))
                .map(|from| (from, to))
        });
        let Some((from, to)) = missing else {
            return;
        };
        assert!(
            clock.current() < deadline,
            "{case} failed to deliver a probe from {from} to {to}"
        );
    }
}

fn connected(metrics: &str, peer: &ed25519::PublicKey) -> bool {
    let label = format!("peer=\"{peer}\"");
    metric_samples(metrics, "tracker_directory_connected")
        .any(|(labels, _)| labels.contains(&label))
}

/// Each host in the mesh reports connections to its peers and none to itself.
pub(super) fn assert_mesh_metrics(hosts: &[Host], names: &[ed25519::PublicKey]) {
    assert_eq!(hosts.len(), names.len());
    for (host, own) in hosts.iter().zip(names) {
        // Either endpoint can initiate the connection.
        let metrics = host.context().encode();
        let connections = metric_sum(&metrics, "inbound_connections_total", &[])
            + metric_sum(&metrics, "outbound_connections_total", &[]);
        assert!(connections > 0.0);

        // A shared registry would include this host as seen by the other peers.
        for name in names {
            assert_eq!(
                connected(&metrics, name),
                name != own,
                "host {own}, peer {name}"
            );
        }
    }
}

/// Accept a raw peer connection with the same suite and namespace as the test network.
pub(super) async fn listen_as(
    ctx: Context,
    listener: &mut ListenerOf<Context>,
    signer: ed25519::PrivateKey,
    max_frame: u32,
) -> (ed25519::PublicKey, SendHalf, ReceiveHalf) {
    let (_, sink, stream) = listener.accept().await.unwrap();
    let ns = union(b"test_namespace", b"_STREAM");
    let (peer, _, _, tx, rx) = upgrader(signer)
        .listen(
            ctx,
            &ns,
            max_frame,
            |_| async { vec![suite()].into() },
            stream,
            sink,
        )
        .await
        .unwrap();
    (peer, tx, rx)
}

/// Completes the cryptographic handshake. The listener still has to reserve the peer.
pub(super) async fn dial_as(
    ctx: Context,
    signer: ed25519::PrivateKey,
    target: SocketAddr,
    target_pk: ed25519::PublicKey,
    max_frame: u32,
) -> Option<(SendHalf, ReceiveHalf)> {
    let (sink, stream) = ctx.dial(target).await.ok()?;
    let ns = union(b"test_namespace", b"_STREAM");
    let (_, tx, rx) = upgrader(signer)
        .dial(
            ctx.child("upgrade"),
            &ns,
            max_frame,
            target_pk,
            suite(),
            None,
            stream,
            sink,
        )
        .await
        .ok()?;
    Some((tx, rx))
}

/// Waits for a raw authenticated stream receiver to hit EOF or error within 2 simulated seconds.
pub(super) async fn wait_closed<R: StreamReceiver>(ctx: &impl Clock, mut rx: R, label: &str) {
    select! {
        _ = async { while rx.recv().await.is_ok() {} } => {},
        _ = ctx.sleep(Duration::from_secs(2)) => {
            panic!("{label}: peer did not disconnect within 2s");
        },
    }
}

/// Keep every attacker running through the probe round and its full set of cases.
#[derive(Default)]
pub(super) struct Attacks {
    probes_done: Arc<AtomicBool>,
}

impl Attacks {
    pub(super) fn rounds(&self, minimum: usize) -> impl Iterator<Item = usize> + use<> {
        let done = self.probes_done.clone();
        (0..).take_while(move |&round| round < minimum || !done.load(Ordering::Relaxed))
    }

    pub(super) fn finish_probes(self) {
        self.probes_done.store(true, Ordering::Relaxed);
    }
}

/// Keeps partial handshakes open past the timeout during a mesh liveness test.
pub(super) fn slow_handshakes(
    host: &Host,
    targets: Vec<SocketAddr>,
    attacks: &Attacks,
) -> Handle<()> {
    let rounds = attacks.rounds(8);
    host.context()
        .child("slowloris")
        .spawn(move |ctx| async move {
            let mut held = Vec::new();
            for round in rounds {
                for &target in &targets {
                    if let Ok((mut sink, stream)) = ctx.dial(target).await {
                        if round % 2 == 0 {
                            let _ = sink.send(UInt(32u32).encode()).await;
                        }
                        held.push((sink, stream));
                    }
                }
                ctx.sleep(Duration::from_millis(300)).await;
            }
            assert!(!held.is_empty());
        })
}

/// Check that malformed frames and floods reached peer actors. Each slow reader dials a
/// given server once and never reads. Only 8 KiB bulk messages target it on channel 0,
/// so eight payloads plus framing fill its window.
pub(super) fn assert_attacks(
    hosts: &[Host],
    attacker: &ed25519::PublicKey,
    flood: &str,
    slow: &ed25519::PublicKey,
) {
    let metrics: Vec<_> = hosts.iter().map(|host| host.context().encode()).collect();
    let hit = |name: &str, peer: &ed25519::PublicKey, message: &str, count: f64| {
        metrics.iter().any(|m| {
            metric_sum(
                m,
                name,
                &[("peer", &peer.to_string()), ("message", message)],
            ) >= count
        })
    };
    assert!(hit("messages_received_total", attacker, "invalid", 1.0));
    assert!(hit("messages_rate_limited_total", attacker, flood, 1.0));
    assert!(hit("messages_sent_total", slow, "data_0", 8.0));
}

/// Proves all four inbound permits return at the handshake timeout. Keep the clients
/// open across both waves so their drops cannot release a permit.
pub(super) async fn stall_handshakes(
    server: &Context,
    clients: [&Context; 2],
    addr: SocketAddr,
) -> Vec<(SinkOf<Context>, StreamOf<Context>)> {
    let handshakers = || count_running_tasks(server, "network_listener_handshaker");
    let limited = || {
        metric_sum(
            &server.encode(),
            "handshake_concurrent_rate_limited_total",
            &[],
        )
    };
    let mut held = Vec::new();
    for _ in 0..2 {
        // Each client promises 32 bytes of handshake data and withholds the body.
        let start = server.current();
        let before = limited();
        for client in clients {
            for _ in 0..2 {
                let (mut sink, stream) = client.dial(addr).await.unwrap();
                sink.send(UInt(32u32).encode()).await.unwrap();
                held.push((sink, stream));
            }
        }
        while handshakers() < 4 && server.current() < start + Duration::from_millis(50) {
            reschedule().await;
        }
        assert_eq!(handshakers(), 4);
        assert_eq!(limited(), before);

        // Only the fifth connection should hit the concurrency limit.
        let (_sink, mut extra) = clients[0].dial(addr).await.unwrap();
        assert!(extra.recv(1).await.is_err());
        assert_eq!(limited(), before + 1.0);
        assert_eq!(handshakers(), 4);

        // Check both sides of the 300 ms timeout while the clients still hold their sockets.
        server.sleep_until(start + Duration::from_millis(250)).await;
        assert_eq!(handshakers(), 4);
        server.sleep_until(start + Duration::from_millis(350)).await;
        assert_eq!(handshakers(), 0);
    }
    held
}

/// Fill the unread window and check for submitted bytes with no completed socket write.
///
/// ```text
///  peer submitted     >  all completed socket writes on this host   (sealed bytes)
///  fabric delivered  >=  one 64 KiB receive window
/// ```
pub(super) async fn stall_writer(
    net: &NetOracle,
    host: &Host,
    sender: &mut impl Sender<Name = ed25519::PublicKey>,
    peer: &ed25519::PublicKey,
    payload: Vec<u8>,
    count: usize,
) {
    // The peer counts a message when its write starts. The runtime counts bytes only on completion.
    let name = peer.to_string();
    let submitted = |metrics: &str| {
        metric_sum(
            metrics,
            "messages_sent_total",
            &[("peer", &name), ("message", "data_0")],
        )
    };
    let server = host.context();
    let before = server.encode();
    let delivered = net.statistics().bytes;
    let payload = IoBuf::from(payload);

    // CUPS V1 seals a u32 length and the frame, each with its own tag.
    let tag = <<ChaCha20Poly1305 as Cipher>::Tag as FixedSize>::SIZE;
    let frame = EncodedData::new(0, payload.clone().into()).payload.len();
    let record = u32::SIZE + tag + frame + tag;
    for _ in 0..count {
        assert_eq!(
            sender.send(Recipients::One(peer.clone()), payload.clone(), false),
            vec![peer.clone()]
        );
    }

    // Competing traffic only increases the upper bound on completed bytes for this peer.
    while net.statistics().bytes - delivered < 64 * 1024 {
        reschedule().await;
    }
    let after = server.encode();
    assert!(connected(&after, peer));
    let queued = (submitted(&after) - submitted(&before)) * record as f64;
    let completed = metric_sum(&after, "outbound_bandwidth_total", &[])
        - metric_sum(&before, "outbound_bandwidth_total", &[]);
    assert!(
        queued > completed,
        "submitted {queued} B, completed {completed} B"
    );
}

/// Require fresh application traffic in the reverse direction without draining the peer's socket.
pub(super) async fn confirm_live_peer(
    tx: &mut SendHalf,
    receiver: &mut channels::Receiver<ed25519::PublicKey>,
    peer: &ed25519::PublicKey,
    marker: &'static [u8],
) {
    tx.send(EncodedData::new(0, marker.into()).payload)
        .await
        .unwrap();
    let (from, body) = receiver.recv().await.unwrap();
    assert_eq!(&from, peer);
    assert_eq!(body.as_ref(), marker);
}

/// Drain protocol traffic through the last application frame before the peer stops reading.
pub(super) async fn arm_slow_reader(
    sender: &mut impl Sender<Name = ed25519::PublicKey>,
    peer: &ed25519::PublicKey,
    rx: &mut ReceiveHalf,
) {
    const ARM: &[u8] = b"arm";
    let sent = sender.send(Recipients::One(peer.clone()), ARM, true);
    assert_eq!(sent, vec![peer.clone()]);
    let frame = EncodedData::new(0, ARM.into()).payload.coalesce();
    while rx.recv().await.unwrap().coalesce() != frame {}
}

const CLOSE_TIMEOUT: Duration = Duration::from_millis(50);

/// The tracker sends Kill when it processes a block or eviction. It clears the
/// connection gauge only after the peer actor releases its reservation.
///
/// ```text
/// tracker    send Kill                       clear gauge
///                |                             ^   |
/// peer           +-> sender exits -> release --+   |
/// probe                                            +-> test socket
/// ```
pub(super) async fn assert_closed_without_peer_payload(
    host: &Host,
    receiver: &mut channels::Receiver<ed25519::PublicKey>,
    forbidden: &ed25519::PublicKey,
    (mut tx, _unread): (SendHalf, ReceiveHalf),
    start: SystemTime,
    label: &str,
) {
    // The tracker release and the failed write share one 50 ms budget.
    let ctx = host.context();
    let deadline = start + CLOSE_TIMEOUT;
    while connected(&ctx.encode(), forbidden) {
        assert!(
            ctx.current() < deadline,
            "{label} still registered after 50 ms"
        );
        reschedule().await;
    }

    // Keep a partial write pinned across unrelated inbound messages.
    let mut closed = std::pin::pin!(async {
        let probe = EncodedData::new(0, b"after-kill".as_slice().into()).payload;
        while tx.send(probe.clone()).await.is_ok() {
            reschedule().await;
        }
    });

    // Check queued application frames before accepting a failed write as proof of closure.
    loop {
        select! {
            msg = receiver.recv() => {
                let (from, body) = msg.unwrap();
                if &from == forbidden {
                    panic!("{label}: peer delivered message after kill/eviction: {body:?}");
                }
            },
            _ = &mut closed => {
                assert!(ctx.current() < deadline, "{label}: connection still open after 50 ms");
                return;
            },
            _ = ctx.sleep_until(deadline) => {
                panic!("{label}: connection still open after 50 ms");
            },
        }
    }
}

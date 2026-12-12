//! SAKE and CUPS wire conformance tests.

use crate::{
    Entry as _, SakeCups, SakeCupsSuite, Upgrader as _,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_conformance::{Conformance, conformance_tests};
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    ed25519::{PrivateKey, PublicKey},
    handshake::sake::X25519,
};
use commonware_runtime::{
    Clock as _, Error, IoBufs, Runner as _, Sink, Spawner as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_utils::sync::Mutex;
use rand::RngExt as _;
use std::{ops::RangeInclusive, sync::Arc, time::Duration};

const NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_CUPS_CONFORMANCE_TESTS";

/// Largest payload either peer accepts.
const MAX_MESSAGE_SIZE: u32 = 1 << 17;

/// Payload lengths covering one-, two-, and three-byte version 0 length prefixes. The top range
/// holds payloads within the message limit whose version 0 frame (a 3-byte prefix, the payload,
/// and a 16-byte tag) exceeds that limit, so these records check that the limit applies to
/// payloads.
const LENGTHS: [RangeInclusive<usize>; 4] = [
    0..=111,
    112..=16_367,
    16_368..=131_053,
    131_054..=MAX_MESSAGE_SIZE as usize,
];

/// Forwards writes to a sink while recording their bytes.
struct Tap {
    sink: mocks::Sink,
    log: Arc<Mutex<Vec<u8>>>,
}

impl Sink for Tap {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
        let bufs = bufs.into();
        bufs.for_each_chunk(|chunk| self.log.lock().extend_from_slice(chunk));
        self.sink.send(bufs).await
    }
}

/// Runs a full connection at the CUPS version and the SAKE version `sake` draws, and returns
/// every byte each peer wrote.
///
/// The log covers the identity prelude, the handshake messages, and records of every length class
/// in both directions, so it pins the handshake and the record format of each version.
/// Ephemeral keys and timestamps come from the deterministic runtime, so a change to its scheduling
/// can also move the log.
fn exchange(
    seed: u64,
    sake: impl FnOnce(&mut deterministic::Context) -> sake::Version + Send + 'static,
    cups: cups::Version,
) -> Vec<u8> {
    let runner = deterministic::Runner::new(deterministic::Config::default().with_seed(seed));
    runner.start(|mut context| async move {
        // Start at a seeded time so handshake timestamps have nonzero upper bytes.
        let start = context.random_range(1 << 40..1 << 41);
        context.sleep(Duration::from_millis(start)).await;
        let dialer = PrivateKey::from_seed(context.random());
        let listener = PrivateKey::from_seed(context.random());
        let sake = sake(&mut context);

        // Connect the peers through sinks that record what each one writes.
        let d2l = Arc::new(Mutex::new(Vec::new()));
        let l2d = Arc::new(Mutex::new(Vec::new()));
        let (dialer_sink, listener_stream) = mocks::Channel::init_with_buffer_size(1 << 20);
        let (listener_sink, dialer_stream) = mocks::Channel::init_with_buffer_size(1 << 20);
        let dialer_sink = Tap {
            sink: dialer_sink,
            log: d2l.clone(),
        };
        let listener_sink = Tap {
            sink: listener_sink,
            log: l2d.clone(),
        };

        // Each peer makes the suite of the other from an entry of its own handshake: the keyed
        // entry at V0 and V1, and under V2 the named entry with the key the name encodes.
        let upgrader = |signer: PrivateKey| -> SakeCups<PublicKey, ChaCha20Poly1305> {
            Cups::new(
                Sake::new(
                    signer.public_key(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(signer, X25519),
            )
        };
        let suite = |upgrader: &SakeCups<PublicKey, ChaCha20Poly1305>, peer: PublicKey| {
            let keyed = |sake| -> SakeCupsSuite {
                upgrader
                    .keyed::<PublicKey, _>(X25519, sake, cups)
                    .suite(&())
            };
            match sake {
                sake::Version::V0 => keyed(sake::Legacy::V0),
                sake::Version::V1 => keyed(sake::Legacy::V1),
                sake::Version::V2(scheme) => upgrader
                    .named::<PublicKey, _>(X25519, scheme, cups)
                    .suite(&peer),
            }
        };
        let dialer_handshake = upgrader(dialer.clone());
        let listener_handshake = upgrader(listener.clone());
        let dialed = suite(&dialer_handshake, listener.public_key());
        let accepted = suite(&listener_handshake, dialer.public_key());

        // Complete the handshake.
        let handle = context.child("listener").spawn(move |context| async move {
            listener_handshake
                .listen(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |_| async move { vec![accepted].into() },
                    listener_stream,
                    listener_sink,
                )
                .await
        });
        let (_, mut dialer_tx, mut dialer_rx) = dialer_handshake
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                listener.public_key(),
                dialed,
                None,
                dialer_stream,
                dialer_sink,
            )
            .await
            .unwrap();
        let (_, _, _, mut listener_tx, mut listener_rx) = handle.await.unwrap().unwrap();

        // Send one record of each length class in each direction.
        for lengths in LENGTHS {
            let mut message = vec![0u8; context.random_range(lengths.clone())];
            context.fill(&mut message[..]);
            dialer_tx.send(message.clone()).await.unwrap();
            assert_eq!(
                listener_rx.recv().await.unwrap().coalesce(),
                message.as_slice()
            );

            let mut message = vec![0u8; context.random_range(lengths)];
            context.fill(&mut message[..]);
            listener_tx.send(message.clone()).await.unwrap();
            assert_eq!(
                dialer_rx.recv().await.unwrap().coalesce(),
                message.as_slice()
            );
        }

        // Keep the directions apart so the log does not depend on how the peers' writes interleave.
        let mut log = d2l.lock().clone();
        log.extend_from_slice(&l2d.lock());
        log
    })
}

/// Pins a SAKE V0 connection carrying CUPS V0 records.
struct CupsV0;

impl Conformance for CupsV0 {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed, |_| sake::Version::V0, cups::Version::V0)
    }
}

/// Pins a SAKE V1 connection carrying CUPS V1 records.
struct CupsV1;

impl Conformance for CupsV1 {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed, |_| sake::Version::V1, cups::Version::V1)
    }
}

/// Pins a SAKE V0 connection carrying CUPS V1 records.
struct SakeV0CupsV1;

impl Conformance for SakeV0CupsV1 {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed, |_| sake::Version::V0, cups::Version::V1)
    }
}

/// Pins a SAKE V1 connection carrying CUPS V0 records.
struct SakeV1CupsV0;

impl Conformance for SakeV1CupsV0 {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed, |_| sake::Version::V1, cups::Version::V0)
    }
}

/// Pins a SAKE V2 connection with a nonzero scheme byte carrying CUPS V1 records, between peers
/// named by their keys.
struct SakeV2CupsV1;

impl Conformance for SakeV2CupsV1 {
    async fn commit(seed: u64) -> Vec<u8> {
        let sake = |context: &mut deterministic::Context| {
            sake::Version::V2(context.random_range(1..=u8::MAX))
        };
        exchange(seed, sake, cups::Version::V1)
    }
}

conformance_tests! {
    CupsV0 => 256,
    CupsV1 => 256,
    SakeV0CupsV1 => 256,
    SakeV1CupsV0 => 256,
    SakeV2CupsV1 => 256,
}

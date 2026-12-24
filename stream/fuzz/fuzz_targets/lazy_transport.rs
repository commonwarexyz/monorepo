#![no_main]

use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Signer,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Spawner, Supervisor as _, deterministic, mocks};
use commonware_stream::{
    Entry as _, SakeCups, SakeCupsSuite, Upgrader as StreamUpgrader,
    cups::{self, Cups},
    sake::{self, Identity, Sake, X25519},
    utils::Timeout,
};
use commonware_utils::NZDuration;
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;
use std::{cell::RefCell, collections::BTreeMap, time::Duration};

static NAMESPACE: &[u8] = b"lazy_fuzz_transport";
const MAX_MESSAGE_SIZE: u32 = 1023 * 1024; // ~1MB buffer

/// Sending half of a [StreamUpgrader] connection over mock channels.
type Sender =
    <SakeCups<PublicKey, ChaCha20Poly1305> as StreamUpgrader>::Sender<mocks::Stream, mocks::Sink>;

/// Receiving half of a [StreamUpgrader] connection over mock channels.
type Receiver =
    <SakeCups<PublicKey, ChaCha20Poly1305> as StreamUpgrader>::Receiver<mocks::Stream, mocks::Sink>;

struct TransportPair {
    /// The SAKE and CUPS versions the connection was made at.
    versions: (sake::Version, cups::Version),
    dialer_sender: Sender,
    listener_receiver: Receiver,
}

/// Returns the suite `upgrader` holds for a peer named by its key `peer` at the given SAKE and
/// CUPS versions: the suite of a keyed entry at V0 and V1, and under V2 the suite a named entry
/// makes with the key.
fn suite_of(
    upgrader: &SakeCups<PublicKey, ChaCha20Poly1305>,
    peer: PublicKey,
    sake: sake::Version,
    cups: cups::Version,
) -> SakeCupsSuite {
    let keyed = |sake| {
        upgrader
            .keyed::<PublicKey, _, Blake3>(X25519, sake, cups)
            .suite(&())
    };
    match sake {
        sake::Version::V0 => keyed(sake::KeyedVersion::V0),
        sake::Version::V1 => keyed(sake::KeyedVersion::V1),
        sake::Version::V2(scheme) => upgrader
            .named::<PublicKey, _, Blake3>(X25519, scheme, cups)
            .suite(&peer),
    }
}

/// Connects a dialer and listener at the given SAKE and CUPS versions and returns the dialer's
/// sender and the listener's receiver.
fn connect(sake: sake::Version, cups: cups::Version) -> TransportPair {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let dialer_signer = PrivateKey::from_seed(42);
        let listener_signer = PrivateKey::from_seed(24);

        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();

        let dialer_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(dialer_signer.public_key()).with::<Blake3>(dialer_signer.clone(), X25519),
            Duration::from_secs(3),
            Duration::from_secs(5),
            Sequential,
        ));
        let suite = suite_of(&dialer_handshake, listener_signer.public_key(), sake, cups);
        let dialer_handshake = Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(2)));

        let listener_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(listener_signer.public_key())
                .with::<Blake3>(listener_signer.clone(), X25519),
            Duration::from_secs(3),
            Duration::from_secs(5),
            Sequential,
        ));
        let listener_suite = suite_of(&listener_handshake, dialer_signer.public_key(), sake, cups);
        let listener_handshake =
            Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(2)));

        let listener_handle = context.child("listener").spawn(move |context| async move {
            listener_handshake
                .listen(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |_| async move { vec![listener_suite].into() },
                    listener_stream,
                    listener_sink,
                )
                .await
        });

        let (_, dialer_sender, _) = dialer_handshake
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                listener_signer.public_key(),
                suite,
                None,
                dialer_stream,
                dialer_sink,
            )
            .await
            .unwrap();

        let (listener_peer, _, _, _, listener_receiver) = listener_handle.await.unwrap().unwrap();
        assert_eq!(listener_peer, dialer_signer.public_key());

        TransportPair {
            versions: (sake, cups),
            dialer_sender,
            listener_receiver,
        }
    })
}

thread_local! {
    /// Connections at the legacy SAKE versions, made once.
    static LEGACY: RefCell<[TransportPair; 4]> = RefCell::new([
        connect(sake::Version::V0, cups::Version::V0),
        connect(sake::Version::V1, cups::Version::V0),
        connect(sake::Version::V0, cups::Version::V1),
        connect(sake::Version::V1, cups::Version::V1),
    ]);

    /// SAKE V2 connections, made on first use for each scheme byte and CUPS version, so the
    /// scheme byte of the input reaches the handshake. At most 512 exist: one per scheme byte
    /// and CUPS version.
    static NAMED: RefCell<BTreeMap<(u8, u8), TransportPair>> =
        const { RefCell::new(BTreeMap::new()) };
}

/// Sends `data` through `transport`, which must have been made at `versions`, in chunks and
/// checks that each chunk arrives unchanged.
fn exchange(transport: &mut TransportPair, versions: (sake::Version, cups::Version), data: &[u8]) {
    assert_eq!(
        transport.versions, versions,
        "the connection was not made at the input's versions"
    );
    for chunk in data.chunks(1024) {
        block_on(transport.dialer_sender.send(chunk.to_vec())).unwrap();

        let received = block_on(transport.listener_receiver.recv()).unwrap();
        assert_eq!(received.coalesce(), chunk, "Data corruption detected");
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
struct FuzzInput {
    sake: sake::Version,
    cups: cups::Version,
    data: Vec<u8>,
}

fn fuzz(input: FuzzInput) {
    let FuzzInput { sake, cups, data } = input;
    if data.is_empty() || data.len() > MAX_MESSAGE_SIZE as usize {
        return;
    }

    // Select the connection at the input's versions.
    let cups_index: u8 = match cups {
        cups::Version::V0 => 0,
        cups::Version::V1 => 1,
    };
    let legacy_index = usize::from(cups_index) * 2;
    match sake {
        sake::Version::V0 => LEGACY
            .with(|legacy| exchange(&mut legacy.borrow_mut()[legacy_index], (sake, cups), &data)),
        sake::Version::V1 => LEGACY.with(|legacy| {
            exchange(
                &mut legacy.borrow_mut()[legacy_index + 1],
                (sake, cups),
                &data,
            )
        }),
        sake::Version::V2(scheme) => NAMED.with(|named| {
            let mut named = named.borrow_mut();
            let transport = named
                .entry((scheme, cups_index))
                .or_insert_with(|| connect(sake, cups));
            exchange(transport, (sake, cups), &data);
        }),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

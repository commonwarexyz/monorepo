#![no_main]

use commonware_cryptography::{ChaCha20Poly1305, Signer, ed25519::PrivateKey};
use commonware_runtime::{Runner, Spawner, Supervisor as _, deterministic, mocks};
use commonware_stream::{
    SakeCups, SakeCupsSuite, Upgrader as StreamUpgrader,
    cups::{self, Cups},
    sake::{self, Sake, X25519},
    utils::Timeout,
};
use commonware_utils::non_empty_vec;
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;
use std::{cell::RefCell, time::Duration};

static NAMESPACE: &[u8] = b"lazy_fuzz_transport";
const MAX_MESSAGE_SIZE: u32 = 1023 * 1024; // ~1MB buffer

/// Sending half of an [Upgrader] connection over mock channels.
type Sender =
    <SakeCups<PrivateKey, ChaCha20Poly1305> as StreamUpgrader>::Sender<mocks::Stream, mocks::Sink>;

/// Receiving half of an [Upgrader] connection over mock channels.
type Receiver = <SakeCups<PrivateKey, ChaCha20Poly1305> as StreamUpgrader>::Receiver<
    mocks::Stream,
    mocks::Sink,
>;

struct TransportPair {
    dialer_sender: Sender,
    listener_receiver: Receiver,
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

        let dialer_handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                name: dialer_signer.public_key(),
                signer: dialer_signer.clone(),
                kem: X25519,
                synchrony_bound: Duration::from_secs(3),
                max_handshake_age: Duration::from_secs(5),
                version: sake,
            },
            cups,
        );
        let dialer_handshake = Timeout::new(dialer_handshake, Duration::from_secs(2));

        let listener_handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                name: listener_signer.public_key(),
                signer: listener_signer.clone(),
                kem: X25519,
                synchrony_bound: Duration::from_secs(3),
                max_handshake_age: Duration::from_secs(5),
                version: sake,
            },
            cups,
        );
        let listener_handshake = Timeout::new(listener_handshake, Duration::from_secs(2));

        let listener_handle = context.child("listener").spawn(move |context| async move {
            listener_handshake
                .listen(
                    context,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    |peer| async move { Some(non_empty_vec![SakeCupsSuite::self_named(peer)]) },
                    listener_stream,
                    listener_sink,
                )
                .await
        });

        let (dialer_sender, _) = dialer_handshake
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                listener_signer.public_key(),
                SakeCupsSuite::self_named(listener_signer.public_key()),
                dialer_stream,
                dialer_sink,
            )
            .await
            .unwrap();

        let (listener_peer, _, _, listener_receiver) = listener_handle.await.unwrap().unwrap();
        assert_eq!(listener_peer, dialer_signer.public_key());

        TransportPair {
            dialer_sender,
            listener_receiver,
        }
    })
}

thread_local! {
    static TRANSPORTS: RefCell<[TransportPair; 6]> = RefCell::new([
        connect(sake::Version::V0, cups::Version::V0),
        connect(sake::Version::V1, cups::Version::V0),
        connect(sake::Version::V0, cups::Version::V1),
        connect(sake::Version::V1, cups::Version::V1),
        connect(sake::Version::V2, cups::Version::V0),
        connect(sake::Version::V2, cups::Version::V1),
    ]);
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

    TRANSPORTS.with(|transports| {
        // Select the connection at the input's versions, following the order of TRANSPORTS.
        let index = match (sake, cups) {
            (sake::Version::V0, cups::Version::V0) => 0,
            (sake::Version::V1, cups::Version::V0) => 1,
            (sake::Version::V0, cups::Version::V1) => 2,
            (sake::Version::V1, cups::Version::V1) => 3,
            (sake::Version::V2, cups::Version::V0) => 4,
            (sake::Version::V2, cups::Version::V1) => 5,
        };
        let transport = &mut transports.borrow_mut()[index];

        for chunk in data.chunks(1024) {
            block_on(transport.dialer_sender.send(chunk.to_vec())).unwrap();

            let received = block_on(transport.listener_receiver.recv()).unwrap();
            assert_eq!(received.coalesce(), chunk, "Data corruption detected");
        }
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

#![no_main]

use commonware_cryptography::{
    Blake3, ChaCha20Poly1305, Signer,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Spawner, Supervisor as _, deterministic, mocks};
use commonware_stream::{
    Entry as _, SakeCups, SakeCupsSuite, Upgrader as _,
    cups::{self, Cups},
    sake::{self, Identity, Sake, X25519},
    utils::Timeout,
};
use commonware_utils::NZDuration;
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

static NAMESPACE: &[u8] = b"fuzz_transport";
const MAX_MESSAGE_SIZE: u32 = 64 * 1024; // 64KB buffer

#[derive(Debug, arbitrary::Arbitrary)]
struct FuzzInput {
    sake: sake::Version,
    cups: cups::Version,
    data: Vec<u8>,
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

fn fuzz(input: FuzzInput) {
    let FuzzInput { sake, cups, data } = input;
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let dialer_signer = PrivateKey::from_seed(42);
        let listener_signer = PrivateKey::from_seed(24);

        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();

        let dialer_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(dialer_signer.public_key()).with::<Blake3>(dialer_signer.clone(), X25519),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Sequential,
        ));
        let suite = suite_of(&dialer_handshake, listener_signer.public_key(), sake, cups);
        let dialer_handshake = Timeout::new(dialer_handshake, NZDuration!(Duration::from_secs(1)));

        let listener_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(listener_signer.public_key())
                .with::<Blake3>(listener_signer.clone(), X25519),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Sequential,
        ));
        let listener_suite = suite_of(&listener_handshake, dialer_signer.public_key(), sake, cups);
        let listener_handshake =
            Timeout::new(listener_handshake, NZDuration!(Duration::from_secs(1)));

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

        let (_, mut dialer_sender, mut dialer_receiver) = dialer_handshake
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

        let (listener_peer, _, _, mut listener_sender, mut listener_receiver) =
            listener_handle.await.unwrap().unwrap();
        assert_eq!(listener_peer, dialer_signer.public_key());

        for chunk in data.chunks(1024) {
            dialer_sender.send(chunk.to_vec()).await.unwrap();
            let recv_result = listener_receiver.recv().await.unwrap();
            assert_eq!(recv_result.coalesce(), chunk);

            listener_sender.send(chunk.to_vec()).await.unwrap();
            let recv_result = dialer_receiver.recv().await.unwrap();
            assert_eq!(recv_result.coalesce(), chunk);
        }
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

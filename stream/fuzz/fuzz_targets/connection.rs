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
use futures::join;
use libfuzzer_sys::fuzz_target;
use std::time::Duration;

const CHANNEL_BUFFER_SIZE: usize = 1024 * 1024;

#[derive(Debug)]
pub struct FuzzInput {
    // SAKE and CUPS versions shared by both peers
    sake: sake::Version,
    cups: cups::Version,

    // Seeds for cryptographic identities
    dialer_seed: u64,
    listener_seed: u64,

    // Configuration parameters
    namespace: Vec<u8>,
    max_message_size: u32,
    synchrony_bound_secs: u64,
    max_handshake_age_secs: u64,
    handshake_timeout_secs: u64,

    // Messages to exchange
    messages_to_listener: Vec<Vec<u8>>,
    messages_to_dialer: Vec<Vec<u8>>,
}

impl<'a> arbitrary::Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // Pick the SAKE and CUPS versions
        let sake = u.arbitrary()?;
        let cups = u.arbitrary()?;

        // Generate basic seeds
        let dialer_seed = u64::arbitrary(u)?;
        let listener_seed = dialer_seed.wrapping_add(1);

        // Generate namespace (reasonable size)
        let namespace_len = u.int_in_range(0..=256)?;
        let namespace = (0..namespace_len)
            .map(|_| u8::arbitrary(u))
            .collect::<Result<Vec<_>, _>>()?;

        // Generate constrained parameters
        // 210 is enough to contain the largest message.
        let max_message_size = u.int_in_range(210..=1024 * 1023)?;
        let synchrony_bound_secs = u.int_in_range(1..=12)?;
        let max_handshake_age_secs = u.int_in_range(1..=12)?;
        let handshake_timeout_secs = u.int_in_range(1..=12)?;

        // Generate messages with size constraints
        let num_messages_to_listener = u.int_in_range(0..=10)?; // Reasonable number of messages
        let mut messages_to_listener = Vec::new();
        for _ in 0..num_messages_to_listener {
            let msg_len = u.int_in_range(0..=max_message_size as usize)?;
            let msg = (0..msg_len)
                .map(|_| u8::arbitrary(u))
                .collect::<Result<Vec<_>, _>>()?;
            messages_to_listener.push(msg);
        }

        let num_messages_to_dialer = u.int_in_range(0..=10)?;
        let mut messages_to_dialer = Vec::new();
        for _ in 0..num_messages_to_dialer {
            let msg_len = u.int_in_range(0..=max_message_size as usize)?;
            let msg = (0..msg_len)
                .map(|_| u8::arbitrary(u))
                .collect::<Result<Vec<_>, _>>()?;
            messages_to_dialer.push(msg);
        }

        Ok(FuzzInput {
            sake,
            cups,
            dialer_seed,
            listener_seed,
            namespace,
            max_message_size,
            synchrony_bound_secs,
            max_handshake_age_secs,
            handshake_timeout_secs,
            messages_to_listener,
            messages_to_dialer,
        })
    }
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
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let max_message_size = input.max_message_size;
        let synchrony_bound = Duration::from_secs(input.synchrony_bound_secs);
        let max_handshake_age = Duration::from_secs(input.max_handshake_age_secs);
        let handshake_timeout = NZDuration!(Duration::from_secs(input.handshake_timeout_secs));

        let dialer_signer = PrivateKey::from_seed(input.dialer_seed);
        let listener_signer = PrivateKey::from_seed(input.listener_seed);

        let (dialer_sink, listener_stream) =
            mocks::Channel::init_with_buffer_size(CHANNEL_BUFFER_SIZE);
        let (listener_sink, dialer_stream) =
            mocks::Channel::init_with_buffer_size(CHANNEL_BUFFER_SIZE);

        let dialer_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(dialer_signer.public_key()).with::<Blake3>(dialer_signer.clone(), X25519),
            synchrony_bound,
            max_handshake_age,
            Sequential,
        ));
        let suite = suite_of(
            &dialer_handshake,
            listener_signer.public_key(),
            input.sake,
            input.cups,
        );
        let dialer_handshake = Timeout::new(dialer_handshake, handshake_timeout);

        let listener_handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(listener_signer.public_key())
                .with::<Blake3>(listener_signer.clone(), X25519),
            synchrony_bound,
            max_handshake_age,
            Sequential,
        ));
        let listener_suite = suite_of(
            &listener_handshake,
            dialer_signer.public_key(),
            input.sake,
            input.cups,
        );
        let listener_handshake = Timeout::new(listener_handshake, handshake_timeout);

        let listener_namespace = input.namespace.clone();
        let listener_handle = context.child("listener").spawn({
            move |context| async move {
                listener_handshake
                    .listen(
                        context,
                        &listener_namespace,
                        max_message_size,
                        |_| async move { vec![listener_suite].into() },
                        listener_stream,
                        listener_sink,
                    )
                    .await
            }
        });

        let (_, mut dialer_sender, mut dialer_receiver) = dialer_handshake
            .dial(
                context.child("dialer"),
                &input.namespace,
                max_message_size,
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

        // Exchange messages from dialer to listener
        for (i, msg) in input.messages_to_listener.iter().enumerate() {
            if msg.is_empty() || msg.len() > max_message_size as usize {
                continue;
            }

            // Drive send and recv concurrently so the mock channel's
            // backpressure is satisfied while sending messages larger than that
            // buffer.
            let (sent, received) = join!(dialer_sender.send(msg.clone()), listener_receiver.recv());
            sent.unwrap();
            let received = received.unwrap();

            assert_eq!(received.coalesce(), &msg[..], "Message {i} mismatch");
        }

        // Exchange messages from listener to dialer
        for (i, msg) in input.messages_to_dialer.iter().enumerate() {
            if msg.is_empty() || msg.len() > max_message_size as usize {
                continue;
            }

            // Drive send and recv concurrently (same as above).
            let (sent, received) = join!(listener_sender.send(msg.clone()), dialer_receiver.recv());
            sent.unwrap();
            let received = received.unwrap();

            assert_eq!(received.coalesce(), &msg[..], "Message {i} mismatch");
        }
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

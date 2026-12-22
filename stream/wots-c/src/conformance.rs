//! WOTS+C stream wire conformance test.

use crate::{Chains, upgrade::handshake};
use commonware_conformance::{Conformance, conformance_tests};
use commonware_cryptography::{
    ChaCha20Poly1305, Sha3_256, Signer as _,
    ed25519::{PrivateKey, PublicKey},
    handshake::sake::signing::Signing,
    transcript::Hasher,
};
use commonware_cryptography_blake3::Blake3;
use commonware_math::algebra::Random as _;
use commonware_runtime::{
    Clock as _, Error, IoBufs, Runner as _, Sink, Spawner as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_stream::{
    Admission, Entry as _, Receiver as _, Sender as _, Upgrader,
    sake::{Identity, KeyedVersion, Sake},
    signed::{self, SakeSigned},
};
use commonware_utils::sync::Mutex;
use rand::RngExt as _;
use std::{sync::Arc, time::Duration};

/// Connection namespace committed by both handshake peers.
const NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_CONFORMANCE_TESTS";

/// Local message limit for the record exchange.
const MAX_MESSAGE_SIZE: u32 = 4096;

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

/// These tests run no CUPS entry, so the cipher only fills the type parameter.
type Node = SakeSigned<PublicKey, ChaCha20Poly1305, Chains>;

fn exchange(
    seed: u64,
    limit: u32,
    node: impl Fn(u64, PrivateKey) -> (Node, signed::Suite),
) -> Vec<u8> {
    let runner = deterministic::Runner::new(
        deterministic::Config::default()
            .with_seed(seed)
            .with_storage_fault_config(deterministic::FaultConfig::in_call_order()),
    );
    runner.start(|mut context| async move {
        // Derive the clock and both identities from the conformance seed.
        let start = context.random_range(1 << 40..1 << 41);
        context.sleep(Duration::from_millis(start)).await;
        let dialer = PrivateKey::random(&mut context);
        let listener = PrivateKey::random(&mut context);

        // Capture each direction separately so task scheduling cannot reorder the wire bytes.
        let d2l = Arc::new(Mutex::new(Vec::new()));
        let l2d = Arc::new(Mutex::new(Vec::new()));
        let (d_sink, l_stream) = mocks::Channel::init();
        let (l_sink, d_stream) = mocks::Channel::init();
        let d_tap = Tap {
            sink: d_sink,
            log: d2l.clone(),
        };
        let l_tap = Tap {
            sink: l_sink,
            log: l2d.clone(),
        };

        let (d_up, dialer_suite) = node(0, dialer);
        let (l_up, listener_suite) = node(1, listener);
        let dialer_pk = d_up.name();
        let listener_pk = l_up.name();

        // Admit the expected dialer and echo one single record and one packed record.
        let expected_dialer = dialer_pk.clone();
        let l_handle = context.child("listener").spawn(move |l_ctx| async move {
            let (peer, _, _, mut tx, mut rx) = l_up
                .listen(
                    l_ctx,
                    NAMESPACE,
                    limit,
                    move |pk| async move {
                        if pk == expected_dialer {
                            Admission::from(vec![dialer_suite])
                        } else {
                            Admission::new(vec![])
                        }
                    },
                    l_stream,
                    l_tap,
                )
                .await
                .unwrap();
            assert_eq!(peer, dialer_pk);
            let m0 = rx.recv().await.unwrap().coalesce();
            let m1 = rx.recv().await.unwrap().coalesce();
            let m2 = rx.recv().await.unwrap().coalesce();
            tx.send(m0).await.unwrap();
            tx.send_many([m1, m2]).await.unwrap();
        });

        // Check the echoed messages in delivery order.
        let (_, mut d_tx, mut d_rx) = d_up
            .dial(
                context.child("dialer"),
                NAMESPACE,
                limit,
                listener_pk,
                listener_suite,
                None,
                d_stream,
                d_tap,
            )
            .await
            .unwrap();
        d_tx.send(b"single-frame".as_slice()).await.unwrap();
        d_tx.send_many([b"batch-a".as_slice(), b"batch-b".as_slice()])
            .await
            .unwrap();
        assert_eq!(
            d_rx.recv().await.unwrap().coalesce().as_ref(),
            b"single-frame"
        );
        assert_eq!(d_rx.recv().await.unwrap().coalesce().as_ref(), b"batch-a");
        assert_eq!(d_rx.recv().await.unwrap().coalesce().as_ref(), b"batch-b");
        l_handle.await.unwrap();

        // Commit the dialer bytes first, including the handshake.
        let mut wire = d2l.lock().clone();
        wire.extend_from_slice(&l2d.lock());
        wire
    })
}

/// Pins records under a SAKE V1 entry, where each name is the identity key.
struct WotsCWire;

impl Conformance for WotsCWire {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed, MAX_MESSAGE_SIZE, |_, key| {
            let bound = Duration::from_secs(60);
            let identity =
                Identity::new(key.public_key()).with::<Blake3>(key, Signing::<Chains>::default());
            let node = Node::new(Sake::new(identity, bound, bound));
            let suite = node
                .signed_keyed::<PublicKey, Blake3>(KeyedVersion::V1)
                .suite(&());
            (node, suite)
        })
    }
}

fn registered<H: Hasher>(seed: u64, limit: u32) -> Vec<u8> {
    exchange(seed, limit, |index, key| {
        let public = key.public_key();
        let node = Node::new(handshake(index, |identity| {
            identity.with::<H>(key, Signing::<Chains>::default())
        }));
        let suite = node.signed_named::<_, H>(7).suite(&public);
        (node, suite)
    })
}

/// Pins the common prelude, signatures over the names and entry, and both record directions.
struct RegisteredWotsCWire;

impl Conformance for RegisteredWotsCWire {
    async fn commit(seed: u64) -> Vec<u8> {
        registered::<Blake3>(seed, MAX_MESSAGE_SIZE)
    }
}

/// The same messages fit in both runs. Changing only the local limit must leave
/// the handshake and the signed records byte-for-byte identical.
#[test]
fn message_limits_stay_local() {
    assert_eq!(
        registered::<Blake3>(5, 64),
        registered::<Blake3>(5, MAX_MESSAGE_SIZE)
    );
}

/// Hold the identities, scheme and WOTS+C chain fixed across both exchanges.
///
/// ```text
///   offset  0     1       33       34            66              98
///           len | name  | scheme | dialer hash | listener hash | Syn ...
/// ```
#[test]
fn transcript_hasher_selects_both_key_hashes() {
    let blake3 = registered::<Blake3>(7, MAX_MESSAGE_SIZE);
    let sha3 = registered::<Sha3_256>(7, MAX_MESSAGE_SIZE);
    assert_eq!(&blake3[..34], &sha3[..34]);
    assert_ne!(&blake3[34..66], &sha3[34..66]);
    assert_ne!(&blake3[66..98], &sha3[66..98]);
}

conformance_tests! {
    WotsCWire => 8,
    RegisteredWotsCWire => 8,
}

#[cfg(feature = "arbitrary")]
mod codec {
    use crate::ChainKey;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography_wots_c::WotsCBlake3W256Balanced;

    commonware_conformance::conformance_tests! {
        CodecConformance<ChainKey<WotsCBlake3W256Balanced>>,
    }
}

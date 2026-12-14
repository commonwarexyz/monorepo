//! WOTS+C stream wire conformance test.

use crate::stream::{Config, WotsCStream};
use commonware_conformance::{Conformance, conformance_tests};
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_math::algebra::Random as _;
use commonware_runtime::{
    Clock as _, Error, IoBufs, Runner as _, Sink, Spawner as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_stream::{Admission, Receiver as _, Sender as _, Upgrader as _};
use commonware_utils::sync::Mutex;
use rand::RngExt as _;
use std::{sync::Arc, time::Duration};

/// Connection namespace committed by both handshake peers.
const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_STREAM_CONFORMANCE_TESTS";

/// Receive limit advertised in both signed offers.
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

fn exchange(seed: u64) -> Vec<u8> {
    let runner = deterministic::Runner::new(deterministic::Config::default().with_seed(seed));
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

        let dialer_pk = dialer.public_key();
        let listener_pk = listener.public_key();
        let d_up: WotsCStream<_> = WotsCStream::new(dialer, Config::default());
        let l_up: WotsCStream<_> = WotsCStream::new(listener, Config::default());

        // Admit the expected dialer and echo one single record and one packed record.
        let expected_dialer = dialer_pk.clone();
        let l_handle = context.child("listener").spawn(move |l_ctx| async move {
            let (peer, (), (), mut tx, mut rx) = l_up
                .listen(
                    l_ctx,
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    move |pk| async move {
                        if pk == expected_dialer {
                            Admission::from(vec![()])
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
        let ((), mut d_tx, mut d_rx) = d_up
            .dial(
                context.child("dialer"),
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                listener_pk,
                (),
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

struct WotsCStreamWire;

impl Conformance for WotsCStreamWire {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange(seed)
    }
}

conformance_tests! {
    WotsCStreamWire => 8,
}

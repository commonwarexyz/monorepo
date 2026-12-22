//! Exercise both SAKE exchanges through the same registry.

use crate::Chains;
use commonware_codec::{DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    ed25519::{PrivateKey, PublicKey, Signature},
    handshake::sake::{
        Context, Error as HandshakeError, Names, Syn, Version, dial_end, dial_start, listen_start,
        signing::Signing,
    },
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::{ChainedSignature, WotsCBlake3W16};
use commonware_runtime::{
    Clock as _, Error as RuntimeError, IoBufs, Runner as _, Sink, Stream as _, Supervisor as _,
    deterministic, mocks,
};
use commonware_stream::{
    Admission, Entry as _, Receiver as _, SakeCups, Sender as _, Upgrader, cups,
    sake::{self, Identity, KeyedVersion, Sake, X25519},
    signed::{Half, Registry},
    utils::codec::{recv_frame, send_frame},
};
use commonware_utils::{SystemTimeExt as _, test_rng};
use futures::join;
use std::{fmt::Debug, time::Duration};

const NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_REGISTRY_TESTS";
const LIMIT: u32 = 1024;
const SCHEME: u8 = 3;
type Plain = SakeCups<PublicKey, ChaCha20Poly1305>;
type Records = Chains<WotsCBlake3W16>;
type Mixed = Registry<PublicKey, ChaCha20Poly1305, Records, PublicKey, Blake3>;

fn key(index: u64) -> PublicKey {
    PrivateKey::from_seed(index).public_key()
}

pub(super) fn handshake(index: u64) -> Sake<PublicKey> {
    let identity = Identity::new(key(index)).with::<Blake3>(PrivateKey::from_seed(index), X25519);
    let bound = Duration::from_secs(10);
    Sake::new(identity, bound, bound)
}

fn registry(index: u64) -> Mixed {
    Mixed::new(handshake(index), SCHEME, PrivateKey::from_seed(index + 10))
}

/// Each pair lists the dialer's suite first. The listener must select `pairs[selected]`.
async fn exchange<D, L>(
    context: &deterministic::Context,
    (dialer, d_own, d_peer): (D, D::Suite, D::Suite),
    listener: L,
    pairs: &[(L::Suite, L::Suite)],
    selected: usize,
) -> (
    L::Sender<mocks::Stream, mocks::Sink>,
    L::Receiver<mocks::Stream, mocks::Sink>,
)
where
    D: Upgrader<Name = PublicKey>,
    L: Upgrader<Name = PublicKey>,
    D::Suite: Clone + Debug + Eq + Send,
    L::Suite: Clone + Debug + Eq + Send,
{
    // Offer the listener every admitted pair in preference order.
    let (d_sink, l_stream) = mocks::Channel::init();
    let (l_sink, d_stream) = mocks::Channel::init();
    let name = dialer.name();
    let admitted = pairs
        .iter()
        .cloned()
        .map(|(peer, own)| (peer, Some(own)))
        .collect();
    let (dialed, accepted) = join!(
        dialer.dial(
            context.child("dial"),
            NAMESPACE,
            LIMIT,
            listener.name(),
            d_peer,
            Some(d_own.clone()),
            d_stream,
            d_sink
        ),
        listener.listen(
            context.child("listen"),
            NAMESPACE,
            LIMIT,
            |claimed| {
                assert_eq!(claimed, name);
                async move { Admission::new(admitted) }
            },
            l_stream,
            l_sink
        )
    );

    // Both sides must report the credentials selected by the dialer.
    let (own, mut d_tx, mut d_rx) = dialed.unwrap();
    let (peer, remote, local, mut l_tx, mut l_rx) = accepted.unwrap();
    assert_eq!(own, d_own);
    assert_eq!(peer, name);
    assert_eq!((remote, local), pairs[selected]);

    // A batch and a reply exercise the selected record layer in both directions.
    d_tx.send_many([b"one".as_slice(), b"two".as_slice()])
        .await
        .unwrap();
    for expected in [b"one", b"two"] {
        assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
    }
    l_tx.send(b"reply".as_slice()).await.unwrap();
    assert_eq!(d_rx.recv().await.unwrap().coalesce().as_ref(), b"reply");
    (l_tx, l_rx)
}

#[test]
fn cups_only_peers_can_dial_and_listen() {
    deterministic::Runner::seeded(7).start(|context| async move {
        // One node uses only the stock upgrader, including for its first frame.
        let old = Plain::new(handshake(0));
        let new = registry(1);
        let keyed = |v, c| {
            let a = old.keyed::<PublicKey, _, Blake3>(X25519, v, c).suite(&());
            let b = new.keyed::<PublicKey, _, Blake3>(X25519, v, c).suite(&());
            (a.clone(), a, b.clone(), b)
        };
        let a = old.named::<PublicKey, _, Blake3>(X25519, 2, cups::Version::V1);
        let b = new.named::<PublicKey, _, Blake3>(X25519, 2, cups::Version::V1);
        for (a0, a1, b0, b1) in [
            keyed(KeyedVersion::V0, cups::Version::V0),
            keyed(KeyedVersion::V1, cups::Version::V1),
            (
                a.suite(&key(0)),
                a.suite(&key(1)),
                b.suite(&key(0)),
                b.suite(&key(1)),
            ),
        ] {
            exchange(
                &context,
                (old.clone(), a0.clone(), a1.clone()),
                new.clone(),
                &[(b0.clone(), b1.clone())],
                0,
            )
            .await;
            exchange(&context, (new.clone(), b1, b0), old.clone(), &[(a1, a0)], 0).await;
        }
    });
}

#[test]
fn listener_accepts_cups_and_signed_records_for_the_same_peer() {
    deterministic::Runner::seeded(13).start(|context| async move {
        // Use the same names and identity keys so only the scheme byte selects the entry.
        let node = |i| Mixed::new(handshake(i), SCHEME, PrivateKey::from_seed(i));
        let dialer = node(0);
        let listener = node(1);
        let cups = listener.named::<PublicKey, _, Blake3>(X25519, 2, cups::Version::V1);
        let signed = listener.signed();
        let pairs = [
            (cups.suite(&key(0)), cups.suite(&key(1))),
            (signed.suite(&key(0)), signed.suite(&key(1))),
        ];

        // Keep admission fixed while dialing once under each peer set.
        for (selected, (own, peer)) in pairs.iter().cloned().enumerate() {
            let (tx, rx) = exchange(
                &context,
                (dialer.clone(), own, peer),
                listener.clone(),
                &pairs,
                selected,
            )
            .await;
            assert!(matches!(
                (selected, tx, rx),
                (0, Half::Cups(_), Half::Cups(_)) | (1, Half::Signed(_), Half::Signed(_))
            ));
        }
    });
}

#[test]
fn wots_c_keys_complete_sake_v0() {
    // V0 uses the identity keys directly and ignores the names.
    let mut rng = test_rng();
    let names = Names::new(b"", b"");
    let peer = |local, remote| {
        Context::<_, _, Signing<Records>>::new(
            NAMESPACE,
            0,
            0..1,
            PrivateKey::from_seed(local),
            key(remote),
            Version::V0,
        )
    };

    // Both peers must agree on the session after the listener verifies the proof.
    let (dialer, syn) = dial_start(&mut rng, peer(0, 1), names);
    let (listener, reply) = listen_start(&mut rng, peer(1, 0), names, syn).unwrap();
    let (proof, dialer) = dial_end(dialer, reply).unwrap();
    let listener = listener.finish(proof).unwrap();
    assert_eq!(dialer.id, listener.id);
}

#[test]
fn registry_dials_a_direct_sake_listener() {
    deterministic::Runner::seeded(12).start(|mut context| async move {
        // The listener uses the SAKE message types directly.
        let a = registry(0);
        let remote = a.signed().suite(&key(11));
        let (sink, mut inbound) = mocks::Channel::init();
        let (mut outbound, stream) = mocks::Channel::init();
        let dial = a.dial(
            context.child("dial"),
            NAMESPACE,
            LIMIT,
            key(1),
            remote,
            None,
            stream,
            sink,
        );
        let listen = async {
            let claim = recv_frame(&mut inbound, 97).await.unwrap().coalesce();
            assert_eq!(&claim.as_ref()[..32], key(0).as_ref());
            assert_eq!(claim.as_ref()[32], SCHEME);

            // One signed offer follows the claim, with no second identity frame.
            type Offer = Syn<Signature, Signing<Records>>;
            let frame = recv_frame(&mut inbound, Offer::SIZE as u32).await.unwrap();
            let now = context.current().epoch_millis();
            let listener = || {
                Context::<_, _, Signing<Records>, Blake3>::new(
                    NAMESPACE,
                    now,
                    0..u64::MAX,
                    PrivateKey::from_seed(11),
                    key(10),
                    Version::V2(SCHEME),
                )
            };
            let (local, peer) = (key(1), key(0));
            let names = Names::new(local.as_ref(), peer.as_ref());
            let syn = Offer::decode(frame.clone()).unwrap();
            let (state, reply) = listen_start(&mut context, listener(), names, syn).unwrap();
            send_frame(&mut outbound, reply.encode(), LIMIT)
                .await
                .unwrap();

            // Replaying the same signed Syn produces a fresh listener key. The dialer's
            // acknowledgement must verify only against the reply it received.
            let syn = Offer::decode(frame).unwrap();
            let (replay, _) = listen_start(&mut context, listener(), names, syn).unwrap();
            let frame = recv_frame(&mut inbound, LIMIT).await.unwrap();
            let proof = ChainedSignature::decode(frame).unwrap();
            assert!(matches!(
                replay.finish(proof.clone()),
                Err(HandshakeError::InvalidConfirmation)
            ));

            // Only the dialer spends its first signing key on the confirmation.
            let session = state.finish(proof).unwrap();
            assert_eq!(session.verifier.counter(), 1);
            assert_eq!(session.signer.counter(), 0);
        };
        let (dialed, ()) = join!(dial, listen);
        dialed.unwrap();
    });
}

#[test]
fn signed_entry_rotates_both_keys_under_the_same_names() {
    deterministic::Runner::seeded(8).start(|context| async move {
        // Each endpoint holds both keys. A dial can select the older key on either side.
        let a = registry(0).with(PrivateKey::from_seed(20));
        let b = registry(1).with(PrivateKey::from_seed(21));
        let entry = a.signed();
        for (dialer, listener) in [(10, 11), (10, 21), (20, 11), (20, 21)] {
            let left = entry.suite(&key(dialer));
            let right = entry.suite(&key(listener));
            exchange(
                &context,
                (a.clone(), left.clone(), right.clone()),
                b.clone(),
                &[(left, right)],
                0,
            )
            .await;
        }
    });
}

#[test]
fn unheld_key_sends_nothing() {
    deterministic::Runner::seeded(9).start(|context| async move {
        let dialer = registry(0);
        let entry = dialer.signed();
        let (sink, mut incoming) = mocks::Channel::init();
        let (_sink, stream) = mocks::Channel::init();
        let result = dialer
            .dial(
                context,
                NAMESPACE,
                LIMIT,
                key(1),
                entry.suite(&key(11)),
                Some(entry.suite(&key(20))),
                stream,
                sink,
            )
            .await;
        assert!(matches!(result, Err(sake::Error::Unsupported)));
        assert!(incoming.recv(1).await.is_err());
    });
}

#[test]
fn admission_cannot_combine_two_different_pairs() {
    deterministic::Runner::seeded(10).start(|context| async move {
        // Both keys are admitted separately, but never as (10, 11).
        let a = registry(0);
        let b = registry(1).with(PrivateKey::from_seed(21));
        let suite = |i| a.signed().suite(&key(i));
        let pairs = vec![(suite(10), Some(suite(21))), (suite(20), Some(suite(11)))];
        let remote = suite(11);
        let (d_sink, l_stream) = mocks::Channel::init();
        let (l_sink, d_stream) = mocks::Channel::init();
        let (dialed, accepted) = join!(
            a.dial(
                context.child("dial"),
                NAMESPACE,
                LIMIT,
                b.name(),
                remote,
                None,
                d_stream,
                d_sink
            ),
            b.listen(
                context.child("listen"),
                NAMESPACE,
                LIMIT,
                |_| async move { Admission::new(pairs) },
                l_stream,
                l_sink
            )
        );
        assert!(dialed.is_err());
        assert!(matches!(accepted, Err(sake::Error::UnacceptedPair)));
    });
}

/// Change one field in the selected dialer frame.
///
/// ```text
///   0    length | name | scheme | dialer hash | listener hash
///   1    length | time | chain key | signature
///   2    length | proof
/// ```
struct Relay {
    inner: mocks::Sink,
    skip: usize,
    rewrite: Option<fn(&mut [u8])>,
}

impl Sink for Relay {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        if self.skip > 0 {
            self.skip -= 1;
            return self.inner.send(bufs).await;
        }

        let Some(rewrite) = self.rewrite.take() else {
            return self.inner.send(bufs).await;
        };
        let mut frame = bufs.into().coalesce().as_ref().to_vec();
        rewrite(&mut frame);
        self.inner.send(frame).await
    }
}

#[test]
fn signed_exchange_authenticates_the_claim_chain_key_and_proof() {
    type Rewrite = fn(&mut [u8]);
    deterministic::Runner::seeded(11).start(|context| async move {
        // Change one field at a time while keeping the peer set permissive.
        let rename: Rewrite = |bytes| bytes[1..33].copy_from_slice(key(2).as_ref());
        let retag: Rewrite = |bytes| bytes[33] = SCHEME + 1;
        let unchanged: Rewrite = |_| {};
        let rekey: Rewrite = |bytes| {
            let start = bytes.len() - Syn::<Signature, Signing<Records>>::SIZE;
            bytes[start + u64::SIZE] ^= 1;
        };
        let corrupt: Rewrite = |bytes| *bytes.last_mut().unwrap() ^= 1;
        for (skip, rewrite, claim, scheme, dialed) in [
            (0, rename, key(2), SCHEME, key(1)),
            (0, retag, key(0), SCHEME + 1, key(1)),
            (0, unchanged, key(0), SCHEME, key(2)),
            (1, rekey, key(0), SCHEME, key(1)),
            (2, corrupt, key(0), SCHEME, key(1)),
        ] {
            let a = registry(0);
            let b = Mixed::new(handshake(1), scheme, PrivateKey::from_seed(11));
            let remote = a.signed().suite(&key(11));
            let allowed = b.signed().suite(&key(10));
            let (inner, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let relay = Relay {
                inner,
                skip,
                rewrite: Some(rewrite),
            };
            let (dialed, accepted) = join!(
                a.dial(
                    context.child("dial"),
                    NAMESPACE,
                    LIMIT,
                    dialed,
                    remote,
                    None,
                    d_stream,
                    relay
                ),
                b.listen(
                    context.child("listen"),
                    NAMESPACE,
                    LIMIT,
                    |name| {
                        assert_eq!(name, claim);
                        async move { Admission::from(vec![allowed]) }
                    },
                    l_stream,
                    l_sink
                )
            );

            // A changed proof is visible only to the listener. A changed offer
            // prevents the listener from sending its reply at all.
            if skip == 2 {
                assert!(dialed.is_ok());
                assert!(matches!(
                    accepted,
                    Err(sake::Error::HandshakeError(
                        HandshakeError::InvalidConfirmation
                    ))
                ));
            } else {
                assert!(dialed.is_err());
                assert!(matches!(
                    accepted,
                    Err(sake::Error::HandshakeError(
                        HandshakeError::InvalidSignature
                    ))
                ));
            }
        }
    });
}

#[test]
#[should_panic(expected = "scheme byte reserved for the signed entry")]
fn a_scheme_cannot_select_both_protocols() {
    registry(0).named::<PublicKey, _, Blake3>(X25519, SCHEME, cups::Version::V1);
}

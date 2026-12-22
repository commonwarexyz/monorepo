//! Exercise the signed registry against independent SAKE and WOTS+C peers.

use crate::{Config, Error, WotsC};
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_wots_c::WotsCBlake3W16;
use commonware_runtime::{
    Error as RuntimeError, IoBufs, Runner as _, Sink, Stream as _, Supervisor as _, deterministic,
    mocks,
};
use commonware_stream::{
    Admission, Entry as _, Receiver as _, SakeCups, Sender as _, Upgrader, cups,
    sake::{self, Identity, KeyedVersion, Sake, X25519},
    signed::{self, Registry},
};
use futures::join;
use std::{fmt::Debug, time::Duration};

const NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_REGISTRY_TESTS";
const LIMIT: u32 = 1024;
const SCHEME: u8 = 3;
type Plain = SakeCups<PublicKey, ChaCha20Poly1305>;
type Signed = WotsC<PrivateKey, WotsCBlake3W16>;
type Mixed = Registry<PublicKey, ChaCha20Poly1305, Signed>;

fn key(index: u64) -> PublicKey {
    PrivateKey::from_seed(index).public_key()
}

pub(super) fn cups(index: u64) -> Plain {
    let identity = Identity::new(key(index)).with::<Blake3>(PrivateKey::from_seed(index), X25519);
    let bound = Duration::from_secs(10);
    Plain::new(Sake::new(identity, bound, bound))
}

fn signed(index: u64) -> Signed {
    Signed::new(PrivateKey::from_seed(index), Config::default())
}

fn registry(index: u64) -> Mixed {
    Mixed::new(cups(index), SCHEME, signed(index + 10))
}

/// Each endpoint supplies the suites for the dialer and listener in that order.
async fn exchange<D, L>(
    context: &deterministic::Context,
    (dialer, d_own, d_peer): (D, D::Suite, D::Suite),
    (listener, l_peer, l_own): (L, L::Suite, L::Suite),
) where
    D: Upgrader<Name = PublicKey>,
    L: Upgrader<Name = PublicKey>,
    D::Suite: Clone + Debug + Eq + Send,
    L::Suite: Clone + Debug + Eq + Send,
{
    // Admit exactly the requested pair and check what both sides authenticated.
    let (d_sink, l_stream) = mocks::Channel::init();
    let (l_sink, d_stream) = mocks::Channel::init();
    let name = dialer.name();
    let pairs = vec![(l_peer.clone(), Some(l_own.clone()))];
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
                async move { Admission::new(pairs) }
            },
            l_stream,
            l_sink
        )
    );
    let (own, mut d_tx, mut d_rx) = dialed.unwrap();
    let (peer, remote, local, mut l_tx, mut l_rx) = accepted.unwrap();
    assert_eq!(own, d_own);
    assert_eq!(peer, name);
    assert_eq!(remote, l_peer);
    assert_eq!(local, l_own);

    // One packed send and the reply exercise the selected record layer in both directions.
    d_tx.send_many([b"one".as_slice(), b"two".as_slice()])
        .await
        .unwrap();
    for expected in [b"one", b"two"] {
        assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
    }
    l_tx.send(b"reply".as_slice()).await.unwrap();
    assert_eq!(d_rx.recv().await.unwrap().coalesce().as_ref(), b"reply");
}

#[test]
fn sake_only_peers_can_dial_and_listen() {
    deterministic::Runner::seeded(7).start(|context| async move {
        // One node uses only the stock upgrader, including for its first frame.
        let old = cups(0);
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
                (new.clone(), b0.clone(), b1.clone()),
            )
            .await;
            exchange(&context, (new.clone(), b1, b0), (old.clone(), a1, a0)).await;
        }
    });
}

#[test]
fn signed_entry_rotates_both_keys_under_the_same_names() {
    deterministic::Runner::seeded(8).start(|context| async move {
        // Each endpoint holds both keys. A dial can select the older key on either side.
        let a = registry(0).with(signed(20));
        let b = registry(1).with(signed(21));
        let entry = a.signed();
        for (dialer, listener) in [(10, 11), (10, 21), (20, 11), (20, 21)] {
            let left = entry.suite(&key(dialer));
            let right = entry.suite(&key(listener));
            exchange(
                &context,
                (a.clone(), left.clone(), right.clone()),
                (b.clone(), left, right),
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
        assert!(matches!(
            result,
            Err(signed::Error::Handshake(sake::Error::Unsupported))
        ));
        assert!(incoming.recv(1).await.is_err());
    });
}

#[test]
fn admission_cannot_combine_two_different_pairs() {
    deterministic::Runner::seeded(10).start(|context| async move {
        // Both keys are admitted separately, but never as (10, 11).
        let a = registry(0);
        let b = registry(1).with(signed(21));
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
        assert!(matches!(
            accepted,
            Err(signed::Error::Handshake(sake::Error::UnacceptedPair))
        ));
    });
}

/// Forward the dialer's writes, optionally changing its prelude or the key in its offer.
///
/// ```text
///   offset  0     1       33       34            66
///           len | name  | scheme | dialer hash | listener hash
/// ```
struct Relay {
    inner: mocks::Sink,
    rewrite: Option<fn(&mut [u8])>,
    replace_identity: bool,
}

impl Sink for Relay {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        if let Some(rewrite) = self.rewrite.take() {
            let mut prelude = bufs.into().coalesce().as_ref().to_vec();
            assert_eq!(prelude[0], 97);
            assert_eq!(&prelude[1..33], key(0).as_ref());
            assert_eq!(prelude[33], SCHEME);
            rewrite(&mut prelude);
            return self.inner.send(prelude).await;
        }
        if std::mem::take(&mut self.replace_identity) {
            let mut syn = bufs.into().coalesce().as_ref().to_vec();
            assert_eq!(&syn[..32], key(10).as_ref());
            syn[..32].copy_from_slice(key(20).as_ref());
            return self.inner.send(syn).await;
        }
        self.inner.send(bufs).await
    }
}

#[test]
fn signed_offer_authenticates_the_entry_and_both_names() {
    type Rewrite = fn(&mut [u8]);
    deterministic::Runner::seeded(11).start(|context| async move {
        // Change one field at a time while keeping the peer set permissive.
        let rename: Rewrite = |bytes| bytes[1..33].copy_from_slice(key(2).as_ref());
        let retag: Rewrite = |bytes| bytes[33] = SCHEME + 1;
        let unchanged: Rewrite = |_| {};
        for (rewrite, claim, scheme, dialed, replace_identity) in [
            (rename, key(2), SCHEME, key(1), false),
            (retag, key(0), SCHEME + 1, key(1), false),
            (unchanged, key(0), SCHEME, key(2), false),
            (unchanged, key(0), SCHEME, key(1), true),
        ] {
            let a = registry(0);
            let b = Mixed::new(cups(1), scheme, signed(11));
            let remote = a.signed().suite(&key(11));
            let allowed = b.signed().suite(&key(10));
            let (inner, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();
            let relay = Relay {
                inner,
                rewrite: Some(rewrite),
                replace_identity,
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
            assert!(dialed.is_err());
            if replace_identity {
                assert!(matches!(
                    accepted,
                    Err(signed::Error::Signed(Error::PeerRejected))
                ));
            } else {
                assert!(matches!(
                    accepted,
                    Err(signed::Error::Signed(Error::InvalidHandshakeSignature))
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

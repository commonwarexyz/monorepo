use commonware_codec::{Buf as CodecBuf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::handshake::sake::authentication::Keys;
use commonware_cryptography_wots_c::{
    ChainSigner, ChainVerifier, ChainedSignature, LABEL_LEN, Label, PublicKey, SEED_LEN, Variant,
    WotsCBlake3W256Balanced,
};
use commonware_runtime::BufMut;
use rand_core::CryptoRng;
use std::marker::PhantomData;
use zeroize::Zeroizing;

/// Encodes the chain parameters in little-endian order.
const fn chain_parameters<V: Variant>() -> [u8; 8] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::W <= u16::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    let w = (V::W as u16).to_le_bytes();
    let s = V::TARGET_SUM.to_le_bytes();
    [V::N as u8, w[0], w[1], V::L as u8, s[0], s[1], s[2], s[3]]
}

/// The label and initial verification key of one WOTS+C chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainKey<V: Variant> {
    label: Label,
    initial: PublicKey<V>,
}

impl<V: Variant> Write for ChainKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.label.write(buf);
        self.initial.write(buf);
    }
}

impl<V: Variant> Read for ChainKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl CodecBuf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            label: Label::read(buf)?,
            initial: PublicKey::read(buf)?,
        })
    }
}

impl<V: Variant> FixedSize for ChainKey<V> {
    const SIZE: usize = LABEL_LEN + PublicKey::<V>::SIZE;
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for ChainKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            label: u.arbitrary()?,
            initial: u.arbitrary()?,
        })
    }
}

/// Signs messages in order with one WOTS+C chain per direction.
///
/// Each signature authenticates its position and the key of the next one.
pub struct Chains<V = WotsCBlake3W256Balanced>(PhantomData<fn() -> V>);

impl<V: Variant> Keys for Chains<V> {
    const DOMAIN: &'static [u8] = b"_COMMONWARE_STREAM_WOTS_C";
    const PARAMETERS: &'static [u8] = &chain_parameters::<V>();
    type Signer = ChainSigner<V>;
    type Verifier = ChainVerifier<V>;
    type Key = ChainKey<V>;
    type Signature = ChainedSignature<V>;

    fn generate(rng: &mut impl CryptoRng) -> (Self::Signer, Self::Key) {
        let mut label = [0u8; LABEL_LEN];
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rng.fill_bytes(&mut label);
        rng.fill_bytes(&mut *seed);
        let signer = ChainSigner::new(*seed, label);
        let initial = signer.public_key();
        (signer, ChainKey { label, initial })
    }

    fn verifier(key: Self::Key) -> Self::Verifier {
        ChainVerifier::new(key.label, key.initial)
    }

    fn sign(
        mut signer: Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Self::Signature)> {
        let signature = signer.sign_deferred_parts(namespace, parts).ok()?;
        Some((signer, signature))
    }

    fn prepare(signer: &mut Self::Signer) {
        signer.prepare_next();
    }

    fn verify(
        mut verifier: Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        signature: &Self::Signature,
    ) -> Option<Self::Verifier> {
        verifier
            .verify(namespace, message, signature)
            .then_some(verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::DecodeExt as _;
    use commonware_cryptography::{
        ChaCha20Poly1305, Sha3_256, Signer as IdentitySigner, ed25519,
        handshake::sake::{Error as HandshakeError, authentication::Authentication},
        transcript::Hasher,
    };
    use commonware_cryptography_blake3::Blake3;
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128s};
    use commonware_cryptography_wots_c::{WotsCBlake3W16, WotsCBlake3W256, WotsCSha256W16};
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, Error as RuntimeError, IoBufs, Runner as _, Sink, Supervisor as _,
        deterministic, mocks,
    };
    use commonware_stream::{
        Admission, Entry, Handshake as _, Receiver as _, SakeSips, Sender as _, Upgrader,
        sake::{self, Identity, KeyedVersion, Sake, X25519},
        sips::{self, Half},
    };
    use commonware_utils::NonEmptyBytes;
    use futures::join;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    /// Connection namespace shared by the test peers.
    const NS: &[u8] = b"_COMMONWARE_STREAM_WOTS_C_TEST";

    fn admit(ok: bool, suite: sips::Suite) -> Admission<sips::Suite> {
        if ok {
            Admission::from(vec![suite])
        } else {
            Admission::new(vec![])
        }
    }

    type Node<P, V> = SakeSips<P, ChaCha20Poly1305, Chains<V>>;

    /// Returns a node named by its key that only runs SIPS, and its entry. SAKE hashes
    /// with `H` and accepts timestamps within `bound`.
    fn node_with<V: Variant, H: Hasher, S: IdentitySigner>(
        signer: S,
        bound: Duration,
    ) -> (
        Node<S::PublicKey, V>,
        impl Entry<Suite = sips::Suite, Key = S::PublicKey>,
    ) {
        let identity = Identity::new(signer.public_key())
            .with::<H>(signer, Authentication::<Chains<V>>::default());
        let node = Node::new(Sake::new(identity, bound, bound, Sequential));
        let entry = node.sips::<S::PublicKey, H>(1);
        (node, entry)
    }

    fn node<V: Variant, S: IdentitySigner>(
        signer: S,
    ) -> (
        Node<S::PublicKey, V>,
        impl Entry<Suite = sips::Suite, Key = S::PublicKey>,
    ) {
        node_with::<V, Blake3, S>(signer, Duration::from_secs(60))
    }

    /// Returns the SIPS halves of a dialed connection.
    #[allow(clippy::type_complexity)]
    fn dialed<A, B, C, D>(
        result: Result<(sips::Suite, Half<A, B>, Half<C, D>), sake::Error>,
    ) -> (B, D) {
        let (_, Half::Sips(tx), Half::Sips(rx)) = result.unwrap() else {
            panic!("connection must run SIPS");
        };
        (*tx, *rx)
    }

    /// Returns the peer and the SIPS halves of an accepted connection.
    #[allow(clippy::type_complexity)]
    fn accepted<P, A, B, C, D>(
        result: Result<(P, sips::Suite, sips::Suite, Half<A, B>, Half<C, D>), sake::Error>,
    ) -> (P, B, D) {
        let (peer, _, own, tx, rx) = result.unwrap();
        let (tx, rx) = dialed(Ok((own, tx, rx)));
        (peer, tx, rx)
    }

    /// An application can request signatures through the identity API without holding the key.
    #[derive(Clone)]
    struct ApplicationSigner(Sake<ed25519::PublicKey>);

    impl Random for ApplicationSigner {
        fn random(rng: &mut impl CryptoRng) -> Self {
            let key = ed25519::PrivateKey::random(rng);
            let bound = Duration::from_secs(30);
            let identity = Identity::new(key.public_key()).with::<Blake3>(key, X25519);
            Self(Sake::new(identity, bound, bound, Sequential))
        }
    }

    impl IdentitySigner for ApplicationSigner {
        type PublicKey = ed25519::PublicKey;
        type Signature = ed25519::Signature;

        fn public_key(&self) -> Self::PublicKey {
            self.0.name()
        }

        fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
            // Keep the handshake message and change the namespace only if the API requires it.
            let namespace = NonEmptyBytes::new(namespace).unwrap_or(NonEmptyBytes!(NS));
            let suite = self
                .0
                .keyed::<ed25519::PublicKey, _, Blake3>(X25519, KeyedVersion::V1)
                .suite(&());
            let signature = self.0.identity().sign(&suite, namespace, msg).unwrap();
            ed25519::Signature::decode(signature).unwrap()
        }
    }

    fn handshake_errors<D: Hasher, L: Hasher>(
        dialer: impl IdentitySigner<PublicKey = ed25519::PublicKey>,
        listener: impl IdentitySigner<PublicKey = ed25519::PublicKey>,
    ) -> (Option<sake::Error>, Option<sake::Error>) {
        deterministic::Runner::seeded(61).start(|ctx| async move {
            // Both peers use the empty connection namespace.
            let expected = dialer.public_key();
            let (dialer, d_entry) =
                node_with::<WotsCBlake3W16, D, _>(dialer, Duration::from_secs(60));
            let (listener, l_entry) =
                node_with::<WotsCBlake3W16, L, _>(listener, Duration::from_secs(60));
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Observe the error at the peer checking each identity signature.
            let (dialed, listened) = join!(
                dialer.dial(
                    ctx.child("dialer"),
                    b"",
                    4096,
                    listener.name(),
                    d_entry.suite(&listener.name()),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("listener"),
                    b"",
                    4096,
                    move |peer| async move { admit(peer == expected, l_entry.suite(&peer)) },
                    l_stream,
                    l_sink
                ),
            );
            (dialed.err(), listened.err())
        })
    }

    #[test]
    fn application_signatures_cannot_authenticate_either_role() {
        // The same identity keys complete the handshake with direct signing access.
        let dialer = ed25519::PrivateKey::from_seed(1);
        let listener = ed25519::PrivateKey::from_seed(2);
        assert!(matches!(
            handshake_errors::<Blake3, Blake3>(dialer.clone(), listener.clone()),
            (None, None)
        ));

        // Restrict each role to the application API in turn.
        let (_, listened) =
            handshake_errors::<Blake3, Blake3>(ApplicationSigner::from_seed(1), listener);
        let (dialed, _) =
            handshake_errors::<Blake3, Blake3>(dialer, ApplicationSigner::from_seed(2));

        // Both peers require the empty signing namespace that the application API excludes.
        assert!(matches!(
            listened,
            Some(sake::Error::HandshakeError(
                HandshakeError::InvalidSignature
            ))
        ));
        assert!(matches!(
            dialed,
            Some(sake::Error::HandshakeError(
                HandshakeError::InvalidSignature
            ))
        ));
    }

    #[test]
    fn different_transcript_hashers_reject_the_same_chain_profile() {
        let dialer = ed25519::PrivateKey::from_seed(1);
        let listener = ed25519::PrivateKey::from_seed(2);
        let (dialed, listened) = handshake_errors::<Sha3_256, Blake3>(dialer, listener);
        // The dialer names its key by a hash the listener's entry does not produce.
        assert!(matches!(listened, Some(sake::Error::UnacceptedKey)));
        assert!(dialed.is_some());
    }

    #[test]
    fn all_blake3_pq_stream_end_to_end() {
        // Use BLAKE3 for both the SLH-DSA-128s identity and the WOTS+C record chain.
        let runner = deterministic::Runner::seeded(7);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(1_000_000)).await;
            let dialer_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let listener_key = SlhKey::<SlhDsaBlake3_128s>::random(&mut ctx);
            let dialer_pk = dialer_key.public_key();
            let listener_pk = listener_key.public_key();

            // Connect the peers with a separate channel in each direction.
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // The identity keys authenticate the initial WOTS+C keys in the handshake.
            let (dialer, d_entry) = node::<WotsCBlake3W256Balanced, _>(dialer_key);
            let (listener, l_entry) = node::<WotsCBlake3W256Balanced, _>(listener_key);

            // Admit only the expected dialer and authenticate the listener by its public key.
            let expected_d = dialer_pk.clone();
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("dialer"),
                    NS,
                    4096,
                    listener_pk.clone(),
                    d_entry.suite(&listener_pk),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("listener"),
                    NS,
                    4096,
                    move |pk| async move { admit(pk == expected_d, l_entry.suite(&pk)) },
                    l_stream,
                    l_sink,
                ),
            );

            // The listener must return the identity it admitted.
            let (mut d_tx, mut d_rx) = dialed(d_res);
            let (authed_d, mut l_tx, mut l_rx) = accepted(l_res);
            assert_eq!(authed_d, dialer_pk);

            // An empty message still occupies one position in the chain.
            d_tx.send(b"".as_slice()).await.unwrap();
            assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), b"");

            // The next record must verify under the key advertised by the empty record.
            d_tx.send(b"hello from dialer".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from dialer"
            );

            // The listener can reply on its independent chain.
            l_tx.send(b"hello from listener".as_slice()).await.unwrap();
            assert_eq!(
                d_rx.recv().await.unwrap().coalesce().as_ref(),
                b"hello from listener"
            );

            // Packing must preserve order and empty entries.
            let batch: Vec<&[u8]> = vec![b"one", b"", b"two", b"three", b"four"];
            d_tx.send_many(batch.clone()).await.unwrap();
            for expected in batch {
                assert_eq!(l_rx.recv().await.unwrap().coalesce().as_ref(), expected);
            }

            // An empty batch must add no message to the stream.
            d_tx.send_many(Vec::<&[u8]>::new()).await.unwrap();
            d_tx.send(b"after-empty-batch".as_slice()).await.unwrap();
            assert_eq!(
                l_rx.recv().await.unwrap().coalesce().as_ref(),
                b"after-empty-batch"
            );
        });
    }

    #[test]
    fn rejects_bouncer_wrong_peer_skew_and_namespace() {
        let runner = deterministic::Runner::seeded(11);
        runner.start(|mut ctx| async move {
            // Keep both identities fixed and use a third key for the wrong-peer case.
            ctx.sleep(Duration::from_secs(10_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let wrong_key = ed25519::PrivateKey::random(&mut ctx);

            // A rejected dialer cannot complete the handshake.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let (dialer, d_entry) = node::<WotsCBlake3W16, _>(d_key.clone());
                let (listener, l_entry) = node::<WotsCBlake3W16, _>(l_key.clone());

                // Refuse admission even though the dialer has the expected listener key.
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d1"),
                        NS,
                        1024,
                        l_key.public_key(),
                        d_entry.suite(&l_key.public_key()),
                        None,
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l1"),
                        NS,
                        1024,
                        |peer| async move { admit(false, l_entry.suite(&peer)) },
                        l_stream,
                        l_sink,
                    ),
                );

                // Admission must fail on the listener and leave the dialer without a session.
                assert!(matches!(l_res, Err(sake::Error::PeerRejected(_))));
                assert!(d_res.is_err());
            }

            // The dialer expects a different listener key.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let (dialer, d_entry) = node::<WotsCBlake3W16, _>(d_key.clone());
                let (listener, l_entry) = node::<WotsCBlake3W16, _>(l_key.clone());

                // Dial the third key and deliver the claim to the real listener.
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d2"),
                        NS,
                        1024,
                        wrong_key.public_key(),
                        d_entry.suite(&wrong_key.public_key()),
                        None,
                        d_stream,
                        d_sink,
                    ),
                    listener.listen(
                        ctx.child("l2"),
                        NS,
                        1024,
                        |peer| async move { admit(true, l_entry.suite(&peer)) },
                        l_stream,
                        l_sink,
                    ),
                );

                // The claim names a listener key this node does not hold.
                assert!(matches!(l_res, Err(sake::Error::UnheldKey)));
                assert!(d_res.is_err());
            }

            // Different connection namespaces produce different transcripts.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let (dialer, d_entry) = node::<WotsCSha256W16, _>(d_key.clone());
                let (listener, l_entry) = node::<WotsCSha256W16, _>(l_key.clone());

                // Allow admission and keep both peers on the same WOTS+C profile.
                let (d_res, l_res) = join!(
                    dialer.dial(
                        ctx.child("d3"),
                        b"ns-a",
                        1024,
                        l_key.public_key(),
                        d_entry.suite(&l_key.public_key()),
                        None,
                        d_stream,
                        d_sink
                    ),
                    listener.listen(
                        ctx.child("l3"),
                        b"ns-b",
                        1024,
                        |peer| async move { admit(true, l_entry.suite(&peer)) },
                        l_stream,
                        l_sink,
                    ),
                );

                // Syn commits to ns-a. The listener rebuilds the transcript with ns-b.
                assert!(matches!(
                    l_res,
                    Err(sake::Error::HandshakeError(
                        HandshakeError::InvalidSignature
                    ))
                ));
                assert!(d_res.is_err());
            }

            // A delayed offer falls outside the listener's timestamp window.
            {
                let (d_sink, l_stream) = mocks::Channel::init();
                let (l_sink, d_stream) = mocks::Channel::init();
                let (dialer, d_entry) =
                    node_with::<WotsCBlake3W16, Blake3, _>(d_key.clone(), Duration::from_secs(5));
                let (listener, l_entry) =
                    node_with::<WotsCBlake3W16, Blake3, _>(l_key.clone(), Duration::from_secs(5));
                let d_ctx = ctx.child("d4");
                let l_ctx = ctx.child("l4");

                // Delay receipt of Syn for twice the allowed skew.
                let (d_res, l_res) = join!(
                    dialer.dial(
                        d_ctx,
                        NS,
                        1024,
                        l_key.public_key(),
                        d_entry.suite(&l_key.public_key()),
                        None,
                        d_stream,
                        d_sink
                    ),
                    async {
                        // Advance the shared deterministic clock after Syn is sent.
                        l_ctx.sleep(Duration::from_secs(10)).await;
                        listener
                            .listen(
                                l_ctx,
                                NS,
                                1024,
                                |peer| async move { admit(true, l_entry.suite(&peer)) },
                                l_stream,
                                l_sink,
                            )
                            .await
                    },
                );

                // The offer is already stale when the listener reads it.
                assert!(matches!(
                    l_res,
                    Err(sake::Error::HandshakeError(
                        HandshakeError::InvalidTimestamp(..)
                    ))
                ));
                assert!(d_res.is_err());
            }
        });
    }

    #[test]
    fn cross_profile_syn_rejected_before_synack() {
        // Count every write so even a partial response is observable after rejection.
        struct CountingSink {
            inner: mocks::Sink,
            writes: Arc<AtomicUsize>,
        }

        impl Sink for CountingSink {
            async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                self.inner.send(bufs).await
            }
        }

        // Observe the listener output without changing how the dialer receives it.
        let runner = deterministic::Runner::seeded(137);
        runner.start(|mut ctx| async move {
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Retain the counter so a failed handshake cannot hide an attempted write.
            let listener_writes = Arc::new(AtomicUsize::new(0));
            let counted_l_sink = CountingSink {
                inner: l_sink,
                writes: listener_writes.clone(),
            };

            // Both profiles encode the same size offer but commit different target sums.
            let (dialer, d_entry) = node::<WotsCBlake3W256Balanced, _>(d_key);
            let (listener, l_entry) = node::<WotsCBlake3W256, _>(l_key.clone());

            // Admit the dialer so the listener reaches signature verification.
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    1024,
                    l_key.public_key(),
                    d_entry.suite(&l_key.public_key()),
                    None,
                    d_stream,
                    d_sink,
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    1024,
                    |peer| async move { admit(true, l_entry.suite(&peer)) },
                    l_stream,
                    counted_l_sink,
                ),
            );

            // The listener must reject the signature before writing SynAck.
            assert!(matches!(
                l_res,
                Err(sake::Error::HandshakeError(
                    HandshakeError::InvalidSignature
                ))
            ));
            assert_eq!(listener_writes.load(Ordering::SeqCst), 0);
            assert!(d_res.is_err());
        });
    }

    #[test]
    fn sake_checks_the_offer_after_admission() {
        let runner = deterministic::Runner::seeded(191);
        runner.start(|mut ctx| async move {
            // Start the peers on the same clock so only admission introduces a delay.
            ctx.sleep(Duration::from_secs(5_000)).await;
            let d_key = ed25519::PrivateKey::random(&mut ctx);
            let l_key = ed25519::PrivateKey::random(&mut ctx);
            let (d_sink, l_stream) = mocks::Channel::init();
            let (l_sink, d_stream) = mocks::Channel::init();

            // Delay admission for twice the clock tolerance.
            let (dialer, d_entry) =
                node_with::<WotsCBlake3W16, Blake3, _>(d_key, Duration::from_secs(5));
            let (listener, l_entry) =
                node_with::<WotsCBlake3W16, Blake3, _>(l_key.clone(), Duration::from_secs(5));
            let bouncer_ctx = ctx.child("bouncer");

            // SAKE reads the signed offer after the bouncer admits the claim.
            let (d_res, l_res) = join!(
                dialer.dial(
                    ctx.child("d"),
                    NS,
                    256,
                    l_key.public_key(),
                    d_entry.suite(&l_key.public_key()),
                    None,
                    d_stream,
                    d_sink
                ),
                listener.listen(
                    ctx.child("l"),
                    NS,
                    256,
                    move |peer| async move {
                        bouncer_ctx.sleep(Duration::from_secs(10)).await;
                        admit(true, l_entry.suite(&peer))
                    },
                    l_stream,
                    l_sink,
                ),
            );
            assert!(matches!(
                l_res,
                Err(sake::Error::HandshakeError(
                    HandshakeError::InvalidTimestamp(..)
                ))
            ));
            assert!(d_res.is_err());
        });
    }
}

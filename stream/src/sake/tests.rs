use super::*;
use crate::{
    Handshake as _,
    cups::{self, Cups},
    sake::{
        X25519,
        test_utils::{Outcome, counted, handshake, relayed, upgrade},
    },
    utils::codec::Error as FrameError,
};
use commonware_codec::Copying;
use commonware_cryptography::{
    ChaCha20Poly1305, ed25519,
    handshake::sake::Error as HandshakeError,
    secp256r1::{recoverable, standard as secp256r1},
};
use commonware_cryptography_ml_dsa as ml_dsa;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use commonware_cryptography_ml_kem::MlKem768;
use commonware_runtime::{Runner as _, deterministic, mocks};
use commonware_utils::sequence::U64;
use rstest::rstest;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SYNCHRONY_BOUND: Duration = Duration::from_secs(1);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(1);

/// Peers are named by Ed25519 public keys. A peer named by its own key is keyed under its
/// Ed25519 configuration, and a peer named by any other key carries a label.
type Name = ed25519::PublicKey;

/// Signature scheme of a test configuration over X25519.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestKind {
    Ed25519,
    Secp256r1,
}

/// Returns the Ed25519 public key of `peer`. A peer named by its key goes by it.
fn key(peer: u64) -> Name {
    ed25519::PrivateKey::from_seed(peer).public_key()
}

/// Returns a name for `peer` that is not one of its keys.
fn label(peer: u64) -> Name {
    key(peer + 100)
}

/// Returns the handshake of `peer` under `name` with a configuration for each of `kinds`.
fn multi(name: Name, peer: u64, kinds: &[TestKind]) -> Sake<Name> {
    let mut handshake = Sake::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
    for kind in kinds {
        handshake = match kind {
            TestKind::Ed25519 => handshake.with(ed25519::PrivateKey::from_seed(peer), X25519),
            TestKind::Secp256r1 => handshake.with(secp256r1::PrivateKey::from_seed(peer), X25519),
        };
    }
    handshake
}

/// Returns the suite of a peer named by its Ed25519 key at `version`.
fn keyed(version: Version) -> Suite {
    Suite::keyed::<ed25519::PublicKey, _>(X25519, version)
}

/// Returns the suite of a peer whose name is a label for the `kind` key of `peer`.
fn named_suite(peer: u64, kind: TestKind) -> Suite {
    match kind {
        TestKind::Ed25519 => Suite::named(key(peer), X25519, 0),
        TestKind::Secp256r1 => Suite::named(
            secp256r1::PrivateKey::from_seed(peer).public_key(),
            X25519,
            0,
        ),
    }
}

/// Checks that the listener returns the name `dialer` and the suite `expected`, and that
/// both sides hold the same transcript.
fn assert_connected<S: PartialEq + fmt::Debug>(
    outcome: Outcome<S, Name>,
    dialer: &Name,
    expected: &S,
) {
    let (dialed, listened) = outcome;
    let (name, suite, transcript) = listened.unwrap();
    assert_eq!(&name, dialer);
    assert_eq!(&suite, expected);
    assert_eq!(dialed.unwrap().summarize(), transcript.summarize());
}

/// Checks that the listener rejected the dialer's Syn and that the dialer failed too.
fn assert_rejected<S, N>(outcome: Outcome<S, N>) {
    let (dialed, listened) = outcome;
    assert!(dialed.is_err());
    assert!(matches!(
        listened,
        Err(Error::HandshakeError(HandshakeError::InvalidSignature))
    ));
}

/// Checks that a multi-configuration peer and a single-configuration peer, each named by its key,
/// connect at each version, whichever dials.
#[rstest]
fn test_keyed_peers_connect_at_each_version(
    #[values(Version::V0, Version::V1, Version::V2(0))] version: Version,
    #[values(true, false)] multi_dials: bool,
) {
    let kinds = [TestKind::Secp256r1, TestKind::Ed25519];
    let registered = keyed(version);
    if multi_dials {
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            registered.clone(),
            stock(key(1), 1),
            vec![registered.clone()],
        );
        assert_connected(outcome, &key(0), &registered);
    } else {
        let outcome = handshake(
            stock(key(1), 1),
            key(0),
            registered.clone(),
            multi(key(0), 0, &kinds),
            vec![registered.clone()],
        );
        assert_connected(outcome, &key(1), &registered);
    }
}

/// Checks that two peers connect under labeled suites of each configuration, whether they
/// are named by labels or by their Ed25519 keys.
#[rstest]
fn test_named_suites_connect(
    #[values(TestKind::Ed25519, TestKind::Secp256r1)] kind: TestKind,
    #[values(false, true)] labels: bool,
) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let name = |peer| if labels { label(peer) } else { key(peer) };
    let outcome = handshake(
        multi(name(0), 0, &kinds),
        name(1),
        named_suite(1, kind),
        multi(name(1), 1, &kinds),
        vec![named_suite(0, kind)],
    );
    assert_connected(outcome, &name(0), &named_suite(0, kind));
}

/// Checks that a peer named by a label connects to a peer named by its key under an explicit
/// V2 suite and rejects a keyed suite at V0 or V1.
#[rstest]
fn test_named_peer_requires_v2_for_keyed_peer(
    #[values(Version::V0, Version::V1, Version::V2(0))] version: Version,
    #[values(false, true)] label_dials: bool,
) {
    let kinds = [TestKind::Ed25519];
    let by_label = multi(label(0), 0, &kinds);
    let by_key = multi(key(1), 1, &kinds);
    let expects_ok = matches!(version, Version::V2(_));
    if label_dials {
        let outcome = handshake(
            by_label,
            key(1),
            keyed(version),
            by_key,
            vec![named_suite(0, TestKind::Ed25519)],
        );
        if expects_ok {
            assert_connected(outcome, &label(0), &named_suite(0, TestKind::Ed25519));
        } else {
            assert!(matches!(outcome.0, Err(Error::UnableToDecode(_))));
        }
    } else {
        let outcome = handshake(
            by_key,
            label(0),
            named_suite(0, TestKind::Ed25519),
            by_label,
            vec![keyed(version)],
        );
        if expects_ok {
            assert_connected(outcome, &key(1), &keyed(version));
        } else {
            assert!(matches!(outcome.1, Err(Error::UnacceptedScheme(Some(0)))));
        }
    }
}

/// Checks that a listener that accepts suites of several configurations and versions from
/// a peer runs the one the dialer used, wherever it sits in the list.
#[rstest]
#[case::first(
    named_suite(1, TestKind::Secp256r1),
    named_suite(0, TestKind::Secp256r1)
)]
#[case::second(keyed(Version::V1), keyed(Version::V1))]
#[case::last(keyed(Version::V0), keyed(Version::V0))]
fn test_listener_runs_the_suite_the_dialer_used(#[case] dialed: Suite, #[case] used: Suite) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let accepted = vec![
        named_suite(0, TestKind::Secp256r1),
        keyed(Version::V1),
        keyed(Version::V0),
    ];
    let outcome = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        dialed,
        multi(key(1), 1, &kinds),
        accepted,
    );
    assert_connected(outcome, &key(0), &used);
}

/// Checks that a listener that accepts a keyed peer at V1 and at V2 runs the version the
/// dialer ran, whichever it prefers.
#[rstest]
fn test_listener_tells_v2_from_v1(
    #[values(Version::V1, Version::V2(0))] dialed: Version,
    #[values([Version::V1, Version::V2(0)], [Version::V2(0), Version::V1])] accepted: [Version; 2],
) {
    let kinds = [TestKind::Ed25519];
    let outcome = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        keyed(dialed),
        multi(key(1), 1, &kinds),
        accepted.map(keyed).to_vec(),
    );
    assert_connected(outcome, &key(0), &keyed(dialed));
}

/// Checks that a listener that accepts two labeled suites for one key and KEM, with schemes 3
/// and 7, runs the one whose scheme the dialer claims.
#[test]
fn test_listener_runs_the_claimed_scheme() {
    let kinds = [TestKind::Ed25519];
    let scheme = |scheme| Suite::named(key(0), X25519, scheme);
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![scheme(3), scheme(7)],
    );
    assert_connected(outcome, &label(0), &scheme(7));
}

/// Checks that a listener refuses a dialer whose claimed scheme no accepted suite runs, and
/// reads nothing past the prelude.
#[test]
fn test_listener_refuses_an_unaccepted_scheme() {
    let kinds = [TestKind::Ed25519];
    let ((dialed, listened), read) = counted(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![Suite::named(key(0), X25519, 3)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(7)))));

    // The prelude is a one-byte length prefix, a name, and a scheme byte.
    assert_eq!(read, 1 + Name::SIZE + 1);
}

/// Checks that a listener tells apart two labeled suites for one key and KEM that differ in record
/// version when they carry different scheme bytes, and that records pass in both directions.
#[test]
fn test_scheme_selects_the_record_version() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let suite = |peer, scheme, record| {
        cups::Suite::new(
            Suite::named(
                secp256r1::PrivateKey::from_seed(peer).public_key(),
                X25519,
                scheme,
            ),
            record,
        )
    };
    for (v3, v7) in [
        (cups::Version::V0, cups::Version::V1),
        (cups::Version::V1, cups::Version::V0),
    ] {
        let accepted = vec![suite(0, 3, v3), suite(0, 7, v7)];
        let (peer, used, delivered) = upgrade(
            Cups::<_, ChaCha20Poly1305>::new(multi(label(0), 0, &kinds)),
            label(1),
            suite(1, 7, v7),
            Cups::<_, ChaCha20Poly1305>::new(multi(label(1), 1, &kinds)),
            accepted.clone(),
        );
        assert_eq!(peer, label(0));
        assert_eq!(used, accepted[1]);
        delivered.unwrap();
    }
}

/// Checks that a relay cannot move a dialer to another scheme the listener accepts for the same
/// key and KEM. The relay rewrites the scheme byte of the prelude from 7 to 3, and the `Syn`
/// the dialer signed under scheme 7 fails under scheme 3.
#[test]
fn test_a_relay_cannot_change_the_scheme() {
    let kinds = [TestKind::Ed25519];
    let scheme = |scheme| Suite::named(key(0), X25519, scheme);
    let outcome = relayed(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![scheme(3), scheme(7)],
        |prelude| {
            assert_eq!(prelude[Name::SIZE], 7);
            prelude[Name::SIZE] = 3;
        },
    );
    assert_rejected(outcome);
}

/// Checks that a dialer that claims no scheme reaches only V0 and V1 suites, and a dialer that
/// claims one reaches only V2 suites with that scheme. A listener whose accepted suites match no
/// claim refuses the dialer before reading the `Syn`.
#[test]
fn test_claim_separates_v2_from_v0_and_v1() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let labeled_secp = Suite::named(secp256r1::PrivateKey::from_seed(0).public_key(), X25519, 1);

    // V0 and V1 dialers each connect under the keyed suite of their version.
    for version in [Version::V0, Version::V1] {
        let expected = keyed(version);
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            expected.clone(),
            multi(key(1), 1, &kinds),
            vec![labeled_secp.clone(), keyed(Version::V1), keyed(Version::V0)],
        );
        assert_connected(outcome, &key(0), &expected);
    }

    // A V2 dialer claims a scheme that no V0 or V1 suite runs.
    let ((dialed, listened), read) = counted(
        multi(key(0), 0, &kinds),
        key(1),
        keyed(Version::V2(5)),
        multi(key(1), 1, &kinds),
        vec![keyed(Version::V1), keyed(Version::V0)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(5)))));
    assert_eq!(read, 1 + Name::SIZE + 1);

    // A V1 dialer claims no scheme, and the only accepted suite runs V2.
    let ((dialed, listened), read) = counted(
        multi(key(0), 0, &kinds),
        key(1),
        keyed(Version::V1),
        multi(key(1), 1, &kinds),
        vec![Suite::named(key(0), X25519, 1)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(None))));
    assert_eq!(read, 1 + Name::SIZE);
}

/// Checks that [Sake::listen] takes a prelude of a name alone or of a name and a scheme byte to
/// the bouncer, and rejects one of any other length before it, with an error and no panic.
#[rstest]
// No bytes.
#[case::empty(0)]
// One byte short of a name.
#[case::short(Name::SIZE - 1)]
// A name. The listener then waits for a `Syn`, and the stream is closed.
#[case::name(Name::SIZE)]
// A name and a scheme byte that no accepted suite runs.
#[case::name_and_scheme(Name::SIZE + 1)]
// One byte more than a name and a scheme byte.
#[case::long(Name::SIZE + 2)]
fn test_listen_checks_the_prelude_length(#[case] len: usize) {
    // One byte more than the frame bound.
    const LONG: usize = Name::SIZE + 2;

    deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
        // Send a name cut or padded to `len` bytes, then close the stream.
        let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
        let (mut listener_sink, _dialer_stream) = mocks::Channel::init();
        let mut prelude = key(0).encode().to_vec();
        prelude.resize(len, 9);
        send_frame(&mut dialer_sink, prelude, u32::MAX)
            .await
            .unwrap();
        drop(dialer_sink);

        // Listen, and record whether the bouncer is asked about that name.
        let asked = AtomicBool::new(false);
        let result = multi(key(1), 1, &[TestKind::Ed25519])
            .listen(
                context,
                b"sake",
                |name| {
                    assert_eq!(name, key(0));
                    asked.store(true, Ordering::Relaxed);
                    async move { vec![(keyed(Version::V1), ())] }
                },
                &mut listener_stream,
                &mut listener_sink,
            )
            .await;

        // Only a prelude of a valid length reaches the bouncer.
        match len.checked_sub(Name::SIZE) {
            None => assert!(matches!(result, Err(Error::UnableToDecode(_)))),
            Some(0) => assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvFailed(_)))
            )),
            Some(1) => assert!(matches!(result, Err(Error::UnacceptedScheme(Some(9))))),
            Some(_) => assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvTooLarge(LONG)))
            )),
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            (Name::SIZE..LONG).contains(&len)
        );
    });
}

/// Checks that once a suite runs the claimed scheme, the listener reports the error of checking
/// the `Syn` under it and does not touch a suite of another scheme that cannot resolve.
#[test]
fn test_verification_error_outranks_a_resolution_error() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![
            Suite::named(key(2), X25519, 7),
            Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V1),
        ],
    );
    assert_rejected(outcome);
}

/// Wraps a configuration and counts the `Syn`s it is asked to check and the names it is
/// asked to compare with the key of its signer.
struct Counting {
    inner: Arc<dyn Mode>,
    listens: Arc<AtomicUsize>,
    asked: AtomicUsize,
}

impl Mode for Counting {
    fn keyed(&self, name: &[u8]) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        self.inner.keyed(name)
    }

    fn decode_key(&self, name: &[u8]) -> Result<Arc<dyn Any + Send + Sync>, Error> {
        self.inner.decode_key(name)
    }

    fn key_type(&self) -> TypeId {
        self.inner.key_type()
    }

    fn syn_size(&self) -> usize {
        self.inner.syn_size()
    }

    fn syn_ack_size(&self) -> usize {
        self.inner.syn_ack_size()
    }

    fn dial(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd) {
        self.inner.dial(rng, session, key)
    }

    fn listen(
        &self,
        rng: &mut dyn CryptoRng,
        session: Session<'_>,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenState, IoBuf), Error> {
        self.listens.fetch_add(1, Ordering::Relaxed);
        self.inner.listen(rng, session, key, syn)
    }

    fn signature_size(&self) -> usize {
        self.inner.signature_size()
    }

    fn sign(&self, namespace: &[u8], message: &[u8]) -> IoBuf {
        self.inner.sign(namespace, message)
    }

    fn verify(
        &self,
        key: &(dyn Any + Send + Sync),
        namespace: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.inner.verify(key, namespace, message, signature)
    }
}

/// Wraps the configuration of `handshake` for key type `P` and KEM `K` in [Counting], and
/// returns the count of `Syn`s it checks.
fn counting<P: 'static, K: 'static>(handshake: &mut Sake<Name>) -> Arc<AtomicUsize> {
    let id = Id::of::<P, K>();
    let listens = Arc::new(AtomicUsize::new(0));
    for (types, mode) in &mut handshake.modes {
        if *types == id.types {
            *mode = Arc::new(Counting {
                inner: mode.clone(),
                listens: listens.clone(),
                asked: AtomicUsize::default(),
            });
        }
    }
    listens
}

/// Checks that a listener checks the `Syn` only under the suite that carries the claimed scheme,
/// even when the configuration of another accepted suite sends a `Syn` of the same size.
#[test]
fn test_listener_checks_only_the_claimed_scheme() {
    assert_eq!(
        Syn::<ed25519::Signature, X25519>::SIZE,
        Syn::<secp256r1::Signature, X25519>::SIZE
    );
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let secp = |peer| secp256r1::PrivateKey::from_seed(peer).public_key();
    let mut listener = multi(label(1), 1, &kinds);
    let ed25519_checks = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let secp256r1_checks = counting::<secp256r1::PublicKey, X25519>(&mut listener);
    let accepted = vec![
        Suite::named(key(0), X25519, 3),
        Suite::named(secp(0), X25519, 7),
    ];
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(secp(1), X25519, 7),
        listener,
        accepted.clone(),
    );
    assert_connected(outcome, &label(0), &accepted[1]);
    assert_eq!(ed25519_checks.load(Ordering::Relaxed), 0);
    assert_eq!(secp256r1_checks.load(Ordering::Relaxed), 1);
}

/// Checks that under SAKE V2 a listener never probes past the first accepted suite matching the
/// claimed scheme byte.
#[test]
fn test_listener_v2_does_not_probe_duplicate_scheme() {
    let kinds = [TestKind::Ed25519];
    let mut listener = multi(label(1), 1, &kinds);
    let checks = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named(key(1), X25519, 7),
        listener,
        vec![
            Suite::named(key(2), X25519, 7),
            Suite::named(key(0), X25519, 7),
        ],
    );
    assert_rejected(outcome);
    assert_eq!(checks.load(Ordering::Relaxed), 1);
}

/// Checks that a listener that accepts a peer named by its key at V1 and at V2 checks the
/// `Syn` once, under the version the first frame claims, although it prefers the other. Both
/// peers run through [Counting], and the dialer checks no `Syn`.
#[rstest]
// The dialer claims a scheme byte and the listener prefers V1.
#[case::v2(Version::V2(7), Version::V1)]
// The dialer claims no scheme byte and the listener prefers V2.
#[case::v1(Version::V1, Version::V2(7))]
fn test_listener_checks_only_the_claimed_version(
    #[case] dialed: Version,
    #[case] preferred: Version,
) {
    // Count the `Syn`s each peer checks.
    let kinds = [TestKind::Ed25519];
    let mut dialer = multi(key(0), 0, &kinds);
    let dialer_checks = counting::<ed25519::PublicKey, X25519>(&mut dialer);
    let mut listener = multi(key(1), 1, &kinds);
    let listener_checks = counting::<ed25519::PublicKey, X25519>(&mut listener);

    // Dial under the version the listener prefers less.
    let accepted = vec![keyed(preferred), keyed(dialed)];
    let outcome = handshake(dialer, key(1), keyed(dialed), listener, accepted.clone());

    // The listener ran the dialed suite after one check.
    assert_connected(outcome, &key(0), &accepted[1]);
    assert_eq!(dialer_checks.load(Ordering::Relaxed), 0);
    assert_eq!(listener_checks.load(Ordering::Relaxed), 1);
}

/// Checks that resolving a suite compares the local name with the key of the signer only for
/// a keyed suite at V0 or V1, the one case the answer decides, and only once the peer's name
/// gives a key.
#[rstest]
#[case::labeled(named_suite(1, TestKind::Ed25519), key(1).encode().to_vec(), Some(Version::V2(0)), 0)]
#[case::keyed_v2(keyed(Version::V2(7)), key(1).encode().to_vec(), Some(Version::V2(7)), 0)]
#[case::keyed_v1(keyed(Version::V1), key(1).encode().to_vec(), Some(Version::V1), 1)]
#[case::invalid_peer(keyed(Version::V1), vec![0; 3], None, 0)]
fn test_resolve_asks_for_the_local_key_only_when_it_decides(
    #[case] suite: Suite,
    #[case] peer: Vec<u8>,
    #[case] expected: Option<Version>,
    #[case] asked: usize,
) {
    let handshake = Sake::new(key(0), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
        .with(ed25519::PrivateKey::from_seed(0), X25519);
    let mode = Counting {
        inner: handshake.mode(&suite.id).unwrap().clone(),
        listens: Arc::default(),
        asked: AtomicUsize::default(),
    };
    let resolved = suite.resolve(&mode, &key(0).encode(), &peer);
    assert_eq!(resolved.ok().map(|(_, version)| version), expected);
    assert_eq!(mode.asked.load(Ordering::Relaxed), asked);
}

/// Returns a [Sake] handshake of `peer` under `name` over Ed25519 and X25519.
fn stock<N>(name: N, peer: u64) -> Sake<N> {
    Sake::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
        .with(ed25519::PrivateKey::from_seed(peer), X25519)
}

/// Checks that a multi-configuration peer and a single-configuration peer, each named by a label,
/// connect under labeled suites, whichever side dials.
#[test]
fn test_labeled_peers_connect_with_sake() {
    let kinds = [TestKind::Secp256r1, TestKind::Ed25519];
    let suite = |peer| named_suite(peer, TestKind::Ed25519);

    // The multi-configuration peer dials.
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        suite(1),
        stock(label(1), 1),
        vec![suite(0)],
    );
    assert_connected(outcome, &label(0), &suite(0));

    // The single-configuration peer dials.
    let outcome = handshake(
        stock(label(1), 1),
        label(0),
        suite(0),
        multi(label(0), 0, &kinds),
        vec![suite(1)],
    );
    assert_connected(outcome, &label(1), &suite(1));
}

/// A way to have a connection filed under a name its peer never used, given two names that
/// are registered with one key.
#[derive(Clone, Copy, Debug)]
enum Relay {
    /// The dialer dials a label that was registered with the listener's key. Its frames
    /// reach the listener unchanged.
    Dialed,
    /// The dialer dials the listener by its label. The relay replaces the name the dialer
    /// claims with a label that was registered with the dialer's key.
    Claimed,
    /// The listener is named by a label. The dialer, named by its key, dials the listener's
    /// key as a name, registered as a keyed peer at V1. Its frames reach the listener
    /// unchanged.
    Squatted,
}

/// Runs a relayed handshake from peer 0 to peer 1.
fn relay(relay: Relay) -> Outcome<(), Name> {
    // Name the peers, the name the dialer dials, and the name the relay claims.
    let third = label(9);
    let (dialer, listener, dialed, claim) = match relay {
        Relay::Dialed => (label(0), label(1), third, None),
        Relay::Claimed => (label(0), label(1), label(1), Some(third)),
        Relay::Squatted => (key(0), label(1), key(1), None),
    };

    // The relay replaces the name in the dialer's prelude with the claim, if any.
    let rewrite = move |prelude: &mut Vec<u8>| {
        if let Some(claim) = claim {
            let claim = claim.encode();
            prelude[..claim.len()].copy_from_slice(&claim);
        }
    };

    // The dialer registers the dialed name with the listener's key, and the listener
    // registers the claimed name with the dialer's key.
    let (toward, from) = if matches!(relay, Relay::Squatted) {
        (keyed(Version::V1), keyed(Version::V1))
    } else {
        (
            Suite::named(key(1), X25519, 0),
            Suite::named(key(0), X25519, 0),
        )
    };
    let (dialing, listening) = relayed(
        stock(dialer, 0),
        dialed,
        toward,
        stock(listener, 1),
        vec![from],
        rewrite,
    );
    (
        dialing,
        listening.map(|(name, _, transcript)| (name, (), transcript)),
    )
}

/// Checks that a handshake relayed between two names that share a key is rejected at the
/// listener's first check. The first relay fails only if the listener's name is committed,
/// the second only if the dialer's is, and the third only if a peer named by a label refuses
/// V1 before it reads the `Syn`.
#[rstest]
fn test_a_relay_between_names_is_rejected(
    #[values(Relay::Dialed, Relay::Claimed, Relay::Squatted)] kind: Relay,
) {
    let outcome = relay(kind);
    if matches!(kind, Relay::Squatted) {
        assert!(outcome.0.is_err());
        assert!(matches!(outcome.1, Err(Error::UnableToDecode(_))));
    } else {
        assert_rejected(outcome);
    }
}

/// Checks that transport V1 handshakes accept a name carrying another key type's canonical
/// bytes (for opaque-name `lookup` rollouts), while legacy `sign`/`verify` require `N` to match
/// the configuration's public key type so untagged discovery records keep one signature width.
#[test]
fn test_a_peer_is_keyed_per_configuration() {
    // Names are standard secp256r1 keys. A recoverable key has the same encoding but a different
    // type and signature width.
    type Wide = secp256r1::PublicKey;
    let name = |key: recoverable::PublicKey| Wide::decode(Copying(&key.encode())).unwrap();
    let signer = recoverable::PrivateKey::from_seed;
    let v1_recoverable = Suite::keyed::<recoverable::PublicKey, _>(X25519, Version::V1);
    let dialer = || {
        Sake::new(
            name(signer(0).public_key()),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
        )
        .with(signer(0), X25519)
    };

    // Transport V1 succeeds when the name bytes equal the recoverable key.
    let listener = Sake::new(
        name(signer(1).public_key()),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
    )
    .with(signer(1), X25519);
    let (dialed, listened) = handshake(
        dialer(),
        name(signer(1).public_key()),
        v1_recoverable.clone(),
        listener,
        vec![v1_recoverable.clone()],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());

    // Legacy record sign/verify reject V1 when the signer's key type differs from N.
    let d = dialer();
    assert!(d.sign(&v1_recoverable, NAMESPACE, b"msg").is_none());
    let raw_sig = signer(0).sign(NAMESPACE, b"msg").encode();
    assert!(!d.verify(
        &name(signer(0).public_key()),
        &v1_recoverable,
        NAMESPACE,
        b"msg",
        raw_sig.as_ref(),
    ));

    // V2 connects under recoverable::PublicKey even when N is secp256r1::PublicKey.
    let standard = secp256r1::PrivateKey::from_seed(2);
    let make_listener = || -> Sake<Wide> {
        Sake::new(standard.public_key(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
            .with(standard.clone(), X25519)
            .with(signer(1), X25519)
    };
    let v2_suite = Suite::keyed::<recoverable::PublicKey, _>(X25519, Version::V2(0));
    let (dialed, listened) = handshake(
        dialer(),
        standard.public_key(),
        Suite::named(signer(1).public_key(), X25519, 0),
        make_listener(),
        vec![v2_suite],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());

    // Under the matching public key type (standard::PublicKey), V1 succeeds when named by key.
    let std_a = secp256r1::PrivateKey::from_seed(10);
    let std_b = secp256r1::PrivateKey::from_seed(11);
    let v1_standard = Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V1);
    let (dialed, listened) = handshake(
        Sake::new(std_a.public_key(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE).with(std_a, X25519),
        std_b.public_key(),
        v1_standard.clone(),
        Sake::new(std_b.public_key(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE).with(std_b, X25519),
        vec![v1_standard],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());
}

/// Checks that a keyed suite for a name that is not the encoding of a key fails without a
/// panic, whether the peer that holds it dials or listens.
#[rstest]
fn test_a_keyed_name_must_be_a_key(#[values(false, true)] secp_over_ed25519: bool) {
    // A secp256r1 key is longer than an Ed25519 name, and an Ed25519 key than a number.
    let run = |dial: bool| -> (Result<Transcript, Error>, bool) {
        if secp_over_ed25519 {
            let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
            let unnamed = Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V2(0));
            let (dialed, accepted) = if dial {
                (unnamed, named_suite(0, TestKind::Secp256r1))
            } else {
                (named_suite(1, TestKind::Secp256r1), unnamed)
            };
            let (dialing, listening) = handshake(
                multi(key(0), 0, &kinds),
                key(1),
                dialed,
                multi(key(1), 1, &kinds),
                vec![accepted],
            );
            let undecodable = matches!(listening, Err(Error::UnableToDecode(_)));
            return (dialing, undecodable);
        }
        let unnamed = Suite::keyed::<ed25519::PublicKey, _>(X25519, Version::V2(0));
        let (dialed, accepted) = if dial {
            (unnamed, Suite::named(key(0), X25519, 0))
        } else {
            (Suite::named(key(1), X25519, 0), unnamed)
        };
        let (dialing, listening) = handshake(
            stock(U64::new(0), 0),
            U64::new(1),
            dialed,
            stock(U64::new(1), 1),
            vec![accepted],
        );
        let undecodable = matches!(listening, Err(Error::UnableToDecode(_)));
        (dialing, undecodable)
    };

    // The dialer cannot resolve the suite.
    let (dialed, undecodable) = run(true);
    assert!(matches!(dialed, Err(Error::UnableToDecode(_))));
    assert!(!undecodable);

    // The listener cannot resolve the only suite it accepts.
    let (dialed, undecodable) = run(false);
    assert!(dialed.is_err());
    assert!(undecodable);
}

/// Checks that a suite with no local configuration fails with [Error::Unsupported] on the side
/// that lacks it, whether that side dials or listens (including when mixed with configured
/// suites in the listener's bouncer list).
#[test]
fn test_unconfigured_suite_is_unsupported() {
    let both = [TestKind::Ed25519, TestKind::Secp256r1];

    // The dialer holds no Secp256r1 configuration.
    let (dialed, listened) = handshake(
        multi(key(0), 0, &[TestKind::Ed25519]),
        key(1),
        named_suite(1, TestKind::Secp256r1),
        multi(key(1), 1, &both),
        vec![named_suite(0, TestKind::Secp256r1)],
    );
    assert!(matches!(dialed, Err(Error::Unsupported)));
    assert!(matches!(listened, Err(Error::Frame(_))));

    // The listener holds no Secp256r1 configuration.
    let (dialed, listened) = handshake(
        multi(key(0), 0, &both),
        key(1),
        named_suite(1, TestKind::Secp256r1),
        multi(key(1), 1, &[TestKind::Ed25519]),
        vec![named_suite(0, TestKind::Secp256r1)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::Unsupported)));

    // A mixed bouncer list containing an unconfigured suite fails with Unsupported immediately.
    let (dialed, listened) = handshake(
        multi(key(0), 0, &both),
        key(1),
        keyed(Version::V1),
        multi(key(1), 1, &[TestKind::Ed25519]),
        vec![named_suite(0, TestKind::Secp256r1), keyed(Version::V1)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::Unsupported)));
}

/// Checks that a listener connects a dialer that ran V2 under its Ed25519 key when the suite
/// it accepts selects that key at V2, and that the handshake fails on both sides when the
/// accepted suite selects another configuration, another version, or another key.
#[rstest]
#[case::same_key(named_suite(0, TestKind::Ed25519), true)]
#[case::configuration(named_suite(0, TestKind::Secp256r1), false)]
#[case::version(keyed(Version::V0), false)]
#[case::key(named_suite(2, TestKind::Ed25519), false)]
fn test_listener_rejects_a_suite_it_does_not_accept(
    #[case] accepted: Suite,
    #[case] connects: bool,
) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let (dialed, listened) = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        keyed(Version::V2(0)),
        multi(key(1), 1, &kinds),
        vec![accepted],
    );
    assert_eq!(dialed.is_ok(), connects);
    assert_eq!(listened.is_ok(), connects);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod ml_kem_tests {
    use super::*;
    use commonware_codec::varint::UInt;

    /// Returns the handshake of `peer` under `name` with an X25519 and a `kem` configuration
    /// for its Ed25519 key.
    fn two_kems<K: Kem>(name: Name, peer: u64, kem: K) -> Sake<Name> {
        Sake::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
            .with(ed25519::PrivateKey::from_seed(peer), X25519)
            .with(ed25519::PrivateKey::from_seed(peer), kem)
    }

    /// Checks that the KEM of a suite tells apart two configurations with one key type. A listener
    /// that accepts only the X25519 suite refuses to read the larger ML-KEM-768 Syn.
    #[rstest]
    #[case::same_kem(true)]
    #[case::other_kem(false)]
    fn test_kem_selects_the_configuration(#[case] same: bool) {
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _>(MlKem768, Version::V1);
        let accepted = if same {
            post_quantum.clone()
        } else {
            keyed(Version::V1)
        };
        let outcome = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            post_quantum,
            two_kems(key(1), 1, MlKem768),
            vec![accepted.clone()],
        );
        if same {
            assert_connected(outcome, &key(0), &accepted);
        } else {
            assert!(outcome.0.is_err());
            assert!(matches!(outcome.1, Err(Error::Frame(_))));
        }
    }

    /// Checks that a listener fails to decode a Syn that is not the size any accepted
    /// configuration sends. The listener accepts only the ML-KEM-768 suite, whose Syn bounds the
    /// frame it reads, and the dialer sends the shorter X25519 Syn.
    #[test]
    fn test_listener_rejects_a_syn_of_another_size() {
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _>(MlKem768, Version::V1);
        let (dialed, listened) = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            keyed(Version::V1),
            two_kems(key(1), 1, MlKem768),
            vec![post_quantum],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::UnableToDecode(_))));
    }

    /// Checks that a listener rejects the length prefix of a Syn larger than any accepted
    /// configuration sends, without waiting for its body. The dialer sends its name and only the
    /// prefix of an ML-KEM-768 Syn, and the listener accepts only the X25519 suite.
    #[test]
    fn test_listener_rejects_an_oversized_syn_prefix() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (mut listener_sink, _dialer_stream) = mocks::Channel::init();

            // Send the name and the prefix of the Syn, and keep the channel open.
            send_handshake_frame(&mut dialer_sink, key(0))
                .await
                .unwrap();
            let size = Syn::<ed25519::Signature, MlKem768>::SIZE;
            dialer_sink
                .send(IoBuf::from(UInt(frame_size(size)).encode()))
                .await
                .unwrap();

            let result = two_kems(key(1), 1, MlKem768)
                .listen(
                    context,
                    b"sake",
                    |_| async move { vec![(keyed(Version::V1), ())] },
                    &mut listener_stream,
                    &mut listener_sink,
                )
                .await;
            assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvTooLarge(n))) if n == size
            ));
        });
    }

    /// Checks that a listener that accepts suites whose Syns differ in size runs the less preferred
    /// one when the dialer used it. The listener reads a Syn of either size, so the order of the
    /// accepted suites does not decide which KEM it can run.
    #[rstest]
    // The listener prefers ML-KEM-768, and the dialer runs X25519 with the smaller Syn.
    #[case::smaller_syn(false)]
    // The listener prefers X25519, and the dialer runs ML-KEM-768 with the larger Syn.
    #[case::larger_syn(true)]
    fn test_listener_runs_a_less_preferred_kem(#[case] post_quantum: bool) {
        // Put the dialer's suite second in the listener's preference order.
        let classical = keyed(Version::V1);
        let quantum = Suite::keyed::<ed25519::PublicKey, _>(MlKem768, Version::V1);
        let (dialed, preferred) = if post_quantum {
            (quantum, classical)
        } else {
            (classical, quantum)
        };
        let outcome = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            dialed.clone(),
            two_kems(key(1), 1, MlKem768),
            vec![preferred, dialed.clone()],
        );
        assert_connected(outcome, &key(0), &dialed);
    }
}

/// Checks that suites compare by configuration, kind, and version or key.
#[test]
fn test_suite_equality() {
    assert_eq!(keyed(Version::V1), keyed(Version::V1));
    assert_ne!(keyed(Version::V0), keyed(Version::V1));
    assert_ne!(keyed(Version::V1), keyed(Version::V2(0)));
    assert_ne!(keyed(Version::V2(1)), keyed(Version::V2(2)));
    assert_ne!(
        keyed(Version::V1),
        Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V1)
    );

    // A labeled suite is never a keyed one, even for the same key type.
    let ed25519 = named_suite(0, TestKind::Ed25519);
    assert_eq!(ed25519, named_suite(0, TestKind::Ed25519));
    assert_ne!(ed25519, named_suite(1, TestKind::Ed25519));
    assert_ne!(ed25519, named_suite(0, TestKind::Secp256r1));
    assert_ne!(ed25519, keyed(Version::V1));

    // Suites that differ in the KEM alone are different suites.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        assert_ne!(
            keyed(Version::V1),
            Suite::keyed::<ed25519::PublicKey, _>(MlKem768, Version::V1)
        );
        assert_ne!(ed25519, Suite::named(key(0), MlKem768, 0));
    }

    // Labeled suites that differ in the scheme alone are different suites.
    assert_ne!(ed25519, Suite::named(key(0), X25519, 1));
}

/// Checks that `Debug` tells apart, as a log must, suites that differ in the key type or
/// version of a keyed suite, in the key or scheme of a labeled one, or in the KEM.
#[test]
fn test_suite_debug() {
    let shown = |suite: &Suite| format!("{suite:?}");

    // A keyed suite shows its version, and differs by key type, version and KEM.
    let version = Version::V2(7);
    let suite = shown(&keyed(version));
    assert!(suite.starts_with("Keyed {"), "{suite}");
    assert!(suite.contains("version: V2(7)"), "{suite}");
    assert_ne!(suite, shown(&keyed(Version::V2(8))));
    assert_ne!(
        suite,
        shown(&Suite::keyed::<secp256r1::PublicKey, _>(X25519, version))
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert_ne!(
        suite,
        shown(&Suite::keyed::<ed25519::PublicKey, _>(MlKem768, version))
    );

    // A labeled suite shows its key and scheme, and differs by key, scheme and KEM.
    let suite = shown(&Suite::named(key(0), X25519, 7));
    assert!(suite.starts_with("Named {"), "{suite}");
    assert!(suite.contains(&hex(&key(0).encode())), "{suite}");
    assert!(suite.contains("scheme: 7"), "{suite}");
    assert_ne!(suite, shown(&Suite::named(key(1), X25519, 7)));
    assert_ne!(suite, shown(&Suite::named(key(0), X25519, 8)));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert_ne!(suite, shown(&Suite::named(key(0), MlKem768, 7)));
}

/// Checks that a configuration cannot be added twice.
#[test]
#[should_panic(expected = "must be added at most once")]
fn test_configuration_is_added_once() {
    let _ = multi(key(0), 0, &[TestKind::Ed25519, TestKind::Ed25519]);
}

const NAMESPACE: &[u8] = b"multi_signatures";
const MESSAGE: &[u8] = b"message";

/// Checks that a signature made for a suite verifies under the key that suite gives the peer
/// and under no other: not for another message, under a suite that gives another key, or under
/// a suite of the other configuration with the same peer's key.
#[rstest]
fn test_signature_verifies_under_its_configuration(
    #[values(TestKind::Ed25519, TestKind::Secp256r1)] kind: TestKind,
) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let other = match kind {
        TestKind::Ed25519 => TestKind::Secp256r1,
        TestKind::Secp256r1 => TestKind::Ed25519,
    };
    let signer = multi(label(0), 0, &kinds);
    let verifier = multi(label(1), 1, &kinds);

    // The signature verifies under the suite it was made for.
    let suite = named_suite(0, kind);
    let signature = signer.sign(&suite, NAMESPACE, MESSAGE).unwrap();
    assert!(verifier.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!verifier.verify(&label(0), &suite, NAMESPACE, b"other", signature.as_ref()));

    // A suite that gives another key, or selects the other configuration, rejects it.
    assert!(!verifier.verify(
        &label(0),
        &named_suite(2, kind),
        NAMESPACE,
        MESSAGE,
        signature.as_ref()
    ));
    assert!(!verifier.verify(
        &label(0),
        &named_suite(0, other),
        NAMESPACE,
        MESSAGE,
        signature.as_ref()
    ));
}

/// Checks that a keyed suite verifies under the key the name encodes, and rejects a name that
/// is another key or is not a key of the configuration's type.
#[test]
fn test_keyed_signature_verifies_under_the_name() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let signer = multi(key(0), 0, &kinds);
    let verifier = multi(key(1), 1, &kinds);
    let suite = keyed(Version::V1);
    let signature = signer.sign(&suite, NAMESPACE, MESSAGE).unwrap();
    assert!(verifier.verify(&key(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!verifier.verify(&key(2), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(verifier.verify_keyed(&key(0), NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!verifier.verify_keyed(&key(2), NAMESPACE, MESSAGE, signature.as_ref()));

    // Legacy V0/V1 sign rejects a keyed suite when the local peer is not named by that key.
    let labeled = multi(label(0), 0, &kinds);
    assert!(labeled.sign(&suite, NAMESPACE, MESSAGE).is_none());

    // An Ed25519 name is not a secp256r1 key: V1 sign returns None, and V2 verify rejects it.
    let secp_v1 = Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V1);
    assert!(signer.sign(&secp_v1, NAMESPACE, MESSAGE).is_none());
    let secp_v2 = Suite::keyed::<secp256r1::PublicKey, _>(X25519, Version::V2(1));
    let signature = signer.sign(&secp_v2, NAMESPACE, MESSAGE).unwrap();
    assert!(!verifier.verify(&key(0), &secp_v2, NAMESPACE, MESSAGE, signature.as_ref()));
}

/// Checks that a handshake without the configuration a suite selects neither signs nor
/// verifies under it.
#[test]
fn test_signature_needs_the_configuration() {
    let full = multi(label(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1]);
    let partial = multi(label(1), 1, &[TestKind::Ed25519]);
    let suite = named_suite(0, TestKind::Secp256r1);
    assert!(partial.sign(&suite, NAMESPACE, MESSAGE).is_none());
    let signature = full.sign(&suite, NAMESPACE, MESSAGE).unwrap();
    assert!(full.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!partial.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
}

/// Checks that encoded signatures match the signer's width and that `max_signature_size` and
/// `keyed_signature_size` report the configured widths regardless of insertion order.
#[rstest]
fn test_signature_width_follows_the_suite(#[values(false, true)] ml_dsa_first: bool) {
    type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
    let ed25519_signer = ed25519::PrivateKey::from_seed(0);
    let ml_dsa_signer = MlDsa::from_seed(0);
    let handshake = Sake::new(label(0), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
    let handshake = if ml_dsa_first {
        handshake
            .with(ml_dsa_signer.clone(), X25519)
            .with(ed25519_signer.clone(), X25519)
    } else {
        handshake
            .with(ed25519_signer.clone(), X25519)
            .with(ml_dsa_signer.clone(), X25519)
    };
    let ed25519_suite = Suite::named(ed25519_signer.public_key(), X25519, 0);
    let ml_dsa_suite = Suite::named(ml_dsa_signer.public_key(), X25519, 1);
    let widths = [
        (&ed25519_suite, ed25519::Signature::SIZE),
        (&ml_dsa_suite, ml_dsa::Signature::<ml_dsa::MlDsa65>::SIZE),
    ];
    assert_eq!(handshake.max_signature_size(), widths[1].1);
    assert_eq!(
        handshake.keyed_signature_size(),
        Some(ed25519::Signature::SIZE)
    );

    for (suite, width) in widths {
        let signature = handshake.sign(suite, NAMESPACE, MESSAGE).unwrap();
        assert_eq!(signature.len(), width);
        assert!(handshake.verify(&label(0), suite, NAMESPACE, MESSAGE, signature.as_ref()));
    }
    let signature = handshake.sign(&ed25519_suite, NAMESPACE, MESSAGE).unwrap();
    assert_eq!(
        signature.as_ref(),
        ed25519_signer.sign(NAMESPACE, MESSAGE).encode().as_ref()
    );
}

/// Checks [Suite::scheme] across keyed V0/V1/V2 and named suites.
#[test]
fn test_scheme() {
    let ed_other = ed25519::PrivateKey::from_seed(1);
    let secp = secp256r1::PrivateKey::from_seed(0);

    assert_eq!(
        Suite::keyed::<ed25519::PublicKey, _>(X25519, Version::V0).scheme(),
        None
    );
    assert_eq!(
        Suite::keyed::<ed25519::PublicKey, _>(X25519, Version::V1).scheme(),
        None
    );
    assert_eq!(
        Suite::keyed::<ed25519::PublicKey, _>(X25519, Version::V2(4)).scheme(),
        Some(4)
    );
    assert_eq!(
        Suite::named(ed_other.public_key(), X25519, 3).scheme(),
        Some(3)
    );
    assert_eq!(Suite::named(secp.public_key(), X25519, 7).scheme(), Some(7));
}

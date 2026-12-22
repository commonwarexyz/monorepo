use super::*;
use crate::{
    Entry as _, Handshake as _, SakeCups, SakeCupsSuite,
    cups::{self, Cups},
    sake::{
        KeyedVersion::{V0, V1},
        X25519,
        test_utils::{
            Outcome, Paired, admitted, counted, handshake, paired, relayed, upgrade, upgrade_paired,
        },
    },
    utils::codec::Error as FrameError,
};
use commonware_codec::Copying;
use commonware_cryptography::{
    ChaCha20Poly1305, Keccak256, Sha3_256, ed25519,
    handshake::sake::Error as HandshakeError,
    secp256r1::{recoverable, standard as secp256r1},
    transcript::Version as Framing,
};
use commonware_cryptography_blake3::Blake3 as NativeBlake3;
use commonware_cryptography_keccak::{Keccak256 as NativeKeccak256, Sha3_256 as NativeSha3_256};
use commonware_cryptography_ml_dsa as ml_dsa;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use commonware_cryptography_ml_kem::MlKem768;
use commonware_math::algebra::Random;
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Error as RuntimeError, Runner as _, Supervisor as _, deterministic, mocks, tokio,
};
use commonware_utils::{NZUsize, sync::Mutex, test_rng};
use futures::join;
use rstest::rstest;
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread::{self, ThreadId},
};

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

fn multi_identity(name: Name, peer: u64, kinds: &[TestKind]) -> Identity<Name> {
    let mut identity = Identity::new(name);
    for kind in kinds {
        identity = match kind {
            TestKind::Ed25519 => {
                identity.with::<Blake3>(ed25519::PrivateKey::from_seed(peer), X25519)
            }
            TestKind::Secp256r1 => {
                identity.with::<Blake3>(secp256r1::PrivateKey::from_seed(peer), X25519)
            }
        };
    }
    identity
}

/// Returns the handshake of `peer` under `name` with a configuration for each of `kinds`.
fn multi(name: Name, peer: u64, kinds: &[TestKind]) -> Sake<Name> {
    Sake::new(
        multi_identity(name, peer, kinds),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    )
}

/// Returns the suite of a peer named by its Ed25519 key at `version`.
fn keyed(version: KeyedVersion) -> Suite {
    Suite::keyed::<ed25519::PublicKey, _, Blake3>(X25519, version)
}

/// Returns the suite of a peer whose name is a label for the `kind` key of `peer`.
fn named_suite(peer: u64, kind: TestKind) -> Suite {
    match kind {
        TestKind::Ed25519 => Suite::named::<_, _, Blake3>(key(peer), X25519, 0),
        TestKind::Secp256r1 => Suite::named::<_, _, Blake3>(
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

/// Builds a transport and the suite it uses to contact the other peer.
fn endpoint<H: Hasher>(
    local: u64,
    peer: u64,
    keyed_version: Option<KeyedVersion>,
    record: cups::Version,
) -> (SakeCups<Name, ChaCha20Poly1305>, SakeCupsSuite) {
    // Both peers use Ed25519 over X25519 and the same registry entry.
    let signer = ed25519::PrivateKey::from_seed(local);
    let identity = Identity::new(signer.public_key()).with::<H>(signer, X25519);
    let transport = SakeCups::new(Sake::new(
        identity,
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    ));

    // Only the V2 entry carries the peer's key.
    let suite = keyed_version.map_or_else(
        || {
            transport
                .named::<Name, _, H>(X25519, 7, record)
                .suite(&key(peer))
        },
        |version| {
            transport
                .keyed::<Name, _, H>(X25519, version, record)
                .suite(&())
        },
    );
    (transport, suite)
}

/// Matching peers authenticate and open a record in each direction.
#[rstest]
// Both peers use the original Keccak padding.
#[case::keccak256(PhantomData::<(Keccak256, Keccak256)>)]
// Both peers use FIPS 202 padding.
#[case::sha3_256(PhantomData::<(Sha3_256, Sha3_256)>)]
// BLAKE3 must produce the same keyed branches across providers.
#[case::native_blake3(PhantomData::<(Blake3, NativeBlake3)>)]
// The native Keccak dialer must agree with the listener's digest and expander.
#[case::native_keccak256(PhantomData::<(NativeKeccak256, Keccak256)>)]
// The native SHA3 listener must also open records from the other provider.
#[case::native_sha3_256(PhantomData::<(Sha3_256, NativeSha3_256)>)]
fn test_sake_cups_transcript_hasher<D: Hasher, L: Hasher>(
    #[case] _hashers: PhantomData<(D, L)>,
    #[values(Some(V0), Some(V1), None)] keyed_version: Option<KeyedVersion>,
    #[values(cups::Version::V0, cups::Version::V1)] record: cups::Version,
) {
    // Construct each suite on the peer that uses it.
    let (dialer, dialed) = endpoint::<D>(0, 1, keyed_version, record);
    let (listener, accepted) = endpoint::<L>(1, 0, keyed_version, record);

    // Verify the authenticated name and suite as well as both traffic keys.
    let (name, used, delivered) = upgrade(dialer, key(1), dialed, listener, vec![accepted.clone()]);
    assert_eq!(name, key(0));
    assert_eq!(used, accepted);
    delivered.unwrap();
}

/// One listener serves the same key and KEM under two different transcript hashers.
#[test]
fn test_suite_selects_transcript_hasher() {
    // Register the same local key twice. Each configuration caches its own V2 key hash.
    let signer = ed25519::PrivateKey::from_seed(1);
    let identity = Identity::new(signer.public_key())
        .with::<Blake3>(signer.clone(), X25519)
        .with::<Sha3_256>(signer, X25519);
    let listener = SakeCups::<_, ChaCha20Poly1305>::new(Sake::new(
        identity,
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    ));
    let record = cups::Version::V1;
    let old = listener
        .named::<Name, _, Blake3>(X25519, 6, record)
        .suite(&key(0));
    let new = listener
        .named::<Name, _, Sha3_256>(X25519, 7, record)
        .suite(&key(0));

    // A single-suite peer can dial either entry while the listener prefers the newer one.
    let first = SakeCups::new(multi(key(0), 0, &[TestKind::Ed25519]));
    let first_suite = first
        .named::<Name, _, Blake3>(X25519, 6, record)
        .suite(&key(1));
    let (next, next_suite) = endpoint::<Sha3_256>(0, 1, None, record);
    for (dialer, dialed, expected) in [(first, first_suite, &old), (next, next_suite, &new)] {
        let (_, used, delivered) = upgrade(
            dialer,
            key(1),
            dialed,
            listener.clone(),
            vec![new.clone(), old.clone()],
        );
        assert_eq!(&used, expected);
        delivered.unwrap();
    }
}

/// A hasher mismatch changes the first signature and, under V2, the preceding key hashes.
#[rstest]
// A Keccak-256 dialer cannot fall back to the default.
#[case::keccak_and_blake3(PhantomData::<(Keccak256, Blake3)>)]
// A SHA3-256 dialer cannot fall back to the default either.
#[case::sha3_and_blake3(PhantomData::<(Sha3_256, Blake3)>)]
// Sharing the SHAKE256 expander does not make the signed summaries interchangeable.
#[case::keccak_and_sha3(PhantomData::<(Keccak256, Sha3_256)>)]
fn test_transcript_hasher_mismatch<D: Hasher, L: Hasher>(
    #[case] _hashers: PhantomData<(D, L)>,
    #[values(Some(V0), Some(V1), None)] keyed_version: Option<KeyedVersion>,
) {
    // Change only the listener's hasher.
    let (dialer, dialed) = endpoint::<D>(0, 1, keyed_version, cups::Version::V1);
    let (listener, accepted) = endpoint::<L>(1, 0, keyed_version, cups::Version::V1);
    let (outcome, read) = counted(
        dialer.handshake,
        key(1),
        dialed.handshake().clone(),
        listener.handshake,
        vec![accepted.handshake().clone()],
    );

    // V0 and V1 peers check the Syn. A V2 listener stops at the claim.
    if keyed_version.is_some() {
        assert_rejected(outcome);
    } else {
        assert!(outcome.0.is_err());
        assert!(matches!(outcome.1, Err(Error::UnacceptedKey)));
        assert_eq!(read, 1 + Name::SIZE + Claim::SIZE);
    }
}

/// A relay can recompute both public V2 key hashes, but cannot translate the signed transcript.
#[rstest]
// The dialer signs a Keccak-256 summary before the relay substitutes BLAKE3 hashes.
#[case::keccak256(PhantomData::<Keccak256>)]
// The listener also rejects a signature over a SHA3-256 summary.
#[case::sha3_256(PhantomData::<Sha3_256>)]
fn test_v2_rehashed_claim_fails_signature<H: Hasher>(#[case] _dialer: PhantomData<H>) {
    // The dialer and listener agree on the names, keys and scheme byte.
    let (dialer, dialed) = endpoint::<H>(0, 1, None, cups::Version::V1);
    let (listener, accepted) = endpoint::<Blake3>(1, 0, None, cups::Version::V1);

    // Substitute the hashes the listener expects so it reaches the Syn signature check.
    let outcome = relayed(
        dialer.handshake,
        key(1),
        dialed.handshake().clone(),
        listener.handshake,
        vec![accepted.handshake().clone()],
        0,
        |prelude| {
            let claim = Claim {
                scheme: 7,
                dialer: key_hash::<Blake3>(&key(0).encode()),
                listener: key_hash::<Blake3>(&key(1).encode()),
            };
            prelude[Name::SIZE..].copy_from_slice(&claim.encode());
        },
    );
    assert_rejected(outcome);
}

/// Checks that a multi-configuration peer and a single-configuration peer, each named by its key,
/// connect at both V0 and V1, whichever dials.
#[rstest]
fn test_keyed_peers_connect_at_each_version(
    #[values(V0, V1)] version: KeyedVersion,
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

/// Checks that a peer named by a label connects to a peer named by its key under a V2 suite
/// that carries that key, and rejects a keyed suite at V0 or V1.
#[rstest]
fn test_named_peer_requires_v2_for_keyed_peer(
    #[values(Some(V0), Some(V1), None)] keyed_version: Option<KeyedVersion>,
    #[values(false, true)] label_dials: bool,
) {
    let kinds = [TestKind::Ed25519];
    let by_label = multi(label(0), 0, &kinds);
    let by_key = multi(key(1), 1, &kinds);

    // V2 carries the key in the suite. V0 and V1 take it from the name.
    let of_key = keyed_version.map_or_else(|| named_suite(1, TestKind::Ed25519), keyed);
    let expects_ok = keyed_version.is_none();
    if label_dials {
        let outcome = handshake(
            by_label,
            key(1),
            of_key,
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
            vec![of_key.clone()],
        );
        if expects_ok {
            assert_connected(outcome, &key(1), &of_key);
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
#[case::second(keyed(V1), keyed(V1))]
#[case::last(keyed(V0), keyed(V0))]
fn test_listener_runs_the_suite_the_dialer_used(#[case] dialed: Suite, #[case] used: Suite) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let accepted = vec![named_suite(0, TestKind::Secp256r1), keyed(V1), keyed(V0)];
    let outcome = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        dialed,
        multi(key(1), 1, &kinds),
        accepted,
    );
    assert_connected(outcome, &key(0), &used);
}

/// Checks that a listener that accepts a peer named by its key at V1 and at V2 runs the version
/// the dialer ran, whichever it prefers.
#[rstest]
fn test_listener_tells_v2_from_v1(
    #[values(false, true)] v2: bool,
    #[values(false, true)] prefers_v2: bool,
) {
    let kinds = [TestKind::Ed25519];
    let suite = |peer, v2: bool| {
        if v2 {
            named_suite(peer, TestKind::Ed25519)
        } else {
            keyed(V1)
        }
    };
    let outcome = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        suite(1, v2),
        multi(key(1), 1, &kinds),
        [prefers_v2, !prefers_v2].map(|v2| suite(0, v2)).to_vec(),
    );
    assert_connected(outcome, &key(0), &suite(0, v2));
}

/// Checks that a listener that accepts two labeled suites for one key and KEM, with schemes 3
/// and 7, runs the one whose scheme the dialer claims.
#[test]
fn test_listener_runs_the_claimed_scheme() {
    let kinds = [TestKind::Ed25519];
    let scheme = |scheme| Suite::named::<_, _, Blake3>(key(0), X25519, scheme);
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named::<_, _, Blake3>(key(1), X25519, 7),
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
        Suite::named::<_, _, Blake3>(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![Suite::named::<_, _, Blake3>(key(0), X25519, 3)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(7)))));

    // The prelude is a one-byte length prefix, a name, a scheme byte, and two key hashes.
    assert_eq!(read, 1 + Name::SIZE + Claim::SIZE);
}

/// Checks that a listener tells apart two labeled suites for one key and KEM that differ in record
/// version when they carry different scheme bytes, and that records pass in both directions.
#[test]
fn test_scheme_selects_the_record_version() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let suite = |peer, scheme, record| {
        cups::Suite::new(
            Suite::named::<_, _, Blake3>(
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
    let scheme = |scheme| Suite::named::<_, _, Blake3>(key(0), X25519, scheme);
    let outcome = relayed(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named::<_, _, Blake3>(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![scheme(3), scheme(7)],
        0,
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
    let labeled_secp =
        Suite::named::<_, _, Blake3>(secp256r1::PrivateKey::from_seed(0).public_key(), X25519, 1);

    // V0 and V1 dialers each connect under the keyed suite of their version.
    for version in [V0, V1] {
        let expected = keyed(version);
        let outcome = handshake(
            multi(key(0), 0, &kinds),
            key(1),
            expected.clone(),
            multi(key(1), 1, &kinds),
            vec![labeled_secp.clone(), keyed(V1), keyed(V0)],
        );
        assert_connected(outcome, &key(0), &expected);
    }

    // A V2 dialer claims a scheme that no V0 or V1 suite runs.
    let ((dialed, listened), read) = counted(
        multi(key(0), 0, &kinds),
        key(1),
        Suite::named::<_, _, Blake3>(key(1), X25519, 5),
        multi(key(1), 1, &kinds),
        vec![keyed(V1), keyed(V0)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(Some(5)))));
    assert_eq!(read, 1 + Name::SIZE + Claim::SIZE);

    // A V1 dialer claims no scheme, and the only accepted suite runs V2.
    let ((dialed, listened), read) = counted(
        multi(key(0), 0, &kinds),
        key(1),
        keyed(V1),
        multi(key(1), 1, &kinds),
        vec![Suite::named::<_, _, Blake3>(key(0), X25519, 1)],
    );
    assert!(dialed.is_err());
    assert!(matches!(listened, Err(Error::UnacceptedScheme(None))));
    assert_eq!(read, 1 + Name::SIZE);
}

/// Checks that [Sake::listen] takes a prelude of a name alone, or of a name, a scheme byte, and
/// two key hashes, to the bouncer. It rejects one of any other length before it, with an error
/// and no panic.
#[rstest]
// No bytes.
#[case::empty(0)]
// One byte short of a name.
#[case::short(Name::SIZE - 1)]
// A name alone selects V0 or V1. The stream closes while the listener waits for a `Syn`.
#[case::name(Name::SIZE)]
// A name and a scheme byte with no key hashes.
#[case::name_and_scheme(Name::SIZE + 1)]
// One byte short of a V2 claim.
#[case::short_claim(Name::SIZE + Claim::SIZE - 1)]
// A V2 claim with a scheme byte that no accepted suite runs.
#[case::claim(Name::SIZE + Claim::SIZE)]
// One byte more than a V2 claim.
#[case::long(Name::SIZE + Claim::SIZE + 1)]
fn test_listen_checks_the_prelude_length(#[case] len: usize) {
    // A V2 claim, and one byte more than the frame bound.
    const CLAIM: usize = Name::SIZE + Claim::SIZE;
    const LONG: usize = CLAIM + 1;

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
                    async move { vec![(keyed(V1), ())].into() }
                },
                &mut listener_stream,
                &mut listener_sink,
            )
            .await;

        // Only a prelude of a valid length reaches the bouncer.
        let valid = [Name::SIZE, CLAIM].contains(&len);
        match len {
            Name::SIZE => assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvFailed(_)))
            )),
            CLAIM => assert!(matches!(result, Err(Error::UnacceptedScheme(Some(9))))),
            LONG => assert!(matches!(
                result,
                Err(Error::Frame(FrameError::RecvTooLarge(LONG)))
            )),
            _ => assert!(matches!(result, Err(Error::UnableToDecode(_)))),
        }
        assert_eq!(asked.load(Ordering::Relaxed), valid);
    });
}

/// Checks that a listener that reads a V2 claim does not touch an accepted suite of another
/// version that cannot resolve.
#[test]
fn test_v2_claim_ignores_a_keyed_suite_that_cannot_resolve() {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named::<_, _, Blake3>(key(1), X25519, 7),
        multi(label(1), 1, &kinds),
        vec![
            Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1),
            Suite::named::<_, _, Blake3>(key(0), X25519, 7),
        ],
    );
    assert_connected(
        outcome,
        &label(0),
        &Suite::named::<_, _, Blake3>(key(0), X25519, 7),
    );
}

/// Wraps a signer and counts the `Syn`s it is asked to check.
struct Counting {
    inner: Arc<dyn Mode<Secret>>,
    listens: Arc<AtomicUsize>,
}

impl Mode<Secret> for Counting {
    fn key(&self) -> &Key {
        self.inner.key()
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
        session: &Session,
        key: &(dyn Any + Send + Sync),
    ) -> (IoBuf, DialEnd<Secret>) {
        self.inner.dial(rng, session, key)
    }

    fn listen(
        &self,
        rng: &mut dyn CryptoRng,
        session: &Session,
        key: &(dyn Any + Send + Sync),
        syn: IoBuf,
    ) -> Result<(ListenEnd<Secret>, IoBuf), Error> {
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

/// Wraps every signer of the configuration of `handshake` for key type `P` and KEM `K` in
/// [Counting], and returns the count of `Syn`s they check between them.
fn counting<P: 'static, K: 'static>(handshake: &mut Sake<Name>) -> Arc<AtomicUsize> {
    let id = Id::of::<P, K, Blake3>();
    let listens = Arc::new(AtomicUsize::new(0));
    for (types, mode) in Arc::make_mut(&mut handshake.identity.signers) {
        if *types == id.types {
            *mode = Arc::new(Counting {
                inner: mode.clone(),
                listens: listens.clone(),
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
        Suite::named::<_, _, Blake3>(key(0), X25519, 3),
        Suite::named::<_, _, Blake3>(secp(0), X25519, 7),
    ];
    let outcome = handshake(
        multi(label(0), 0, &kinds),
        label(1),
        Suite::named::<_, _, Blake3>(secp(1), X25519, 7),
        listener,
        accepted.clone(),
    );
    assert_connected(outcome, &label(0), &accepted[1]);
    assert_eq!(ed25519_checks.load(Ordering::Relaxed), 0);
    assert_eq!(secp256r1_checks.load(Ordering::Relaxed), 1);
}

/// Checks that a listener that accepts a peer named by its key at V1 and at V2 checks the
/// `Syn` once, under the version the first frame claims, although it prefers the other. Both
/// peers run through [Counting], and the dialer checks no `Syn`.
#[rstest]
// The dialer claims a scheme byte and the listener prefers V1.
#[case::v2(true)]
// The dialer claims no scheme byte and the listener prefers V2.
#[case::v1(false)]
fn test_listener_checks_only_the_claimed_version(#[case] v2: bool) {
    // Count the `Syn`s each peer checks.
    let kinds = [TestKind::Ed25519];
    let mut dialer = multi(key(0), 0, &kinds);
    let dialer_checks = counting::<ed25519::PublicKey, X25519>(&mut dialer);
    let mut listener = multi(key(1), 1, &kinds);
    let listener_checks = counting::<ed25519::PublicKey, X25519>(&mut listener);

    // Dial under the version the listener prefers less.
    let suite = |peer, v2: bool| {
        if v2 { labeled(peer, 7) } else { keyed(V1) }
    };
    let accepted = vec![suite(0, !v2), suite(0, v2)];
    let outcome = handshake(dialer, key(1), suite(1, v2), listener, accepted.clone());

    // The listener ran the dialed suite after one check.
    assert_connected(outcome, &key(0), &accepted[1]);
    assert_eq!(dialer_checks.load(Ordering::Relaxed), 0);
    assert_eq!(listener_checks.load(Ordering::Relaxed), 1);
}

fn held_identity(name: Name, peers: &[u64]) -> Identity<Name> {
    let mut identity = Identity::new(name);
    for peer in peers {
        identity = identity.with::<Blake3>(ed25519::PrivateKey::from_seed(*peer), X25519);
    }
    identity
}

/// Returns the Ed25519 and X25519 handshake of a peer under `name` that holds the keys of
/// `peers`, added in that order.
fn holding(name: Name, peers: &[u64]) -> Sake<Name> {
    Sake::new(
        held_identity(name, peers),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    )
}

/// Returns the suite of a peer whose name is a label for the Ed25519 key of `peer`, with
/// `scheme`.
fn labeled(peer: u64, scheme: u8) -> Suite {
    Suite::named::<_, _, Blake3>(key(peer), X25519, scheme)
}

/// Checks that both sides of a [paired] handshake completed with one transcript and that the
/// listener returned the name `dialer`. Returns the own suite of the dialer, the suite the
/// listener authenticated the dialer under, and the own suite of the listener.
fn assert_paired(outcome: Paired<Suite, Suite, Name>, dialer: &Name) -> (Suite, Suite, Suite) {
    let (dialed, listened) = outcome;
    let (own, transcript) = dialed.unwrap();
    let (name, suite, answered, listener_transcript) = listened.unwrap();
    assert_eq!(&name, dialer);
    assert_eq!(transcript.summarize(), listener_transcript.summarize());
    (own, suite, answered)
}

/// Checks the signer a peer authenticates with and the own suite that names it. The peer is
/// named by its key 0 and also holds key 10, added last. `expected` is the key of the signer
/// and the own suite, or `None` when no signer can run.
#[rstest]
// V0 and V1 run as the key the name encodes, whatever the default signer.
#[case::v0(keyed(V0), None, Some((0, keyed(V0))))]
#[case::v1(keyed(V1), None, Some((0, keyed(V1))))]
#[case::v1_given(keyed(V1), Some(keyed(V1)), Some((0, keyed(V1))))]
// V2 with no own suite runs as the default signer, although the name encodes key 0.
#[case::v2_default_signer(labeled(1, 7), None, Some((10, labeled(10, 7))))]
// V2 with an own suite runs as the key it names.
#[case::v2_named(labeled(1, 7), Some(labeled(0, 7)), Some((0, labeled(0, 7))))]
#[case::v2_default(labeled(1, 7), Some(labeled(10, 7)), Some((10, labeled(10, 7))))]
// An own suite that names a key no signer holds runs as none.
#[case::unheld(labeled(1, 7), Some(labeled(99, 7)), None)]
fn test_own_suite_chooses_the_signer(
    #[case] peer: Suite,
    #[case] own: Option<Suite>,
    #[case] expected: Option<(u64, Suite)>,
) {
    let handshake = holding(key(0), &[0, 10]);
    let chosen = handshake
        .identity
        .local(&peer, own.as_ref(), &key(0).encode());
    let Some((signer, suite)) = expected else {
        assert!(matches!(chosen, Err(Error::Unsupported)));
        return;
    };
    let (mode, named) = chosen.unwrap();
    assert_eq!(mode.key().encoded.as_ref(), key(signer).encode().as_ref());
    assert_eq!(named, suite);
}

/// Checks that a peer named by a label runs no V0 or V1 suite without an own suite, whatever
/// keys it holds.
#[rstest]
fn test_a_label_has_no_keyed_own_suite(#[values(V0, V1)] version: KeyedVersion) {
    let handshake = holding(label(0), &[0, 10]);
    let chosen = handshake
        .identity
        .local(&keyed(version), None, &label(0).encode());
    assert!(matches!(chosen, Err(Error::UnableToDecode(_))));
}

/// Checks that a listener that holds two keys of one configuration under one scheme byte
/// completes a handshake with a dialer that dials the older key and with one that dials the
/// newer, in whatever order it lists and added them. It checks the `Syn` once and returns the
/// listed own suite that names the dialed key.
#[rstest]
fn test_listener_answers_under_the_key_the_dialer_dialed(
    #[values(1, 11)] dialed: u64,
    #[values([1, 11], [11, 1])] listed: [u64; 2],
    #[values([1, 11], [11, 1])] added: [u64; 2],
) {
    let mut listener = holding(label(1), &added);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let outcome = paired(
        holding(label(0), &[0]),
        label(1),
        labeled(dialed, 7),
        None,
        listener,
        vec![labeled(0, 7)],
        listed.map(|peer| labeled(peer, 7)).to_vec(),
    );
    let (own, suite, answered) = assert_paired(outcome, &label(0));
    assert_eq!(own, labeled(0, 7));
    assert_eq!(suite, labeled(0, 7));
    assert_eq!(answered, labeled(dialed, 7));
    assert_eq!(checked.load(Ordering::Relaxed), 1);
}

/// Checks that a listener accepts a dialer that changed its key within one scheme byte. Two
/// accepted suites share the byte and give different keys. The dialer holds one of them, and the
/// listener returns the suite that gives it after one check of the `Syn`, wherever the suite
/// sits in the bouncer's order.
#[rstest]
fn test_listener_accepts_a_dialer_that_changed_its_key(
    #[values(0, 10)] held: u64,
    #[values([0, 10], [10, 0])] accepted: [u64; 2],
) {
    let mut listener = holding(label(1), &[1]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let outcome = paired(
        holding(label(0), &[held]),
        label(1),
        labeled(1, 7),
        None,
        listener,
        accepted.map(|peer| labeled(peer, 7)).to_vec(),
        Vec::new(),
    );
    let (own, suite, answered) = assert_paired(outcome, &label(0));
    assert_eq!(own, labeled(held, 7));
    assert_eq!(suite, labeled(held, 7));
    assert_eq!(answered, labeled(1, 7));
    assert_eq!(checked.load(Ordering::Relaxed), 1);
}

/// Checks that a listener answers exactly the pairs its bouncer admits. A pair that leaves the
/// own key open admits a dial of any held key: the listener answers under it after one check of
/// the `Syn` and returns a named suite with that key and the claimed scheme byte. A pair with an
/// own suite admits only a dial of the key that suite names. A dial of another held key is
/// refused with [Error::UnacceptedPair] before the `Syn` is checked.
#[rstest]
fn test_listener_answers_only_an_admitted_pair(
    #[values(1, 11)] dialed: u64,
    #[values(None, Some(1), Some(11))] listed: Option<u64>,
) {
    let mut listener = holding(label(1), &[1, 11]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let outcome = paired(
        holding(label(0), &[0]),
        label(1),
        labeled(dialed, 7),
        None,
        listener,
        vec![labeled(0, 7)],
        listed.map(|peer| labeled(peer, 7)).into_iter().collect(),
    );
    if listed.is_some_and(|listed| listed != dialed) {
        let (dialing, listening) = outcome;
        assert!(dialing.is_err());
        assert!(matches!(listening, Err(Error::UnacceptedPair)));
        assert_eq!(checked.load(Ordering::Relaxed), 0);
        return;
    }
    let (_, _, answered) = assert_paired(outcome, &label(0));
    assert_eq!(answered, labeled(dialed, 7));
    assert_eq!(checked.load(Ordering::Relaxed), 1);
}

/// Checks that a listener answers exactly the pairs its bouncer admits when those are not every
/// combination of the keys in them. The dialer holds keys 0 and 10 and the listener keys 1 and
/// 11, all under byte 7. The bouncer admits two pairs:
///
/// ```text
///                    listener key 1   listener key 11
///   dialer key 0     admitted         refused
///   dialer key 10    refused          admitted
/// ```
///
/// A dial under an admitted pair connects after one check of the `Syn` and returns the suites
/// of that pair. A dial under a refused pair names two keys the listener knows, and is refused
/// with [Error::UnacceptedPair] before the `Syn` is read.
#[rstest]
fn test_listener_answers_only_the_pairs_it_admits(
    #[values(0, 10)] signing: u64,
    #[values(1, 11)] dialed: u64,
) {
    let mut listener = holding(label(1), &[1, 11]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let (outcome, read) = admitted(
        holding(label(0), &[0, 10]),
        label(1),
        labeled(dialed, 7),
        Some(labeled(signing, 7)),
        listener,
        vec![
            (labeled(0, 7), Some(labeled(1, 7))),
            (labeled(10, 7), Some(labeled(11, 7))),
        ],
    );
    if (signing, dialed) == (0, 1) || (signing, dialed) == (10, 11) {
        let (own, suite, answered) = assert_paired(outcome, &label(0));
        assert_eq!(own, labeled(signing, 7));
        assert_eq!(suite, labeled(signing, 7));
        assert_eq!(answered, labeled(dialed, 7));
        assert_eq!(checked.load(Ordering::Relaxed), 1);
        return;
    }
    let (dialing, listening) = outcome;
    assert!(dialing.is_err());
    assert!(matches!(listening, Err(Error::UnacceptedPair)));
    assert_eq!(checked.load(Ordering::Relaxed), 0);

    // The listener read the length prefix and the claim, and nothing of the Syn.
    assert_eq!(read, 1 + Name::SIZE + Claim::SIZE);
}

/// Checks that one key of a node has one suite under a V2 entry, whoever makes it. A node
/// named by its key registers the suite its named entry makes for that key. A listener that
/// answers under a pair that leaves its key open returns that suite, and so does a dialer that
/// is given no own suite or that suite.
#[test]
fn test_a_key_has_one_suite_under_v2() {
    let node = |peer: u64| holding(key(peer), &[peer]);
    let registered = |peer: u64| {
        node(peer)
            .named::<ed25519::PublicKey, _, Blake3>(X25519, 7)
            .suite(&key(peer))
    };
    for own in [None, Some(registered(0))] {
        let (outcome, _) = admitted(
            node(0),
            key(1),
            registered(1),
            own,
            node(1),
            vec![(registered(0), None)],
        );
        let (own, suite, answered) = assert_paired(outcome, &key(0));
        assert_eq!(own, registered(0));
        assert_eq!(suite, registered(0));
        assert_eq!(answered, registered(1));
    }
}

/// Checks that clones of an identity share one list of signers, and that an identity built
/// from a clone with another signer leaves the signers of the first as they were.
#[test]
fn test_clones_share_their_signers() {
    let identity = held_identity(label(0), &[0]);
    let clone = identity.clone();
    assert!(Arc::ptr_eq(&identity.signers, &clone.signers));

    let built = clone.with::<Blake3>(ed25519::PrivateKey::from_seed(10), X25519);
    assert!(!Arc::ptr_eq(&identity.signers, &built.signers));
    assert!(built.sign(&labeled(10, 7), NAMESPACE, MESSAGE).is_some());
    assert!(identity.sign(&labeled(10, 7), NAMESPACE, MESSAGE).is_none());
    assert!(identity.sign(&labeled(0, 7), NAMESPACE, MESSAGE).is_some());
}

/// Checks that a listener returns the listed own suite that names the key it answered with.
/// With none listed it returns the suite a named entry makes for that key, which is the same
/// suite. A listed suite of another scheme byte, version, configuration, or key is skipped.
#[rstest]
#[case::named(vec![labeled(1, 7)], labeled(1, 7))]
#[case::none(vec![], labeled(1, 7))]
#[case::skipped(
    vec![
        labeled(1, 3),
        keyed(V1),
        Suite::named::<_, _, Blake3>(secp256r1::PrivateKey::from_seed(1).public_key(), X25519, 7),
        labeled(99, 7),
        labeled(1, 7),
    ],
    labeled(1, 7)
)]
fn test_listener_returns_its_own_suite_as_listed(
    #[case] listed: Vec<Suite>,
    #[case] expected: Suite,
) {
    let mut listener = holding(key(1), &[1]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let outcome = paired(
        holding(label(0), &[0]),
        key(1),
        labeled(1, 7),
        None,
        listener,
        vec![labeled(0, 7)],
        listed,
    );
    let (_, _, answered) = assert_paired(outcome, &label(0));
    assert_eq!(answered, expected);
    assert_eq!(checked.load(Ordering::Relaxed), 1);
}

/// Both caches must use the handshake hasher and V1 framing for the encoded key.
#[rstest]
// The default claim contains BLAKE3 summaries.
#[case::blake3(PhantomData::<Blake3>)]
// Keccak-256 finalizes the key transcript with suffix 0x01.
#[case::keccak256(PhantomData::<Keccak256>)]
// SHA3-256 finalizes the same packets with suffix 0x06.
#[case::sha3_256(PhantomData::<Sha3_256>)]
fn test_key_hash<H: Hasher>(#[case] _hasher: PhantomData<H>) {
    // An ML-DSA-65 key is long enough to distinguish the two packet framings.
    let signer = ml_dsa::PrivateKey::<ml_dsa::MlDsa65>::from_seed(0);
    let key = signer.public_key();
    let hash = |framing| {
        let mut transcript = Transcript::<H>::new(b"_COMMONWARE_STREAM_SAKE_KEY", framing);
        transcript.commit(key.encode()).summarize()
    };
    let expected = hash(Framing::V1);
    assert_ne!(expected, hash(Framing::V0));

    // Register the same key as a held signer and as a peer under a named entry.
    let identity: Identity<_> = Identity::new(0u64).with::<H>(signer, X25519);
    let sake = Sake::new(identity, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE, Sequential);
    let suite = sake.named::<_, _, H>(X25519, 7).suite(&key);
    let mode = sake.identity().default_signer(&suite.id).unwrap();
    assert_eq!(mode.key().hash, expected);
    assert_eq!(suite.carried().unwrap().0.hash, expected);
}

/// A stream that fails the test when more than `left` bytes are requested from it.
struct Capped<S> {
    inner: S,
    left: usize,
}

impl<S: Stream> Stream for Capped<S> {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, RuntimeError> {
        self.left = self
            .left
            .checked_sub(len)
            .expect("nothing must be read past the claim");
        self.inner.recv(len).await
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        self.inner.peek(max_len)
    }
}

/// Why a listener refuses a V2 claim before it reads the `Syn`.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Scheme,
    DialerKey,
    ListenerKey,
}

/// Checks that a listener refuses a V2 claim before it reads the `Syn`, with an error of its
/// own for each cause: no accepted suite runs the claimed byte, none of those gives the dialer a
/// key with the first hash, or no signer holds a key with the second hash. The listener holds
/// keys 1 and 11 and accepts keys 0 and 10 under byte 7. A `Syn` follows the claim, and the
/// stream fails the test if the listener reads any of it.
#[rstest]
#[case::scheme(3, 0, 1, Refusal::Scheme)]
#[case::dialer_key(7, 20, 1, Refusal::DialerKey)]
#[case::listener_key(7, 0, 99, Refusal::ListenerKey)]
// A key the listener holds is not one it accepts from the dialer, and the reverse.
#[case::held_as_dialer_key(7, 11, 1, Refusal::DialerKey)]
#[case::accepted_as_listener_key(7, 0, 10, Refusal::ListenerKey)]
// The dialer's key is looked up first.
#[case::both_keys(7, 20, 99, Refusal::DialerKey)]
fn test_listener_refuses_an_unknown_key_before_the_syn(
    #[case] scheme: u8,
    #[case] dialer: u64,
    #[case] listener: u64,
    #[case] expected: Refusal,
) {
    deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
        // Send the claim and a frame of the size of a Syn.
        let (mut dialer_sink, listener_stream) = mocks::Channel::init();
        let (mut listener_sink, _dialer_stream) = mocks::Channel::init();
        let claim = Claim {
            scheme,
            dialer: key_hash::<Blake3>(&key(dialer).encode()),
            listener: key_hash::<Blake3>(&key(listener).encode()),
        };
        send_claim(&mut dialer_sink, &label(0), Some(claim))
            .await
            .unwrap();
        let syn = vec![0; Syn::<ed25519::Signature, X25519>::SIZE];
        send_frame(&mut dialer_sink, syn, u32::MAX).await.unwrap();

        // Allow the listener the length prefix and the claim.
        let mut stream = Capped {
            inner: listener_stream,
            left: 1 + Name::SIZE + Claim::SIZE,
        };
        let result = holding(label(1), &[1, 11])
            .listen(
                context,
                b"sake",
                |_| async move { vec![(labeled(0, 7), ()), (labeled(10, 7), ())].into() },
                &mut stream,
                &mut listener_sink,
            )
            .await;
        match expected {
            Refusal::Scheme => assert!(matches!(result, Err(Error::UnacceptedScheme(Some(3))))),
            Refusal::DialerKey => assert!(matches!(result, Err(Error::UnacceptedKey))),
            Refusal::ListenerKey => assert!(matches!(result, Err(Error::UnheldKey))),
        }
        assert_eq!(stream.left, 0);
    });
}

/// Checks that honest dialers reach the same refusals: one that dials a key the listener does
/// not hold, and one that signs with a key no accepted suite gives it. The listener checks no
/// `Syn`.
#[rstest]
// The dialer dials key 99. The listener holds keys 1 and 11.
#[case::unheld_listener_key(0, 99, false)]
// The dialer signs with key 20. The accepted suites give keys 0 and 10.
#[case::unaccepted_dialer_key(20, 1, true)]
fn test_listener_refuses_a_key_outside_its_sets(
    #[case] held: u64,
    #[case] dialed: u64,
    #[case] unaccepted: bool,
) {
    let mut listener = holding(label(1), &[1, 11]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let (dialing, listening) = handshake(
        holding(label(0), &[held]),
        label(1),
        labeled(dialed, 7),
        listener,
        vec![labeled(0, 7), labeled(10, 7)],
    );
    assert!(dialing.is_err());
    if unaccepted {
        assert!(matches!(listening, Err(Error::UnacceptedKey)));
    } else {
        assert!(matches!(listening, Err(Error::UnheldKey)));
    }
    assert_eq!(checked.load(Ordering::Relaxed), 0);
}

/// Checks the V2 claim a dialer sends and that a relay cannot move the handshake to another
/// key by changing a hash in it. The claim is the name, the scheme byte, the hash of the key
/// the dialer signs with, and the hash of the key it dials. The relay replaces one hash with
/// that of another key the listener would take there. The listener selects the keys the
/// changed claim names, checks the `Syn` once, and rejects its signature.
#[rstest]
// The dialer holds key 0, and the accepted suites also give it key 10.
#[case::dialer_hash(Name::SIZE + 1, 0, 10)]
// The dialer dials key 1, and the listener also holds key 11.
#[case::listener_hash(Name::SIZE + 1 + Summary::SIZE, 1, 11)]
fn test_a_relay_cannot_change_a_key_hash(
    #[case] at: usize,
    #[case] sent: u64,
    #[case] forged: u64,
) {
    let mut listener = holding(label(1), &[1, 11]);
    let checked = counting::<ed25519::PublicKey, X25519>(&mut listener);
    let hash = |peer: u64| {
        let mut transcript = Transcript::<Blake3>::new(
            b"_COMMONWARE_STREAM_SAKE_KEY",
            commonware_cryptography::transcript::Version::V1,
        );
        transcript.commit(key(peer).encode());
        transcript.summarize()
    };
    let outcome = relayed(
        holding(label(0), &[0]),
        label(1),
        labeled(1, 7),
        listener,
        vec![labeled(0, 7), labeled(10, 7)],
        0,
        move |prelude| {
            assert_eq!(prelude.len(), Name::SIZE + 65);
            assert_eq!(prelude[..Name::SIZE], *label(0).encode());
            assert_eq!(prelude[Name::SIZE], 7);
            assert_eq!(prelude[Name::SIZE + 1..][..32], *hash(0));
            assert_eq!(prelude[Name::SIZE + 33..], *hash(1));
            assert_eq!(prelude[at..][..32], *hash(sent));
            prelude[at..][..32].copy_from_slice(&hash(forged));
        },
    );
    assert_rejected(outcome);
    assert_eq!(checked.load(Ordering::Relaxed), 1);
}

/// Checks that the listener verifies the dialer's confirmation. The signatures of a replayed `Syn`
/// are valid, so only this check shows that the dialer holds the shared secret of this session.
#[rstest]
#[case::keyed(key(0), key(1), keyed(V1), keyed(V1))]
#[case::named(label(0), label(1), labeled(1, 7), labeled(0, 7))]
fn test_listener_rejects_a_changed_confirmation(
    #[case] dialer: Name,
    #[case] listener: Name,
    #[case] dialed: Suite,
    #[case] accepted: Suite,
) {
    let (_, listened) = relayed(
        holding(dialer, &[0]),
        listener.clone(),
        dialed,
        holding(listener, &[1]),
        vec![accepted],
        2,
        |ack| ack[0] ^= 1,
    );
    assert!(matches!(
        listened,
        Err(Error::HandshakeError(HandshakeError::InvalidConfirmation))
    ));
}

/// Checks that a dialer that holds two keys authenticates with the one its own suite names and
/// returns that suite, in whatever order it added them. The listener returns the accepted suite
/// that gives the key.
#[rstest]
fn test_dialer_authenticates_with_the_key_its_own_suite_names(
    #[values(0, 10)] chosen: u64,
    #[values([0, 10], [10, 0])] added: [u64; 2],
) {
    let outcome = paired(
        holding(label(0), &added),
        label(1),
        labeled(1, 7),
        Some(labeled(chosen, 7)),
        holding(label(1), &[1]),
        vec![labeled(0, 7), labeled(10, 7)],
        Vec::new(),
    );
    let (own, suite, _) = assert_paired(outcome, &label(0));
    assert_eq!(own, labeled(chosen, 7));
    assert_eq!(suite, labeled(chosen, 7));
}

/// Checks the key a dialer that holds two keys authenticates with when it is given no own
/// suite. Under V2 it is the default signer, added last, although the name encodes the other
/// key. Under V0 and V1 it is the key the name encodes on both sides, although each added
/// another key last.
#[test]
fn test_dialer_without_an_own_suite() {
    // The first accepted suite gives the dialer key 0, which its name encodes, and the second
    // gives it key 10.
    let outcome = paired(
        holding(key(0), &[0, 10]),
        key(1),
        labeled(1, 7),
        None,
        holding(key(1), &[1]),
        vec![labeled(0, 7), labeled(10, 7)],
        Vec::new(),
    );
    let (own, suite, _) = assert_paired(outcome, &key(0));
    assert_eq!(own, labeled(10, 7));
    assert_eq!(suite, labeled(10, 7));

    // The listener lists an own suite that runs V2, which names no key for V0 or V1.
    for version in [V0, V1] {
        let outcome = paired(
            holding(key(0), &[0, 10]),
            key(1),
            keyed(version),
            None,
            holding(key(1), &[1, 11]),
            vec![keyed(version)],
            vec![labeled(11, 7)],
        );
        let (own, suite, answered) = assert_paired(outcome, &key(0));
        assert_eq!(own, keyed(version));
        assert_eq!(suite, keyed(version));
        assert_eq!(answered, keyed(version));
    }
}

/// A sink that fails the test when anything is sent.
struct Unwritten;

impl Sink for Unwritten {
    async fn send(&mut self, _: impl Into<IoBufs> + Send) -> Result<(), RuntimeError> {
        panic!("nothing must be sent");
    }
}

/// Checks that a dial panics before it sends anything when its own suite does not pair with the
/// suite of the peer: it runs another scheme byte, another version, or another configuration.
/// The dialer holds keys 0 and 10, so the key each own suite names is held.
#[rstest]
#[case::other_scheme(labeled(1, 7), labeled(0, 3))]
#[case::keyed_for_v2(labeled(1, 7), keyed(V1))]
#[case::v2_for_keyed(keyed(V1), labeled(0, 7))]
#[case::other_keyed(keyed(V1), keyed(V0))]
#[case::other_configuration(
    labeled(1, 7),
    Suite::named::<_, _, Blake3>(secp256r1::PrivateKey::from_seed(0).public_key(), X25519, 7)
)]
#[test_attr(commonware_macros::should_abort(
    expected = "own suite does not pair with the suite of the peer"
))]
fn test_dial_panics_on_an_own_suite_that_does_not_pair(#[case] suite: Suite, #[case] own: Suite) {
    deterministic::Runner::default().start(|context| async move {
        let (_peer_sink, mut stream) = mocks::Channel::init();
        let identity = multi_identity(key(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1])
            .with::<Blake3>(ed25519::PrivateKey::from_seed(10), X25519);
        let _ = Sake::new(identity, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE, Sequential)
            .dial(
                context,
                b"sake",
                key(1),
                suite,
                Some(own),
                &mut stream,
                &mut Unwritten,
            )
            .await;
    });
}

/// Checks that a dial fails with [Error::Unsupported] and sends nothing when its own suite pairs
/// with the suite of the peer and names a key no signer holds. The dialer holds keys 0 and 10.
#[rstest]
#[case::unheld_key(key(0), labeled(1, 7), labeled(99, 7))]
#[case::unheld_keyed_name(label(0), keyed(V1), keyed(V1))]
fn test_dial_with_an_own_suite_it_cannot_run_sends_nothing(
    #[case] name: Name,
    #[case] suite: Suite,
    #[case] own: Suite,
) {
    deterministic::Runner::default().start(|context| async move {
        let (_peer_sink, mut stream) = mocks::Channel::init();
        let result = holding(name, &[0, 10])
            .dial(
                context,
                b"sake",
                key(1),
                suite,
                Some(own),
                &mut stream,
                &mut Unwritten,
            )
            .await;
        assert!(matches!(result, Err(Error::Unsupported)));
    });
}

/// Checks that [Cups] passes own suites to the handshake, and that each side returns its own
/// handshake suite with the record version of the connection.
#[test]
fn test_upgrade_returns_own_suites() {
    let suite = |peer, record| cups::Suite::new(labeled(peer, 7), record);
    for record in [cups::Version::V0, cups::Version::V1] {
        let (peer, used, [dialer_own, listener_own], delivered) = upgrade_paired(
            Cups::<_, ChaCha20Poly1305>::new(holding(label(0), &[0, 10])),
            label(1),
            suite(11, record),
            Some(suite(0, record)),
            Cups::<_, ChaCha20Poly1305>::new(holding(label(1), &[1, 11])),
            vec![suite(10, record), suite(0, record)],
            vec![suite(1, record), suite(11, record)],
        );
        assert_eq!(peer, label(0));
        assert_eq!(used, suite(0, record));
        assert_eq!(dialer_own, suite(0, record));
        assert_eq!(listener_own, suite(11, record));
        delivered.unwrap();
    }
}

/// Checks that a [Cups] dial panics before it sends anything when its own suite has another
/// record version than the peer's suite, although the handshake parts of the two pair.
#[commonware_macros::should_abort(expected = "own suite does not pair with the suite of the peer")]
fn test_upgrade_dial_with_another_record_version_panics() {
    deterministic::Runner::default().start(|context| async move {
        let (_peer_sink, stream) = mocks::Channel::init();
        let upgrader = Cups::<_, ChaCha20Poly1305>::new(holding(label(0), &[0]));
        let _ = crate::Upgrader::dial(
            upgrader,
            context,
            NAMESPACE.get(),
            1024,
            label(1),
            cups::Suite::new(labeled(1, 7), cups::Version::V1),
            Some(cups::Suite::new(labeled(0, 7), cups::Version::V0)),
            stream,
            Unwritten,
        )
        .await;
    });
}

/// Checks which suites pair: those that select one configuration and run one version, whatever
/// key each names. [Cups] also requires one record version, and
/// [Timeout](crate::utils::Timeout) answers as the upgrader it wraps.
#[test]
fn test_pairs() {
    let secp = |version| Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, version);
    let secp_named = |peer| {
        Suite::named::<_, _, Blake3>(
            secp256r1::PrivateKey::from_seed(peer).public_key(),
            X25519,
            7,
        )
    };
    let cases = [
        // One configuration and one version pair.
        (keyed(V0), keyed(V0), true),
        (keyed(V1), keyed(V1), true),
        (labeled(0, 7), labeled(1, 7), true),
        (labeled(0, 7), labeled(0, 7), true),
        (secp_named(0), secp_named(1), true),
        // Another version or scheme byte does not.
        (keyed(V0), keyed(V1), false),
        (labeled(0, 3), labeled(0, 7), false),
        (labeled(0, 7), keyed(V1), false),
        // Another configuration does not.
        (secp(V1), keyed(V1), false),
        (secp_named(0), labeled(0, 7), false),
        (
            Suite::named::<_, _, Sha3_256>(key(0), X25519, 7),
            labeled(0, 7),
            false,
        ),
        (
            Suite::keyed::<Name, _, Keccak256>(X25519, V1),
            keyed(V1),
            false,
        ),
    ];
    type Upgrade = Cups<Sake<Name>, ChaCha20Poly1305>;
    for (own, peer, expected) in cases {
        for (own, peer) in [(&own, &peer), (&peer, &own)] {
            assert_eq!(
                <Sake<Name> as crate::Handshake>::pairs(own, peer),
                expected,
                "{own:?} {peer:?}"
            );

            // A record version of its own on either side never pairs.
            for (ours, theirs) in [
                (cups::Version::V0, cups::Version::V0),
                (cups::Version::V1, cups::Version::V1),
                (cups::Version::V0, cups::Version::V1),
            ] {
                let own = cups::Suite::new(own.clone(), ours);
                let peer = cups::Suite::new(peer.clone(), theirs);
                let expected = expected && ours == theirs;
                assert_eq!(<Upgrade as crate::Upgrader>::pairs(&own, &peer), expected);
                assert_eq!(
                    <crate::utils::Timeout<Upgrade> as crate::Upgrader>::pairs(&own, &peer),
                    expected
                );
            }
        }
    }

    // Suites that differ in the KEM alone select other configurations.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert!(!<Sake<Name> as crate::Handshake>::pairs(
        &Suite::named::<_, _, Blake3>(key(0), MlKem768, 7),
        &labeled(1, 7)
    ));
}

/// Returns a [Sake] handshake of `peer` under `name` over Ed25519 and X25519.
fn stock<N>(name: N, peer: u64) -> Sake<N> {
    Sake::new(
        Identity::new(name).with::<Blake3>(ed25519::PrivateKey::from_seed(peer), X25519),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    )
}

#[test]
fn numeric_labels_authenticate_and_exchange_records() {
    // Use fixed-width numeric labels for the two peers.
    let dialer = Cups::<_, ChaCha20Poly1305>::new(stock(10u64, 0));
    let listener = Cups::new(stock(20u64, 1));
    let entry = dialer.named::<ed25519::PublicKey, _, Blake3>(X25519, 7, cups::Version::V1);
    let accepted = entry.suite(&key(0));

    // The listener authenticates the dialer's label under its registered key.
    let (name, used, delivered) = upgrade(
        dialer,
        20,
        entry.suite(&key(1)),
        listener,
        vec![accepted.clone()],
    );
    assert_eq!(name, 10);
    assert_eq!(used, accepted);
    delivered.unwrap();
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
        (keyed(V1), keyed(V1))
    } else {
        (
            Suite::named::<_, _, Blake3>(key(1), X25519, 0),
            Suite::named::<_, _, Blake3>(key(0), X25519, 0),
        )
    };
    let (dialing, listening) = relayed(
        stock(dialer, 0),
        dialed,
        toward,
        stock(listener, 1),
        vec![from],
        0,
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
/// bytes (for opaque-name `lookup` rollouts), while keyed `sign`/`verify` require `N` to match
/// the configuration's public key type so untagged discovery records keep one signature width.
#[test]
fn test_a_peer_is_keyed_per_configuration() {
    // Names are standard secp256r1 keys. A recoverable key has the same encoding but a different
    // type and signature width.
    type Wide = secp256r1::PublicKey;
    let name = |key: recoverable::PublicKey| Wide::decode(Copying(&key.encode())).unwrap();
    let signer = recoverable::PrivateKey::from_seed;
    let v1_recoverable = Suite::keyed::<recoverable::PublicKey, _, Blake3>(X25519, V1);
    let dialer = || {
        Sake::new(
            Identity::new(name(signer(0).public_key())).with::<Blake3>(signer(0), X25519),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            Sequential,
        )
    };

    // A name of another type than the key creates the keyed entry when its bytes encode a key
    // the handshake holds.
    let entry = dialer().keyed::<recoverable::PublicKey, _, Blake3>(X25519, V1);
    assert_eq!(entry.suite(&()), v1_recoverable);

    // Transport V1 succeeds when the name bytes equal the recoverable key.
    let listener = Sake::new(
        Identity::new(name(signer(1).public_key())).with::<Blake3>(signer(1), X25519),
        SYNCHRONY_BOUND,
        MAX_HANDSHAKE_AGE,
        Sequential,
    );
    let (dialed, listened) = handshake(
        dialer(),
        name(signer(1).public_key()),
        v1_recoverable.clone(),
        listener,
        vec![v1_recoverable.clone()],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());

    // V1 discovery records require the signer's public key type to match N.
    let d = dialer();
    assert!(
        d.identity()
            .sign(&v1_recoverable, NAMESPACE, b"msg")
            .is_none()
    );
    let raw_sig = signer(0).sign(NAMESPACE.get(), b"msg").encode();
    assert!(!d.identity().verify(
        &name(signer(0).public_key()),
        &v1_recoverable,
        NAMESPACE,
        b"msg",
        raw_sig.as_ref(),
    ));

    // V2 connects under recoverable::PublicKey even when N is secp256r1::PublicKey.
    let standard = secp256r1::PrivateKey::from_seed(2);
    let make_listener = || -> Sake<Wide> {
        Sake::new(
            Identity::new(standard.public_key())
                .with::<Blake3>(standard.clone(), X25519)
                .with::<Blake3>(signer(1), X25519),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            Sequential,
        )
    };
    let v2_suite = Suite::named::<_, _, Blake3>(signer(0).public_key(), X25519, 0);
    let (dialed, listened) = handshake(
        dialer(),
        standard.public_key(),
        Suite::named::<_, _, Blake3>(signer(1).public_key(), X25519, 0),
        make_listener(),
        vec![v2_suite],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());

    // Under the matching public key type (standard::PublicKey), V1 succeeds when named by key.
    let std_a = secp256r1::PrivateKey::from_seed(10);
    let std_b = secp256r1::PrivateKey::from_seed(11);
    let v1_standard = Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1);
    let (dialed, listened) = handshake(
        Sake::new(
            Identity::new(std_a.public_key()).with::<Blake3>(std_a, X25519),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            Sequential,
        ),
        std_b.public_key(),
        v1_standard.clone(),
        Sake::new(
            Identity::new(std_b.public_key()).with::<Blake3>(std_b, X25519),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            Sequential,
        ),
        vec![v1_standard],
    );
    assert_eq!(dialed.unwrap().summarize(), listened.unwrap().2.summarize());
}

/// Checks that a keyed suite for a name that is not the encoding of a key fails to decode
/// without a panic, whether the peer that holds it dials or listens.
#[test]
fn test_a_keyed_name_must_be_a_key() {
    // A secp256r1 key is longer than an Ed25519 name.
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let unnamed = Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1);
    let run = |dialed: Suite, accepted: Suite| {
        handshake(
            multi(key(0), 0, &kinds),
            key(1),
            dialed,
            multi(key(1), 1, &kinds),
            vec![accepted],
        )
    };

    // The dialer cannot resolve the suite and sends nothing.
    let (dialing, listening) = run(unnamed.clone(), keyed(V1));
    assert!(matches!(dialing, Err(Error::UnableToDecode(_))));
    assert!(matches!(listening, Err(Error::Frame(_))));

    // The listener cannot resolve the only suite it accepts.
    let (dialing, listening) = run(keyed(V1), unnamed);
    assert!(dialing.is_err());
    assert!(matches!(listening, Err(Error::UnableToDecode(_))));

    // An Ed25519 key is longer than a number.
    let (dialing, _) = handshake(
        stock(0u64, 0),
        1,
        keyed(V1),
        stock(1u64, 1),
        vec![keyed(V1)],
    );
    assert!(matches!(dialing, Err(Error::UnableToDecode(_))));
}

/// Checks that a suite with no local configuration fails with [Error::Unsupported] on the side
/// that lacks it, whether that side dials or listens, and only for a handshake that needs it.
/// A listener that also admits such a suite answers a dial under a suite it holds a
/// configuration for, wherever the two sit in the bouncer's list.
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

    // The listener holds no Secp256r1 configuration, and the dial needs it.
    for unconfigured in [
        named_suite(0, TestKind::Secp256r1),
        Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1),
    ] {
        let dialed = if unconfigured.scheme().is_some() {
            named_suite(1, TestKind::Secp256r1)
        } else {
            keyed(V1)
        };
        let (dialed, listened) = handshake(
            multi(key(0), 0, &both),
            key(1),
            dialed,
            multi(key(1), 1, &[TestKind::Ed25519]),
            vec![unconfigured],
        );
        assert!(dialed.is_err());
        assert!(matches!(listened, Err(Error::Unsupported)));
    }

    // The listener admits a suite it holds no configuration for next to one it holds. A dial
    // under the second connects, under V2 and under V1.
    for configured in [named_suite(0, TestKind::Ed25519), keyed(V1)] {
        let dialed = if configured.scheme().is_some() {
            named_suite(1, TestKind::Ed25519)
        } else {
            keyed(V1)
        };
        for unconfigured in [
            named_suite(0, TestKind::Secp256r1),
            Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1),
        ] {
            for first in [false, true] {
                let mut accepted = vec![unconfigured.clone(), configured.clone()];
                if first {
                    accepted.reverse();
                }
                let outcome = handshake(
                    multi(key(0), 0, &both),
                    key(1),
                    dialed.clone(),
                    multi(key(1), 1, &[TestKind::Ed25519]),
                    accepted,
                );
                assert_connected(outcome, &key(0), &configured);
            }
        }
    }
}

/// Checks that a listener connects a dialer that ran V2 under its Ed25519 key when the suite
/// it accepts selects that key at V2, and that the handshake fails on both sides when the
/// accepted suite selects another configuration, another version, or another key.
#[rstest]
#[case::same_key(named_suite(0, TestKind::Ed25519), true)]
#[case::configuration(named_suite(0, TestKind::Secp256r1), false)]
#[case::version(keyed(V0), false)]
#[case::key(named_suite(2, TestKind::Ed25519), false)]
fn test_listener_rejects_a_suite_it_does_not_accept(
    #[case] accepted: Suite,
    #[case] connects: bool,
) {
    let kinds = [TestKind::Ed25519, TestKind::Secp256r1];
    let (dialed, listened) = handshake(
        multi(key(0), 0, &kinds),
        key(1),
        named_suite(1, TestKind::Ed25519),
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
    use commonware_parallel::Sequential;

    /// Returns the handshake of `peer` under `name` with an X25519 and a `kem` configuration
    /// for its Ed25519 key.
    fn two_kems<K: Kem>(name: Name, peer: u64, kem: K) -> Sake<Name> {
        Sake::new(
            Identity::new(name)
                .with::<Blake3>(ed25519::PrivateKey::from_seed(peer), X25519)
                .with::<Blake3>(ed25519::PrivateKey::from_seed(peer), kem),
            SYNCHRONY_BOUND,
            MAX_HANDSHAKE_AGE,
            Sequential,
        )
    }

    /// Checks that the KEM of a suite tells apart two configurations with one key type. A listener
    /// that accepts only the X25519 suite refuses to read the larger ML-KEM-768 Syn.
    #[rstest]
    #[case::same_kem(true)]
    #[case::other_kem(false)]
    fn test_kem_selects_the_configuration(#[case] same: bool) {
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _, Blake3>(MlKem768, V1);
        let accepted = if same {
            post_quantum.clone()
        } else {
            keyed(V1)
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
        let post_quantum = Suite::keyed::<ed25519::PublicKey, _, Blake3>(MlKem768, V1);
        let (dialed, listened) = handshake(
            two_kems(key(0), 0, MlKem768),
            key(1),
            keyed(V1),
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
            send_claim(&mut dialer_sink, &key(0), None).await.unwrap();
            let size = Syn::<ed25519::Signature, MlKem768>::SIZE;
            dialer_sink
                .send(IoBuf::from(UInt(frame_size(size)).encode()))
                .await
                .unwrap();

            let result = two_kems(key(1), 1, MlKem768)
                .listen(
                    context,
                    b"sake",
                    |_| async move { vec![(keyed(V1), ())].into() },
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
        let classical = keyed(V1);
        let quantum = Suite::keyed::<ed25519::PublicKey, _, Blake3>(MlKem768, V1);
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
    assert_eq!(keyed(V1), keyed(V1));
    assert_ne!(keyed(V0), keyed(V1));
    assert_ne!(
        keyed(V1),
        Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1)
    );

    // A labeled suite is never a keyed one, even for the same key type.
    let ed25519 = named_suite(0, TestKind::Ed25519);
    assert_eq!(ed25519, named_suite(0, TestKind::Ed25519));
    assert_ne!(ed25519, named_suite(1, TestKind::Ed25519));
    assert_ne!(ed25519, named_suite(0, TestKind::Secp256r1));
    assert_ne!(ed25519, keyed(V1));

    // Suites that differ in the KEM alone are different suites.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        assert_ne!(
            keyed(V1),
            Suite::keyed::<ed25519::PublicKey, _, Blake3>(MlKem768, V1)
        );
        assert_ne!(ed25519, Suite::named::<_, _, Blake3>(key(0), MlKem768, 0));
    }

    // A change of transcript hasher alone selects a different configuration.
    assert_ne!(keyed(V1), Suite::keyed::<Name, _, Keccak256>(X25519, V1));
    assert_ne!(ed25519, Suite::named::<_, _, Sha3_256>(key(0), X25519, 0));

    // Labeled suites that differ in the scheme alone are different suites.
    assert_ne!(ed25519, Suite::named::<_, _, Blake3>(key(0), X25519, 1));
}

/// Checks that `Debug` tells apart, as a log must, suites that differ in the key type or
/// version of a keyed suite, in the key or scheme of a labeled one, or in the KEM or hasher.
#[test]
fn test_suite_debug() {
    let shown = |suite: &Suite| format!("{suite:?}");

    // A keyed suite shows its version, and differs by key type, version and KEM.
    let version = V1;
    let suite = shown(&keyed(version));
    assert!(suite.starts_with("Keyed {"), "{suite}");
    assert!(suite.contains("version: V1"), "{suite}");
    assert_ne!(suite, shown(&keyed(V0)));
    assert_ne!(
        suite,
        shown(&Suite::keyed::<Name, _, Keccak256>(X25519, version))
    );
    assert_ne!(
        suite,
        shown(&Suite::keyed::<secp256r1::PublicKey, _, Blake3>(
            X25519, version
        ))
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert_ne!(
        suite,
        shown(&Suite::keyed::<ed25519::PublicKey, _, Blake3>(
            MlKem768, version
        ))
    );

    // A labeled suite shows its key and scheme, and differs by key, scheme and KEM.
    let suite = shown(&Suite::named::<_, _, Blake3>(key(0), X25519, 7));
    assert!(suite.starts_with("Named {"), "{suite}");
    assert!(suite.contains(&hex(&key(0).encode())), "{suite}");
    assert!(suite.contains("scheme: 7"), "{suite}");
    assert_ne!(
        suite,
        shown(&Suite::named::<_, _, Blake3>(key(1), X25519, 7))
    );
    assert_ne!(
        suite,
        shown(&Suite::named::<_, _, Blake3>(key(0), X25519, 8))
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert_ne!(
        suite,
        shown(&Suite::named::<_, _, Blake3>(key(0), MlKem768, 7))
    );
}

/// Checks that a signer cannot be added twice to one configuration.
#[test]
#[should_panic(expected = "must be added at most once")]
fn test_signer_is_added_once() {
    let _ = multi(key(0), 0, &[TestKind::Ed25519, TestKind::Ed25519]);
}

const NAMESPACE: NonEmptyBytes<'_> = NonEmptyBytes!(b"multi_signatures");
const MESSAGE: &[u8] = b"message";

#[test]
fn application_signatures_exclude_transcript_summaries() {
    let namespace = NonEmptyBytes!(&[0]);
    let signer = multi_identity(key(0), 0, &[TestKind::Ed25519]);
    let suite = named_suite(0, TestKind::Ed25519);
    let summary = Transcript::<Blake3>::new(NAMESPACE.get(), Framing::V1).summarize();
    let transcript = summary.sign(&ed25519::PrivateKey::from_seed(0)).encode();

    // Even a signature over the exact summary bytes belongs to one domain.
    let application = signer.sign(&suite, namespace, summary.as_ref()).unwrap();
    let signature = ed25519::Signature::decode(application).unwrap();
    assert!(!summary.verify(&key(0), &signature));
    assert!(!signer.verify(&key(0), &suite, namespace, summary.as_ref(), &transcript));
    assert!(!signer.verify_keyed(&key(0), namespace, summary.as_ref(), &transcript));
}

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
    let signer = multi_identity(label(0), 0, &kinds);
    let verifier = multi_identity(label(1), 1, &kinds);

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
    let signer = multi_identity(key(0), 0, &kinds);
    let verifier = multi_identity(key(1), 1, &kinds);
    let suite = keyed(V1);
    let signature = signer.sign(&suite, NAMESPACE, MESSAGE).unwrap();
    assert!(verifier.verify(&key(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!verifier.verify(&key(2), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(verifier.verify_keyed(&key(0), NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!verifier.verify_keyed(&key(2), NAMESPACE, MESSAGE, signature.as_ref()));

    // Signing a keyed record requires the local name to encode the signing key.
    let labeled = multi_identity(label(0), 0, &kinds);
    assert!(labeled.sign(&suite, NAMESPACE, MESSAGE).is_none());

    // An Ed25519 name is not a secp256r1 key: sign returns None, and verify rejects a
    // signature of the secp256r1 signer.
    let secp_v1 = Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1);
    assert!(signer.sign(&secp_v1, NAMESPACE, MESSAGE).is_none());
    let signature = secp256r1::PrivateKey::from_seed(0)
        .sign(NAMESPACE.get(), MESSAGE)
        .encode();
    assert!(!verifier.verify(&key(0), &secp_v1, NAMESPACE, MESSAGE, signature.as_ref()));
}

/// Checks that an identity without the configuration a suite selects neither signs nor
/// verifies under it.
#[test]
fn test_signature_needs_the_configuration() {
    let full = multi_identity(label(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1]);
    let partial = multi_identity(label(1), 1, &[TestKind::Ed25519]);
    let suite = named_suite(0, TestKind::Secp256r1);
    assert!(partial.sign(&suite, NAMESPACE, MESSAGE).is_none());
    let signature = full.sign(&suite, NAMESPACE, MESSAGE).unwrap();
    assert!(full.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    assert!(!partial.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
}

/// Checks that record signing uses the signer whose key the own suite names for the local name,
/// whatever the default signer, and returns `None` when no signer holds that key.
#[test]
fn test_sign_uses_the_key_the_own_suite_names() {
    let made_by = |signature: &IoBuf, peer: u64| {
        let expected = ed25519::PrivateKey::from_seed(peer).sign(NAMESPACE.get(), MESSAGE);
        signature.as_ref() == expected.encode().as_ref()
    };
    let versions = [V0, V1];

    // A named suite names its key, held or not, in whatever order the signers were added.
    for added in [[0, 10], [10, 0]] {
        let identity = held_identity(label(0), &added);
        for peer in added {
            let suite = labeled(peer, 7);
            let signature = identity.sign(&suite, NAMESPACE, MESSAGE).unwrap();
            assert!(made_by(&signature, peer));
            assert!(identity.verify(&label(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
        }
        assert!(identity.sign(&labeled(99, 7), NAMESPACE, MESSAGE).is_none());

        // A keyed suite names the key the local name encodes, and a label encodes none.
        for version in versions {
            assert!(identity.sign(&keyed(version), NAMESPACE, MESSAGE).is_none());
        }
    }

    // A keyed suite names the key the local name encodes at each version, although key 10 is
    // the default signer.
    let identity = held_identity(key(0), &[0, 10]);
    for version in versions {
        let suite = keyed(version);
        let signature = identity.sign(&suite, NAMESPACE, MESSAGE).unwrap();
        assert!(made_by(&signature, 0));
        assert!(identity.verify(&key(0), &suite, NAMESPACE, MESSAGE, signature.as_ref()));
    }

    // A suite whose configuration was not added, or holds another key type than the name
    // encodes, names no held key.
    let secp =
        Suite::named::<_, _, Blake3>(secp256r1::PrivateKey::from_seed(0).public_key(), X25519, 7);
    assert!(identity.sign(&secp, NAMESPACE, MESSAGE).is_none());
    let both = multi_identity(key(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1]);
    assert!(both.sign(&secp, NAMESPACE, MESSAGE).is_some());
    let secp_keyed = Suite::keyed::<secp256r1::PublicKey, _, Blake3>(X25519, V1);
    assert!(both.sign(&secp_keyed, NAMESPACE, MESSAGE).is_none());
}

/// Checks that encoded signatures match the signer's width and that `max_signature_size` and
/// `keyed_signature_size` report the configured widths regardless of insertion order.
#[rstest]
fn test_signature_width_follows_the_suite(#[values(false, true)] ml_dsa_first: bool) {
    type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
    let ed25519_signer = ed25519::PrivateKey::from_seed(0);
    let ml_dsa_signer = MlDsa::from_seed(0);
    let identity: Identity<_> = Identity::new(label(0));
    let identity = if ml_dsa_first {
        identity
            .with::<Blake3>(ml_dsa_signer.clone(), X25519)
            .with::<Blake3>(ed25519_signer.clone(), X25519)
    } else {
        identity
            .with::<Blake3>(ed25519_signer.clone(), X25519)
            .with::<Blake3>(ml_dsa_signer.clone(), X25519)
    };
    let ed25519_suite = Suite::named::<_, _, Blake3>(ed25519_signer.public_key(), X25519, 0);
    let ml_dsa_suite = Suite::named::<_, _, Blake3>(ml_dsa_signer.public_key(), X25519, 1);
    let widths = [
        (&ed25519_suite, ed25519::Signature::SIZE),
        (&ml_dsa_suite, ml_dsa::Signature::<ml_dsa::MlDsa65>::SIZE),
    ];
    assert_eq!(identity.max_signature_size(), widths[1].1);
    assert_eq!(
        identity.keyed_signature_size(),
        Some(ed25519::Signature::SIZE)
    );

    for (suite, width) in widths {
        let signature = identity.sign(suite, NAMESPACE, MESSAGE).unwrap();
        assert_eq!(signature.len(), width);
        assert!(identity.verify(&label(0), suite, NAMESPACE, MESSAGE, signature.as_ref()));
    }
    let signature = identity.sign(&ed25519_suite, NAMESPACE, MESSAGE).unwrap();
    assert_eq!(
        signature.as_ref(),
        ed25519_signer
            .sign(NAMESPACE.get(), MESSAGE)
            .encode()
            .as_ref()
    );
}

/// Checks [Suite::scheme] across keyed and named suites.
#[test]
fn test_scheme() {
    let ed_other = ed25519::PrivateKey::from_seed(1);
    let secp = secp256r1::PrivateKey::from_seed(0);

    assert_eq!(keyed(V0).scheme(), None);
    assert_eq!(keyed(V1).scheme(), None);
    assert_eq!(
        Suite::named::<_, _, Blake3>(ed_other.public_key(), X25519, 3).scheme(),
        Some(3)
    );
    assert_eq!(
        Suite::named::<_, _, Blake3>(secp.public_key(), X25519, 7).scheme(),
        Some(7)
    );
}

/// Checks that entries make the suites [Suite::named] and [Suite::keyed] make, for every key a
/// set gives a peer and at every version.
#[test]
fn test_entries_make_the_suites_of_their_protocol() {
    let handshake = multi(label(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1]);

    // A named entry carries the key the set gives each peer.
    let named: Named<Name, _> = handshake.named(X25519, 3);
    for peer in [1, 2] {
        assert_eq!(
            named.suite(&key(peer)),
            Suite::named::<_, _, Blake3>(key(peer), X25519, 3)
        );
    }
    let secp = handshake.named::<secp256r1::PublicKey, _, Blake3>(X25519, 4);
    let secp_key = secp256r1::PrivateKey::from_seed(1).public_key();
    assert_eq!(
        secp.suite(&secp_key),
        Suite::named::<_, _, Blake3>(secp_key, X25519, 4)
    );

    // A keyed entry makes one suite for every peer. A node named by its key creates it.
    let handshake = multi(key(0), 0, &[TestKind::Ed25519, TestKind::Secp256r1]);
    for version in [V0, V1] {
        let keyed_entry: Keyed<Name, _> = handshake.keyed(X25519, version);
        assert_eq!(keyed_entry.suite(&()), keyed(version));
    }
}

/// Checks that a [Cups] entry makes the suite of its handshake entry with its record version.
#[test]
fn test_cups_entry_carries_the_record_version() {
    let upgrader = Cups::<_, ChaCha20Poly1305>::new(multi(key(0), 0, &[TestKind::Ed25519]));
    for version in [cups::Version::V0, cups::Version::V1] {
        let handshake = upgrader
            .handshake
            .named::<ed25519::PublicKey, _, Blake3>(X25519, 1);
        let named = upgrader.entry(handshake, version);
        assert_eq!(
            named.suite(&key(1)),
            cups::Suite::new(Suite::named::<_, _, Blake3>(key(1), X25519, 1), version)
        );
        let shortcut = upgrader.named::<ed25519::PublicKey, _, Blake3>(X25519, 1, version);
        assert_eq!(shortcut.suite(&key(1)), named.suite(&key(1)));
        let keyed_entry = upgrader.keyed::<ed25519::PublicKey, _, Blake3>(X25519, V1, version);
        assert_eq!(keyed_entry.suite(&()), cups::Suite::new(keyed(V1), version));
    }
}

/// Checks that a handshake refuses to create a named entry it holds no signer for.
#[test]
#[should_panic(expected = "handshake must hold a signer for")]
fn test_named_entry_requires_a_signer() {
    let handshake = multi(label(0), 0, &[TestKind::Ed25519]);
    let _ = handshake.named::<secp256r1::PublicKey, _, Blake3>(X25519, 1);
}

/// Registering the same key and KEM for BLAKE3 does not configure SHA3-256.
#[test]
#[should_panic(expected = "handshake must hold a signer for")]
fn test_entry_requires_registered_hasher() {
    let handshake = multi(key(0), 0, &[TestKind::Ed25519]);
    let _ = handshake.named::<Name, _, Sha3_256>(X25519, 7);
}

/// Checks that a handshake refuses to create a keyed entry it holds no signer for.
#[test]
#[should_panic(expected = "handshake must hold a signer for")]
fn test_keyed_entry_requires_a_signer() {
    let handshake = multi(key(0), 0, &[TestKind::Secp256r1]);
    let _ = handshake.keyed::<ed25519::PublicKey, _, Blake3>(X25519, V1);
}

/// A keyed entry requires the signer whose public key the local name encodes.
/// A different signer of the same type cannot sign for that name.
#[rstest]
#[case::label(label(0))]
#[case::unheld_key(key(5))]
#[should_panic(expected = "whose public key its name encodes")]
fn test_keyed_entry_requires_the_key_the_name_encodes(#[case] name: Name) {
    let handshake = multi(name, 0, &[TestKind::Ed25519]);
    let _ = handshake.keyed::<ed25519::PublicKey, _, Blake3>(X25519, V1);
}

/// Checks that a [Cups] upgrader refuses a keyed entry as its handshake does.
#[test]
#[should_panic(expected = "whose public key its name encodes")]
fn test_cups_keyed_entry_requires_the_key_the_name_encodes() {
    let upgrader = Cups::<_, ChaCha20Poly1305>::new(multi(label(0), 0, &[TestKind::Ed25519]));
    let _ = upgrader.keyed::<ed25519::PublicKey, _, Blake3>(X25519, V1, cups::Version::V1);
}

/// Checks that a listen panics when its bouncer admits a pair whose own suite does not pair
/// with its peer suite, by its scheme byte, its version, or its configuration, also when the
/// pair follows one that pairs.
#[rstest]
#[case::scheme(labeled(0, 7), labeled(1, 3))]
#[case::version(keyed(V1), labeled(1, 7))]
#[case::configuration(
    labeled(0, 7),
    Suite::named::<_, _, Blake3>(secp256r1::PrivateKey::from_seed(1).public_key(), X25519, 7)
)]
#[test_attr(commonware_macros::should_abort(
    expected = "own suite of an admitted pair does not pair with its peer suite"
))]
fn test_listen_panics_on_an_unpaired_admission(#[case] peer: Suite, #[case] own: Suite) {
    deterministic::Runner::timed(Duration::from_secs(5)).start(move |context| async move {
        let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
        let (mut listener_sink, _dialer_stream) = mocks::Channel::init();
        send_claim(&mut dialer_sink, &label(0), None).await.unwrap();
        let _ = holding(label(1), &[1])
            .listen(
                context,
                b"sake",
                |_| async move {
                    Admission::new(vec![((labeled(0, 7), ()), None), ((peer, ()), Some(own))])
                },
                &mut listener_stream,
                &mut listener_sink,
            )
            .await;
    });
}

/// Schemes whose signatures cost differently must not share estimates. Keys of one configuration
/// do.
#[test]
fn test_each_configuration_forks_the_strategy() {
    let signer = ed25519::PrivateKey::from_seed;
    let identity: Identity<_> = Identity::new(label(0))
        .with::<Blake3>(signer(0), X25519)
        .with::<Sha3_256>(signer(0), X25519)
        .with::<Blake3>(signer(1), X25519);
    let sake = Sake::new(identity, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE, Sequential);
    let forks: Vec<_> = sake.strategies.iter().map(|(types, _)| *types).collect();
    let blake3 = Id::of::<ed25519::PublicKey, X25519, Blake3>();
    let sha3 = Id::of::<ed25519::PublicKey, X25519, Sha3_256>();
    assert_eq!(forks, [blake3.types, sha3.types]);
}

/// Signs slowly with an Ed25519 key and records the threads that sign. A pool may run a job that
/// is cheaper than its hand-off on the calling thread.
#[derive(Clone)]
struct Slow {
    key: ed25519::PrivateKey,
    threads: Arc<Mutex<Vec<ThreadId>>>,
}

impl Random for Slow {
    fn random(rng: impl CryptoRng) -> Self {
        Self {
            key: ed25519::PrivateKey::random(rng),
            threads: Arc::default(),
        }
    }
}

impl Signer for Slow {
    type PublicKey = ed25519::PublicKey;
    type Signature = ed25519::Signature;

    fn public_key(&self) -> Self::PublicKey {
        self.key.public_key()
    }

    fn sign(&self, namespace: &[u8], message: &[u8]) -> Self::Signature {
        self.threads.lock().push(thread::current().id());
        thread::sleep(Duration::from_millis(20));
        self.key.sign(namespace, message)
    }
}

/// Refuses `stale` offers, then completes a handshake. Returns whether each side signed on the
/// task's own thread.
fn signs_on_task(version: KeyedVersion, stale: usize, strategy: impl Strategy) -> [bool; 2] {
    tokio::Runner::default().start(|context| async move {
        let signers = [0, 1].map(Slow::from_seed);
        let [dialer, listener] = signers.clone().map(|signer| {
            let identity = Identity::new(signer.public_key()).with::<Blake3>(signer, X25519);
            Sake::new(
                identity,
                SYNCHRONY_BOUND,
                MAX_HANDSHAKE_AGE,
                strategy.clone(),
            )
        });
        let suite = dialer
            .keyed::<ed25519::PublicKey, _, Blake3>(X25519, version)
            .suite(&());

        // The listener refuses an offer from the distant past before it signs anything.
        for _ in 0..stale {
            let offer = Context::<_, _, X25519, Blake3>::new(
                b"strategy",
                0,
                0..1,
                signers[0].key.clone(),
                listener.name(),
                version.into(),
            );
            let (_, syn) = dial_start(test_rng(), offer, Names::new(b"", b""));
            let (mut sink, mut stream) = mocks::Channel::init();
            let (mut reply, _replies) = mocks::Channel::init();
            send_claim(&mut sink, &dialer.name(), None).await.unwrap();
            let size = Syn::<ed25519::Signature, X25519>::SIZE;
            send_frame(&mut sink, syn.encode(), frame_size(size))
                .await
                .unwrap();
            let accepted = suite.clone();
            let refused = listener
                .clone()
                .listen(
                    context.child("stale"),
                    b"strategy",
                    |_| async { Admission::from(vec![(accepted, ())]) },
                    &mut stream,
                    &mut reply,
                )
                .await;
            assert!(matches!(
                refused,
                Err(Error::HandshakeError(HandshakeError::InvalidTimestamp(..)))
            ));
        }

        // Complete one handshake between the same peers.
        let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
        let (mut listener_sink, mut dialer_stream) = mocks::Channel::init();
        let (peer, accepted) = (listener.name(), suite.clone());
        let (dialed, listened) = join!(
            dialer.dial(
                context.child("dialer"),
                b"strategy",
                peer,
                suite,
                None,
                &mut dialer_stream,
                &mut dialer_sink,
            ),
            listener.listen(
                context.child("listener"),
                b"strategy",
                |_| async { Admission::from(vec![(accepted, ())]) },
                &mut listener_stream,
                &mut listener_sink,
            ),
        );
        dialed.unwrap();
        listened.unwrap();

        // Each side signs once per handshake.
        signers.map(|signer| {
            let threads = signer.threads.lock();
            assert_eq!(threads.len(), 1);
            threads[0] == thread::current().id()
        })
    })
}

/// A slow signature must not hold the thread that runs other tasks, even after offers that the
/// listener refuses cheaply.
#[rstest]
fn test_signing_runs_on_the_strategy(
    #[values(KeyedVersion::V0, KeyedVersion::V1)] version: KeyedVersion,
    #[values(0, 2, 20)] stale: usize,
) {
    let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
    assert_eq!(signs_on_task(version, stale, pool), [false, false]);
    assert_eq!(signs_on_task(version, stale, Sequential), [true, true]);
}

//! SAKE conformance tests

use crate::{
    Blake3, Keccak256, Sha3_256, Signer,
    ed25519::PrivateKey,
    handshake::sake::{
        Ack, Context, Names, Syn, SynAck, Version, X25519, dial_end, dial_start, listen_end,
        listen_start,
    },
    transcript::Hasher,
};
use commonware_codec::{Encode, conformance::CodecConformance};
use commonware_conformance::{Conformance, conformance_tests};
use commonware_math::algebra::Random;
use commonware_utils::TestRng;
use core::marker::PhantomData;
use rand::RngExt as _;

/// Runs a full handshake for the version `version` draws, logging every message and the summary of
/// the resulting transcript.
fn exchange<H: Hasher>(seed: u64, version: impl FnOnce(&mut TestRng) -> Version) -> Vec<u8> {
    let mut rng = TestRng::new(seed);
    let mut log = Vec::new();

    // Namespaces of 128 bytes or more reach the multi-byte packet lengths where transcript
    // framings differ, and a nonzero high byte pins the timestamp byte order. The listener's clock
    // runs ahead of the dialer's, so each message carries its sender's own timestamp.
    let mut namespace = vec![0u8; rng.random_range(0..=300)];
    rng.fill(&mut namespace[..]);
    let dialer_time = rng.random_range(1u64 << 56..1 << 63);
    let listener_time = dialer_time + rng.random_range(1..1000);

    let dialer_key = PrivateKey::random(&mut rng);
    let listener_key = PrivateKey::random(&mut rng);

    // Only V2 commits a scheme byte and names, so earlier versions draw none. The two names
    // differ in length. That pins their order and their framing.
    let version = version(&mut rng);
    let mut dialer_name = Vec::new();
    let mut listener_name = Vec::new();
    if matches!(version, Version::V2(_)) {
        dialer_name.resize(rng.random_range(0..=48), 0);
        rng.fill(&mut dialer_name[..]);
        listener_name.resize(dialer_name.len() + rng.random_range(1..=48), 0);
        rng.fill(&mut listener_name[..]);
    }

    let (dialer_state, dialer_greeting) = dial_start(
        &mut rng,
        Context::<_, _, X25519, H>::new(
            &namespace,
            dialer_time,
            listener_time..listener_time + 1,
            dialer_key.clone(),
            listener_key.public_key(),
            version,
        ),
        Names::new(&dialer_name, &listener_name),
    );
    log.extend(dialer_greeting.encode());

    let (listener_state, listener_greeting_ack) = listen_start(
        &mut rng,
        Context::<_, _, X25519, H>::new(
            &namespace,
            listener_time,
            dialer_time..dialer_time + 1,
            listener_key,
            dialer_key.public_key(),
            version,
        ),
        Names::new(&listener_name, &dialer_name),
        dialer_greeting,
    )
    .unwrap();
    log.extend(listener_greeting_ack.encode());

    let (dialer_ack, dialer_transcript) = dial_end(dialer_state, listener_greeting_ack).unwrap();
    log.extend(dialer_ack.encode());

    let listener_transcript = listen_end(listener_state, dialer_ack).unwrap();
    let summary = dialer_transcript.summarize();
    assert_eq!(summary, listener_transcript.summarize());
    log.extend(summary.encode());

    log
}

struct SakeV0<H = Blake3>(PhantomData<H>);

impl<H: Hasher> Conformance for SakeV0<H> {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange::<H>(seed, |_| Version::V0)
    }
}

struct SakeV1<H = Blake3>(PhantomData<H>);

impl<H: Hasher> Conformance for SakeV1<H> {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange::<H>(seed, |_| Version::V1)
    }
}

struct SakeV2<H = Blake3>(PhantomData<H>);

impl<H: Hasher> Conformance for SakeV2<H> {
    async fn commit(seed: u64) -> Vec<u8> {
        exchange::<H>(seed, |rng| Version::V2(rng.random_range(1..=u8::MAX)))
    }
}

conformance_tests! {
    SakeV0 => 4096,
    SakeV0<Sha3_256> => 4096,
    SakeV0<Keccak256> => 4096,
    SakeV1 => 4096,
    SakeV1<Sha3_256> => 4096,
    SakeV1<Keccak256> => 4096,
    SakeV2 => 4096,
    SakeV2<Sha3_256> => 4096,
    SakeV2<Keccak256> => 4096,
    CodecConformance<Syn<crate::ed25519::Signature>>,
    CodecConformance<SynAck<crate::ed25519::Signature>>,
    CodecConformance<Ack>,
}

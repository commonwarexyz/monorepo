#![no_main]

use arbitrary::Arbitrary;
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt, Encode, Read, Write as _};
use commonware_cryptography::{
    Blake3, Signer,
    ed25519::{PrivateKey, Signature as Ed25519Signature},
    handshake::sake::{
        Ack, Context, Error, Names, Syn, SynAck, Version, X25519, dial_end, dial_start, listen_end,
        listen_start,
    },
    secp256r1::standard,
    transcript::{self, Transcript},
};
use commonware_math::algebra::Random;
use commonware_utils::{FuzzRng, union_unique};
use libfuzzer_sys::fuzz_target;
use p256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{ops::Reduce, sec1::ToSec1Point as _},
};
use sha2::{Digest, Sha256};
use std::ops::Range;

const MAX_FRAME_BYTES: usize = 4096;
const MAX_TWEAK_BYTES: usize = 128;
const PRIVATE_KEY_SIZE: usize = 32;
const CHOSEN_KEY_CASE: u8 = 7;
const MAX_CHOSEN_KEY_SEED_BYTES: usize = 64;
const NAMESPACE: &[u8] = b"handshake_fuzz";
const SAKE_V1_NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE";
const SAKE_V1_MODES: [u8; 1] = [1];
const CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";
const CHOSEN_KEY_TIME: u64 = 0;
/// The names each side of a handshake goes by, its own first. [`Version::V2`] commits them.
const DIALER_NAMES: Names<'static> = Names::new(b"dialer", b"listener");
const LISTENER_NAMES: Names<'static> = Names::new(b"listener", b"dialer");

/// Input of the handshake target.
///
/// `case_selector` equal to `CHOSEN_KEY_CASE` runs the chosen secp256r1 key attack against a
/// SAKE V1 listener; any other value runs the operation `case_selector % 7`. An input that ends
/// before `case_selector` selects the chosen-key case. `chosen_key_seed` holds at most
/// `MAX_CHOSEN_KEY_SEED_BYTES` bytes and seeds the attack's keys.
#[derive(Debug)]
pub struct FuzzInput {
    syn_frame: Vec<u8>,
    synack_frame: Vec<u8>,
    ack_frame: Vec<u8>,
    dial_key_bytes: [u8; PRIVATE_KEY_SIZE],
    listen_key_bytes: [u8; PRIVATE_KEY_SIZE],
    dial_random_bytes: Vec<u8>,
    listen_random_bytes: Vec<u8>,
    range_start: u64,
    range_len: u16,
    time_offset: u16,
    out_of_range: bool,
    tamper_synack: bool,
    tamper_ack: bool,
    version: Version,
    case_selector: u8,
    chosen_key_seed: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let syn_frame = u.arbitrary()?;
        let synack_frame = u.arbitrary()?;
        let ack_frame = u.arbitrary()?;
        let dial_key_bytes = u.arbitrary()?;
        let listen_key_bytes = u.arbitrary()?;
        let dial_random_bytes = u.arbitrary()?;
        let listen_random_bytes = u.arbitrary()?;
        let range_start = u.arbitrary()?;
        let range_len = u.arbitrary()?;
        let time_offset = u.arbitrary()?;
        let out_of_range = u.arbitrary()?;
        let tamper_synack = u.arbitrary()?;
        let tamper_ack = u.arbitrary()?;
        let version = u.arbitrary()?;
        let case_selector = if u.is_empty() {
            CHOSEN_KEY_CASE
        } else {
            u.arbitrary()?
        };
        let seed_len =
            u.int_in_range(0..=MAX_CHOSEN_KEY_SEED_BYTES.min(u.len().saturating_sub(1)))?;
        let chosen_key_seed = u.bytes(seed_len)?.to_vec();
        Ok(Self {
            syn_frame,
            synack_frame,
            ack_frame,
            dial_key_bytes,
            listen_key_bytes,
            dial_random_bytes,
            listen_random_bytes,
            range_start,
            range_len,
            time_offset,
            out_of_range,
            tamper_synack,
            tamper_ack,
            version,
            case_selector,
            chosen_key_seed,
        })
    }
}

fn clamp_vec(mut data: Vec<u8>, max: usize) -> Vec<u8> {
    if data.len() > max {
        data.truncate(max);
    }
    data
}

fn read_syn(frame: &[u8]) {
    let mut buf = Bytes::from(clamp_vec(frame.to_vec(), MAX_FRAME_BYTES));
    let _ = Syn::<Ed25519Signature>::read_cfg(&mut buf, &());
}

fn read_synack(frame: &[u8]) {
    let mut buf = Bytes::from(clamp_vec(frame.to_vec(), MAX_FRAME_BYTES));
    let _ = SynAck::<Ed25519Signature>::read_cfg(&mut buf, &());
}

fn read_ack(frame: &[u8]) {
    let mut buf = Bytes::from(clamp_vec(frame.to_vec(), MAX_FRAME_BYTES));
    let _ = Ack::read_cfg(&mut buf, &());
}

fn make_range(start: u64, len: u16) -> Option<(Range<u64>, u64)> {
    let desired_span = (len as u64).saturating_add(1);
    let end = start.saturating_add(desired_span);
    if end <= start {
        return None;
    }
    // Calculate actual span based on the actual range
    let actual_span = end.saturating_sub(start);
    Some((start..end, actual_span))
}

fn choose_time(range: &Range<u64>, span: u64, offset: u16, out_of_range: bool) -> u64 {
    if out_of_range {
        return range.end.saturating_add(offset as u64).saturating_add(1);
    }

    let offset_in_range = (offset as u64) % span.max(1);
    let result = range.start.saturating_add(offset_in_range);

    if result >= range.end {
        range.start
    } else {
        result
    }
}

fn mutate_message<T>(original: &T, mask: &[u8]) -> Option<T>
where
    T: Encode + Read<Cfg = ()>,
{
    if mask.is_empty() {
        return None;
    }
    let mut encoded = original.encode().to_vec();
    for (byte, tweak) in encoded.iter_mut().zip(mask.iter().take(MAX_TWEAK_BYTES)) {
        *byte ^= *tweak;
    }
    let mut buf = Bytes::from(encoded);
    T::read_cfg(&mut buf, &()).ok()
}

fn private_key_from_bytes(bytes: &[u8; PRIVATE_KEY_SIZE]) -> Option<PrivateKey> {
    use commonware_codec::ReadExt;
    let mut buf = Copying(bytes.as_slice());
    PrivateKey::read(&mut buf).ok()
}

fn fuzz_handshake(input: &FuzzInput) {
    let Some((range, span)) = make_range(input.range_start, input.range_len) else {
        return;
    };

    let dial_secret = match private_key_from_bytes(&input.dial_key_bytes) {
        Some(key) => key,
        None => return,
    };
    let listen_secret = match private_key_from_bytes(&input.listen_key_bytes) {
        Some(key) => key,
        None => return,
    };

    let mut dial_rng = if input.dial_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.dial_random_bytes.clone())
    };

    let mut listen_rng = if input.listen_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.listen_random_bytes.clone())
    };

    let current_time = choose_time(&range, span, input.time_offset, input.out_of_range);

    let dial_ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range.clone(),
        dial_secret.clone(),
        listen_secret.public_key(),
        input.version,
    );
    let (dial_state, syn) = dial_start(&mut dial_rng, dial_ctx, DIALER_NAMES);

    let listen_ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range.clone(),
        listen_secret.clone(),
        dial_secret.public_key(),
        input.version,
    );
    let Ok((listen_state, synack)) = listen_start(&mut listen_rng, listen_ctx, LISTENER_NAMES, syn)
    else {
        return;
    };

    let synack_msg = if input.tamper_synack {
        mutate_message(&synack, &input.synack_frame).unwrap_or(synack)
    } else {
        synack
    };

    let Ok((ack, dial_transcript)) = dial_end(dial_state, synack_msg) else {
        return;
    };

    let ack_msg = if input.tamper_ack {
        mutate_message(&ack, &input.ack_frame).unwrap_or(ack)
    } else {
        ack
    };

    let Ok(listen_transcript) = listen_end(listen_state, ack_msg) else {
        return;
    };

    assert_eq!(dial_transcript.summarize(), listen_transcript.summarize());
}

fn fuzz_listen_with_random_syn(input: &FuzzInput) {
    let mut buf = Bytes::from(clamp_vec(input.syn_frame.clone(), MAX_FRAME_BYTES));
    let Ok(msg) = Syn::<Ed25519Signature>::read_cfg(&mut buf, &()) else {
        return;
    };
    let Some((range, span)) = make_range(input.range_start, input.range_len) else {
        return;
    };

    let dial_secret = match private_key_from_bytes(&input.dial_key_bytes) {
        Some(key) => key,
        None => return,
    };
    let listen_secret = match private_key_from_bytes(&input.listen_key_bytes) {
        Some(key) => key,
        None => return,
    };

    let mut listen_rng = if input.listen_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.listen_random_bytes.clone())
    };

    let current_time = choose_time(&range, span, input.time_offset, input.out_of_range);

    let ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range,
        listen_secret,
        dial_secret.public_key(),
        input.version,
    );
    let _ = listen_start(&mut listen_rng, ctx, LISTENER_NAMES, msg);
}

fn fuzz_dial_with_random_synack(input: &FuzzInput) {
    let mut buf = Bytes::from(clamp_vec(input.synack_frame.clone(), MAX_FRAME_BYTES));
    let Ok(msg) = SynAck::<Ed25519Signature>::read_cfg(&mut buf, &()) else {
        return;
    };
    let Some((range, span)) = make_range(input.range_start, input.range_len) else {
        return;
    };

    let dial_secret = match private_key_from_bytes(&input.dial_key_bytes) {
        Some(key) => key,
        None => return,
    };
    let listen_secret = match private_key_from_bytes(&input.listen_key_bytes) {
        Some(key) => key,
        None => return,
    };

    let mut dial_rng = if input.dial_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.dial_random_bytes.clone())
    };

    let current_time = choose_time(&range, span, input.time_offset, input.out_of_range);

    let ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range.clone(),
        dial_secret.clone(),
        listen_secret.public_key(),
        input.version,
    );
    let (state, _syn) = dial_start(&mut dial_rng, ctx, DIALER_NAMES);
    let _ = dial_end(state, msg);
}

fn fuzz_listen_with_random_ack(input: &FuzzInput) {
    let mut buf = Bytes::from(clamp_vec(input.ack_frame.clone(), MAX_FRAME_BYTES));
    let Ok(ack_msg) = Ack::read_cfg(&mut buf, &()) else {
        return;
    };
    let Some((range, span)) = make_range(input.range_start, input.range_len) else {
        return;
    };

    let dial_secret = match private_key_from_bytes(&input.dial_key_bytes) {
        Some(key) => key,
        None => return,
    };
    let listen_secret = match private_key_from_bytes(&input.listen_key_bytes) {
        Some(key) => key,
        None => return,
    };

    let mut dial_rng = if input.dial_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.dial_random_bytes.clone())
    };

    let mut listen_rng = if input.listen_random_bytes.is_empty() {
        FuzzRng::new(vec![0u8; 32])
    } else {
        FuzzRng::new(input.listen_random_bytes.clone())
    };

    let current_time = choose_time(&range, span, input.time_offset, input.out_of_range);

    let dial_ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range.clone(),
        dial_secret.clone(),
        listen_secret.public_key(),
        input.version,
    );
    let (_dial_state, syn) = dial_start(&mut dial_rng, dial_ctx, DIALER_NAMES);

    let listen_ctx = Context::<_, _, X25519>::new(
        b"handshake_fuzz",
        current_time,
        range.clone(),
        listen_secret.clone(),
        dial_secret.public_key(),
        input.version,
    );
    let Ok((listen_state, _synack)) =
        listen_start(&mut listen_rng, listen_ctx, LISTENER_NAMES, syn)
    else {
        return;
    };

    let _ = listen_end(listen_state, ack_msg);
}

// A dialer without the private key of its claimed identity builds that identity from the Syn
// digest: with `r = x(L) mod n` and `s = 1`, `Q = r^-1 (L - zG)` verifies `(r, 1)` when the
// signed transcript omits `Q`. The admitted claim `Q` models a bouncer that accepts it.
fn chosen_secp256r1_key(input: &FuzzInput) {
    let mut key_rng = FuzzRng::new(input.chosen_key_seed.clone());
    let listener = standard::PrivateKey::random(&mut key_rng);
    let listener_key = listener.public_key();
    let mut ephemeral_rng = FuzzRng::new(input.chosen_key_seed.clone());
    let ephemeral = x25519_dalek::EphemeralSecret::random_from_rng(&mut ephemeral_rng);
    let ephemeral_bytes = *x25519_dalek::PublicKey::from(&ephemeral).as_bytes();

    let mut transcript =
        Transcript::<Blake3>::new(NAMESPACE, transcript::Version::V1).fork(SAKE_V1_NAMESPACE);
    transcript
        .commit(SAKE_V1_MODES.as_slice())
        .commit(CHOSEN_KEY_TIME.encode())
        .commit(listener_key.encode())
        .commit(ephemeral_bytes.as_slice());
    let summary = transcript.summarize();

    let hash: [u8; 32] = Sha256::digest(union_unique(b"", summary.as_ref())).into();
    let z = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(hash));
    let listener_point = p256::PublicKey::from_sec1_bytes(listener_key.as_ref())
        .expect("listener key must be a valid point")
        .to_projective();
    let uncompressed = listener_point.to_sec1_point(false);
    let listener_x: [u8; 32] = uncompressed.as_bytes()[1..33]
        .try_into()
        .expect("uncompressed point must hold a 32-byte x coordinate");
    let r = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(listener_x));
    let Some(r_inv) = Option::<Scalar>::from(r.invert()) else {
        return;
    };
    let q: AffinePoint = ((listener_point - ProjectivePoint::GENERATOR * z) * r_inv).into();
    let Ok(claimed_key) = standard::PublicKey::decode(Copying(q.to_sec1_point(true).as_bytes()))
    else {
        return;
    };
    let Ok(raw_signature) = p256::ecdsa::Signature::from_scalars(r, Scalar::ONE) else {
        return;
    };
    let signature =
        standard::Signature::try_from(raw_signature).expect("s = 1 must be a low-s signature");

    let mut encoded = Vec::new();
    CHOSEN_KEY_TIME.write(&mut encoded);
    ephemeral_bytes.write(&mut encoded);
    signature.write(&mut encoded);
    let syn = Syn::<standard::Signature>::decode(Copying(encoded.as_slice()))
        .expect("forged Syn must decode");

    let mut listen_rng = FuzzRng::new(input.chosen_key_seed.clone());
    let listen_ctx = Context::<_, _, X25519>::new(
        NAMESPACE,
        CHOSEN_KEY_TIME,
        CHOSEN_KEY_TIME..CHOSEN_KEY_TIME + 1,
        listener,
        claimed_key.clone(),
        Version::V1,
    );
    let (listen_state, synack) =
        match listen_start(&mut listen_rng, listen_ctx, LISTENER_NAMES, syn) {
            Err(Error::InvalidSignature) => {
                fuzz_handshake(input);
                return;
            }
            Err(error) => panic!("unexpected Syn rejection: {error}"),
            Ok(success) => success,
        };

    let synack = synack.encode();
    let listener_time = u64::from_be_bytes(
        synack[0..8]
            .try_into()
            .expect("SynAck must start with the listener time"),
    );
    let listener_epk: [u8; 32] = synack[8..40]
        .try_into()
        .expect("SynAck must hold the listener ephemeral key");
    transcript
        .commit(claimed_key.encode())
        .commit(listener_time.encode())
        .commit(listener_epk.as_slice());
    let shared = ephemeral.diffie_hellman(&x25519_dalek::PublicKey::from(listener_epk));
    transcript.commit(shared.as_bytes().as_slice());
    let confirmation = transcript.fork(CONFIRMATION_D2L).summarize();
    let ack = Ack::decode(Copying(confirmation.as_ref())).expect("confirmation must decode");
    assert!(
        listen_end(listen_state, ack).is_err(),
        "chosen secp256r1 identity completed authentication without its private key"
    );
}

fn fuzz(input: FuzzInput) {
    match input.case_selector {
        CHOSEN_KEY_CASE => chosen_secp256r1_key(&input),
        selector => match selector % 7 {
            0 => read_syn(&input.syn_frame),
            1 => read_synack(&input.synack_frame),
            2 => read_ack(&input.ack_frame),
            3 => fuzz_handshake(&input),
            4 => fuzz_listen_with_random_syn(&input),
            5 => fuzz_dial_with_random_synack(&input),
            6 => fuzz_listen_with_random_ack(&input),
            _ => unreachable!(),
        },
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

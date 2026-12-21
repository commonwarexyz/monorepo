#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{Decode, DecodeExt as _, Encode, FixedSize};
use commonware_cryptography::{
    Signer, Verifier as _,
    bls12381::{
        dkg::golden::{
            DealerLog, Info, Output, PrivateKey, PublicKey, Setup, SignedDealerLog, deal, observe,
        },
        primitives::sharing::ModeVersion,
    },
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TestRng, TryCollect as _, ordered::Set};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::{BTreeMap, hash_map::DefaultHasher},
    fmt::Write as _,
    hash::{Hash, Hasher as _},
    num::NonZeroU32,
    sync::{LazyLock, OnceLock},
};

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_BLS12381_DKG_GOLDEN_DECODE_FUZZ";
const MAX_PLAYERS: u32 = 3;
const MAX_DEALERS: u32 = 2;
const MAX_MUTATIONS: usize = 3;
const SEED: u64 = 0;
const MAX_LIMIT_CHOICE: u8 = 7;
/// The message kinds, in selector order.
const MESSAGES: [Message; 7] = [
    Message::Signed,
    Message::Output,
    Message::Log,
    Message::Setup,
    Message::PrivateKey,
    Message::PublicKey,
    Message::Signature,
];

/// The message an identity key signs.
const SIGNED: &[u8] = b"signed message";

/// Built once because [`Setup::new`] is expensive.
static SETUP: LazyLock<Setup> = LazyLock::new(|| Setup::new(NonZeroU32::new(MAX_PLAYERS).unwrap()));

/// The setup's encoding, built once because the setup holds many curve points.
static SETUP_BYTES: LazyLock<Bytes> = LazyLock::new(|| SETUP.encode());

/// Bytes of the setup's encoding that a check changes: the player count and the first curve
/// points, far fewer than the thousands of generators any player count needs.
const SETUP_PREFIX: usize = 4 + 2 * 48 + 2;

/// An identity key whose private key, public key and signature over [`SIGNED`] are decoded.
static KEY: LazyLock<PrivateKey> = LazyLock::new(|| PrivateKey::random(TestRng::new(SEED)));

type Signature = <PrivateKey as Signer>::Signature;

/// One honest round per shape, dealt once because [`deal`] and [`observe`] take seconds.
struct Round {
    info: Info,
    dealer: PublicKey,
    signed: Bytes,
    log: Bytes,
    output: Output<PublicKey>,
}

static ROUNDS: [[OnceLock<Round>; MAX_DEALERS as usize]; MAX_PLAYERS as usize] =
    [const { [const { OnceLock::new() }; MAX_DEALERS as usize] }; MAX_PLAYERS as usize];

fn round(players: u32, dealers: u32) -> &'static Round {
    ROUNDS[players as usize - 1][dealers as usize - 1].get_or_init(|| {
        let mut rng = TestRng::new(SEED);
        let keys: Vec<PrivateKey> = (0..players).map(|_| PrivateKey::random(&mut rng)).collect();
        let player_set: Set<PublicKey> = keys.iter().map(|k| k.public()).try_collect().unwrap();
        let dealer_set: Set<PublicKey> = keys[..dealers as usize]
            .iter()
            .map(|k| k.public())
            .try_collect()
            .unwrap();
        let info = Info::new::<N3f1>(NAMESPACE, 0, None, dealer_set, player_set).unwrap();
        let mut logs = BTreeMap::new();
        let mut first = None;
        for key in &keys[..dealers as usize] {
            let signed = deal(&mut rng, &SETUP, &info, key, None, &Sequential).unwrap();
            let encoded = signed.encode();
            let (dealer, log) = signed.identify(&info).expect("honest log");
            assert_eq!(dealer, key.public());
            first.get_or_insert((dealer.clone(), encoded, log.encode()));
            logs.insert(dealer, log);
        }
        let (dealer, signed, log) = first.unwrap();
        let output = observe(&mut rng, &SETUP, &info, logs, &Sequential).unwrap();
        Round {
            info,
            dealer,
            signed,
            log,
            output,
        }
    })
}

#[derive(Debug, Clone, Copy)]
enum Message {
    Signed,
    Output,
    Log,
    Setup,
    PrivateKey,
    PublicKey,
    Signature,
}

#[derive(Debug)]
enum Mutation {
    Flip { position: u16, mask: u8 },
    Truncate { position: u16 },
    Extend { byte: u8 },
}

impl<'a> Arbitrary<'a> for Mutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=2u8)? {
            0 => Self::Flip {
                position: u.arbitrary()?,
                mask: u.int_in_range(1..=u8::MAX)?,
            },
            1 => Self::Truncate {
                position: u.arbitrary()?,
            },
            _ => Self::Extend {
                byte: u.arbitrary()?,
            },
        })
    }
}

#[derive(Debug)]
pub struct FuzzInput {
    message: Message,
    players: u32,
    dealers: u32,
    limit: u32,
    mutations: Vec<Mutation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let message = MESSAGES[u.int_in_range(0..=MESSAGES.len() - 1)?];
        let players = u.int_in_range(1..=MAX_PLAYERS)?;
        let dealers = u.int_in_range(1..=players.min(MAX_DEALERS))?;
        // The decoder's participant limit: exact, one below the player count, or roomy.
        let limit = match u.int_in_range(0..=MAX_LIMIT_CHOICE)? {
            0 => players,
            1 => players.saturating_sub(1).max(1),
            _ => MAX_PLAYERS,
        };
        let count = u.int_in_range(0..=MAX_MUTATIONS)?;
        let mutations = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            message,
            players,
            dealers,
            limit,
            mutations,
        })
    }
}

fn mutate(honest: &[u8], mutations: &[Mutation]) -> Vec<u8> {
    let mut bytes = honest.to_vec();
    for mutation in mutations {
        match *mutation {
            Mutation::Flip { position, mask } => {
                if !bytes.is_empty() {
                    let at = position as usize % bytes.len();
                    bytes[at] ^= mask;
                }
            }
            Mutation::Truncate { position } => {
                bytes.truncate(position as usize % (bytes.len() + 1));
            }
            Mutation::Extend { byte } => bytes.push(byte),
        }
    }
    bytes
}

/// Decodes `bytes`. An accepted value must encode back to exactly `bytes`, and the
/// honest encoding must be accepted if and only if the round fits the limit.
fn decode<T: Decode<Cfg = (NonZeroU32, ModeVersion)> + Encode>(
    bytes: &[u8],
    honest: &[u8],
    fits: bool,
    cfg: &(NonZeroU32, ModeVersion),
) -> Option<T> {
    let decoded = T::decode_cfg(Bytes::copy_from_slice(bytes), cfg).ok();
    if bytes == honest {
        assert_eq!(decoded.is_some(), fits, "honest encoding and the limit");
    }
    let decoded = decoded?;
    assert_eq!(decoded.encode_size(), bytes.len());
    assert_eq!(decoded.encode().as_ref(), bytes, "one encoding per value");
    Some(decoded)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

fn hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// A public key or signature shows its encoding through `AsRef`, `Deref`, `Display` and
/// `Debug`, the last two as lowercase hex.
fn check_views<
    T: Encode + AsRef<[u8]> + core::ops::Deref<Target = [u8]> + core::fmt::Display + core::fmt::Debug,
>(
    value: &T,
) {
    let encoded = value.encode();
    assert_eq!(value.as_ref(), encoded.as_ref());
    assert_eq!(&**value, encoded.as_ref());
    assert_eq!(value.to_string(), hex(&encoded));
    assert_eq!(format!("{value:?}"), hex(&encoded));
}

/// A setup decodes only for the player count it was built for, which it then supports and no
/// more, and encodes back to exactly its bytes. Decoding the honest setup takes most of a second,
/// so it runs once per process.
static HONEST_SETUP: LazyLock<()> = LazyLock::new(|| {
    let expected = NonZeroU32::new(MAX_PLAYERS).unwrap();
    let decoded =
        Setup::decode_cfg(SETUP_BYTES.clone(), &expected).expect("the honest setup decodes");
    assert_eq!(decoded.encode(), *SETUP_BYTES, "one encoding per setup");
    assert!(decoded.supports(MAX_PLAYERS));
    assert!(!decoded.supports(MAX_PLAYERS + 1));
    for smaller in 1..MAX_PLAYERS {
        let smaller = NonZeroU32::new(smaller).unwrap();
        assert!(
            Setup::decode_cfg(SETUP_BYTES.clone(), &smaller).is_err(),
            "a setup decoded for another player count"
        );
    }
});

/// A changed setup prefix never decodes: it holds far fewer generators than any player count
/// needs, whatever its player count and generator count claim.
fn check_setup(input: &FuzzInput) {
    LazyLock::force(&HONEST_SETUP);
    let bytes = mutate(&SETUP_BYTES[..SETUP_PREFIX], &input.mutations);
    let expected = NonZeroU32::new(input.limit).unwrap();
    assert!(
        Setup::decode_cfg(Bytes::copy_from_slice(&bytes), &expected).is_err(),
        "a {}-byte setup decoded",
        bytes.len()
    );
}

/// An accepted private key encodes back to its bytes, signs what its public key verifies, and
/// has the honest public key exactly when it is the honest key: scalars below the group order
/// map to distinct points.
fn check_private_key(input: &FuzzInput) {
    let honest = KEY.encode();
    let bytes = mutate(&honest, &input.mutations);
    let Ok(decoded) = PrivateKey::decode(Bytes::copy_from_slice(&bytes)) else {
        assert_ne!(bytes, honest.as_ref(), "honest private key rejected");
        return;
    };
    assert_eq!(
        decoded.encode().as_ref(),
        bytes,
        "one encoding per private key"
    );
    let public = decoded.public_key();
    assert_eq!(public == KEY.public_key(), bytes == honest.as_ref());
    let signature = decoded.sign(NAMESPACE, &bytes);
    assert!(public.verify(NAMESPACE, &bytes, &signature));
    check_views(&public);
    check_views(&signature);
}

/// An accepted public key encodes back to its bytes, orders and hashes as them, and verifies the
/// honest key's signature exactly when it is the honest key.
fn check_public_key(input: &FuzzInput) {
    let key = KEY.public_key();
    let honest = key.encode();
    let bytes = mutate(&honest, &input.mutations);
    let Ok(decoded) = PublicKey::decode(Bytes::copy_from_slice(&bytes)) else {
        assert_ne!(bytes, honest.as_ref(), "honest public key rejected");
        return;
    };
    assert_eq!(
        decoded.encode().as_ref(),
        bytes,
        "one encoding per public key"
    );
    check_views(&decoded);
    assert_eq!(decoded.cmp(&key), bytes.as_slice().cmp(honest.as_ref()));
    // A key hashes as its fixed-size encoding.
    let raw: [u8; PublicKey::SIZE] = bytes.as_slice().try_into().unwrap();
    assert_eq!(hash(&decoded), hash(&raw));
    let signature = KEY.sign(NAMESPACE, SIGNED);
    assert_eq!(
        decoded.verify(NAMESPACE, SIGNED, &signature),
        bytes == honest.as_ref(),
        "a signature verified under another key"
    );
}

/// A signature decodes from any bytes of its size, encodes back to them, and verifies exactly
/// when it is the honest signature: changing the nonce point changes the challenge, and
/// changing the response breaks the verification equation.
fn check_signature(input: &FuzzInput) {
    let signature = KEY.sign(NAMESPACE, SIGNED);
    let honest = signature.encode();
    let bytes = mutate(&honest, &input.mutations);
    match Signature::decode(Bytes::copy_from_slice(&bytes)) {
        Ok(decoded) => {
            assert_eq!(
                decoded.encode().as_ref(),
                bytes,
                "one encoding per signature"
            );
            check_views(&decoded);
            assert_eq!(
                KEY.public_key().verify(NAMESPACE, SIGNED, &decoded),
                bytes == honest.as_ref(),
                "a changed signature verified"
            );
        }
        Err(_) => assert_ne!(
            bytes.len(),
            honest.len(),
            "a signature-sized input was rejected"
        ),
    }
}

fn fuzz(input: FuzzInput) {
    let cfg = (NonZeroU32::new(input.limit).unwrap(), ModeVersion::v0());
    let fits = input.players <= input.limit;

    match input.message {
        Message::Setup => check_setup(&input),
        Message::PrivateKey => check_private_key(&input),
        Message::PublicKey => check_public_key(&input),
        Message::Signature => check_signature(&input),
        Message::Signed => {
            let round = round(input.players, input.dealers);
            let honest = &round.signed;
            let bytes = mutate(honest, &input.mutations);
            let Some(decoded) = decode::<SignedDealerLog>(&bytes, honest, fits, &cfg) else {
                return;
            };
            match decoded.identify(&round.info) {
                Some((dealer, log)) => {
                    assert_eq!(
                        bytes,
                        honest.as_ref(),
                        "a changed message kept its signature"
                    );
                    assert_eq!(dealer, round.dealer);
                    assert_eq!(log.encode(), round.log);
                }
                None => assert_ne!(bytes, honest.as_ref(), "honest message lost its signature"),
            }
        }
        Message::Log => {
            let round = round(input.players, input.dealers);
            let honest = &round.log;
            let bytes = mutate(honest, &input.mutations);
            decode::<DealerLog>(&bytes, honest, fits, &cfg);
        }
        Message::Output => {
            let round = round(input.players, input.dealers);
            let honest = round.output.encode();
            let bytes = mutate(&honest, &input.mutations);
            let Some(decoded) = decode::<Output<PublicKey>>(&bytes, &honest, fits, &cfg) else {
                return;
            };
            assert_eq!(decoded == round.output, bytes == honest.as_ref());
            let players = decoded.players().len();
            assert!(players <= input.limit as usize);
            assert!((1..=input.limit as usize).contains(&decoded.dealers().len()));
            assert_eq!(decoded.public().total().get() as usize, players);
            assert!(decoded.quorum().get() as usize <= players);
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

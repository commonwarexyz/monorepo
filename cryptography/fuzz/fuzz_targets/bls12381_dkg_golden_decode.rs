#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::bls12381::{
    dkg::golden::{
        DealerLog, Info, Output, PrivateKey, PublicKey, Setup, SignedDealerLog, deal, observe,
    },
    primitives::sharing::ModeVersion,
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TestRng, TryCollect as _, ordered::Set};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{LazyLock, OnceLock},
};

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_BLS12381_DKG_GOLDEN_DECODE_FUZZ";
const MAX_PLAYERS: u32 = 3;
const MAX_DEALERS: u32 = 2;
const MAX_MUTATIONS: usize = 3;
const SEED: u64 = 0;
const MAX_LIMIT_CHOICE: u8 = 7;

/// Built once because [`Setup::new`] is expensive.
static SETUP: LazyLock<Setup> = LazyLock::new(|| Setup::new(NonZeroU32::new(MAX_PLAYERS).unwrap()));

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
        let message = match u.int_in_range(0..=2u8)? {
            0 => Message::Signed,
            1 => Message::Output,
            _ => Message::Log,
        };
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

fn fuzz(input: FuzzInput) {
    let round = round(input.players, input.dealers);
    let cfg = (NonZeroU32::new(input.limit).unwrap(), ModeVersion::v0());
    let fits = input.players <= input.limit;

    match input.message {
        Message::Signed => {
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
            let honest = &round.log;
            let bytes = mutate(honest, &input.mutations);
            decode::<DealerLog>(&bytes, honest, fits, &cfg);
        }
        Message::Output => {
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

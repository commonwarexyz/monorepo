#![no_main]

//! Encodings of the Feldman-Desmedt DKG's public messages, and the checks that consume them.
//! One input runs one operation:
//! - decoding a changed copy of an honest round's output, dealer message, private share,
//!   acknowledgement, dealer log or signed dealer log: an accepted value encodes back to exactly
//!   those bytes, within the type's maximum encoded size, and the honest bytes are accepted if
//!   and only if the round fits the decoder's participant limit. Only the honest bytes pass the
//!   signature, share and acknowledgement checks, and a log's summary splits its players into
//!   disjoint acknowledgements and reveals, which its debug output never prints;
//! - drawing a value with `Arbitrary`: it decodes back to an equal value;
//! - starting a reshare from a decoded or drawn output: the round is accepted if and only if the
//!   output's sharing matches its players and their quorum, and the dealers are a nonempty subset
//!   of its players holding at least that quorum.

use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_codec::{Copying, Decode, Encode, FixedSize, RangeCfg, Read};
use commonware_cryptography::{
    Signer,
    bls12381::{
        dkg::feldman_desmedt::{
            Dealer, DealerLog, DealerLogSummary, DealerMessageError, DealerPrivMsg, DealerPubMsg,
            Error, Info, Logs, Output, Player, PlayerAck, PlayerAckError, Reveal, SignedDealerLog,
            observe,
        },
        primitives::{
            sharing::{Mode, ModeVersion},
            variant::{MinPk, Variant},
        },
    },
    ed25519::{PrivateKey, PublicKey},
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1, TestRng, TryCollect as _, ordered::Set};
use core::{
    fmt::{Debug, Write as _},
    num::NonZeroU32,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_BLS12381_DKG_FELDMAN_DESMEDT_DECODE_FUZZ";
/// Four players tolerate one fault, so a dealer may reveal one share and still publish its
/// results; fewer players tolerate none.
const MAX_PLAYERS: u32 = 4;
const MAX_MUTATIONS: usize = 3;
const MAX_LIMIT_CHOICE: u8 = 7;
const MAX_DRAW_BYTES: usize = 4096;
/// The participant limit drawn values are decoded under. Draws reach past it (a drawn sharing
/// has up to 100 players, and `MAX_DRAW_BYTES` hold dozens of commitment coefficients or log
/// entries), so they land on both sides.
const DRAW_LIMIT: u32 = 16;
const SEED: u64 = 0;
/// Flip, truncate and extend.
const MUTATION_KINDS: u8 = 3;
/// The top bit of a reshare's dealer mask selects an outsider; bit `i` below it selects the
/// previous output's `i`th player.
const OUTSIDER_BIT: u8 = 1 << 7;
const PLAYER_BITS: u8 = OUTSIDER_BIT - 1;

/// The operations, in selector order: the empty input decodes an honest round.
const OPERATIONS: [Operation; 2] = [Operation::Decode, Operation::Draw];
/// The encoded types, in selector order: the empty input decodes an honest output.
const KINDS: [Kind; 6] = [
    Kind::Output,
    Kind::PubMsg,
    Kind::PrivMsg,
    Kind::Ack,
    Kind::Log,
    Kind::Signed,
];

type V = MinPk;

/// Encoded size of one commitment coefficient.
const COEFFICIENT_SIZE: usize = <<V as Variant>::Public as FixedSize>::SIZE;

/// An honest round in which every dealer deals to every player and every player acknowledges
/// every dealer, but the first dealer only receives the acknowledgements of the first `acks`
/// players and reveals the shares of the others.
struct Round {
    keys: Vec<PrivateKey>,
    info: Info<V, PublicKey>,
    pub_msg: DealerPubMsg<V>,
    priv_msgs: Vec<DealerPrivMsg>,
    signed: SignedDealerLog<V, PublicKey>,
    log: DealerLog<V, PublicKey>,
    /// The output, when enough dealers published their results.
    output: Option<Output<V, PublicKey>>,
}

static ROUNDS: [[OnceLock<Round>; MAX_PLAYERS as usize + 1]; MAX_PLAYERS as usize] =
    [const { [const { OnceLock::new() }; MAX_PLAYERS as usize + 1] }; MAX_PLAYERS as usize];

/// An identity outside every round.
static OUTSIDER: OnceLock<PrivateKey> = OnceLock::new();

fn outsider() -> &'static PrivateKey {
    OUTSIDER.get_or_init(|| PrivateKey::random(TestRng::new(SEED.wrapping_add(1))))
}

/// Identities in the order of their public keys, which is the order of a round's players.
fn keys(players: u32) -> Vec<PrivateKey> {
    let mut rng = TestRng::new(SEED);
    let mut keys: Vec<PrivateKey> = (0..players).map(|_| PrivateKey::random(&mut rng)).collect();
    keys.sort_by_key(|key| key.public_key());
    keys
}

fn info(keys: &[PrivateKey]) -> Info<V, PublicKey> {
    let set: Set<PublicKey> = keys.iter().map(|k| k.public_key()).try_collect().unwrap();
    Info::new::<N3f1>(
        NAMESPACE,
        0,
        None,
        Mode::NonZeroCounter,
        Reveal::V1,
        set.clone(),
        set,
    )
    .expect("a valid round")
}

fn round(players: u32, acks: u32) -> &'static Round {
    ROUNDS[players as usize - 1][acks as usize].get_or_init(|| {
        let mut rng = TestRng::new(SEED);
        let keys = keys(players);
        let info = info(&keys);
        let mut dealers = Vec::new();
        let mut first = None;
        for key in &keys {
            let (dealer, pub_msg, priv_msgs) =
                Dealer::start::<N3f1>(&mut rng, info.clone(), key.clone(), None).unwrap();
            first.get_or_insert_with(|| {
                (
                    pub_msg.clone(),
                    priv_msgs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>(),
                )
            });
            dealers.push((key.public_key(), dealer, pub_msg, priv_msgs));
        }
        let mut signed_logs = Vec::new();
        for (i, (dealer_key, mut dealer, pub_msg, priv_msgs)) in dealers.into_iter().enumerate() {
            for (j, (key, (player_key, priv_msg))) in keys.iter().zip(priv_msgs).enumerate() {
                assert_eq!(player_key, key.public_key());
                let mut player = Player::new(info.clone(), key.clone()).unwrap();
                let ack = player
                    .dealer_message::<N3f1>(dealer_key.clone(), pub_msg.clone(), priv_msg)
                    .unwrap()
                    .expect("a fresh player acknowledges");
                if i != 0 || j < acks as usize {
                    dealer.receive_player_ack(player_key, ack).unwrap();
                }
            }
            signed_logs.push(dealer.finalize::<N3f1>());
        }
        let mut logs = Logs::<V, PublicKey, N3f1>::new(info.clone());
        let mut first_log = None;
        for signed in &signed_logs {
            let (dealer, log) = signed.clone().check(&info).expect("an honest log");
            first_log.get_or_insert_with(|| log.clone());
            logs.record(dealer, log);
        }
        let output = observe(&mut rng, logs, &Sequential).ok();
        if acks == players {
            assert!(output.is_some(), "an honest round failed");
        }
        let (pub_msg, priv_msgs) = first.unwrap();
        Round {
            keys,
            info,
            pub_msg,
            priv_msgs,
            signed: signed_logs.swap_remove(0),
            log: first_log.unwrap(),
            output,
        }
    })
}

#[derive(Clone, Copy)]
enum Operation {
    Decode,
    Draw,
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Output,
    PubMsg,
    PrivMsg,
    Ack,
    Log,
    Signed,
}

#[derive(Debug)]
enum Mutation {
    Flip { position: u16, mask: u8 },
    Truncate { position: u16 },
    Extend { byte: u8 },
}

#[derive(Debug)]
enum Op {
    /// Decodes a changed copy of the honest `kind` of a round with `players` players, `acks` of
    /// whom the first dealer heard from (all of them for an output), admitting at most `limit`
    /// participants.
    Decode {
        kind: Kind,
        players: u32,
        acks: u32,
        limit: u32,
        mutations: Vec<Mutation>,
        /// The dealer mask of a reshare from a decoded output.
        dealers: u8,
    },
    /// Draws a `kind` from `bytes` with `Arbitrary`.
    Draw {
        kind: Kind,
        /// The dealer mask of a reshare from a drawn output.
        dealers: u8,
        bytes: Vec<u8>,
    },
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
}

impl<'a> Arbitrary<'a> for Kind {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(KINDS[u.int_in_range(0..=KINDS.len() - 1)?])
    }
}

impl<'a> Arbitrary<'a> for Mutation {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=MUTATION_KINDS - 1)? {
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

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The empty input selects every player and no outsider as reshare dealers.
        let dealers = |u: &mut Unstructured<'a>| {
            Ok::<_, arbitrary::Error>(u.arbitrary::<u8>()? ^ PLAYER_BITS)
        };
        let op = match OPERATIONS[u.int_in_range(0..=OPERATIONS.len() - 1)?] {
            Operation::Decode => {
                let kind = u.arbitrary()?;
                let players = u.int_in_range(1..=MAX_PLAYERS)?;
                let acks = u.int_in_range(0..=players)?;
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
                Op::Decode {
                    kind,
                    players,
                    acks,
                    limit,
                    mutations,
                    dealers: dealers(u)?,
                }
            }
            Operation::Draw => {
                let kind = u.arbitrary()?;
                let dealers = dealers(u)?;
                let len = u.int_in_range(0..=MAX_DRAW_BYTES)?;
                let bytes = u.bytes(len.min(u.len()))?.to_vec();
                Op::Draw {
                    kind,
                    dealers,
                    bytes,
                }
            }
        };
        Ok(Self { op })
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

/// Decodes `bytes`. An accepted value encodes back to exactly `bytes`, within `max_size`, and
/// the honest encoding is accepted if and only if it `fits` the decoder's limit.
fn decode<T: Read + Encode>(
    bytes: &[u8],
    honest: &[u8],
    fits: bool,
    cfg: &T::Cfg,
    max_size: usize,
) -> Option<T> {
    let decoded = T::decode_cfg(Bytes::copy_from_slice(bytes), cfg).ok();
    if bytes == honest {
        assert_eq!(decoded.is_some(), fits, "honest encoding and the limit");
    }
    let decoded = decoded?;
    assert_eq!(decoded.encode_size(), bytes.len());
    assert_eq!(decoded.encode().as_ref(), bytes, "one encoding per value");
    assert!(bytes.len() <= max_size, "past the maximum encoded size");
    Some(decoded)
}

/// A drawn value decodes back to an equal value if and only if it is `valid` for the decoder,
/// judged from the value and its encoding. Returns the value and its encoding.
fn draw<T>(bytes: &[u8], cfg: &T::Cfg, valid: impl Fn(&T, &[u8]) -> bool) -> Option<(T, Bytes)>
where
    T: for<'a> Arbitrary<'a> + Read + Encode + PartialEq + Debug,
{
    let value = T::arbitrary(&mut Unstructured::new(bytes)).ok()?;
    let encoded = value.encode();
    assert_eq!(encoded.len(), value.encode_size());
    let expected = valid(&value, &encoded);
    match T::decode_cfg(encoded.clone(), cfg) {
        Ok(decoded) => {
            assert!(expected, "decoded past the limit: {value:?}");
            assert_eq!(decoded, value);
            Some((value, encoded))
        }
        Err(err) => {
            assert!(!expected, "a drawn value failed to decode: {err:?}");
            None
        }
    }
}

/// Every value of a type without a participant limit decodes.
const fn unlimited<T>(_: &T, _: &[u8]) -> bool {
    true
}

/// Reads the length prefix that starts `encoded` with the codec's own reader, and returns it with
/// the bytes after it.
fn length(encoded: &[u8]) -> (usize, &[u8]) {
    let mut reader = Copying(encoded);
    let length = usize::read_cfg(&mut reader, &RangeCfg::new(..)).expect("a length prefix");
    (length, reader.0)
}

/// The commitment's coefficient count and the results' entry count of an encoded dealer log: a
/// length-prefixed commitment, then a tag that is zero for results listing their players, whose
/// keys come length-prefixed.
fn log_counts(encoded: &[u8]) -> (usize, usize) {
    let (coefficients, rest) = length(encoded);
    let rest = &rest[coefficients * COEFFICIENT_SIZE..];
    let entries = if rest[0] == 0 {
        length(&rest[1..]).0
    } else {
        0
    };
    (coefficients, entries)
}

fn within_limit(count: usize) -> bool {
    count <= DRAW_LIMIT as usize
}

/// A log's summary splits its players into disjoint acknowledgements and reveals, and its debug
/// output marks each reveal as redacted and never prints a dealt share.
fn check_log(
    log: &DealerLog<V, PublicKey>,
    shares: &[DealerPrivMsg],
) -> DealerLogSummary<PublicKey> {
    let summary = log.summary();
    let printed = format!("{log:?}");
    let reveals = match &summary {
        DealerLogSummary::TooManyReveals => 0,
        DealerLogSummary::Ok { acks, reveals } => {
            assert!(acks.iter().all(|player| reveals.position(player).is_none()));
            reveals.len()
        }
    };
    assert_eq!(printed.matches("Reveal(REDACTED)").count(), reveals);
    for share in shares {
        assert!(
            !printed.contains(&hex(&share.encode())),
            "a share was printed"
        );
    }
    summary
}

/// A reshare from `previous` is accepted if and only if the previous sharing has one share per
/// player and a threshold equal to their quorum, and the selected dealers are a nonempty subset
/// of the previous players holding at least that quorum.
fn check_reshare(previous: &Output<V, PublicKey>, mask: u8) {
    let mut dealers: Vec<PublicKey> = previous
        .players()
        .iter()
        .enumerate()
        .filter(|(i, _)| *i < PLAYER_BITS.count_ones() as usize && mask & (1 << i) != 0)
        .map(|(_, p)| p.clone())
        .collect();
    let with_outsider = mask & OUTSIDER_BIT != 0
        && previous
            .players()
            .position(&outsider().public_key())
            .is_none();
    if with_outsider {
        dealers.push(outsider().public_key());
    }
    let dealers = Set::from_iter_dedup(dealers);
    let players = previous.players().clone();
    let quorum = previous.quorum::<N3f1>();
    let consistent = previous.public().total().get() as usize == players.len()
        && previous.public().required() == quorum;
    let subset = !with_outsider;
    let enough = dealers.len() >= quorum as usize;
    let result = Info::<V, PublicKey>::new::<N3f1>(
        NAMESPACE,
        1,
        Some(previous.clone()),
        Mode::NonZeroCounter,
        Reveal::V1,
        dealers.clone(),
        players,
    );
    match result {
        Ok(info) => {
            assert!(!dealers.is_empty() && consistent && subset && enough);
            assert_eq!(info.round(), 1);
        }
        Err(Error::NumDealers(n)) => {
            assert_eq!(n, dealers.len());
            assert!(dealers.is_empty() || !enough);
        }
        Err(Error::InvalidPreviousOutput) => assert!(!consistent),
        Err(Error::DealerNotInRound(_)) => assert!(!subset),
        Err(err) => panic!("unexpected error: {err:?}"),
    }
}

fn decode_kind(
    kind: Kind,
    players: u32,
    acks: u32,
    limit: u32,
    mutations: &[Mutation],
    dealers: u8,
) {
    let acks = if matches!(kind, Kind::Output) {
        players
    } else {
        acks
    };
    let round = round(players, acks);
    let max = NonZeroU32::new(limit).unwrap();
    let quorum = N3f1::quorum(commonware_utils::NZU32!(players));
    let too_many_reveals = players - acks > N3f1::max_faults(commonware_utils::NZU32!(players));
    let dealer = round.keys[0].public_key();
    match kind {
        Kind::Output => {
            let output = round.output.as_ref().unwrap();
            let honest = output.encode();
            let bytes = mutate(&honest, mutations);
            let Some(decoded) = decode::<Output<V, PublicKey>>(
                &bytes,
                &honest,
                players <= limit,
                &(max, ModeVersion::v0()),
                Output::<V, PublicKey>::max_encode_size(max),
            ) else {
                return;
            };
            assert_eq!(decoded == *output, bytes == honest.as_ref());
            check_reshare(&decoded, dealers);
        }
        Kind::PubMsg => {
            let honest = round.pub_msg.encode();
            let bytes = mutate(&honest, mutations);
            let Some(decoded) = decode::<DealerPubMsg<V>>(
                &bytes,
                &honest,
                quorum <= limit,
                &max,
                DealerPubMsg::<V>::max_encode_size(max),
            ) else {
                return;
            };
            let mut player = Player::new(round.info.clone(), round.keys[0].clone()).unwrap();
            let result = player.dealer_message::<N3f1>(dealer, decoded, round.priv_msgs[0].clone());
            assert_eq!(
                result.is_ok(),
                bytes == honest.as_ref(),
                "a changed commitment matched the share: {result:?}"
            );
        }
        Kind::PrivMsg => {
            let honest = round.priv_msgs[0].encode();
            let bytes = mutate(&honest, mutations);
            let Some(decoded) = decode::<DealerPrivMsg>(&bytes, &honest, true, &(), honest.len())
            else {
                return;
            };
            let mut player = Player::new(round.info.clone(), round.keys[0].clone()).unwrap();
            let result =
                player.dealer_message::<N3f1>(dealer.clone(), round.pub_msg.clone(), decoded);
            if bytes == honest.as_ref() {
                assert!(matches!(result, Ok(Some(_))));
                // A dealer's message is acknowledged once.
                let repeated = player.dealer_message::<N3f1>(
                    dealer,
                    round.pub_msg.clone(),
                    round.priv_msgs[0].clone(),
                );
                assert!(matches!(repeated, Ok(None)));
            } else {
                assert!(matches!(
                    result,
                    Err(DealerMessageError::InvalidDealerShare)
                ));
                let outsider = player.dealer_message::<N3f1>(
                    outsider().public_key(),
                    round.pub_msg.clone(),
                    round.priv_msgs[0].clone(),
                );
                assert!(matches!(
                    outsider,
                    Err(DealerMessageError::UnexpectedDealer)
                ));
            }
        }
        Kind::Ack => {
            // A dealer dealt afresh, and the first player's acknowledgement of it.
            let key = &round.keys[0];
            let (mut fresh, pub_msg, priv_msgs) = Dealer::<V, PrivateKey>::start::<N3f1>(
                TestRng::new(SEED),
                round.info.clone(),
                key.clone(),
                None,
            )
            .unwrap();
            let mut player = Player::new(round.info.clone(), key.clone()).unwrap();
            let ack = player
                .dealer_message::<N3f1>(dealer, pub_msg, priv_msgs[0].1.clone())
                .unwrap()
                .unwrap();
            let honest = ack.encode();
            let bytes = mutate(&honest, mutations);
            let Some(decoded) =
                decode::<PlayerAck<PublicKey>>(&bytes, &honest, true, &(), honest.len())
            else {
                return;
            };
            assert!(matches!(
                fresh.receive_player_ack(outsider().public_key(), decoded.clone()),
                Err(PlayerAckError::UnexpectedPlayer)
            ));
            let result = fresh.receive_player_ack(key.public_key(), decoded);
            if bytes == honest.as_ref() {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(PlayerAckError::InvalidAck)));
            }
        }
        Kind::Log => {
            let honest = round.log.encode();
            let bytes = mutate(&honest, mutations);
            let entries = if too_many_reveals { quorum } else { players };
            let Some(decoded) = decode::<DealerLog<V, PublicKey>>(
                &bytes,
                &honest,
                entries <= limit,
                &max,
                DealerLog::<V, PublicKey>::max_encode_size(max),
            ) else {
                return;
            };
            assert_eq!(decoded == round.log, bytes == honest.as_ref());
            let summary = check_log(&decoded, &round.priv_msgs);
            if bytes == honest.as_ref() {
                match summary {
                    DealerLogSummary::TooManyReveals => assert!(too_many_reveals),
                    DealerLogSummary::Ok {
                        acks: acked,
                        reveals,
                    } => {
                        assert!(!too_many_reveals);
                        let expected = |range: core::ops::Range<usize>| -> Vec<PublicKey> {
                            round.keys[range].iter().map(|k| k.public_key()).collect()
                        };
                        let mut acked = acked.iter().cloned().collect::<Vec<_>>();
                        let mut want = expected(0..acks as usize);
                        acked.sort();
                        want.sort();
                        assert_eq!(acked, want);
                        let mut revealed = reveals.iter().cloned().collect::<Vec<_>>();
                        let mut want = expected(acks as usize..players as usize);
                        revealed.sort();
                        want.sort();
                        assert_eq!(revealed, want);
                    }
                }
            }
        }
        Kind::Signed => {
            let honest = round.signed.encode();
            let bytes = mutate(&honest, mutations);
            let entries = if too_many_reveals { quorum } else { players };
            let Some(decoded) = decode::<SignedDealerLog<V, PublicKey>>(
                &bytes,
                &honest,
                entries <= limit,
                &max,
                SignedDealerLog::<V, PublicKey>::max_encode_size(max),
            ) else {
                return;
            };
            assert_eq!(decoded == round.signed, bytes == honest.as_ref());
            match decoded.check(&round.info) {
                Some((signer, log)) => {
                    assert_eq!(bytes, honest.as_ref(), "a changed log kept its signature");
                    assert_eq!(signer, dealer);
                    assert_eq!(log, round.log);
                }
                None => assert_ne!(bytes, honest.as_ref(), "an honest log lost its signature"),
            }
        }
    }
}

fn draw_kind(kind: Kind, dealers: u8, bytes: &[u8]) {
    let limit = NonZeroU32::new(DRAW_LIMIT).unwrap();
    // A log is within the limit when its commitment and its results are.
    let log_within = |encoded: &[u8]| {
        let (coefficients, entries) = log_counts(encoded);
        within_limit(coefficients) && within_limit(entries)
    };
    match kind {
        Kind::Output => {
            // A drawn output may run out of bytes before it has a dealer or a player, which an
            // encoded output must have. Its sharing commits to random coefficients, none of them
            // the identity, so `required` is its coefficient count.
            let valid = |output: &Output<V, PublicKey>, _: &[u8]| {
                let sharing = output.public();
                !output.dealers().is_empty()
                    && !output.players().is_empty()
                    && within_limit(sharing.total().get() as usize)
                    && within_limit(sharing.required() as usize)
                    && within_limit(output.dealers().len())
                    && within_limit(output.players().len())
                    && within_limit(output.revealed().len())
            };
            if let Some((output, _)) = draw(bytes, &(limit, ModeVersion::v1()), valid) {
                check_reshare(&output, dealers);
            }
        }
        Kind::PubMsg => {
            draw::<DealerPubMsg<V>>(bytes, &limit, |_, encoded| within_limit(length(encoded).0));
        }
        Kind::PrivMsg => {
            draw::<DealerPrivMsg>(bytes, &(), unlimited);
        }
        Kind::Ack => {
            draw::<PlayerAck<PublicKey>>(bytes, &(), unlimited);
        }
        Kind::Log => {
            let drawn =
                draw::<DealerLog<V, PublicKey>>(bytes, &limit, |_, encoded| log_within(encoded));
            if let Some((log, encoded)) = drawn {
                let entries = match check_log(&log, &[]) {
                    DealerLogSummary::TooManyReveals => 0,
                    DealerLogSummary::Ok { acks, reveals } => acks.len() + reveals.len(),
                };
                assert_eq!(log_counts(&encoded).1, entries);
            }
        }
        Kind::Signed => {
            // The dealer's key comes before the log.
            draw::<SignedDealerLog<V, PublicKey>>(bytes, &limit, |_, encoded| {
                log_within(&encoded[PublicKey::SIZE..])
            });
        }
    }
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Decode {
            kind,
            players,
            acks,
            limit,
            mutations,
            dealers,
        } => decode_kind(kind, players, acks, limit, &mutations, dealers),
        Op::Draw {
            kind,
            dealers,
            bytes,
        } => draw_kind(kind, dealers, &bytes),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

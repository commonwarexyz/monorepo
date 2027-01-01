//! Checks the two DKGs on the paths of the dealer and of the player.

use crate::{
    recorder::{FILL, freed},
    residue::{Inconclusive, Public, Residue, Seed, nothing, residue, residue_beside},
};
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _, FixedSize as _};
use commonware_cryptography::{
    PublicKey, Signer, Verifier, bls12381,
    bls12381::{
        dkg::{
            feldman_desmedt::{
                Dealer, DealerMessageError, DealerPrivMsg, DealerPubMsg, Error, Failure,
                FinalizeError, Info, Logs, Output, Player, PlayerAck, Reveal, SignedDealerLog,
                deal, observe,
            },
            golden::{self, fuzz},
        },
        primitives::{
            group::{G1, Scalar, Share},
            sharing::{Mode, ModeVersion},
            variant::MinPk,
        },
    },
    ed25519,
    transcript::Summary,
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
use commonware_utils::{
    N3f1, NZU32, TestRng, TryCollect as _,
    ordered::{Map, Set},
};
use rand_core::Rng as _;
use std::{
    collections::BTreeMap,
    hint::black_box,
    sync::{Arc, LazyLock},
};

const CLEAN: Result<Vec<Residue>, Inconclusive> = Ok(Vec::new());

/// Participants of a round. More than four, so that a vector without a reservation grows.
const N: u32 = 7;

/// Players that a dealer may reveal the share of.
const REVEALS: usize = 2;

/// Dealers whose logs a player needs, and coefficients of a commitment.
const REQUIRED: usize = 5;

/// The dealer that no player answers. It is the first one, so that every selection meets its log.
const OMITTED: usize = 0;

/// Another dealer.
const DEALER: usize = 1;

type Pk = ed25519::PublicKey;
type Sk = ed25519::PrivateKey;

/// Returns the `count` blocks with a commitment of `coefficients` points that dropping `value` frees.
///
/// A commitment is published, but its block has the points in projective form, as the products with
/// the secret coefficients left them. What this form reveals is not analysed. The cases recompute
/// the value for every secret and take out one block for each copy, which must have its exact bytes.
fn commitments<T: Send>(coefficients: usize, count: usize, value: T) -> Vec<Vec<u8>> {
    let mut blocks = freed(|| drop(black_box(value)));
    blocks.retain(|block| block.len() == coefficients * size_of::<G1>());
    assert_eq!(blocks.len(), count);
    blocks
}

fn keys<S: Signer>(n: u32) -> Vec<S> {
    let mut keys: Vec<_> = (0..u64::from(n)).map(S::from_seed).collect();
    keys.sort_by_key(|key| key.public_key());
    keys
}

fn participants<S: Signer>(keys: &[S]) -> Set<S::PublicKey> {
    keys.iter().map(Signer::public_key).try_collect().unwrap()
}

fn info<P: PublicKey>(previous: Option<Output<MinPk, P>>, keys: &Set<P>) -> Info<MinPk, P> {
    Info::new::<N3f1>(
        b"wiping",
        u64::from(previous.is_some()),
        previous,
        Mode::NonZeroCounter,
        Reveal::V1,
        keys.clone(),
        keys.clone(),
    )
    .unwrap()
}

/// What a dealer sends, and the answers to it.
struct Dealing {
    public: DealerPubMsg<MinPk>,
    /// The encoding of the private message of each player.
    private: Vec<Vec<u8>>,
    acks: Vec<PlayerAck<Pk>>,
    /// The log, which reveals the share of the first [REVEALS] players. That of dealer [OMITTED]
    /// has no results.
    log: SignedDealerLog<MinPk, Pk>,
}

/// A round with the messages of all dealers.
///
/// Its public values are decoded, so none of them has a block from the dealer. The signatures in
/// the logs are verified, because this step uses a `HashMap` with a random order.
struct Round {
    /// The randomness of the dealers starts from this number.
    start: u64,
    keys: Vec<Sk>,
    info: Info<MinPk, Pk>,
    shares: Option<Map<Pk, Share>>,
    dealings: Vec<Dealing>,
    logs: Logs<MinPk, Pk, N3f1>,
}

impl Round {
    fn new(start: u64, reshare: bool) -> Self {
        let keys = keys::<Sk>(N);
        let participants = participants(&keys);
        let (previous, shares) = if reshare {
            let mut rng = TestRng::new(1_000_000 + start);
            let mode = Mode::NonZeroCounter;
            let (output, shares) =
                deal::<MinPk, _, N3f1>(&mut rng, mode, participants.clone()).unwrap();
            let cfg = (NZU32!(N), ModeVersion::v0());
            let output = Output::decode_cfg(output.encode(), &cfg).unwrap();
            (Some(output), Some(shares))
        } else {
            (None, None)
        };
        let info = info(previous, &participants);
        let mut round = Self {
            start,
            logs: Logs::new(info.clone()),
            keys,
            info,
            shares,
            dealings: Vec::new(),
        };
        for at in 0..N as usize {
            let (mut dealer, public, private) = round.start(at);
            let public = DealerPubMsg::decode_cfg(public.encode(), &NZU32!(N)).unwrap();
            let mut acks = Vec::new();
            for (at_player, (player, message)) in private.iter().enumerate() {
                let ack = round
                    .player(at_player)
                    .dealer_message::<N3f1>(round.dealer(at), public.clone(), message.clone())
                    .unwrap()
                    .unwrap();
                if at_player >= REVEALS && at != OMITTED {
                    dealer
                        .receive_player_ack(player.clone(), ack.clone())
                        .unwrap();
                }
                acks.push(ack);
            }
            let log = dealer.finalize::<N3f1>().encode();
            let log = SignedDealerLog::decode_cfg(log, &NZU32!(N)).unwrap();
            let (dealer, checked) = log.clone().check(&round.info).unwrap();
            round.logs.record(dealer, checked);
            round.dealings.push(Dealing {
                public,
                private: private
                    .iter()
                    .map(|(_, message)| message.encode().to_vec())
                    .collect(),
                acks,
                log,
            });
        }
        round.logs.pre_verify(&mut TestRng::new(0), &Sequential);
        round
    }

    fn dealer(&self, at: usize) -> Pk {
        self.keys[at].public_key()
    }

    fn player(&self, at: usize) -> Player<MinPk, Sk> {
        Player::new(self.info.clone(), self.keys[at].clone()).unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn start(
        &self,
        at: usize,
    ) -> (
        Dealer<MinPk, Sk>,
        DealerPubMsg<MinPk>,
        Vec<(Pk, DealerPrivMsg)>,
    ) {
        let share = self
            .shares
            .as_ref()
            .map(|shares| shares.value(at).unwrap().clone());
        // Each dealer has a seed of its own.
        let mut rng = TestRng::new(self.start * 100 + at as u64);
        Dealer::start::<N3f1>(&mut rng, self.info.clone(), self.keys[at].clone(), share).unwrap()
    }

    /// Runs a dealer, and returns its message and its log.
    fn deal(&self, at: usize) -> (DealerPubMsg<MinPk>, SignedDealerLog<MinPk, Pk>) {
        let (mut dealer, public, private) = self.start(at);
        if at != OMITTED {
            let acks = &self.dealings[at].acks;
            for ((player, _), ack) in private.iter().zip(acks).skip(REVEALS) {
                dealer
                    .receive_player_ack(player.clone(), ack.clone())
                    .unwrap();
            }
        }
        (public, dealer.finalize::<N3f1>())
    }

    /// Decodes the private message of a dealer for a player.
    fn message(&self, dealer: usize, player: usize) -> DealerPrivMsg {
        DealerPrivMsg::decode(Copying(&self.dealings[dealer].private[player])).unwrap()
    }

    /// Frees what anyone computes from the messages and logs that the dealers publish.
    ///
    /// A share of one does not match a commitment, but a player checks it like any other.
    fn observe(&self) -> Vec<Vec<u8>> {
        let mut public = freed(|| {
            for (at, dealing) in self.dealings.iter().enumerate() {
                let one = DealerPrivMsg::new(Scalar::from(1));
                let checked = self.player(PLAYER).dealer_message::<N3f1>(
                    self.dealer(at),
                    dealing.public.clone(),
                    one,
                );
                assert!(matches!(
                    checked,
                    Err(DealerMessageError::InvalidDealerShare)
                ));
            }
            black_box(observe(&mut TestRng::new(0), self.logs.clone(), &Sequential).unwrap());
        });
        for dealing in &self.dealings {
            public.push(dealing.public.encode().to_vec());
            public.push(dealing.log.encode().to_vec());
            public.push(dealing.acks[PLAYER].encode().to_vec());
        }
        public
    }
}

/// The player that the cases run. No log reveals its share.
const PLAYER: usize = REVEALS;

/// Returns one round for each secret.
///
/// The top byte of a coordinate has few values. With this start, each public one still has enough
/// of them for the check to recognize it. Pick another start if a change to an encoding brings
/// back a residue of one byte. A leak stays with every start.
fn rounds(reshare: bool) -> Vec<Round> {
    (40..48).map(|start| Round::new(start, reshare)).collect()
}

static FRESH: LazyLock<Vec<Round>> = LazyLock::new(|| rounds(false));
static RESHARE: LazyLock<Vec<Round>> = LazyLock::new(|| rounds(true));

/// Returns the number of the secret that `seed` starts.
fn index(mut seed: Seed) -> usize {
    let first = seed.next_u64();
    (0..8)
        .find(|&index| TestRng::new(index).next_u64() == first)
        .unwrap() as usize
}

fn trusted(mut seed: Seed) -> (Output<MinPk, Pk>, Map<Pk, Share>) {
    let participants = participants(&keys::<Sk>(N));
    deal::<MinPk, _, N3f1>(&mut seed, Mode::NonZeroCounter, participants).unwrap()
}

#[test]
fn trusted_deal() {
    let found = residue_beside(
        |seed| commitments(REQUIRED, 1, trusted(seed).0),
        |seed| vec![trusted(seed).0.encode().to_vec()],
        |seed| {
            black_box(trusted(seed));
        },
    );
    assert_eq!(found, CLEAN);
}

/// A sharing holds no bytes that nobody wrote, because these can come from the stack.
///
/// Without a cached value it has two null pointers for each player.
#[test]
fn unused_cells() {
    let (output, _) = trusted(TestRng::new(0));
    let blocks = freed(|| drop(black_box(output)));
    let cells = N as usize * 2 * size_of::<usize>();
    assert_eq!(
        blocks
            .iter()
            .filter(|block| block.len() == cells && block.iter().all(|&byte| byte == 0))
            .count(),
        1
    );
}

/// Runs the dealer `AT` of a round. It leaves its commitment in the message and in the log.
fn dealing<const AT: usize>(rounds: &'static [Round], published: Public, public: Public) {
    let found = residue_beside(published, public, |seed| {
        black_box(rounds[index(seed)].deal(AT));
    });
    assert_eq!(found, CLEAN);
}

/// The dealer publishes the shares of two players and has the acknowledgements of the others.
#[test]
fn dealer() {
    dealing::<DEALER>(
        &FRESH,
        |seed| commitments(REQUIRED, 2, FRESH[index(seed)].deal(DEALER)),
        |seed| FRESH[index(seed)].observe(),
    );
    dealing::<DEALER>(
        &RESHARE,
        |seed| commitments(REQUIRED, 2, RESHARE[index(seed)].deal(DEALER)),
        |seed| RESHARE[index(seed)].observe(),
    );
}

/// A dealer keeps a tag and one word for each player, and writes both.
///
/// The first players have not answered, and the word is a pointer to the share. The others have an
/// index that counts from zero.
#[test]
fn collected_answers() {
    let round = &FRESH[0];
    let blocks = freed(|| {
        black_box(round.deal(DEALER));
    });
    let pointer = usize::from_ne_bytes([FILL; size_of::<usize>()]);
    let mut expected = vec![[0, pointer]; REVEALS];
    expected.extend((0..N as usize - REVEALS).map(|index| [1, index]));
    let expected: Vec<_> = expected
        .into_iter()
        .flatten()
        .flat_map(usize::to_ne_bytes)
        .collect();
    assert_eq!(blocks.iter().filter(|block| **block == expected).count(), 1);
}

/// Returns what the dealer publishes that no player answers. This includes no share.
fn omitted(round: &Round) -> Vec<Vec<u8>> {
    let dealing = &round.dealings[OMITTED];
    vec![
        dealing.public.encode().to_vec(),
        dealing.log.encode().to_vec(),
    ]
}

#[test]
fn dealer_without_answers() {
    dealing::<OMITTED>(
        &FRESH,
        |seed| commitments(REQUIRED, 2, FRESH[index(seed)].deal(OMITTED)),
        |seed| omitted(&FRESH[index(seed)]),
    );
    dealing::<OMITTED>(
        &RESHARE,
        |seed| commitments(REQUIRED, 2, RESHARE[index(seed)].deal(OMITTED)),
        |seed| omitted(&RESHARE[index(seed)]),
    );
}

/// The share of any player of this dealer is secret.
#[test]
fn check_finds_a_share_that_was_not_revealed() {
    let found = residue(
        |seed| omitted(&FRESH[index(seed)]),
        |seed| {
            black_box(FRESH[index(seed)].dealings[OMITTED].private[0].clone());
        },
    );
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 32,
            bytes: 32
        }])
    );
}

/// The result for a player has no space for a signature while the dealer has none.
///
/// A signature of BLS12-381 is large, and the bytes of one that nobody wrote can come from the
/// stack.
#[test]
fn dealer_without_signatures() {
    fn start(
        mut seed: Seed,
    ) -> (
        DealerPubMsg<MinPk>,
        SignedDealerLog<MinPk, bls12381::PublicKey>,
    ) {
        let keys = keys::<bls12381::PrivateKey>(4);
        let info = info(None, &participants(&keys));
        let (dealer, message, private) =
            Dealer::<MinPk, _>::start::<N3f1>(&mut seed, info, keys[0].clone(), None).unwrap();
        black_box(private);
        (message, dealer.finalize::<N3f1>())
    }
    let found = residue_beside(
        |seed| commitments(3, 2, start(seed)),
        |seed| {
            let (message, log) = start(seed);
            vec![message.encode().to_vec(), log.encode().to_vec()]
        },
        |seed| {
            black_box(start(seed));
        },
    );
    assert_eq!(found, CLEAN);
}

/// Writes secret bytes to the stack, where values with unused space can take them from.
#[inline(never)]
fn soil(secret: u64) {
    let mut bytes = [0u8; 1 << 14];
    TestRng::new(secret).fill_bytes(&mut bytes);
    black_box(&mut bytes);
}

/// Selecting logs keeps the outcome of each check. Neither that of a usable log nor that of one
/// without results has unused space, and neither has the log.
///
/// Three dealers omit their results here, so the selection checks every log and fails.
#[test]
fn unavailable_logs() {
    let round = &FRESH[0];
    let logs: Vec<_> = (0..3)
        .map(|at| round.start(at).0.finalize::<N3f1>().encode())
        .collect();
    let found = residue(nothing, |mut seed| {
        let secret = seed.next_u64();
        let mut recorded = Logs::<MinPk, Pk, N3f1>::new(round.info.clone());
        for log in &logs {
            soil(secret);
            let log = SignedDealerLog::<MinPk, Pk>::decode_cfg(log.clone(), &NZU32!(N)).unwrap();
            let (dealer, log) = log.check(&round.info).unwrap();
            soil(secret);
            assert!(!recorded.record(dealer, log));
        }
        soil(secret);
        recorded.pre_verify(&mut TestRng::new(0), &Sequential);
        soil(secret);
        recorded.pre_verify(&mut TestRng::new(0), &Sequential);
        let failure = observe(&mut TestRng::new(0), recorded, &Sequential).unwrap_err();
        let Failure::InsufficientLogs {
            faults,
            unavailable,
            ..
        } = &failure;
        assert!(faults.is_empty());
        assert_eq!(unavailable.len(), N as usize);
        black_box(failure);
    });
    assert_eq!(found, CLEAN);
}

/// A log that ends before the results of its players reserves no space for them.
#[test]
fn truncated_log() {
    let round = &FRESH[0];
    let sizes = |log: &[u8], valid: bool| -> Vec<usize> {
        let blocks = freed(|| {
            let decoded = SignedDealerLog::<MinPk, Pk>::decode_cfg(Copying(log), &NZU32!(N));
            assert_eq!(decoded.is_ok(), valid);
        });
        blocks.iter().map(Vec::len).collect()
    };

    // The number of results follows the dealer, its commitment, a tag and the players.
    let dealing = &round.dealings[DEALER];
    let players = participants(&round.keys);
    let head = (
        (round.dealer(DEALER), dealing.public.clone()),
        (0u8, players),
    )
        .encode();
    let counted = [&head[..], &(N as usize).encode()].concat();
    let log = dealing.log.encode();
    assert!(log.starts_with(&counted));

    // The number alone changes nothing. A complete log has the block of the acknowledgements.
    assert_eq!(sizes(&counted, false), sizes(&head, false));
    let acks = N as usize * <Pk as Verifier>::Signature::SIZE;
    assert!(sizes(&log, true).contains(&acks));
}

/// Gives the player the message of every dealer twice, and one that does not match.
fn receive(round: &Round) -> Player<MinPk, Sk> {
    let mut player = round.player(PLAYER);
    for (at, dealing) in round.dealings.iter().enumerate() {
        let mut message = |private| {
            player.dealer_message::<N3f1>(round.dealer(at), dealing.public.clone(), private)
        };
        let wrong = message(round.message(at, PLAYER + 1));
        assert!(matches!(wrong, Err(DealerMessageError::InvalidDealerShare)));
        assert!(message(round.message(at, PLAYER)).unwrap().is_some());
        assert!(message(round.message(at, PLAYER)).unwrap().is_none());
    }
    player
}

fn finalize(round: &Round, player: Player<MinPk, Sk>) -> Result<Share, FinalizeError<Pk>> {
    let logs = round.logs.clone();
    player
        .finalize::<N3f1>(&mut TestRng::new(0), logs, &Sequential)
        .map(|(_, share)| share)
}

/// Checks what a player leaves in a fresh round and in a reshare.
fn both_rounds(run: fn(&'static [Round], Seed)) {
    let found = residue(
        |seed| FRESH[index(seed)].observe(),
        |seed| run(&FRESH, seed),
    );
    assert_eq!(found, CLEAN);
    let found = residue(
        |seed| RESHARE[index(seed)].observe(),
        |seed| run(&RESHARE, seed),
    );
    assert_eq!(found, CLEAN);
}

#[test]
fn player() {
    both_rounds(|rounds, seed| {
        let round = &rounds[index(seed)];
        black_box(finalize(round, receive(round)).unwrap());
    });
}

/// A player that restarts replays its messages. Without one of them it can neither resume nor
/// finalize.
#[test]
fn restarted_player() {
    fn run(rounds: &'static [Round], seed: Seed) {
        let round = &rounds[index(seed)];
        let logs: BTreeMap<_, _> = round
            .dealings
            .iter()
            .map(|dealing| dealing.log.clone().check(&round.info).unwrap())
            .collect();
        let resume = |from| {
            let messages = (from..round.dealings.len()).map(|at| {
                let public = round.dealings[at].public.clone();
                (round.dealer(at), public, round.message(at, PLAYER))
            });
            let key = round.keys[PLAYER].clone();
            Player::resume::<N3f1>(round.info.clone(), key, &logs, messages)
        };
        let (player, _) = resume(0).unwrap();
        black_box(finalize(round, player).unwrap());
        assert!(matches!(
            resume(DEALER + 1),
            Err(Error::MissingPlayerDealing)
        ));

        let mut player = round.player(PLAYER);
        let public = round.dealings[0].public.clone();
        player
            .dealer_message::<N3f1>(round.dealer(0), public, round.message(0, PLAYER))
            .unwrap();
        let missing = finalize(round, player);
        assert!(matches!(
            missing,
            Err(FinalizeError::Error(Error::MissingPlayerDealing))
        ));
    }
    both_rounds(run);
}

/// A player without some messages takes these shares from the logs.
#[test]
fn revealed_player() {
    fn run(rounds: &'static [Round], seed: Seed) {
        let round = &rounds[index(seed)];
        let mut player = round.player(0);
        for at in DEALER + 1..round.dealings.len() {
            let public = round.dealings[at].public.clone();
            player
                .dealer_message::<N3f1>(round.dealer(at), public, round.message(at, 0))
                .unwrap();
        }
        black_box(finalize(round, player).unwrap());
    }
    both_rounds(run);
}

/// The vectors of shares are wiped in full and hold nothing between the shares.
///
/// A scalar that is wiped is zero, and so is a vector of them. In some builds a vector of pairs
/// has only zeros between its scalars too, but it has another size.
#[test]
fn recovered_shares() {
    let round = &FRESH[0];
    let player = receive(round);
    let blocks = freed(|| {
        black_box(finalize(round, player).unwrap());
    });
    assert_eq!(wiped(&blocks, REQUIRED * size_of::<Scalar>()), 1);
}

/// Counts the blocks of `size` bytes that hold only zeros.
fn wiped(blocks: &[Vec<u8>], size: usize) -> usize {
    blocks
        .iter()
        .filter(|block| block.len() == size && block.iter().all(|&byte| byte == 0))
        .count()
}

/// A Golden round without proofs.
struct GoldenRound {
    /// The randomness of the dealers starts from this number.
    start: u64,
    keys: Vec<golden::PrivateKey>,
    info: golden::Info,
    shares: Option<Vec<Share>>,
    /// The encoded dealing of each dealer.
    dealings: Vec<Arc<[u8]>>,
}

impl GoldenRound {
    fn new(start: u64, reshare: bool) -> Self {
        let mut rng = TestRng::new(2_000_000);
        let mut keys: Vec<_> = (0..N)
            .map(|_| golden::PrivateKey::random(&mut rng))
            .collect();
        keys.sort_by_key(|key| key.public());
        let participants: Set<_> = keys.iter().map(|key| key.public()).try_collect().unwrap();

        // An output of a round is made from its published parts.
        let (previous, shares) = if reshare {
            let mut rng = TestRng::new(1_000_000 + start);
            let mode = Mode::NonZeroCounter;
            let (output, shares) =
                deal::<MinPk, _, N3f1>(&mut rng, mode, participants.clone()).unwrap();
            let encoded = (
                (Summary::random(&mut rng), output.public().clone()),
                (
                    NZU32!(REQUIRED as u32),
                    participants.clone(),
                    participants.clone(),
                ),
            )
                .encode();
            let cfg = (NZU32!(N), ModeVersion::v0());
            let output = golden::Output::decode_cfg(encoded, &cfg).unwrap();
            (Some(output), Some(shares.values().to_vec()))
        } else {
            (None, None)
        };
        let round = u64::from(reshare);
        let info = golden::Info::new::<N3f1>(
            b"wiping",
            round,
            previous,
            participants.clone(),
            participants,
        )
        .unwrap();
        let mut round = Self {
            start,
            keys,
            info,
            shares,
            dealings: Vec::new(),
        };
        let mut rng = TestRng::new(start);
        for at in 0..round.keys.len() {
            let dealing = round.deal(&mut rng, at).encoded();
            round.dealings.push(dealing[..].into());
        }
        round
    }

    fn deal(&self, rng: &mut Seed, at: usize) -> fuzz::Unproven {
        let share = self.shares.as_ref().map(|shares| shares[at].clone());
        fuzz::deal_unproven(rng, &self.info, &self.keys[at], share).unwrap()
    }

    /// Decodes the dealings of the dealers that a player selects.
    fn received(&self) -> BTreeMap<golden::PublicKey, fuzz::Unproven> {
        let mut received = BTreeMap::new();
        for (key, dealing) in self.keys.iter().zip(&self.dealings).take(REQUIRED) {
            let dealing = fuzz::Unproven::decode(dealing.to_vec().into(), NZU32!(N)).unwrap();
            received.insert(key.public(), dealing);
        }
        received
    }

    /// Frees what anyone computes from the dealings, and returns it with their encodings.
    fn observe(&self) -> Vec<Vec<u8>> {
        let mut public = freed(|| {
            black_box(self.received());
        });
        public.extend(self.dealings.iter().map(|dealing| dealing.to_vec()));
        public
    }
}

/// Returns one round for each secret. The choice of the start is that of [rounds].
fn golden_rounds(reshare: bool) -> Vec<GoldenRound> {
    (40..48)
        .map(|start| GoldenRound::new(start, reshare))
        .collect()
}

static GOLDEN_FRESH: LazyLock<Vec<GoldenRound>> = LazyLock::new(|| golden_rounds(false));
static GOLDEN_RESHARE: LazyLock<Vec<GoldenRound>> = LazyLock::new(|| golden_rounds(true));

/// Returns the blocks that hashing public values for the masks frees.
///
/// The number of attempts that a hash takes depends on the nonce, and stays in a block. It has too
/// few values for the public list. `pairs` holds the dealer and the player of each mask.
fn hashes(round: &GoldenRound, pairs: impl Iterator<Item = (usize, usize)>) -> Vec<Vec<u8>> {
    let keys: Vec<_> = round.keys.iter().map(|key| key.public()).collect();
    let dealings = round.received();
    let mut blocks = Vec::new();
    for (dealer, player) in pairs {
        let nonce = dealings[&keys[dealer]].nonce();
        blocks.extend(freed(|| fuzz::hash(&keys[dealer], &keys[player], &nonce)));
    }
    blocks
}

/// The proof of a dealing is not part of this. `zk` checks it on small circuits.
#[test]
fn golden_dealer() {
    fn run(rounds: &'static [GoldenRound], seed: Seed) -> fuzz::Unproven {
        let round = &rounds[index(seed)];
        round.deal(&mut TestRng::new(round.start), 0)
    }
    fn published(rounds: &'static [GoldenRound], seed: Seed) -> Vec<Vec<u8>> {
        let round = &rounds[index(seed)];
        let mut published = hashes(round, (0..round.keys.len()).map(|player| (0, player)));
        published.extend(commitments(
            REQUIRED,
            1,
            round.deal(&mut TestRng::new(round.start), 0),
        ));
        published
    }
    fn check(published: Public, public: Public, rounds: &'static [GoldenRound]) {
        let found = residue_beside(published, public, |seed| {
            black_box(run(rounds, seed));
        });
        assert_eq!(found, CLEAN);
    }
    check(
        |seed| published(&GOLDEN_FRESH, seed),
        |seed| GOLDEN_FRESH[index(seed)].observe(),
        &GOLDEN_FRESH,
    );
    check(
        |seed| published(&GOLDEN_RESHARE, seed),
        |seed| GOLDEN_RESHARE[index(seed)].observe(),
        &GOLDEN_RESHARE,
    );
}

#[test]
fn golden_player() {
    fn run(rounds: &'static [GoldenRound], seed: Seed) {
        let round = &rounds[index(seed)];
        let share = fuzz::recover_unproven(&round.info, &round.keys[1], round.received());
        black_box(share);
    }
    fn published(rounds: &'static [GoldenRound], seed: Seed) -> Vec<Vec<u8>> {
        hashes(
            &rounds[index(seed)],
            (0..REQUIRED).map(|dealer| (dealer, 1)),
        )
    }
    fn check(published: Public, public: Public, rounds: &'static [GoldenRound]) {
        let found = residue_beside(published, public, |seed| run(rounds, seed));
        assert_eq!(found, CLEAN);
    }
    check(
        |seed| published(&GOLDEN_FRESH, seed),
        |seed| GOLDEN_FRESH[index(seed)].observe(),
        &GOLDEN_FRESH,
    );
    check(
        |seed| published(&GOLDEN_RESHARE, seed),
        |seed| GOLDEN_RESHARE[index(seed)].observe(),
        &GOLDEN_RESHARE,
    );

    // One vector holds the shares of the selected dealers.
    let shares = REQUIRED * size_of::<Scalar>();
    let round = &GOLDEN_FRESH[0];
    let decoded = freed(|| {
        black_box(round.received());
    });
    let blocks = freed(|| run(&GOLDEN_FRESH, TestRng::new(0)));
    assert_eq!(wiped(&blocks, shares), wiped(&decoded, shares) + 1);
}

/// A share that is copied out of a player's message is found.
#[test]
fn check_finds_a_share() {
    let found = residue(
        |seed| FRESH[index(seed)].observe(),
        |seed| {
            black_box(FRESH[index(seed)].message(DEALER, PLAYER).encode());
        },
    );
    assert_eq!(
        found,
        Ok(vec![Residue {
            size: 32,
            bytes: 32
        }])
    );
}

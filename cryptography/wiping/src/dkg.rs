//! Checks the two DKGs on the paths of the dealer and of the player.

use crate::{
    recorder::freed,
    residue::{Inconclusive, Public, Residue, Seed, residue},
};
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_cryptography::{
    PublicKey, Signer, bls12381,
    bls12381::{
        dkg::{
            feldman_desmedt::{
                Dealer, DealerLog, DealerMessageError, DealerPrivMsg, DealerPubMsg, Error,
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

/// Dealers whose logs a player needs.
const REQUIRED: usize = 5;

type Pk = ed25519::PublicKey;
type Sk = ed25519::PrivateKey;

/// The block of a commitment to a polynomial with `coefficients` coefficients.
///
/// It holds the published points, but in projective form, as the products with the secret
/// coefficients left them. What this form reveals is not analysed.
const fn commitment(coefficients: usize) -> Residue {
    Residue {
        size: coefficients * size_of::<G1>(),
        bytes: coefficients * size_of::<G1>(),
    }
}

/// Checks that `run` frees `count` copies of the one large block of points in `published`.
fn assert_commitments<T: Send>(
    coefficients: usize,
    count: usize,
    published: T,
    run: impl FnOnce() + Send,
) {
    let size = commitment(coefficients).size;
    let mut points = freed(|| drop(black_box(published)));
    points.retain(|block| block.len() == size);
    let [points] = &points[..] else {
        panic!("one commitment is published");
    };
    let blocks = freed(run);
    assert_eq!(
        blocks.iter().filter(|block| *block == points).count(),
        count
    );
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
    /// The log, which reveals the share of the first [REVEALS] players.
    ///
    /// Nobody answers the last dealer, so its log omits the results.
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
        let mut rng = TestRng::new(start);
        for at in 0..N as usize {
            let (mut dealer, public, private) = round.start(&mut rng, at);
            let public = DealerPubMsg::decode_cfg(public.encode(), &NZU32!(N)).unwrap();
            let mut acks = Vec::new();
            for (at_player, (player, message)) in private.iter().enumerate() {
                let ack = round
                    .player(at_player)
                    .dealer_message::<N3f1>(round.dealer(at), public.clone(), message.clone())
                    .unwrap()
                    .unwrap();
                if at_player >= REVEALS && at + 1 < N as usize {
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
        round.logs.pre_verify(&mut rng, &Sequential);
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
        rng: &mut Seed,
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
        Dealer::start::<N3f1>(rng, self.info.clone(), self.keys[at].clone(), share).unwrap()
    }

    /// Runs the first dealer. The players from `REVEALS` on answer, or nobody does.
    fn deal(&self, answers: bool) -> SignedDealerLog<MinPk, Pk> {
        let (mut dealer, public, private) = self.start(&mut TestRng::new(self.start), 0);
        black_box((public, &private));
        if answers {
            let acks = &self.dealings[0].acks;
            for ((player, _), ack) in private.iter().zip(acks).skip(REVEALS) {
                dealer
                    .receive_player_ack(player.clone(), ack.clone())
                    .unwrap();
            }
        }
        dealer.finalize::<N3f1>()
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
    let found = residue(
        |seed| vec![trusted(seed).0.encode().to_vec()],
        |seed| {
            black_box(trusted(seed));
        },
    );
    assert_eq!(found, Ok(vec![commitment(REQUIRED)]));
    let (output, _) = trusted(TestRng::new(0));
    assert_commitments(REQUIRED, 1, output, || {
        black_box(trusted(TestRng::new(0)));
    });
}

/// A sharing holds no bytes that nobody wrote, because these can come from the stack.
///
/// Without a cached value it has one null pointer for each player.
#[test]
fn unused_cells() {
    let (output, _) = trusted(TestRng::new(0));
    let blocks = freed(|| drop(black_box(output)));
    let cells = N as usize * size_of::<usize>();
    assert_eq!(
        blocks
            .iter()
            .filter(|block| block.len() == cells && block.iter().all(|&byte| byte == 0))
            .count(),
        1
    );
}

/// A dealer leaves its commitment twice, once in the message and once in the log.
#[test]
fn dealer() {
    for (reshare, answers) in [(false, false), (false, true), (true, true)] {
        let rounds: &'static [Round] = if reshare { &RESHARE } else { &FRESH };
        fn public(rounds: &'static [Round], seed: Seed) -> Vec<Vec<u8>> {
            let round = &rounds[index(seed)];
            let mut public = round.observe();
            public.push(round.deal(true).encode().to_vec());
            public.push(round.deal(false).encode().to_vec());
            public
        }
        let public = if reshare {
            |seed| public(&RESHARE, seed)
        } else {
            |seed| public(&FRESH, seed)
        };
        let run = |seed| {
            let round = &rounds[index(seed)];
            black_box(round.deal(answers));
        };
        let found = residue(public, run);
        let expected = vec![commitment(REQUIRED), commitment(REQUIRED)];
        assert_eq!(found, Ok(expected), "reshare {reshare} answers {answers}");

        let (_, message, _) = rounds[0].start(&mut TestRng::new(rounds[0].start), 0);
        assert_commitments(REQUIRED, 2, message, || run(TestRng::new(0)));
    }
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
    let found = residue(
        |seed| {
            let (message, log) = start(seed);
            vec![message.encode().to_vec(), log.encode().to_vec()]
        },
        |seed| {
            black_box(start(seed));
        },
    );
    assert_eq!(found, Ok(vec![commitment(3), commitment(3)]));

    // Each result is a tag and a pointer to the share.
    let blocks = freed(|| {
        black_box(start(TestRng::new(0)));
    });
    let result = 2 * size_of::<usize>();
    let results = blocks.iter().filter(|block| {
        let tag = 1usize.to_ne_bytes();
        block.len() == 4 * result && block.chunks(result).all(|result| result.starts_with(&tag))
    });
    assert_eq!(results.count(), 1);
}

/// A log without results has a null pointer in place of them.
#[test]
fn omitted_results() {
    assert_eq!(
        size_of::<DealerLog<MinPk, Pk>>(),
        size_of::<DealerPubMsg<MinPk>>() + size_of::<usize>()
    );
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

#[test]
fn player() {
    fn run(rounds: &'static [Round], seed: Seed) {
        let round = &rounds[index(seed)];
        black_box(finalize(round, receive(round)).unwrap());
    }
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

/// A player that restarts replays its messages. Without one of them it can neither resume nor
/// finalize.
#[test]
fn restarted_player() {
    let found = residue(
        |seed| RESHARE[index(seed)].observe(),
        |seed| {
            let round = &RESHARE[index(seed)];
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
            assert!(matches!(resume(1), Err(Error::MissingPlayerDealing)));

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
        },
    );
    assert_eq!(found, CLEAN);
}

/// A player without some messages takes these shares from the logs.
#[test]
fn revealed_player() {
    let found = residue(
        |seed| FRESH[index(seed)].observe(),
        |seed| {
            let round = &FRESH[index(seed)];
            let mut player = round.player(0);
            for at in 1..round.dealings.len() {
                let public = round.dealings[at].public.clone();
                player
                    .dealer_message::<N3f1>(round.dealer(at), public, round.message(at, 0))
                    .unwrap();
            }
            black_box(finalize(round, player).unwrap());
        },
    );
    assert_eq!(found, CLEAN);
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

/// Players of the Golden rounds. More than four, so that a vector without a reservation grows.
const GOLDEN: u32 = 5;

/// Coefficients of a dealing in a Golden round.
const GOLDEN_QUORUM: usize = 4;

/// A Golden round without proofs.
struct GoldenRound {
    index: u64,
    keys: Vec<golden::PrivateKey>,
    info: golden::Info,
    shares: Option<Vec<Share>>,
    /// The encoded dealing of each dealer.
    dealings: Vec<Arc<[u8]>>,
}

impl GoldenRound {
    fn new(index: u64, reshare: bool) -> Self {
        let mut rng = TestRng::new(200);
        let mut keys: Vec<_> = (0..GOLDEN)
            .map(|_| golden::PrivateKey::random(&mut rng))
            .collect();
        keys.sort_by_key(|key| key.public());
        let participants: Set<_> = keys.iter().map(|key| key.public()).try_collect().unwrap();

        // An output of a round is made from its published parts.
        let (previous, shares) = if reshare {
            let mut rng = TestRng::new(300 + index);
            let mode = Mode::NonZeroCounter;
            let (output, shares) =
                deal::<MinPk, _, N3f1>(&mut rng, mode, participants.clone()).unwrap();
            let encoded = (
                (Summary::random(&mut rng), output.public().clone()),
                (
                    NZU32!(GOLDEN_QUORUM as u32),
                    participants.clone(),
                    participants.clone(),
                ),
            )
                .encode();
            let cfg = (NZU32!(GOLDEN), ModeVersion::v0());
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
            index,
            keys,
            info,
            shares,
            dealings: Vec::new(),
        };
        let mut rng = TestRng::new(index);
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

    /// Decodes the dealings that the dealers publish.
    fn received(&self) -> BTreeMap<golden::PublicKey, fuzz::Unproven> {
        let mut received = BTreeMap::new();
        for (key, dealing) in self.keys.iter().zip(&self.dealings) {
            let dealing = fuzz::Unproven::decode(dealing.to_vec().into(), NZU32!(GOLDEN));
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

fn golden_rounds(reshare: bool) -> Vec<GoldenRound> {
    (0..8)
        .map(|index| GoldenRound::new(index, reshare))
        .collect()
}

static GOLDEN_FRESH: LazyLock<Vec<GoldenRound>> = LazyLock::new(|| golden_rounds(false));
static GOLDEN_RESHARE: LazyLock<Vec<GoldenRound>> = LazyLock::new(|| golden_rounds(true));

/// Returns what the hashes of public values for the masks leave.
///
/// The number of attempts that a hash takes depends on the nonce, and stays in a block. It has too
/// few values for the public list. `pair` returns the dealer and the player of a mask.
fn golden_hashes(
    public: Public,
    rounds: &'static [GoldenRound],
    pair: fn(usize) -> (usize, usize),
) -> Vec<Residue> {
    let hashes = residue(public, |seed| {
        let round = &rounds[index(seed)];
        let keys: Vec<_> = round.keys.iter().map(|key| key.public()).collect();
        let dealings = round.received();
        for (dealer, player) in (0..keys.len()).map(pair) {
            let nonce = dealings[&keys[dealer]].nonce();
            fuzz::hash(&keys[dealer], &keys[player], &nonce);
        }
    });
    hashes.unwrap()
}

/// The proof of a dealing is not part of this. `zk` checks it on small circuits.
#[test]
fn golden_dealer() {
    fn run(rounds: &'static [GoldenRound], seed: Seed) -> fuzz::Unproven {
        let round = &rounds[index(seed)];
        round.deal(&mut TestRng::new(round.index), 0)
    }
    fn check(public: Public, rounds: &'static [GoldenRound]) {
        let mut expected = golden_hashes(public, rounds, |player| (0, player));
        expected.push(commitment(GOLDEN_QUORUM));
        let found = residue(public, |seed| {
            black_box(run(rounds, seed));
        });
        assert_eq!(found, Ok(expected));
    }
    check(|seed| GOLDEN_FRESH[index(seed)].observe(), &GOLDEN_FRESH);
    check(
        |seed| GOLDEN_RESHARE[index(seed)].observe(),
        &GOLDEN_RESHARE,
    );

    let published = run(&GOLDEN_FRESH, TestRng::new(0));
    assert_commitments(GOLDEN_QUORUM, 1, published, || {
        black_box(run(&GOLDEN_FRESH, TestRng::new(0)));
    });
}

#[test]
fn golden_player() {
    fn run(rounds: &'static [GoldenRound], seed: Seed) {
        let round = &rounds[index(seed)];
        let share = fuzz::recover_unproven(&round.info, &round.keys[1], round.received());
        black_box(share);
    }
    fn check(public: Public, rounds: &'static [GoldenRound]) {
        let expected = golden_hashes(public, rounds, |dealer| (dealer, 1));
        assert_eq!(residue(public, |seed| run(rounds, seed)), Ok(expected));
    }
    check(|seed| GOLDEN_FRESH[index(seed)].observe(), &GOLDEN_FRESH);
    check(
        |seed| GOLDEN_RESHARE[index(seed)].observe(),
        &GOLDEN_RESHARE,
    );

    // One vector holds the shares of all dealers. The masked shares in the dealings have the same
    // size and wipe themselves as well.
    let shares = GOLDEN as usize * size_of::<Scalar>();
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
            black_box(FRESH[index(seed)].message(0, PLAYER).encode());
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

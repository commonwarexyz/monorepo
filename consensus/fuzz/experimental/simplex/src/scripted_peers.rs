//! Scripted peers: one production engine against three scripted signers.
//!
//! One production Simplex engine, `n0`, runs on the deterministic runtime with the
//! certificate mock scheme. The three other participants run no engine: the driver
//! of this module signs and sends their messages. `H1` and `H2` follow a small set
//! of honest rules. `Z` is Byzantine: the fuzz input is a script of its actions
//! over an honest baseline of three views. `Z` leads view 1, `H2` leads view 2 and
//! `n0` leads view 3.
//!
//! The specification is `SPEC-scripted-peers.md` in the package folder. Its ids
//! (R1, A4, K7, I5, E2 and so on) are used below without further explanation.
//!
//! # From an input to a run
//!
//! 1. [`Script::decode`] maps the input bytes to at most [`MAX_ACTIONS`] actions.
//! 2. [`expand`] applies the actions, in script order, to the baseline plan of
//!    `Z` and returns the raw [`Schedule`]: every message of `Z` to `n0` with the
//!    place of the view timeline where it is sent.
//! 3. [`accept`] is the acceptance function. It repairs the schedule so that every
//!    message of `Z` names a proposal that `n0` knows (A4) and the one message that
//!    makes `n0` block `Z` comes last (A5). It is the only place where these rules
//!    are decided.
//! 4. [`run_with`] plays the three views. It sends nothing more for `Z` once `n0`
//!    blocks it (R14), ends the run early before a step that the honest rules do
//!    not cover ([`Cap`]), and gives every counted message of `Z` one [`Stage`].
//!
//! # Checks
//!
//! Every certificate a scripted signer receives from `n0` must decode and verify
//! for its own subject ([`OUTBOUND_LABEL`], I1), and `n0`'s reporter must count no
//! invalid certificate after the settle wait ([`REPORTED_LABEL`], I2). Neither
//! check needs a fault bound. A panic with [`HARNESS_LABEL`] is a defect of this
//! module, not of `n0`.
//!
//! # Build-time switches
//!
//! [`fuzz`] and [`run`] read no switch from the input. The gate selects its
//! controls when the crate is compiled, through these environment variables:
//!
//! | Variable | Value | Effect |
//! |---|---|---|
//! | `SCRIPTED_PEERS_LAYOUT` | `stream` | [`Layout::Stream`] in place of [`Layout::Direct`] |
//! | `SCRIPTED_PEERS_ENCODING` | `shuffled`, `neutral` | [`Encoding::ShuffledBytes`], [`Encoding::NeutralDefault`] |
//! | `SCRIPTED_PEERS_PLANT` | `view` | [`Plant::View`], the negative control of I5 |
//! | `SCRIPTED_PEERS_SEED` | `input` | the runtime seed is a tagged hash of the input |
//!
//! At run time, `SCRIPTED_PEERS_STATS=<file>` makes [`fuzz`] write the
//! [`StageTable`] of all runs of the process to `<file>` after every run.
//!
//! # Readings of the specification
//!
//! - A counted message that is not sent because the run was capped, or because
//!   the proposal of the view that `n0` leads never appeared, stands in the S0
//!   row with its own [`Unsent`] reason.
//! - A leader's notarize vote that is itself a terminal message makes no proposal
//!   known: `n0` refuses it.
//! - A message that waits for the honest certificate of view 1 goes to
//!   [`Point::Group`] when the view is marked by K12 and its finalization can be
//!   built from scripted votes, and to [`Point::Cert`] otherwise. If K12 then has
//!   no effect at run time, the messages at [`Point::Group`] are sent directly
//!   after the notarization of step 4.
//! - Under K7 the notarize and finalize votes of `Z` for proposal B always exist
//!   for `H1` and `H2`. The votes that `Z` gives them exist whether or not `n0`
//!   blocked `Z`.
//! - The messages of `Z` at `final` are sent in a view that ends with nullify
//!   votes too, before the wait for `n0`'s timeout.

use crate::{
    blackout::{CERTIFICATION_TIMEOUT, LEADER_TIMEOUT},
    chaos::runner::ChaosReporter,
};
use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Copying, Decode as _, Encode as _};
use commonware_consensus::{
    Handoff, Reporter as _, Viewable as _,
    simplex::{
        ForwardPolicy,
        elector::{Config as ElectorConfig, Elector},
        mocks::{application, relay},
        types::{
            Activity, Certificate, Finalization, Finalize, Notarization, Notarize, Nullification,
            Nullify, Proposal, Vote,
        },
    },
    types::{Attributable as _, Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertCfgOf, CertifyChoice, DEFAULT_MAILBOX_SIZE, EPOCH,
    FuzzInput as BaseInput, N4F0C4, PublicKeyOf, ReporterWiring, build_validator_with_reporter,
    setup_network,
    simplex::{Simplex, SimplexCertificateMock},
    strategy::StrategyChoice,
    utils::Partition,
};
use commonware_cryptography::{
    Hasher as _, Sha256, certificate::Verifier as _, sha256::Digest as Sha256Digest,
};
use commonware_p2p::{
    CheckedSender, LimitedSender, Message as NetMessage, Receiver, Recipients, Sender as _,
    simulated::{Link, Oracle},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, IoBuf, IoBufs, Metrics as _, Runner, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::{
    FuzzRng, N3f1, TestRng, TryCollect as _, non_empty,
    ordered::{Quorum as _, Set},
    probability,
    sync::Mutex,
};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

/// Views of a run: 1, 2 and 3 (R4).
pub const VIEWS: u64 = 3;
/// Participants in the committee (R4).
pub const PARTICIPANTS: usize = 4;
/// Kinds of the alphabet, "no action" included (section 6.2).
pub const KINDS: usize = 13;
/// Phases of one view (section 6.2).
pub const PHASES: usize = 4;
/// The runtime seed of every run of the shipped target (R10).
pub const RUNTIME_SEED: u64 = 1;
/// Most actions of one script; later input bytes are ignored (R6).
pub const MAX_ACTIONS: usize = 12;
/// Most messages of one schedule: 6 baseline votes and at most 2 for each action.
pub const MAX_Z_MESSAGES: usize = 30;
/// Delay of every link from a scripted signer to `n0`, with no jitter (R22).
pub const LINK_DELAY: Duration = Duration::from_millis(10);
/// Simulated time between two sends of the driver.
pub const STEP_GAP: Duration = Duration::from_millis(40);
/// Longest wait for `n0`'s notarize vote in the view that `n0` leads; the run is
/// capped when it expires ([`Cap::NoProposal`]). The driver looks for the vote
/// once per [`STEP_GAP`] ([`Waited`]).
pub const PROPOSAL_WAIT: Duration = Duration::from_millis(400);
/// Longest wait for `n0`'s notarize vote in a view marked by K12; K12 has no
/// effect in the view when it expires. The driver looks for the vote once per
/// [`STEP_GAP`] ([`Waited`]).
pub const NOTARIZE_WAIT: Duration = Duration::from_millis(400);
/// Wait before the nullification step of a view: `n0`'s leader timeout plus
/// 300 ms.
pub const TIMEOUT_WAIT: Duration = LEADER_TIMEOUT.saturating_add(Duration::from_millis(300));
/// Wait at the end of a run and at a cap, before I2 is read.
pub const SETTLE_WAIT: Duration = Duration::from_millis(2_000);
/// Longest simulated time of a run; the driver panics with [`HARNESS_LABEL`] past
/// it.
pub const MAX_RUN_TIME: Duration = Duration::from_secs(30);
/// The view that [`Plant::View`] sends the votes of `Z` for.
pub const PLANT_VIEW: u64 = 1_000;
/// Payload that [`Plant::RewriteFirstFinalization`] and
/// [`Plant::ReportForgedFinalization`] put in place of the real one.
pub const PLANTED_PAYLOAD: [u8; 32] = [0xee; 32];

/// Panic label of I1: a certificate that `n0` sent is invalid.
pub const OUTBOUND_LABEL: &str = "outbound certificate invalid:";
/// Panic label of I2: `n0`'s reporter counted an invalid certificate.
pub const REPORTED_LABEL: &str = "reported invalid certificates:";
/// Panic label of a defect of the driver (C4).
pub const HARNESS_LABEL: &str = "scripted peers harness defect:";

const SEED_TAG: &[u8] = b"scripted_peers_runtime_seed";

type P = SimplexCertificateMock;
type S = <P as Simplex>::Scheme;
type K = PublicKeyOf<P>;
type D = Sha256Digest;
type N0Elector = <<P as Simplex>::Elector as ElectorConfig<S>>::Elector;
type NetSender = commonware_p2p::simulated::Sender<K, deterministic::Context>;

const fn env_is(value: Option<&str>, want: &str) -> bool {
    let Some(value) = value else {
        return false;
    };
    let (a, b) = (value.as_bytes(), want.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// One kind of the frozen alphabet, in index order (section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Index 0: no action.
    None,
    /// K1: `Z` sends none of its baseline votes of the view.
    Withhold,
    /// K2: `Z` sends a nullify at the action's phase, and no finalize.
    Nullify,
    /// K3: `Z` sends its finalize at the action's phase.
    EarlyFinalize,
    /// K4: `Z` sends its finalize where its notarize goes, and the reverse.
    Reorder,
    /// K5: `Z` sends its baseline votes at the start of the next view, or after
    /// the last view.
    Delay,
    /// K6: `Z` sends its previous message once more.
    Duplicate,
    /// K7: as leader, `Z` shows proposal A to `n0` and proposal B to `H1` and
    /// `H2`.
    Split,
    /// K8: as leader, `Z` publishes contents for A that `verify` rejects.
    BadContents,
    /// K9: as leader, `Z` sends a notarize for proposal B.
    ConflictingNotarize,
    /// K10: as leader, `Z` sends a finalize for proposal B.
    ConflictingFinalize,
    /// K11: `Z` sends a nullify and then a finalize, both at the action's phase.
    NullifyFinalize,
    /// K12: the honest finalization reaches `n0` before the notarize votes of
    /// `H1` and `H2`. Not a message of `Z`.
    HonestFinalizationFirst,
}

impl Kind {
    /// Every kind by its index of section 6.2.
    pub const ALL: [Self; KINDS] = [
        Self::None,
        Self::Withhold,
        Self::Nullify,
        Self::EarlyFinalize,
        Self::Reorder,
        Self::Delay,
        Self::Duplicate,
        Self::Split,
        Self::BadContents,
        Self::ConflictingNotarize,
        Self::ConflictingFinalize,
        Self::NullifyFinalize,
        Self::HonestFinalizationFirst,
    ];

    /// The kind is allowed only in the view that `Z` leads (K7 to K10).
    pub const fn leader_only(self) -> bool {
        matches!(
            self,
            Self::Split | Self::BadContents | Self::ConflictingNotarize | Self::ConflictingFinalize
        )
    }
}

/// One action of a script: a kind, a view in `1..=VIEWS` and a phase in
/// `0..PHASES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Action {
    /// One of the 13 kinds.
    pub kind: Kind,
    /// The view the action applies to, in `1..=VIEWS`.
    pub view: u64,
    /// The phase of the view, in `0..PHASES`. K1, K4, K5, K7, K8 and K12 do not use it.
    pub phase: u8,
}

impl Action {
    /// An action. Panics unless `view` is in `1..=VIEWS` and `phase` in
    /// `0..PHASES`.
    pub const fn new(kind: Kind, view: u64, phase: u8) -> Self {
        assert!(view >= 1 && view <= VIEWS, "view out of range");
        assert!((phase as usize) < PHASES, "phase out of range");
        Self { kind, view, phase }
    }

    /// The action of one input byte in the direct layout (R6): kind index
    /// `b mod 13`, view `1 + (b / 13) mod 3`, phase `(b / 39) mod 4`.
    pub const fn from_byte(byte: u8) -> Self {
        Self::from_parts(byte as usize % KINDS, byte)
    }

    const fn from_parts(kind: usize, byte: u8) -> Self {
        let b = byte as usize;
        Self {
            kind: Kind::ALL[kind],
            view: 1 + ((b / KINDS) % VIEWS as usize) as u64,
            phase: ((b / (KINDS * VIEWS as usize)) % PHASES) as u8,
        }
    }
}

/// How input bytes become a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layout {
    /// One input byte per action, no count field (R6).
    Direct,
    /// The first byte is the action count modulo `MAX_ACTIONS + 1`; each action
    /// draws its kind index, view and phase from one `FuzzRng` over the other
    /// bytes (R7).
    Stream,
}

impl Layout {
    /// The layout this build decodes with: [`Layout::Direct`] unless
    /// `SCRIPTED_PEERS_LAYOUT=stream` was set when the crate was compiled.
    pub const BUILD: Self = if env_is(option_env!("SCRIPTED_PEERS_LAYOUT"), "stream") {
        Self::Stream
    } else {
        Self::Direct
    };
}

/// The byte mapping applied while decoding: the shipped one, or one of the two
/// encoding controls of the gate (section 10, step 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// The mapping of R6 and R7.
    Shipped,
    /// Control (a): every input byte `b` is replaced by `(73 * b + 41) mod 256`
    /// before decoding, the count byte of the stream layout included.
    ShuffledBytes,
    /// Control (b): the kind index is `(i + 6) mod 13` for the index `i` that the
    /// shipped mapping gives.
    NeutralDefault,
}

impl Encoding {
    /// The mapping this build decodes with: [`Encoding::Shipped`] unless
    /// `SCRIPTED_PEERS_ENCODING` was `shuffled` or `neutral` when the crate was
    /// compiled.
    pub const BUILD: Self = if env_is(option_env!("SCRIPTED_PEERS_ENCODING"), "shuffled") {
        Self::ShuffledBytes
    } else if env_is(option_env!("SCRIPTED_PEERS_ENCODING"), "neutral") {
        Self::NeutralDefault
    } else {
        Self::Shipped
    };

    const fn byte(self, byte: u8) -> u8 {
        match self {
            Self::ShuffledBytes => byte.wrapping_mul(73).wrapping_add(41),
            _ => byte,
        }
    }

    const fn kind(self, index: usize) -> usize {
        match self {
            Self::NeutralDefault => (index + 6) % KINDS,
            _ => index % KINDS,
        }
    }
}

/// The ordered actions that an input decodes to, "no action" entries included.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Script {
    /// In script order, at most [`MAX_ACTIONS`].
    pub actions: Vec<Action>,
}

impl Script {
    /// A script of `actions`. Panics when it holds more than [`MAX_ACTIONS`].
    pub fn new(actions: Vec<Action>) -> Self {
        assert!(actions.len() <= MAX_ACTIONS, "too many actions");
        Self { actions }
    }

    /// Decodes `bytes` under `layout` and `encoding`. Every byte string decodes.
    /// Under [`Encoding::Shipped`] the empty input and every all-zero input give
    /// a script with no effective action (R8).
    pub fn decode(bytes: &[u8], layout: Layout, encoding: Encoding) -> Self {
        let actions = match layout {
            Layout::Direct => bytes
                .iter()
                .take(MAX_ACTIONS)
                .map(|byte| {
                    let byte = encoding.byte(*byte);
                    Action::from_parts(encoding.kind(byte as usize), byte)
                })
                .collect(),
            Layout::Stream => {
                let Some((first, rest)) = bytes.split_first() else {
                    return Self::default();
                };
                let count = encoding.byte(*first) as usize % (MAX_ACTIONS + 1);
                let rest: Vec<u8> = rest.iter().map(|byte| encoding.byte(*byte)).collect();
                let mut rng = FuzzRng::new(rest);
                (0..count)
                    .map(|_| {
                        let kind = encoding.kind(rng.random_range(0..KINDS));
                        let view = rng.random_range(1..=VIEWS);
                        let phase = rng.random_range(0..PHASES) as u8;
                        Action {
                            kind: Kind::ALL[kind],
                            view,
                            phase,
                        }
                    })
                    .collect()
            }
        };
        Self { actions }
    }
}

/// The typed input of the fuzz target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzInput {
    /// The script, decoded with [`Layout::BUILD`] and [`Encoding::BUILD`].
    pub script: Script,
    /// [`RUNTIME_SEED`], unless the crate was compiled with
    /// `SCRIPTED_PEERS_SEED=input`: then a tagged hash of the input bytes.
    pub runtime_seed: u64,
}

impl FuzzInput {
    /// The input that the fuzz target decodes from `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let runtime_seed = if env_is(option_env!("SCRIPTED_PEERS_SEED"), "input") {
            let digest = Sha256::hash(&[SEED_TAG, bytes]);
            let mut seed = [0u8; 8];
            seed.copy_from_slice(&digest.0[..8]);
            u64::from_be_bytes(seed)
        } else {
            RUNTIME_SEED
        };
        Self {
            script: Script::decode(bytes, Layout::BUILD, Encoding::BUILD),
            runtime_seed,
        }
    }

    /// An input with `script` and [`RUNTIME_SEED`].
    pub const fn from_script(script: Script) -> Self {
        Self {
            script,
            runtime_seed: RUNTIME_SEED,
        }
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes = u.bytes(u.len())?;
        Ok(Self::from_bytes(bytes))
    }
}

/// A point of one view's timeline, in time order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Point {
    /// Phase 0: before the leader's proposal.
    P0,
    /// Where the leader's notarize vote goes.
    Prop,
    /// Directly after the proposal step. Only the repair puts a message here.
    Known,
    /// Phase 1: after the proposal.
    P1,
    /// Where the notarize votes of the scripted signers that do not lead go.
    Vote,
    /// Directly after the group of a view marked by K12 and the notarization that
    /// follows it. Only the repair puts a message here.
    Group,
    /// Phase 2: after the honest notarize votes.
    P2,
    /// Directly after the honest notarization of step 4. Only the repair puts a
    /// message here.
    Cert,
    /// Phase 3: after the view's certificate, or after the honest nullify votes.
    P3,
    /// Where the finalize votes go.
    Final,
}

/// A place of the run's timeline (section 6.4). The derived order is time order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// `point` of `view`.
    In { view: u64, point: Point },
    /// After every place of view 3.
    After,
}

impl Place {
    /// `point` of `view`.
    pub const fn at(view: u64, point: Point) -> Self {
        Self::In { view, point }
    }

    /// The place of phase `phase` in `view`.
    pub const fn phase(view: u64, phase: u8) -> Self {
        let point = match phase {
            0 => Point::P0,
            1 => Point::P1,
            2 => Point::P2,
            _ => Point::P3,
        };
        Self::In { view, point }
    }
}

/// Kind of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VoteKind {
    /// A vote for a proposal.
    Notarize,
    /// A vote to skip the view.
    Nullify,
    /// A vote to finalize a notarized proposal.
    Finalize,
}

/// One of the proposals of a view. Views 2 and 3 have only `A`, the view's
/// proposal. In view 1, `A` is the proposal `Z` shows to `n0` and `B` is its
/// second proposal (K7, K9, K10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Which {
    /// The view's proposal; in view 1 the one that `Z` shows to `n0`.
    A,
    /// The second proposal of `Z` in view 1.
    B,
}

/// Where a message of a schedule comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// Slot `N` of the plan.
    N,
    /// Slot `U` of the plan.
    U,
    /// Slot `F` of the plan.
    F,
    /// An entry of `X` that K6 appended: a copy of an earlier message.
    Copy,
    /// An entry of `X` that K9 or K10 appended.
    Extra,
}

/// One message of `Z` to `n0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Message {
    /// Stable within one schedule: the repair keeps it. Slots take
    /// `3 * (view - 1)` plus 0, 1, 2 for `N`, `U`, `F`; the entries of `X` take 9
    /// and up, in the order in which they were appended.
    pub id: usize,
    /// The view the vote is for.
    pub view: u64,
    /// The kind of the vote.
    pub vote: VoteKind,
    /// The proposal a notarize or finalize names; `None` for a nullify.
    pub proposal: Option<Which>,
    /// The slot or the entry of `X` it comes from.
    pub origin: Origin,
    /// Where the driver sends it.
    pub place: Place,
}

/// What a script does to one view beside the messages of `Z`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ViewPlan {
    /// The plan holds a notarize vote of `Z` for proposal A, as slot `N` or as a
    /// copy of it in `X`: the vote exists and is given to `H1` and `H2` (R16).
    pub n: bool,
    /// The plan holds a nullify vote of `Z`, as slot `U` or as a copy of it.
    pub u: bool,
    /// The plan holds a finalize vote of `Z` for proposal A, as slot `F` or as a
    /// copy of it.
    pub f: bool,
    /// K7: `H1` and `H2` are shown proposal B, and the notarize and finalize votes
    /// of `Z` for B exist for their certificates.
    pub split: bool,
    /// K8: the contents published for proposal A are rejected by `verify`.
    pub bad_contents: bool,
    /// K12: the view is marked "finalization first".
    pub finalization_first: bool,
}

impl ViewPlan {
    /// The proposal that `H1` and `H2` are shown in view 1: B under K7, A when
    /// the plan holds a notarize vote of `Z` for it, nothing otherwise.
    pub const fn shown(&self) -> Option<Which> {
        if self.split {
            Some(Which::B)
        } else if self.n {
            Some(Which::A)
        } else {
            None
        }
    }

    /// In view 1, three scripted notarize votes for one proposal exist, so an
    /// honest notarization can be built without `n0`.
    pub const fn certificate(&self) -> Option<Which> {
        if self.split {
            Some(Which::B)
        } else if self.n && !self.bad_contents {
            Some(Which::A)
        } else {
            None
        }
    }

    /// In view 1, the view is marked by K12 and the honest finalization can be
    /// built from scripted votes alone.
    pub const fn finalization(&self) -> bool {
        self.finalization_first && self.certificate().is_some() && (self.f || self.split)
    }
}

/// A broken rule of section 6.3, found by [`Schedule::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Violation {
    /// A4: the message at this index names a proposal that is not known at its
    /// place.
    Unknown(usize),
    /// A5: the terminal message at this index stands before another message.
    TerminalEarly(usize),
    /// A5: the message at this index is a second terminal message.
    TerminalAgain(usize),
    /// A6: the schedule holds more than [`MAX_Z_MESSAGES`] messages.
    TooLong,
    /// The messages are not in the order of their places.
    Unordered(usize),
}

/// The messages of `Z` to `n0` in the order in which the driver sends them, with
/// the per-view marks of the script.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Schedule {
    /// In schedule order: by place, and at one place by the rules of section 6.4.
    pub messages: Vec<Message>,
    /// The plans of views 1, 2 and 3.
    pub views: [ViewPlan; VIEWS as usize],
    /// Messages that the repair dropped. Zero for a raw schedule.
    pub dropped: usize,
}

/// What `Z` has sent in one view so far, as `n0`'s vote record sees it.
#[derive(Clone, Copy, Default)]
struct Record {
    notarize: Option<Which>,
    finalize: Option<Which>,
    nullify: bool,
}

impl Record {
    /// `message` conflicts at S5 with what was sent before.
    fn conflicts(&self, message: &Message) -> bool {
        match message.vote {
            VoteKind::Notarize => self.notarize.is_some() && self.notarize != message.proposal,
            VoteKind::Finalize => {
                self.nullify || (self.finalize.is_some() && self.finalize != message.proposal)
            }
            VoteKind::Nullify => self.finalize.is_some(),
        }
    }

    fn add(&mut self, message: &Message) {
        match message.vote {
            VoteKind::Notarize => self.notarize = self.notarize.or(message.proposal),
            VoteKind::Finalize => self.finalize = self.finalize.or(message.proposal),
            VoteKind::Nullify => self.nullify = true,
        }
    }
}

impl Schedule {
    fn plan(&self, view: u64) -> &ViewPlan {
        &self.views[(view - 1) as usize]
    }

    /// The first place at which the honest certificate of view 1 has reached
    /// `n0`, and the proposal it names.
    fn certificate_point(&self) -> Option<(Which, Place)> {
        let plan = self.plan(1);
        let point = if plan.finalization() {
            Point::Group
        } else {
            Point::Cert
        };
        plan.certificate().map(|which| (which, Place::at(1, point)))
    }

    /// The proposal of the first notarize vote of `Z` for view 1 among
    /// `messages`, with its index. This vote is the one leader's notarize vote of
    /// `Z` that `n0` takes.
    fn leader_notarize(messages: &[Message]) -> Option<(usize, Which)> {
        messages.iter().enumerate().find_map(|(index, message)| {
            (message.view == 1 && message.vote == VoteKind::Notarize).then(|| {
                (
                    index,
                    message.proposal.expect("a notarize names a proposal"),
                )
            })
        })
    }

    /// The message at `index` names a proposal that is known where it stands
    /// (A4).
    fn known(&self, index: usize) -> bool {
        let message = &self.messages[index];
        let Some(which) = message.proposal else {
            return true;
        };
        if message.view != 1 {
            return message.place > Place::at(message.view, Point::Prop);
        }
        if message.vote == VoteKind::Notarize {
            // A leader's notarize vote makes its own proposal known.
            return true;
        }
        if Self::leader_notarize(&self.messages[..index]).is_some_and(|(_, first)| first == which) {
            return true;
        }
        self.certificate_point()
            .is_some_and(|(named, place)| named == which && message.place >= place)
    }

    /// The first broken rule of A4 to A6 in schedule order, or `Ok` when the
    /// schedule satisfies them. A1 to A3 cannot be broken by a schedule: the
    /// driver signs every message as `Z`, with the epoch of the run, for view 1,
    /// 2 or 3.
    pub fn check(&self) -> Result<(), Violation> {
        if self.messages.len() > MAX_Z_MESSAGES {
            return Err(Violation::TooLong);
        }
        let mut records = [Record::default(); VIEWS as usize];
        let mut terminal = false;
        for (index, message) in self.messages.iter().enumerate() {
            if index > 0 && self.messages[index - 1].place > message.place {
                return Err(Violation::Unordered(index));
            }
            if !self.known(index) {
                return Err(Violation::Unknown(index));
            }
            let record = &mut records[(message.view - 1) as usize];
            if record.conflicts(message) {
                if terminal {
                    return Err(Violation::TerminalAgain(index));
                }
                if index + 1 != self.messages.len() {
                    return Err(Violation::TerminalEarly(index));
                }
                terminal = true;
            } else {
                record.add(message);
            }
        }
        Ok(())
    }

    /// Moves the message at `index` to `place`, behind every message that stands
    /// at or before `place`.
    fn move_to(&mut self, index: usize, place: Place) {
        let mut message = self.messages.remove(index);
        message.place = place;
        let at = self
            .messages
            .iter()
            .position(|other| other.place > place)
            .unwrap_or(self.messages.len());
        self.messages.insert(at, message);
    }
}

/// The plan of `Z` while the actions are applied.
#[derive(Clone)]
struct Plans {
    n: [Option<Place>; VIEWS as usize],
    u: [Option<Place>; VIEWS as usize],
    f: [Option<Place>; VIEWS as usize],
    marks: [ViewPlan; VIEWS as usize],
    /// The entries of `X` of all views, in the order in which they were appended.
    x: Vec<Message>,
}

impl Plans {
    fn baseline() -> Self {
        Self {
            n: [
                Some(Place::at(1, Point::Prop)),
                Some(Place::at(2, Point::Vote)),
                Some(Place::at(3, Point::Vote)),
            ],
            u: [None; VIEWS as usize],
            f: [
                Some(Place::at(1, Point::Final)),
                Some(Place::at(2, Point::Final)),
                Some(Place::at(3, Point::Final)),
            ],
            marks: [ViewPlan::default(); VIEWS as usize],
            x: Vec::new(),
        }
    }

    /// Every present slot and every entry of `X`, in schedule order.
    fn messages(&self) -> Vec<Message> {
        let mut messages = self.x.clone();
        for view in 1..=VIEWS {
            let i = (view - 1) as usize;
            for (slot, place, vote, origin) in [
                (0, self.n[i], VoteKind::Notarize, Origin::N),
                (1, self.u[i], VoteKind::Nullify, Origin::U),
                (2, self.f[i], VoteKind::Finalize, Origin::F),
            ] {
                if let Some(place) = place {
                    messages.push(Message {
                        id: 3 * i + slot,
                        view,
                        vote,
                        proposal: (vote != VoteKind::Nullify).then_some(Which::A),
                        origin,
                        place,
                    });
                }
            }
        }
        // Slots take ids below every entry of `X`, and `N`, `U`, `F` of one view
        // take rising ids, so the id is the last key of the order of section 6.4.
        messages.sort_by_key(|message| (message.place, message.view, message.id));
        messages
    }

    fn append(
        &mut self,
        view: u64,
        vote: VoteKind,
        proposal: Option<Which>,
        origin: Origin,
        place: Place,
    ) {
        let id = 3 * VIEWS as usize + self.x.len();
        self.x.push(Message {
            id,
            view,
            vote,
            proposal,
            origin,
            place,
        });
    }

    fn apply(&mut self, action: &Action) {
        let view = action.view;
        let i = (view - 1) as usize;
        let place = Place::phase(view, action.phase);
        if action.kind.leader_only() && view != 1 {
            return;
        }
        match action.kind {
            Kind::None => {}
            Kind::Withhold => {
                self.n[i] = None;
                self.f[i] = None;
            }
            Kind::Nullify => {
                self.u[i] = Some(place);
                self.f[i] = None;
            }
            Kind::EarlyFinalize => {
                if self.f[i].is_some() {
                    self.f[i] = Some(place);
                }
            }
            Kind::Reorder => {
                if self.n[i].is_some() && self.f[i].is_some() {
                    std::mem::swap(&mut self.n[i], &mut self.f[i]);
                }
            }
            Kind::Delay => {
                let later = if view == VIEWS {
                    Place::After
                } else {
                    Place::at(view + 1, Point::P0)
                };
                self.n[i] = self.n[i].map(|_| later);
                self.f[i] = self.f[i].map(|_| later);
            }
            Kind::Duplicate => {
                let previous = self
                    .messages()
                    .into_iter()
                    .rfind(|message| message.place <= place);
                if let Some(previous) = previous {
                    self.append(
                        previous.view,
                        previous.vote,
                        previous.proposal,
                        Origin::Copy,
                        place,
                    );
                }
            }
            Kind::Split => self.marks[i].split = true,
            Kind::BadContents => self.marks[i].bad_contents = true,
            Kind::ConflictingNotarize => {
                self.append(
                    view,
                    VoteKind::Notarize,
                    Some(Which::B),
                    Origin::Extra,
                    place,
                );
            }
            Kind::ConflictingFinalize => {
                self.append(
                    view,
                    VoteKind::Finalize,
                    Some(Which::B),
                    Origin::Extra,
                    place,
                );
            }
            Kind::NullifyFinalize => {
                self.u[i] = Some(place);
                self.f[i] = Some(place);
            }
            Kind::HonestFinalizationFirst => self.marks[i].finalization_first = true,
        }
    }
}

/// Expands `script` to the raw schedule of `Z` by the rules of section 6.4,
/// before any repair. The same script always gives the same schedule. Actions
/// past [`MAX_ACTIONS`] are ignored.
pub fn expand(script: &Script) -> Schedule {
    let mut plans = Plans::baseline();
    for action in script.actions.iter().take(MAX_ACTIONS) {
        plans.apply(action);
    }
    let mut views = plans.marks;
    for (i, view) in views.iter_mut().enumerate() {
        // A copy that K6 appended stays in the plan when a later action makes
        // its slot absent: the vote still exists.
        let copied = |vote| {
            plans.x.iter().any(|message| {
                message.view == i as u64 + 1
                    && message.vote == vote
                    && message.proposal != Some(Which::B)
            })
        };
        view.n = plans.n[i].is_some() || copied(VoteKind::Notarize);
        view.u = plans.u[i].is_some() || copied(VoteKind::Nullify);
        view.f = plans.f[i].is_some() || copied(VoteKind::Finalize);
    }
    let messages = plans.messages();
    assert!(
        messages.len() <= MAX_Z_MESSAGES,
        "{HARNESS_LABEL} a schedule of {} messages",
        messages.len()
    );
    Schedule {
        messages,
        views,
        dropped: 0,
    }
}

/// The acceptance function (R13, R20). It repairs `schedule` by the two rules of
/// section 6.4 and by no other rule, until [`Schedule::check`] holds:
///
/// 1. A4: a notarize or finalize that names a proposal which is not yet known at
///    its place is moved to directly after the first later message that makes
///    the proposal known, or dropped when there is none.
/// 2. A5: the first terminal message in schedule order is moved to
///    [`Place::After`], behind every other message; every other terminal message
///    is dropped.
///
/// A schedule that already satisfies A1 to A6 is returned unchanged. It never
/// rejects: every schedule comes back as one that satisfies them.
pub fn accept(mut schedule: Schedule) -> Schedule {
    // The terminal message that is kept: the first one found.
    let mut kept: Option<usize> = None;
    'walk: loop {
        let mut records = [Record::default(); VIEWS as usize];
        for index in 0..schedule.messages.len() {
            let message = schedule.messages[index];
            if !schedule.known(index) {
                let which = message.proposal.expect("only a named proposal is unknown");
                let target = if message.view != 1 {
                    Some((Place::at(message.view, Point::Known), None))
                } else {
                    // The first later message that makes the proposal known: the
                    // leader's notarize vote of Z for it, or the honest
                    // certificate that names it.
                    let vote = Schedule::leader_notarize(&schedule.messages)
                        .filter(|(at, first)| *at > index && *first == which)
                        .map(|(at, _)| (schedule.messages[at].place, Some(at)));
                    let certificate = schedule
                        .certificate_point()
                        .filter(|(named, _)| *named == which)
                        .map(|(_, place)| (place, None));
                    match (vote, certificate) {
                        (Some(vote), Some(certificate)) if certificate.0 <= vote.0 => {
                            Some(certificate)
                        }
                        (Some(vote), _) => Some(vote),
                        (None, certificate) => certificate,
                    }
                };
                match target {
                    Some((place, Some(behind))) => {
                        // Directly after the vote, behind the messages that were
                        // moved there before.
                        let anchor = schedule.messages[behind].id;
                        let mut moved = schedule.messages.remove(index);
                        moved.place = place;
                        let at = schedule
                            .messages
                            .iter()
                            .position(|other| other.id == anchor)
                            .expect("the anchor stays in the schedule");
                        let end = schedule.messages[at + 1..]
                            .iter()
                            .position(|other| other.place > place)
                            .map_or(schedule.messages.len(), |offset| at + 1 + offset);
                        schedule.messages.insert(end, moved);
                    }
                    Some((place, None)) => schedule.move_to(index, place),
                    None => {
                        schedule.messages.remove(index);
                        schedule.dropped += 1;
                    }
                }
                continue 'walk;
            }
            let record = &mut records[(message.view - 1) as usize];
            if !record.conflicts(&message) {
                record.add(&message);
                continue;
            }
            if *kept.get_or_insert(message.id) != message.id {
                schedule.messages.remove(index);
                schedule.dropped += 1;
                continue 'walk;
            }
            if index + 1 != schedule.messages.len() {
                let mut moved = schedule.messages.remove(index);
                moved.place = Place::After;
                schedule.messages.push(moved);
                continue 'walk;
            }
        }
        break;
    }
    debug_assert_eq!(schedule.check(), Ok(()));
    schedule
}

/// The stage of section 6.1 at which a counted message of `Z` stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// Not sent by the driver.
    S0,
    /// Refused at decoding. Never given: every message decodes (A1).
    S1,
    /// Refused for its epoch. Never given: every message has the run's epoch
    /// (A2).
    S2,
    /// Dropped in silence: no record after the step and no new block.
    S3,
    /// Refused for its signer. Never given: `Z` signs its own messages (A1).
    S4,
    /// A conflict: no record after the step, and `n0` blocked `Z` in the step.
    S5Conflict,
    /// A duplicate: the record was present before the step.
    S5Duplicate,
    /// Recorded: the record was absent before the step and present after it.
    S6,
}

impl Stage {
    /// Every stage, in the row order of the stage table.
    pub const ALL: [Self; 8] = [
        Self::S0,
        Self::S1,
        Self::S2,
        Self::S3,
        Self::S4,
        Self::S5Conflict,
        Self::S5Duplicate,
        Self::S6,
    ];
}

/// Why the driver did not send a counted message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unsent {
    /// `n0` had blocked `Z` (R14).
    Blocked,
    /// The run was capped before the message's place (R12).
    Capped,
    /// The message names the proposal of a view whose proposal the driver does
    /// not hold at the message's place. Only with [`Options::acceptance`] off.
    NoProposal,
}

/// The outcome of one counted message of `Z` (section 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tracked {
    /// The message, as the played schedule holds it.
    pub message: Message,
    /// Where it stopped at `n0`, by the five rules of section 8.
    pub stage: Stage,
    /// Set exactly when `stage` is [`Stage::S0`].
    pub unsent: Option<Unsent>,
    /// Simulated milliseconds since `n0` started at which it was sent.
    pub at_ms: Option<u64>,
}

/// Where a run was capped (R12, section 7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cap {
    /// E1: `view` ended with neither a notarization nor a nullification that can
    /// be built from votes that exist.
    NoCertificate { view: u64 },
    /// E2: `n0` sent a nullification for `view` where the driver holds a
    /// notarization, or the reverse.
    Contradiction { view: u64 },
    /// E3: `n0`'s proposal names a parent other than the driver's latest
    /// notarized view.
    Ancestry,
    /// E4: [`PROPOSAL_WAIT`] expired in the view that `n0` leads.
    NoProposal,
}

/// A fault planted for a negative control. [`fuzz`] and [`run`] plant
/// [`Plant::BUILD`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Plant {
    /// No fault.
    None,
    /// I1: `n0`'s certificate sender puts [`PLANTED_PAYLOAD`] in the first
    /// finalization it sends and keeps the certificate. `n0`'s state is
    /// unchanged.
    RewriteFirstFinalization,
    /// I2: after the settle wait, `n0`'s reporter is given its first finalization
    /// again with [`PLANTED_PAYLOAD`] and the original certificate. The engine
    /// and the network never see it. Needs a finalization at `n0`.
    ReportForgedFinalization,
    /// I5: every vote of `Z` to `n0` is signed and sent for view [`PLANT_VIEW`]
    /// in place of its own view, except slot `N` at the proposal step of view 1.
    /// Nothing else changes.
    View,
}

impl Plant {
    /// [`Plant::None`], unless `SCRIPTED_PEERS_PLANT=view` was set when the crate
    /// was compiled: then [`Plant::View`].
    pub const BUILD: Self = if env_is(option_env!("SCRIPTED_PEERS_PLANT"), "view") {
        Self::View
    } else {
        Self::None
    };
}

/// Which checks panic. Both always record what they measure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Checks {
    /// I1 ([`OUTBOUND_LABEL`]).
    pub outbound: bool,
    /// I2 ([`REPORTED_LABEL`]).
    pub reported: bool,
}

impl Checks {
    /// Both checks panic.
    pub const BOTH: Self = Self {
        outbound: true,
        reported: true,
    };
}

/// One of the two honest scripted signers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Honest {
    /// The honest signer that leads no view.
    H1,
    /// The honest signer that leads view 2.
    H2,
}

/// Options of [`run_with`]. [`Options::BUILD`] is what [`fuzz`] and [`run`] use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The fault to plant.
    pub plant: Plant,
    /// The checks that panic.
    pub checks: Checks,
    /// The seed of the deterministic runtime.
    pub runtime_seed: u64,
    /// The driver panics with [`HARNESS_LABEL`] once a run is longer than this.
    pub max_run_time: Duration,
    /// This honest signer sends nothing to `n0`. Its votes still exist for the
    /// certificates of the other honest signer. For the negative control of I3.
    pub silent: Option<Honest>,
    /// Apply [`accept`] to the expanded schedule. Off only for the information
    /// row of the gate; a message whose proposal the driver cannot build is then
    /// not sent ([`Unsent::NoProposal`]).
    pub acceptance: bool,
}

impl Options {
    /// No test-only setting, [`Plant::BUILD`], [`RUNTIME_SEED`] and
    /// [`MAX_RUN_TIME`].
    pub const BUILD: Self = Self {
        plant: Plant::BUILD,
        checks: Checks::BOTH,
        runtime_seed: RUNTIME_SEED,
        max_run_time: MAX_RUN_TIME,
        silent: None,
        acceptance: true,
    };
}

impl Default for Options {
    /// [`Options::BUILD`] with [`Plant::None`].
    fn default() -> Self {
        Self {
            plant: Plant::None,
            ..Self::BUILD
        }
    }
}

/// The participants' roles, by index in fixture order (R21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Roles {
    /// The only engine: the leader of view 3.
    pub n0: usize,
    /// The Byzantine scripted signer: the leader of view 1.
    pub z: usize,
    /// The honest scripted signer that leads no view.
    pub h1: usize,
    /// The honest scripted signer that leads view 2.
    pub h2: usize,
}

impl Roles {
    /// The index of the signer that leads `view`, in `1..=VIEWS`.
    pub const fn leader(&self, view: u64) -> usize {
        match view {
            1 => self.z,
            2 => self.h2,
            _ => self.n0,
        }
    }
}

/// Kind of a message on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireKind {
    /// A notarize vote.
    Notarize,
    /// A nullify vote.
    Nullify,
    /// A finalize vote.
    Finalize,
    /// A notarization certificate.
    Notarization,
    /// A nullification certificate.
    Nullification,
    /// A finalization certificate.
    Finalization,
    /// The bytes did not decode.
    Undecodable,
}

/// A vote or a certificate as it went over a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Wire {
    /// What the bytes decode to.
    pub kind: WireKind,
    /// Zero for undecodable bytes.
    pub view: u64,
    /// The proposal's payload; `None` for a nullify, a nullification or
    /// undecodable bytes.
    pub payload: Option<[u8; 32]>,
    /// The index of the participant that signed a vote; `None` for a
    /// certificate: the certificate mock does not expose its signers.
    pub signer: Option<usize>,
}

/// One message with its time and the participant it went from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Event {
    /// Simulated milliseconds since `n0` started.
    pub at_ms: u64,
    /// Index of the participant that sent it over the network.
    pub from: usize,
    /// The message.
    pub wire: Wire,
}

/// A certificate that a scripted signer received from `n0` (I1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Checked {
    /// Simulated milliseconds since `n0` started.
    pub at_ms: u64,
    /// Index of the scripted signer that received it.
    pub receiver: usize,
    /// The certificate.
    pub wire: Wire,
    /// Decoded and verified for the subject it names.
    pub valid: bool,
}

/// A wait of section 7.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Wait {
    /// [`PROPOSAL_WAIT`], in the view that `n0` leads.
    Proposal,
    /// [`NOTARIZE_WAIT`], in a view marked by K12.
    Notarize,
    /// [`TIMEOUT_WAIT`], before the nullification step of a view.
    Timeout,
    /// [`SETTLE_WAIT`], at the end of a run or at a cap.
    Settle,
}

/// One wait of a run.
///
/// [`Wait::Proposal`] and [`Wait::Notarize`] end on `n0`'s notarize vote. The
/// instant at which that vote reaches a scripted signer depends on the runtime
/// seed, and the driver's next send must not (R22). So the driver looks for the
/// vote once per [`STEP_GAP`], first one [`STEP_GAP`] after `from_ms`, and the
/// wait ends at the first look that finds it: `to_ms - from_ms` is a whole
/// multiple of [`STEP_GAP`]. The last look is at the bound of the wait. Two
/// runtime seeds give the same `to_ms` unless the vote arrives on two sides of
/// one look; `to_ms - arrived_ms` is the distance to that look.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Waited {
    /// Which wait.
    pub wait: Wait,
    /// The view of the wait; zero for [`Wait::Settle`].
    pub view: u64,
    /// Simulated milliseconds since `n0` started at which the wait began.
    pub from_ms: u64,
    /// Simulated milliseconds since `n0` started at which it ended.
    pub to_ms: u64,
    /// The wait ran to its bound. Always true for [`Wait::Timeout`] and
    /// [`Wait::Settle`], which end only when their time has passed.
    pub expired: bool,
    /// Simulated milliseconds since `n0` started at which the vote that ended the
    /// wait first reached a scripted signer; at most `to_ms`, and it can be
    /// before `from_ms`. `None` for an expired wait.
    pub arrived_ms: Option<u64>,
}

/// What K12 did in one view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FinalizationFirst {
    /// The view is not marked.
    Unmarked,
    /// The group was delivered: the honest finalization, then the notarize votes
    /// of `H1` and `H2`, at one instant, and the notarization after them.
    Delivered,
    /// The view is marked and K12 had no effect: [`NOTARIZE_WAIT`] expired or no
    /// finalization could be built.
    NoEffect,
}

/// How the driver saw one view end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ViewResult {
    /// The view, in `1..=VIEWS`.
    pub view: u64,
    /// The payload of the proposal that `H1` and `H2` were shown.
    pub proposal: Option<[u8; 32]>,
    /// The driver built a notarization of `proposal` from votes that exist.
    pub notarized: bool,
    /// The driver built a nullification from votes that exist.
    pub nullified: bool,
    /// An honest signer sent a finalization of `proposal`.
    pub finalized: bool,
    /// What K12 did in the view.
    pub finalization_first: FinalizationFirst,
}

/// `n0`'s own outbound counters, read from its metrics at the end of the run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Outbound {
    /// Notarize votes sent.
    pub notarize: u64,
    /// Nullify votes sent, retries included.
    pub nullify: u64,
    /// Finalize votes sent.
    pub finalize: u64,
    /// Notarizations sent.
    pub notarization: u64,
    /// Nullifications sent.
    pub nullification: u64,
    /// Finalizations sent.
    pub finalization: u64,
}

/// What `n0`'s reporter holds at the end of the run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reported {
    /// Votes as (view, kind, signer index, payload).
    pub votes: BTreeSet<(u64, VoteKind, usize, Option<[u8; 32]>)>,
    /// Notarizations as (view, payload).
    pub notarizations: BTreeSet<(u64, [u8; 32])>,
    /// Views with a nullification.
    pub nullifications: BTreeSet<u64>,
    /// Finalizations as (view, payload).
    pub finalizations: BTreeSet<(u64, [u8; 32])>,
    /// What I2 reads.
    pub invalid_certificates: usize,
    /// Recorded, judged by nothing.
    pub invalid_votes: usize,
}

/// The result of one run. Two runs of one script with one runtime seed give equal
/// outcomes (R10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Who played which part.
    pub roles: Roles,
    /// The schedule that was played: after [`accept`], unless
    /// [`Options::acceptance`] was off.
    pub schedule: Schedule,
    /// One entry per message of `schedule`, in schedule order.
    pub tracked: Vec<Tracked>,
    /// Every message the driver sent to `n0`, in send order.
    pub sent: Vec<Event>,
    /// Every message that `n0`'s vote and certificate receivers returned to the
    /// engine, in that order.
    pub delivered: Vec<Event>,
    /// Every certificate that a scripted signer received from `n0`.
    pub checked: Vec<Checked>,
    /// The first notarize, nullify and finalize vote of `n0` per view, as the
    /// scripted signers received them.
    pub votes: Vec<Wire>,
    /// Every wait of the run, in time order.
    pub waits: Vec<Waited>,
    /// One entry per view that the driver started.
    pub views: Vec<ViewResult>,
    /// Where the run was capped; `None` for a run that played all three views.
    pub cap: Option<Cap>,
    /// `n0`'s blocker lists `Z` at the end of the run.
    pub blocked: bool,
    /// `n0`'s own outbound counters.
    pub outbound: Outbound,
    /// What `n0`'s reporter holds.
    pub reported: Reported,
    /// Simulated milliseconds from `n0`'s start to the end of the settle wait.
    pub elapsed_ms: u64,
}

impl Outcome {
    /// The number of entries of `tracked` at `stage`.
    pub fn count(&self, stage: Stage) -> usize {
        self.tracked
            .iter()
            .filter(|entry| entry.stage == stage)
            .count()
    }
}

/// The stage table of I5 over a set of runs (section 8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageTable {
    /// Runs added.
    pub runs: u64,
    /// Runs that ended at a cap.
    pub capped: u64,
    /// Messages that the repair dropped; not counted in the share.
    pub dropped: u64,
    /// Counted messages per stage, in the order of [`Stage::ALL`].
    pub stages: [u64; 8],
    /// The same without the copies that K6 appended.
    pub stages_without_copies: [u64; 8],
    /// The part of the S0 row that was not sent because of a cap.
    pub unsent_capped: u64,
    /// The part of the S0 row whose proposal the driver did not hold.
    pub unsent_no_proposal: u64,
}

impl StageTable {
    /// Adds the counted messages of one run.
    pub fn add(&mut self, outcome: &Outcome) {
        self.runs += 1;
        self.capped += u64::from(outcome.cap.is_some());
        self.dropped += outcome.schedule.dropped as u64;
        for entry in &outcome.tracked {
            let row = Stage::ALL
                .iter()
                .position(|stage| *stage == entry.stage)
                .expect("every stage has a row");
            self.stages[row] += 1;
            if entry.message.origin != Origin::Copy {
                self.stages_without_copies[row] += 1;
            }
            match entry.unsent {
                Some(Unsent::Capped) => self.unsent_capped += 1,
                Some(Unsent::NoProposal) => self.unsent_no_proposal += 1,
                _ => {}
            }
        }
    }

    /// All counted messages.
    pub fn counted(&self) -> u64 {
        self.stages.iter().sum()
    }

    /// Recorded messages divided by counted messages; zero for an empty table.
    pub fn share(&self) -> f64 {
        match self.counted() {
            0 => 0.0,
            counted => self.stages[7] as f64 / counted as f64,
        }
    }

    /// The share without the copies that K6 appended.
    pub fn share_without_copies(&self) -> f64 {
        match self.stages_without_copies.iter().sum::<u64>() {
            0 => 0.0,
            counted => self.stages_without_copies[7] as f64 / counted as f64,
        }
    }
}

impl fmt::Display for StageTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "runs\t{}", self.runs)?;
        writeln!(f, "capped runs\t{}", self.capped)?;
        writeln!(f, "dropped by the repair\t{}", self.dropped)?;
        for (stage, count) in Stage::ALL.iter().zip(self.stages) {
            writeln!(f, "{stage:?}\t{count}")?;
        }
        writeln!(f, "S0 unsent at a cap\t{}", self.unsent_capped)?;
        writeln!(f, "S0 no proposal\t{}", self.unsent_no_proposal)?;
        writeln!(f, "counted\t{}", self.counted())?;
        writeln!(f, "recorded share\t{:.4}", self.share())?;
        writeln!(
            f,
            "recorded share without K6\t{:.4}",
            self.share_without_copies()
        )
    }
}

/// The fuzz entry: runs `input` with [`Options::BUILD`] and the input's runtime
/// seed. With `SCRIPTED_PEERS_STATS=<file>` in the environment it also writes the
/// [`StageTable`] of every run of this process to `<file>`.
pub fn fuzz(input: FuzzInput) {
    let outcome = run(&input);
    static PATH: OnceLock<Option<std::ffi::OsString>> = OnceLock::new();
    static TABLE: OnceLock<Mutex<StageTable>> = OnceLock::new();
    if let Some(path) = PATH.get_or_init(|| std::env::var_os("SCRIPTED_PEERS_STATS")) {
        let mut table = TABLE.get_or_init(Default::default).lock();
        table.add(&outcome);
        let _ = std::fs::write(path, table.to_string());
    }
}

/// Runs `input` with [`Options::BUILD`] and the input's runtime seed.
pub fn run(input: &FuzzInput) -> Outcome {
    run_with(
        &input.script,
        Options {
            runtime_seed: input.runtime_seed,
            ..Options::BUILD
        },
    )
}

/// Expands `script`, applies the acceptance function and plays the schedule
/// against one engine. Panics with [`OUTBOUND_LABEL`] or [`REPORTED_LABEL`] when
/// the check that `options` enables fails, and with [`HARNESS_LABEL`] on a
/// defect of the driver.
pub fn run_with(script: &Script, options: Options) -> Outcome {
    let raw = expand(script);
    let schedule = if options.acceptance { accept(raw) } else { raw };
    let executor =
        deterministic::Runner::new(deterministic::Config::new().with_seed(options.runtime_seed));
    executor.start(|context| play(context, schedule, options))
}

/// The payload of proposal `which` of `view`.
pub fn payload(view: u64, which: Which) -> [u8; 32] {
    let which = match which {
        Which::A => 1,
        Which::B => 2,
    };
    [(view as u8) * 16 + which; 32]
}

fn round(view: u64) -> Round {
    Round::new(Epoch::new(EPOCH), View::new(view))
}

/// The core input given to the shared network setup: four connected
/// participants on lossless links.
fn base_input() -> BaseInput {
    BaseInput {
        raw_bytes: Vec::new(),
        required_containers: 1,
        term_length: TermLength::ONE,
        optimistic_views: ViewDelta::zero(),
        heterogeneous_optimism: false,
        handoff: Handoff::Wait,
        degraded_network: false,
        configuration: N4F0C4,
        partition: Partition::Connected,
        strategy: StrategyChoice::AnyScope,
        mailbox_size: DEFAULT_MAILBOX_SIZE,
        forwarding: ForwardPolicy::Disabled,
        certify: CertifyChoice::Always,
        block_filter: BlockFilterChoice::None,
        reporting: ReporterWiring::Solo,
    }
}

fn millis_since(at: SystemTime, start: SystemTime) -> u64 {
    at.duration_since(start)
        .expect("simulated time never runs backwards")
        .as_millis() as u64
}

/// Maps signers and keys to indices in fixture order.
#[derive(Clone)]
struct Index {
    participants: Vec<K>,
    set: Set<K>,
}

impl Index {
    fn key(&self, key: &K) -> usize {
        self.participants
            .iter()
            .position(|participant| participant == key)
            .expect("a participant")
    }

    fn vote(&self, vote: &Vote<S, D>) -> Wire {
        let signer = |signer| self.set.key(signer).map(|key| self.key(key));
        match vote {
            Vote::Notarize(v) => Wire {
                kind: WireKind::Notarize,
                view: v.view().get(),
                payload: Some(v.proposal.payload.0),
                signer: signer(v.signer()),
            },
            Vote::Nullify(v) => Wire {
                kind: WireKind::Nullify,
                view: v.view().get(),
                payload: None,
                signer: signer(v.signer()),
            },
            Vote::Finalize(v) => Wire {
                kind: WireKind::Finalize,
                view: v.view().get(),
                payload: Some(v.proposal.payload.0),
                signer: signer(v.signer()),
            },
        }
    }
}

fn certificate_wire(certificate: &Certificate<S, D>) -> Wire {
    let (kind, payload) = match certificate {
        Certificate::Notarization(c) => (WireKind::Notarization, Some(c.proposal.payload.0)),
        Certificate::Nullification(_) => (WireKind::Nullification, None),
        Certificate::Finalization(c) => (WireKind::Finalization, Some(c.proposal.payload.0)),
    };
    Wire {
        kind,
        view: certificate.view().get(),
        payload,
        signer: None,
    }
}

/// The codec configuration of a certificate of the certificate mock.
const CERTIFICATE_CFG: CertCfgOf<P> = ();

const UNDECODABLE: Wire = Wire {
    kind: WireKind::Undecodable,
    view: 0,
    payload: None,
    signer: None,
};

/// One of `n0`'s receivers. It records every message it returns to the engine
/// and changes none.
struct Tap<R> {
    inner: R,
    context: deterministic::Context,
    start: SystemTime,
    index: Index,
    /// On the certificate channel.
    certificates: bool,
    log: Arc<Mutex<Vec<Event>>>,
}

impl<R> fmt::Debug for Tap<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tap").finish_non_exhaustive()
    }
}

impl<R: Receiver<PublicKey = K>> Receiver for Tap<R> {
    type Error = R::Error;
    type PublicKey = K;

    async fn recv(&mut self) -> Result<NetMessage<K>, Self::Error> {
        let (from, bytes) = self.inner.recv().await?;
        let wire = if self.certificates {
            Certificate::<S, D>::decode_cfg(Copying(bytes.as_ref()), &CERTIFICATE_CFG)
                .map_or(UNDECODABLE, |certificate| certificate_wire(&certificate))
        } else {
            Vote::<S, D>::decode_cfg(Copying(bytes.as_ref()), &())
                .map_or(UNDECODABLE, |vote| self.index.vote(&vote))
        };
        self.log.lock().push(Event {
            at_ms: millis_since(self.context.current(), self.start),
            from: self.index.key(&from),
            wire,
        });
        Ok((from, bytes))
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

/// `n0`'s certificate sender. With the plant on, the first finalization it sends
/// carries [`PLANTED_PAYLOAD`].
#[derive(Clone)]
struct Rewriting<T> {
    inner: T,
    plant: bool,
    done: Arc<AtomicBool>,
}

impl<T: LimitedSender> LimitedSender for Rewriting<T> {
    type PublicKey = T::PublicKey;
    type Checked<'a>
        = RewritingChecked<T::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let plant = self.plant;
        let done = self.done.clone();
        self.inner
            .check(recipients)
            .map(|inner| RewritingChecked { inner, plant, done })
    }
}

struct RewritingChecked<C> {
    inner: C,
    plant: bool,
    done: Arc<AtomicBool>,
}

impl<C: CheckedSender> CheckedSender for RewritingChecked<C> {
    type PublicKey = C::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        if !self.plant || self.done.load(Ordering::Relaxed) {
            return self.inner.send(message, priority);
        }
        let message: IoBufs = message.into();
        let bytes = message.coalesce();
        let Ok(Certificate::Finalization(finalization)) =
            Certificate::<S, D>::decode_cfg(Copying(bytes.as_ref()), &CERTIFICATE_CFG)
        else {
            return self.inner.send(bytes, priority);
        };
        self.done.store(true, Ordering::Relaxed);
        let rewritten = Certificate::<S, D>::Finalization(Finalization {
            proposal: Proposal::new(
                finalization.proposal.round,
                finalization.proposal.parent,
                D::from(PLANTED_PAYLOAD),
            ),
            certificate: finalization.certificate,
        });
        self.inner.send(IoBuf::from(rewritten.encode()), priority)
    }
}

/// What the scripted signers received from `n0`.
#[derive(Default)]
struct Seen {
    notarize: BTreeMap<u64, Notarize<S, D>>,
    /// Per view: the instant at which `n0`'s notarize vote first arrived.
    notarize_at: BTreeMap<u64, SystemTime>,
    nullify: BTreeMap<u64, Nullify<S>>,
    finalize: BTreeMap<u64, Finalize<S, D>>,
    /// In receive order.
    votes: Vec<Wire>,
    checked: Vec<Checked>,
}

/// The fuzz-side code that plays `H1`, `H2` and `Z`.
struct Driver {
    context: deterministic::Context,
    oracle: Oracle<K, deterministic::Context>,
    index: Index,
    schemes: Vec<S>,
    roles: Roles,
    /// Vote and certificate sender of each scripted signer.
    senders: BTreeMap<usize, (NetSender, NetSender)>,
    relay: Arc<relay::Relay<D, K>>,
    reporter: ChaosReporter<P>,
    seen: Arc<Mutex<Seen>>,
    options: Options,
    schedule: Schedule,
    start: SystemTime,
    /// The instant of the last send.
    due: SystemTime,
    /// The proposals the driver holds, by view and name.
    proposals: BTreeMap<(u64, Which), Proposal<D>>,
    /// The driver's latest notarized view and its payload.
    parent: (u64, D),
    /// Per view: the driver holds a notarization (`true`) or a nullification.
    held: BTreeMap<u64, bool>,
    tracked: Vec<Option<Tracked>>,
    sent: Vec<Event>,
    waits: Vec<Waited>,
    views: Vec<ViewResult>,
}

impl Driver {
    fn now_ms(&self) -> u64 {
        millis_since(self.context.current(), self.start)
    }

    fn n0_key(&self) -> K {
        self.index.participants[self.roles.n0].clone()
    }

    /// E2 and the run-time bound, checked before every send.
    fn guard(&self) -> Result<(), Cap> {
        let elapsed = self
            .context
            .current()
            .duration_since(self.start)
            .expect("simulated time never runs backwards");
        assert!(
            elapsed <= self.options.max_run_time,
            "{HARNESS_LABEL} the run is {elapsed:?} long, past the bound of {:?}",
            self.options.max_run_time
        );
        let seen = self.seen.lock();
        for checked in &seen.checked {
            let contradicts = matches!(
                (self.held.get(&checked.wire.view), checked.wire.kind),
                (Some(true), WireKind::Nullification) | (Some(false), WireKind::Notarization)
            );
            if contradicts {
                return Err(Cap::Contradiction {
                    view: checked.wire.view,
                });
            }
        }
        Ok(())
    }

    /// Waits [`STEP_GAP`] after a send.
    async fn step(&mut self) {
        self.due += STEP_GAP;
        self.context.sleep_until(self.due).await;
    }

    fn is_silent(&self, signer: usize) -> bool {
        match self.options.silent {
            Some(Honest::H1) => signer == self.roles.h1,
            Some(Honest::H2) => signer == self.roles.h2,
            None => false,
        }
    }

    /// The honest signer that sends the certificates.
    fn certifier(&self) -> usize {
        if self.is_silent(self.roles.h1) {
            self.roles.h2
        } else {
            self.roles.h1
        }
    }

    /// Sends `vote` from `signer` to `n0` now, with no wait.
    fn push_vote(&mut self, signer: usize, vote: &Vote<S, D>) {
        if self.is_silent(signer) {
            return;
        }
        let wire = self.index.vote(vote);
        assert_eq!(
            wire.signer,
            Some(signer),
            "{HARNESS_LABEL} a vote sent by another signer"
        );
        let to = self.n0_key();
        let accepted = self
            .senders
            .get_mut(&signer)
            .expect("a scripted signer")
            .0
            .send(
                Recipients::One(to.clone()),
                IoBuf::from(vote.encode()),
                true,
            );
        assert_eq!(
            accepted,
            vec![to],
            "{HARNESS_LABEL} the network refused a vote"
        );
        self.sent.push(Event {
            at_ms: self.now_ms(),
            from: signer,
            wire,
        });
    }

    /// Sends `certificate` from the certifier to `n0` now, with no wait.
    fn push_certificate(&mut self, certificate: Certificate<S, D>) {
        let signer = self.certifier();
        if self.is_silent(signer) {
            return;
        }
        let to = self.n0_key();
        let accepted = self
            .senders
            .get_mut(&signer)
            .expect("a scripted signer")
            .1
            .send(
                Recipients::One(to.clone()),
                IoBuf::from(certificate.encode()),
                true,
            );
        assert_eq!(
            accepted,
            vec![to],
            "{HARNESS_LABEL} the network refused a certificate"
        );
        self.sent.push(Event {
            at_ms: self.now_ms(),
            from: signer,
            wire: certificate_wire(&certificate),
        });
    }

    /// One step: a vote of an honest signer.
    async fn honest_vote(&mut self, signer: usize, vote: Vote<S, D>) -> Result<(), Cap> {
        self.guard()?;
        self.push_vote(signer, &vote);
        self.step().await;
        Ok(())
    }

    /// One step: a certificate of an honest signer.
    async fn honest_certificate(&mut self, certificate: Certificate<S, D>) -> Result<(), Cap> {
        self.guard()?;
        self.push_certificate(certificate);
        self.step().await;
        Ok(())
    }

    /// `n0`'s blocker lists `Z`.
    async fn z_blocked(&self) -> bool {
        let n0 = self.n0_key();
        let z = &self.index.participants[self.roles.z];
        self.oracle
            .blocked()
            .await
            .expect("the network runs")
            .iter()
            .any(|(blocker, blocked)| *blocker == n0 && blocked == z)
    }

    /// `n0`'s reporter holds the record of `message`: the entry for `Z`, the
    /// vote's view, its kind and its proposal.
    fn recorded(&self, message: &Message) -> bool {
        let z = &self.index.participants[self.roles.z];
        let inner = self.reporter.inner();
        let view = View::new(message.view);
        let payload = message
            .proposal
            .and_then(|which| self.proposals.get(&(message.view, which)))
            .map(|proposal| proposal.payload);
        match message.vote {
            VoteKind::Nullify => inner
                .nullifies
                .lock()
                .get(&view)
                .is_some_and(|signers| signers.contains(z)),
            VoteKind::Notarize => payload.is_some_and(|payload| {
                inner
                    .notarizes
                    .lock()
                    .get(&view)
                    .and_then(|by| by.get(&payload))
                    .is_some_and(|signers| signers.contains(z))
            }),
            VoteKind::Finalize => payload.is_some_and(|payload| {
                inner
                    .finalizes
                    .lock()
                    .get(&view)
                    .and_then(|by| by.get(&payload))
                    .is_some_and(|signers| signers.contains(z))
            }),
        }
    }

    /// The vote of `Z` for `message`, signed through `Z`'s own scheme (R15);
    /// `None` when the driver does not hold the proposal it names.
    fn z_vote(&self, message: &Message) -> Option<Vote<S, D>> {
        let z = &self.schemes[self.roles.z];
        let planted = self.options.plant == Plant::View
            && !(message.origin == Origin::N
                && message.view == 1
                && message.place == Place::at(1, Point::Prop));
        let view = if planted { PLANT_VIEW } else { message.view };
        let proposal = |which| {
            self.proposals
                .get(&(message.view, which))
                .map(|proposal| Proposal::new(round(view), proposal.parent, proposal.payload))
        };
        Some(match message.vote {
            VoteKind::Nullify => {
                Vote::Nullify(Nullify::sign::<D>(z, round(view)).expect("a participant signs"))
            }
            VoteKind::Notarize => Vote::Notarize(
                Notarize::sign(z, proposal(message.proposal?)?).expect("a participant signs"),
            ),
            VoteKind::Finalize => Vote::Finalize(
                Finalize::sign(z, proposal(message.proposal?)?).expect("a participant signs"),
            ),
        })
    }

    /// Sends every message of the schedule that stands at `place` and was not
    /// sent, in schedule order, each as one step with its outcome (section 8).
    async fn z_at(&mut self, place: Place) -> Result<(), Cap> {
        for index in 0..self.schedule.messages.len() {
            let message = self.schedule.messages[index];
            if message.place != place || self.tracked[index].is_some() {
                continue;
            }
            self.guard()?;
            let unsent = |unsent| Tracked {
                message,
                stage: Stage::S0,
                unsent: Some(unsent),
                at_ms: None,
            };
            if self.z_blocked().await {
                self.tracked[index] = Some(unsent(Unsent::Blocked));
                continue;
            }
            let Some(vote) = self.z_vote(&message) else {
                self.tracked[index] = Some(unsent(Unsent::NoProposal));
                continue;
            };
            let before = self.recorded(&message);
            let at_ms = self.now_ms();
            self.push_vote(self.roles.z, &vote);
            self.step().await;
            let stage = if before {
                Stage::S5Duplicate
            } else if self.recorded(&message) {
                Stage::S6
            } else if self.z_blocked().await {
                Stage::S5Conflict
            } else {
                Stage::S3
            };
            self.tracked[index] = Some(Tracked {
                message,
                stage,
                unsent: None,
                at_ms: Some(at_ms),
            });
        }
        Ok(())
    }

    /// Waits until `n0`'s notarize vote for `view` reached a scripted signer, at
    /// most `bound`. Returns the vote.
    ///
    /// The vote arrives at an instant that depends on the runtime seed. The
    /// driver looks for it once per [`STEP_GAP`], so the wait ends, and the next
    /// send goes out, at an instant of the driver's own clock (R22).
    async fn await_notarize(
        &mut self,
        wait: Wait,
        view: u64,
        bound: Duration,
    ) -> Option<Notarize<S, D>> {
        let from = self.context.current();
        let deadline = from + bound;
        let mut look = from;
        let vote = loop {
            look = (look + STEP_GAP).min(deadline);
            self.context.sleep_until(look).await;
            if let Some(vote) = self.seen.lock().notarize.get(&view).cloned() {
                break Some(vote);
            }
            if look >= deadline {
                break None;
            }
        };
        let now = self.context.current();
        self.due = self.due.max(now);
        let arrived = self.seen.lock().notarize_at.get(&view).copied();
        self.waits.push(Waited {
            wait,
            view,
            from_ms: millis_since(from, self.start),
            to_ms: millis_since(now, self.start),
            expired: vote.is_none(),
            arrived_ms: vote
                .as_ref()
                .and(arrived)
                .map(|at| millis_since(at, self.start)),
        });
        vote
    }

    /// Waits `bound` from the last send.
    async fn pause(&mut self, wait: Wait, view: u64, bound: Duration) {
        let from = self.context.current();
        self.due = self.due.max(from) + bound;
        self.context.sleep_until(self.due).await;
        self.waits.push(Waited {
            wait,
            view,
            from_ms: millis_since(from, self.start),
            to_ms: self.now_ms(),
            expired: true,
            arrived_ms: None,
        });
    }

    fn sign_notarize(&self, signer: usize, proposal: &Proposal<D>) -> Notarize<S, D> {
        Notarize::sign(&self.schemes[signer], proposal.clone()).expect("a participant signs")
    }

    fn sign_finalize(&self, signer: usize, proposal: &Proposal<D>) -> Finalize<S, D> {
        Finalize::sign(&self.schemes[signer], proposal.clone()).expect("a participant signs")
    }

    fn sign_nullify(&self, signer: usize, view: u64) -> Nullify<S> {
        Nullify::sign::<D>(&self.schemes[signer], round(view)).expect("a participant signs")
    }

    /// The notarization of `proposal` from the notarize votes that exist (R16):
    /// those of `H1` and `H2` when `honest`, that of `Z` when `z`, and `n0`'s own
    /// when a scripted signer received it.
    fn notarization(
        &self,
        proposal: &Proposal<D>,
        honest: bool,
        z: bool,
    ) -> Option<Notarization<S, D>> {
        let mut votes = Vec::new();
        if honest {
            votes.push(self.sign_notarize(self.roles.h1, proposal));
            votes.push(self.sign_notarize(self.roles.h2, proposal));
        }
        if z {
            votes.push(self.sign_notarize(self.roles.z, proposal));
        }
        let view = proposal.round.view().get();
        if let Some(vote) = self.seen.lock().notarize.get(&view)
            && vote.proposal == *proposal
        {
            votes.push(vote.clone());
        }
        if votes.len() < self.index.set.quorum::<N3f1>() as usize {
            return None;
        }
        Notarization::from_notarizes(
            &self.schemes[self.roles.h1],
            non_empty![@votes.iter()],
            &Sequential,
        )
        .ok()
    }

    /// The finalization of `proposal` from the finalize votes that exist (R16):
    /// those of `H1` and `H2`, that of `Z` when `z`, and `n0`'s own when
    /// `with_n0` and a scripted signer received it.
    fn finalization(
        &self,
        proposal: &Proposal<D>,
        z: bool,
        with_n0: bool,
    ) -> Option<Finalization<S, D>> {
        let mut votes = vec![
            self.sign_finalize(self.roles.h1, proposal),
            self.sign_finalize(self.roles.h2, proposal),
        ];
        if z {
            votes.push(self.sign_finalize(self.roles.z, proposal));
        }
        let view = proposal.round.view().get();
        if with_n0
            && let Some(vote) = self.seen.lock().finalize.get(&view)
            && vote.proposal == *proposal
        {
            votes.push(vote.clone());
        }
        if votes.len() < self.index.set.quorum::<N3f1>() as usize {
            return None;
        }
        Finalization::from_finalizes(
            &self.schemes[self.roles.h1],
            non_empty![@votes.iter()],
            &Sequential,
        )
        .ok()
    }

    /// The nullification of `view` from the nullify votes that exist (R16):
    /// those of `H1` and `H2`, that of `Z` when `z`, and `n0`'s own when a
    /// scripted signer received it.
    fn nullification(&self, view: u64, z: bool) -> Option<Nullification<S>> {
        let mut votes = vec![
            self.sign_nullify(self.roles.h1, view),
            self.sign_nullify(self.roles.h2, view),
        ];
        if z {
            votes.push(self.sign_nullify(self.roles.z, view));
        }
        if let Some(vote) = self.seen.lock().nullify.get(&view) {
            votes.push(vote.clone());
        }
        if votes.len() < self.index.set.quorum::<N3f1>() as usize {
            return None;
        }
        Nullification::from_nullifies(
            &self.schemes[self.roles.h1],
            non_empty![@votes.iter()],
            &Sequential,
        )
        .ok()
    }

    /// Publishes `contents` for `payload` to `n0` through the relay, as `leader`.
    fn publish(&self, leader: usize, payload: D, contents: Bytes) {
        self.relay.broadcast(
            &self.index.participants[leader],
            Recipients::One(self.n0_key()),
            (payload, contents),
        );
    }

    /// The three views, then the messages of `Z` at [`Place::After`].
    async fn views(&mut self) -> Result<(), Cap> {
        for view in 1..=VIEWS {
            self.views.push(ViewResult {
                view,
                proposal: None,
                notarized: false,
                nullified: false,
                finalized: false,
                finalization_first: FinalizationFirst::Unmarked,
            });
            self.view(view).await?;
        }
        self.z_at(Place::After).await
    }

    /// One view (section 7.2).
    async fn view(&mut self, view: u64) -> Result<(), Cap> {
        let plan = *self.schedule.plan(view);
        let Roles { n0, z, h1, h2 } = self.roles;
        let leader = self.roles.leader(view);
        let result = self.views.len() - 1;
        let at = |point| Place::at(view, point);
        let contents = |parent: D| (round(view), parent, 0u64).encode();

        // The two proposals of Z exist from the start of its view, and their
        // contents are published before any vote that names them (R11).
        let split = if leader == z {
            let a = Proposal::new(
                round(view),
                View::new(self.parent.0),
                D::from(payload(view, Which::A)),
            );
            let b = Proposal::new(
                round(view),
                View::new(self.parent.0),
                D::from(payload(view, Which::B)),
            );
            // Contents that `verify` rejects name another parent.
            let parent_of_a = if plan.bad_contents {
                D::from(PLANTED_PAYLOAD)
            } else {
                self.parent.1
            };
            self.publish(z, a.payload, contents(parent_of_a));
            self.publish(z, b.payload, contents(self.parent.1));
            self.proposals.insert((view, Which::A), a.clone());
            self.proposals.insert((view, Which::B), b.clone());
            Some((a, b))
        } else {
            None
        };

        // Step 1.
        self.z_at(at(Point::P0)).await?;

        // Step 2: the proposal. `shown` is what H1 and H2 notarize (H1r, H5r).
        let shown: Option<Proposal<D>> = if let Some((a, b)) = split {
            self.z_at(at(Point::Prop)).await?;
            match plan.shown() {
                Some(Which::B) => Some(b),
                Some(Which::A) if !plan.bad_contents => Some(a),
                _ => None,
            }
        } else if leader == h2 {
            let proposal = Proposal::new(
                round(view),
                View::new(self.parent.0),
                D::from(payload(view, Which::A)),
            );
            self.publish(h2, proposal.payload, contents(self.parent.1));
            self.proposals.insert((view, Which::A), proposal.clone());
            self.honest_vote(h2, Vote::Notarize(self.sign_notarize(h2, &proposal)))
                .await?;
            Some(proposal)
        } else {
            debug_assert_eq!(leader, n0);
            self.guard()?;
            let Some(vote) = self
                .await_notarize(Wait::Proposal, view, PROPOSAL_WAIT)
                .await
            else {
                return Err(Cap::NoProposal);
            };
            if vote.proposal.parent.get() != self.parent.0 {
                return Err(Cap::Ancestry);
            }
            self.proposals
                .insert((view, Which::A), vote.proposal.clone());
            Some(vote.proposal)
        };
        self.views[result].proposal = shown.as_ref().map(|proposal| proposal.payload.0);
        self.z_at(at(Point::Known)).await?;

        // The votes of Z that exist for the certificates of H1 and H2 (R16).
        let named_b = leader == z && plan.split;
        let z_notarize = plan.n || named_b;
        let z_finalize = plan.f || named_b;

        // Step 3.
        self.z_at(at(Point::P1)).await?;
        self.z_at(at(Point::Vote)).await?;
        let voters: Vec<usize> = [h1, h2]
            .into_iter()
            .filter(|signer| *signer != leader)
            .collect();
        let mut notarization = None;
        let mut finalization_sent = false;
        if let Some(proposal) = shown.clone() {
            if plan.finalization_first {
                // A view marked by K12: the notarize votes of H1 and H2 are held.
                self.guard()?;
                let own = self
                    .await_notarize(Wait::Notarize, view, NOTARIZE_WAIT)
                    .await;
                let built = own
                    .and_then(|_| self.notarization(&proposal, true, z_notarize))
                    .filter(|_| z_finalize)
                    .and_then(|notarization| {
                        self.finalization(&proposal, true, false)
                            .map(|finalization| (notarization, finalization))
                    });
                self.guard()?;
                if let Some((built, finalization)) = built {
                    // One group at one instant (R22).
                    self.push_certificate(Certificate::Finalization(finalization));
                    for signer in &voters {
                        self.push_vote(
                            *signer,
                            &Vote::Notarize(self.sign_notarize(*signer, &proposal)),
                        );
                    }
                    self.step().await;
                    self.honest_certificate(Certificate::Notarization(built.clone()))
                        .await?;
                    notarization = Some(built);
                    finalization_sent = true;
                    self.held.insert(view, true);
                    self.views[result].finalization_first = FinalizationFirst::Delivered;
                    self.z_at(at(Point::Group)).await?;
                } else {
                    // The held votes go out at once, the next leader's first (R19).
                    for signer in voters.iter().rev() {
                        self.push_vote(
                            *signer,
                            &Vote::Notarize(self.sign_notarize(*signer, &proposal)),
                        );
                    }
                    self.step().await;
                    self.views[result].finalization_first = FinalizationFirst::NoEffect;
                }
            } else {
                // The leader of the next view votes first: n0 skips a leader it
                // has not heard from before it enters that leader's view (R19).
                for signer in voters.iter().rev() {
                    self.honest_vote(
                        *signer,
                        Vote::Notarize(self.sign_notarize(*signer, &proposal)),
                    )
                    .await?;
                }
            }
        } else if plan.finalization_first {
            self.views[result].finalization_first = FinalizationFirst::NoEffect;
        }

        // Step 4.
        self.z_at(at(Point::P2)).await?;
        if notarization.is_none() {
            notarization = shown
                .as_ref()
                .and_then(|proposal| self.notarization(proposal, true, z_notarize));
            match &notarization {
                Some(built) => {
                    self.held.insert(view, true);
                    self.honest_certificate(Certificate::Notarization(built.clone()))
                        .await?;
                }
                None => {
                    for signer in [h1, h2] {
                        self.honest_vote(signer, Vote::Nullify(self.sign_nullify(signer, view)))
                            .await?;
                    }
                }
            }
        }
        if notarization.is_some() {
            // The proposal that the certificate names is known from here on.
            self.z_at(at(Point::Group)).await?;
            self.z_at(at(Point::Cert)).await?;
        }

        // Step 5.
        self.z_at(at(Point::P3)).await?;
        self.z_at(at(Point::Final)).await?;
        if notarization.is_some() {
            let proposal = shown.expect("a notarization names a proposal");
            self.views[result].notarized = true;
            for signer in [h1, h2] {
                self.honest_vote(
                    signer,
                    Vote::Finalize(self.sign_finalize(signer, &proposal)),
                )
                .await?;
            }
            if finalization_sent {
                self.views[result].finalized = true;
            } else if let Some(finalization) = self.finalization(&proposal, z_finalize, true) {
                self.honest_certificate(Certificate::Finalization(finalization))
                    .await?;
                self.views[result].finalized = true;
            }
            self.parent = (view, proposal.payload);
        } else {
            self.guard()?;
            self.pause(Wait::Timeout, view, TIMEOUT_WAIT).await;
            let Some(nullification) = self.nullification(view, plan.u) else {
                return Err(Cap::NoCertificate { view });
            };
            self.held.insert(view, false);
            self.views[result].nullified = true;
            self.honest_certificate(Certificate::Nullification(nullification))
                .await?;
        }
        self.guard()
    }
}

/// Plays `schedule` against one engine and returns the outcome.
async fn play(
    mut context: deterministic::Context,
    schedule: Schedule,
    options: Options,
) -> Outcome {
    let base = base_input();
    let (oracle, participants, schemes, mut registrations) =
        setup_network::<P>(&mut context, &base).await;
    assert_eq!(
        participants.len(),
        PARTICIPANTS,
        "{HARNESS_LABEL} committee size"
    );
    let set: Set<K> = participants
        .iter()
        .cloned()
        .try_collect()
        .expect("public keys are unique");
    let index = Index {
        participants: participants.clone(),
        set,
    };

    // Roles follow the engine's own elector (R21).
    let elector: N0Elector = <<P as Simplex>::Elector as ElectorConfig<S>>::build(
        P::elector(TermLength::ONE, ViewDelta::zero()),
        &index.set,
    );
    let leader = |view: u64| {
        let leader = elector.elect(round(view), ());
        index.key(index.set.key(leader).expect("the leader is a participant"))
    };
    let (z, h2, n0) = (leader(1), leader(2), leader(3));
    let h1 = (0..PARTICIPANTS)
        .find(|signer| ![z, h2, n0].contains(signer))
        .unwrap_or_else(|| panic!("{HARNESS_LABEL} views 1 to 3 have fewer than three leaders"));
    let roles = Roles { n0, z, h1, h2 };
    let n0_key = participants[n0].clone();

    // R22: a constant delay from every scripted signer to n0.
    for signer in [z, h1, h2] {
        let from = participants[signer].clone();
        oracle
            .remove_link(from.clone(), n0_key.clone())
            .await
            .expect("setup_network linked every pair");
        oracle
            .add_link(
                from,
                n0_key.clone(),
                Link {
                    latency: LINK_DELAY,
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                },
            )
            .await
            .expect("the link was removed");
    }

    // The scripted side: keep the senders, record n0's votes, drain the resolver
    // channel, and check every certificate of n0 on arrival (I1).
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let start: Arc<Mutex<Option<SystemTime>>> = Arc::default();
    let mut senders = BTreeMap::new();
    for signer in [z, h1, h2] {
        let (
            (vote_sender, mut vote_receiver),
            (certificate_sender, mut certificate_receiver),
            (_resolver_sender, mut resolver_receiver),
        ) = registrations
            .remove(&participants[signer])
            .unwrap_or_else(|| panic!("{HARNESS_LABEL} a participant was not registered"));
        senders.insert(signer, (vote_sender, certificate_sender));

        let (log, from_n0, votes_index) = (seen.clone(), n0_key.clone(), index.clone());
        context
            .child("votes")
            .with_attribute("participant", signer)
            .spawn(move |ctx| async move {
                while let Ok((from, bytes)) = vote_receiver.recv().await {
                    if from != from_n0 {
                        continue;
                    }
                    let Ok(vote) = Vote::<S, D>::decode_cfg(Copying(bytes.as_ref()), &()) else {
                        continue;
                    };
                    let wire = votes_index.vote(&vote);
                    let mut log = log.lock();
                    let first = match vote {
                        Vote::Notarize(v) => {
                            let view = v.view().get();
                            log.notarize_at.entry(view).or_insert_with(|| ctx.current());
                            log.notarize.insert(view, v).is_none()
                        }
                        Vote::Nullify(v) => log.nullify.insert(v.view().get(), v).is_none(),
                        Vote::Finalize(v) => log.finalize.insert(v.view().get(), v).is_none(),
                    };
                    if first {
                        log.votes.push(wire);
                    }
                }
            });
        context
            .child("resolver")
            .with_attribute("participant", signer)
            .spawn(move |_| async move { while resolver_receiver.recv().await.is_ok() {} });

        let (log, from_n0, start) = (seen.clone(), n0_key.clone(), start.clone());
        let verifier = schemes[signer].clone();
        let outbound = options.checks.outbound;
        context
            .child("checker")
            .with_attribute("participant", signer)
            .spawn(move |ctx| async move {
                while let Ok((from, bytes)) = certificate_receiver.recv().await {
                    if from != from_n0 {
                        continue;
                    }
                    let at_ms = millis_since(
                        ctx.current(),
                        start
                            .lock()
                            .expect("certificates arrive after the engine starts"),
                    );
                    let decoded = Certificate::<S, D>::decode_cfg(
                        Copying(bytes.as_ref()),
                        &verifier.certificate_codec_config(),
                    );
                    // A generator of its own: verification draws nothing from the run.
                    let (wire, valid) = decoded.map_or((UNDECODABLE, false), |certificate| {
                        (
                            certificate_wire(&certificate),
                            certificate.verify(&mut TestRng::new(0), &verifier, &Sequential),
                        )
                    });
                    log.lock().checked.push(Checked {
                        at_ms,
                        receiver: signer,
                        wire,
                        valid,
                    });
                    assert!(
                        valid || !outbound,
                        "{OUTBOUND_LABEL} {:?} for view {} received by participant {signer} at \
                         {at_ms} ms",
                        wire.kind,
                        wire.view,
                    );
                }
            });
    }

    // n0: taps on its two receivers, the plant of I1 on its certificate sender.
    let ((vote_sender, vote_receiver), (certificate_sender, certificate_receiver), resolver) =
        registrations
            .remove(&n0_key)
            .unwrap_or_else(|| panic!("{HARNESS_LABEL} n0 was not registered"));
    let delivered: Arc<Mutex<Vec<Event>>> = Arc::default();
    let t0 = context.current();
    *start.lock() = Some(t0);
    let vote_receiver = Tap {
        inner: vote_receiver,
        context: context.child("vote_tap"),
        start: t0,
        index: index.clone(),
        certificates: false,
        log: delivered.clone(),
    };
    let certificate_receiver = Tap {
        inner: certificate_receiver,
        context: context.child("certificate_tap"),
        start: t0,
        index: index.clone(),
        certificates: true,
        log: delivered.clone(),
    };
    let certificate_sender = Rewriting {
        inner: certificate_sender,
        plant: options.plant == Plant::RewriteFirstFinalization,
        done: Arc::default(),
    };
    let relay = Arc::new(relay::Relay::new());
    let validator = build_validator_with_reporter::<P, _, ChaosReporter<P>, _, _, _, _, _, _>(
        None,
        context
            .child("validator")
            .with_attribute("public_key", &n0_key),
        &oracle,
        &participants,
        schemes[n0].clone(),
        n0_key.clone(),
        P::elector(TermLength::ONE, ViewDelta::zero()),
        relay.clone(),
        LEADER_TIMEOUT,
        CERTIFICATION_TIMEOUT,
        base.mailbox_size,
        base.forwarding,
        n0_key.to_string(),
        (vote_sender, vote_receiver),
        (certificate_sender, certificate_receiver),
        resolver,
        base.certify,
        base.handoff,
        base.reporting,
    );
    let reporter = validator.reporter();

    let tracked = vec![None; schedule.messages.len()];
    let mut driver = Driver {
        context: context.child("driver"),
        oracle,
        index: index.clone(),
        schemes,
        roles,
        senders,
        relay,
        reporter: reporter.clone(),
        seen: seen.clone(),
        options,
        schedule,
        start: t0,
        due: t0,
        proposals: BTreeMap::new(),
        parent: (0, application::genesis::<Sha256>(Epoch::new(EPOCH))),
        held: BTreeMap::new(),
        tracked,
        sent: Vec::new(),
        waits: Vec::new(),
        views: Vec::new(),
    };
    let cap = driver.views().await.err();
    driver.pause(Wait::Settle, 0, SETTLE_WAIT).await;
    let blocked = driver.z_blocked().await;

    // I2, with its plant first.
    let inner = reporter.inner();
    if options.plant == Plant::ReportForgedFinalization {
        let first = inner
            .finalizations
            .lock()
            .iter()
            .min_by_key(|(view, _)| **view)
            .map(|(_, (finalization, _))| finalization.clone())
            .unwrap_or_else(|| panic!("{HARNESS_LABEL} the plant needs a finalization at n0"));
        let forged = Finalization {
            proposal: Proposal::new(
                first.proposal.round,
                first.proposal.parent,
                D::from(PLANTED_PAYLOAD),
            ),
            certificate: first.certificate,
        };
        inner.clone().report(Activity::Finalization(forged));
    }
    let invalid_certificates = *inner.invalid_certificates.lock();
    assert!(
        invalid_certificates == 0 || !options.checks.reported,
        "{REPORTED_LABEL} n0's reporter counted {invalid_certificates} invalid certificates"
    );

    // The outcome.
    let mut reported = Reported {
        invalid_certificates,
        invalid_votes: *inner.invalid_votes.lock(),
        ..Default::default()
    };
    for (kind, votes) in [
        (VoteKind::Notarize, &inner.notarizes),
        (VoteKind::Finalize, &inner.finalizes),
    ] {
        for (view, by_payload) in votes.lock().iter() {
            for (payload, signers) in by_payload {
                for signer in signers {
                    reported
                        .votes
                        .insert((view.get(), kind, index.key(signer), Some(payload.0)));
                }
            }
        }
    }
    for (view, signers) in inner.nullifies.lock().iter() {
        for signer in signers {
            reported
                .votes
                .insert((view.get(), VoteKind::Nullify, index.key(signer), None));
        }
    }
    for (view, notarization) in inner.notarizations.lock().iter() {
        reported
            .notarizations
            .insert((view.get(), notarization.proposal.payload.0));
    }
    for view in inner.nullifications.lock().keys() {
        reported.nullifications.insert(view.get());
    }
    for (view, (finalization, _)) in inner.finalizations.lock().iter() {
        reported
            .finalizations
            .insert((view.get(), finalization.proposal.payload.0));
    }
    let elapsed_ms = driver.now_ms();
    let outbound = outbound_counters(&context.encode());
    let tracked = driver
        .tracked
        .iter()
        .zip(&driver.schedule.messages)
        .map(|(tracked, message)| {
            tracked.unwrap_or_else(|| {
                assert!(
                    cap.is_some(),
                    "{HARNESS_LABEL} message {} was not sent in a run with no cap",
                    message.id
                );
                Tracked {
                    message: *message,
                    stage: Stage::S0,
                    unsent: Some(Unsent::Capped),
                    at_ms: None,
                }
            })
        })
        .collect();
    let seen = seen.lock();
    let outcome = Outcome {
        roles,
        schedule: driver.schedule.clone(),
        tracked,
        sent: driver.sent.clone(),
        delivered: delivered.lock().clone(),
        checked: seen.checked.clone(),
        votes: seen.votes.clone(),
        waits: driver.waits.clone(),
        views: driver.views.clone(),
        cap,
        blocked,
        outbound,
        reported,
        elapsed_ms,
    };
    drop(seen);
    drop(validator);
    drop(reporter);
    outcome
}

/// Reads `n0`'s outbound counters from the metrics text. The families come in no
/// fixed order, so every line is matched on its own.
fn outbound_counters(metrics: &str) -> Outbound {
    let count = |message: &str| {
        let needle = format!("message=\"{message}\"");
        metrics
            .lines()
            .filter(|line| {
                !line.starts_with('#')
                    && line.contains("outbound_messages")
                    && line.to_lowercase().contains(&needle)
            })
            .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
            .sum::<f64>() as u64
    };
    Outbound {
        notarize: count("notarize"),
        nullify: count("nullify"),
        finalize: count("finalize"),
        notarization: count("notarization"),
        nullification: count("nullification"),
        finalization: count("finalization"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng as _, rngs::StdRng};

    fn script(actions: &[(Kind, u64, u8)]) -> Script {
        Script::new(
            actions
                .iter()
                .map(|(kind, view, phase)| Action::new(*kind, *view, *phase))
                .collect(),
        )
    }

    fn accepted(actions: &[(Kind, u64, u8)]) -> Schedule {
        accept(expand(&script(actions)))
    }

    /// The messages of `schedule` that vote in `view`, as (origin, vote, place).
    fn of_view(schedule: &Schedule, view: u64) -> Vec<(Origin, VoteKind, Place)> {
        schedule
            .messages
            .iter()
            .filter(|message| message.view == view)
            .map(|message| (message.origin, message.vote, message.place))
            .collect()
    }

    fn every_action() -> Vec<Action> {
        let mut actions = Vec::new();
        for kind in Kind::ALL {
            for view in 1..=VIEWS {
                for phase in 0..PHASES as u8 {
                    actions.push(Action::new(kind, view, phase));
                }
            }
        }
        actions
    }

    fn baseline() -> Schedule {
        expand(&Script::default())
    }

    #[test]
    fn direct_layout_maps_one_byte_to_one_action() {
        assert_eq!(Action::from_byte(0), Action::new(Kind::None, 1, 0));
        assert_eq!(Action::from_byte(7), Action::new(Kind::Split, 1, 0));
        assert_eq!(Action::from_byte(13 + 2), Action::new(Kind::Nullify, 2, 0));
        assert_eq!(
            Action::from_byte(39 + 26 + 12),
            Action::new(Kind::HonestFinalizationFirst, 3, 1)
        );
        for byte in 0..=255u8 {
            let action = Action::from_byte(byte);
            assert_eq!(action.kind, Kind::ALL[byte as usize % 13]);
            assert_eq!(action.view, 1 + (byte as u64 / 13) % 3);
            assert_eq!(action.phase, (byte / 39) % 4);
        }
        let long = vec![1u8; MAX_ACTIONS + 5];
        let decoded = Script::decode(&long, Layout::Direct, Encoding::Shipped);
        assert_eq!(decoded.actions.len(), MAX_ACTIONS);
    }

    #[test]
    fn empty_and_zero_inputs_are_the_baseline_in_both_layouts() {
        for layout in [Layout::Direct, Layout::Stream] {
            for len in 0..=MAX_ACTIONS + 4 {
                let decoded = Script::decode(&vec![0u8; len], layout, Encoding::Shipped);
                assert!(
                    decoded
                        .actions
                        .iter()
                        .all(|action| action.kind == Kind::None),
                    "{layout:?} {len}"
                );
                assert_eq!(accept(expand(&decoded)), baseline());
            }
        }
        // The neutral default keeps all-zero inputs on the baseline schedule.
        let zeros = Script::decode(&[0; 5], Layout::Direct, Encoding::NeutralDefault);
        assert!(
            zeros
                .actions
                .iter()
                .all(|action| *action == Action::new(Kind::Duplicate, 1, 0))
        );
        assert_eq!(accept(expand(&zeros)), baseline());
        // The shuffle is a permutation that does not keep zero.
        let mut seen = [false; 256];
        for byte in 0..=255u8 {
            seen[Encoding::ShuffledBytes.byte(byte) as usize] = true;
        }
        assert!(seen.iter().all(|hit| *hit));
        assert_eq!(
            Script::decode(&[0], Layout::Direct, Encoding::ShuffledBytes).actions,
            vec![Action::new(Kind::Nullify, 1, 1)]
        );
    }

    #[test]
    fn stream_layout_counts_with_its_first_byte() {
        assert!(
            Script::decode(&[], Layout::Stream, Encoding::Shipped)
                .actions
                .is_empty()
        );
        for first in 0..=255u8 {
            let decoded = Script::decode(&[first, 9, 200, 31], Layout::Stream, Encoding::Shipped);
            assert_eq!(decoded.actions.len(), first as usize % (MAX_ACTIONS + 1));
            assert_eq!(
                decoded,
                Script::decode(&[first, 9, 200, 31], Layout::Stream, Encoding::Shipped)
            );
        }
    }

    #[test]
    fn baseline_schedule_is_six_votes_and_is_unchanged() {
        let raw = baseline();
        assert_eq!(raw.check(), Ok(()));
        assert_eq!(raw.messages.len(), 6);
        assert_eq!(
            of_view(&raw, 1),
            vec![
                (Origin::N, VoteKind::Notarize, Place::at(1, Point::Prop)),
                (Origin::F, VoteKind::Finalize, Place::at(1, Point::Final)),
            ]
        );
        for view in [2, 3] {
            assert_eq!(
                of_view(&raw, view),
                vec![
                    (Origin::N, VoteKind::Notarize, Place::at(view, Point::Vote)),
                    (Origin::F, VoteKind::Finalize, Place::at(view, Point::Final)),
                ]
            );
        }
        assert_eq!(accept(raw.clone()), raw);
    }

    #[test]
    fn the_eight_cases_of_the_specification() {
        use Kind::*;
        let (n, u, f) = (
            (Origin::N, VoteKind::Notarize),
            (Origin::U, VoteKind::Nullify),
            (Origin::F, VoteKind::Finalize),
        );
        let at = |slot: (Origin, VoteKind), place| (slot.0, slot.1, place);
        let p = |point| Place::at(2, point);

        let first = vec![at(u, p(Point::P1)), at(n, p(Point::Vote))];
        assert_eq!(
            of_view(&accepted(&[(Nullify, 2, 1), (EarlyFinalize, 2, 2)]), 2),
            first
        );
        assert_eq!(
            of_view(&accepted(&[(EarlyFinalize, 2, 2), (Nullify, 2, 1)]), 2),
            first
        );

        assert_eq!(
            of_view(&accepted(&[(Withhold, 2, 0), (EarlyFinalize, 2, 1)]), 2),
            vec![]
        );

        let delayed = vec![
            at(n, Place::at(3, Point::P0)),
            at(f, Place::at(3, Point::P0)),
        ];
        assert_eq!(
            of_view(&accepted(&[(Reorder, 2, 0), (Delay, 2, 0)]), 2),
            delayed
        );
        assert_eq!(
            of_view(&accepted(&[(Delay, 2, 0), (Reorder, 2, 0)]), 2),
            delayed
        );

        assert_eq!(
            of_view(&accepted(&[(Nullify, 2, 1), (Duplicate, 2, 1)]), 2),
            vec![
                at(u, p(Point::P1)),
                (Origin::Copy, VoteKind::Nullify, p(Point::P1)),
                at(n, p(Point::Vote)),
            ]
        );

        assert_eq!(
            of_view(&accepted(&[(EarlyFinalize, 2, 0)]), 2),
            vec![at(f, p(Point::Known)), at(n, p(Point::Vote))]
        );

        let last = accepted(&[(Withhold, 2, 0), (NullifyFinalize, 2, 2)]);
        assert_eq!(
            of_view(&last, 2),
            vec![at(u, p(Point::P2)), at(f, Place::After)]
        );
        assert_eq!(last.messages.last().map(|message| message.view), Some(2));
        assert_eq!(last.dropped, 0);
    }

    #[test]
    fn a_terminal_message_first_breaks_the_rules_until_repaired() {
        let raw = expand(&script(&[(Kind::ConflictingNotarize, 1, 1)]));
        assert!(matches!(raw.check(), Err(Violation::TerminalEarly(_))));
        let repaired = accept(raw);
        assert_eq!(repaired.check(), Ok(()));
        let last = repaired.messages.last().expect("a message");
        assert_eq!((last.origin, last.place), (Origin::Extra, Place::After));
        assert_eq!(repaired.messages.len(), 7);
    }

    #[test]
    fn a_vote_for_an_unknown_proposal_is_moved_or_dropped() {
        // A finalize for B with nothing that shows B is dropped.
        let dropped = accepted(&[(Kind::ConflictingFinalize, 1, 1)]);
        assert_eq!((dropped.messages.len(), dropped.dropped), (6, 1));
        // With K7 it waits for the honest notarization of B.
        let moved = accepted(&[(Kind::Split, 1, 0), (Kind::ConflictingFinalize, 1, 1)]);
        let extra = moved
            .messages
            .iter()
            .find(|m| m.origin == Origin::Extra)
            .expect("kept");
        assert_eq!(extra.place, Place::at(1, Point::Cert));
        // The finalize for A now follows a finalize for B: it is the terminal message.
        let last = moved.messages.last().expect("a message");
        assert_eq!(
            (last.origin, last.view, last.place),
            (Origin::F, 1, Place::After)
        );
        // Alone before the finalize of A, it stands directly after the notarization.
        let moved = accepted(&[
            (Kind::Split, 1, 0),
            (Kind::Withhold, 1, 0),
            (Kind::ConflictingFinalize, 1, 1),
        ]);
        let extra = moved
            .messages
            .iter()
            .find(|m| m.origin == Origin::Extra)
            .expect("kept");
        assert_eq!(extra.place, Place::at(1, Point::Cert));
        // With K12 the finalization of the group makes B known earlier.
        let moved = accepted(&[
            (Kind::Split, 1, 0),
            (Kind::Withhold, 1, 0),
            (Kind::HonestFinalizationFirst, 1, 0),
            (Kind::ConflictingFinalize, 1, 1),
        ]);
        let extra = moved
            .messages
            .iter()
            .find(|m| m.origin == Origin::Extra)
            .expect("kept");
        assert_eq!(extra.place, Place::at(1, Point::Group));
    }

    #[test]
    fn expansion_is_a_function_of_the_script() {
        let actions = every_action();
        for first in &actions {
            for second in &actions {
                if first.view != second.view {
                    continue;
                }
                let script = Script::new(vec![*first, *second]);
                assert_eq!(expand(&script), expand(&script));
            }
        }
    }

    fn check_acceptance(script: &Script) {
        let raw = expand(script);
        let repaired = accept(raw.clone());
        assert_eq!(repaired.check(), Ok(()), "{script:?}");
        if raw.check().is_ok() {
            assert_eq!(repaired, raw, "{script:?}");
        } else {
            assert_ne!(repaired, raw, "{script:?}");
        }
        assert_eq!(
            repaired.messages.len() + repaired.dropped,
            raw.messages.len()
        );
        assert!(repaired.messages.len() <= MAX_Z_MESSAGES);
        assert_eq!(repaired.views, raw.views);
    }

    #[test]
    fn every_script_of_one_and_two_actions_is_accepted() {
        let actions = every_action();
        for first in &actions {
            check_acceptance(&Script::new(vec![*first]));
            for second in &actions {
                check_acceptance(&Script::new(vec![*first, *second]));
            }
        }
    }

    #[test]
    fn random_scripts_are_accepted() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..100_000 {
            let len = rng.random_range(0..=MAX_ACTIONS);
            let bytes: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            check_acceptance(&Script::decode(&bytes, Layout::Direct, Encoding::Shipped));
        }
    }

    #[test]
    fn baseline_notarizes_and_finalizes_every_view() {
        let outcome = run_with(&Script::default(), Options::default());
        assert_eq!(outcome.cap, None);
        assert_eq!(outcome.outbound.notarize, 3);
        assert_eq!(outcome.outbound.finalize, 3);
        assert!(
            outcome
                .reported
                .nullifications
                .iter()
                .all(|view| *view > VIEWS)
        );
        let finalized: Vec<u64> = outcome
            .reported
            .finalizations
            .iter()
            .map(|(view, _)| *view)
            .collect();
        assert_eq!(finalized, vec![1, 2, 3]);
        assert_eq!(outcome.count(Stage::S6), 6);
        assert!(!outcome.blocked);
        assert!(outcome.checked.iter().all(|checked| checked.valid));
    }

    fn runs_equal(actions: &[(Kind, u64, u8)]) -> Outcome {
        let script = script(actions);
        let first = run_with(&script, Options::default());
        let second = run_with(&script, Options::default());
        assert_eq!(first, second);
        first
    }

    const SPLIT_FINALIZATION_FIRST: [(Kind, u64, u8); 2] =
        [(Kind::Split, 1, 0), (Kind::HonestFinalizationFirst, 1, 0)];

    #[test]
    fn one_script_gives_one_run() {
        runs_equal(&[]);
        runs_equal(&SPLIT_FINALIZATION_FIRST);
        runs_equal(&[
            (Kind::Nullify, 2, 1),
            (Kind::Duplicate, 2, 1),
            (Kind::NullifyFinalize, 3, 2),
        ]);
    }

    #[test]
    fn a_split_ends_in_the_accepted_block_and_z_is_silent_after_it() {
        let outcome = run_with(&script(&[(Kind::Split, 1, 0)]), Options::default());
        assert!(outcome.blocked);
        assert_eq!(outcome.cap, None);
        // N of view 1 is recorded; everything after the honest notarization of B
        // is not sent.
        assert_eq!(outcome.tracked[0].stage, Stage::S6);
        for entry in &outcome.tracked[1..] {
            assert_eq!(
                (entry.stage, entry.unsent),
                (Stage::S0, Some(Unsent::Blocked))
            );
        }
        let z = outcome.roles.z;
        let sent_by_z = outcome.sent.iter().filter(|event| event.from == z).count();
        assert_eq!(sent_by_z, 1);
        assert!(outcome.checked.iter().all(|checked| checked.valid));
    }

    #[test]
    fn a_duplicate_and_a_conflict_get_their_stages() {
        let outcome = run_with(
            &script(&[(Kind::Duplicate, 2, 2), (Kind::ConflictingNotarize, 1, 1)]),
            Options::default(),
        );
        let stage = |origin| {
            outcome
                .tracked
                .iter()
                .find(|entry| entry.message.origin == origin)
                .map(|entry| entry.stage)
        };
        assert_eq!(stage(Origin::Copy), Some(Stage::S5Duplicate));
        assert_eq!(stage(Origin::Extra), Some(Stage::S5Conflict));
        assert_eq!(
            outcome.tracked.last().map(|entry| entry.message.origin),
            Some(Origin::Extra)
        );
        assert_eq!(outcome.count(Stage::S6), 6);
        assert!(outcome.blocked);
    }

    #[test]
    fn finalization_first_delivers_the_group_in_order() {
        for actions in [
            &SPLIT_FINALIZATION_FIRST[..],
            &SPLIT_FINALIZATION_FIRST[1..],
        ] {
            let outcome = run_with(&script(actions), Options::default());
            assert_eq!(
                outcome.views[0].finalization_first,
                FinalizationFirst::Delivered
            );
            let (h1, h2) = (outcome.roles.h1, outcome.roles.h2);
            let view_1 = |events: &[Event]| -> Vec<(usize, WireKind)> {
                events
                    .iter()
                    .filter(|event| event.wire.view == 1 && event.from != outcome.roles.z)
                    .map(|event| (event.from, event.wire.kind))
                    .take(4)
                    .collect()
            };
            let order = [
                (h1, WireKind::Finalization),
                (h1, WireKind::Notarize),
                (h2, WireKind::Notarize),
                (h1, WireKind::Notarization),
            ];
            assert_eq!(view_1(&outcome.sent), order, "{actions:?}");
            // n0 takes the group before the notarization. The order in which it
            // takes the members of the group is not fixed (R22).
            let mut taken = view_1(&outcome.delivered);
            taken[..3].sort_unstable();
            let mut group = order;
            group[..3].sort_unstable();
            assert_eq!(taken, group, "{actions:?}");
            let group: Vec<u64> = outcome
                .sent
                .iter()
                .filter(|e| e.wire.view == 1 && e.from != outcome.roles.z)
                .take(3)
                .map(|e| e.at_ms)
                .collect();
            assert!(group.windows(2).all(|pair| pair[0] == pair[1]), "{group:?}");
            // No second notarization and no second finalization from the driver.
            for kind in [WireKind::Notarization, WireKind::Finalization] {
                let sent = outcome
                    .sent
                    .iter()
                    .filter(|e| e.wire.view == 1 && e.wire.kind == kind)
                    .count();
                assert_eq!(sent, 1);
            }
        }
        // Where no finalization can be built the run equals the run without K12.
        let without = run_with(&script(&[(Kind::Withhold, 1, 0)]), Options::default());
        let with = run_with(
            &script(&[
                (Kind::Withhold, 1, 0),
                (Kind::HonestFinalizationFirst, 1, 0),
            ]),
            Options::default(),
        );
        assert_eq!(
            with.views[0].finalization_first,
            FinalizationFirst::NoEffect
        );
        assert_eq!(with.delivered, without.delivered);
        assert_eq!(with.reported, without.reported);
    }

    #[test]
    fn the_group_is_delivered_at_one_instant_for_every_runtime_seed() {
        // n0 takes the three messages of the group at one instant on every seed.
        // The order in which it takes them, and the payload that n0 proposes in
        // view 3, depend on the seed: they are not compared.
        let script = script(&SPLIT_FINALIZATION_FIRST);
        let key = |outcome: &Outcome| {
            let mut delivered: Vec<(usize, WireKind, u64)> = outcome
                .delivered
                .iter()
                .map(|event| (event.from, event.wire.kind, event.wire.view))
                .collect();
            let group = delivered[1..4].to_vec();
            delivered[1..4].sort_unstable();
            let finalized: Vec<u64> = outcome
                .reported
                .finalizations
                .iter()
                .map(|(view, _)| *view)
                .collect();
            (
                delivered,
                group.len(),
                outcome.outbound,
                finalized,
                outcome.blocked,
                outcome.cap,
            )
        };
        let first = run_with(&script, Options::default());
        for seed in 2..=40 {
            let other = run_with(
                &script,
                Options {
                    runtime_seed: seed,
                    ..Options::default()
                },
            );
            assert_eq!(key(&other), key(&first), "seed {seed}");
            let at: Vec<u64> = other.delivered[1..4]
                .iter()
                .map(|event| event.at_ms)
                .collect();
            assert!(
                at.iter().all(|at_ms| *at_ms == at[0]),
                "seed {seed}: {at:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "outbound certificate invalid:")]
    fn the_outbound_plant_fails_the_outbound_check() {
        run_with(
            &Script::default(),
            Options {
                plant: Plant::RewriteFirstFinalization,
                ..Options::default()
            },
        );
    }

    #[test]
    #[should_panic(expected = "reported invalid certificates:")]
    fn the_reporter_plant_fails_the_reporter_check() {
        run_with(
            &Script::default(),
            Options {
                plant: Plant::ReportForgedFinalization,
                ..Options::default()
            },
        );
    }

    #[test]
    fn each_plant_fails_only_its_own_check() {
        let none = Checks {
            outbound: false,
            reported: false,
        };
        let outbound = run_with(
            &Script::default(),
            Options {
                plant: Plant::RewriteFirstFinalization,
                checks: none,
                ..Options::default()
            },
        );
        assert_eq!(
            outbound
                .checked
                .iter()
                .filter(|checked| !checked.valid)
                .count(),
            3
        );
        assert_eq!(outbound.reported.invalid_certificates, 0);
        let reported = run_with(
            &Script::default(),
            Options {
                plant: Plant::ReportForgedFinalization,
                checks: none,
                ..Options::default()
            },
        );
        assert!(reported.checked.iter().all(|checked| checked.valid));
        assert_eq!(reported.reported.invalid_certificates, 1);
    }

    #[test]
    fn the_view_plant_leaves_one_recorded_vote() {
        let outcome = run_with(
            &Script::default(),
            Options {
                plant: Plant::View,
                ..Options::default()
            },
        );
        assert_eq!(outcome.count(Stage::S6), 1);
        assert_eq!(outcome.count(Stage::S3), 5);
        assert_eq!(outcome.tracked[0].stage, Stage::S6);
        assert_eq!(
            (outcome.outbound.notarize, outcome.outbound.finalize),
            (3, 3)
        );
        assert!(!outcome.blocked);
    }

    #[test]
    fn a_silent_leader_loses_its_view() {
        let outcome = run_with(
            &Script::default(),
            Options {
                silent: Some(Honest::H2),
                ..Options::default()
            },
        );
        assert!(outcome.outbound.notarize < 3);
        assert!(
            outcome
                .sent
                .iter()
                .all(|event| event.from != outcome.roles.h2)
        );
    }

    #[test]
    #[should_panic(expected = "scripted peers harness defect:")]
    fn a_run_past_its_time_bound_is_a_harness_defect() {
        run_with(
            &Script::default(),
            Options {
                max_run_time: Duration::from_millis(500),
                ..Options::default()
            },
        );
    }

    #[test]
    fn roles_and_bounds_of_the_baseline() {
        let outcome = run_with(&Script::default(), Options::default());
        let Roles { n0, z, h1, h2 } = outcome.roles;
        let mut all = [n0, z, h1, h2];
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3]);
        // Every message is signed by the signer that sent it, never by n0.
        for event in outcome.sent.iter().chain(&outcome.delivered) {
            assert_ne!(event.from, n0);
            if let Some(signer) = event.wire.signer {
                assert_eq!(signer, event.from);
            }
        }
        // A constant link delay: every message is taken by n0 within a few
        // executor ticks of LINK_DELAY after its send.
        assert_eq!(outcome.sent.len(), outcome.delivered.len());
        for (sent, delivered) in outcome.sent.iter().zip(&outcome.delivered) {
            assert_eq!(sent.wire, delivered.wire);
            let delay = delivered.at_ms - sent.at_ms;
            assert!((10..=16).contains(&delay), "{delay}");
        }
        assert!(Duration::from_millis(outcome.elapsed_ms) <= MAX_RUN_TIME);
        assert_eq!(
            outcome.waits.last().map(|wait| wait.wait),
            Some(Wait::Settle)
        );
    }

    #[test]
    fn a_late_proposal_with_no_honest_vote_caps_the_run() {
        // n0 takes proposal B from Z and waits for its certification timeout,
        // while H1 and H2 were shown contents they reject: no certificate can be
        // built when the driver looks (E1).
        let outcome = run_with(
            &script(&[(Kind::BadContents, 1, 0), (Kind::ConflictingNotarize, 1, 0)]),
            Options::default(),
        );
        assert_eq!(outcome.cap, Some(Cap::NoCertificate { view: 1 }));
        assert_eq!(outcome.views.len(), 1);
        assert_eq!(outcome.tracked[0].stage, Stage::S6);
        for entry in &outcome.tracked[1..] {
            assert_eq!(
                (entry.stage, entry.unsent),
                (Stage::S0, Some(Unsent::Capped))
            );
        }
        // The settle wait and the reporter check still ran.
        assert_eq!(
            outcome.waits.last().map(|wait| wait.wait),
            Some(Wait::Settle)
        );
        assert_eq!(outcome.reported.invalid_certificates, 0);
        let last_send = outcome.sent.last().expect("a send").at_ms;
        let settle = outcome.waits.last().expect("a wait");
        assert!(last_send <= settle.from_ms);
        assert_eq!(
            settle.to_ms - settle.from_ms,
            SETTLE_WAIT.as_millis() as u64
        );
    }

    #[test]
    fn a_copy_that_outlives_its_slot_still_exists_for_the_honest_certificates() {
        // K6 copies the notarize of Z for view 2; K1 then removes the slots. The
        // copy is a vote of the plan: with it H1 and H2 hold a notarization.
        let actions = [(Kind::Duplicate, 2, 2), (Kind::Withhold, 2, 0)];
        let schedule = accepted(&actions);
        assert!(schedule.views[1].n && !schedule.views[1].f);
        assert_eq!(
            of_view(&schedule, 2),
            vec![(Origin::Copy, VoteKind::Notarize, Place::at(2, Point::P2))]
        );
        let outcome = run_with(&script(&actions), Options::default());
        assert_eq!(outcome.cap, None);
        assert!(outcome.views[1].notarized);
    }

    #[test]
    fn finalization_first_has_no_effect_when_n0_does_not_notarize() {
        let actions = [(Kind::BadContents, 1, 0), (Kind::Split, 1, 0)];
        let without = run_with(&script(&actions), Options::default());
        let mut marked = actions.to_vec();
        marked.push((Kind::HonestFinalizationFirst, 1, 0));
        let with = run_with(&script(&marked), Options::default());
        assert_eq!(
            with.views[0].finalization_first,
            FinalizationFirst::NoEffect
        );
        let wait = with
            .waits
            .iter()
            .find(|wait| wait.wait == Wait::Notarize)
            .expect("the wait");
        assert!(wait.expired);
        assert_eq!(wait.to_ms - wait.from_ms, NOTARIZE_WAIT.as_millis() as u64);
        let wires = |outcome: &Outcome| -> Vec<(usize, Wire)> {
            outcome
                .delivered
                .iter()
                .map(|event| (event.from, event.wire))
                .collect()
        };
        // The same messages reach n0; the two held votes arrive together.
        let (mut a, mut b) = (wires(&with), wires(&without));
        a.sort_by_key(|(from, wire)| (wire.view, wire.kind, *from));
        b.sort_by_key(|(from, wire)| (wire.view, wire.kind, *from));
        assert_eq!(a[..6], b[..6]);
    }

    #[test]
    fn without_the_acceptance_function_the_raw_schedule_runs() {
        let script = script(&[(Kind::ConflictingNotarize, 1, 1)]);
        let raw = run_with(
            &script,
            Options {
                acceptance: false,
                ..Options::default()
            },
        );
        assert_eq!(raw.schedule, expand(&script));
        // The conflict goes out second, n0 blocks Z, and the rest is lost.
        assert_eq!(raw.tracked[1].stage, Stage::S5Conflict);
        assert_eq!(raw.count(Stage::S0), 5);
        let repaired = run_with(&script, Options::default());
        assert_eq!(repaired.count(Stage::S6), 6);
        assert_eq!(repaired.count(Stage::S5Conflict), 1);
    }

    /// Diagnostic: where random scripts stop. Run with `--ignored --nocapture`.
    #[test]
    #[ignore = "diagnostic survey"]
    fn survey_of_random_scripts() {
        let mut rng = StdRng::seed_from_u64(11);
        let mut table = StageTable::default();
        let mut caps: BTreeMap<String, (u64, Vec<u8>)> = BTreeMap::new();
        for _ in 0..2_000 {
            let len = rng.random_range(1..=8);
            let bytes: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let script = Script::decode(&bytes, Layout::Direct, Encoding::Shipped);
            let outcome = run_with(&script, Options::default());
            table.add(&outcome);
            if let Some(cap) = outcome.cap {
                let key = format!("{cap:?}");
                let entry = caps.entry(key).or_insert((0, bytes.clone()));
                entry.0 += 1;
                if bytes.len() < entry.1.len() {
                    entry.1 = bytes;
                }
            }
        }
        println!("{table}");
        for (cap, (count, bytes)) in caps {
            let script = Script::decode(&bytes, Layout::Direct, Encoding::Shipped);
            println!("{cap}\t{count}\t{bytes:?}\t{:?}", script.actions);
        }
    }

    /// Diagnostic: the caps that scripts of one and two actions reach, with the
    /// first script of each. Run with `--ignored --nocapture`.
    #[test]
    #[ignore = "diagnostic survey"]
    fn survey_of_short_scripts() {
        let actions = every_action();
        let mut scripts: Vec<Script> = actions.iter().map(|a| Script::new(vec![*a])).collect();
        for first in &actions {
            for second in &actions {
                scripts.push(Script::new(vec![*first, *second]));
            }
        }
        let mut table = StageTable::default();
        let mut caps: BTreeMap<String, (u64, Script)> = BTreeMap::new();
        for script in scripts {
            let outcome = run_with(&script, Options::default());
            table.add(&outcome);
            if let Some(cap) = outcome.cap {
                caps.entry(format!("{cap:?}")).or_insert((0, script)).0 += 1;
            }
        }
        println!("{table}");
        for (cap, (count, script)) in caps {
            println!("{cap}\t{count}\t{:?}", script.actions);
        }
    }

    #[test]
    fn an_event_wait_ends_at_a_look_of_the_driver() {
        // Both event waits end a whole number of STEP_GAP after they start, at
        // the first look at or after the arrival of n0's vote.
        let gap = STEP_GAP.as_millis() as u64;
        let scripts: [&[(Kind, u64, u8)]; 3] = [
            &[],
            &SPLIT_FINALIZATION_FIRST,
            &[(Kind::HonestFinalizationFirst, 2, 0)],
        ];
        for actions in scripts {
            let outcome = run_with(&script(actions), Options::default());
            let waits: Vec<&Waited> = outcome
                .waits
                .iter()
                .filter(|wait| matches!(wait.wait, Wait::Proposal | Wait::Notarize))
                .collect();
            assert!(!waits.is_empty());
            for wait in waits {
                assert!(!wait.expired, "{wait:?}");
                let length = wait.to_ms - wait.from_ms;
                assert!(length >= gap && length.is_multiple_of(gap), "{wait:?}");
                let arrived = wait.arrived_ms.expect("the vote arrived");
                assert!(arrived <= wait.to_ms, "{wait:?}");
                assert!(length == gap || arrived + gap > wait.to_ms, "{wait:?}");
            }
        }
    }

    #[test]
    fn every_send_instant_is_equal_on_every_runtime_seed() {
        // R22 for scripts that reach both event waits, the timeout wait, a
        // duplicate, a conflict and the block of Z: the driver sends every
        // message at the same instant on every runtime seed. The instant at
        // which n0 takes one message is not compared: it moves by one executor
        // tick with the seed.
        let scripts: [&[(Kind, u64, u8)]; 7] = [
            &[],
            &SPLIT_FINALIZATION_FIRST,
            &[(Kind::HonestFinalizationFirst, 2, 0)],
            &[(Kind::HonestFinalizationFirst, 3, 0)],
            &[
                (Kind::Nullify, 2, 1),
                (Kind::Duplicate, 2, 1),
                (Kind::NullifyFinalize, 3, 2),
            ],
            &[(Kind::BadContents, 1, 0)],
            &[(Kind::Withhold, 2, 0)],
        ];
        let instants = |outcome: &Outcome| {
            let sent: Vec<(u64, usize, WireKind, u64)> = outcome
                .sent
                .iter()
                .map(|event| (event.at_ms, event.from, event.wire.kind, event.wire.view))
                .collect();
            (sent, outcome.outbound, outcome.blocked, outcome.cap)
        };
        for actions in scripts {
            let script = script(actions);
            let first = instants(&run_with(&script, Options::default()));
            for seed in (0..24).filter(|seed| *seed != RUNTIME_SEED) {
                let other = run_with(
                    &script,
                    Options {
                        runtime_seed: seed,
                        ..Options::default()
                    },
                );
                assert_eq!(instants(&other), first, "{actions:?}, seed {seed}");
            }
        }
    }
}

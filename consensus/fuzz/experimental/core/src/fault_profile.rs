//! Compound fault profiles for the composable input format: two or three fault families in one
//! run, admitted by the run's fault budget ([`crate::fault_budget`]). [`FaultProfileExt`] draws
//! a run's [`FaultProfilePlan`] (`specs/composable-fuzz-input-format.md`, Section 3.17) from two
//! bytes: a profile from a fixed table and a salt for the plans of its families.
//!
//! Each family ([`FaultFamily`]) states its oracle contract ([`OracleContract`]): the faults it
//! records in the budget, whether the runner lifts it before GST, the runners that apply it and
//! whether it ends a quiet run. A profile ([`Profile`]) is one row of a fixed table of two or
//! three families, never an arbitrary set. Every profile but [`Profile::PersistentGrayAndClog`]
//! lifts each of its families before GST, so a run under it keeps its liveness check when its
//! other extensions do; that one keeps its gray failure past GST, so a run under it checks
//! safety only.
//!
//! A runner applies the profile that its table maps the drawn one to
//! ([`FaultProfilePlan::on`]): the rollback and torn crash profiles run on Chaos only, and the
//! Standard and seven-node runners take, in their place, a profile of the families they apply.
//!
//! A runner draws each family's plan from a stream of its own ([`FaultProfilePlan::stream`]):
//! the runtime tape with the salt mixed into every byte, XOR the family's tag ([`FP_CLOG_TAG`],
//! [`FP_SLOW_TAG`], [`FP_GRAY_TAG`], [`FP_ROLLBACK_TAG`], [`FP_CUT_TAG`]), then the salt XOR the
//! tag. [`admit`] draws the
//! plans, asks the run's budget for each family's faults ([`prepare_budget`] makes one) and
//! keeps the families the budget grants and no outer wrapper of the run already applies; [`run`]
//! arms their plans on the thread, where the network builders and the runner find them
//! ([`armed`]).

use crate::{
    bounds, clog,
    clog::ClogPlan,
    fault_budget::{self, Decision, Fault, FaultBudget, Lifetime, Phase},
    framing::{ConfigExtension, Draft},
    gray_failure::{self, GrayFailurePlan},
    rollback::{self, RollbackPlan},
    slow::{self, SlowPlan},
    utils::{MAX_PARTITION_NODES, SetPartition},
};
use commonware_utils::FuzzRng;
use std::{cell::RefCell, fmt, time::Duration};

/// The fallback tag of [`FaultProfileExt`].
pub const FAULT_PROFILE_TAG: u8 = 0x23;

/// Mixed into every tape byte of the stream of a profile's clog plan
/// ([`ClogPlan::draw_some`]).
pub const FP_CLOG_TAG: u8 = 0x51;

/// Mixed into every tape byte of the stream of a profile's slow plan
/// ([`SlowPlan::draw_for`]).
pub const FP_SLOW_TAG: u8 = 0x52;

/// Mixed into every tape byte of the stream of a profile's gray-failure plan
/// ([`GrayFailurePlan::draw_for`]).
pub const FP_GRAY_TAG: u8 = 0x53;

/// Mixed into every tape byte of the stream of a profile's rollback plan
/// ([`RollbackPlan::draw_for`]).
pub const FP_ROLLBACK_TAG: u8 = 0x54;

/// Mixed into every tape byte of the stream of a profile's cut
/// ([`SetPartition::sample_nontrivial`]).
pub const FP_CUT_TAG: u8 = 0x55;

/// A runner that applies fault profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileRunner {
    /// The Standard runner and the targets that wrap it (clog, slow, compound).
    Standard,
    /// The seven-node audited runner.
    N7Audit,
    /// The Chaos episode, in one runtime or on hosts.
    Chaos,
}

/// Every runner.
const ALL_RUNNERS: &[ProfileRunner] = &[
    ProfileRunner::Standard,
    ProfileRunner::N7Audit,
    ProfileRunner::Chaos,
];

/// What a fault family promises the oracles of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleContract {
    /// The faults the family records in the run's budget.
    pub faults: &'static [Fault],
    /// Whether the runner lifts the family before GST, so the run keeps its
    /// liveness check.
    pub heals_before_gst: bool,
    /// The runners that apply the family.
    pub runners: &'static [ProfileRunner],
    /// Whether a run with the family is no longer checked as a quiet run.
    pub breaks_quiet: bool,
}

impl OracleContract {
    /// Whether `runner` applies the family.
    pub fn runs_on(&self, runner: ProfileRunner) -> bool {
        self.runners.contains(&runner)
    }
}

/// A fault family that a profile composes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FaultFamily {
    /// Clogs ([`crate::clog`]), lifted by [`clog::release_all`].
    Clog,
    /// Slow links ([`crate::slow`]), lifted by [`slow::gst_to_heal`].
    Slow,
    /// A gray failure of one honest validator ([`crate::gray_failure`]), lifted by
    /// [`gray_failure::GrayController::heal`].
    GrayFailure,
    /// A cut of the network into blocks ([`SetPartition`]), lifted by the
    /// baseline topology.
    Cut,
    /// The torn crashes of the Chaos episode, each restarted before its last heal.
    TornCrash,
    /// One rollback ([`crate::rollback`]), lifted by its rejoin.
    Rollback,
}

impl FaultFamily {
    /// Every family.
    pub const ALL: [Self; 6] = [
        Self::Clog,
        Self::Slow,
        Self::GrayFailure,
        Self::Cut,
        Self::TornCrash,
        Self::Rollback,
    ];

    /// The family's oracle contract.
    pub const fn contract(self) -> OracleContract {
        match self {
            Self::Clog => OracleContract {
                faults: &[Fault::Clogged],
                heals_before_gst: true,
                runners: ALL_RUNNERS,
                breaks_quiet: true,
            },
            Self::Slow => OracleContract {
                faults: &[Fault::Slowed],
                heals_before_gst: true,
                runners: ALL_RUNNERS,
                breaks_quiet: true,
            },
            Self::GrayFailure => OracleContract {
                faults: &[Fault::Gray],
                heals_before_gst: true,
                runners: ALL_RUNNERS,
                breaks_quiet: true,
            },
            Self::Cut => OracleContract {
                faults: &[Fault::Partitioned],
                heals_before_gst: true,
                runners: ALL_RUNNERS,
                breaks_quiet: true,
            },
            Self::TornCrash => OracleContract {
                faults: &[Fault::Crashed],
                heals_before_gst: true,
                runners: &[ProfileRunner::Chaos],
                breaks_quiet: true,
            },
            Self::Rollback => OracleContract {
                faults: &[Fault::Partitioned, Fault::Crashed],
                heals_before_gst: true,
                runners: &[ProfileRunner::Chaos],
                breaks_quiet: true,
            },
        }
    }

    /// The family's name in a profile's name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clog => "clog",
            Self::Slow => "slow",
            Self::GrayFailure => "gray",
            Self::Cut => "cut",
            Self::TornCrash => "torn_crash",
            Self::Rollback => "rollback",
        }
    }
}

/// A row of the profile table: the families a run composes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    /// No family: the run is the one it would be without the extension.
    #[default]
    None,
    /// A gray failure and clogs.
    GrayAndClog,
    /// A gray failure and slow links.
    GrayAndSlow,
    /// Clogs and slow links.
    ClogAndSlow,
    /// A gray failure, clogs and slow links.
    GrayClogSlow,
    /// A gray failure and a cut.
    GrayAndCut,
    /// The Chaos episode's torn crashes and a gray failure.
    TornCrashAndGray,
    /// The Chaos episode's torn crashes, a gray failure and clogs.
    TornCrashGrayClog,
    /// A rollback and slow links.
    RollbackAndSlow,
    /// A rollback and clogs.
    RollbackAndClog,
    /// A rollback and a gray failure.
    RollbackAndGray,
    /// A gray failure that lasts past GST and clogs that do not.
    PersistentGrayAndClog,
}

impl Profile {
    /// Every profile, in the order of its id ([`Self::id`]).
    pub const ALL: [Self; 12] = [
        Self::None,
        Self::GrayAndClog,
        Self::GrayAndSlow,
        Self::ClogAndSlow,
        Self::GrayClogSlow,
        Self::GrayAndCut,
        Self::TornCrashAndGray,
        Self::TornCrashGrayClog,
        Self::RollbackAndSlow,
        Self::RollbackAndClog,
        Self::RollbackAndGray,
        Self::PersistentGrayAndClog,
    ];

    /// The profile's id: its index in [`Self::ALL`].
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The families the profile composes, in the order of its name.
    pub const fn families(self) -> &'static [FaultFamily] {
        use FaultFamily::{Clog, Cut, GrayFailure, Rollback, Slow, TornCrash};
        match self {
            Self::None => &[],
            Self::GrayAndClog | Self::PersistentGrayAndClog => &[GrayFailure, Clog],
            Self::GrayAndSlow => &[GrayFailure, Slow],
            Self::ClogAndSlow => &[Clog, Slow],
            Self::GrayClogSlow => &[GrayFailure, Clog, Slow],
            Self::GrayAndCut => &[GrayFailure, Cut],
            Self::TornCrashAndGray => &[TornCrash, GrayFailure],
            Self::TornCrashGrayClog => &[TornCrash, GrayFailure, Clog],
            Self::RollbackAndSlow => &[Rollback, Slow],
            Self::RollbackAndClog => &[Rollback, Clog],
            Self::RollbackAndGray => &[Rollback, GrayFailure],
        }
    }

    /// Whether the profile's gray failure lasts past GST.
    pub const fn persistent(self) -> bool {
        matches!(self, Self::PersistentGrayAndClog)
    }

    /// Whether the runner lifts every family of the profile before GST: each
    /// family's contract says so and the profile is not persistent.
    pub fn heals_before_gst(self) -> bool {
        !self.persistent()
            && self
                .families()
                .iter()
                .all(|family| family.contract().heals_before_gst)
    }

    /// The runners whose table has the profile itself.
    pub const fn native_runners(self) -> &'static [ProfileRunner] {
        use ProfileRunner::Chaos;
        match self {
            Self::None
            | Self::GrayAndClog
            | Self::GrayAndSlow
            | Self::ClogAndSlow
            | Self::GrayClogSlow
            | Self::GrayAndCut
            | Self::PersistentGrayAndClog => ALL_RUNNERS,
            Self::TornCrashAndGray
            | Self::TornCrashGrayClog
            | Self::RollbackAndSlow
            | Self::RollbackAndClog
            | Self::RollbackAndGray => &[Chaos],
        }
    }

    /// The profile `runner` applies in place of this one: the profile itself
    /// when the runner's table has it, otherwise a profile of families the
    /// runner applies.
    pub fn on(self, runner: ProfileRunner) -> Self {
        if self.native_runners().contains(&runner) {
            return self;
        }
        match self {
            Self::TornCrashAndGray | Self::RollbackAndClog => Self::GrayAndClog,
            Self::TornCrashGrayClog => Self::GrayClogSlow,
            Self::RollbackAndSlow => Self::ClogAndSlow,
            Self::RollbackAndGray => Self::GrayAndCut,
            native => native,
        }
    }

    /// The profile's name: its families' names joined by `+`, the persistent
    /// gray failure as `persistent_gray`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "default",
            Self::GrayAndClog => "gray+clog",
            Self::GrayAndSlow => "gray+slow",
            Self::ClogAndSlow => "clog+slow",
            Self::GrayClogSlow => "gray+clog+slow",
            Self::GrayAndCut => "gray+cut",
            Self::TornCrashAndGray => "torn_crash+gray",
            Self::TornCrashGrayClog => "torn_crash+gray+clog",
            Self::RollbackAndSlow => "rollback+slow",
            Self::RollbackAndClog => "rollback+clog",
            Self::RollbackAndGray => "rollback+gray",
            Self::PersistentGrayAndClog => "persistent_gray+clog",
        }
    }
}

/// The fault profile of a run: its profile and the salt of its families'
/// streams. [`FaultProfileExt`] draws it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultProfilePlan {
    /// The profile.
    pub profile: Profile,
    /// Appended to every family's stream ([`Self::stream`]).
    pub seed_salt: u8,
}

impl FaultProfilePlan {
    /// No profile.
    pub const OFF: Self = Self {
        profile: Profile::None,
        seed_salt: 0,
    };

    /// Whether the plan composes no family.
    pub const fn is_mild(&self) -> bool {
        matches!(self.profile, Profile::None)
    }

    /// Whether the plan composes families.
    pub const fn is_active(&self) -> bool {
        !self.is_mild()
    }

    /// Whether the runner lifts every family of the plan before GST
    /// ([`Profile::heals_before_gst`]).
    pub fn heals_before_gst(&self) -> bool {
        self.profile.heals_before_gst()
    }

    /// Whether a run under the plan keeps its liveness check: every family
    /// lifts before GST.
    pub fn is_liveness_safe(&self) -> bool {
        self.heals_before_gst()
    }

    /// The plan with [`Profile::PersistentGrayAndClog`] made
    /// [`Profile::GrayAndClog`], with the same salt; every other plan
    /// unchanged.
    pub const fn liveness_safe(self) -> Self {
        match self.profile {
            Profile::PersistentGrayAndClog => Self {
                profile: Profile::GrayAndClog,
                ..self
            },
            _ => self,
        }
    }

    /// The plan `runner` applies ([`Profile::on`]), with the same salt.
    pub fn on(self, runner: ProfileRunner) -> Self {
        Self {
            profile: self.profile.on(runner),
            seed_salt: self.seed_salt,
        }
    }

    /// Whether the plan composes `family`.
    pub fn has(&self, family: FaultFamily) -> bool {
        self.profile.families().contains(&family)
    }

    /// The bytes of the stream tagged `tag`: byte `i` of `tape` plus
    /// `(i + 1)` times the salt, XOR `tag`, then the salt XOR `tag`. Every byte
    /// moves with the salt, so a draw that reads only the first bytes still
    /// depends on it; a zero salt leaves `tape` XOR `tag`; the weight makes no
    /// salt the same as XOR with a constant (a salt of 0x80 added to every byte
    /// would be), so no salt turns a family's stream into the stream of
    /// another tag; and an empty tape gives a stream of one byte of its own.
    pub fn stream(&self, tape: &[u8], tag: u8) -> Vec<u8> {
        let salt = self.seed_salt;
        tape.iter()
            .enumerate()
            .map(|(i, byte)| byte.wrapping_add(salt.wrapping_mul(i as u8).wrapping_add(salt)) ^ tag)
            .chain([salt ^ tag])
            .collect()
    }
}

impl fmt::Display for FaultProfilePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_mild() {
            return f.write_str("profile=default");
        }
        write!(
            f,
            "profile={}[salt={}]",
            self.profile.name(),
            self.seed_salt
        )
    }
}

/// The fault profile of a run (2 bytes), kept raw:
///
/// ```text
/// byte 0: mode (bits 0..=2) | profile id (bits 3..=6) | persistent (bit 7)
/// byte 1: seed salt
/// ```
///
/// A mode of 0 to 3 selects no profile. A mode of 4 to 7 selects
/// [`Profile::PersistentGrayAndClog`] when the persistent bit is set and the
/// profile id's two low bits are both set, and otherwise the profile of id
/// `1 + profile_id % 10` ([`Profile::ALL`]). The zero bytes and the empty input
/// select no profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultProfileExt {
    /// The two wire bytes.
    pub raw: [u8; 2],
}

impl FaultProfileExt {
    /// The mode: 0 to 7.
    pub const fn mode(&self) -> u8 {
        self.raw[0] & 0x07
    }

    /// The profile id: 0 to 15.
    pub const fn profile_id(&self) -> u8 {
        (self.raw[0] >> 3) & 0x0f
    }

    /// The persistent bit.
    pub const fn persistent(&self) -> bool {
        self.raw[0] >> 7 == 1
    }

    /// The seed salt.
    pub const fn seed_salt(&self) -> u8 {
        self.raw[1]
    }

    /// The profile the bytes select.
    pub const fn profile(&self) -> Profile {
        if self.mode() <= 3 {
            Profile::None
        } else if self.persistent() && self.profile_id() & 0x03 == 0x03 {
            Profile::PersistentGrayAndClog
        } else {
            Profile::ALL[(1 + self.profile_id() % 10) as usize]
        }
    }

    /// The plan the bytes select: [`FaultProfilePlan::OFF`] for no profile.
    pub const fn resolve(&self) -> FaultProfilePlan {
        match self.profile() {
            Profile::None => FaultProfilePlan::OFF,
            profile => FaultProfilePlan {
                profile,
                seed_salt: self.seed_salt(),
            },
        }
    }
}

impl ConfigExtension for FaultProfileExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = FAULT_PROFILE_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN]
                .try_into()
                .expect("two fault profile bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.fault_profile = self.resolve();
    }
}

/// A new budget for a run of `n` validators whose first `faults` are
/// Byzantine: `f` is [`bounds::max_faults`] of `n`, the barrier deadline is
/// `gst`, the run checks safety only ([`Phase::SafetyOnly`]) unless `liveness`,
/// and each Byzantine validator is asked for as persistently faulty.
///
/// # Panics
///
/// Panics if `n` is not from 1 to 21.
pub fn prepare_budget(n: usize, faults: usize, gst: Duration, liveness: bool) -> FaultBudget {
    let f = bounds::max_faults(u32::try_from(n).expect("a committee size fits in u32")) as usize;
    let mut budget = FaultBudget::new(n, f).with_barrier(gst);
    if !liveness {
        budget.enter(Phase::SafetyOnly);
    }
    for node in 0..faults.min(n) {
        // A configuration with more Byzantine validators than `f` checks
        // safety only, where every request is granted.
        let _ = budget.request(node, Fault::Byzantine, Lifetime::Persistent);
    }
    budget
}

/// The families an outer wrapper of the run already applies, which a profile
/// leaves to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outer {
    /// A clog plan is armed ([`clog::armed`]).
    pub clog: bool,
    /// A slow plan is armed ([`slow::armed`]).
    pub slow: bool,
    /// A gray-failure plan is armed ([`gray_failure::armed`]).
    pub gray: bool,
    /// A rollback plan is armed ([`rollback::armed`]).
    pub rollback: bool,
}

impl Outer {
    /// The families armed on this thread now.
    pub fn armed() -> Self {
        Self {
            clog: clog::armed(),
            slow: slow::armed(),
            gray: gray_failure::armed().is_some(),
            rollback: rollback::armed().is_some(),
        }
    }
}

/// The run a profile is admitted to.
#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// The run's runtime tape, which the families' streams read.
    pub tape: &'a [u8],
    /// The number of validators.
    pub n: usize,
    /// The Byzantine validators are `0..faults`; a gray failure's victim is
    /// one of the others.
    pub faults: usize,
    /// The progress target of the run, which bounds a gray failure's start
    /// ([`GrayFailurePlan::draw_for`]).
    pub target: u64,
    /// When the run lifts its temporary faults, from the origin of its budget.
    pub gst: Duration,
    /// Whether the run's network is connected: only then does a cut apply.
    pub connected: bool,
    /// The families an outer wrapper already applies.
    pub outer: Outer,
}

/// The families a profile arms on a run, each with its plan: the families of
/// the plan that the budget granted and no outer wrapper applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Admitted {
    /// The plan, on the runner's table ([`FaultProfilePlan::on`]).
    pub plan: FaultProfilePlan,
    /// The clogs.
    pub clog: Option<ClogPlan>,
    /// The slow links.
    pub slow: Option<SlowPlan>,
    /// The gray failure, whose victim is an honest validator.
    pub gray: Option<GrayFailurePlan>,
    /// The cut.
    pub cut: Option<SetPartition>,
    /// The torn crashes of the Chaos episode.
    pub torn_crash: bool,
    /// The rollback.
    pub rollback: Option<RollbackPlan>,
}

impl Admitted {
    /// Whether the profile arms no family.
    pub fn is_empty(&self) -> bool {
        self.families().is_empty()
    }

    /// The families the profile arms, in [`FaultFamily::ALL`] order.
    pub fn families(&self) -> Vec<FaultFamily> {
        FaultFamily::ALL
            .into_iter()
            .filter(|family| match family {
                FaultFamily::Clog => self.clog.is_some(),
                FaultFamily::Slow => self.slow.is_some(),
                FaultFamily::GrayFailure => self.gray.is_some(),
                FaultFamily::Cut => self.cut.is_some(),
                FaultFamily::TornCrash => self.torn_crash,
                FaultFamily::Rollback => self.rollback.is_some(),
            })
            .collect()
    }

    /// Whether the profile arms `family`.
    pub fn arms(&self, family: FaultFamily) -> bool {
        self.families().contains(&family)
    }
}

/// Draws the plan of each family of `plan` (already on the runner's table)
/// for `run` and asks `request` for the faults each one puts on its
/// validators ([`OracleContract::faults`]): temporary until `run.gst`, but
/// persistent for the gray failure of a persistent profile. A family is armed
/// only when every request it makes is granted, and it is left out when an
/// outer wrapper applies it or the run cannot take it: a gray failure with
/// fewer than 2 honest validators (its honest victim needs an honest peer) or
/// fewer than 2 or more than [`MAX_PARTITION_NODES`] validators, slow links
/// and a cut outside that range, a cut on a network that is not connected,
/// and a rollback on fewer than [`rollback::NODES`].
/// The cut is the sampled one, all-singleton and no-quorum shapes included,
/// also beside a gray failure: an admitted family may meet no traffic on a
/// seed.
///
/// A family's requests share one lifetime, and a fault budget decides a
/// temporary request before GST by its heal time alone
/// ([`crate::fault_budget::FaultBudget::request`]), so it grants all or none of
/// them.
///
/// # Panics
///
/// Panics if `request` grants only part of one family's requests: the granted
/// faults would stay active for a family that is not armed.
pub fn admit(
    plan: FaultProfilePlan,
    run: &Admission<'_>,
    mut request: impl FnMut(usize, Fault, Lifetime) -> Decision,
) -> Admitted {
    let n = run.n;
    let temporary = Lifetime::Temporary { heal_by: run.gst };
    let mut grant = |nodes: &mut dyn Iterator<Item = usize>, fault: Fault, lifetime: Lifetime| {
        let decisions: Vec<bool> = nodes
            .map(|node| request(node, fault, lifetime) == Decision::Granted)
            .collect();
        let granted = decisions.iter().all(|granted| *granted);
        assert!(
            granted || !decisions.contains(&true),
            "fault profile: a budget granted only part of one family's {fault} requests"
        );
        granted
    };
    let sized = (2..=MAX_PARTITION_NODES).contains(&n);
    let mut admitted = Admitted {
        plan,
        ..Admitted::default()
    };
    for &family in plan.profile.families() {
        match family {
            FaultFamily::Clog if !run.outer.clog => {
                let clogs = ClogPlan::draw_some(&plan.stream(run.tape, FP_CLOG_TAG));
                let mut nodes: Vec<usize> = clogs
                    .clogs()
                    .iter()
                    .map(|clog| clog.node as usize % n.max(1))
                    .collect();
                nodes.sort_unstable();
                nodes.dedup();
                if n > 0 && grant(&mut nodes.into_iter(), Fault::Clogged, temporary) {
                    admitted.clog = Some(clogs);
                }
            }
            FaultFamily::Slow if !run.outer.slow && sized => {
                let links = SlowPlan::draw_for(n, &plan.stream(run.tape, FP_SLOW_TAG));
                if grant(&mut (0..n), Fault::Slowed, temporary) {
                    admitted.slow = Some(links);
                }
            }
            // The victim is honest and needs an honest peer: a degraded pair
            // with a Byzantine peer slows no honest link.
            FaultFamily::GrayFailure if !run.outer.gray && sized && run.faults < n - 1 => {
                let mut stream = FuzzRng::new(plan.stream(run.tape, FP_GRAY_TAG));
                let mut gray = GrayFailurePlan::draw_for(&mut stream, n, run.target);
                gray.victim = run.faults + gray.victim % (n - run.faults);
                gray.exclude_peers(&(0..run.faults).collect::<Vec<_>>());
                let lifetime = if plan.profile.persistent() {
                    Lifetime::Persistent
                } else {
                    temporary
                };
                if grant(&mut std::iter::once(gray.victim), Fault::Gray, lifetime) {
                    admitted.gray = Some(gray);
                }
            }
            FaultFamily::Cut if run.connected && sized => {
                let mut stream = FuzzRng::new(plan.stream(run.tape, FP_CUT_TAG));
                let cut = SetPartition::sample_nontrivial(n, &mut stream);
                if grant(&mut (0..n), Fault::Partitioned, temporary) {
                    admitted.cut = Some(cut);
                }
            }
            FaultFamily::TornCrash if n > 0 => {
                admitted.torn_crash = grant(&mut (0..n), Fault::Crashed, temporary);
            }
            FaultFamily::Rollback
                if !run.outer.rollback && (rollback::NODES..=MAX_PARTITION_NODES).contains(&n) =>
            {
                let mut stream = FuzzRng::new(plan.stream(run.tape, FP_ROLLBACK_TAG));
                let rollback = RollbackPlan::draw_for(&mut stream, n);
                let partitioned = grant(&mut (0..n), Fault::Partitioned, temporary);
                let crashed = grant(&mut (0..n), Fault::Crashed, temporary);
                assert!(
                    partitioned == crashed,
                    "fault profile: a budget granted only part of a rollback's requests"
                );
                if partitioned {
                    admitted.rollback = Some(rollback);
                }
            }
            _ => {}
        }
    }
    admitted
}

thread_local! {
    static ARMED: RefCell<Option<Admitted>> = const { RefCell::new(None) };
}

/// Arms what a profile admitted for the life of the guard.
struct Armed(Option<Admitted>);

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(self.0.take());
    }
}

/// Runs `f` with `budget`, when given, armed on this thread
/// ([`fault_budget::arm`]), and with the plans of `admitted` armed for the
/// network builders: its clogs ([`clog::Clogged::run`]), slow links
/// ([`slow::Slowed::run`]), gray failure ([`gray_failure::run`]) and rollback
/// ([`rollback::run`]); the runner reads the rest, its cut and torn crashes,
/// from [`armed`]. Everything is disarmed when `f` returns or unwinds.
pub fn run<R>(admitted: Admitted, budget: Option<FaultBudget>, f: impl FnOnce() -> R) -> R {
    let _budget = budget.map(fault_budget::arm);
    let _armed = Armed(ARMED.replace(Some(admitted.clone())));
    let Admitted {
        clog,
        slow,
        gray,
        rollback,
        ..
    } = admitted;
    let f = move || match rollback {
        Some(plan) => rollback::run(plan, f),
        None => f(),
    };
    let f = move || match gray {
        Some(plan) => gray_failure::run(plan, f),
        None => f(),
    };
    let f = move || match slow {
        Some(plan) => slow::Slowed::new((), plan).run(|()| f()),
        None => f(),
    };
    match clog {
        Some(plan) => clog::Clogged::new((), plan).run(|()| f()),
        None => f(),
    }
}

/// What the profile of the run on this thread armed ([`run`]), if any.
pub fn armed() -> Option<Admitted> {
    ARMED.with_borrow(Clone::clone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault_budget::Refusal;

    const GST: Duration = Duration::from_secs(3);

    fn ext(first: u8, second: u8) -> FaultProfileExt {
        FaultProfileExt::decode(&[first, second])
    }

    fn admission(tape: &[u8], n: usize, faults: usize) -> Admission<'_> {
        Admission {
            tape,
            n,
            faults,
            target: 8,
            gst: GST,
            connected: true,
            outer: Outer::default(),
        }
    }

    fn plan(profile: Profile, seed_salt: u8) -> FaultProfilePlan {
        FaultProfilePlan { profile, seed_salt }
    }

    /// The empty input, the zero bytes and the mild default select no profile,
    /// which keeps the liveness check; the plan has no family.
    #[test]
    fn zero_is_mild() {
        for decoded in [FaultProfileExt::mild_default(), ext(0, 0)] {
            let plan = decoded.resolve();
            assert_eq!(plan, FaultProfilePlan::OFF);
            assert!(plan.is_mild() && !plan.is_active());
            assert!(plan.is_liveness_safe() && plan.heals_before_gst());
            assert!(plan.profile.families().is_empty());
        }
        assert_eq!(FaultProfilePlan::default(), FaultProfilePlan::OFF);
    }

    /// Every pair of bytes decodes and encodes back to itself.
    #[test]
    fn the_raw_bytes_round_trip() {
        for value in 0..=u16::MAX {
            let raw = value.to_le_bytes();
            let mut out = [0u8; 2];
            FaultProfileExt::decode(&raw).encode(&mut out);
            assert_eq!(out, raw);
        }
    }

    /// Over every pair of bytes: half select no profile, one in sixteen the
    /// persistent one, and the rest each of the ten others; the salt is the
    /// second byte, and a plan with no profile has none.
    #[test]
    fn the_modes_select_the_profiles() {
        let mut counts = [0usize; 12];
        for value in 0..=u16::MAX {
            let [first, second] = value.to_le_bytes();
            let decoded = ext(first, second);
            let plan = decoded.resolve();
            counts[plan.profile.id() as usize] += 1;
            if plan.is_active() {
                assert_eq!(plan.seed_salt, second);
            } else {
                assert_eq!(plan.seed_salt, 0);
                assert!(decoded.mode() <= 3);
            }
            if plan.profile == Profile::PersistentGrayAndClog {
                assert!(decoded.persistent() && decoded.profile_id() & 3 == 3);
            }
        }
        let total = 1usize << 16;
        assert_eq!(counts[0], total / 2);
        assert_eq!(counts[11], total / 16);
        assert_eq!(counts[1..11].iter().sum::<usize>(), total * 7 / 16);
        assert!(counts[1..11].iter().all(|count| *count > 0), "{counts:?}");
    }

    /// The fallback tag and the family tags are distinct.
    #[test]
    fn the_tags_are_distinct() {
        let tags = [
            FAULT_PROFILE_TAG,
            FP_CLOG_TAG,
            FP_SLOW_TAG,
            FP_GRAY_TAG,
            FP_ROLLBACK_TAG,
            FP_CUT_TAG,
        ];
        let unique: std::collections::BTreeSet<u8> = tags.into_iter().collect();
        assert_eq!(unique.len(), tags.len());
        assert_eq!(FaultProfileExt::FALLBACK_TAG, 0x23);
    }

    /// Every family heals before GST, names its faults and runs on Chaos; the
    /// torn crash and the rollback run on Chaos only, and every other family on
    /// every runner.
    #[test]
    fn every_family_states_its_contract() {
        for family in FaultFamily::ALL {
            let contract = family.contract();
            assert!(contract.heals_before_gst, "{family:?}");
            assert!(contract.breaks_quiet, "{family:?}");
            assert!(!contract.faults.is_empty(), "{family:?}");
            assert!(contract.runs_on(ProfileRunner::Chaos), "{family:?}");
            let everywhere = ALL_RUNNERS.iter().all(|runner| contract.runs_on(*runner));
            assert_eq!(
                everywhere,
                !matches!(family, FaultFamily::TornCrash | FaultFamily::Rollback),
                "{family:?}"
            );
        }
        assert_eq!(
            FaultFamily::GrayFailure.contract().faults,
            &[Fault::Gray][..]
        );
        assert_eq!(
            FaultFamily::Rollback.contract().faults,
            &[Fault::Partitioned, Fault::Crashed][..]
        );
        for family in [FaultFamily::TornCrash, FaultFamily::Rollback] {
            assert_eq!(
                family.contract().runners,
                &[ProfileRunner::Chaos][..],
                "{family:?}"
            );
        }
    }

    /// The table: ids in order, two or three distinct families per profile,
    /// liveness kept by every profile but the persistent one, every native
    /// runner applying each family, and every runner applying the profile it
    /// maps a drawn one to.
    #[test]
    fn every_profile_composes_families_its_runners_apply() {
        for (id, profile) in Profile::ALL.into_iter().enumerate() {
            assert_eq!(profile.id() as usize, id);
            let families = profile.families();
            if profile != Profile::None {
                assert!((2..=3).contains(&families.len()), "{profile:?}");
            }
            let unique: std::collections::BTreeSet<_> = families.iter().collect();
            assert_eq!(unique.len(), families.len(), "{profile:?}");
            assert_eq!(profile.heals_before_gst(), !profile.persistent());
            for runner in profile.native_runners() {
                assert!(
                    families
                        .iter()
                        .all(|family| family.contract().runs_on(*runner)),
                    "{profile:?} on {runner:?}"
                );
            }
            for runner in ALL_RUNNERS {
                let mapped = profile.on(*runner);
                assert!(
                    mapped.native_runners().contains(runner),
                    "{profile:?} on {runner:?}"
                );
                assert_eq!(mapped.on(*runner), mapped);
                if profile.heals_before_gst() {
                    assert!(mapped.heals_before_gst(), "{profile:?} on {runner:?}");
                }
            }
        }
        let standard = |profile: Profile| profile.on(ProfileRunner::Standard);
        assert_eq!(standard(Profile::TornCrashAndGray), Profile::GrayAndClog);
        assert_eq!(standard(Profile::TornCrashGrayClog), Profile::GrayClogSlow);
        assert_eq!(standard(Profile::RollbackAndSlow), Profile::ClogAndSlow);
        assert_eq!(standard(Profile::RollbackAndClog), Profile::GrayAndClog);
        assert_eq!(standard(Profile::RollbackAndGray), Profile::GrayAndCut);
        assert_eq!(
            standard(Profile::PersistentGrayAndClog),
            Profile::PersistentGrayAndClog
        );
        for profile in Profile::ALL {
            assert_eq!(
                profile.on(ProfileRunner::N7Audit),
                standard(profile),
                "{profile:?}"
            );
            assert_eq!(profile.on(ProfileRunner::Chaos), profile, "{profile:?}");
        }
    }

    /// The plan prints as one token with no space.
    #[test]
    fn the_plan_prints_without_spaces() {
        assert_eq!(FaultProfilePlan::OFF.to_string(), "profile=default");
        assert_eq!(
            plan(Profile::GrayAndClog, 42).to_string(),
            "profile=gray+clog[salt=42]"
        );
        assert_eq!(
            plan(Profile::TornCrashAndGray, 7).to_string(),
            "profile=torn_crash+gray[salt=7]"
        );
        assert_eq!(
            plan(Profile::PersistentGrayAndClog, 1).to_string(),
            "profile=persistent_gray+clog[salt=1]"
        );
        for profile in Profile::ALL {
            assert!(!plan(profile, 255).to_string().contains(' '));
        }
    }

    /// A family's stream depends on its tag and on the salt, a zero salt
    /// included, and an empty tape still gives one per tag. A zero salt leaves
    /// the tape XOR the tag, and a salt of 0x80 does not make a stream the
    /// tape XOR another constant.
    #[test]
    fn every_family_has_a_stream_of_its_own() {
        let tape = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let tags = [
            FP_CLOG_TAG,
            FP_SLOW_TAG,
            FP_GRAY_TAG,
            FP_ROLLBACK_TAG,
            FP_CUT_TAG,
        ];
        let zero = plan(Profile::GrayAndClog, 0);
        let streams: std::collections::BTreeSet<Vec<u8>> =
            tags.iter().map(|tag| zero.stream(&tape, *tag)).collect();
        assert_eq!(streams.len(), tags.len());
        assert!(!streams.contains(tape.as_slice()));
        assert_eq!(
            zero.stream(&tape, FP_GRAY_TAG)[..tape.len()],
            tape.map(|byte| byte ^ FP_GRAY_TAG)
        );
        assert_ne!(
            zero.stream(&tape, FP_GRAY_TAG),
            plan(Profile::GrayAndClog, 1).stream(&tape, FP_GRAY_TAG)
        );
        let empty: std::collections::BTreeSet<Vec<u8>> =
            tags.iter().map(|tag| zero.stream(&[], *tag)).collect();
        assert_eq!(empty.len(), tags.len());
        assert_eq!(zero.stream(&[], FP_CLOG_TAG), vec![FP_CLOG_TAG]);
        let half = plan(Profile::GrayAndClog, 0x80).stream(&tape, FP_GRAY_TAG);
        let xors: std::collections::BTreeSet<u8> = tape
            .iter()
            .zip(&half)
            .map(|(byte, salted)| byte ^ salted)
            .collect();
        assert!(xors.len() > 1, "{xors:?}");
    }

    /// Every family's plan moves with the salt on a 64-byte tape, the
    /// four-node cut, which reads only the stream's first bytes, included.
    #[test]
    fn every_family_plan_depends_on_the_salt() {
        let tape: Vec<u8> = (0u8..64).map(|byte| byte.wrapping_mul(37) ^ 0x5a).collect();
        let distinct = |draw: &dyn Fn(Vec<u8>) -> String, tag: u8| {
            (0u8..=255)
                .map(|salt| draw(plan(Profile::GrayAndClog, salt).stream(&tape, tag)))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        };
        let clog = |bytes: Vec<u8>| format!("{:?}", ClogPlan::draw_some(&bytes));
        let slow = |bytes: Vec<u8>| format!("{:?}", SlowPlan::draw_for(4, &bytes));
        let gray = |bytes: Vec<u8>| {
            format!(
                "{:?}",
                GrayFailurePlan::draw_for(&mut FuzzRng::new(bytes), 4, 8)
            )
        };
        let cut = |bytes: Vec<u8>| {
            format!(
                "{:?}",
                SetPartition::sample_nontrivial(4, &mut FuzzRng::new(bytes))
            )
        };
        let rollback =
            |bytes: Vec<u8>| format!("{:?}", RollbackPlan::draw_for(&mut FuzzRng::new(bytes), 4));
        assert!(distinct(&clog, FP_CLOG_TAG) > 1);
        assert!(distinct(&slow, FP_SLOW_TAG) > 1);
        assert!(distinct(&gray, FP_GRAY_TAG) > 1);
        assert!(distinct(&cut, FP_CUT_TAG) > 1);
        assert!(distinct(&rollback, FP_ROLLBACK_TAG) > 1);
    }

    /// Each profile arms the families of its row, with plans of the run's
    /// size (four to seven validators), the same for the same input; a gray
    /// failure's victim is honest.
    /// A gray and cut profile arms the sampled cut unchanged
    /// ([`SetPartition::sample_nontrivial`] over the cut stream), on 2 to 8
    /// validators, all-singleton cuts included.
    #[test]
    fn a_gray_and_cut_profile_arms_the_sampled_cut() {
        let mut isolated = 0;
        for n in 2..=MAX_PARTITION_NODES {
            for seed in 0u16..400 {
                let tape = seed.to_le_bytes();
                let profile = plan(Profile::GrayAndCut, 0);
                let admitted = admit(profile, &admission(&tape, n, 0), |_, _, _| {
                    Decision::Granted
                });
                assert!(admitted.gray.is_some(), "n {n} seed {seed}");
                let mut stream = FuzzRng::new(profile.stream(&tape, FP_CUT_TAG));
                let sampled = SetPartition::sample_nontrivial(n, &mut stream);
                assert!(admitted.cut == Some(sampled), "n {n} seed {seed}");
                if n >= 3 && sampled.block_count() == n {
                    isolated += 1;
                }
            }
        }
        assert!(isolated > 0, "the draws include all-singleton cuts");
    }

    #[test]
    fn admission_arms_each_family_of_the_profile() {
        for seed in 0u8..32 {
            let tape: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(37) ^ seed).collect();
            for (n, faults) in [(4, 0), (4, 1), (5, 0), (5, 1), (6, 0), (6, 1), (7, 2)] {
                for profile in Profile::ALL {
                    let plan = plan(profile, seed);
                    let run = admission(&tape, n, faults);
                    let mut budget = prepare_budget(n, faults, GST, profile.heals_before_gst());
                    let admitted = admit(plan, &run, |node, fault, lifetime| {
                        budget.request(node, fault, lifetime)
                    });
                    assert_eq!(
                        admitted,
                        admit(plan, &run, |_, _, _| Decision::Granted),
                        "{profile:?}"
                    );
                    let mut expected = profile.families().to_vec();
                    expected.sort();
                    if n < rollback::NODES {
                        expected.retain(|family| *family != FaultFamily::Rollback);
                    }
                    assert_eq!(admitted.families(), expected, "{profile:?} n={n}");
                    if let Some(gray) = admitted.gray {
                        assert_eq!(gray.nodes, n);
                        assert!((faults..n).contains(&gray.victim), "{gray:?}");
                        let peers = gray.peers();
                        assert!(!peers.is_empty(), "{gray:?}");
                        assert!(
                            peers.iter().all(|peer| (faults..n).contains(peer)),
                            "{gray:?}"
                        );
                    }
                    if let Some(rollback) = admitted.rollback {
                        assert_eq!(rollback.nodes, n);
                    }
                    if let Some(cut) = admitted.cut {
                        assert_eq!(cut.nodes(), n);
                        assert!(cut.block_count() >= 2);
                    }
                    assert_eq!(budget.refused(), 0, "{profile:?}");
                }
            }
        }
    }

    /// A run whose only honest validator would be the gray victim has no
    /// honest peer for it, and a fault count of at least the committee is
    /// malformed, so no profile arms a gray failure in either.
    #[test]
    fn a_victim_without_an_honest_peer_gets_no_gray_failure() {
        for seed in 0u8..32 {
            let tape: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(37) ^ seed).collect();
            // `usize::MAX` is a malformed count: rejected, not overflowed.
            for (n, faults) in [(2, 1), (4, 3), (4, usize::MAX)] {
                for profile in Profile::ALL {
                    let run = admission(&tape, n, faults);
                    let admitted = admit(plan(profile, seed), &run, |_, _, _| Decision::Granted);
                    assert!(admitted.gray.is_none(), "{profile:?} n={n}");
                    assert!(
                        !admitted.families().contains(&FaultFamily::GrayFailure),
                        "{profile:?} n={n}"
                    );
                }
            }
        }
    }

    /// A family an outer wrapper applies is left to it, a cut needs a
    /// connected network, and a family with a refused request is not armed.
    #[test]
    fn admission_leaves_out_what_the_run_does_not_take() {
        let tape = [9u8; 16];
        let mut run = admission(&tape, 4, 0);
        run.outer = Outer {
            clog: true,
            slow: true,
            gray: false,
            rollback: false,
        };
        let admitted = admit(plan(Profile::GrayClogSlow, 3), &run, |_, _, _| {
            Decision::Granted
        });
        assert_eq!(admitted.families(), vec![FaultFamily::GrayFailure]);

        run.outer = Outer::default();
        run.connected = false;
        let admitted = admit(plan(Profile::GrayAndCut, 3), &run, |_, _, _| {
            Decision::Granted
        });
        assert_eq!(admitted.families(), vec![FaultFamily::GrayFailure]);

        run.connected = true;
        let admitted = admit(plan(Profile::GrayAndClog, 3), &run, |_, fault, _| {
            if fault == Fault::Gray {
                Decision::Refused(Refusal::HealBarrierActive)
            } else {
                Decision::Granted
            }
        });
        assert_eq!(admitted.families(), vec![FaultFamily::Clog]);
    }

    /// A request callback that grants only part of one family's requests
    /// panics instead of leaving the granted faults active for a family that
    /// is not armed: slow links granted on one validator only, and a rollback
    /// whose partition is granted and whose crashes are refused.
    #[test]
    fn a_budget_that_splits_a_family_panics() {
        let tape = [9u8; 16];
        let run = admission(&tape, 4, 0);
        let split = |profile: Profile, partial: fn(usize, Fault) -> bool| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                admit(plan(profile, 3), &run, |node, fault, _| {
                    if partial(node, fault) {
                        Decision::Granted
                    } else {
                        Decision::Refused(Refusal::HealBarrierActive)
                    }
                })
            }));
            let payload = result.expect_err("a split family must panic");
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default()
        };
        let slow = split(Profile::GrayAndSlow, |node, fault| {
            fault != Fault::Slowed || node == 0
        });
        assert!(
            slow.starts_with("fault profile: a budget granted only part of one family's slowed"),
            "{slow}"
        );
        let rollback = split(Profile::RollbackAndGray, |_, fault| fault != Fault::Crashed);
        assert!(
            rollback.starts_with("fault profile: a budget granted only part of a rollback's"),
            "{rollback}"
        );
    }

    /// The persistent gray failure is asked for as persistent: granted when
    /// the run checks safety only, refused before GST when the Byzantine
    /// validators already fill `f`.
    #[test]
    fn the_persistent_gray_failure_is_persistent() {
        let tape = [5u8; 16];
        let persistent = plan(Profile::PersistentGrayAndClog, 9);
        let mut lifetimes = Vec::new();
        let admitted = admit(persistent, &admission(&tape, 4, 0), |_, fault, lifetime| {
            lifetimes.push((fault, lifetime));
            Decision::Granted
        });
        assert!(admitted.gray.is_some());
        assert!(lifetimes.contains(&(Fault::Gray, Lifetime::Persistent)));
        assert!(
            lifetimes
                .iter()
                .filter(|(fault, _)| *fault == Fault::Clogged)
                .all(|(_, lifetime)| *lifetime == Lifetime::Temporary { heal_by: GST })
        );

        let mut safety_only = prepare_budget(4, 1, GST, false);
        let admitted = admit(
            persistent,
            &admission(&tape, 4, 1),
            |node, fault, lifetime| safety_only.request(node, fault, lifetime),
        );
        assert!(admitted.gray.is_some());

        let mut checked = prepare_budget(4, 1, GST, true);
        let admitted = admit(
            persistent,
            &admission(&tape, 4, 1),
            |node, fault, lifetime| checked.request(node, fault, lifetime),
        );
        assert!(admitted.gray.is_none());
        assert!(admitted.clog.is_some());
    }

    /// A run that lifts every family records each heal, and the measured
    /// window opens.
    #[test]
    fn the_window_opens_once_every_family_heals() {
        let tape = [3u8; 16];
        let mut budget = prepare_budget(4, 0, GST, true);
        let admitted = admit(
            plan(Profile::GrayAndClog, 2),
            &admission(&tape, 4, 0),
            |node, fault, lifetime| budget.request(node, fault, lifetime),
        );
        assert!(admitted.gray.is_some() && admitted.clog.is_some());
        for node in 0..4 {
            budget.healed(node, Fault::Gray);
            budget.healed(node, Fault::Clogged);
        }
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
    }

    /// Planted: a run that lifts its clogs but records no heal of its gray
    /// failure fails at the heal barrier, naming the victim's gray fault.
    #[test]
    #[should_panic(expected = "still gray at the heal barrier")]
    fn an_unhealed_gray_failure_fails_at_the_heal_barrier() {
        let tape = [3u8; 16];
        let mut budget = prepare_budget(4, 0, GST, true);
        let admitted = admit(
            plan(Profile::GrayAndClog, 2),
            &admission(&tape, 4, 0),
            |node, fault, lifetime| budget.request(node, fault, lifetime),
        );
        assert!(admitted.gray.is_some());
        for node in 0..4 {
            budget.healed(node, Fault::Clogged);
        }
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
    }

    /// [`run`] arms the admitted plans and the budget for `f` and disarms them
    /// after it.
    #[test]
    fn run_arms_the_admitted_plans_for_its_closure() {
        let tape = [7u8; 16];
        let admitted = admit(
            plan(Profile::GrayClogSlow, 4),
            &admission(&tape, 4, 0),
            |_, _, _| Decision::Granted,
        );
        let expected = admitted.clone();
        let budget = prepare_budget(4, 0, GST, true);
        run(admitted, Some(budget), || {
            assert_eq!(armed(), Some(expected.clone()));
            assert!(clog::armed() && slow::armed());
            assert_eq!(gray_failure::armed(), expected.gray);
            assert!(rollback::armed().is_none());
            assert!(fault_budget::armed());
        });
        assert!(armed().is_none());
        assert!(!clog::armed() && !slow::armed());
        assert!(gray_failure::armed().is_none() && !fault_budget::armed());
    }
}

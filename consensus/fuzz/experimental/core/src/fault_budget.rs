//! A phase-aware budget of faulty validators for runs that stack faults.
//!
//! A run that stacks faults (clogs, slow links, crashes, cuts, a Byzantine
//! peer) and then checks progress must leave at least `n - f` validators free
//! of every fault once its measured window opens, or a stall is the harness's
//! doing. Before GST the run may fault more than `f` validators at once, as
//! long as every fault it means to lift is lifted before the window opens.
//!
//! [`FaultBudget`] is that ledger. It is plain data: no runtime, no I/O and
//! no global state. The run moves it through its [`Phase`]s, asks it for each
//! fault before applying it ([`FaultBudget::request`]), and tells it of each
//! heal ([`FaultBudget::healed`]). It counts a validator once however many
//! faults it carries.
//! - In [`Phase::PreGst`] it grants every temporary fault that heals by the
//!   barrier deadline, so more than `f` validators may be faulty for a while,
//!   and a persistent fault only while at most `f` validators carry one.
//! - In [`Phase::HealBarrier`] it grants nothing.
//! - Entering [`Phase::MeasuredProgress`] checks [`FaultBudget::barrier`] and
//!   panics, naming the validator and its fault, if a temporary fault is
//!   still active: a missing heal is a harness bug, never a protocol finding.
//!   In the window it grants a fault only while at most `f` validators are
//!   faulty.
//! - [`Phase::SafetyOnly`] is the opt-out of a run that checks no progress: it
//!   grants everything.
//!
//! A run that cannot pass the ledger to the code that applies or lifts a
//! fault arms it on its thread with [`arm`], as [`crate::fault_log`] is armed:
//! the free functions [`request`], [`healed`] and [`enter`] then reach it, and
//! do nothing (granting every request) when nothing is armed. The guard
//! disarms on drop, panics included.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    time::Duration,
};

/// A fault a validator can carry. Ordered, so ledgers iterate deterministically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    /// The validator deviates from the protocol; always persistent.
    Byzantine,
    /// The validator is down.
    Crashed,
    /// Messages to or from the validator are held.
    Clogged,
    /// The validator's links are slowed.
    Slowed,
    /// A cut separates the validator from others.
    Partitioned,
    /// A bandwidth limit caps the validator's links ([`crate::congestion`]).
    Congested,
    /// A cut drops messages of single role channels of the validator
    /// ([`crate::channel_cut`]).
    ChannelCut,
    /// Some of the validator's links are held, slowed or lossy
    /// ([`crate::gray_failure`]).
    Gray,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Byzantine => "byzantine",
            Self::Crashed => "crashed",
            Self::Clogged => "clogged",
            Self::Slowed => "slowed",
            Self::Partitioned => "partitioned",
            Self::Congested => "congested",
            Self::ChannelCut => "channel_cut",
            Self::Gray => "gray",
        })
    }
}

/// How long a requested fault lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// The run lifts the fault itself by `heal_by`, a simulated time counted
    /// from the origin the caller chose for the budget, the same origin as its
    /// barrier deadline: the fault onset for Simplex compound runs, the end
    /// of setup for Marshal runs.
    Temporary { heal_by: Duration },
    /// The fault lasts for the rest of the run.
    Persistent,
}

/// The phase of a run. The phases follow one another as
/// `PreGst -> HealBarrier -> MeasuredProgress`, or `PreGst -> SafetyOnly`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Before GST: temporary faults beyond `f` are allowed.
    PreGst,
    /// From GST until the measured window opens: every temporary fault heals.
    HealBarrier,
    /// The measured progress window: at most `f` faulty validators.
    MeasuredProgress,
    /// The run checks safety only: no cap.
    SafetyOnly,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PreGst => "pre-gst",
            Self::HealBarrier => "heal-barrier",
            Self::MeasuredProgress => "measured-progress",
            Self::SafetyOnly => "safety-only",
        })
    }
}

/// The answer to a [`FaultBudget::request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "apply a fault only when it is granted"]
pub enum Decision {
    /// The fault may be applied; the ledger now counts it.
    Granted,
    /// The fault must not be applied; the ledger counts the refusal.
    Refused(Refusal),
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Granting it would make `faulty` validators faulty (persistently, before
    /// GST), above `f`.
    ExceedsFaultBudget { faulty: usize, f: usize },
    /// A temporary fault would heal at `heal_by`, after the barrier deadline.
    HealAfterBarrier {
        heal_by: Duration,
        barrier: Duration,
    },
    /// No fault starts while the run heals.
    HealBarrierActive,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExceedsFaultBudget { faulty, f: budget } => {
                write!(f, "{faulty} faulty validators would exceed f={budget}")
            }
            Self::HealAfterBarrier { heal_by, barrier } => {
                write!(f, "heals at {heal_by:?}, after the barrier at {barrier:?}")
            }
            Self::HealBarrierActive => f.write_str("the heal barrier is active"),
        }
    }
}

/// Why the measured window cannot open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierError {
    /// Validator `node` still carries the temporary `fault`.
    Unhealed { node: usize, fault: Fault },
    /// `faulty` validators remain faulty, above `f`.
    ExceedsFaultBudget { faulty: usize, f: usize },
}

impl fmt::Display for BarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unhealed { node, fault } => {
                write!(f, "validator {node} still {fault} at the heal barrier")
            }
            Self::ExceedsFaultBudget { faulty, f: budget } => write!(
                f,
                "{faulty} validators still faulty at the heal barrier, above f={budget}"
            ),
        }
    }
}

impl std::error::Error for BarrierError {}

/// The ledger of one run's faults (see the module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultBudget {
    n: usize,
    f: usize,
    barrier: Option<Duration>,
    phase: Phase,
    active: BTreeMap<(usize, Fault), Lifetime>,
    granted: usize,
    refused: usize,
}

impl FaultBudget {
    /// The ledger of a run of `n` validators that tolerates `f` faulty ones,
    /// in [`Phase::PreGst`] with no fault and no barrier deadline.
    ///
    /// # Panics
    ///
    /// Panics if `f` is not below `n`.
    pub fn new(n: usize, f: usize) -> Self {
        assert!(f < n, "fault budget: f={f} must be below n={n}");
        Self {
            n,
            f,
            barrier: None,
            phase: Phase::PreGst,
            active: BTreeMap::new(),
            granted: 0,
            refused: 0,
        }
    }

    /// The same ledger, refusing before GST any temporary fault that would
    /// heal after `deadline`, the time the run's heal barrier ends.
    pub const fn with_barrier(mut self, deadline: Duration) -> Self {
        self.barrier = Some(deadline);
        self
    }

    /// The run's current phase.
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// The faults the ledger has granted.
    pub const fn granted(&self) -> usize {
        self.granted
    }

    /// The faults the ledger has refused.
    pub const fn refused(&self) -> usize {
        self.refused
    }

    /// The validators that carry at least one active fault.
    pub fn faulty(&self) -> usize {
        self.nodes(|_| true).len()
    }

    /// The active faults of validator `node`, in order.
    ///
    /// # Panics
    ///
    /// Panics if `node` is not below `n`.
    pub fn faults(&self, node: usize) -> Vec<Fault> {
        self.check(node);
        self.active
            .keys()
            .filter(|(at, _)| *at == node)
            .map(|(_, fault)| *fault)
            .collect()
    }

    /// The validators with an active fault whose lifetime passes `keep`.
    fn nodes(&self, keep: impl Fn(&Lifetime) -> bool) -> BTreeSet<usize> {
        self.active
            .iter()
            .filter(|(_, lifetime)| keep(lifetime))
            .map(|((node, _), _)| *node)
            .collect()
    }

    /// Moves the run to `phase`.
    ///
    /// # Panics
    ///
    /// Panics on a transition other than `PreGst -> HealBarrier ->
    /// MeasuredProgress` or `PreGst -> SafetyOnly`, and on entering
    /// [`Phase::MeasuredProgress`] when [`Self::barrier`] fails, naming the
    /// unhealed validator and fault.
    pub fn enter(&mut self, phase: Phase) {
        if let Err(failure) = self.transition(phase) {
            panic!("{failure}");
        }
    }

    /// [`Self::enter`] without the panic: the failure message, with the phase
    /// unchanged, when the move is not allowed.
    fn transition(&mut self, phase: Phase) -> Result<(), String> {
        let allowed = matches!(
            (self.phase, phase),
            (Phase::PreGst, Phase::HealBarrier)
                | (Phase::HealBarrier, Phase::MeasuredProgress)
                | (Phase::PreGst, Phase::SafetyOnly)
        );
        if !allowed {
            return Err(format!(
                "fault budget: no transition from {} to {phase}",
                self.phase
            ));
        }
        if phase == Phase::MeasuredProgress
            && let Err(error) = self.barrier()
        {
            return Err(format!("fault budget: {error}"));
        }
        self.phase = phase;
        Ok(())
    }

    /// Asks to apply `fault` to validator `node` for `lifetime`, and counts the
    /// answer. A granted fault stays active until [`Self::healed`]; asking
    /// again for an active fault keeps a persistent lifetime persistent, makes
    /// a temporary one persistent when asked so, and otherwise keeps the later
    /// heal.
    ///
    /// # Panics
    ///
    /// Panics if `node` is not below `n`, or if a [`Fault::Byzantine`] is
    /// asked for as temporary.
    pub fn request(&mut self, node: usize, fault: Fault, lifetime: Lifetime) -> Decision {
        self.check(node);
        assert!(
            fault != Fault::Byzantine || lifetime == Lifetime::Persistent,
            "fault budget: a byzantine validator {node} stays byzantine"
        );
        let decision = match self.decide(node, lifetime) {
            Some(refusal) => Decision::Refused(refusal),
            None => Decision::Granted,
        };
        match decision {
            Decision::Granted => {
                self.granted += 1;
                let entry = self.active.entry((node, fault)).or_insert(lifetime);
                *entry = match (*entry, lifetime) {
                    (
                        Lifetime::Temporary { heal_by: old },
                        Lifetime::Temporary { heal_by: new },
                    ) => Lifetime::Temporary {
                        heal_by: old.max(new),
                    },
                    (Lifetime::Persistent, _) | (_, Lifetime::Persistent) => Lifetime::Persistent,
                };
            }
            Decision::Refused(_) => self.refused += 1,
        }
        decision
    }

    /// Why a fault of `lifetime` on `node` must be refused now, if it must.
    fn decide(&self, node: usize, lifetime: Lifetime) -> Option<Refusal> {
        let with = |mut nodes: BTreeSet<usize>| {
            nodes.insert(node);
            nodes.len()
        };
        match (self.phase, lifetime) {
            (Phase::SafetyOnly, _) => None,
            (Phase::HealBarrier, _) => Some(Refusal::HealBarrierActive),
            (Phase::PreGst, Lifetime::Temporary { heal_by }) => self
                .barrier
                .filter(|barrier| heal_by > *barrier)
                .map(|barrier| Refusal::HealAfterBarrier { heal_by, barrier }),
            (Phase::PreGst, Lifetime::Persistent) => {
                let faulty = with(self.nodes(|lifetime| *lifetime == Lifetime::Persistent));
                (faulty > self.f).then_some(Refusal::ExceedsFaultBudget { faulty, f: self.f })
            }
            (Phase::MeasuredProgress, _) => {
                let faulty = with(self.nodes(|_| true));
                (faulty > self.f).then_some(Refusal::ExceedsFaultBudget { faulty, f: self.f })
            }
        }
    }

    /// Records that the run lifted the temporary `fault` from validator
    /// `node`. A persistent fault lasts for the rest of the run, so it stays
    /// active; lifting a fault that is not active does nothing.
    ///
    /// # Panics
    ///
    /// Panics if `node` is not below `n`, or if `fault` is
    /// [`Fault::Byzantine`]: a Byzantine validator never heals.
    pub fn healed(&mut self, node: usize, fault: Fault) {
        self.check(node);
        assert!(
            fault != Fault::Byzantine,
            "fault budget: a byzantine validator {node} never heals"
        );
        if let Some(Lifetime::Temporary { .. }) = self.active.get(&(node, fault)) {
            self.active.remove(&(node, fault));
        }
    }

    /// Whether the measured window may open: no temporary fault is active,
    /// checked in `(node, fault)` order, and at most `f` validators remain
    /// faulty. Always `Ok` in [`Phase::SafetyOnly`].
    pub fn barrier(&self) -> Result<(), BarrierError> {
        if self.phase == Phase::SafetyOnly {
            return Ok(());
        }
        if let Some(((node, fault), _)) = self
            .active
            .iter()
            .find(|(_, lifetime)| **lifetime != Lifetime::Persistent)
        {
            return Err(BarrierError::Unhealed {
                node: *node,
                fault: *fault,
            });
        }
        let faulty = self.faulty();
        if faulty > self.f {
            return Err(BarrierError::ExceedsFaultBudget { faulty, f: self.f });
        }
        Ok(())
    }

    fn check(&self, node: usize) {
        assert!(
            node < self.n,
            "fault budget: validator {node} is not one of {}",
            self.n
        );
    }
}

impl fmt::Display for FaultBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "phase={} faulty={}/{} f={} granted={} refused={}",
            self.phase,
            self.faulty(),
            self.n,
            self.f,
            self.granted,
            self.refused
        )
    }
}

thread_local! {
    static ARMED: RefCell<Option<FaultBudget>> = const { RefCell::new(None) };
}

/// Keeps a ledger armed on this thread; dropping it, also in a panic, puts back
/// what was armed before.
/// The guard stays on the thread whose ledger it restores.
#[must_use = "the ledger is disarmed when the guard drops"]
pub struct Armed {
    previous: Option<FaultBudget>,
    _thread: PhantomData<*const ()>,
}

impl Drop for Armed {
    fn drop(&mut self) {
        let previous = self.previous.take();
        let _ = ARMED.try_with(|armed| {
            if let Ok(mut armed) = armed.try_borrow_mut() {
                *armed = previous;
            }
        });
    }
}

/// Arms `budget` on this thread for the life of the returned guard.
pub fn arm(budget: FaultBudget) -> Armed {
    Armed {
        previous: ARMED.replace(Some(budget)),
        _thread: PhantomData,
    }
}

/// Whether a ledger is armed on this thread. Inside a ledger call (a panic
/// hook of one of its panics) the ledger is armed.
pub fn armed() -> bool {
    ARMED.with(|armed| armed.try_borrow().map_or(true, |armed| armed.is_some()))
}

/// A copy of the armed ledger, if any, for a report; `None` inside a ledger
/// call (a panic hook of one of its panics), as `fault_log::peek` does.
pub fn peek() -> Option<FaultBudget> {
    ARMED.with(|armed| armed.try_borrow().ok().and_then(|armed| armed.clone()))
}

/// [`FaultBudget::request`] on the armed ledger; [`Decision::Granted`] when
/// none is armed, so an unbudgeted run applies its faults as before.
pub fn request(node: usize, fault: Fault, lifetime: Lifetime) -> Decision {
    ARMED.with_borrow_mut(|armed| {
        armed.as_mut().map_or(Decision::Granted, |budget| {
            budget.request(node, fault, lifetime)
        })
    })
}

/// [`FaultBudget::healed`] on the armed ledger; nothing when none is armed.
pub fn healed(node: usize, fault: Fault) {
    ARMED.with_borrow_mut(|armed| {
        if let Some(budget) = armed.as_mut() {
            budget.healed(node, fault);
        }
    });
}

/// [`FaultBudget::enter`] on the armed ledger; nothing when none is armed.
/// The panic comes after the ledger is released, so a panic hook can read it
/// ([`peek`]).
pub fn enter(phase: Phase) {
    let failure = ARMED.with_borrow_mut(|armed| {
        armed
            .as_mut()
            .and_then(|budget| budget.transition(phase).err())
    });
    if let Some(failure) = failure {
        panic!("{failure}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const fn temporary(millis: u64) -> Lifetime {
        Lifetime::Temporary {
            heal_by: Duration::from_millis(millis),
        }
    }

    /// Four validators, one tolerated fault, the barrier at 10 s.
    fn budget() -> FaultBudget {
        FaultBudget::new(4, 1).with_barrier(Duration::from_secs(10))
    }

    /// The message of the panic `f` raises.
    fn panic_message(f: impl FnOnce()) -> String {
        let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("it panics");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
            .expect("a message")
    }

    #[test]
    fn before_gst_temporary_faults_beyond_f_are_granted_and_heal() {
        let mut budget = budget();
        assert_eq!(
            budget.request(0, Fault::Crashed, temporary(3_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Clogged, temporary(9_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(2, Fault::Slowed, temporary(10_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(2, Fault::Partitioned, temporary(5_000)),
            Decision::Granted
        );
        assert_eq!(budget.faulty(), 3);
        assert_eq!(budget.faults(2), vec![Fault::Slowed, Fault::Partitioned]);

        budget.healed(0, Fault::Crashed);
        budget.healed(1, Fault::Clogged);
        budget.healed(2, Fault::Slowed);
        budget.healed(2, Fault::Partitioned);
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
        assert_eq!(budget.faulty(), 0);
        assert_eq!((budget.granted(), budget.refused()), (4, 0));
    }

    #[test]
    fn a_temporary_fault_that_heals_after_the_barrier_is_refused() {
        let mut budget = budget();
        assert_eq!(
            budget.request(0, Fault::Clogged, temporary(10_001)),
            Decision::Refused(Refusal::HealAfterBarrier {
                heal_by: Duration::from_millis(10_001),
                barrier: Duration::from_secs(10),
            })
        );
        assert_eq!(budget.faulty(), 0);
        assert_eq!(budget.refused(), 1);

        // Without a deadline, any heal time is granted.
        let mut open = FaultBudget::new(4, 1);
        assert_eq!(
            open.request(0, Fault::Clogged, temporary(60_000)),
            Decision::Granted
        );
    }

    #[test]
    fn persistent_faults_stay_within_f_before_gst() {
        let mut budget = budget();
        assert_eq!(
            budget.request(3, Fault::Byzantine, Lifetime::Persistent),
            Decision::Granted
        );
        // The Byzantine validator may also be slowed: it is counted once.
        assert_eq!(
            budget.request(3, Fault::Slowed, Lifetime::Persistent),
            Decision::Granted
        );
        assert_eq!(
            budget.request(0, Fault::Crashed, Lifetime::Persistent),
            Decision::Refused(Refusal::ExceedsFaultBudget { faulty: 2, f: 1 })
        );
        // A temporary fault on another validator is still granted.
        assert_eq!(
            budget.request(0, Fault::Crashed, temporary(2_000)),
            Decision::Granted
        );
        assert_eq!(budget.faulty(), 2);
    }

    #[test]
    fn the_measured_window_grants_faults_within_f_only() {
        let mut budget = budget();
        assert_eq!(
            budget.request(3, Fault::Byzantine, Lifetime::Persistent),
            Decision::Granted
        );
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
        // More faults on the faulty validator still count once.
        assert_eq!(
            budget.request(3, Fault::Clogged, temporary(40_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Slowed, temporary(40_000)),
            Decision::Refused(Refusal::ExceedsFaultBudget { faulty: 2, f: 1 })
        );
        assert_eq!(budget.faulty(), 1);
        assert_eq!((budget.granted(), budget.refused()), (2, 1));
    }

    #[test]
    fn without_a_byzantine_validator_the_window_grants_one_fault() {
        let mut budget = budget();
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
        assert_eq!(
            budget.request(2, Fault::Crashed, temporary(40_000)),
            Decision::Granted
        );
        assert!(matches!(
            budget.request(0, Fault::Clogged, temporary(40_000)),
            Decision::Refused(Refusal::ExceedsFaultBudget { .. })
        ));
    }

    #[test]
    fn the_heal_barrier_grants_nothing() {
        let mut budget = budget();
        budget.enter(Phase::HealBarrier);
        assert_eq!(
            budget.request(0, Fault::Slowed, temporary(1)),
            Decision::Refused(Refusal::HealBarrierActive)
        );
        assert_eq!(
            budget.request(0, Fault::Byzantine, Lifetime::Persistent),
            Decision::Refused(Refusal::HealBarrierActive)
        );
    }

    #[test]
    fn an_unhealed_temporary_fault_stops_the_measured_window() {
        let mut budget = budget();
        assert_eq!(
            budget.request(2, Fault::Slowed, temporary(4_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Partitioned, temporary(4_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Clogged, temporary(4_000)),
            Decision::Granted
        );
        budget.enter(Phase::HealBarrier);
        // The first unhealed fault in (node, fault) order is named.
        assert_eq!(
            budget.barrier(),
            Err(BarrierError::Unhealed {
                node: 1,
                fault: Fault::Clogged
            })
        );
        let message = panic_message(|| budget.clone().enter(Phase::MeasuredProgress));
        assert_eq!(
            message,
            "fault budget: validator 1 still clogged at the heal barrier"
        );
        budget.healed(1, Fault::Clogged);
        budget.healed(1, Fault::Partitioned);
        assert_eq!(
            budget.barrier(),
            Err(BarrierError::Unhealed {
                node: 2,
                fault: Fault::Slowed
            })
        );
        budget.healed(2, Fault::Slowed);
        budget.enter(Phase::MeasuredProgress);
    }

    #[test]
    fn too_many_persistent_faults_stop_the_measured_window() {
        // No sequence of requests leaves more than f persistent faults, so the
        // check guards the ledger itself; build such a ledger directly.
        let mut budget = FaultBudget::new(4, 1);
        budget
            .active
            .insert((0, Fault::Crashed), Lifetime::Persistent);
        budget
            .active
            .insert((1, Fault::Crashed), Lifetime::Persistent);
        budget.enter(Phase::HealBarrier);
        assert_eq!(
            budget.barrier(),
            Err(BarrierError::ExceedsFaultBudget { faulty: 2, f: 1 })
        );
        let message = panic_message(|| budget.enter(Phase::MeasuredProgress));
        assert_eq!(
            message,
            "fault budget: 2 validators still faulty at the heal barrier, above f=1"
        );
    }

    #[test]
    fn safety_only_grants_everything() {
        let mut budget = budget();
        budget.enter(Phase::SafetyOnly);
        for node in 0..4 {
            assert_eq!(
                budget.request(node, Fault::Crashed, Lifetime::Persistent),
                Decision::Granted
            );
        }
        assert_eq!(
            budget.request(0, Fault::Clogged, temporary(60_000)),
            Decision::Granted
        );
        assert_eq!(budget.faulty(), 4);
        assert_eq!(budget.barrier(), Ok(()));
    }

    #[test]
    fn only_the_listed_transitions_are_allowed() {
        let allowed = [
            (Phase::PreGst, Phase::HealBarrier),
            (Phase::HealBarrier, Phase::MeasuredProgress),
            (Phase::PreGst, Phase::SafetyOnly),
        ];
        let phases = [
            Phase::PreGst,
            Phase::HealBarrier,
            Phase::MeasuredProgress,
            Phase::SafetyOnly,
        ];
        for from in phases {
            for to in phases {
                let mut budget = budget();
                budget.phase = from;
                if allowed.contains(&(from, to)) {
                    budget.enter(to);
                    assert_eq!(budget.phase(), to);
                } else {
                    let message = panic_message(|| budget.enter(to));
                    assert_eq!(
                        message,
                        format!("fault budget: no transition from {from} to {to}")
                    );
                }
            }
        }
    }

    #[test]
    fn misuse_panics_with_a_named_message() {
        assert_eq!(
            panic_message(|| {
                let _ = budget().request(4, Fault::Slowed, temporary(1));
            }),
            "fault budget: validator 4 is not one of 4"
        );
        assert_eq!(
            panic_message(|| {
                budget().faults(4);
            }),
            "fault budget: validator 4 is not one of 4"
        );
        assert_eq!(
            panic_message(|| {
                let _ = budget().request(1, Fault::Byzantine, temporary(1));
            }),
            "fault budget: a byzantine validator 1 stays byzantine"
        );
        assert_eq!(
            panic_message(|| {
                let mut budget = budget();
                let _ = budget.request(1, Fault::Byzantine, Lifetime::Persistent);
                budget.healed(1, Fault::Byzantine);
            }),
            "fault budget: a byzantine validator 1 never heals"
        );
        assert_eq!(
            panic_message(|| {
                FaultBudget::new(1, 1);
            }),
            "fault budget: f=1 must be below n=1"
        );
    }

    #[test]
    fn healing_a_clear_fault_does_nothing_and_a_persistent_fault_stays_persistent() {
        let mut budget = budget();
        budget.healed(0, Fault::Crashed);
        assert_eq!(budget, self::budget());
        assert_eq!(
            budget.request(0, Fault::Crashed, Lifetime::Persistent),
            Decision::Granted
        );
        assert_eq!(
            budget.request(0, Fault::Crashed, temporary(1_000)),
            Decision::Granted
        );
        assert_eq!(budget.active[&(0, Fault::Crashed)], Lifetime::Persistent);
        assert_eq!(
            budget.request(1, Fault::Clogged, temporary(1_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Clogged, temporary(2_000)),
            Decision::Granted
        );
        assert_eq!(
            budget.request(1, Fault::Clogged, temporary(500)),
            Decision::Granted
        );
        assert_eq!(budget.active[&(1, Fault::Clogged)], temporary(2_000));
    }

    #[test]
    fn a_persistent_fault_survives_a_heal() {
        let mut budget = budget();
        assert_eq!(
            budget.request(0, Fault::Slowed, Lifetime::Persistent),
            Decision::Granted
        );
        assert_eq!(
            budget.request(0, Fault::Slowed, temporary(1_000)),
            Decision::Granted
        );
        budget.healed(0, Fault::Slowed);
        assert_eq!(budget.active[&(0, Fault::Slowed)], Lifetime::Persistent);
        assert_eq!(budget.faulty(), 1);
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
        assert_eq!(
            budget.request(1, Fault::Clogged, Lifetime::Persistent),
            Decision::Refused(Refusal::ExceedsFaultBudget { faulty: 2, f: 1 })
        );
    }

    /// A panic hook of a failed barrier reads the ledger as it was: the panic
    /// comes after the armed ledger is released, so the hook does not panic
    /// again.
    #[test]
    fn a_panic_hook_reads_the_ledger_of_a_failed_barrier() {
        thread_local! {
            static SEEN: RefCell<Option<(bool, Option<FaultBudget>)>> =
                const { RefCell::new(None) };
        }
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {
            SEEN.with_borrow_mut(|seen| *seen = Some((armed(), peek())));
        }));
        let mut ledger = budget();
        assert_eq!(
            ledger.request(1, Fault::Clogged, temporary(1_000)),
            Decision::Granted
        );
        let result = {
            let _armed = arm(ledger);
            enter(Phase::HealBarrier);
            std::panic::catch_unwind(|| enter(Phase::MeasuredProgress))
        };
        std::panic::set_hook(previous);
        assert!(result.is_err());
        let (was_armed, seen) = SEEN.take().expect("the hook ran");
        let seen = seen.expect("the hook read the ledger");
        assert!(was_armed);
        assert_eq!(seen.phase(), Phase::HealBarrier);
        assert_eq!(seen.faults(1), vec![Fault::Clogged]);
    }

    #[test]
    fn edge_ledgers_hold_their_rules() {
        let mut strict = FaultBudget::new(4, 0);
        assert_eq!(
            strict.request(2, Fault::Crashed, Lifetime::Persistent),
            Decision::Refused(Refusal::ExceedsFaultBudget { faulty: 1, f: 0 })
        );
        assert_eq!(
            strict.request(2, Fault::Crashed, temporary(1)),
            Decision::Granted
        );
        assert_eq!(
            panic_message(|| {
                FaultBudget::new(0, 0);
            }),
            "fault budget: f=0 must be below n=0"
        );
        assert_eq!(
            panic_message(|| budget().healed(4, Fault::Slowed)),
            "fault budget: validator 4 is not one of 4"
        );
    }

    #[test]
    fn a_ledger_summarizes_itself() {
        let mut budget = budget();
        assert_eq!(
            budget.request(3, Fault::Byzantine, Lifetime::Persistent),
            Decision::Granted
        );
        assert!(matches!(
            budget.request(0, Fault::Crashed, Lifetime::Persistent),
            Decision::Refused(_)
        ));
        assert_eq!(
            budget.to_string(),
            "phase=pre-gst faulty=1/4 f=1 granted=1 refused=1"
        );
    }

    #[test]
    fn unarmed_helpers_do_nothing() {
        assert!(!armed());
        assert_eq!(
            request(9, Fault::Byzantine, temporary(1)),
            Decision::Granted
        );
        healed(9, Fault::Byzantine);
        enter(Phase::MeasuredProgress);
        assert_eq!(peek(), None);
    }

    #[test]
    fn armed_helpers_reach_the_ledger_until_the_guard_drops() {
        {
            let _armed = arm(budget());
            assert!(armed());
            assert_eq!(
                request(0, Fault::Crashed, temporary(2_000)),
                Decision::Granted
            );
            assert!(matches!(
                request(1, Fault::Clogged, temporary(20_000)),
                Decision::Refused(Refusal::HealAfterBarrier { .. })
            ));
            healed(0, Fault::Crashed);
            enter(Phase::HealBarrier);
            enter(Phase::MeasuredProgress);
            let ledger = peek().expect("armed");
            assert_eq!(ledger.phase(), Phase::MeasuredProgress);
            assert_eq!((ledger.granted(), ledger.refused()), (1, 1));
        }
        assert!(!armed());
        assert_eq!(peek(), None);
    }

    #[test]
    fn a_panic_disarms_the_ledger_and_restores_the_previous_one() {
        let outer = arm(FaultBudget::new(7, 2));
        let message = panic_message(|| {
            let _inner = arm(budget());
            assert_eq!(
                request(0, Fault::Slowed, temporary(1_000)),
                Decision::Granted
            );
            enter(Phase::HealBarrier);
            enter(Phase::MeasuredProgress);
        });
        assert_eq!(
            message,
            "fault budget: validator 0 still slowed at the heal barrier"
        );
        assert_eq!(peek(), Some(FaultBudget::new(7, 2)));
        drop(outer);
        assert!(!armed());
    }
}

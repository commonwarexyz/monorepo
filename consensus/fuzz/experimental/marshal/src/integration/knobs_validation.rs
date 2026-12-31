//! The liveness-safe Marshal knob values against the claim of their class
//! (`src/marshal/end_to_end/knobs.rs`): on the harness network, a disrupter
//! run whose knobs are liveness-safe keeps every liveness check. A case runs
//! one knob plan ([`knobs::force`]) on one marshal stack in one engine mode on
//! one of two networks:
//!
//! - connected: four validators, one of them the Byzantine disrupter. The
//!   run must make its progress;
//! - split then heal: the four validators split into two pairs until GST.
//!   Neither pair is a quorum, so no block finalizes before GST and the run
//!   must make its progress after the heal.
//!
//! The plans are every liveness-safe value of every production knob of the
//! stack alone, the smallest and the largest liveness-safe value of each
//! engine timer and retention knob alone, and a pairwise set of those
//! extremes, of the production timers and counts and of both ends of each
//! resolver priority switch; each runs in every handoff at single-view and
//! three-view terms ([`MODES`]). A failed case names its plan's knob vectors;
//! a case whose run passed without reaching its checks, or without the plan,
//! fails as blind. The planted control claims an engine leader timeout of
//! 30 ms as liveness-safe ([`Pick::Planted`]), and the coding case must
//! report it; an aggressive resolver or shard plan makes its case check
//! safety only, and the case must report it as blind.
//!
//! The replay override: every target of the crate that does not draw a knob
//! plan fails at its start while [`KNOB_OVERRIDE_ENV`] is set. A process
//! reads the variable once, so the override runs in a child process of this
//! test binary. That a disrupter run builds its engines with the knobs the
//! override pins is a unit test of the crate (`end_to_end/knobs.rs`).

#![cfg(feature = "mocks")]

use crate::marshal::{
    MarshalDisrupterInput,
    end_to_end::{
        HeightOffset,
        app::ApplicationChoice,
        committee,
        knobs::{
            self, MarshalKnobPlan, PRODUCTION_SAFE, ProductionKnob, ProductionPlan,
            ProductionValue, RESOLVER_KNOBS, Records, SHARD_KNOBS, Stack,
        },
        seed_gen,
    },
    fuzz_marshal_coding_disrupter, fuzz_marshal_standard_disrupter,
    fuzz_marshal_standard_inline_disrupter,
};
use commonware_consensus::{
    Handoff,
    simplex::ForwardPolicy,
    types::{TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    N4F1C3, SimplexCertificateMock,
    knobs::{KNOB_OVERRIDE_ENV, Knob, KnobPlan, Pick},
    reach::{self, labels},
    strategy::StrategyChoice,
    utils::{Partition, SetPartition},
};
use commonware_utils::NZU32;
use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    panic::{self, AssertUnwindSafe},
    process::Command,
};

/// The engine modes of the cases: each handoff at single-view terms and at
/// three-view terms with a lookahead of three views.
const MODES: [(Handoff<()>, u32); 6] = [
    (Handoff::Wait, 1),
    (Handoff::Stage(()), 1),
    (Handoff::Vote(()), 1),
    (Handoff::Wait, 3),
    (Handoff::Stage(()), 3),
    (Handoff::Vote(()), 3),
];

/// The containers a case requires: four three-view terms.
const CONTAINERS: u64 = 12;

/// The two pairs {0, 1} and {2, 3} of [`SetPartition::N4`]: neither holds a
/// quorum of four validators.
const SPLIT: usize = 5;

/// The engine timer and retention knobs of the single-knob and pairwise
/// sets.
const ENGINE: [Knob; 4] = [
    Knob::LeaderTimeout,
    Knob::TimeoutRetry,
    Knob::FetchTimeout,
    Knob::ViewRetention,
];

/// The marshal stack of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Deferred,
    Inline,
    Coding,
}

impl Variant {
    const fn stack(self) -> Stack {
        match self {
            Self::Deferred | Self::Inline => Stack::Standard,
            Self::Coding => Stack::Coding,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Deferred => "deferred",
            Self::Inline => "inline",
            Self::Coding => "coding",
        }
    }

    /// Runs the variant's disrupter entry on `input`, on four validators.
    fn run(self, input: MarshalDisrupterInput) {
        let _committee = committee::force(N4F1C3);
        match self {
            Self::Deferred => fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(input),
            Self::Inline => fuzz_marshal_standard_inline_disrupter::<SimplexCertificateMock>(input),
            Self::Coding => fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(input),
        }
    }
}

/// The network of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    /// Connected from the start.
    Connected,
    /// The two pairs of [`SPLIT`] until GST, then connected.
    SplitThenHeal,
}

/// One validation run of a plan.
#[derive(Clone, Copy, Debug)]
struct Case {
    variant: Variant,
    network: Network,
    handoff: Handoff<()>,
    term: u32,
    /// The runtime tape is its eight bytes.
    seed: u64,
}

impl Case {
    /// The input of the case.
    fn input(&self) -> MarshalDisrupterInput {
        let term = u64::from(self.term);
        MarshalDisrupterInput {
            raw_bytes: self.seed.to_be_bytes().to_vec(),
            required_containers: CONTAINERS,
            term_length: TermLength::new(NZU32!(self.term)),
            optimistic_views: ViewDelta::new(if term == 1 { 0 } else { term }),
            handoff: self.handoff,
            height_offset: HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: false,
            degraded_victim: 3,
            partition: match self.network {
                Network::Connected => Partition::Connected,
                Network::SplitThenHeal => Partition::Static(SetPartition::n4(SPLIT)),
            },
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// The labels a passing run of the case under `plan` must have reached:
    /// its network, its liveness check, and the classes of the knobs the
    /// plan changes.
    fn witnesses(&self, plan: &MarshalKnobPlan) -> Vec<&'static str> {
        let mut witnesses = vec![
            match self.network {
                Network::Connected => labels::mode::PARTITION_CONNECTED,
                Network::SplitThenHeal => labels::mode::PARTITION_STATIC,
            },
            labels::oracle::LIVENESS_CHECKED,
        ];
        if !plan.knobs.is_default() {
            witnesses.push(labels::fault::KNOBS_SAFE);
        }
        let production = &plan.production;
        if !production.is_default() {
            witnesses.push(PRODUCTION_SAFE);
        }
        if production.changed().any(|knob| !knob.is_shard()) {
            witnesses.push(RESOLVER_KNOBS);
        }
        if production.changed().any(ProductionKnob::is_shard) {
            witnesses.push(SHARD_KNOBS);
        }
        witnesses
    }

    /// Runs `plan` on the case. The error is why the run fails the class:
    /// its panic, or a check it passed without reaching (`blind:`).
    fn check(&self, plan: MarshalKnobPlan) -> Result<(), String> {
        let input = self.input();
        let _forced = knobs::force(plan);
        reach::reset();
        let result = panic::catch_unwind(AssertUnwindSafe(|| self.variant.run(input)));
        if let Err(payload) = result {
            return Err(panic_text(payload));
        }
        for label in self.witnesses(&plan) {
            if reach::count(label) > 0 {
                continue;
            }
            if label == labels::oracle::LIVENESS_CHECKED
                && reach::count(labels::oracle::LIVENESS_SAFETY_ONLY) > 0
            {
                return Err("blind: the run checked safety only".to_owned());
            }
            return Err(format!("blind: the run passed without {label}"));
        }
        Ok(())
    }

    /// [`Self::check`], the error naming the case and the plan's knob
    /// vectors.
    fn run(&self, plan: MarshalKnobPlan) -> Result<(), String> {
        self.check(plan)
            .map_err(|why| format!("{self} {plan}: {why}"))
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let network = match self.network {
            Network::Connected => "connected",
            Network::SplitThenHeal => "split_then_heal",
        };
        write!(
            f,
            "variant={} network={network} handoff={} term={} seed={}",
            self.variant.name(),
            name(self.handoff),
            self.term,
            self.seed
        )
    }
}

/// The name of `handoff`.
const fn name(handoff: Handoff<()>) -> &'static str {
    match handoff {
        Handoff::Wait => "wait",
        Handoff::Stage(()) => "stage",
        Handoff::Vote(()) => "vote",
    }
}

/// The text of a panic payload.
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
        })
        .unwrap_or_else(|| "<a panic without text>".to_owned())
}

/// Every plan of `plans` in every mode of [`MODES`] on `variant` and
/// `network`, each case on the next runtime seed.
fn cases(
    plans: &[MarshalKnobPlan],
    variant: Variant,
    network: Network,
) -> Vec<(MarshalKnobPlan, Case)> {
    plans
        .iter()
        .flat_map(|plan| MODES.map(|mode| (*plan, mode)))
        .zip(0..)
        .map(|((plan, (handoff, term)), seed)| {
            let case = Case {
                variant,
                network,
                handoff,
                term,
                seed,
            };
            (plan, case)
        })
        .collect()
}

/// Runs every case of `plans` on `variant` and `network` ([`cases`]) and
/// panics with every failed one.
fn sweep(plans: &[MarshalKnobPlan], variant: Variant, network: Network) {
    let cases = cases(plans, variant, network);
    assert!(!cases.is_empty());
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|(plan, case)| case.run(*plan).err())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases fail the liveness-safe class:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// The plan with the production knobs of `production` and the default
/// engine knobs.
const fn production(production: ProductionPlan) -> MarshalKnobPlan {
    MarshalKnobPlan {
        knobs: KnobPlan::DEFAULT,
        production,
    }
}

/// Every liveness-safe value of every production knob of `stack` alone, and
/// both extremes of every [`ENGINE`] knob alone.
fn single_knob_plans(stack: Stack) -> Vec<MarshalKnobPlan> {
    let production_plans = stack.knobs().iter().flat_map(|knob| {
        let (safe, _) = knob.counts();
        (0..safe).map(|index| production(ProductionPlan::DEFAULT.with(*knob, Pick::Safe(index))))
    });
    let engine_plans = ENGINE.into_iter().flat_map(|knob| {
        engine_extremes(knob).map(|pick| MarshalKnobPlan {
            knobs: KnobPlan::DEFAULT.with(knob, pick),
            production: ProductionPlan::DEFAULT,
        })
    });
    production_plans.chain(engine_plans).collect()
}

/// The liveness-safe picks of the engine knob `knob` with its smallest and
/// its largest value.
fn engine_extremes(knob: Knob) -> [Pick; 2] {
    let (safe, _) = knob.counts();
    let raw = |pick: &Pick| knob.value(*pick).raw().expect("a timer or a count");
    let smallest = (0..safe).map(Pick::Safe).min_by_key(raw);
    let largest = (0..safe).map(Pick::Safe).max_by_key(raw);
    [
        smallest.expect("a liveness-safe value"),
        largest.expect("a liveness-safe value"),
    ]
}

/// The order of the values of a production timer or count; the record
/// floor is below every record count, as the floor of a lookahead the
/// shard engine accepts is at most the default.
fn production_order(value: ProductionValue) -> u128 {
    match value {
        ProductionValue::Time(duration) => duration.as_millis(),
        ProductionValue::Count(count) | ProductionValue::Records(Records::Count(count)) => {
            count.get() as u128
        }
        ProductionValue::Records(Records::Floor) => 0,
        ProductionValue::Switch(_) => unreachable!("a switch has no order"),
    }
}

/// The liveness-safe picks of the production knob `knob` with its smallest
/// and its largest value.
fn production_extremes(knob: ProductionKnob) -> [Pick; 2] {
    let (safe, _) = knob.counts();
    let order = |pick: &Pick| production_order(knob.value(*pick));
    let smallest = (0..safe).map(Pick::Safe).min_by_key(order);
    let largest = (0..safe).map(Pick::Safe).max_by_key(order);
    [
        smallest.expect("a liveness-safe value"),
        largest.expect("a liveness-safe value"),
    ]
}

/// A knob of the pairwise set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Factor {
    Engine(Knob),
    Production(ProductionKnob),
}

/// Whether `knob` is a resolver priority switch.
const fn is_switch(knob: ProductionKnob) -> bool {
    matches!(
        knob,
        ProductionKnob::PriorityRequests | ProductionKnob::PriorityResponses
    )
}

impl Factor {
    /// The two ends of the factor: the smallest and the largest liveness-safe
    /// value, or a switch off (its default) and on.
    fn extremes(self) -> [Pick; 2] {
        match self {
            Self::Engine(knob) => engine_extremes(knob),
            Self::Production(knob) if is_switch(knob) => [Pick::Default, Pick::Safe(0)],
            Self::Production(knob) => production_extremes(knob),
        }
    }

    /// The end `plan` holds, if it holds one.
    fn end(self, plan: &MarshalKnobPlan) -> Option<usize> {
        let pick = self.pick(plan);
        self.extremes().iter().position(|end| *end == pick)
    }

    fn set(self, plan: MarshalKnobPlan, pick: Pick) -> MarshalKnobPlan {
        match self {
            Self::Engine(knob) => MarshalKnobPlan {
                knobs: plan.knobs.with(knob, pick),
                ..plan
            },
            Self::Production(knob) => MarshalKnobPlan {
                production: plan.production.with(knob, pick),
                ..plan
            },
        }
    }

    fn pick(self, plan: &MarshalKnobPlan) -> Pick {
        match self {
            Self::Engine(knob) => plan.knobs.pick(knob),
            Self::Production(knob) => plan.production.pick(knob),
        }
    }
}

/// The knobs of the pairwise set of `stack`: the [`ENGINE`] knobs and every
/// production knob of the stack.
fn factors(stack: Stack) -> Vec<Factor> {
    ENGINE
        .into_iter()
        .map(Factor::Engine)
        .chain(stack.knobs().iter().map(|knob| Factor::Production(*knob)))
        .collect()
}

/// The pairs of ends of two factors `plan` holds, as `(a, b, end of a, end
/// of b)` with `a < b` indexes of `factors`.
fn held_pairs(factors: &[Factor], plan: &MarshalKnobPlan) -> Vec<(usize, usize, usize, usize)> {
    let ends: Vec<(usize, usize)> = factors
        .iter()
        .enumerate()
        .filter_map(|(index, factor)| factor.end(plan).map(|end| (index, end)))
        .collect();
    ends.iter()
        .enumerate()
        .flat_map(|(i, (a, x))| ends[i + 1..].iter().map(move |(b, y)| (*a, *b, *x, *y)))
        .collect()
}

/// The pairwise set of `stack`: plans that set three knobs of [`factors`] to
/// ends and together hold every pair of ends of two of them; a switch the
/// plan does not set holds its default end. Built greedily: each row is the
/// first that holds the most pairs no earlier row holds.
fn pairwise_set(stack: Stack) -> Vec<MarshalKnobPlan> {
    let factors = factors(stack);
    let count = factors.len();
    let mut open = BTreeSet::new();
    for a in 0..count {
        for b in a + 1..count {
            for ends in 0..4 {
                open.insert((a, b, ends & 1, ends >> 1));
            }
        }
    }
    let mut rows = Vec::new();
    while !open.is_empty() {
        let mut best: Option<(usize, MarshalKnobPlan)> = None;
        for a in 0..count {
            for b in a + 1..count {
                for c in b + 1..count {
                    for ends in 0..8 {
                        let plan = [(a, ends & 1), (b, (ends >> 1) & 1), (c, ends >> 2)]
                            .iter()
                            .fold(MarshalKnobPlan::DEFAULT, |plan, (factor, end)| {
                                let factor = factors[*factor];
                                factor.set(plan, factor.extremes()[*end])
                            });
                        let held = held_pairs(&factors, &plan)
                            .into_iter()
                            .filter(|pair| open.contains(pair))
                            .count();
                        if best.is_none_or(|(most, _)| held > most) {
                            best = Some((held, plan));
                        }
                    }
                }
            }
        }
        let (_, plan) = best.expect("a row");
        for pair in held_pairs(&factors, &plan) {
            open.remove(&pair);
        }
        rows.push(plan);
    }
    rows
}

/// The pairwise cases of each stack hold every pair of ends of two of its
/// knobs in every mode of [`MODES`], each plan changes one to three knobs to
/// liveness-safe values, and each set has fewer plans than there are such
/// pairs.
#[test]
fn the_pairwise_cases_hold_every_pair_of_extremes_in_every_mode() {
    for variant in [Variant::Deferred, Variant::Coding] {
        let stack = variant.stack();
        let factors = factors(stack);
        assert!(
            factors
                .iter()
                .any(|factor| matches!(factor, Factor::Production(knob) if is_switch(*knob))),
            "{stack:?}"
        );
        let set = pairwise_set(stack);
        let mut held = HashSet::new();
        for (plan, case) in cases(&set, variant, Network::Connected) {
            assert!(plan.is_liveness_safe(), "{plan}");
            let changed = plan.knobs.changed().count() + plan.production.changed().count();
            assert!((1..=3).contains(&changed), "{plan}");
            for (a, b, x, y) in held_pairs(&factors, &plan) {
                let (a, b) = (factors[a], factors[b]);
                held.insert((
                    a,
                    a.extremes()[x],
                    b,
                    b.extremes()[y],
                    name(case.handoff),
                    case.term,
                ));
            }
        }
        for (i, a) in factors.iter().enumerate() {
            for b in &factors[i + 1..] {
                for x in a.extremes() {
                    for y in b.extremes() {
                        for (handoff, term) in MODES {
                            assert!(
                                held.contains(&(*a, x, *b, y, name(handoff), term)),
                                "{stack:?}: {a:?}={x:?} {b:?}={y:?} {handoff:?} {term}"
                            );
                        }
                    }
                }
            }
        }
        let knob_pairs = factors.len() * (factors.len() - 1) / 2;
        assert!(set.len() < knob_pairs * 4, "{stack:?}: {}", set.len());
    }
}

/// The extremes are distinct liveness-safe values, the smaller first, and
/// every liveness-safe value of a knob lies between them.
#[test]
fn the_extremes_are_the_ends_of_each_safe_table() {
    for knob in ENGINE {
        let [low, high] =
            engine_extremes(knob).map(|pick| knob.value(pick).raw().expect("a value"));
        assert!(low < high, "{knob}");
        let (safe, _) = knob.counts();
        for index in 0..safe {
            let value = knob.value(Pick::Safe(index)).raw().expect("a value");
            assert!((low..=high).contains(&value), "{knob}");
        }
    }
    for factor in factors(Stack::Coding) {
        let Factor::Production(knob) = factor else {
            continue;
        };
        if is_switch(knob) {
            assert_eq!(knob.value(Pick::Default), ProductionValue::Switch(false));
            assert_eq!(knob.value(Pick::Safe(0)), ProductionValue::Switch(true));
            continue;
        }
        let [low, high] = production_extremes(knob).map(|pick| production_order(knob.value(pick)));
        assert!(low < high, "{knob}");
        let (safe, _) = knob.counts();
        for index in 0..safe {
            let value = production_order(knob.value(Pick::Safe(index)));
            assert!((low..=high).contains(&value), "{knob}");
        }
    }
}

/// Every single-knob plan of a stack changes one knob of the stack to a
/// liveness-safe value, and every liveness-safe production value of the
/// stack is one of them.
#[test]
fn the_single_knob_plans_hold_every_safe_production_value() {
    for stack in [Stack::Standard, Stack::Coding] {
        let plans = single_knob_plans(stack);
        let mut seen = HashSet::new();
        for plan in &plans {
            assert!(plan.is_liveness_safe(), "{plan}");
            let changed = plan.knobs.changed().count() + plan.production.changed().count();
            assert_eq!(changed, 1, "{plan}");
            for knob in plan.production.changed() {
                assert!(stack.knobs().contains(&knob), "{stack:?}: {plan}");
                seen.insert((knob, plan.production.pick(knob)));
            }
        }
        for knob in stack.knobs() {
            for index in 0..knob.counts().0 {
                assert!(
                    seen.contains(&(*knob, Pick::Safe(index))),
                    "{stack:?}: {knob}"
                );
            }
        }
    }
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_keeps_the_deferred_connected_run_live() {
    sweep(
        &single_knob_plans(Stack::Standard),
        Variant::Deferred,
        Network::Connected,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_heals_the_deferred_split_run() {
    sweep(
        &single_knob_plans(Stack::Standard),
        Variant::Deferred,
        Network::SplitThenHeal,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_keeps_the_inline_connected_run_live() {
    sweep(
        &single_knob_plans(Stack::Standard),
        Variant::Inline,
        Network::Connected,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_heals_the_inline_split_run() {
    sweep(
        &single_knob_plans(Stack::Standard),
        Variant::Inline,
        Network::SplitThenHeal,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_keeps_the_coding_connected_run_live() {
    sweep(
        &single_knob_plans(Stack::Coding),
        Variant::Coding,
        Network::Connected,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn every_liveness_safe_value_heals_the_coding_split_run() {
    sweep(
        &single_knob_plans(Stack::Coding),
        Variant::Coding,
        Network::SplitThenHeal,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_keeps_the_standard_connected_runs_live() {
    let set = pairwise_set(Stack::Standard);
    sweep(&set, Variant::Deferred, Network::Connected);
    sweep(&set, Variant::Inline, Network::Connected);
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_heals_the_standard_split_runs() {
    let set = pairwise_set(Stack::Standard);
    sweep(&set, Variant::Deferred, Network::SplitThenHeal);
    sweep(&set, Variant::Inline, Network::SplitThenHeal);
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_keeps_the_coding_connected_run_live() {
    sweep(
        &pairwise_set(Stack::Coding),
        Variant::Coding,
        Network::Connected,
    );
}

#[commonware_macros::test_group("slow")]
#[test]
fn the_pairwise_set_heals_the_coding_split_run() {
    sweep(
        &pairwise_set(Stack::Coding),
        Variant::Coding,
        Network::SplitThenHeal,
    );
}

/// The planted case: an engine leader timeout of 30 ms, claimed
/// liveness-safe ([`Pick::Planted`]), on the coding connected run. Under it
/// the coding engines finalize no block on the harness network.
fn planted_case() -> (MarshalKnobPlan, Case) {
    let case = Case {
        variant: Variant::Coding,
        network: Network::Connected,
        handoff: Handoff::Wait,
        term: 1,
        seed: 1,
    };
    let plan = MarshalKnobPlan {
        knobs: KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Planted(30)),
        production: ProductionPlan::DEFAULT,
    };
    (plan, case)
}

/// Planted fault: the planted leader timeout must fail the coding case's
/// liveness check; the healthy side is the same case at the default plan.
#[test]
fn a_planted_leader_timeout_fails_the_coding_connected_case() {
    let (plan, case) = planted_case();
    case.check(MarshalKnobPlan::DEFAULT)
        .expect("the default plan passes the connected case");
    assert!(plan.is_liveness_safe(), "{plan}");
    let failure = case.check(plan).expect_err("the planted timeout must fail");
    assert!(
        failure.starts_with("marshal: no post-GST progress"),
        "{failure}"
    );
}

/// Planted blindness: an aggressive production plan on `case`, filed as
/// what it is, makes the run check safety only, so the case reports it as
/// blind; the healthy side is the same case at the default plan.
fn check_blind(case: Case, plan: MarshalKnobPlan) {
    assert!(!plan.is_liveness_safe(), "{plan}");
    case.check(MarshalKnobPlan::DEFAULT)
        .expect("the default plan passes the case");
    let failure = case.check(plan).expect_err("a safety-only run is blind");
    assert!(
        failure.starts_with("blind: the run checked safety only"),
        "{failure}"
    );
}

/// The aggressive resolver fetch timeout (100 ms) on the deferred connected
/// case.
#[test]
fn an_aggressive_resolver_plan_is_blind_on_the_deferred_case() {
    check_blind(
        PINNED_CASE,
        production(ProductionPlan::DEFAULT.with(ProductionKnob::FetchTimeout, Pick::Aggressive(0))),
    );
}

/// The aggressive shard peer buffer (2) on the coding connected case.
#[test]
fn an_aggressive_shard_plan_is_blind_on_the_coding_case() {
    let (_, case) = planted_case();
    check_blind(
        case,
        production(
            ProductionPlan::DEFAULT.with(ProductionKnob::PeerBufferSize, Pick::Aggressive(0)),
        ),
    );
}

/// Set in a child process's environment, so the child tests run only there.
const CHILD_ENV: &str = "MARSHAL_KNOBS_VALIDATION_TEST_CHILD";

/// The override every target of the classification child reads: a name no
/// knob has, so a target that parses the variable fails on it.
const BAD_PIN: &str = "leadr_timeout=250ms";

/// The disrupter targets: the targets whose runs draw the knob plan and pin
/// the override on it.
const KNOB_TARGETS: [&str; 21] = [
    "exp_marshal_e2e_coding_cert_mock_compound",
    "exp_marshal_e2e_coding_cert_mock_disrupter",
    "exp_marshal_e2e_coding_cert_mock_disrupter_clog",
    "exp_marshal_e2e_coding_cert_mock_disrupter_crash",
    "exp_marshal_e2e_coding_cert_mock_multi_epoch",
    "exp_marshal_e2e_standard_deferred_bls12381_vrf_disrupter",
    "exp_marshal_e2e_standard_deferred_cert_mock_compound",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_clog",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_crash",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_ring_compound",
    "exp_marshal_e2e_standard_deferred_cert_mock_disrupter_slow",
    "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
    "exp_marshal_e2e_standard_deferred_ed25519_disrupter",
    "exp_marshal_e2e_standard_inline_cert_mock_compound",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_crash",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_ring_compound",
    "exp_marshal_e2e_standard_inline_cert_mock_disrupter_slow",
];

/// The deferred connected case at single-view terms.
const PINNED_CASE: Case = Case {
    variant: Variant::Deferred,
    network: Network::Connected,
    handoff: Handoff::Wait,
    term: 1,
    seed: 0,
};

/// The [`CHILD_ENV`] value that starts only the targets that reject the
/// override.
const REJECTING: &str = "rejecting";

/// The entry of the classification child, a no-op outside it: the empty
/// input of every target of the crate's seed registry under the override,
/// each printing `target <name> <first line of its panic>`. With
/// [`CHILD_ENV`] set to [`REJECTING`] it starts only the targets outside
/// [`KNOB_TARGETS`].
#[test]
fn a_child_process_starts_every_target_under_the_override() {
    let Some(child) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    panic::set_hook(Box::new(|_| {}));
    for target in &seed_gen::TARGETS {
        if child == REJECTING && KNOB_TARGETS.contains(&target.name) {
            continue;
        }
        let outcome = panic::catch_unwind(|| (target.execute)(&[]));
        let line = match outcome {
            Ok(()) => "ran".to_owned(),
            Err(payload) => panic_text(payload).lines().next().unwrap_or("").to_owned(),
        };
        println!("target {} {line}", target.name);
    }
}

/// The standard output and standard error of the classification child,
/// started with [`CHILD_ENV`] set to `child` under the override `text`,
/// which must exit successfully.
fn child(child: &str, text: &str) -> (String, String) {
    let output = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "integration::knobs_validation::a_child_process_starts_every_target_under_the_override",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, child)
        .env(KNOB_OVERRIDE_ENV, text)
        .output()
        .expect("the child process runs");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "{child} {text:?}: {stdout}\n{stderr}"
    );
    (stdout, stderr)
}

/// Under an override, every target of the crate fails at its start: a
/// disrupter target on the override's text as it arms its knob plan, every
/// other target with the message naming the variable and the target. No
/// target runs. An empty override is set too: every target that applies no
/// knobs fails on it.
#[test]
fn every_target_applies_or_rejects_the_override() {
    let (stdout, stderr) = child("all", BAD_PIN);
    for target in &seed_gen::TARGETS {
        let prefix = format!("target {} ", target.name);
        let outcome = stdout
            .lines()
            .find_map(|line| line.split_once(&prefix).map(|(_, outcome)| outcome))
            .unwrap_or_else(|| panic!("{} printed nothing: {stdout}\n{stderr}", target.name));
        if KNOB_TARGETS.contains(&target.name) {
            assert!(
                outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV}={BAD_PIN:?}: ")),
                "{}: {outcome}",
                target.name
            );
        } else {
            assert!(
                outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV} is set, but target `"))
                    && outcome.ends_with("` does not apply knob overrides"),
                "{}: {outcome}",
                target.name
            );
        }
    }
    for name in KNOB_TARGETS {
        assert!(
            seed_gen::TARGETS.iter().any(|target| target.name == name),
            "{name} is not a target"
        );
    }
    let (stdout, stderr) = child(REJECTING, "");
    for target in &seed_gen::TARGETS {
        if KNOB_TARGETS.contains(&target.name) {
            continue;
        }
        let prefix = format!("target {} ", target.name);
        let outcome = stdout
            .lines()
            .find_map(|line| line.split_once(&prefix).map(|(_, outcome)| outcome))
            .unwrap_or_else(|| panic!("{} printed nothing: {stdout}\n{stderr}", target.name));
        assert!(
            outcome.starts_with(&format!("{KNOB_OVERRIDE_ENV} is set, but target `")),
            "{}: {outcome}",
            target.name
        );
    }
}

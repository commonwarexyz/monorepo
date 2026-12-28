//! The mode-to-liveness table the Simplex and Marshal end-to-end harnesses
//! share (`specs/mode-dependent-liveness.md`).
//!
//! A run either checks bounded progress after GST (or after a Twins prefix)
//! or checks safety only. Each harness normalizes its sampled modes into a
//! [`ModeLivenessInput`] and takes the decision from [`evaluate`], so every
//! shared axis follows one rule and names one reason.

use commonware_consensus::{
    Handoff,
    types::{TermLength, ViewDelta},
};

/// Why a run checks safety only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SafetyOnlyReason {
    /// The configuration has more faults than the committee tolerates.
    InvalidConfiguration,
    /// A Byzantine node withholds its blocks from some honest nodes.
    WithheldBlock,
    /// The honest application rejects some blocks.
    RejectingApplication,
    /// The run forges a block height, or its workload makes it safety-only.
    ForgedWorkload,
    /// An engine knob takes an aggressive value.
    AggressiveKnobs,
    /// A heterogeneous plan gives some honest engine an aggressive value.
    AggressiveHetero,
    /// Congestion outlasts GST.
    PersistentCongestion,
    /// A channel cut outlasts GST.
    PersistentChannelCut,
    /// A fault profile keeps some fault family past GST.
    PersistentFaultProfile,
    /// Marshal prunes completed epochs, which a lagging node without state
    /// sync cannot fetch again.
    CompletedEpochPruning,
    /// An early handoff vote under a scheduled non-cyclic elector with a
    /// Byzantine participant.
    EarlyVoteUnsafeElector,
}

/// Whether a run asserts bounded progress after GST or after a Twins prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LivenessDecision {
    /// A run that stalls after GST fails.
    Checked,
    /// The run checks safety only, for the reason given.
    SafetyOnly(SafetyOnlyReason),
}

impl LivenessDecision {
    /// Whether the run checks progress.
    pub const fn is_checked(&self) -> bool {
        matches!(self, Self::Checked)
    }
}

/// How a run's elector picks leaders after GST or after a Twins prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectorKind {
    /// A scheduled round robin over the participants, shuffled or not; a
    /// Byzantine-first-leader elector is round robin after its first term.
    Cyclic,
    /// An elector that derives each leader from the certificate that unlocks
    /// its view (`elector::Mode::early` is `None`, as for the VRF elector
    /// `elector::Random`): consensus never pipelines its handoffs, so no
    /// honest node casts an early vote, whatever the handoff.
    Dynamic,
    /// A scheduled elector that pipelines handoffs but does not rotate
    /// cyclically, so it does not bound how many consecutive terms an
    /// outgoing Byzantine leader can cost.
    ScheduledNonCyclic,
}

/// The sampled modes of one run that decide whether it checks progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeLivenessInput {
    /// Whether the committee tolerates the configuration's faults.
    pub configuration_valid: bool,
    /// The number of Byzantine participants.
    pub faults: u32,
    /// How the elector picks leaders.
    pub elector: ElectorKind,
    /// The run's own handoff decision.
    pub handoff: Handoff<()>,
    /// Whether some honest engine answers its handoffs with `Vote`, under its
    /// own settings.
    pub any_honest_votes_early: bool,
    /// The run's term length.
    pub term_length: TermLength,
    /// The run's optimistic lookahead.
    pub optimistic_views: ViewDelta,
    /// Whether every honest application accepts every valid block.
    pub accepting_application: bool,
    /// Whether the run forges a block height, or its workload makes it
    /// safety-only.
    pub forged_workload: bool,
    /// Whether a Byzantine node withholds its blocks from some honest nodes.
    pub withheld_block: bool,
    /// Whether every engine knob is liveness-safe.
    pub knobs_liveness_safe: bool,
    /// Whether the heterogeneous plan is liveness-safe.
    pub hetero_liveness_safe: bool,
    /// Whether no congestion outlasts GST.
    pub congestion_liveness_safe: bool,
    /// Whether no channel cut outlasts GST.
    pub channel_cut_liveness_safe: bool,
    /// Whether the fault profile lifts every fault family before GST.
    pub fault_profile_liveness_safe: bool,
    /// Whether Marshal prunes completed epochs.
    pub prune_completed_epochs: bool,
}

/// The liveness decision for `input`. The first matching rule decides:
///
/// 1. an invalid configuration;
/// 2. a withheld block;
/// 3. a rejecting application;
/// 4. a forged workload;
/// 5. an aggressive knob;
/// 6. an aggressive heterogeneous plan;
/// 7. congestion that outlasts GST;
/// 8. a channel cut that outlasts GST;
/// 9. a fault profile that outlasts GST;
/// 10. pruned completed epochs;
/// 11. a `Vote` handoff, run-wide or on some honest engine, under a
///     scheduled non-cyclic elector with at least one fault.
///
/// Every other run is checked. A dynamic elector never pipelines handoffs.
/// Under a cyclic elector with `faults`
/// Byzantine participants, at most `2 * faults` consecutive terms fail to
/// finalize under `Vote`: the Byzantine leader's and its honest successor's,
/// whose early vote can be stranded on an uncertified parent.
pub const fn evaluate(input: ModeLivenessInput) -> LivenessDecision {
    let reason = if !input.configuration_valid {
        SafetyOnlyReason::InvalidConfiguration
    } else if input.withheld_block {
        SafetyOnlyReason::WithheldBlock
    } else if !input.accepting_application {
        SafetyOnlyReason::RejectingApplication
    } else if input.forged_workload {
        SafetyOnlyReason::ForgedWorkload
    } else if !input.knobs_liveness_safe {
        SafetyOnlyReason::AggressiveKnobs
    } else if !input.hetero_liveness_safe {
        SafetyOnlyReason::AggressiveHetero
    } else if !input.congestion_liveness_safe {
        SafetyOnlyReason::PersistentCongestion
    } else if !input.channel_cut_liveness_safe {
        SafetyOnlyReason::PersistentChannelCut
    } else if !input.fault_profile_liveness_safe {
        SafetyOnlyReason::PersistentFaultProfile
    } else if input.prune_completed_epochs {
        SafetyOnlyReason::CompletedEpochPruning
    } else if (matches!(input.handoff, Handoff::Vote(())) || input.any_honest_votes_early)
        && matches!(input.elector, ElectorKind::ScheduledNonCyclic)
        && input.faults > 0
    {
        SafetyOnlyReason::EarlyVoteUnsafeElector
    } else {
        return LivenessDecision::Checked;
    };
    LivenessDecision::SafetyOnly(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZU32;

    const HANDOFFS: [Handoff<()>; 3] = [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

    const ELECTORS: [ElectorKind; 3] = [
        ElectorKind::Cyclic,
        ElectorKind::Dynamic,
        ElectorKind::ScheduledNonCyclic,
    ];

    /// A checked run: every axis at its liveness-safe value.
    fn checked(handoff: Handoff<()>, elector: ElectorKind) -> ModeLivenessInput {
        ModeLivenessInput {
            configuration_valid: true,
            faults: 1,
            elector,
            handoff,
            any_honest_votes_early: false,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            accepting_application: true,
            forged_workload: false,
            withheld_block: false,
            knobs_liveness_safe: true,
            hetero_liveness_safe: true,
            congestion_liveness_safe: true,
            channel_cut_liveness_safe: true,
            fault_profile_liveness_safe: true,
            prune_completed_epochs: false,
        }
    }

    /// The change to a checked run that triggers a rule.
    type Trigger = fn(&mut ModeLivenessInput);

    /// Each rule of rules 1 to 10 with the change to a checked run that
    /// triggers it, in precedence order.
    const RULES: [(SafetyOnlyReason, Trigger); 10] = [
        (SafetyOnlyReason::InvalidConfiguration, |m| {
            m.configuration_valid = false
        }),
        (SafetyOnlyReason::WithheldBlock, |m| m.withheld_block = true),
        (SafetyOnlyReason::RejectingApplication, |m| {
            m.accepting_application = false
        }),
        (SafetyOnlyReason::ForgedWorkload, |m| {
            m.forged_workload = true
        }),
        (SafetyOnlyReason::AggressiveKnobs, |m| {
            m.knobs_liveness_safe = false
        }),
        (SafetyOnlyReason::AggressiveHetero, |m| {
            m.hetero_liveness_safe = false
        }),
        (SafetyOnlyReason::PersistentCongestion, |m| {
            m.congestion_liveness_safe = false
        }),
        (SafetyOnlyReason::PersistentChannelCut, |m| {
            m.channel_cut_liveness_safe = false
        }),
        (SafetyOnlyReason::PersistentFaultProfile, |m| {
            m.fault_profile_liveness_safe = false
        }),
        (SafetyOnlyReason::CompletedEpochPruning, |m| {
            m.prune_completed_epochs = true
        }),
    ];

    /// Rule 11's trigger on a checked run: a `Vote` handoff under a
    /// scheduled non-cyclic elector with one fault.
    fn early_vote_unsafe(m: &mut ModeLivenessInput) {
        m.handoff = Handoff::Vote(());
        m.elector = ElectorKind::ScheduledNonCyclic;
        m.faults = 1;
    }

    #[test]
    fn every_reason_has_its_rule() {
        for handoff in HANDOFFS {
            for elector in ELECTORS {
                for (reason, trigger) in RULES {
                    let mut mode = checked(handoff, elector);
                    trigger(&mut mode);
                    assert_eq!(
                        evaluate(mode),
                        LivenessDecision::SafetyOnly(reason),
                        "{mode:?}"
                    );
                }
            }
        }
        let mut mode = checked(Handoff::Wait, ElectorKind::Cyclic);
        early_vote_unsafe(&mut mode);
        assert_eq!(
            evaluate(mode),
            LivenessDecision::SafetyOnly(SafetyOnlyReason::EarlyVoteUnsafeElector)
        );
    }

    #[test]
    fn an_earlier_rule_wins() {
        let triggers: Vec<(SafetyOnlyReason, Trigger)> = RULES
            .into_iter()
            .chain([(
                SafetyOnlyReason::EarlyVoteUnsafeElector,
                early_vote_unsafe as Trigger,
            )])
            .collect();
        for (i, (first, earlier)) in triggers.iter().enumerate() {
            for (_, later) in &triggers[i + 1..] {
                let mut mode = checked(Handoff::Wait, ElectorKind::Cyclic);
                later(&mut mode);
                earlier(&mut mode);
                assert_eq!(
                    evaluate(mode),
                    LivenessDecision::SafetyOnly(*first),
                    "{mode:?}"
                );
            }
        }
    }

    /// Rule 11 needs an early vote, a scheduled non-cyclic elector and a
    /// fault: a `Vote` handoff run-wide or on one honest engine counts, and
    /// dropping any one of the three leaves the run checked. A cyclic or a
    /// dynamic elector keeps every early-vote run checked.
    #[test]
    fn early_votes_are_safety_only_only_under_an_unsafe_elector() {
        let unsafe_elector = LivenessDecision::SafetyOnly(SafetyOnlyReason::EarlyVoteUnsafeElector);
        for handoff in HANDOFFS {
            for any_honest_votes_early in [false, true] {
                for elector in ELECTORS {
                    for faults in [0, 1, 2] {
                        let mode = ModeLivenessInput {
                            any_honest_votes_early,
                            faults,
                            ..checked(handoff, elector)
                        };
                        let early = handoff == Handoff::Vote(()) || any_honest_votes_early;
                        let expected =
                            if early && elector == ElectorKind::ScheduledNonCyclic && faults > 0 {
                                unsafe_elector
                            } else {
                                LivenessDecision::Checked
                            };
                        assert_eq!(evaluate(mode), expected, "{mode:?}");
                        assert_eq!(
                            evaluate(mode).is_checked(),
                            expected == LivenessDecision::Checked
                        );
                    }
                }
            }
        }
    }

    /// The term length and the lookahead never change a decision.
    #[test]
    fn term_length_and_lookahead_never_decide() {
        for handoff in HANDOFFS {
            for elector in ELECTORS {
                let base = checked(handoff, elector);
                for views in 1..=4 {
                    for lookahead in 0..=views + 2 {
                        let mode = ModeLivenessInput {
                            term_length: TermLength::new(NZU32!(views)),
                            optimistic_views: ViewDelta::new(u64::from(lookahead)),
                            ..base
                        };
                        assert_eq!(evaluate(mode), evaluate(base), "{mode:?}");
                    }
                }
            }
        }
    }
}

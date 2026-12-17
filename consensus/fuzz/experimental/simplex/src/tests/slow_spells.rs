//! Slow spells in Standard runs (see `commonware_consensus_fuzz_core::slow`).

use super::*;

/// A spell on a slowed degraded edge of a connected degraded run: the edge
/// runs its class link `C`, then `C` with the spell's extra latency, then
/// `C` again, all at the degraded success rate, and from GST the healthy
/// default link. The spell is fitted into the fault phase. The loss-only
/// control swaps the same edge at the same times with `C`. The withheld block
/// makes both runs safety-only, whose heal also restores the healthy link.
#[test]
fn a_spell_on_a_degraded_edge_runs_c_then_slower_then_c_then_the_healthy_link() {
    let ms = Duration::from_millis;
    let input = degraded_safety_only_input();
    let fault_phase = gst_after(input.runtime_tape());
    // Class 1 on 3->2.
    let spell = slow::Spell {
        sender: 3,
        receiver: 2,
        start: ms(300),
        length: ms(20),
        extra: ms(700),
    };
    let plan = every_class().with_spells(vec![spell]);
    let mut fitted = plan.clone();
    fitted.fit_spells(fault_phase);
    let fitted = fitted.spells()[0];
    let degraded = commonware_consensus_fuzz_core::degraded_link();
    let class = slow::SIMPLEX_CLASSES[1].apply(&degraded);
    let healed = default_link();
    let last = slow::NODES - 1;
    let mut swaps = Vec::new();
    for (loss_only, plan) in [(false, plan.clone()), (true, plan.loss_only())] {
        let log = slow::Slowed {
            inner: input.clone(),
            plan: plan.clone(),
        }
        .run(|input| {
            let _ = run_standard_once::<simplex::SimplexCertificateMock>(
                input, false, false, false, None, None,
            );
            slow::log()
        });
        slow::check_log_healed(
            &log,
            &plan,
            &slow::SIMPLEX_CLASSES,
            |sender, receiver| {
                if sender == last || receiver == last {
                    degraded.clone()
                } else {
                    default_link()
                }
            },
            |_, _| default_link(),
        );
        let extra = if loss_only {
            Duration::ZERO
        } else {
            spell.extra
        };
        let edge: Vec<_> = log
            .iter()
            .filter(|call| (call.sender, call.receiver) == (3, 2))
            .map(|call| (call.latency, call.jitter, call.success_rate, call.after_gst))
            .collect();
        let rate = degraded.success_rate;
        assert_eq!(
            edge[edge.len() - 4..],
            [
                (class.latency, class.jitter, rate, false),
                (class.latency + extra, class.jitter, rate, false),
                (class.latency, class.jitter, rate, false),
                (healed.latency, healed.jitter, healed.success_rate, true),
            ],
            "loss_only={loss_only} {log:?}"
        );
        swaps.push(log.iter().filter_map(|call| call.spell).collect::<Vec<_>>());
    }
    // Spell times count from the fault onset.
    assert_eq!(swaps[0], swaps[1]);
    assert_eq!(swaps[0].len(), 2, "{swaps:?}");
    assert!(
        swaps[0][0] >= fitted.start && swaps[0][0] < fitted.start + ms(20),
        "{fitted:?} {swaps:?}"
    );
    assert!(
        swaps[0][1] >= fitted.end() && swaps[0][1] < fitted.end() + ms(80),
        "{fitted:?} {swaps:?}"
    );
}

/// The spell of [`a_spell_on_a_degraded_edge_runs_c_then_slower_then_c_then_the_healthy_link`]
/// in a degraded run that checks progress: the edge runs `C`, then `C` with the
/// spell's extra latency, then `C` again, and from its GST the loss-free
/// default link; the run heals once.
#[test]
fn a_spell_on_a_degraded_edge_that_checks_progress_ends_on_the_default_link() {
    let ms = Duration::from_millis;
    let input = FuzzInput {
        degraded_network: true,
        ..test_input(SEED, 5, TermLength::ONE)
    };
    let spell = slow::Spell {
        sender: 3,
        receiver: 2,
        start: ms(300),
        length: ms(20),
        extra: ms(700),
    };
    let plan = every_class().with_spells(vec![spell]);
    let degraded = commonware_consensus_fuzz_core::degraded_link();
    let class = slow::SIMPLEX_CLASSES[1].apply(&degraded);
    let last = slow::NODES - 1;
    HEALS.take();
    let log = slow::Slowed {
        inner: input,
        plan: plan.clone(),
    }
    .run(|input| {
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, false, false, None, None,
        );
        slow::log()
    });
    assert_eq!(HEALS.take().len(), 1);
    slow::check_log_healed(
        &log,
        &plan,
        &slow::SIMPLEX_CLASSES,
        |sender, receiver| {
            if sender == last || receiver == last {
                degraded.clone()
            } else {
                default_link()
            }
        },
        |_, _| default_link(),
    );
    let edge: Vec<_> = log
        .iter()
        .filter(|call| (call.sender, call.receiver) == (3, 2))
        .map(|call| (call.latency, call.jitter, call.success_rate, call.after_gst))
        .collect();
    let rate = degraded.success_rate;
    let healed = default_link();
    assert_eq!(
        edge[edge.len() - 4..],
        [
            (class.latency, class.jitter, rate, false),
            (class.latency + spell.extra, class.jitter, rate, false),
            (class.latency, class.jitter, rate, false),
            (healed.latency, healed.jitter, healed.success_rate, true),
        ],
        "{log:?}"
    );
}

/// A run with an adaptive cut runs its spells too: a spell and the cut's
/// scheduler commute (see `commonware_consensus_fuzz_core::slow`), so a spell
/// on a pair the scheduler cuts changes no link.
#[test]
fn spells_run_under_an_adaptive_cut() {
    let ms = Duration::from_millis;
    let input = FuzzInput {
        partition: Partition::Adaptive(Vec::new()),
        ..test_input(SEED, 5, TermLength::ONE)
    };
    let spells = (0..slow::NODES)
        .flat_map(|sender| {
            (0..slow::NODES)
                .filter(move |receiver| *receiver != sender)
                .map(move |receiver| slow::Spell {
                    sender,
                    receiver,
                    start: ms(100),
                    length: ms(50),
                    extra: ms(500),
                })
        })
        .collect();
    let log = slow::Slowed {
        inner: input,
        plan: every_class().with_spells(spells),
    }
    .run(|input| {
        let _ = run_standard_once::<simplex::SimplexCertificateMock>(
            input, false, false, false, None, None,
        );
        slow::log()
    });
    assert!(log.iter().any(|call| call.after_gst), "{log:?}");
    assert!(log.iter().any(|call| call.spell.is_some()), "{log:?}");
}

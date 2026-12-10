//! Slow spells in Standard runs (see `commonware_consensus_fuzz_core::slow`).

use super::*;

/// A spell on a slowed degraded edge of a connected degraded run: the edge
/// runs its class link `C`, then `C` with the spell's extra latency, then
/// `C` again, and from GST its degraded link `U`, all at the degraded
/// success rate. The loss-only control swaps the same edge at the same times
/// with `C`. The withheld block makes both runs safety-only, which keeps the
/// lossy link after GST.
#[test]
fn a_spell_on_a_degraded_edge_runs_c_then_slower_then_c_then_u() {
    let ms = Duration::from_millis;
    let input = degraded_safety_only_input();
    // Class 1 on 3->2.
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
        slow::check_log(&log, &plan, &slow::SIMPLEX_CLASSES, |sender, receiver| {
            if sender == last || receiver == last {
                degraded.clone()
            } else {
                default_link()
            }
        });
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
                (degraded.latency, degraded.jitter, rate, true),
            ],
            "loss_only={loss_only} {log:?}"
        );
        swaps.push(log.iter().filter_map(|call| call.spell).collect::<Vec<_>>());
    }
    assert_eq!(swaps[0], swaps[1]);
    assert_eq!(swaps[0].len(), 2, "{swaps:?}");
    assert!(swaps[0][0] >= ms(300) && swaps[0][0] < ms(320), "{swaps:?}");
    assert!(swaps[0][1] >= ms(320) && swaps[0][1] < ms(400), "{swaps:?}");
}

/// The spell of [`a_spell_on_a_degraded_edge_runs_c_then_slower_then_c_then_u`]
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

/// A run with an adaptive cut keeps its classes but runs no spell: its
/// scheduler changes the links by view.
#[test]
fn spells_stay_off_under_an_adaptive_cut() {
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
    assert!(log.iter().all(|call| call.spell.is_none()), "{log:?}");
}

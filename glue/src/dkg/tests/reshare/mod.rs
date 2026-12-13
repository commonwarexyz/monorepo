use crate::simulate::{action::Crash, exit::ProcessedHeightAtLeast, plan::PlanBuilder};
use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{Epoch, Epocher, FixedEpocher, Height},
};
use commonware_cryptography::{bls12381::primitives::sharing::Mode, ed25519};
use commonware_macros::{test_group, test_traced};
use commonware_p2p::simulated::Link;
use commonware_utils::{probability, vec::NonEmptyVec};
use rstest::rstest;
use std::time::Duration;

mod harness;
use harness::{
    EPOCH_LENGTH, Network, PrunedRestart, ReshareEngine, final_height, height_round, stable_leaders,
};

mod properties;
use properties::{
    AllActiveProcessedHeight, AllNodesRecovered, BoundaryEpochInfos, BoundaryOutputMode,
    EpochInfoContinuity, FailedCeremonyCarryOver, SchemesRegistered, SignerRegistered,
    StateSyncMembership, StateSyncedAtHeight, StateSyncedSigner,
};

fn reshare_plan_with_boundary(
    engine: ReshareEngine,
    final_epoch: u64,
    boundary: BoundaryEpochInfos,
) -> PlanBuilder<ReshareEngine> {
    let schedule = engine.schedule.clone();
    PlanBuilder::new(engine)
        .seed(0)
        .exit_condition(ProcessedHeightAtLeast::new(final_height(final_epoch).get()))
        .property(SignerRegistered)
        .property(boundary)
        .property(EpochInfoContinuity::new(final_epoch + 1, schedule))
        .timeout(Duration::from_secs(60))
}

fn successful_reshare_plan(engine: ReshareEngine, final_epoch: u64) -> PlanBuilder<ReshareEngine> {
    reshare_plan_with_boundary(
        engine,
        final_epoch,
        BoundaryEpochInfos::new(final_epoch + 1).with_no_reveals(),
    )
}

fn successful_reshare_plan_with_schemes(
    engine: ReshareEngine,
    final_epoch: u64,
) -> PlanBuilder<ReshareEngine> {
    reshare_plan_with_schemes(
        engine,
        final_epoch,
        BoundaryEpochInfos::new(final_epoch + 1).with_no_reveals(),
    )
}

fn reshare_plan_with_schemes(
    engine: ReshareEngine,
    final_epoch: u64,
    boundary: BoundaryEpochInfos,
) -> PlanBuilder<ReshareEngine> {
    let participants = engine.participants.clone();
    with_scheme_properties(
        reshare_plan_with_boundary(engine, final_epoch, boundary),
        participants,
        Epoch::new(1),
        Epoch::new(final_epoch + 1),
    )
}

fn with_scheme_properties(
    mut plan: PlanBuilder<ReshareEngine>,
    participants: Vec<ed25519::PublicKey>,
    first: Epoch,
    last: Epoch,
) -> PlanBuilder<ReshareEngine> {
    for epoch in first.get()..=last.get() {
        plan = plan.property(SchemesRegistered::new(
            participants.clone(),
            Epoch::new(epoch),
        ));
    }
    plan
}

fn failed_carry_over_plan(
    engine: ReshareEngine,
    final_epoch: u64,
    boundary: BoundaryEpochInfos,
    failed_epochs: impl IntoIterator<Item = Epoch>,
) -> PlanBuilder<ReshareEngine> {
    let schedule = (*engine.schedule).clone();
    let mut plan = reshare_plan_with_boundary(engine, final_epoch, boundary);
    for epoch in failed_epochs {
        plan = plan.property(FailedCeremonyCarryOver::new(epoch, schedule.clone()));
    }
    plan
}

fn state_sync_next_player_plan(
    engine: ReshareEngine,
    final_epoch: u64,
    delayed_index: usize,
    next_player_epoch: Epoch,
    signer_epoch: Epoch,
    boundary: BoundaryEpochInfos,
) -> PlanBuilder<ReshareEngine> {
    let midpoint = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(next_player_epoch)
        .expect("test epoch should be supported");
    state_sync_next_player_plan_starting_at(
        engine,
        final_epoch,
        delayed_index,
        midpoint,
        next_player_epoch,
        signer_epoch,
        boundary,
    )
}

fn state_sync_next_player_plan_starting_at(
    engine: ReshareEngine,
    final_epoch: u64,
    delayed_index: usize,
    start_height: Height,
    next_player_epoch: Epoch,
    signer_epoch: Epoch,
    boundary: BoundaryEpochInfos,
) -> PlanBuilder<ReshareEngine> {
    let delayed = engine.participants[delayed_index].clone();
    let configured_floor = engine.state_sync_floor();
    let sync_floor = configured_floor.unwrap_or_else(|| {
        // Entering the delayed round does not prove the preceding height is finalized.
        FixedEpocher::new(EPOCH_LENGTH)
            .first(next_player_epoch)
            .expect("test epoch should be supported")
    });
    let max_sync_floor = configured_floor.unwrap_or_else(|| final_height(next_player_epoch.get()));
    let registrations = engine.registrations.clone();
    let state_syncs = engine.state_syncs.clone();
    let schedule = engine.schedule.clone();
    reshare_plan_with_boundary(engine, final_epoch, boundary)
        .crash(Crash::DelayRound {
            participants: vec![delayed.clone()],
            round: height_round(start_height),
        })
        .property(StateSyncMembership::new(
            schedule,
            delayed.clone(),
            next_player_epoch,
        ))
        .property(StateSyncedAtHeight::new(
            delayed.clone(),
            sync_floor,
            max_sync_floor,
            state_syncs.clone(),
        ))
        .property(StateSyncedSigner::new(
            delayed,
            signer_epoch,
            registrations,
            state_syncs,
        ))
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_deterministic(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let first =
        successful_reshare_plan(ReshareEngine::new(network).with_elector(elector.clone()), 1)
            .run()
            .unwrap()
            .pop()
            .unwrap()
            .state;
    let second = successful_reshare_plan(ReshareEngine::new(network).with_elector(elector), 1)
        .run()
        .unwrap()
        .pop()
        .unwrap()
        .state;
    assert_eq!(first, second);
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_deterministic_multiple_seeds(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    for seed in 0..3 {
        let first =
            successful_reshare_plan(ReshareEngine::new(network).with_elector(elector.clone()), 1)
                .seed(seed)
                .run()
                .unwrap()
                .pop()
                .unwrap()
                .state;
        let second =
            successful_reshare_plan(ReshareEngine::new(network).with_elector(elector.clone()), 1)
                .seed(seed)
                .run()
                .unwrap()
                .pop()
                .unwrap()
                .state;
        assert_eq!(first, second);
    }
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_single_participant_two_epochs(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(
        ReshareEngine::with_committee(network, 1, 1).with_elector(elector),
        1,
    )
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_rotates_participants(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(ReshareEngine::new(network).with_elector(elector), 0)
        .run()
        .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_roots_of_unity_output(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(
        ReshareEngine::new(network)
            .with_elector(elector)
            .with_sharing_mode(Mode::RootsOfUnity),
        0,
    )
    .property(BoundaryOutputMode::new(
        Epoch::zero(),
        Mode::RootsOfUnity as u8,
    ))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_multiple_epochs(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(ReshareEngine::new(network).with_elector(elector), 4)
        .run()
        .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_multiple_epochs_rotating_subset(
    #[case] network: Network,
    #[values(0, 5, 7)] seed: u64,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(
        ReshareEngine::with_committee(network, 7, 4).with_elector(elector),
        4,
    )
    .seed(seed)
    .timeout(Duration::from_secs(90))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_failed_ceremony_carries_committee(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    failed_carry_over_plan(
        ReshareEngine::new(network)
            .with_elector(elector)
            .with_failures([0]),
        0,
        BoundaryEpochInfos::new(1).with_min_successes(0),
        [Epoch::zero()],
    )
    .timeout(Duration::from_secs(60))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_consecutive_failed_ceremonies_carry_state(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    failed_carry_over_plan(
        ReshareEngine::new(network)
            .with_elector(elector)
            .with_failures([0, 1]),
        2,
        BoundaryEpochInfos::new(3)
            .with_min_successes(1)
            .with_no_reveals(),
        [Epoch::zero(), Epoch::new(1)],
    )
    .timeout(Duration::from_secs(90))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_many_failed_ceremonies_carry_state(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    failed_carry_over_plan(
        ReshareEngine::with_committees(network, 8, vec![4, 5], 1)
            .with_elector(elector)
            .with_failures([0, 2, 3]),
        4,
        BoundaryEpochInfos::new(5)
            .with_min_successes(2)
            .with_no_reveals(),
        [Epoch::zero(), Epoch::new(2), Epoch::new(3)],
    )
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_four_epochs_changing_size(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(
        ReshareEngine::with_committees(network, 8, vec![4, 5, 6, 7, 4], 1).with_elector(elector),
        4,
    )
    .run()
    .unwrap();
}

fn crash_storm_plan(
    engine: ReshareEngine,
    final_epoch: u64,
    crash: Crash<ed25519::PublicKey>,
) -> PlanBuilder<ReshareEngine> {
    let participants = engine.participants.clone();
    let target_height = final_height(final_epoch);
    reshare_plan_with_schemes(
        engine,
        final_epoch,
        BoundaryEpochInfos::new(final_epoch + 1),
    )
    .crash(crash)
    .exit_condition(AllActiveProcessedHeight::new(
        target_height,
        participants.len(),
    ))
    .property(AllNodesRecovered::new(participants))
    .timeout(Duration::from_secs(120))
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_multiple_epochs_with_random_crashes(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    for seed in 0..3 {
        crash_storm_plan(
            ReshareEngine::new(network).with_elector(elector.clone()),
            4,
            Crash::Random {
                frequency: Duration::from_secs(2),
                downtime: Duration::from_millis(750),
                count: 1,
            },
        )
        .seed(seed)
        .timeout(Duration::from_secs(180))
        .run()
        .unwrap();
    }
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_multiple_epochs_with_many_random_crashes(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    crash_storm_plan(
        ReshareEngine::new(network).with_elector(elector),
        4,
        Crash::Random {
            frequency: Duration::from_secs(2),
            downtime: Duration::from_millis(750),
            count: 3,
        },
    )
    .timeout(Duration::from_secs(360))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_multiple_epochs_with_total_shutdown(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let engine = ReshareEngine::new(network).with_elector(elector);
    let participants =
        NonEmptyVec::try_from(engine.participants.clone()).expect("engine must have participants");
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let midpoint = |epoch| {
        epocher
            .midpoint(Epoch::new(epoch))
            .expect("test epoch must be supported")
            .get()
    };
    let quarter = EPOCH_LENGTH.get() / 4;
    let shutdown = |heights| Crash::ProcessedHeight {
        participants: participants.clone(),
        heights,
        downtime: Duration::from_secs(1),
    };

    // Every validator stops at the same moment, twice, first in the second half of epoch 1's
    // dealing window and then in the second half of epoch 2's inclusion window. Each range of
    // processed heights ends one block before the last block of its window, so a restarted
    // validator still resumes inside that window. Because processed heights trigger the shutdowns,
    // neither depends on how fast blocks finalize, and the second cannot begin until every
    // validator has recovered from the first.
    let dealing = midpoint(1) - quarter..=midpoint(1) - 2;
    let inclusion = midpoint(2) + quarter..=final_height(2).get() - 1;
    let result = crash_storm_plan(engine, 3, shutdown(dealing))
        .crash(shutdown(inclusion))
        .timeout(Duration::from_secs(180))
        .run()
        .unwrap()
        .pop()
        .expect("one seed must produce one result");
    assert_eq!(
        result.crashes,
        2 * participants.len().get() as u64,
        "both shutdowns must stop every validator"
    );
}

/// A player restarted after its marshal pruned the boundary block that introduced
/// its epoch takes its role in that epoch from the epoch's checkpoint. Without the
/// checkpoint, the node could not restart in that epoch.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_restart_after_boundary_pruned_participates(#[case] network: Network) {
    let epoch = Epoch::new(1);
    let engine = ReshareEngine::new(network);

    // Participant one is a player in epochs zero and one, so it holds a share for
    // epoch one. Its marshal archives prune in sections of ten heights, so by the
    // epoch's midpoint the section holding the boundary block is gone.
    let pruned = engine.participants[1].clone();
    let engine = engine.with_marshal_pruning(pruned.clone());
    let registrations = engine.registrations.clone();
    let pruned_restarts = engine.pruned_restarts.clone();
    let crash_heights = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(epoch)
        .expect("test epoch must have a midpoint")
        .get()..=final_height(epoch.get()).get() - 1;
    let result = PlanBuilder::new(engine)
        .seed(0)
        .exit_condition(ProcessedHeightAtLeast::new(
            final_height(epoch.get() + 1).get(),
        ))
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(pruned.clone()),
            heights: crash_heights,
            downtime: Duration::from_millis(250),
        })
        .timeout(Duration::from_secs(120))
        .run()
        .unwrap()
        .pop()
        .unwrap();

    // The node restarted once, in epoch one, after its boundary block was pruned,
    // and participated in the epoch.
    assert_eq!(result.crashes, 1);
    assert_eq!(
        *pruned_restarts.lock(),
        vec![PrunedRestart {
            epoch,
            boundary_held: false,
            floor_held: None,
            following: Some(false),
        }]
    );

    // The node registers its epoch-one share once when the epoch begins and again
    // when its restart takes its role. A follower would not register it again.
    let registrations = registrations
        .lock()
        .get(&pruned)
        .cloned()
        .unwrap_or_default();
    let signed = registrations
        .iter()
        .filter(|registration| registration.epoch == epoch && registration.signs())
        .count();
    assert_eq!(signed, 2, "{registrations:?}");
}

/// Builds a run through the final block of `final_epoch` in which the last of four
/// participants state syncs to `floor` in epoch one, prunes marshal after every
/// block, and restarts once within epoch one, at the first height at or above
/// `restart`.
///
/// Failure in epoch zero carries the genesis output and share into epoch one, so
/// the synced node holds a share of the epoch it joins. Marshal archives prune in
/// sections of ten heights once stateful pruning reaches a section boundary, so a
/// restart far enough past `floor` finds the floor block pruned.
/// [`PrunedRestart::floor_held`] reports whether it did.
fn pruned_state_sync_restart_plan(
    network: Network,
    floor: Height,
    restart: Height,
    final_epoch: u64,
) -> (PlanBuilder<ReshareEngine>, ReshareEngine) {
    let epoch = Epoch::new(1);
    let engine = ReshareEngine::with_committee(network, 4, 4)
        .with_failures([0])
        .with_state_sync_floor(floor);
    let synced = engine.participants[3].clone();
    let engine = engine
        .with_marshal_pruning(synced.clone())
        .with_processed_hold(synced.clone(), restart);
    let state_syncs = engine.state_syncs.clone();

    // Start the node a few heights past its floor, so the marshal that supplies
    // the floor's finalization has already finalized it.
    let start = Height::new(floor.get() + 4);
    let plan = PlanBuilder::new(engine.clone())
        .seed(0)
        .exit_condition(ProcessedHeightAtLeast::new(final_height(final_epoch).get()))
        .link(Link {
            latency: Duration::from_millis(4),
            jitter: Duration::from_millis(1),
            success_rate: probability!(1.0),
        })
        .crash(Crash::DelayRound {
            participants: vec![synced.clone()],
            round: height_round(start),
        })
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(synced.clone()),
            heights: restart.get()..=final_height(epoch.get()).get() - 1,
            downtime: Duration::from_millis(250),
        })
        .property(StateSyncedAtHeight::new(synced, floor, floor, state_syncs))
        .timeout(Duration::from_secs(120));
    (plan, engine)
}

/// A validator state synced to the first block of an epoch restarts in the epoch's
/// dealing or inclusion window after its marshal pruned the floor block. The
/// restart reads the floor's height from the state-sync plan, so it participates in
/// the epoch and receives a share of the next one.
///
/// Waiting for the pruned floor block would stall the node's marshal and the run.
/// In the inclusion cases, marshal's processed height lies past the midpoint, so
/// treating it as the floor would make the node follow the epoch.
#[rstest]
#[case::discovery_dealing(Network::Discovery, -2)]
#[case::lookup_dealing(Network::Lookup, -2)]
#[case::discovery_inclusion(Network::Discovery, 2)]
#[case::lookup_inclusion(Network::Lookup, 2)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_restart_after_floor_pruned_participates(
    #[case] network: Network,
    #[case] restart_offset: i64,
) {
    // Sync to the epoch's first block and restart near its midpoint, before it in
    // the dealing cases and after it in the inclusion cases.
    let epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let floor = epocher.first(epoch).expect("test epoch must be supported");
    let midpoint = epocher
        .midpoint(epoch)
        .expect("test epoch must be supported");
    let restart = Height::new(midpoint.get().checked_add_signed(restart_offset).unwrap());
    let (plan, engine) = pruned_state_sync_restart_plan(network, floor, restart, 1);
    let synced = engine.participants[3].clone();
    let result = plan
        .property(SchemesRegistered::new(vec![synced.clone()], epoch.next()))
        .run()
        .unwrap()
        .pop()
        .unwrap();

    // The node synced once and restarted once in its synced epoch after its floor
    // block was pruned, and participated in the epoch. It never held the boundary
    // block.
    assert_eq!(result.crashes, 1);
    assert_eq!(engine.state_sync_starts.lock().get(&synced), Some(&1));
    assert_eq!(
        *engine.pruned_restarts.lock(),
        vec![PrunedRestart {
            epoch,
            boundary_held: false,
            floor_held: Some(false),
            following: Some(false),
        }]
    );
}

/// A validator state synced past an epoch's midpoint restarts in that epoch after
/// its marshal pruned the floor block. The restart reads the floor's height from
/// the state-sync plan, so it keeps following the epoch whose dealer-log window
/// the floor partly skipped.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_late_state_sync_restart_after_floor_pruned_follows(#[case] network: Network) {
    // Sync just past the midpoint and restart far enough later for marshal to prune
    // the floor block.
    let epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let midpoint = epocher
        .midpoint(epoch)
        .expect("test epoch must be supported");
    let floor = midpoint.next();
    let restart = Height::new(floor.get() + 7);
    let (plan, engine) = pruned_state_sync_restart_plan(network, floor, restart, 2);
    let synced = engine.participants[3].clone();
    let result = plan.run().unwrap().pop().unwrap();

    // The node synced once and restarted once, in its synced epoch, after its floor
    // block was pruned, and still followed the epoch.
    assert_eq!(result.crashes, 1);
    assert_eq!(engine.state_sync_starts.lock().get(&synced), Some(&1));
    assert_eq!(
        *engine.pruned_restarts.lock(),
        vec![PrunedRestart {
            epoch,
            boundary_held: false,
            floor_held: Some(false),
            following: Some(true),
        }]
    );
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_epoch_first_next_player(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let next_player_epoch = Epoch::new(1);
    let state_sync_floor = FixedEpocher::new(EPOCH_LENGTH)
        .first(next_player_epoch)
        .expect("test epoch should be supported");
    state_sync_next_player_plan(
        ReshareEngine::with_committee(network, 6, 4)
            .with_elector(elector)
            .with_state_sync_floor(state_sync_floor),
        3,
        5,
        next_player_epoch,
        next_player_epoch.next(),
        BoundaryEpochInfos::new(4),
    )
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_restart_before_epoch_boundary(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let next_player_epoch = Epoch::new(1);
    let state_sync_floor = FixedEpocher::new(EPOCH_LENGTH)
        .first(next_player_epoch)
        .expect("test epoch should be supported");
    let crash_window_start = state_sync_floor.get() + EPOCH_LENGTH.get() / 2;
    // The node processes nothing until state sync finishes, and sync converges
    // only when two fetch round trips fit inside one block interval. The fast
    // link below guarantees that, so the processed hold, not sync timing, parks
    // the node at `crash_window_start`.
    let crash_window_end = FixedEpocher::new(EPOCH_LENGTH)
        .first(next_player_epoch.next())
        .expect("test epoch should be supported");
    let engine = ReshareEngine::with_committee(network, 6, 4)
        .with_elector(elector)
        .with_state_sync_floor(state_sync_floor);
    let delayed = engine.participants[5].clone();
    let engine = engine.with_processed_hold(delayed.clone(), Height::new(crash_window_start));
    let state_sync_starts = engine.state_sync_starts.clone();
    let result = state_sync_next_player_plan_starting_at(
        engine,
        3,
        5,
        state_sync_floor,
        next_player_epoch,
        next_player_epoch.next(),
        BoundaryEpochInfos::new(4),
    )
    .link(Link {
        latency: Duration::from_millis(4),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    })
    .crash(Crash::ProcessedHeight {
        participants: NonEmptyVec::new(delayed.clone()),
        heights: crash_window_start..=crash_window_end.get(),
        downtime: Duration::from_millis(250),
    })
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap()
    .pop()
    .unwrap();

    assert_eq!(result.crashes, 1);
    assert_eq!(state_sync_starts.lock().get(&delayed), Some(&1));
}

/// A node restarted with a persisted state-sync floor must ignore bootstrap
/// replies below that floor's epoch and resume state sync.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_restart_with_stale_bootstrap(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    // The delayed node probes mid-epoch 1, so its persisted floor is in epoch 1
    // or later.
    let epoch = Epoch::new(1);
    let start_height = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(epoch)
        .expect("test epoch should be supported");

    // On restart, every bootstrap member's first latest reply is an epoch-0
    // finalization. A probe not given the persisted floor completes its sample
    // from any f + 1 of them, and pairing that floor with the resulting epoch-0
    // info panics.
    let engine = ReshareEngine::with_committee(network, 6, 4)
        .with_elector(elector)
        .with_stale(final_height(0));
    let delayed = engine.participants[5].clone();
    let state_sync_starts = engine.state_sync_starts.clone();

    // Startup persists the floor before the node can crash, and the node
    // processes nothing until state sync completes, so a crash at processed
    // height zero restarts it in between.
    let result = reshare_plan_with_boundary(engine, 3, BoundaryEpochInfos::new(4))
        .crash(Crash::DelayRound {
            participants: vec![delayed.clone()],
            round: height_round(start_height),
        })
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(delayed.clone()),
            heights: 0..=0,
            downtime: Duration::from_millis(250),
        })
        .timeout(Duration::from_secs(120))
        .run()
        .unwrap()
        .pop()
        .unwrap();

    // Both boots state sync, and the exit condition requires the restarted
    // node to process past its floor.
    assert_eq!(result.crashes, 1);
    assert_eq!(state_sync_starts.lock().get(&delayed), Some(&2));
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_active_player_late_restart(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let state_sync_floor = epocher
        .first(epoch)
        .expect("test epoch should be supported");
    let late_height = epocher
        .midpoint(epoch)
        .expect("test epoch should be supported")
        .next();
    // Failure in epoch 0 carries the genesis output and share into the synced
    // epoch, so the delayed node is an active dealer and player after joining.
    let engine = ReshareEngine::with_committee(network, 4, 4)
        .with_elector(elector)
        .with_failures([0])
        .with_state_sync_floor(state_sync_floor);
    let delayed = engine.participants[3].clone();
    let engine = engine.with_processed_hold(delayed.clone(), late_height);
    let state_syncs = engine.state_syncs.clone();
    let state_sync_starts = engine.state_sync_starts.clone();
    let result = reshare_plan_with_boundary(
        engine,
        2,
        BoundaryEpochInfos::new(3).with_expected_failures([0]),
    )
    .link(Link {
        latency: Duration::from_millis(4),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    })
    .crash(Crash::DelayRound {
        participants: vec![delayed.clone()],
        round: height_round(state_sync_floor),
    })
    .crash(Crash::ProcessedHeight {
        participants: NonEmptyVec::new(delayed.clone()),
        heights: late_height.get()..=final_height(epoch.get()).get(),
        downtime: Duration::from_millis(250),
    })
    .property(StateSyncedAtHeight::new(
        delayed.clone(),
        state_sync_floor,
        state_sync_floor,
        state_syncs,
    ))
    .property(SchemesRegistered::new(vec![delayed.clone()], epoch.next()))
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap()
    .pop()
    .unwrap();

    assert_eq!(result.crashes, 1);
    assert_eq!(state_sync_starts.lock().get(&delayed), Some(&1));
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_late_state_sync_carries_share_across_failure(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let state_sync_floor = epocher
        .midpoint(epoch)
        .expect("test epoch should be supported")
        .next();
    let start_height = epocher
        .last(epoch)
        .and_then(Height::previous)
        .expect("test epoch should be supported");
    let engine = ReshareEngine::with_committee(network, 4, 4)
        .with_elector(elector)
        .with_failures([0, 1])
        .with_state_sync_floor(state_sync_floor);
    let delayed = engine.participants[3].clone();
    let state_syncs = engine.state_syncs.clone();
    let state_sync_starts = engine.state_sync_starts.clone();
    reshare_plan_with_boundary(
        engine,
        2,
        BoundaryEpochInfos::new(3).with_expected_failures([0, 1]),
    )
    .link(Link {
        latency: Duration::from_millis(4),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    })
    .crash(Crash::DelayRound {
        participants: vec![delayed.clone()],
        round: height_round(start_height),
    })
    .property(StateSyncedAtHeight::new(
        delayed.clone(),
        state_sync_floor,
        state_sync_floor,
        state_syncs,
    ))
    .property(SchemesRegistered::new(vec![delayed.clone()], epoch.next()))
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap();

    assert_eq!(state_sync_starts.lock().get(&delayed), Some(&1));
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_epoch_crosses_during_sync(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    // The node probes mid-epoch 1, fixing its floor and epoch info together,
    // then the harness holds bootstrap until the sampled committee finishes
    // epoch 1 so the network crosses an epoch boundary while the node is
    // still syncing. The node must sync at its epoch-1 floor, start the
    // epoch-1 engine with full info, catch up through ordinary marshal
    // delivery, and participate normally afterward: dealt to as a player
    // during epoch 3, it registers as a signer for epoch 4.
    let probe_epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let start_height = epocher
        .midpoint(probe_epoch)
        .expect("test epoch should be supported");
    let engine = ReshareEngine::with_committee(network, 6, 4)
        .with_elector(elector)
        .with_epoch_cross_during_sync();
    let delayed = engine.participants[5].clone();
    let registrations = engine.registrations.clone();
    let state_syncs = engine.state_syncs.clone();
    let state_sync_starts = engine.state_sync_starts.clone();
    reshare_plan_with_boundary(engine, 4, BoundaryEpochInfos::new(5))
        .crash(Crash::DelayRound {
            participants: vec![delayed.clone()],
            round: height_round(start_height),
        })
        .property(StateSyncedAtHeight::new(
            delayed.clone(),
            epocher
                .first(probe_epoch)
                .expect("test epoch should be supported"),
            final_height(probe_epoch.get()),
            state_syncs.clone(),
        ))
        .property(StateSyncedSigner::new(
            delayed.clone(),
            Epoch::new(4),
            registrations,
            state_syncs,
        ))
        .timeout(Duration::from_secs(180))
        .run()
        .unwrap();

    assert_eq!(state_sync_starts.lock().get(&delayed), Some(&1));
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_epoch_zero_next_player(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let next_player_epoch = Epoch::zero();
    state_sync_next_player_plan(
        ReshareEngine::new(network).with_elector(elector),
        2,
        4,
        next_player_epoch,
        next_player_epoch.next(),
        BoundaryEpochInfos::new(3).with_no_reveals(),
    )
    .timeout(Duration::from_secs(120))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_next_player_after_failed_ceremony(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let engine = ReshareEngine::with_committee(network, 6, 4)
        .with_elector(elector)
        .with_failures([1]);
    let next_player_epoch = Epoch::new(1);
    let schedule = (*engine.schedule).clone();
    state_sync_next_player_plan(
        engine,
        3,
        5,
        next_player_epoch,
        Epoch::new(3),
        BoundaryEpochInfos::new(4)
            .with_expected_failures([next_player_epoch.get()])
            .with_no_reveals(),
    )
    .property(FailedCeremonyCarryOver::new(next_player_epoch, schedule))
    .timeout(Duration::from_secs(180))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_state_sync_existing_player_after_failed_ceremony(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let failed_epoch = Epoch::zero();
    let engine = ReshareEngine::new(network)
        .with_elector(elector)
        .with_failures([failed_epoch.get()]);
    let delayed = engine.participants[1].clone();
    let midpoint = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(failed_epoch)
        .expect("test epoch should be supported");
    reshare_plan_with_boundary(
        engine,
        1,
        BoundaryEpochInfos::new(2).with_expected_failures([failed_epoch.get()]),
    )
    .crash(Crash::DelayRound {
        participants: vec![delayed.clone()],
        round: height_round(midpoint),
    })
    .property(SchemesRegistered::new(vec![delayed], failed_epoch.next()))
    .timeout(Duration::from_secs(180))
    .run()
    .unwrap();
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_rotating_subset(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    successful_reshare_plan_with_schemes(
        ReshareEngine::with_committee(network, 7, 4).with_elector(elector),
        0,
    )
    .run()
    .unwrap();
}

/// A validator that crashed early in an epoch restarts while the rest of the
/// committee waits on the epoch's final block. Another validator stops at the
/// block before the final block, so the restarted validator completes the only
/// possible quorum.
///
/// The restarted validator's final-block requests reach its reshare actor while
/// the actor is still replaying the epoch's dealing window, and the actor must
/// answer them once it leaves that window. Across the seeds, these requests
/// include a proposal as well as verifications.
///
/// Runs with rotating leaders only. Under stable leaders the stopped validator
/// votes for the final block before it stops, so that block finalizes without
/// the restarted validator's vote.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_boundary_lagging_validator(#[case] network: Network) {
    let epoch = Epoch::new(1);
    let epocher = FixedEpocher::new(EPOCH_LENGTH);
    let first = epocher
        .first(epoch)
        .expect("epocher must know the test epoch");
    let midpoint = epocher
        .midpoint(epoch)
        .expect("epocher must know the test epoch");
    let last = final_height(epoch.get());
    let stopped_at = last.previous().expect("final height must have a parent");

    for seed in 0..3 {
        let engine = ReshareEngine::with_committee(network, 4, 4);
        let stopped = engine.participants[2].clone();
        let lagging = engine.participants[3].clone();
        let active = engine.participants.len() - 1;
        let engine = engine.with_processed_hold(stopped.clone(), stopped_at);

        // The stopped validator stays down for the rest of the run, so the
        // active validators reach the final height only once the restarted
        // validator certifies the final block.
        PlanBuilder::new(engine)
            .seed(seed)
            .crash(Crash::ProcessedHeight {
                participants: NonEmptyVec::new(lagging),
                heights: first.next().get()..=midpoint.get() - 8,
                downtime: Duration::from_secs(10),
            })
            .crash(Crash::ProcessedHeight {
                participants: NonEmptyVec::new(stopped),
                heights: stopped_at.get()..=stopped_at.get(),
                downtime: Duration::from_secs(3600),
            })
            .exit_condition(AllActiveProcessedHeight::new(last, active))
            .timeout(Duration::from_secs(60))
            .run()
            .unwrap();
    }
}

/// Rotates the committee away from the validators that finalize epoch 1 and
/// runs until the committee that replaces them has processed blocks well past
/// the boundary.
///
/// A member of the replacing committee crashes mid-epoch and is down for three
/// seconds. Each departed validator stops for the rest of the run once it has
/// processed `departed_stop`.
fn run_full_rotation(network: Network, elector: RoundRobin, seed: u64, departed_stop: Height) {
    let epoch = Epoch::new(1);
    let midpoint = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(epoch)
        .expect("epocher must know the test epoch");
    let boundary = final_height(epoch.get());

    // With eight participants and committees of four rotating by four, epoch 1
    // is finalized by the first four participants and epoch 2 by the last four.
    // The ceremony of epoch 2 reshares to the first four, who stop while it
    // runs. It succeeds if enough of them acknowledge its dealings before they
    // stop, which hands the next epoch to validators that are down. That
    // ceremony is made to fail, so the last four finalize every later epoch.
    let engine = ReshareEngine::with_committees(network, 8, vec![4], 4)
        .with_elector(elector)
        .with_failures([epoch.next().get()]);
    let lagging = engine.participants[4].clone();
    let departed = engine.participants[..4].to_vec();

    let mut plan = PlanBuilder::new(engine)
        .seed(seed)
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(lagging),
            heights: midpoint.get() + 2..=midpoint.get() + 6,
            downtime: Duration::from_secs(3),
        });
    for participant in departed {
        plan = plan.crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(participant),
            heights: departed_stop.get()..=boundary.get() + 4 * EPOCH_LENGTH.get(),
            downtime: Duration::from_secs(3600),
        });
    }
    plan.exit_condition(AllActiveProcessedHeight::new(
        Height::new(boundary.get() + 2 * EPOCH_LENGTH.get()),
        4,
    ))
    .timeout(Duration::from_secs(60))
    .run()
    .unwrap();
}

/// A validator crashes mid-epoch and restarts after the epoch's final block,
/// by which time every member of the committee that finalized that epoch has
/// stopped. The validator belongs only to the next committee, so the remaining
/// members of that committee are the only peers holding the blocks it missed.
/// The run ends once the restarted validator and the rest of its committee have
/// all processed blocks well past the boundary.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_full_rotation_departed_committee_catch_up(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    // The lagging validator returns while the departed committee is down.
    // A departed validator stops only after processing a block of the next
    // epoch, so the next committee already holds the boundary block.
    let departed_stop = final_height(1).next();
    for seed in 0..3 {
        run_full_rotation(network, elector.clone(), seed, departed_stop);
    }
}

/// The committee that finalized epoch 1 stays up through the dealing phase of
/// the next epoch, whose ceremony reshares to it, and stops before that epoch
/// ends. The committee that replaced it still finalizes the epochs that follow.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_full_rotation_departed_committee_stops_after_dealing(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    // Dealings are acknowledged before the midpoint, so every departed
    // validator is up while the dealers of the next epoch collect
    // acknowledgements.
    let departed_stop = FixedEpocher::new(EPOCH_LENGTH)
        .midpoint(Epoch::new(2))
        .expect("epocher must know the test epoch");
    run_full_rotation(network, elector, 0, departed_stop);
}

/// A validator state synced before the midpoint holds a share of its synced
/// epoch. With one validator stopped, the epoch's final block requires the
/// synced validator to vote with that share. Depending on the seed, its
/// orchestrator reaches the epoch before or after the reshare actor registers
/// the signer scheme, so starting the epoch's engine must wait for that
/// registration.
#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_boundary_participating_synced_validator(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    let epoch = Epoch::new(1);
    let last = final_height(epoch.get());
    let stopped_at = Height::new(last.get() - 2);

    // `stopped_at` finalizes in a later round than `start`, so the synced
    // validator starts no later than the stopped one stops.
    let start = height_round(
        stopped_at
            .previous()
            .expect("stop height must have a parent"),
    );

    let floor = FixedEpocher::new(EPOCH_LENGTH)
        .first(epoch)
        .expect("epocher must know the test epoch")
        .next()
        .next();

    for seed in 0..6 {
        // Failure in epoch 0 carries the genesis output and share into the synced
        // epoch, so the synced validator holds a share for the epoch it joins.
        let engine = ReshareEngine::with_committee(network, 4, 4)
            .with_elector(elector.clone())
            .with_failures([0])
            .with_state_sync_floor(floor);
        let stopped = engine.participants[2].clone();
        let synced = engine.participants[3].clone();
        let active = engine.participants.len() - 1;
        let state_syncs = engine.state_syncs.clone();
        let engine = engine.with_processed_hold(stopped.clone(), stopped_at);

        // The stopped validator stays down for the rest of the run, so the
        // active validators reach the final height only with the synced
        // validator's votes.
        PlanBuilder::new(engine)
            .crash(Crash::DelayRound {
                participants: vec![synced.clone()],
                round: start,
            })
            .crash(Crash::ProcessedHeight {
                participants: NonEmptyVec::new(stopped),
                heights: stopped_at.get()..=stopped_at.get(),
                downtime: Duration::from_secs(3600),
            })
            .property(StateSyncedAtHeight::new(synced, floor, floor, state_syncs))
            .exit_condition(AllActiveProcessedHeight::new(last, active))
            .timeout(Duration::from_secs(60))
            .seed(seed)
            .run()
            .unwrap();
    }
}

#[rstest]
#[case::discovery(Network::Discovery)]
#[case::lookup(Network::Lookup)]
#[test_group("slow")]
#[test_traced("INFO")]
fn reshare_e2e_lossy_network(
    #[case] network: Network,
    #[values(RoundRobin::default(), stable_leaders())] elector: RoundRobin,
) {
    reshare_plan_with_boundary(
        ReshareEngine::new(network).with_elector(elector),
        4,
        BoundaryEpochInfos::new(5)
            .with_min_successes(1)
            .with_no_reveals(),
    )
    .link(Link {
        latency: Duration::from_millis(100),
        jitter: Duration::from_millis(50),
        success_rate: probability!(0.7),
    })
    .timeout(Duration::from_secs(720))
    .run()
    .unwrap();
}

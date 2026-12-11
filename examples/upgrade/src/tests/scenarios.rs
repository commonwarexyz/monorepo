//! Both upgrades, and a node that joins two eras behind, on any [Nodes] backend.

use super::world::{Nodes, OBSERVER, RESTARTED, VALIDATORS, World};
use crate::config::{Dissemination, Era, Plan, TRACKED_PEER_SETS};
use commonware_consensus::types::Epoch;
use std::num::NonZeroU64;

/// First epoch of [plan] that runs ML-DSA and coding marshal.
const ML_DSA_EPOCH: u64 = 2;

/// First epoch of [plan] that runs FN-DSA.
const FN_DSA_EPOCH: u64 = 20;

/// Epoch the validators that keep running reach before a node rejoins. A node tracks
/// [TRACKED_PEER_SETS] peer sets and registers two per epoch from [ML_DSA_EPOCH] until
/// [FN_DSA_EPOCH]. In this epoch they are sets of [ML_DSA_EPOCH] to this one, none of which names
/// a classical suite, so a node that is behind is reached only under the ML-DSA suite.
const ML_DSA_REJOIN_EPOCH: u64 = ML_DSA_EPOCH + (TRACKED_PEER_SETS.get() as u64).div_ceil(2) - 1;

/// First epoch in which the nodes that keep running accept only FN-DSA handshakes. A node
/// registers one set per epoch from [FN_DSA_EPOCH] on. In this epoch its tracked sets are those
/// of [FN_DSA_EPOCH] to this one, none of which names an ML-DSA suite.
const FN_DSA_EVICTION_EPOCH: u64 = FN_DSA_EPOCH + TRACKED_PEER_SETS.get() as u64 - 1;

/// Epoch the validators of [behind_plan] reach before a node starts from genesis, two eras behind
/// them. They accept its classical dials until they enter epoch 15 ([TRACKED_PEER_SETS] sets after
/// the last classical set). Their refused FN-DSA dials keep it in the connection cooldown, so it
/// can take several epochs before one of its dials is accepted.
const BEHIND_JOIN_EPOCH: u64 = 6;

/// Returns the plan of [upgrade]: ML-DSA and coding marshal from epoch 2, and FN-DSA from
/// epoch 20.
///
/// ```text
///   epoch          0     1     2     ..   19    20    ..
///   era            Classical   MlDsa            FnDsa
///   dissemination  Standard    Coding
/// ```
pub const fn plan(epoch_length: NonZeroU64) -> Plan {
    Plan::new(
        epoch_length,
        Epoch::new(ML_DSA_EPOCH),
        Epoch::new(FN_DSA_EPOCH),
    )
}

/// Returns the plan of [behind]: ML-DSA and coding marshal from epoch 1, and FN-DSA from epoch 2.
pub const fn behind_plan(epoch_length: NonZeroU64) -> Plan {
    Plan::new(epoch_length, Epoch::new(1), Epoch::new(2))
}

/// Runs the network of [plan] through both upgrades and returns the digest of the tip every node
/// agrees on.
///
/// ```text
///   epoch          0         5         10        15        20        25        30        35 ..
///   validator 0    ==========================================================================
///   validator 1    ==========================================================================
///   validator 2    ==========================================================================
///   validator 3    ===x              ======x==============x==================================
///   observer                                   ==============================================
///   certificates   BLS ML-DSA-65                           FN-DSA-512
///   marshal        std coding
///   evicted                          ^ classical                                         ^ ML-DSA
/// ```
pub async fn upgrade<N: Nodes>(world: &mut World<N>) -> String {
    // Start the validators and let them finalize under classical cryptography and standard
    // marshal.
    let validators: Vec<u64> = (0..VALIDATORS).collect();
    for &index in &validators {
        world.launch(index, 0).await;
    }
    world.reach(&validators, 2).await;
    let handshakes = world.nodes.handshakes(&world.network).await;
    assert!(world.below(&validators, world.last(1)).await);
    assert!(!handshakes.is_empty());
    assert!(handshakes.iter().all(|&(_, _, era)| era == Era::Classical));

    // Stop one validator before the upgrade.
    world.reach(&[RESTARTED], world.first(1)).await;
    assert!(world.tip(RESTARTED).await < world.last(1));
    world.stop(RESTARTED).await;

    // The other three finalize through the upgrade (ML-DSA + Coding). Poll until the latest
    // handshake in each direction between them is ML-DSA.
    let running = [0, 1, 2];
    world.reach(&running, world.first(ML_DSA_EPOCH)).await;
    loop {
        let upgraded = world.all_handshakes_in(&running, Era::MlDsa).await;
        assert!(
            world
                .below(&running, world.last(ML_DSA_REJOIN_EPOCH - 1))
                .await,
            "running validators must stay below the last block before ML_DSA_REJOIN_EPOCH through the poll that finds every pair upgraded"
        );
        if upgraded {
            break;
        }
        world.poll().await;
    }

    // Wait until each of them has processed the second height of `ML_DSA_REJOIN_EPOCH`, then
    // sample the classical handshake count.
    world
        .reach(&running, world.first(ML_DSA_REJOIN_EPOCH) + 1)
        .await;
    let classical = world.count(Era::Classical).await;

    // Restart the stopped validator. It starts in epoch 1 (Standard) and catches up across
    // the Standard -> Coding boundary into ML-DSA + Coding.
    world.launch(RESTARTED, 1).await;
    let target = world.tip(0).await + world.epoch_length();
    world.reach(&validators, target).await;

    // Stop it again once it stores ML-DSA + Coding certificates, and restart it.
    let (seen_eras, seen_modes) = world.check_finalizations(RESTARTED, target).await;
    assert!(seen_eras.contains(&Era::Classical.to_u8()));
    assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
    assert!(seen_modes.contains(&Dissemination::Standard));
    assert!(seen_modes.contains(&Dissemination::Coding));
    world.stop(RESTARTED).await;
    world.launch(RESTARTED, 2).await;
    let target = world.tip(0).await + world.epoch_length();
    world.reach(&validators, target).await;

    // Start a node that has never run. It syncs every block from genesis across both marshals.
    world.launch(OBSERVER, 0).await;
    let target = world.tip(0).await + world.epoch_length();
    let nodes: Vec<u64> = (0..=OBSERVER).collect();
    world.reach(&nodes, target).await;

    // The observer was delivered every block from genesis in contiguous order.
    assert_eq!(
        world.delivered_from(OBSERVER).await,
        Some(0),
        "the observer must be delivered every block from genesis"
    );

    // Wait until the last handshake each node recorded with every other is ML-DSA.
    while !world.all_handshakes_in(&nodes, Era::MlDsa).await {
        world.poll().await;
    }
    assert_eq!(
        world.count(Era::Classical).await,
        classical,
        "no classical handshake may complete after the sample"
    );

    // Every node stores certificates of both schemes in the right marshal and agrees on the
    // tip.
    let mut digests = Vec::new();
    for &index in &nodes {
        let (seen_eras, seen_modes) = world.check_finalizations(index, target).await;
        assert!(seen_eras.contains(&Era::Classical.to_u8()));
        assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
        assert!(seen_modes.contains(&Dissemination::Standard));
        assert!(seen_modes.contains(&Dissemination::Coding));
        digests.push(world.block_digest(index, target).await);
    }
    assert!(digests.iter().all(|digest| *digest == digests[0]));

    // Stop the restarted validator again before the FN-DSA upgrade.
    assert!(world.tip(RESTARTED).await < world.last(FN_DSA_EPOCH - 1));
    world.stop(RESTARTED).await;

    // The other validators and the observer finalize through the FN-DSA upgrade on the coding
    // marshal. Poll until the latest handshake in each direction between them is FN-DSA.
    let running = [0, 1, 2, OBSERVER];
    world.reach(&running, world.first(FN_DSA_EPOCH)).await;
    loop {
        let upgraded = world.all_handshakes_in(&running, Era::FnDsa).await;
        assert!(
            world
                .below(&running, world.last(FN_DSA_EVICTION_EPOCH - 1))
                .await,
            "running nodes must stay below the last block before FN_DSA_EVICTION_EPOCH through the poll that finds every pair upgraded"
        );
        if upgraded {
            break;
        }
        world.poll().await;
    }

    // Restart the stopped validator while the others still accept ML-DSA. It starts in an
    // ML-DSA epoch and catches up across the FN-DSA upgrade, which keeps the coding marshal.
    world.launch(RESTARTED, 3).await;

    // Wait until each running node has processed the second height of
    // `FN_DSA_EVICTION_EPOCH`, then sample the ML-DSA handshake count.
    world
        .reach(&running, world.first(FN_DSA_EVICTION_EPOCH) + 1)
        .await;
    let ml_dsa = world.count(Era::MlDsa).await;
    let target = world.tip(0).await + world.epoch_length();
    world.reach(&nodes, target).await;

    // Wait until the last handshake each node recorded with every other is FN-DSA.
    while !world.all_handshakes_in(&nodes, Era::FnDsa).await {
        world.poll().await;
    }
    assert_eq!(
        world.count(Era::MlDsa).await,
        ml_dsa,
        "no ML-DSA handshake may complete after the sample"
    );

    // Every node stores certificates of all three schemes in the right marshal, holds one
    // coding chain across the FN-DSA upgrade, and agrees on the tip.
    let mut digests = Vec::new();
    for &index in &nodes {
        let (seen_eras, seen_modes) = world.check_finalizations(index, target).await;
        assert!(seen_eras.contains(&Era::Classical.to_u8()));
        assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
        assert!(seen_eras.contains(&Era::FnDsa.to_u8()));
        assert!(seen_modes.contains(&Dissemination::Standard));
        assert!(seen_modes.contains(&Dissemination::Coding));
        world.coding_chain_continues(index, FN_DSA_EPOCH).await;
        digests.push(world.block_digest(index, target).await);
    }
    assert!(digests.iter().all(|digest| *digest == digests[0]));
    digests.swap_remove(0)
}

/// Runs four validators of [behind_plan] far into the FN-DSA era, then starts a node from
/// genesis, two eras behind them, and returns the digest of the tip every node agrees on.
pub async fn behind<N: Nodes>(world: &mut World<N>) -> String {
    // Start the validators and let them finalize far into the FN-DSA era.
    let validators: Vec<u64> = (0..VALIDATORS).collect();
    for &index in &validators {
        world.launch(index, 0).await;
    }
    world
        .reach(&validators, world.first(BEHIND_JOIN_EPOCH))
        .await;
    let classical = world.count(Era::Classical).await;

    // Start a node from genesis. It dials the classical suite, which the validators still
    // accept, and syncs every block across both upgrades and both marshals.
    world.launch(OBSERVER, 0).await;
    let target = world.tip(0).await + world.epoch_length();
    let nodes: Vec<u64> = (0..=OBSERVER).collect();
    world.reach(&nodes, target).await;
    assert!(
        world.count(Era::Classical).await > classical,
        "the node that is behind must connect under the classical suite"
    );
    assert_eq!(
        world.delivered_from(OBSERVER).await,
        Some(0),
        "the observer must be delivered every block from genesis"
    );

    // Wait until the last handshake each node recorded with every other is FN-DSA.
    while !world.all_handshakes_in(&nodes, Era::FnDsa).await {
        world.poll().await;
    }

    // The observer stores certificates of all three schemes in the right marshal, and every
    // node agrees on the tip.
    let (seen_eras, seen_modes) = world.check_finalizations(OBSERVER, target).await;
    assert!(seen_eras.contains(&Era::Classical.to_u8()));
    assert!(seen_eras.contains(&Era::MlDsa.to_u8()));
    assert!(seen_eras.contains(&Era::FnDsa.to_u8()));
    assert!(seen_modes.contains(&Dissemination::Standard));
    assert!(seen_modes.contains(&Dissemination::Coding));
    let mut digests = Vec::new();
    for &index in &nodes {
        digests.push(world.block_digest(index, target).await);
    }
    assert!(digests.iter().all(|digest| *digest == digests[0]));
    digests.swap_remove(0)
}

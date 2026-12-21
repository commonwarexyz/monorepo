//! Input format for the `multimmit_machine` fuzz target.
//!
//! [`exercise`] pads missing bytes with zeros. In bytes 1 through 5, bit `r` selects replica `r`.
//!
//! | Bytes | Meaning |
//! | --- | --- |
//! | 0 | Blocks per chain, from two to six |
//! | 1 | Deliver the proposal first |
//! | 2 | Complete the newest verification first |
//! | 3 | Reverse the votes |
//! | 4 | Include a full Byzantine vote |
//! | 5 | Reverse the blocks |
//! | 6 | Two bits per replica to select the crash point |
//! | 7 | Offset for choosing a malformed completion |
//! | 8 to 10 | Crash selector for prefix replay |
//! | 8 onward | Up to 40 four-byte instructions for [`World::apply_encoded`] |
//!
//! The instructions run in a separate world before the flag-driven scenario. If the input
//! ends before byte 8, the crash selector cycles through the available bytes.

use super::{
    Action, ActionKind, CompletionOrder, Fixture, MalformedCompletion, REPLICAS, ReplayPlan,
    ReplicaKnobs, Scenario, World, order,
};
use crate::{
    multimmit::{
        fuzz::ByteSchedule,
        machine::{
            capability::{Capability, ResolverCommand},
            testing::{
                driver::{CapabilityExt as _, Until},
                fixtures::BarrierCut,
            },
        },
    },
    types::View,
};
use std::array::from_fn;

impl World<'_> {
    /// Applies the action one four-byte opcode selects, if it is enabled.
    ///
    /// Byte 1 selects the replica (modulo the replica count), byte 2 the fixture artifact (modulo
    /// the artifact count) and the malformed completion, and the low bit of byte 3 the completion
    /// order (0 oldest, 1 newest). Byte 0 selects the action from the table below, and an opcode
    /// whose precondition does not hold applies nothing.
    ///
    /// A byte 0 with its high bit set applies the first enabled step, trying replicas in order from
    /// the selected one: a pending barrier, other schedulable work, or a delivery.
    ///
    /// | Byte 0 | Action | Enabled when |
    /// |---|---|---|
    /// | `p` | poll one work turn | the machine reported work |
    /// | `d` | deliver one artifact | the machine is live |
    /// | `D` | deliver two adjacent artifacts | the machine is live |
    /// | `q` | deliver one artifact twice | the machine is live |
    /// | `v` / `x` | complete a verification valid / invalid | a verification is pending |
    /// | `m` | submit a malformed verification completion | a suitable job is pending |
    /// | `s` | append and acknowledge a barrier | a barrier is pending |
    /// | `a` | append a barrier, then crash | a barrier is pending |
    /// | `c` | crash and restore | always |
    /// | `k` | acknowledge a barrier, then crash | a barrier is pending |
    /// | `t` / `T` | fire the view / production timer | the timer is armed |
    /// | `w` | wake the producer | the machine is live |
    /// | `b` / `B` | complete a build with a payload / empty | a build is pending |
    /// | `u` | complete custody | a custody request is pending |
    /// | `r` | complete a view-proof fetch | the fixture holds the requested proof |
    /// | `C` | drop a resolver cancel, reject, or prune | one is pending |
    /// | `g` / `G` | assemble a V-QC / L-QC | an aggregation is pending |
    /// | `i` / `I` | sign one request / a batch | a signing choice is released |
    /// | `l` / `o` | acknowledge a publication delivery | a publication is released |
    fn apply_encoded(&mut self, step: usize, encoded: [u8; 4]) {
        let replica = usize::from(encoded[1]) % REPLICAS;
        let order = if encoded[3] & 1 == 0 {
            CompletionOrder::Oldest
        } else {
            CompletionOrder::Newest
        };
        let artifact = usize::from(encoded[2]) % self.fixture.artifacts.len();
        let malformed = malformed_completion(encoded[2], replica);
        self.fuzz_coordinate = Some((step, encoded));

        let action = match encoded[0] {
            b'p' if self.replicas[replica].driver.poll_ready => Some(Action::new(replica, ActionKind::Poll)),
            b'd' if self.replicas[replica].driver.runner.inspect().is_live() => {
                Some(Action::new(replica, ActionKind::Deliver { artifact }))
            }
            b'D' if self.replicas[replica].driver.runner.inspect().is_live() => Some(Action::new(replica, ActionKind::DeliverPair { artifacts: [artifact, (artifact + 1) % self.fixture.artifacts.len()] })),
            b'q' if self.replicas[replica].driver.runner.inspect().is_live() => Some(Action::new(replica, ActionKind::DeliverPair { artifacts: [artifact, artifact] })),
            b'v' if self.has(replica, Capability::is_verify) => Some(Action::new(replica, ActionKind::Verify { order,
                valid: true })),
            b'x' if self.has(replica, Capability::is_verify) => Some(Action::new(replica, ActionKind::Verify { order,
                valid: false })),
            b'm' if self.can_malformed(replica, malformed) => {
                Some(Action::new(replica, ActionKind::MalformedVerify { kind: malformed }))
            }
            b's' if self.has(replica, Capability::is_journal) => Some(Action::new(replica, ActionKind::Persist)),
            b'a' if self.has(replica, Capability::is_journal) => Some(Action::new(replica, ActionKind::CrashAfterAppend)),
            b'c' => Some(Action::new(replica, ActionKind::CrashAndRestore)),
            b'k' if self.has(replica, Capability::is_journal) => {
                self.apply(Action::new(replica, ActionKind::Persist));
                Some(Action::new(replica, ActionKind::CrashAndRestore))
            }
            b't' if self.replicas[replica].driver.view_timer.is_some() => {
                Some(Action::new(replica, ActionKind::FireTimer))
            }
            b'T' if self.replicas[replica].driver.production_timer.is_some() => {
                Some(Action::new(replica, ActionKind::FireProductionTimer))
            }
            b'w' if self.replicas[replica].driver.runner.inspect().is_live() => {
                Some(Action::new(replica, ActionKind::ProducerWake))
            }
            b'b' if self.has(replica, Capability::is_build) => Some(Action::new(replica, ActionKind::Build { empty: false })),
            b'B' if self.has(replica, Capability::is_build) => Some(Action::new(replica, ActionKind::Build { empty: true })),
            b'u' if self.has(replica, Capability::is_custody) => Some(Action::new(replica, ActionKind::Custody { order })),
            b'r'
                if self.replicas[replica].driver.pending.iter().any(|effect| {
                    matches!(effect, Capability::Resolver(ResolverCommand::Resolve(job)) if self.fixture.resolution(job.view()).is_some())
                }) =>
            {
                Some(Action::new(replica, ActionKind::Resolve))
            }
            b'C' if self.has(replica, Capability::is_resolver_control) => {
                Some(Action::new(replica, ActionKind::HandleResolutionEffect))
            }
            b'g' if self.has(replica, Capability::is_aggregate_vqc) => Some(Action::new(replica, ActionKind::AggregateVqc { order })),
            b'G' if self.has(replica, Capability::is_aggregate_lqc) => Some(Action::new(replica, ActionKind::AggregateLqc { order })),
            b'i' if self.has(replica, Capability::is_sign) => Some(Action::new(replica, ActionKind::Sign { order })),
            b'I' if self.has(replica, Capability::is_sign_batch) => {
                Some(Action::new(replica, ActionKind::SignBatch { order }))
            }
            b'l' if self.has(replica, Capability::is_publish) => {
                Some(Action::new(replica, ActionKind::AcknowledgeDelivery))
            }
            b'o' if self.has(replica, Capability::is_publish) => {
                Some(Action::new(replica, ActionKind::AcknowledgeDelivery))
            }

            // High-bit opcodes let raw mutations advance from the current state without guessing
            // both the next job type and the replica holding it. Explicit opcodes keep their
            // meaning, disabled cases included.
            128..=255 => {
                (0..REPLICAS).find_map(|offset| {
                    let node = (replica + offset) % REPLICAS;
                    if self.has(node, Capability::is_journal) {
                        return Some(Action::new(node, ActionKind::Persist));
                    }
                    if let Some(action) = self.schedulable_action(node,order,order,true) {
                        return Some(action);
                    }
                    self.replicas[node].driver.runner.inspect().is_live()
                        .then_some(Action::new(node, ActionKind::Deliver { artifact }))
                })
            }
            _ => None,
        };
        if let Some(action) = action {
            self.apply(action);
        }
        self.fuzz_coordinate = None;
    }
}

/// Decodes `replica`'s crash cut from two bits of `bits`.
pub(super) const fn crash_cut(bits: u8, replica: usize) -> Option<BarrierCut> {
    match (bits >> (replica * 2)) & 0b11 {
        0 => None,
        1 => Some(BarrierCut::BeforeAppend),
        2 => Some(BarrierCut::AfterAppend),
        _ => Some(BarrierCut::AfterAck),
    }
}

/// Decodes `replica`'s malformed verification completion from `bits`.
pub(super) fn malformed_completion(bits: u8, replica: usize) -> MalformedCompletion {
    /// Malformed results each replica can inject into a pending verification.
    const CASES: [MalformedCompletion; 7] = [
        MalformedCompletion::StaleGeneration,
        MalformedCompletion::MissingVerdict,
        MalformedCompletion::DuplicateVerdict,
        MalformedCompletion::ForeignTicket,
        MalformedCompletion::ReorderedVerdicts,
        MalformedCompletion::WrongArtifact,
        MalformedCompletion::WrongObservation,
    ];
    CASES[usize::from(bits.wrapping_add(replica as u8)) % CASES.len()]
}

/// Decodes `replica`'s flag from one bit of `bits`.
const fn flag(bits: u8, replica: usize) -> bool {
    bits & (1 << replica) != 0
}

/// Replays `plan` to a selected boundary, crashes one replica there, and checks that it recovers,
/// catches up from redelivered artifacts, and replays to the same durable outcome.
pub(super) fn exercise_prefix_crash(fixture: &Fixture, plan: &ReplayPlan, selector: [u8; 3]) {
    // Select a boundary action from one family and replay to just before or after it.
    let boundaries = plan
        .actions
        .iter()
        .enumerate()
        .filter(|(_, action)| match selector[0] % 5 {
            0 => matches!(action.kind, ActionKind::Custody { .. }),
            1 => matches!(
                action.kind,
                ActionKind::Sign { .. } | ActionKind::SignBatch { .. }
            ),
            2 => matches!(action.kind, ActionKind::Persist),
            3 => matches!(action.kind, ActionKind::AcknowledgeDelivery),
            _ => matches!(
                action.kind,
                ActionKind::AggregateVqc { .. } | ActionKind::AggregateLqc { .. }
            ),
        })
        .collect::<Vec<_>>();
    assert!(
        !boundaries.is_empty(),
        "scenario must reach each boundary family"
    );
    let (index, action) = boundaries[usize::from(selector[1]) % boundaries.len()];
    let replica = action.replica;
    let cut = index + usize::from(selector[2] & 1 != 0);
    let mut world = World::replay(fixture, &plan.actions[..cut]);

    // Crash the boundary's replica, after appending its pending barrier when selected.
    let order = order(selector[2] & 2 != 0);
    let crash = if selector[2] & 4 != 0 && world.has(replica, Capability::is_journal) {
        Action::new(replica, ActionKind::CrashAfterAppend)
    } else {
        Action::new(replica, ActionKind::CrashAndRestore)
    };
    world.apply(crash);
    world.drive(replica, Until::Quiesce, order, order, true);

    // Redeliver the replica's artifacts as network retries would. Completions belong to their
    // original generation, so they are not retried.
    for action in &plan.actions {
        if action.replica == replica
            && matches!(
                action.kind,
                ActionKind::Deliver { .. } | ActionKind::DeliverPair { .. }
            )
        {
            world.apply(*action);
            world.drive(replica, Until::Quiesce, order, order, true);
        }
    }
    world.assert_locally_drained(replica);
    assert!(world.replicas[replica].driver.runner.inspect().view() >= View::new(3));
    assert!(
        world.replicas[replica]
            .driver
            .runner
            .inspect()
            .finality()
            .len()
            >= 2
    );

    // A second crash recovers to a drained replica, and the whole history replays.
    world.apply(Action::new(replica, ActionKind::CrashAndRestore));
    world.drive(replica, Until::Quiesce, order, order, true);
    world.assert_locally_drained(replica);

    let replayed = World::replay(fixture, &world.actions);
    assert_eq!(replayed.durable_outcome(), world.durable_outcome());
}

/// Runs one byte-selected schedule and checks that replay reproduces its durable outcome.
///
/// The module documentation maps input positions to schedule choices, and
/// [`World::apply_encoded`] documents the four-byte opcodes. The same interpreter backs the
/// generated unit property and the cargo-fuzz entry point. Every applied opcode checks
/// journal-prefix replay, finality state, publication oracles, signature exposure, and production
/// resource ceilings. The flag-driven scenario then checks that every replica finalizes and
/// drains after recovery.
pub(crate) fn exercise(input: &[u8]) {
    let header: [u8; 11] = ByteSchedule::padded(input).take();
    let blocks = usize::from(header[0] % 5) + 2;

    // Apply the opcodes to a separate world and check that replay reproduces it.
    if input.len() > 8 {
        let structured_fixture = Fixture::new(blocks);
        let mut structured = World::new(&structured_fixture);
        for replica in 0..REPLICAS {
            structured.apply(Action::new(replica, ActionKind::Start));
            structured.drive(
                replica,
                Until::Quiesce,
                CompletionOrder::Oldest,
                CompletionOrder::Oldest,
                false,
            );
        }
        let mut opcodes = ByteSchedule::padded(&input[8..]);
        for step in 0..(input.len() - 8).div_ceil(4).min(40) {
            structured.apply_encoded(step, opcodes.take());
        }
        let replay = World::replay(&structured_fixture, &structured.actions);
        assert_eq!(replay.durable_outcome(), structured.durable_outcome());
    }

    // Run the flag-driven scenario and check that its replay drains to the same outcome.
    let (plan, durable) = Scenario::new(
        blocks,
        from_fn(|replica| ReplicaKnobs {
            proposal_first: flag(header[1], replica),
            newest_verification: flag(header[2], replica),
            reverse_votes: flag(header[3], replica),
            byzantine_full: flag(header[4], replica),
            reverse_blocks: flag(header[5], replica),
            malformed: malformed_completion(header[7], replica),
            crash: crash_cut(header[6], replica),
        }),
    )
    .run();
    let replay_fixture = Fixture::new(plan.blocks);
    let replayed = World::replay(&replay_fixture, &plan.actions);
    for replica in 0..REPLICAS {
        replayed.assert_locally_drained(replica);
    }
    assert_eq!(replayed.durable_outcome(), durable);

    // Let short inputs choose a crash point even when they contain no selector bytes.
    let selector = if input.len() <= 8 {
        ByteSchedule::cycling(input).take()
    } else {
        [header[8], header[9], header[10]]
    };
    exercise_prefix_crash(&replay_fixture, &plan, selector);
}

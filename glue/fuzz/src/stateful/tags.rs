//! The tags of the byte streams a run draws from its input.
//!
//! A draw that reads a run's tape through a [`FuzzRng`] reads it with every
//! byte XORed with a tag of its own ([`tagged`]), so no two draws read the
//! tape alike: a restart schedule, a fault schedule or a plan never repeats
//! the bytes the deterministic runtime's seed reads, which takes the tape
//! untagged. The short-input fallback of every framing extension mixes in a
//! tag of its own as well. Every tag of the crate is listed in one table, and
//! no two of them are equal, nor is any zero.

use commonware_utils::FuzzRng;

/// Mixed into every byte of the stream a cluster run's restart schedule is
/// drawn from (`runner::restart_schedule`), and on the state-sync target the
/// joiner crash's downtime before it.
pub(crate) const RESTART_SCHEDULE_TAG: u8 = 0x6a;

/// Mixed into every byte of the stream the Twins cases are drawn from.
pub(crate) const TWINS_SCENARIO_TAG: u8 = 0x6b;

/// Mixed into every byte of the stream the Twins faulty application's
/// deviations are drawn from.
pub(crate) const TWINS_FAULT_TAG: u8 = 0x6c;

/// Mixed into every byte of the stream the database-set target's peer
/// schedules, live announcements and tip channel are drawn from.
pub(crate) const DB_SYNC_TAG: u8 = 0x6d;

/// Mixed into every byte of the stream a restart run's node hosts draw their
/// crash plans from (`hosts::draw_plan`).
pub(crate) const HOST_PLAN_TAG: u8 = 0x6e;

/// Mixed into every byte of the stream the state-sync target draws, before
/// the runtime starts, whether a joiner still syncing at GST is held to a
/// fixed tip.
pub(crate) const STATE_SYNC_FIXED_TIP_TAG: u8 = 0x6f;

/// The stream of `tape` with every byte XORed with `tag`.
pub(crate) fn tagged(tape: &[u8], tag: u8) -> FuzzRng {
    FuzzRng::new(tape.iter().map(|byte| byte ^ tag).collect())
}

/// Every tag of the crate and of the consensus fuzzers' plans the crate
/// draws, by what it tags.
#[cfg(test)]
pub(crate) fn all() -> Vec<(&'static str, u8)> {
    use super::{
        framing::{ConfigExtension as _, PROBE_TAPE_TAG, TAPE_PAD_TAG},
        input::{
            DatabaseExt, DbSyncExt, ProbeHeaderExt, PruneExt, RestartsExt, RunBaseExt,
            StateSyncExt, TwinsExt,
        },
        knobs::{GLUE_HETERO_TAG, GLUE_KNOBS_TAG},
        sizes::SIZES_TAG,
        stack::PIPELINE_TAG,
        storage_io::GLUE_STORAGE_IO_TAG,
    };

    #[allow(unused_mut)]
    let mut tags = vec![
        ("restart schedule", RESTART_SCHEDULE_TAG),
        ("twins scenario", TWINS_SCENARIO_TAG),
        ("twins faults", TWINS_FAULT_TAG),
        ("database-set sync", DB_SYNC_TAG),
        ("host crash plans", HOST_PLAN_TAG),
        ("state-sync fixed tip", STATE_SYNC_FIXED_TIP_TAG),
        ("storage faults", GLUE_STORAGE_IO_TAG),
        ("engine knobs", GLUE_KNOBS_TAG),
        ("per-node settings", GLUE_HETERO_TAG),
        ("pipeline", PIPELINE_TAG),
        ("sizes", SIZES_TAG),
        ("tape fallback", TAPE_PAD_TAG),
        ("probe tape fallback", PROBE_TAPE_TAG),
        ("run base fallback", RunBaseExt::FALLBACK_TAG),
        ("database fallback", DatabaseExt::FALLBACK_TAG),
        ("prune fallback", PruneExt::<false>::FALLBACK_TAG),
        ("restarts fallback", RestartsExt::FALLBACK_TAG),
        ("twins fallback", TwinsExt::FALLBACK_TAG),
        ("state-sync fallback", StateSyncExt::FALLBACK_TAG),
        ("database-set fallback", DbSyncExt::FALLBACK_TAG),
        ("probe header fallback", ProbeHeaderExt::FALLBACK_TAG),
    ];
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    tags.push(("rollback plan", super::rollback::ROLLBACK_TAG));
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    tags.push((
        "multi-epoch fallback",
        super::multi_epoch::MultiEpochExt::FALLBACK_TAG,
    ));
    #[cfg(feature = "stateful-cert-mock-cluster-n7")]
    tags.extend([
        (
            "committee fallback",
            super::cluster_n7::ClusterExt::FALLBACK_TAG,
        ),
        (
            "disrupter plan",
            commonware_consensus_fuzz_core::disrupter::PLAN_TAG,
        ),
    ]);
    #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
    tags.extend([
        (
            "plan slot fallback",
            <super::net_faults::NetFaultsExt as super::framing::PlanExtension>::FALLBACK_TAG,
        ),
        ("clog plan", commonware_consensus_fuzz_core::clog::PLAN_TAG),
        ("slow plan", commonware_consensus_fuzz_core::slow::PLAN_TAG),
    ]);
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// No two tags are equal, and none is zero, which would read the tape
    /// as the untagged runtime seed does.
    #[test]
    fn tags_are_unique() {
        let mut seen: BTreeMap<u8, &str> = BTreeMap::from([(0, "runtime seed")]);
        for (name, tag) in all() {
            if let Some(other) = seen.insert(tag, name) {
                panic!("{name} and {other} share the tag {tag:#04x}");
            }
        }
    }
}

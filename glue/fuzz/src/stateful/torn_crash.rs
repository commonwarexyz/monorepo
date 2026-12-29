//! Runtime crashes that tear unsynced writes.
//!
//! A copy of the consensus fuzzers' module, kept here so this crate does not depend on them.
//!
//! The deterministic runtime decides what an unsynced write leaves behind only when a whole
//! runtime crashes: after the root future returns, every task is dropped and the storage
//! keeps, for every write no completed sync covers, the bytes its write fault selects. A blob
//! reopened inside one runtime keeps or discards the unsynced writes of its previous open
//! whole (`FaultConfig::reopen_flush_rate`), so a harness that restarts a node by aborting
//! its tasks never sees a torn one.
//!
//! [`run`] drives a harness through such crashes: a phase is the root future of one runtime,
//! and a phase that ends in a crash hands a carry of plain data to the next phase, which runs
//! on the crashed storage, clock and random stream. Nothing that holds a runtime context can
//! cross a crash, so the next phase rebuilds the network, the nodes and their stores.
//!
//! [`TornCrash`] is the plan of one crash, drawn from the runtime's random stream at the start
//! of the phase that ends in it, because a write takes its fault policy when it is issued:
//! whether the crash keeps bytes of unsynced writes at all, the retention rate, and how long
//! the phase runs on before it ends. A drawn plan keeps a scattered subset of each unsynced
//! write ([`PartialWriteMode::Subset`]): the runtime's prefix mode keeps a geometric run of
//! leading bytes, and a paged writer rewrites a page from its start, so that run almost always
//! stays inside bytes that are already durable. A write fault never fails a write (its failure
//! rate is zero), and every other fault stays off, an unsynced resize included.

use commonware_runtime::{
    Clock,
    deterministic::{self, FaultConfig, PartialWriteMode, WriteConfig},
};
use commonware_utils::{Probability, probability};
use rand::RngExt as _;
use std::{cell::Cell, future::Future, time::Duration};

/// One in this many planned crashes keeps no byte of an unsynced write.
pub const CLEAN_CRASH_ODDS: u8 = 4;

thread_local! {
    static TORN: Cell<u64> = const { Cell::new(0) };
}

/// The runtime crashes on this thread so far that ran with a nonzero retention rate armed,
/// for tests that check a run armed tearing at all. It does not see whether a crash found an
/// unsynced write to tear: count the durability operations in flight at the crash for that
/// (`yielding_sync::waiting`).
#[cfg(test)]
pub fn torn_crashes() -> u64 {
    TORN.with(Cell::get)
}

/// The plan of one runtime crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TornCrash {
    /// Whether unsynced writes may keep bytes; when off, the crash loses every one of them.
    pub torn: bool,
    /// How the kept bytes of one write are chosen.
    pub mode: PartialWriteMode,
    /// The chance, in percent, that a byte of an unsynced write is kept.
    pub retention: u8,
    /// How long the phase runs on, once the harness reaches the crash, before it ends.
    pub wait: Duration,
}

impl TornCrash {
    /// Draws a plan from the runtime's random stream, in [`PartialWriteMode::Subset`]. The wait
    /// is at most `turns` milliseconds, which at one millisecond per executor turn covers a sync
    /// that suspends for `turns` turns.
    pub fn draw(context: &mut deterministic::Context, turns: u32) -> Self {
        let torn = context.random_range(0..CLEAN_CRASH_ODDS) != 0;
        let retention = context.random_range(0..=100u8);
        let wait = Duration::from_millis(context.random_range(0..=u64::from(turns)));
        Self {
            torn,
            mode: PartialWriteMode::Subset,
            retention,
            wait,
        }
    }

    /// The fault configuration this plan arms.
    pub fn fault_config(&self) -> FaultConfig {
        if !self.torn {
            return FaultConfig::default();
        }
        FaultConfig {
            write_rate: Some(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: Probability::new(u64::from(self.retention), 100)
                    .expect("a percentage is a probability"),
                mode: self.mode,
            }),
            ..FaultConfig::default()
        }
    }

    /// Arms the plan's write fault for every write issued from now on in this runtime.
    pub fn arm(&self, context: &deterministic::Context) {
        context.storage().set_config(self.fault_config());
    }

    /// Runs the phase on for the plan's wait; the caller then ends the phase.
    pub async fn wait<C: Clock>(&self, context: &C) {
        if !self.wait.is_zero() {
            context.sleep(self.wait).await;
        }
    }
}

/// How one phase ended.
pub enum Phase<C, O> {
    /// The runtime crashes, and the next phase resumes from this carry.
    Crash(C),
    /// The run is over.
    Done(O),
}

/// Runs `phase` on `runner` and, after every [`Phase::Crash`], again on the crashed runtime
/// with the carry, until a phase returns [`Phase::Done`]. Each resumed phase starts with every
/// storage fault off.
pub fn run<C, O, F, Fut>(runner: deterministic::Runner, mut phase: F) -> O
where
    F: FnMut(deterministic::Context, Option<C>) -> Fut,
    Fut: Future<Output = Phase<C, O>>,
{
    let (mut outcome, mut checkpoint) = runner.start_and_recover(|context| phase(context, None));
    loop {
        match outcome {
            Phase::Done(output) => {
                super::run_digest::record(|| checkpoint.auditor().state());
                return output;
            }
            Phase::Crash(carry) => {
                (outcome, checkpoint) =
                    deterministic::Runner::from(checkpoint).start_and_recover(|context| {
                        let storage = context.storage();
                        let torn = storage
                            .config()
                            .write_rate
                            .is_some_and(|write| !write.retention_rate.is_zero());
                        if torn {
                            TORN.with(|count| count.set(count.get() + 1));
                        }
                        storage.set_config(FaultConfig::default());
                        phase(context, Some(carry))
                    });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Blob as _, ReadOptions, Runner as _, Storage as _, WriteOptions};

    const PARTITION: &str = "torn";
    const SYNCED: usize = 64;
    const UNSYNCED: usize = 4096;

    /// Writes a synced block and an unsynced one behind it, crashes under `plan`, and returns
    /// which bytes of the unsynced block the recovered blob holds.
    fn survivors(seed: u64, plan: TornCrash) -> Vec<bool> {
        let runner = deterministic::Runner::new(deterministic::Config::new().with_seed(seed));
        run(runner, move |context, carry: Option<()>| async move {
            let (blob, len) = context
                .open(PARTITION, b"blob")
                .await
                .expect("open the blob");
            if carry.is_none() {
                plan.arm(&context);
                blob.write_at(0, vec![0xaa; SYNCED], WriteOptions::default())
                    .await
                    .expect("write the synced block");
                blob.sync().await.expect("sync the synced block");
                blob.write_at(SYNCED as u64, vec![0xbb; UNSYNCED], WriteOptions::default())
                    .await
                    .expect("write the unsynced block");
                plan.wait(&context).await;
                return Phase::Crash(());
            }
            let read = blob
                .read_at(0, len as usize, ReadOptions::default())
                .await
                .expect("read the recovered blob")
                .coalesce();
            let read: &[u8] = read.as_ref();
            assert_eq!(
                &read[..SYNCED],
                &[0xaa; SYNCED][..],
                "the synced block survives"
            );
            let mut survivors: Vec<bool> =
                read[SYNCED..].iter().map(|byte| *byte == 0xbb).collect();
            assert!(survivors.len() <= UNSYNCED, "no byte past the write");
            survivors.resize(UNSYNCED, false);
            Phase::Done(survivors)
        })
    }

    fn plan(mode: PartialWriteMode, retention: u8) -> TornCrash {
        TornCrash {
            torn: true,
            mode,
            retention,
            wait: Duration::ZERO,
        }
    }

    #[test]
    fn a_prefix_crash_keeps_a_proper_prefix_of_an_unsynced_write() {
        let before = torn_crashes();
        let kept = survivors(7, plan(PartialWriteMode::Prefix, 99));
        let count = kept.iter().filter(|kept| **kept).count();
        assert!(
            count > 0 && count < UNSYNCED,
            "a torn prefix keeps some bytes but not all ({count})"
        );
        assert!(
            kept[..count].iter().all(|kept| *kept),
            "the kept bytes are a prefix"
        );
        assert_eq!(torn_crashes(), before + 1);
    }

    #[test]
    fn a_subset_crash_keeps_a_scattered_part_of_an_unsynced_write() {
        let kept = survivors(7, plan(PartialWriteMode::Subset, 50));
        let count = kept.iter().filter(|kept| **kept).count();
        assert!(
            count > 0 && count < UNSYNCED,
            "a torn subset keeps some bytes but not all ({count})"
        );
        let first_lost = kept.iter().position(|kept| !*kept).expect("a byte is lost");
        assert!(
            kept[first_lost..].iter().any(|kept| *kept),
            "a subset keeps a byte after a lost one"
        );
    }

    #[test]
    fn a_clean_crash_loses_every_unsynced_byte() {
        let before = torn_crashes();
        let mut clean = plan(PartialWriteMode::Subset, 100);
        clean.torn = false;
        assert!(survivors(7, clean).iter().all(|kept| !*kept));
        assert_eq!(
            torn_crashes(),
            before,
            "a clean crash is not counted as torn"
        );
    }

    #[test]
    fn full_retention_keeps_the_whole_unsynced_write() {
        assert!(
            survivors(7, plan(PartialWriteMode::Prefix, 100))
                .iter()
                .all(|kept| *kept)
        );
    }

    fn draw(seed: u64) -> TornCrash {
        deterministic::Runner::new(deterministic::Config::new().with_seed(seed))
            .start(|mut context| async move { TornCrash::draw(&mut context, 32) })
    }

    #[test]
    fn the_plan_is_a_function_of_the_seed() {
        assert_eq!(draw(3), draw(3));
        let plans: Vec<TornCrash> = (0..64).map(draw).collect();
        assert!(plans.iter().any(|plan| !plan.torn));
        assert!(plans.iter().any(|plan| plan.torn));
        assert!(
            plans
                .iter()
                .all(|plan| plan.mode == PartialWriteMode::Subset)
        );
        assert!(plans.iter().all(|plan| plan.retention <= 100));
        assert!(
            plans
                .iter()
                .all(|plan| plan.wait <= Duration::from_millis(32))
        );
    }

    /// One drawn plan in `CLEAN_CRASH_ODDS` is clean and the rest tear: over 400 draws the clean
    /// share stays within 4.6 standard deviations of 1/4.
    #[test]
    fn one_plan_in_four_is_clean() {
        const DRAWS: u64 = 400;
        let clean = (0..DRAWS).map(draw).filter(|plan| !plan.torn).count() as u64;
        let expected = DRAWS / u64::from(CLEAN_CRASH_ODDS);
        assert!(
            clean.abs_diff(expected) <= DRAWS / 10,
            "{clean} of {DRAWS} plans were clean, expected about {expected}"
        );
    }
}

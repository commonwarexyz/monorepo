//! Metadata under the deterministic runtime's own storage faults (runtime/src/storage/faulty.rs)
//! reaches the state of the cut cases of `src/storefn/mod.rs` with no crash point of the harness.
//!
//! ```text
//!  run 1   commit {1: 1, 2: 2, 3: 3} (right copy), then {1: 1, 2: 2} (left copy), then
//!          {1: 5, KEY: 7} to the right copy: its write lands, its shrinking resize fails, and
//!          the crash at the end of the run keeps every unsynced write
//!  run 2   open: the right copy fails its checksum, and the reset (resize to 0) fails part
//!          way, at a length the runtime draws. The crash at the end of the run keeps it
//!  run 3   open
//! ```
//!
//! The drawn length is uniform on 1..=62. At 29 the copy is the version, the entry of key 1 and
//! the first four bytes of KEY, whose checksum verifies: run 3 returns {1: 5}, neither the last
//! commit that completed nor the one that failed. At 46 it returns the failed commit's entries.
//! At any other length it returns {1: 1, 2: 2}.
//!
//! The run at 29 is an example of the scope of the Metadata clauses, not a defect: KEY makes the
//! cut bytes end in their own CRC-32C, a checksum coincidence, out of scope by the owner's rule.

use commonware_runtime::{
    Supervisor as _,
    deterministic::{self, FaultConfig, PartialWriteMode, ResizeConfig, WriteConfig},
};
use commonware_storage::metadata::{Config, Metadata};
use commonware_utils::{probability, sequence::VecU64};
use std::collections::BTreeMap;

/// A key whose first four bytes are the CRC-32C of the 25 bytes before them in the image of the
/// third commit: the version 3, the key 1 and the value 5.
const KEY: u64 = 0x4ADE_24D3_0000_0000;

/// The configuration of the store of every run.
fn cfg() -> Config<()> {
    Config {
        partition: "meta".into(),
        codec_config: (),
    }
}

/// The entries that the open of run 3 returns, with the runtime seeded by `seed`.
fn trial(seed: u64) -> Vec<(u64, u64)> {
    // Run 1: two commits, then one whose resize fails, with every unsynced write kept by the
    // crash at the end of the run.
    let runner = deterministic::Runner::new(deterministic::Config::new().with_seed(seed));
    let (_, checkpoint) = runner.start_and_recover(|ctx| async move {
        let mut m = Metadata::<_, u64, VecU64>::init(ctx.child("first"), cfg())
            .await
            .unwrap();
        for k in 1..=3 {
            m.put(k, VecU64::from(k));
        }
        m = m.sync().await.unwrap();
        m.remove(&3);
        m = m.sync().await.unwrap();
        m.put(1, VecU64::from(5));
        m.remove(&2);
        m.put(KEY, VecU64::from(7));
        *ctx.storage_fault_config().write() = FaultConfig::default()
            .write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            })
            .resize(ResizeConfig {
                failure_rate: probability!(1.0),
                partial_rate: probability!(0.0),
            });
        assert!(m.sync().await.is_err());
    });

    // Run 2: the open's reset of the right copy fails part way, and the run ends in a crash.
    let (_, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(|ctx| async move {
            *ctx.storage_fault_config().write() = FaultConfig::default().resize(ResizeConfig {
                failure_rate: probability!(1.0),
                partial_rate: probability!(1.0),
            });
            assert!(
                Metadata::<_, u64, VecU64>::init(ctx.child("second"), cfg())
                    .await
                    .is_err()
            );
        });

    // Run 3: an open with no faults.
    let (entries, _) =
        deterministic::Runner::from(checkpoint).start_and_recover(|ctx| async move {
            *ctx.storage_fault_config().write() = FaultConfig::default();
            let m = Metadata::<_, u64, VecU64>::init(ctx.child("third"), cfg())
                .await
                .unwrap();
            m.keys()
                .map(|k| (*k, u64::from(*m.get(k).unwrap())))
                .collect::<Vec<_>>()
        });
    entries
}

#[test]
fn faults_reach_entries_no_commit_wrote() {
    let mut seen: BTreeMap<Vec<(u64, u64)>, usize> = BTreeMap::new();
    for seed in 0..620 {
        *seen.entry(trial(seed)).or_default() += 1;
    }
    for (entries, n) in &seen {
        println!("{n:4} runs open {entries:?}");
    }
    // Every outcome is one of the three the module doc names, and each of them occurs.
    let synced = vec![(1, 1), (2, 2)];
    let failed = vec![(1, 5), (KEY, 7)];
    let neither = vec![(1, 5)];
    assert_eq!(seen.len(), 3, "outcomes: {seen:?}");
    for e in [synced, failed, neither] {
        assert!(seen.contains_key(&e), "no run opened {e:?}: {seen:?}");
    }
}

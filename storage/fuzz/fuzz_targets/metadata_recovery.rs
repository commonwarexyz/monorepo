#![no_main]

//! Metadata recovery across supported partial-write crash cuts.
//!
//! Rewrite, overwrite, and remove write paths are crossed with three crash kinds: a failed
//! write, an unsynced write parked at the delayed durability barrier, and an acked sync that
//! completes the barrier first. The oracle pins that recovery yields the baseline or the
//! complete candidate, never a mixture, that a crash after an acknowledged sync preserves
//! the acked state exactly, and that the first sync after a repair survives reopen on the
//! repaired copy.
//!
//! Out of scope, by the store's maintainers: a crash that leaves a copy torn yet passing its
//! CRC-32C, however its bytes came about. Such a run skips the recovery oracle. Accepted residual
//! (decision, 2026-12-19): a complete wrong copy whose bytes all match correct copies at their
//! offsets is skipped too, as no byte rule tells it from a torn one.

use arbitrary::Arbitrary;
use commonware_codec::{Read, Write};
use commonware_cryptography_crc::Crc32;
use commonware_runtime::{
    Blob as _, ReadOptions, Runner, Storage as _, Supervisor as _,
    deterministic::{self, PartialWriteMode, WriteConfig},
    mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs},
};
use commonware_storage::metadata::{Config, Metadata};
use commonware_storage_fuzz::{faulted_recovery, torn_copy_passes_crc};
use commonware_utils::{Entropy, Probability, sequence::U64};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

const PARTITION: &str = "metadata-recovery";
const SENTINEL_KEY: u64 = 99;
const BLOB_NAMES: [&[u8]; 2] = [b"left", b"right"];

#[derive(Arbitrary, Clone, Copy, Debug)]
enum WritePath {
    Rewrite,
    Overwrite,
    Remove,
}

#[derive(Arbitrary, Clone, Copy, Debug)]
enum CrashKind {
    /// The mutating sync's write fails, possibly retaining submitted bytes immediately.
    FailedWrite,
    /// The write succeeds but its durability barrier parks for the crash to cut.
    UnsyncedWrite,
    /// The parked barrier completes before the crash, so the cut finds nothing volatile.
    AckedSync,
}

#[derive(Arbitrary, Clone, Debug)]
struct FuzzInput {
    /// Mutation applied on top of the committed baseline.
    path: WritePath,
    /// Where the crash lands relative to the mutating sync's durability barrier.
    crash: CrashKind,
    /// Crash retention rate (percent) for faulted bytes.
    retention: u8,
    /// Base value bytes, tagged per write path.
    payload: [u8; 32],
    /// Byte stream driving the runtime rng: all in-run randomness, fault sampling, and the
    /// faulted recovery chain's depth and shapes.
    entropy: Entropy,
}

fn config() -> Config<<Vec<u8> as Read>::Cfg> {
    Config {
        partition: PARTITION.into(),
        codec_config: ((0..).into(), ()),
    }
}

fn value(input: &FuzzInput, tag: u8) -> Vec<u8> {
    let mut value = vec![tag];
    value.extend_from_slice(&input.payload);
    value
}

/// Encode a complete copy as the store writes it: version, entries in key order, and the
/// CRC-32C of both.
fn image(version: u64, entries: &BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut image = version.to_be_bytes().to_vec();
    for (key, value) in entries {
        U64::new(*key).write(&mut image);
        value.write(&mut image);
    }
    image.extend_from_slice(&Crc32::checksum(&image).to_be_bytes());
    image
}

/// Snapshot the store's complete key set, so a load that fabricates or misparses
/// an extra key diverges from the expected map.
fn snapshot<E: commonware_storage::Context>(
    metadata: &Metadata<E, U64, Vec<u8>>,
) -> BTreeMap<u64, Vec<u8>> {
    metadata
        .keys()
        .map(|key| {
            let value = metadata
                .get(key)
                .expect("listed key must be readable")
                .clone();
            (u64::from(key), value)
        })
        .collect()
}

fn run(input: &FuzzInput, mode: PartialWriteMode) {
    let phase_input = input.clone();
    let crash = input.crash;
    let path = input.path;
    let retention_percent = input.retention % 101;
    let cfg = deterministic::Config::default().with_rng(input.entropy.clone());
    let runner = deterministic::Runner::new(cfg);
    let ((baseline, candidate), checkpoint) = runner.start_and_recover(move |context| {
        let oracle = context.storage();
        let pending = PendingSyncs::default();
        let context = DelayedSyncContext {
            inner: context,
            pending: pending.clone(),
        };
        async move {
            // Put the same baseline in both alternating copies. The next mutation can exercise
            // equal-size overwrite, growing rewrite, or shrinking rewrite plus resize.
            let mut metadata =
                Metadata::<_, U64, Vec<u8>>::init(context.child("metadata"), config())
                    .await
                    .expect("initial metadata init failed");
            let baseline = BTreeMap::from([
                (0, value(&phase_input, 0x10)),
                (1, value(&phase_input, 0x11)),
            ]);
            for (key, value) in &baseline {
                metadata.put(U64::new(*key), value.clone());
            }
            metadata = metadata.sync().await.expect("first baseline sync failed");
            metadata = metadata.sync().await.expect("second baseline sync failed");

            let mut candidate = baseline.clone();
            match phase_input.path {
                WritePath::Rewrite => {
                    let value = value(&phase_input, 0x20);
                    metadata.put(U64::new(2), value.clone());
                    candidate.insert(2, value);
                }
                WritePath::Overwrite => {
                    let value = value(&phase_input, 0x21);
                    metadata.put(U64::new(0), value.clone());
                    candidate.insert(0, value);
                }
                WritePath::Remove => {
                    assert!(metadata.remove(&U64::new(1)).is_some());
                    candidate.remove(&1);
                }
            }

            // A failed write may retain some submitted bytes immediately. An unsynced write
            // reaches the delayed durability barrier and is then cut by the runtime crash.
            // An acked sync completes that barrier first, so the cut must find nothing volatile.
            let failure_rate = match phase_input.crash {
                CrashKind::FailedWrite => Probability::new(1, 1).unwrap(),
                CrashKind::UnsyncedWrite | CrashKind::AckedSync => Probability::new(0, 1).unwrap(),
            };
            let retention = Probability::new(u64::from(phase_input.retention % 101), 100).unwrap();
            oracle.set_config(deterministic::FaultConfig {
                write_rate: Some(WriteConfig {
                    failure_rate,
                    retention_rate: retention,
                    mode,
                }),
                ..Default::default()
            });

            match phase_input.crash {
                CrashKind::FailedWrite => {
                    assert!(
                        metadata.start_sync().await.is_err(),
                        "a write configured to fail must fail the metadata sync"
                    );
                }
                CrashKind::UnsyncedWrite => {
                    let (_metadata, handle) = metadata
                        .start_sync()
                        .await
                        .expect("fault-free writes must reach start_sync");
                    assert_eq!(pending.lock().len(), 1, "metadata sync must remain pending");
                    drop(handle);
                }
                CrashKind::AckedSync => {
                    let (_metadata, handle) = metadata
                        .start_sync()
                        .await
                        .expect("fault-free writes must reach start_sync");
                    assert_eq!(
                        pending.lock().len(),
                        1,
                        "metadata sync must park before release"
                    );
                    drive_pending_syncs(&pending, handle)
                        .await
                        .expect("a released fault-free sync must complete");
                }
            }

            (baseline, candidate)
        }
    });

    // Metadata::init performs no write_at and no remove, so those fault arms are inert
    // here. The faulted pass draws a fresh mutation per chained attempt, so an inert
    // draw dilutes one link of the chain instead of wasting the whole pass.
    let checkpoint = faulted_recovery(checkpoint, |context| async move {
        Metadata::<_, U64, Vec<u8>>::init(context.child("faulted_recovery"), config()).await
    });

    deterministic::Runner::from(checkpoint).start(move |context| async move {
        context
            .storage()
            .set_config(deterministic::FaultConfig::default());

        // Skip the out-of-scope case. The baseline syncs wrote versions 1 and 2, the mutating
        // sync version 3.
        let mut copies = Vec::new();
        for name in BLOB_NAMES {
            let (blob, len) = context.open(PARTITION, name).await.expect("open failed");
            let len = usize::try_from(len).expect("length overflow");
            let copy = blob.read_at(0, len, ReadOptions::default()).await;
            copies.push(copy.expect("read failed").coalesce());
        }
        let complete = [
            image(1, &baseline),
            image(2, &baseline),
            image(3, &candidate),
        ];
        if torn_copy_passes_crc([copies[0].as_ref(), copies[1].as_ref()], &complete) {
            return;
        }

        // The checksum makes each alternating copy authoritative as a whole. Recovery may select
        // the last durable copy or a complete attempted copy, but never a mixture of the two.
        let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("recovered"), config())
            .await
            .expect("metadata recovery failed");
        let recovered = snapshot(&metadata);
        assert!(
            recovered == baseline || recovered == candidate,
            "metadata recovered a mixed state: {recovered:?}"
        );

        // An acknowledged sync is a durability guarantee: the acked candidate copy must survive
        // the crash cut exactly, for every write path, retention rate, and cut mode.
        if matches!(crash, CrashKind::AckedSync) {
            assert_eq!(
                recovered, candidate,
                "crash after an acked sync lost acked data"
            );
        }

        if matches!(crash, CrashKind::UnsyncedWrite) && retention_percent == 0 {
            assert_eq!(
                recovered, baseline,
                "zero retention recovered attempted bytes"
            );
        }

        // Full write retention guarantees a complete candidate only when recovery does not also
        // depend on an independently unsynced resize.
        if matches!(crash, CrashKind::UnsyncedWrite)
            && retention_percent == 100
            && !matches!(path, WritePath::Remove)
        {
            assert_eq!(
                recovered, candidate,
                "full retention lost a complete attempted metadata copy"
            );
        }

        // Shrink first. When init repaired a torn copy, the first sync lands on it, and the shrunk
        // state is never larger than the image that copy held before the crash, so any stale tail
        // left by an incomplete repair fails its checksum at reopen. Reopen before the next sync
        // rotates the newest state to the other copy.
        let mut expected = recovered;
        metadata.remove(&U64::new(0));
        expected.remove(&0);
        metadata = metadata
            .sync()
            .await
            .expect("post-recovery shrink sync failed");
        drop(metadata);
        let mut metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("shrunk"), config())
            .await
            .expect("post-shrink reopen failed");
        assert_eq!(
            snapshot(&metadata),
            expected,
            "reopen lost the post-recovery shrink"
        );

        // Prove the store remains writable and that a further sync survives a clean reopen.
        let sentinel = vec![0xEF; 32];
        metadata.put(U64::new(SENTINEL_KEY), sentinel.clone());
        expected.insert(SENTINEL_KEY, sentinel);
        metadata = metadata.sync().await.expect("post-recovery sync failed");
        drop(metadata);

        let metadata = Metadata::<_, U64, Vec<u8>>::init(context.child("reopened"), config())
            .await
            .expect("post-recovery reopen failed");
        assert_eq!(
            snapshot(&metadata),
            expected,
            "reopen lost the post-recovery synced state"
        );
        metadata.destroy().await.expect("metadata destroy failed");
    });
}

fn fuzz(input: FuzzInput) {
    for mode in [PartialWriteMode::Prefix, PartialWriteMode::Subset] {
        run(&input, mode);
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});

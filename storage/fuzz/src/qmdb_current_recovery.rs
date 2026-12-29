//! Current QMDB crash recovery with fault injection.
//!
//! Phase 1 runs state-changing operations (update, delete, commit, prune) under injected
//! write/sync failures, with remove faults armed only around each prune drive, then
//! "crashes". A chain of one to four faulted recovery attempts follows, each restoring the
//! crash image under fresh input-driven faults and crashing into the next. Phase 2 recovers
//! cleanly and checks the oracle: the recovered (state, root) pair must be atomic at a
//! recorded batch boundary, key-value and range proofs must verify against that root, and
//! a fresh batch proves the recovered DB is usable. [fuzz] runs both phases on the MMR and
//! the MMB family.

use crate::{
    bounded_buffer, bounded_items, bounded_nonzero_rate, bounded_page_cache_size,
    bounded_page_size, faulted_recovery, low_resident_height,
};
use arbitrary::Arbitrary;
use commonware_cryptography_crc::{Crc32, Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::variable::Config as VConfig},
    merkle::{Graftable, Location, mmb, mmr},
    qmdb::{
        current::unordered::variable::{Config, Db as Current},
        value::VariableEncoding,
    },
    translator::TwoCap,
};
use commonware_utils::{Entropy, NZU64, NZUsize, Probability, sequence::FixedBytes};
use std::{
    collections::{BTreeSet, HashMap},
    num::{NonZeroU16, NonZeroUsize},
};

type Key = FixedBytes<32>;
type Value = FixedBytes<32>;
type RawKey = [u8; 32];
type RawValue = [u8; 32];

/// The bytes in one bitmap chunk: a multiple of the digest size, so a chunk holds `8 * N` = 32
/// operations.
const N: usize = 4;

/// The database under test, on the 4-byte [Crc32] digest.
///
/// The sync boundary is aligned to a bitmap chunk, and the ops log removes blobs only below it.
/// A chunk of 32 operations moves the boundary within inputs of a few dozen commits (32 operations
/// on the MMR family, 95 on the MMB family), where a 32-byte digest would need 256 and 767. A
/// collision of the 4-byte digest can only hide a root mismatch, never reject a valid recovery.
type Db<F> = Current<F, deterministic::Context, Key, Value, Crc32, TwoCap, N, Sequential>;

/// State-changing operations that exercise disk writes.
#[derive(Arbitrary, Debug, Clone)]
pub enum CurrentOperation {
    /// Stage an upsert of `key`.
    Update {
        /// The key written.
        key: RawKey,
        /// The value written.
        value: RawValue,
    },
    /// Stage a delete of `key`.
    Delete {
        /// The key deleted.
        key: RawKey,
    },
    /// Commit the staged writes.
    Commit,
    /// Commit the staged writes, then prune to the sync boundary.
    Prune,
}

/// Fuzz input containing fault injection parameters and operations.
#[derive(Arbitrary, Debug)]
pub struct FuzzInput {
    /// Page size for the page cache.
    #[arbitrary(with = bounded_page_size)]
    page_size: u16,
    /// Number of pages in the page cache.
    #[arbitrary(with = bounded_page_cache_size)]
    page_cache_size: usize,
    /// Items per section for the operations log.
    #[arbitrary(with = bounded_items)]
    log_items_per_blob: u64,
    /// Write buffer size.
    #[arbitrary(with = bounded_buffer)]
    write_buffer: usize,
    /// Replay buffer size.
    #[arbitrary(with = bounded_buffer)]
    replay_buffer: usize,
    /// Failure rate for sync operations (0, 1].
    #[arbitrary(with = bounded_nonzero_rate)]
    sync_failure_rate: Probability,
    /// Failure and byte-retention configuration for write operations.
    write_config: deterministic::WriteConfig,
    /// Remove failure rate (percent) armed only around each prune drive, sampled per blob
    /// removal so the ops-log prune inside can fail after removing only some blobs, leaving
    /// pruning metadata ahead of a partially pruned log. The log removes a blob once the sync
    /// boundary passes it (see [Db]).
    remove_failure: u8,
    /// Sequence of operations to execute.
    operations: Vec<CurrentOperation>,
    /// Byte stream driving the runtime rng: all in-run randomness, fault sampling, and the
    /// faulted recovery chain's depth and shapes.
    entropy: Entropy,
}

#[derive(Clone, Copy)]
struct ConfigParams {
    page_size: NonZeroU16,
    page_cache_size: NonZeroUsize,
    log_items_per_blob: u64,
    write_buffer: NonZeroUsize,
    replay_buffer: NonZeroUsize,
}

fn make_config(suffix: &str, params: ConfigParams) -> Config<TwoCap, ((), ()), Sequential> {
    let ConfigParams {
        page_size,
        page_cache_size,
        log_items_per_blob,
        write_buffer,
        replay_buffer,
    } = params;
    let page_cache = CacheRef::new(page_size, page_cache_size);
    Config {
        merkle: MerkleConfig {
            partition: format!("crash-merkle-metadata-{suffix}"),
            replay_buffer,
            strategy: Sequential,
            resident_height: low_resident_height(),
        },
        log: VConfig {
            partition: format!("crash-log-{suffix}"),
            items_per_section: NZU64!(log_items_per_blob),
            write_buffer,
            replay_buffer,
            compression: None,
            codec_config: ((), ()),
            page_cache,
        },
        grafted_metadata_partition: format!("crash-grafted-merkle-metadata-{suffix}"),
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(2),
    }
}

/// Committed key-value state tracked across batch boundaries.
type State = HashMap<RawKey, RawValue>;

/// Merge pending changes into committed after a successful commit.
fn apply_pending(pending: &mut HashMap<RawKey, Option<RawValue>>, committed: &mut State) {
    for (k, v) in pending.drain() {
        match v {
            Some(val) => {
                committed.insert(k, val);
            }
            None => {
                committed.remove(&k);
            }
        }
    }
}

/// Return the complete (state, root) snapshots recovery may expose after an errored batch.
///
/// An applied batch can be KV-identical to the committed state while still appending
/// operations (and changing the root), so entries collapse only when the roots also match.
fn failure_states(
    pending: &HashMap<RawKey, Option<RawValue>>,
    committed: &State,
    committed_root: Digest,
    post_root: Digest,
) -> Vec<(State, Digest)> {
    let mut post = committed.clone();
    for (key, value) in pending {
        match value {
            Some(value) => {
                post.insert(*key, *value);
            }
            None => {
                post.remove(key);
            }
        }
    }

    if post == *committed && post_root == committed_root {
        vec![(committed.clone(), committed_root)]
    } else {
        vec![(committed.clone(), committed_root), (post, post_root)]
    }
}

/// Commit pending writes, returning the (state, root) snapshots allowed after failure.
///
/// On success, `committed_root` advances to the applied batch's canonical root, which
/// equals the db's root after `apply_batch` (commit changes durability, not the root).
async fn commit_pending<F: Graftable>(
    db: Db<F>,
    pending_writes: &mut Vec<(Key, Option<Value>)>,
    pending: &mut HashMap<RawKey, Option<RawValue>>,
    committed: &mut State,
    committed_root: &mut Digest,
) -> Result<Db<F>, Vec<(State, Digest)>> {
    let mut batch = db.new_batch();
    for (k, v) in pending_writes.drain(..) {
        batch = batch.write(k, v);
    }
    // Merkleize only reads and hashes, and reads are never fault-injected, so an
    // error here is a real bug rather than a legal crash trigger.
    let merkleized = batch
        .merkleize(&db)
        .await
        .expect("merkleize failed without any mutable operation");
    let post_root = merkleized.root();
    let db = match db.apply_batch(merkleized).await {
        Ok(db) => db,
        Err(_) => {
            return Err(failure_states(
                pending,
                committed,
                *committed_root,
                post_root,
            ));
        }
    };
    let db = match db.commit().await {
        Ok(db) => db,
        Err(_) => {
            return Err(failure_states(
                pending,
                committed,
                *committed_root,
                post_root,
            ));
        }
    };
    apply_pending(pending, committed);
    *committed_root = post_root;
    Ok(db)
}

/// The remove failure rate an input's `remove_failure` percent gives.
fn remove_rate(remove_failure: u8) -> Probability {
    Probability::new(u64::from(remove_failure) % 101, 100).unwrap()
}

/// Prunes `db` to its sync boundary with remove faults at `remove_rate` armed beside the run's
/// `faults` for the drive only: the ops-log prune inside can then fail after removing only some
/// blobs, leaving pruning metadata ahead of a partially pruned log (the supported mid-prune crash
/// shape) for recovery to reconcile. Returns `None` when the prune failed, which consumes `db`.
async fn prune_drive<F: Graftable>(
    ctx: &deterministic::Context,
    db: Db<F>,
    faults: &deterministic::FaultConfig,
    remove_rate: Probability,
) -> Option<Db<F>> {
    let boundary = db.sync_boundary();
    let oracle = ctx.storage();
    oracle.set_config(deterministic::FaultConfig {
        remove_rate: Some(remove_rate),
        ..faults.clone()
    });
    let result = db.prune(boundary).await;
    oracle.set_config(faults.clone());
    result.ok()
}

/// Recovers the database of `suffix` on `ctx` with no fault armed and checks the oracle: the
/// recovered (state, root) pair over `known_keys` must be one of `allowed`, every recovered
/// key-value pair and every range from the sync boundary must prove against that root, and a
/// fresh batch must commit.
async fn recover_and_verify<F: Graftable>(
    ctx: deterministic::Context,
    suffix: &str,
    params: ConfigParams,
    known_keys: &[RawKey],
    allowed: &[(State, Digest)],
) {
    ctx.storage()
        .set_config(deterministic::FaultConfig::default());

    let db: Db<F> = Db::init(ctx.child("recovered"), make_config(suffix, params), None)
        .await
        .expect("recovery must succeed");

    // Read every observed key in one batch so the result must match one atomic
    // snapshot, and require the recovered root to match the root recorded at
    // that same boundary: the root is a pure function of the log, so accepting
    // the instance's own root would let a self-consistent rebuild bug pass.
    let root = db.root();
    let keys = known_keys.iter().copied().map(Key::new).collect::<Vec<_>>();
    let recovered = db
        .get_many(&keys)
        .await
        .expect("whole-snapshot read failed on recovered data");
    let matches_allowed = allowed.iter().any(|(state, expected_root)| {
        *expected_root == root
            && known_keys
                .iter()
                .map(|key| state.get(key).copied().map(Value::new))
                .eq(recovered.iter().cloned())
    });
    assert!(
        matches_allowed,
        "recovery exposed a (state, root) pair that was not atomic at a batch boundary"
    );

    // Verify all recovered KV pairs are provable against the matched root.
    for (key, value) in keys
        .into_iter()
        .zip(recovered)
        .filter_map(|(key, value)| value.map(|value| (key, value)))
    {
        let (proof, proved_value) = db
            .key_value_proof(&key)
            .await
            .expect("proof generation failed for a recovered key");
        assert_eq!(proved_value, value);
        assert!(
            proof.verify::<Crc32, VariableEncoding<Value>, _>(key, proved_value, &root),
            "key value proof failed to verify after crash recovery"
        );
    }

    // Verify range proofs over the recovered DB.
    let floor = *db.sync_boundary();
    let size = *db.bounds().end;
    for i in floor..size {
        let loc = Location::<F>::new(i);
        let (proof, ops, chunks) = db
            .range_proof(loc, NZU64!(4))
            .await
            .expect("range proof generation failed after recovery");
        assert!(
            proof.verify::<Crc32, _, _>(loc, &ops, &chunks, &root),
            "range proof failed to verify after crash recovery at loc {loc}"
        );
    }

    // Verify the recovered DB is usable.
    let test_key = Key::new([0xAB; 32]);
    let test_value = Value::new([0xCD; 32]);
    let batch = db
        .new_batch()
        .write(test_key, Some(test_value))
        .merkleize(&db)
        .await
        .expect("post-recovery merkleize failed");
    let db = db
        .apply_batch(batch)
        .await
        .expect("post-recovery apply_batch failed");
    let db = db.commit().await.expect("post-recovery commit failed");

    db.destroy().await.expect("destroy failed");
}

fn fuzz_family<F: Graftable>(input: &FuzzInput, suffix_base: &str) {
    let params = ConfigParams {
        page_size: NonZeroU16::new(input.page_size).unwrap(),
        page_cache_size: NonZeroUsize::new(input.page_cache_size).unwrap(),
        log_items_per_blob: input.log_items_per_blob,
        write_buffer: NonZeroUsize::new(input.write_buffer).unwrap(),
        replay_buffer: NonZeroUsize::new(input.replay_buffer).unwrap(),
    };
    let sync_failure_rate = input.sync_failure_rate;
    let write_config = input.write_config;
    let remove_rate = remove_rate(input.remove_failure);
    let operations = input.operations.clone();
    let suffix = suffix_base.to_string();

    let cfg = deterministic::Config::default().with_rng(input.entropy.clone());
    let runner = deterministic::Runner::new(cfg);

    // Phase 1: Execute operations with fault injection until crash.
    // Track committed KV state and per-boundary roots so recovery can be
    // verified against an independently recorded snapshot.
    let ((known_keys, allowed_states), checkpoint) = runner.start_and_recover(|ctx| {
        let suffix = suffix.clone();
        let operations = operations.clone();
        async move {
            let mut db: Db<F> = Db::init(ctx.child("db"), make_config(&suffix, params), None)
                .await
                .expect("initial init failed");

            // Root recorded at the last successful commit boundary (initially empty).
            let mut committed_root = db.root();

            let faults = deterministic::FaultConfig {
                sync_rate: Some(sync_failure_rate),
                write_rate: Some(write_config),
                ..Default::default()
            };
            ctx.storage().set_config(faults.clone());

            // Active KV pairs after the last successful commit.
            let mut committed = State::new();
            // Uncommitted changes since the last commit. None = delete, Some = upsert.
            let mut pending: HashMap<RawKey, Option<RawValue>> = HashMap::new();
            let mut known_keys = BTreeSet::new();
            let mut failure = None;

            // Accumulate writes until Commit, matching the intended
            // pending/committed separation.
            let mut pending_writes: Vec<(Key, Option<Value>)> = Vec::new();

            for op in &operations {
                db = match op {
                    CurrentOperation::Update { key, value } => {
                        known_keys.insert(*key);
                        pending_writes.push((Key::new(*key), Some(Value::new(*value))));
                        pending.insert(*key, Some(*value));
                        db
                    }
                    CurrentOperation::Delete { key } => {
                        known_keys.insert(*key);
                        pending_writes.push((Key::new(*key), None));
                        pending.insert(*key, None);
                        db
                    }
                    CurrentOperation::Commit => {
                        match commit_pending(
                            db,
                            &mut pending_writes,
                            &mut pending,
                            &mut committed,
                            &mut committed_root,
                        )
                        .await
                        {
                            Ok(db) => db,
                            Err(states) => {
                                failure = Some(states);
                                break;
                            }
                        }
                    }
                    CurrentOperation::Prune => {
                        let db = match commit_pending(
                            db,
                            &mut pending_writes,
                            &mut pending,
                            &mut committed,
                            &mut committed_root,
                        )
                        .await
                        {
                            Ok(db) => db,
                            Err(states) => {
                                failure = Some(states);
                                break;
                            }
                        };
                        match prune_drive(&ctx, db, &faults, remove_rate).await {
                            Some(db) => db,
                            None => break,
                        }
                    }
                };
            }

            // A failed prune leaves both the committed state and the root unchanged, even
            // when its log removals tore partway: pruning drops only history below the sync
            // boundary and never alters the live snapshot or its root.
            let allowed = failure.unwrap_or_else(|| vec![(committed, committed_root)]);
            (known_keys.into_iter().collect::<Vec<_>>(), allowed)
        }
    });

    let recovery_suffix = suffix.clone();
    let checkpoint = faulted_recovery(checkpoint, move |ctx| {
        let recovery_suffix = recovery_suffix.clone();
        async move {
            Db::<F>::init(
                ctx.child("faulted_recovery"),
                make_config(&recovery_suffix, params),
                None,
            )
            .await
        }
    });

    // Phase 2: Recover and verify consistency.
    deterministic::Runner::from(checkpoint).start(|ctx| async move {
        recover_and_verify::<F>(ctx, &suffix, params, &known_keys, &allowed_states).await;
    });
}

/// Run `input` on the MMR family, then on the MMB family.
pub fn fuzz(input: FuzzInput) {
    fuzz_family::<mmr::Family>(&input, "current-crash-mmr");
    fuzz_family::<mmb::Family>(&input, "current-crash-mmb");
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbitrary::Unstructured;

    /// Four operations per log blob and the smallest buffers and page cache.
    const PARAMS: ConfigParams = ConfigParams {
        page_size: NonZeroU16::new(64).unwrap(),
        page_cache_size: NonZeroUsize::new(2).unwrap(),
        log_items_per_blob: 4,
        write_buffer: NonZeroUsize::new(64).unwrap(),
        replay_buffer: NonZeroUsize::new(64).unwrap(),
    };

    /// Commits that move the sync boundary past the first chunk on both families.
    const COMMITS: u8 = 64;

    /// Commits [COMMITS] updates of one key through the target's commit path ([commit_pending]),
    /// prunes through its prune drive ([prune_drive]) at the remove rate of a `remove_failure` of
    /// 100, crashes, and recovers and checks through its Phase 2 ([recover_and_verify]). Returns
    /// whether the boundary was past genesis and whether the prune failed.
    fn prune_with_every_removal_failing<F: Graftable>(suffix: &str) -> (bool, bool) {
        let suffix = suffix.to_string();
        let runner = deterministic::Runner::default();
        let ((past_genesis, failed, known_keys, allowed), checkpoint) = runner.start_and_recover({
            let suffix = suffix.clone();
            |ctx| async move {
                let mut db: Db<F> = Db::init(ctx.child("db"), make_config(&suffix, PARAMS), None)
                    .await
                    .expect("init failed");
                let mut committed_root = db.root();
                let mut committed = State::new();
                let mut pending = HashMap::new();
                let mut pending_writes = Vec::new();
                let key = [1; 32];
                for round in 0..COMMITS {
                    pending_writes.push((Key::new(key), Some(Value::new([round; 32]))));
                    pending.insert(key, Some([round; 32]));
                    db = commit_pending(
                        db,
                        &mut pending_writes,
                        &mut pending,
                        &mut committed,
                        &mut committed_root,
                    )
                    .await
                    .expect("a commit without faults succeeds");
                }
                let past_genesis = *db.sync_boundary() > 0;
                let pruned = prune_drive(
                    &ctx,
                    db,
                    &deterministic::FaultConfig::default(),
                    remove_rate(100),
                )
                .await;
                (
                    past_genesis,
                    pruned.is_none(),
                    vec![key],
                    vec![(committed, committed_root)],
                )
            }
        });
        deterministic::Runner::from(checkpoint).start(|ctx| async move {
            recover_and_verify::<F>(ctx, &suffix, PARAMS, &known_keys, &allowed).await;
        });
        (past_genesis, failed)
    }

    #[test]
    fn a_prune_past_a_log_blob_meets_its_remove_fault_on_both_families() {
        assert_eq!(
            prune_with_every_removal_failing::<mmr::Family>("mmr"),
            (true, true)
        );
        assert_eq!(
            prune_with_every_removal_failing::<mmb::Family>("mmb"),
            (true, true)
        );
    }

    #[test]
    fn the_empty_input_and_an_input_run_both_families() {
        let bytes: Vec<u8> = (0..4096u32).map(|i| (i * 31 % 251) as u8).collect();
        for bytes in [&[][..], &bytes[..]] {
            let input = FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("decodes");
            fuzz(input);
        }
    }
}

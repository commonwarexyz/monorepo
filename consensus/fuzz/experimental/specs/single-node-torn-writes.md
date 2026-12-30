# Single-node torn writes in live cluster crash drivers

This note covers the single-node tear primitive
(`consensus/fuzz/experimental/core/src/single_node_tear.rs`), its place in the
engine's context stack (`consensus/fuzz/experimental/core/src/lib.rs`,
`start_validator_engine_with_settings`), and its drivers: the Simplex Chaos
crash driver of `exp_simplex_cert_mock_chaos`
(`consensus/fuzz/experimental/simplex/src/chaos/runner.rs`, `Tears` and its
`Crashes` impl) and the crash of `exp_simplex_cert_mock_chaos_twins`
(`consensus/fuzz/experimental/simplex/src/chaos/twins.rs`, `run`).

## Decision

Decision, 2026-12-19: a driver that crashes one node inside a running runtime
can tear that node's unsynced writes and resizes, as a crash of the whole
runtime does. The fuzz side records a shadow of every blob the node writes and,
after the crash, rewrites each blob with an unsynced operation to a crash image
it computes from that shadow. No production crate changes, and no fuzz input
decodes differently. Chaos is the first driver: its Kill and Reload actions now
tear the crashed node's voter journal before the durable restart reads it.

Decision: a torn plan can also write garbage. The `Garbage` write mode keeps a
prefix of each unsynced write and puts random bytes at the other positions the
write changes, as a disk that tears a sector can; `Prefix`, `Subset` and
`Garbage` are each drawn for one third of the plans, where `Prefix` and
`Subset` were one half each. Garbage bytes are withdrawn from "Out of scope": a
recovery that reads a length or an offset before it checks its checksum is
reached only when a torn write leaves bytes that are neither the earlier nor
the submitted ones, which `Prefix` and `Subset` never do. Injected I/O errors
stay out of scope.

## Why a storage wrapper alone is not enough

The deterministic runtime decides what an unsynced write leaves behind only
when the whole runtime crashes (`Runner::start_and_recover`; see
`torn_crash.rs`). A single-node crash in Chaos, Mallory, Rollback, Marshal and
Glue drivers is an abort of the node's tasks inside one runtime:

1. The aborted tasks drop their blob handles when the executor polls them once
   more.
2. The next open of such a blob applies `FaultConfig::reopen_flush_rate` (one
   half by default): it makes every unsynced write and resize of the dropped
   open durable, or it discards all of them. It never keeps part of a write,
   and it never keeps some operations and drops others.
3. A storage wrapper sees reads, writes and syncs, but no signal tells it that
   the tasks were aborted, and it cannot change bytes after the abort.

So a single-node tear has two parts: a wrapper that records during the run, and
an explicit step the driver calls after the abort that makes the crash image
durable.

## The context stack

`start_validator_engine_with_settings` stacks the engine's context so:

```text
Simplex engine
  -> LateTimerContext (delays timers inside a late-timer scope)
    -> StorageFaultContext   (fails the operations a storage fault plan arms)
      -> StorageLatencyContext (delays a sampled share of storage operations)
        -> YieldingSyncContext   (durability operations wait `turns` executor turns)
             -> TornShadowContext  (records a shadow inside a tear scope)
                  -> SubscriberContext (propagates the tracing dispatch)
                       -> deterministic::Context (faulty in-memory storage)
```

The latency wrapper is outside the suspended-sync wrapper: a delayed write or
sync makes no call before its delay ends, so an abort in the delay leaves it
unmade, and a delayed started sync waits its delay in a task of its own before
it starts the suspended sync.

The suspended-sync wrapper must be outside the shadow wrapper:

- A write with `WriteOptions::SYNC` reaches the shadow wrapper first as an
  unsynced write, then waits, and only then reaches it again with the flag. An
  abort in the wait leaves only the unsynced record, so the tear can cut it.
  Without an abort the synced record follows and the range is durable.
- A sync, and the sync task a started sync spawns, reach the shadow wrapper
  only after the wait. An abort in the wait leaves every earlier write and
  resize unsynced in the shadow.

Outside a tear scope `single_node_tear::current()` is `None`, and the shadow
wrapper forwards every call without a copy or a lock. Every driver that does not
open a scope runs as before.

## The shadow model

A `ShadowStorage` is shared by every `TornShadowContext` of one scope. It holds,
per blob (partition and name), the shadow of the blob's current open:

- an open identifier, so that a handle of an earlier open records nothing;
- the blob version, used to reopen the blob for the tear;
- the durable image: the bytes the blob held when it opened, with every synced
  operation folded in;
- the pending operations, in completion order, each with a sequence number:
  an unsynced write, a synced write, or a resize.

The wrapper's operations, while a shadow is given:

| Operation | Shadow effect |
|---|---|
| `open_versioned` | After the inner open succeeds, read the whole blob and start a new shadow with those bytes as the durable image and no pending operation. This replaces any earlier shadow of the blob. |
| `remove` | After the inner removal succeeds, forget the shadow of the blob, or of every blob of the partition. |
| `scan`, `read_at`, `read_at_buf` | None. |
| `write_at` | Copy the bytes, forward, and after success record an unsynced or a synced write. An empty write records nothing. A synced write first retires every earlier unsynced write whose whole range it covers; then the synced writes at the head of the pending operations fold into the durable image. |
| `resize` | Forward, and after success record a resize. |
| `sync` | Take the next sequence number as a watermark before the inner sync, and after success fold every pending operation below the watermark into the durable image, in order. |
| `start_sync` | Run `sync` as above, then return a handle that resolves with its result. |

Why each rule holds:

1. The bytes an open reads are durable. The open settled the earlier open's
   unsynced operations: it made them durable or discarded them. A driver can
   also change the blob outside the wrapper (Chaos's durability check opens the
   journal on the raw context, and journal recovery can truncate a torn tail and
   sync that), so a shadow that kept an older image could bring back bytes that
   are gone.
2. An operation is recorded only once it completed. A write still in flight at
   the abort has no record: a tear that rewrites its blob loses it, which a
   crash may do to a write that never completed; a blob with no recorded
   unsynced operation is not rewritten, and the runtime settles the write at
   the next open, keeping or discarding it whole.
3. A sync covers only the operations that completed before it began, as the
   `Blob::sync` contract says. An operation that completes while the sync runs
   stays pending and can be torn.
4. A synced write keeps its place among the pending operations. It is not a
   barrier for earlier operations (`WriteOptions::SYNC`), and an earlier
   unsynced write over the same range must not land on top of it.
5. A synced write retires the earlier unsynced writes it covers whole, as the
   runtime retires covered write debt (`runtime/src/storage/faulty.rs`,
   `record_durable_range`): it lands after them, so no crash image keeps a byte
   of theirs. Synced writes with no unsynced operation before them fold into the
   durable image, since every crash image applies them first. Neither step
   changes which images a plan can produce. Without it, the unsynced half of
   every suspended synced write would stay pending for the life of the open:
   the journal's paged writer makes a record durable with a synced write and no
   later `sync` while it has nothing else unsynced, so the shadow would report
   unsynced work for ever and every tear would replay the open's whole history.
6. `start_sync` folds before it returns, so the fold does not depend on the
   handle being polled. Under the suspended-sync wrapper with nonzero turns,
   `start_sync` never reaches the shadow wrapper; the wrapper's spawned task
   calls `sync`.
7. A handle of a removed blob still takes writes, but nothing written to a
   removed blob can become durable, so it records nothing.

The shadow assumes that the runtime injects no I/O failure: a failed operation
is forwarded and records nothing. It orders operations by completion, which is
the order in which they took effect only when one task writes a blob in
sequence, as the paged journal writer does; the runtime lets concurrent writes
to one blob land in any order.

## The tear plan and the crash image

A `TearPlan` is drawn per crash:

| Class | Odds | `torn` | `retention` | `resize_retention` |
|---|---|---|---|---|
| clean | 1 in `torn_crash::CLEAN_CRASH_ODDS` (4) | false | 0 | 0 |
| whole | 1 in `WHOLE_CRASH_ODDS` (4) | true | 100 | 100 |
| torn | the rest (1 in 2) | true | 0 to 100 | 0 to 100 |

`retention` 0 keeps no byte of an unsynced write and 100 keeps all of them; in
between it is the chance, in percent, that a byte is kept in `Subset` mode, and a
prefix cut (`Prefix`, `Garbage`) ignores it. `resize_retention` is the chance
that an unsynced resize is kept. In every class `mode` is `Prefix`, `Subset` or
`Garbage`, one third each, and `target_unsynced` (wait for unsynced work before
the abort) holds half of the time.

The whole class keeps what a single-node crash kept before this primitive when
the next open flushed the dropped open's operations (`reopen_flush_rate`, one
half by default): a record the engine wrote but never saw synced survives whole,
and the restarted voter replays it. A torn write of a journal record fails its
checksum, and recovery cuts it, so without this class that outcome would almost
vanish: torn plans keep a write whole only at retention 100 or with a lucky
prefix.

`apply_tear_plan` is a pure function of the durable image, the pending
operations, the plan and a random stream. It starts from the durable image and
applies the pending operations in order:

1. A synced write is applied whole, also under a clean plan.
2. Under a torn plan in `Prefix` or `Subset`, an unsynced write keeps nothing
   at `retention` 0 and all of its bytes at 100, without a draw. In between,
   `Prefix` keeps `bytes[..kept]` with `kept` drawn uniformly in `0..=len`, and
   `Subset` keeps each byte whose draw at `retention` succeeds. The image grows
   with zeros only up to the last kept byte. Every other byte keeps its earlier
   value.
3. Under a torn plan in `Garbage`, an unsynced write keeps what a `Prefix` cut
   keeps (nothing at `retention` 0, all of its bytes at 100 without a draw) and
   puts a random byte at each other position it changes: a position past the
   end of the image, or one whose byte differs from the submitted one. The
   random byte differs from the byte it replaces (zero past the end) and from
   the submitted one. A position the write resubmits unchanged keeps its byte.
4. Under a torn plan, a resize is applied when its draw at `resize_retention`
   succeeds; at 100, always and without a draw.
5. A clean plan applies no unsynced write and no resize.

Rules 1, 2, 4 and 5 repeat the runtime's own crash model
(`runtime/src/storage/faulty.rs`, `retained_bytes`, and the memory blob's
`retain_crash_write` and `retain_crash_resize`): no byte outside a kept write
changes, and nothing is garbage. Only the weights of `Prefix` lengths differ.
Rule 3 goes beyond that model and beyond the `Blob` contract
(`runtime/src/lib.rs`, `Blob`, "Durability": a torn write keeps a subset of its
bytes), as a disk that tears a sector can. It keeps the one property that the
journal's paged writer relies on: a partial page is rewritten in full, and its
durable prefix and the checksum slot that covers it are resubmitted byte for
byte, so they stay unchanged even if the write tears
(`runtime/src/utils/buffer/paged/mod.rs`, module documentation). Garbage lands
in the appended bytes, the other slot and pages past the end, so a recovery
that checks each page checksum first keeps every synced record.

The runtime keeps leading bytes while each per-byte draw at the rate succeeds, a
short run (about 19 bytes at 95%, 99 at 99%). The journal's paged writer
rewrites a partial page in full from its start, so such a run lies inside bytes
that are durable already and leaves exactly the clean image: in a calibration
with that sampling, 0 of 109 torn `Prefix` rewrites kept part of a write,
against 117 of 118 `Subset` ones. A uniform cut reaches the appended tail, the
page's checksum slots and later pages as often as the start; every prefix length
is an image the runtime's model can produce. `torn_crash`, the whole-runtime
driver, keeps the runtime's sampling.

## Materialization

`tear_partition(context, partition, shadow, plan, rng)` (and `tear_matching`,
for drivers that crash several partitions by a prefix) runs on the raw
`deterministic::Context`, after the driver aborted every task that owned the
blobs and awaited their handles, and before anything opens them again:

1. Take out the shadows of every blob of the partition. Keep those with at
   least one unsynced write or resize, in key order.
2. Scan the partition once. A blob the scan does not list has a shadow that
   outlived it: skip it, so the tear never creates a blob.
3. For each remaining blob, compute the crash image, open the blob with its
   recorded version, and retry after one executor turn while the runtime
   reports it open (an aborted task drops its handles at its next poll), at
   most `JOURNAL_RELEASE_PASSES` (64) times.
4. Resize the blob to the image's length, write the image, and sync. The open
   settled the dropped open's operations, and the synced rewrite replaces
   whatever that settlement left, so the next open finds exactly the image
   whatever `reopen_flush_rate` decides.
5. Return a `TearOutcome`: blobs rewritten, blobs whose image lost an unsynced
   operation in part or whole (`lost`, under a clean plan as well), blobs whose
   image is neither the clean nor the whole one (`partial`: it kept part of the
   unsynced bytes or operations, an image no reopen leaves; with one unsynced
   operation pending, a torn write, with several, also a resize kept and
   another lost), blobs whose image holds a random byte that no later write of
   the blob covers and no later resize cuts off (`garbage`), and operations
   settled.
   Thread-local `counters()` add up the tears of the thread, and a tear with
   `garbage > 0` records the reach label `fault_torn_garbage`
   (`reach::labels::fault::TORN_GARBAGE`).

A blob without an unsynced operation is not rewritten. Its durable content
already holds every recorded operation, and an operation still in flight at the
abort is settled by the next open as before.

A blob still open after the last retry has an owner that no abort reached: that
is a harness error, and the tear panics with a `single-node tear:` message. A
failed scan, open, resize, write or sync of the tear panics the same way.

## The scope

`single_node_tear::scope()` installs a fresh `ShadowStorage` in a thread-local
slot and returns a guard that restores the previous value on drop, also on
unwind, as `yielding_sync::scope` does. `start_validator_engine_with_settings`
reads `current()` when it builds the engine's context, so every engine started
inside the scope records into the same storage, keyed by its partition.

## The Chaos integration

- `chaos::runner::run` holds `single_node_tear::scope()` beside
  `yielding_sync::scope(SYNC_SUSPEND_TURNS)`. A test that calls `run_with`
  opts in by holding both. Each episode resets the scope's shadows when it
  starts (`ShadowStorage::reset`), since it runs on a new runtime that reuses
  the partition names.
- The plan stream is a `FuzzRng` over the input's runtime tape with each byte
  XORed with `TEAR_TAG` (`0xb6`). It does not shift `FuzzInput` decoding and does
  not draw from the runtime's random stream.
- `Kill(i)`: draw a plan; if it targets unsynced work, poll the executor one
  turn at a time until the node's partition holds an unsynced operation or
  `UNSYNCED_WAIT` (250 ms of simulated time) has passed; then `crash_stop`; then
  tear the node's partition.
- `Reload(i)`: the same plan and wait; then `abort_tasks`; then tear; then
  `restart_durable`, whose own abort is a no-op. Its `check_durable_restart`
  therefore reads the torn journal: journal recovery runs on the torn tail,
  `check_reported_votes_durable` checks that the restarted voter's journal still
  holds every vote, certificate and certification its reporter saw, and
  `advance_journal_frontier` checks that the tear did not move the journal back.
- `Start(i)` restarts a node that a Kill already tore; nothing is left to tear.
- Each tear pushes one line to the Chaos decision log, printed on a panic:
  `tear node=<i> plan=<plan> blobs=<n> lost=<n> partial=<n> garbage=<n> ops=<n>`.
  With `CONSENSUS_FUZZ_LOG` set it is also printed on standard error, prefixed
  `chaos: `.
- The episode then goes on as before: overwritable-state checks at every step,
  the full safety suite at episode end, and the terminal liveness gate after the
  last heal.

The wait for unsynced work runs on the deterministic clock, so a saved input
replays the same crash points and the same images.

## The ChaosTwins integration

- `chaos::twins::run` holds `single_node_tear::scope()` beside
  `yielding_sync::scope(SYNC_SUSPEND_TURNS)` and builds one `Tears` of the
  Chaos integration per episode, with the same plan stream.
- Its one crash, of the honest node the episode picked, is a Chaos `Kill(i)`:
  the plan, the wait for unsynced work, `crash_stop`, and the tear of the
  node's partition. The durable restart (`restart_honest`) then aborts nothing
  more and its `check_durable_restart` reads the torn journal.
- The tear pushes the same `tear node=<i> ...` line to the decision log.

## Calibration contract

Calibration is evidence for a change, not a test:

- At least 60 seconds of libFuzzer on `exp_simplex_cert_mock_chaos`, from an
  empty corpus, with a fixed seed, for the build before the change and the build
  after it, run side by side.
- Report the executions per second of both builds.
- Report the crashes the after build enacted, the crashes that rewrote a blob
  (`blobs > 0`), lost an unsynced operation (`lost > 0`), kept part of one
  (`partial > 0`) and left a random byte (`garbage > 0`), counted from the
  `chaos: tear` lines of a run with `CONSENSUS_FUZZ_LOG` set. The count of
  `partial > 0` crashes must be above zero, for `Prefix`, for `Subset` and for
  `Garbage` plans, with the count of `garbage > 0` crashes above zero too: a
  lost operation alone is also what a clean crash, and before this primitive a
  discarding reopen, leaves, while a partial image is one no reopen leaves.
  Report the largest `ops` too: when it is 1, every partial image is a torn
  write.
- Zero false alarms. A failure first gets a decision: a harness error is fixed;
  a failure that looks like a product defect is kept with its input and reported.

The same contract holds for `exp_simplex_cert_mock_chaos_twins`, with the
`chaos: tear` lines of its runs.

No test asserts a live count, an outcome or a reach of the tear.

## Verification

Tests in `single_node_tear.rs` (pure and deterministic storage tests):

- `a_clean_plan_drops_unsynced_operations_and_keeps_synced_writes`,
  `a_prefix_plan_keeps_a_prefix_of_each_unsynced_write`,
  `a_prefix_cut_is_uniform_over_the_write`,
  `a_subset_plan_changes_no_byte_outside_the_write`,
  `an_unsynced_write_never_extends_past_its_last_kept_byte`,
  `a_resize_survives_or_drops_with_its_retention`: the crash image.
- `a_sync_folds_only_operations_that_completed_before_it_began`: the sync
  watermark.
- `a_synced_write_retires_the_unsynced_writes_it_covers` and
  `a_suspended_synced_write_leaves_nothing_unsynced_once_it_returns`: the
  retirement and the fold, alone and through the suspended-sync stack.
- `the_wait_ends_at_unsynced_work_or_at_its_bound` and
  `an_armed_start_sync_folds_before_it_returns`.
- `a_planted_forgetful_shadow_counts_no_write_as_synced`: the planted fault
  of the Chaos control below, and its reset.
- `plans_draw_every_value_of_every_dimension`: the plan draw, with its three
  classes and every write mode.
- `a_whole_plan_keeps_every_unsynced_write_and_resize`; it and
  `a_clean_plan_drops_unsynced_operations_and_keeps_synced_writes` run every
  mode.
- `a_garbage_plan_replaces_only_the_bytes_a_write_changes`: the `Prefix` cut of
  a `Garbage` plan, which keeps what a `Prefix` tear of the one write keeps on
  the same stream at every retention, random bytes only where the write changes
  the image, each unlike the earlier and the submitted byte, zeros past the end
  included, resubmitted bytes, bytes outside the write and synced writes
  unchanged, and the same image on the same stream.
- `garble_keeps_the_marked_bytes_and_replaces_every_other_changed_one`: kept
  and random bytes in one write, a kept and an omitted zero past the end, and
  the positions marked as holding a random byte.
- `a_garbage_count_skips_random_bytes_a_later_operation_removes`: random bytes
  that a later synced write covers or a later resize cuts off leave no garbage;
  one that survives does.
- `a_random_byte_differs_from_both_bytes_it_excludes`.
- `a_garbage_tear_fails_a_reader_that_trusts_a_length_before_its_checksum`:
  the planted control of a test-only sector format with a CRC32 checksum. A
  reader that reads as many payload bytes as a record's length says before it
  checks the checksum fails with the `UNCHECKED-LENGTH violated:` prefix on a
  `Garbage` tear at retention 0 of a record written past the end of a blob,
  which makes every byte of the length nonzero, and never on a `Prefix` or
  `Subset` tear, which leaves each byte of the length as written or zero. A
  `Garbage` tear writes the record to its end at every retention, and a reader
  that checks the checksum first reads the synced record in every mode.
- `a_garbage_tear_of_a_journal_append_keeps_the_synced_record`: a node syncs one
  record of a segmented variable journal through the suspended-sync stack and
  is aborted in the sync of the next; after a `Garbage` tear at retention 0 the
  page's checksum-validated length (`buffer::paged::page_len`) ends at the
  synced record, the reopened journal replays that record only, finishes and
  ends the section there, and the outcome, `counters()` and the reach label
  count one garbage tear. On the same crash a `Prefix` tear at retention 0
  also keeps the synced record only, while a whole plan keeps both.
- `a_removal_forgets_the_shadow_and_a_stale_handle_records_nothing` and
  `an_open_takes_what_the_blob_holds_as_its_durable_image`: the shadow
  bookkeeping, for both reopen outcomes.
- `a_tear_rewrites_the_exact_crash_image`: a task writes a synced prefix and an
  unsynced tail through the suspended-sync stack and is aborted in its sync's
  wait, with a descendant task still holding the blob; the tear leaves exactly
  `apply_tear_plan`'s image, for clean, whole, prefix, subset and garbage plans
  and for a reopen rate of zero and of one, and the outcome, `counters()` and
  the reach label classify it against the literal clean and whole images.
- `a_tear_skips_partitions_without_unsynced_operations`.
- `a_tear_rewrites_several_blobs_in_order_and_never_creates_one`: two blobs
  rewritten in key order on one stream, a blob whose shadow outlived it
  skipped without a draw, and a removed partition left missing.
- `a_tear_of_a_blob_still_held_panics`.
- `the_crash_classes_have_their_documented_odds`.
- `a_wrapper_without_a_shadow_changes_nothing`: one storage program on the bare
  context and through the wrapper without a shadow gives the same auditor state
  and storage audit.
- `scope_installs_and_restores_the_shadow`.

Tests in `chaos/runner.rs`:

- The planted controls of the durable restart, the honest-block check and the
  audit checks run with the tear scope armed, as the fuzz entry runs.
- `a_tear_that_cuts_synced_votes_fails_a_chaos_restart`: under a planted
  fault the shadow counts no write as synced (`ShadowStorage::forget_syncs`)
  and every plan is clean, so each tear's own rewrite cuts the votes the node
  reported since its last open; the durability check fails with its
  `Invariant violation: validator ` prefix. The control fails when the tear
  does nothing or tears another partition, or when the durability check does
  not read the storage the tear left.
- `a_torn_episode_replays_exactly`: one episode twice with both scopes held
  gives the same auditor state and the same decision log, tear lines included.
- `auditor_state_replays_with_sync_suspension` (ignored, slow) holds the tear
  scope too: the same inputs give the same auditor state as a standalone run and
  as a second pass.

Tests in `chaos/twins.rs`:

- `a_tear_that_cuts_synced_votes_fails_the_restart`: the same planted fault
  on a ChaosTwins episode; the run logs a tear of its crashed node and fails
  the durability check of the restart with the `Invariant violation:
  validator ` prefix.

## Design choices and rejected alternatives

- An open always takes a fresh durable image. Rejected: keeping the old image
  on a reopen; a recovery that truncates a torn tail on the raw context, or a
  reopen that discards unsynced operations, makes that image wrong.
- A blob the storage no longer holds is found with one scan before the tear.
  Rejected: treating `BlobMissing` from the reopen as removed; `open_versioned`
  creates a missing blob instead of returning `BlobMissing`, so that branch
  could not run and the tear would create the blob.
- Only blobs with an unsynced operation are rewritten. Rejected: rewriting every
  shadowed blob; a blob with only synced writes pending already holds its image,
  and a rewrite would lose a write still in flight that the next open would
  otherwise settle.
- A synced write retires the unsynced writes it covers and folds when nothing
  unsynced precedes it. Rejected: folding only at `Blob::sync`; the journal
  calls none after a synced write, so the shadow would keep stale unsynced
  copies for the life of the open.
- `start_sync` with a shadow runs a sync before it returns. Rejected: a spawned
  task that folds after the started sync; that task needs a context in every
  blob, and it dies with the aborted node.
- A `Prefix` cut is uniform in `0..=len`. Rejected: the runtime's per-byte
  run, which on a page rewrite stops inside durable bytes and makes a torn
  `Prefix` plan a clean crash (see "The tear plan and the crash image").
- `TearOutcome::lost` counts every blob that lost an unsynced operation, under a
  clean plan as well, and `partial` only those whose image is neither the clean
  nor the whole one (see "Materialization", step 5); the calibration rule asks
  for `partial`. Rejected: naming the first count `torn`, which a clean crash
  also meets.
- `TEAR_TAG` is `0xb6`. Rejected: `0x7e`, which is `fault_envelope::CRASH_TAG`;
  a later driver that combines both on the same bytes would draw two copies of
  one stream.
- `Garbage` puts a random byte only where the write changes the image.
  Rejected: a random byte at every position a tear does not keep; the paged
  writer resubmits a partial page's durable prefix and its checksum slot byte
  for byte, so every torn rewrite of that page would lose synced records and
  fail Chaos's durability check without a product defect.
- A random byte differs from the byte it replaces and from the submitted one, so
  it is neither byte a `Prefix` or `Subset` tear of that write leaves at its
  position. `garbage` counts a blob only while its image holds a random byte: a
  later write that covers it or a later resize that cuts it off removes it.
  Rejected: counting every blob that a `Garbage` write touched, which counts
  images without a random byte.
- `Garbage` draws its cut by the same rule as `Prefix`, from the stream that
  also gives its random bytes, so with one unsynced write it keeps what a
  `Prefix` tear keeps on the same stream; with several, the later cuts differ.
- `TearPlan::draw` draws `Garbage` for one plan in three, so Chaos and
  ChaosTwins reach garbage in fuzzing. Rejected: a `Garbage` mode no driver
  draws, which leaves it to unit tests; the Chaos journals check each page
  checksum, and garbage never lands on a byte a write resubmits unchanged.
- The tear line is logged for every crash, also when nothing was rewritten, and
  printed on standard error with `CONSENSUS_FUZZ_LOG`, so calibration counts
  crashes from a real build. Rejected: logging only tears that rewrote a blob.
- The tear sits in Chaos's Kill and Reload (the `kill` and `reload` of
  `impl Crashes for Tears`; `enact` only dispatches) and in the ChaosTwins
  crash, not in `restart_durable`, which Rollback and Blackout also call; those
  drivers stay unchanged.
- Chaos runs its full safety suite at episode end
  (`chaos-audit-at-episode-end.md`) and only the overwritable-state checks at
  each step; the durability check of a restart runs in place, so it reads the
  torn journal at once.

## Out of scope

- Injected I/O errors: they need fail-stop recovery contracts of their own.
- Garbage in a crash of the whole runtime (`torn_crash.rs`) or of a host
  (`hosts.rs`): the runtime's own crash model (`PartialWriteMode`) has no such
  mode, and those drivers keep it.
- Other drivers. Follow-ups, each with its own calibration: the sibling Simplex
  crash drivers (Mallory, Rollback) and the Marshal single-node crash
  and compound targets, through `tear_matching` over the victim's partitions; a
  self-contained copy for the Glue Stateful restart, rollback and state-sync
  drivers; and a Chaos instance over the WOTS+C Simplex backend.

# State expiry on one ordered Current QMDB

The [prototype](../../src/qmdb/current/ordered/expiry) keeps Current's ordered
variable-value operation encoding, SHA-256, MMB positions, activity convention and
canonical root. Existing Current databases and their configuration are unchanged.
The experiment adds a validator, a builder-side archive, and a durable validator
store. It has no second state commitment.

## Try it

Run these commands at the workspace root.

```sh
just test -p commonware-storage --test expiry
just test -p commonware-storage --lib qmdb::current::ordered::expiry
cargo test --release -p commonware-storage --test expiry default_lifetime_without_an_archive -- --ignored
cargo run --release -p commonware-storage --example expiry -- 4096 128 synthetic:25000 > blocks.csv
```

The executable takes a mode (`256`, `4096` or `4096/256`), lifetime in blocks,
a trace file or `synthetic:<initial keys>`, and an optional **new** storage
directory. The first two modes use one witness root per bitmap chunk. The
third keeps the 4096-operation bitmap and its Current root, with sixteen
256-operation witness roots per chunk. Renewal is half the lifetime, rounded
down. With a directory the executable
times a separate durable clear journal and installs and reopens two images
on that volume. The first is the final pruned validator. The compact control
writes every current key once into a fresh database using the same chunk width,
record encoding and store. It gives an idealized full-state comparison. A normal
running database also has history. Sizes are file lengths after a fresh checkpoint
and exclude filesystem allocation slack, old checkpoints, archived state and
uncheckpointed diffs.

The synthetic workload seeds one block and runs 1000 more. Each has 64
transactions of five accesses. 80% of accesses target a hot range the size of
1% of the initial key count. The remainder sample a range 1.25 times the initial
key count. Each access is a read with probability 50%, a put with probability
40%, or a delete otherwise.

## Replay a recorded workload

The reader accepts the [statedump trace.bin format](https://github.com/commonwarexyz/monorepo/blob/7e71549d7ecf351b2c4e9c530358ee519e91aa7e/storage/src/qmdb/benches/trace_replay.rs).
Each group is one transaction. Gaps between block numbers produce empty batches.
Use a trusted local workload file. The reader assumes the groups and the number
of empty blocks between them fit the machine's resources.

The optional converter downloads one 1000-block partition of
[ethPandaOps Xatu execution data](https://ethpandaops.io/posts/xatu-execution-layer/)
(CC BY 4.0). It needs curl, Python and DuckDB. `uv` installs DuckDB for the script.
Use a separate input directory for each partition.

```sh
uv run storage/examples/expiry/xatu.py xatu-20000000 trace.bin --first 20000000
cargo build --release -p commonware-storage --example expiry
target/release/examples/expiry 4096 128 trace.bin run-wide > wide.csv 2> wide.txt
target/release/examples/expiry 256 128 trace.bin run-narrow > narrow.csv 2> narrow.txt
EXPIRY_TRACE=trace.bin cargo test --release -p commonware-storage --test expiry recorded_trace_agrees_with_full_current -- --ignored --nocapture
```

The last command checks all three modes against ordinary partitioned ordered Current
with the floor held. It derives renewals from explicit last-write heights and
compares read results, appended operations and canonical roots after each block.

The converter seeds a block with the first observed nonzero pre-values for
balances, nonces and slots. It orders reads before final changes in each
transaction. Accesses use SHA-256 of the address, or of the address and slot.
Account records contain an 8-byte nonce, 32-byte balance and 32-byte code hash.
The input adapter expands individual field updates outside the validator. Slots
carry 32-byte words and a zero slot write deletes the key.

This reconstructs the touched subset. Untouched keys, unknown account fields,
instruction order and reverted call frames cannot be recovered from these
tables. The seed and predecessor distribution therefore differ from a full
Ethereum archive. Final state changes include fee and nonce effects, so the
converter applies them even for unsuccessful transactions. The prototype's
explicit transaction rollback is exercised in the tests. A short lifetime
exercises the mechanism on a small sample. It cannot predict the witness rate
at the default one-million-block lifetime.

## Measure the durable validator

Record the expected Current root and encoded witnesses for each block, then
replay the same input in a separate process with no builder archive. Use fresh
output paths. Repeat with the other modes to compare identical workloads.

```sh
target/release/examples/expiry 4096/256 128 trace.bin --record proofs.bin > blocks.csv
target/release/examples/expiry 4096/256 128 trace.bin --durable proofs.bin validator > durable.csv
```

The second process validates and commits every block, including warm-up, and
checks each root against the recording. Every 32nd block it stages a checkpoint
of the parent, commits the block, publishes the checkpoint and prunes. This
exercises concurrent writes and bounds recovery to at least the parent. At
the end it reopens the tip, reopens one block earlier and recommits the last
block. Both reopens and the final commit must reproduce their expected headers.

After one lifetime the CSV reports per-block microseconds spent in validation
and merkleization, staging, durable commit, publication and pruning, and the
total. Standard error includes percentiles and both reopen times.
`commit_during_checkpoint` includes commits between staging and publication.
The task can finish before the commit returns. `stage_publish_prune` counts
time on the writer, including any wait for the checkpoint. Wall throughput
also includes input and proof decoding. Measure peak RSS on the second process
to include trace decoding and recovery while excluding archive construction.

## Read the output

Standard output has one CSV row per block, including the initial block. Standard
error summarizes the blocks after one lifetime of warm-up and
gives the final state and root. Any two replays at **the same width** must agree
on the root, including `4096` and `4096/256`. Changing the bitmap width changes
the grafted tree and the root.

- `live` includes ordered predecessor repairs. `indexed` also counts cold
  updates still current in the retained log. `direct_only` tracks the same
  writes and read renewals, including renewals on misses, without link repairs.
- Creates and deletes are gross membership changes after in-block cancellation.
  A cold predecessor is the strict cyclic predecessor in the parent ring below
  the live boundary. A shared predecessor can count for several changes.
- Witness counts and bytes include one copy per block. `cold_txs` counts
  transactions charged for at least one cold record. `indirect_txs` counts
  transactions needing a cold record outside their explicit application keys.
  A submitter might have predicted such a predecessor. This trace cannot
  measure the submitter's knowledge.
- Build time covers archive discovery. Validation covers transaction execution,
  witness checks and ordered link repair. Merkleization covers the operation
  frontier, dirty bitmap chunks, grafted tree and canonical root. Apply includes
  aging and pruning. `sweep_us` separately times an independent index removing
  current records when whole chunks leave the log. Do not add it to apply.
- `failed_alone` and `failure_us` measure cold transactions rejected when tried
  individually against the parent without any witnesses. This excludes VM work.
- `diff_bytes` includes the recovery tip, delta-coded clears and the new block's
  delete locations, before journal framing. Disk timings use a separate append
  and commit per diff.
- The two rebuilds stream the retained log into ordered maps and check every
  indexed location. The index can include cold records in a retained chunk, so
  its size can exceed `live`. `control_staging_bytes` measures the payload
  of a separate vector of full key and location pairs. The prototype skips
  this vector. Process RSS, map overhead and native Current's compressed index
  builder are outside this metric.
- The old summary includes the pinned MMB nodes at the log start, the proof roots of
  omitted chunks and the shorter of dense or sparse bitmap encoding for each
  chunk. Dense chunks cost one bit per operation. The packed sync summary adds
  the tail bits. Sync time includes rebuilding both trees and checking the root
  against the authenticated header.

## Validator contract

Use `Db::prepare` with the transaction traces and block-wide witnesses, then
`Db::apply` exactly once per block. A builder can call `Db::build` with a
full-history `Archive` and follow each accepted batch with `Archive::apply`.
Alternatively, a submitter with archive access can call
`Db::submission_witnesses` with an inclusion delay in blocks. This includes
proofs for records and predecessors approaching expiry when a permanent path
already exists. A builder without an archive can call `Db::select_witnesses`
on the pooled attachments. It drops stale, unused, duplicate and still-live
proofs. A newly grafted record or a changed access can still require fresh
evidence. Validators always check the canonical list with `Db::prepare`.

A missing parent record invalidates the block even if the transaction later reverts.
A revert undoes writes and renewals. Each transaction pays for each distinct
cold parent record it uses, even if another transaction used it first. Receipts
express charges in encoded bytes. Fee transfers and transaction signatures are
the application's responsibility.

A read renews the record that answers it once that record reaches the renewal
age. If a read of a missing key needs a parent span to prove absence, it returns
no value and renews the span owner on the same schedule. Several misses in one
span share a single rewrite. A pending update or delete of the owner takes
precedence. Deleting an absent key alone never renews the span.

Validate absence and deletion edges against the parent before filtering deleted
keys. Derive final links only after rollback and last-write resolution. A
create followed by a delete leaves the predecessor's age unchanged. Deleting
an existing key and recreating it still requires evidence for the delete.
The final operation is an update, including when the value is unchanged.
The floor follows Current's `Hold` policy. It advances only when the **global**
active count reaches zero. The number of set bits minus the tip commit gives
that count, so sync needs no separate counter.

The index holds exactly the current updates in the retained log. A lookup
checks the live boundary even when it finds an index entry. Superseding a
record immediately replaces or removes its entry, including when the old
record came from a witness. Pruning drops the remaining entries in each
discarded chunk. This prevents a deleted key from hiding a live predecessor
on a replica that has retained more history.

Consensus must authenticate the **entire header**. It includes the Current
root, policy, activation bounds, height since activation, exclusive tip and
live boundary for the next block. For execution at height H, `end[h]` is
the first position after block h's commit and `grafted_end` is the first
position beyond the chunks with permanent MMB roots.

```text
live_boundary = max(floor, min(end[H - lifetime], grafted_end))
renewal_boundary = max(floor, end[H - renewal])
```

Pending and partial chunks remain live even with very short lifetimes. Reads
still renew on schedule. A fresh chain starts with Current's genesis commit.
For an existing ordered Current database, `Snapshot::from_current` reads
the log and bitmap from Current's safe sync boundary, which can lie slightly
below its inactivity floor. Operations and grafted tree pins cover the older,
fully inactive prefix. No earlier log or per-chunk summary is needed.

`Db::activate` verifies the snapshot against the existing root and spreads
the floor-to-tip interval evenly over one lifetime in location order. No key
is rewritten. Some records can go cold immediately. Use
`Db::activate_with_archive` to seed the builder before the validator prunes
the first cold chunks.

A witness carries an eight-byte location, the encoded ordered update and
leaf-to-root sibling digests. A proof for a grafted chunk can be saved while
live and reused until the activity bit clears. `Archive::witness` returns
`None` for a record whose chunk is still pending. With 4096-operation chunks,
`Policy::short_witnesses_from` can name the first chunk whose paths stop at
256 operations. Earlier chunks keep their original paths. Sync folds the
sixteen smaller roots back into the normal chunk root and verifies the same
Current commitment. A 32-byte value takes 490 bytes with twelve siblings or
362 bytes with eight, including the variable-value length prefix.

For a new chain, 256-operation chunks give the same eight-sibling paths
with a single proof depth. For a chain already using 4096-operation chunks,
changing the bitmap width would change the Current root. The optional
cutover preserves that root and every proof saved for an earlier chunk.

A block must list witnesses in strictly increasing record-key order. Each
must be current, cold and used. Builders should
refresh or remove stale witnesses before inclusion. The authenticated
`Policy::max_witness_bytes` caps the sum of encoded witness sizes, excluding
block framing. The prototype defaults to 4 MiB. Sharing a witness across
transactions consumes the block budget once. Both builder and validator
reject an over-budget block. Values are capped at 256 bytes. The application
can store a digest inline and supply larger objects separately.

## Recovery and sync

`Store::commit` persists the bitmap diff and the operations concurrently.
It publishes the new tip in the manifest only after both syncs succeed.
Either journal can have an unpublished suffix after a crash. The manifest
also tells recovery when a journal is too short. The last complete diff
alone cannot distinguish an interrupted append from a lost committed diff.

Each diff records the new tip and an increasing list of locations to clear.
It includes superseded records, the previous tip and every delete in the new
block. All other new bits start set. A checkpoint and its subsequent diffs
reconstruct the bitmap. Reopening still reads the retained operations to
verify the root and rebuild the index.

Pass the **oldest commit the application may reopen** to
`Store::stage_checkpoint(oldest)`. For a coordinated set of databases, use
the recovery point shared by the set, even if this database is further ahead.
The caller owns this decision. The store verifies the supplied header against
its published history and snapshots the diff journal and newly completed
proof roots up to that commit. A background task merges them with the last
published image and writes the inactive slot. Later commits can proceed
throughout the merge, encoding, write and sync.

`publish_checkpoint` waits for the image, switches the manifest and retires
covered diff sections. Dropping the store or cancelling publication releases
the worker's journal snapshot and bitmap handles before returning. A caller
can reopen immediately in the same runtime. The manifest determines which
checkpoint recovery uses.

`prune` releases only whole chunks that were cold and
grafted at the **published checkpoint**. A staged image never authorizes a
prune. Physical journal sections hold 1,048,576 operations at either bitmap
width. Logical pruning and index removal still advance by whole bitmap
chunks. Disk space for the oldest section is reclaimed when its final chunk
is pruned. A bounded `Store::open` selects the last published commit within the
operation limit and discards later commits. A limit before the checkpoint
returns `Error::Pruned`. Unpublished journal tails and checkpoint slots have
no effect on the selected state.

A sync response includes operations-tree pins at the log start, grafted-tree
pins at the activation cut, proof roots between those cuts, the bitmap from
the activation cut and the retained operations. The validator folds the raw
chunk roots back into the pinned operations peaks. This check matters because
a zero bitmap makes a grafted leaf equal to the supplied root. The grafted
tree alone cannot tell whether that chunk was empty. For a peak spanning
the activation cut, the inactive prefix's grafted pins supply the raw digests.
Replay checks any delayed merge against the corresponding omitted root.
The validator rebuilds both trees and compares the canonical root, including
pending and partial chunks, with the trusted header.

This prototype caches the retained log, its boundary pins, a B-tree of full
retained keys and the bitmap since the activation cut in memory. The
background worker still materializes one complete checkpoint during a merge.
The validator supports competing batches on one parent. Network transport,
coordinated checkpoint scheduling and pipelined chains of unapplied batches
are outside the experiment.

The durable store uses a dedicated partition prefix. Its version 2 manifest
records the proof policy and identifies the larger journal sections. Earlier
prototype stores require a fresh install or a new snapshot.

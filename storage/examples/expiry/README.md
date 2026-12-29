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

The executable takes the operations per chunk (256 or 4096), lifetime in blocks,
a trace file or `synthetic:<initial keys>`, and an optional **new** storage
directory. Renewal is half the lifetime, rounded down. With a directory it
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

The last command checks both widths against ordinary partitioned ordered Current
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

## Read the output

Standard output has one CSV row per block, including the initial block. Standard
error summarizes the blocks starting when the initial block first expires and
gives the final state and root. Any two replays at **the same width** must agree
on the root. Width changes the grafted tree and the root.

- `live` includes ordered predecessor repairs. `direct_only` tracks the same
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
  aging and pruning. `sweep_us` separately times a second index removing the same
  expiring records. Do not add that time to apply.
- `failed_alone` and `failure_us` measure cold transactions rejected when tried
  individually against the parent without any witnesses. This excludes VM work.
- `diff_bytes` includes the recovery tip and delta-coded clears, before journal
  framing. Disk timings use a separate append and commit per diff.
- The two rebuilds stream the live suffix into ordered maps and compare both
  with the live key locations. `control_staging_bytes` measures the payload
  of a separate vector of full key and location pairs. The prototype skips
  this vector. Process RSS, map overhead and native Current's compressed index
  builder are outside this metric.
- The old summary includes one root per omitted chunk plus its shorter dense or
  sparse bitmap encoding. The packed sync summary adds the tail bits. Sync time
  includes rebuilding both authenticated trees and verifying the header.

## Validator contract

Use `Db::prepare` with the transaction traces and block-wide witnesses, then
`Db::apply` exactly once per block. A builder can call `Db::build` with an
optional full-history `Archive` and follow each accepted batch with
`Archive::apply`. Validators do not have access to this archive. A missing
parent record invalidates the block even if the transaction later reverts.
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
create followed by a delete leaves the predecessor's age unchanged. Identical
puts still append an update. The inactivity floor advances only when the
**global** active count reaches zero. The last commit has a set activity bit
but is excluded from that count.

Consensus must authenticate the **entire header**. It includes the Current
root, policy, activation bounds, height since activation, exclusive tip and
live boundary for the next block. For execution at height H the live cutoff
is the larger of the inactivity floor and the exclusive end of block `H - lifetime`. The analogous cutoff for renewal uses the renewal age. A fresh
chain starts with Current's genesis commit. `Db::activate` accepts an existing
snapshot with full activity bits and the roots for any omitted prefix. It
distributes the previous floor-to-tip interval evenly over one lifetime in
location order. It preserves the root and performs no mass rewrite. Import
from an older on-disk database that has already discarded this summary requires
a source for the missing prefix.

A witness carries an eight-byte location, the encoded ordered update and
leaf-to-root sibling digests. A proof for a grafted chunk can be saved while
live and reused until the activity bit clears. MMB delays some merges. If a
record expires in a pending or partial chunk, supply its record with an empty
path while the validator still has its exact bytes. Generate the lasting path
once its chunk root exists. Stale, redundant, duplicate and unused witnesses
are rejected. Builders should refresh or remove them before inclusion.
Values are capped at 256 bytes. Larger values and their availability belong
to the application, which can store their digest inline.

`Store::commit` persists a sorted list of every cleared location, including the
previous tip, before appending the operations and publishing the new manifest.
`stage_checkpoint` writes an exact image in the other slot and starts its
sync. Further commits can proceed before `publish_checkpoint` waits for that
sync and switches the manifest. Publication retires covered diff sections.
`prune` releases only complete cold chunks whose roots are already in that
checkpoint. Publish and prune at finalized heights. Bounded reopen cannot
select a tip before the published checkpoint or one that needs pruned log
bytes. Recovery replays operation kinds and delta-coded clears, rebuilds the
frontier and grafted tree and checks the canonical root. It never re-executes
transactions.

This is a prototype. The running validator caches the retained log and full
bitmap in memory, uses a B-tree of full live keys, and supports competing
batches on the current parent. The durable store uses a dedicated partition
prefix. It has no migration tool, network transport, background checkpoint
scheduler, or pipelined chain of unapplied batches. Packed sync is a single
pinned snapshot and relies on a separately authenticated header.

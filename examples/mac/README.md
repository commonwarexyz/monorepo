# commonware-mac

Short signature-free transactions on commonware Simplex.

This example implements the MAC-based transaction authentication protocol of "Short Signature-Free
Transactions in Byzantine Consensus" (Algorithm 1 and the proposer-bound optimization of Section 4)
on top of commonware Simplex under the `n >= 5f + 1` fault model. Validators and users use
post-quantum cryptography from genesis (ML-DSA-65 identities, consensus votes, and published block
records, ML-KEM-768 authenticated sessions and p2p links via SAKE V1 + CUPS V1 with
ChaCha20-Poly1305, and keyed BLAKE3 MAC authenticators). Execution runs strictly after
finalization on `commonware-glue`'s executor, ordered stateful mode, and `transfers::Selection`
over a QMDB.

## Architecture

```text
 users --TCP, SAKE(ML-KEM-768, ML-DSA-65)+CUPS--> session server --> pool        checker
   ^     (Submit / SubmitBatch up to 16)               ^  epoch notices      (seeds, floor,
   |  BlockStream (f + 1 signed records)               |                       rejections)
   |  Exoware Store <--- Publisher <---+               |                         ^   ^
 validators --p2p lookup, SAKE+CUPS----+---------------+-------------------------+   |
        | votes, certs, resolver       | RS shards     | columns                 |   |
 +------v------------------------------v---------------v-------+                 |   |
 | simplex engine (Scheme = reports + ML-DSA-65, N5f1)         |                 |   |
 +------+---------------------------------------------+--------+                 |   |
        | automaton, relay, reporter                  | activity                 |   |
 +------v--------------------+                        |                          |   |
 | Gated + MacVoteGate       |<--- notarizations (R) -+                          |   |
 |   shards + columns out    |  gate_verify: block + R + column + Checker -------+   |
 +------+--------------------+                                                       |
 +------v--------------------------+                                                 |
 | marshal coding Marshaled        |  propose: R + pool + parallel tags/columns      |
 |   shards::Engine (Reed-Solomon) |  verify (certify): public block + R only        |
 +------+--------------------------+                                                 |
        | finalized blocks, in order (the log)                                       |
 +------v--------------------------+                                                 |
 | glue::executor                  |  one executed block per finalized block         |
 +------+--------------------------+                                                 |
 +------v--------------------------+                                                 |
 | stateful ordered mode           |  ledger.rs (glue::transfers against QMDB)       |
 |   finalized hook ---------------+--> pool prune, checker raise, epoch, wake ------+
 +---------------------------------+
```

### Erasure-coded dissemination and vote gating

Blocks disseminate through `commonware-consensus`'s erasure-coded marshal (`Marshaled` and
`shards::Engine`) using Reed-Solomon coding (`coding_config_for_participants`). Each block uses
canonical compact encoding with a first-appearance unique-sender table and varint transaction
fields. Consensus votes carry the coding `Commitment` (block digest, shard Merkle root, context
digest, and coding config) plus the validator's MAC `Report`.

```text
Leader prepare (after own vote for parent, or on parent notarization):
  pool.select_excluding_slices_snapshot -> Checker + body + column transpose -> PreparedPrefix
  -> send EarlyColumn (low priority) -> Handoff::Wait (ready at max(certification, vote + build))

Leader propose (once prepare answered Wait and parent is certified):
  reuse PreparedPrefix (dropped if (round, parent) differs or a step-bounded walk saw a removal)
  -> top up up to (cap - prefix.len) from post-prefix inserts and foreign-parent R rejections
  -> Checker + incremental body append + ColumnFinal (or cold Full) -> Block digest
  -> stage Report in LeaderReports -> Marshaled RS-encodes block -> Commitment
  -> MacVoteGate promotes Report under (round, Commitment)
  -> Gated::broadcast requests shard broadcast (high) -> Simplex syncs and publishes vote
  -> Gated::report(own Activity::Notarize) sends ColumnFinal or Full (normally after vote)

Follower verify (before signing Notarize):
  shards arrive --> Marshaled::verify checks assigned shard Merkle proof
                --> shards::Engine reconstructs full Block (k shards)
  parent + block reconstructed --> verify_public_block (context, height, R)
  leader column arrives        --> check_column_and_record_report (Checker -> Reports)
  all pass                     --> MacVoteGate answers true -> Simplex signs Notarize

Certify (after notarization):
  Marshaled::certify runs Application::verify (public block + R only, no column wait)
  so a withheld private column never blocks certification.
```

A user opens one long-lived ML-KEM-768 / ML-DSA-65 session to each validator to obtain per-epoch
MAC keys derived from each validator's per-epoch seed and subscribes to pushed consensus view
updates (`Request::Views`). When a session has sent nothing for its keepalive interval (default
20 seconds with per-session jitter), the client sends a lightweight keepalive request so idle
sessions stay open past server and socket idle timeouts without redialing, while servers still
close silent sessions. Algorithm 1's unbound tags (`Binding::None`) are the default: once the user
holds keys for an epoch from at least `4f + 1` validators, it builds one compact bit-packed
authenticator and submits the transfer over its existing sessions to the next `fanout` upcoming
leaders (default 3), computed from the `(f + 1)`-th highest pushed view using the validators'
round-robin elector (or `f + 1` evenly spaced validators before a view is known). Section 4's
proposer binding (`Binding::Proposer`) remains available via `--tag-binding proposer`, trading
2 fewer bits per tag at `n = 50` (23 vs 25 bits) for binding each submission to one proposer.
There is no mempool gossip. While proposing, a validator excludes every transaction from its own
unprocessed ancestors, and excludes from other leaders' unprocessed ancestors only the transactions
whose notarization `R` reached `2f + 1` yes votes. It embeds the parent block's notarization `R`
and sends each peer its column of tags. Peers compare tags through the durable `Checker` and attach
a compact yes/no report to their Simplex notarize vote. After finalization, each validator settles
the parent block's pending transactions from the `2f + 1` yes rule over `R`, applies valid
transfers in order to the QMDB, and prunes from its local pool its own block's ordered transactions
and every transaction settled as `Applied` or `Dropped`. A transfer rejected under another leader
stays eligible so a faulty leader cannot burn it.

Each account tracks its lowest unconsumed nonce (`base`) and a 64-bit run-ahead bitmap covering
nonces `base + 1 ..= base + 64`. Any unconsumed nonce within `base..=base + 64` applies in any
order: applying `base` advances `base` past all contiguous set bits, and applying `base + 1 + k`
sets bit `k`. Replays (below `base` or with bit set), `u64::MAX`, and nonces beyond `base + 64`
settle as `Dropped` without modifying account state. Because order between a sender's transfers
does not matter within the 64-slot window, a leader that orders a later in-window nonce first
applies it harmlessly and a stranded transfer costs one resend. Callers keep pipelined nonces at
most 64 beyond the lowest unconfirmed nonce, matching the validator's default per-account pool cap
of one full window (65 pending submissions).

The running example confirms transactions by the executed record produced in the next block (way 2
in the paper). Way 1 (`report::fast_path`) is implemented and unit tested in the library but is
not wired into the running node. When a validator configures a store, each archived `Executed`
block retains its `settled` and `pending` transfer lists (tagged `0x01`) for `Publisher`. When
no store is configured, archived `Executed` blocks omit both transfer lists (tagged `0x00`) and
the next height reads the parent's pending transfers from a 1-block memory cache or, after a
restart, from marshal's finalized block archive. Whether a store is configured is fixed for a
validator's data directory and is checked at startup against any non-genesis executed tip (if the
store setting changes after a crash with executed blocks archived above a genesis cursor, the
executor's `execution is not deterministic` panic can also fire on replay). After
each block executes with a store configured, the validator's `Publisher` signs a
`PublishedBlock` containing the settled transactions (applied or dropped, with rejected entries
omitted) and writes it to an Exoware store. Clients and standalone readers run `BlockStream` to
accept each height once `f + 1` distinct validators sign the identical record. Clients also confirm
application when `f + 1` distinct validators report an account state where the transfer's nonce is
consumed (below `base` or marked in the bitmap) via `Request::Account`, so transfers still confirm
when the store is unavailable. The submit helpers require the caller to issue at most one distinct
transfer per account nonce.

The session server uses `AdmitAll` in this demo, admitting every ML-DSA-65 user key. A production
deployment should supply an `AdmissionPolicy` restricting which user keys may open sessions.

## Usage

_To run this example, you must first install [Rust](https://www.rust-lang.org/tools/install)._

First, start a local Exoware simulator in one terminal (stores data under `./data/exoware`,
is unauthenticated, and listens on all interfaces at `0.0.0.0:8080` by default):

```bash
cargo run --release --bin commonware-mac -- simulator
```

Next, start six validators, each in its own terminal. Every validator derives its ML-DSA-65 key
from `--index`, listens for peers on `3000 + index`, listens for user sessions on
`4000 + index`, and publishes executed blocks to `--exoware-url` (default
`http://127.0.0.1:8080`):

```bash
cargo run --release --bin commonware-mac -- validator --index 0
cargo run --release --bin commonware-mac -- validator --index 1
cargo run --release --bin commonware-mac -- validator --index 2
cargo run --release --bin commonware-mac -- validator --index 3
cargo run --release --bin commonware-mac -- validator --index 4
cargo run --release --bin commonware-mac -- validator --index 5
```

Never derive keys from sequential integers outside a demo.

In another terminal, start a standalone reader to follow and print every verified executed block
from sequence 1 (add `--live` to follow only new records):

```bash
cargo run --release --bin commonware-mac -- stream
```

In another terminal, start a demo user. User `0` connects to all six validator session ports,
fetches keys for the open epochs, follows the live executed block stream, and submits three
transfers of `10` units to user `1`:

```bash
cargo run --release --bin commonware-mac -- user --index 0 --to 1 --amount 10 --count 3
```

All validators must pass the same chain parameters: `--validators`, `--p2p-base-port`,
`--key-epoch-length`, `--tag-binding` (`none` default, or `proposer`), `--funded-accounts`, and
`--genesis-balance`. The `validator`, `user`, and `stream` subcommands all accept `--exoware-url`
and `--exoware-api-key`, and must agree on `--validators`. The `user` subcommand must also match
`--session-base-port` and `--tag-binding`, and accepts `--index`, `--to`, `--amount`, `--count`,
`--start-nonce`, `--fanout`, `--proposer`,
`--resubmit-timeout-ms`, `--deadline-ms`, and `--interval-ms`. Running `user` a second time
on the same network requires `--start-nonce` set to the next unused nonce (for example
`--start-nonce 3` after a first run with `--count 3`). Validators and `user` also run if the
simulator is offline, confirming transfers through `Request::Account` nonces and publishing the
backlog once the store returns.

### Resetting a local network

Each validator stores its state under `./data/mac-<index>` and the simulator stores its state
under `./data/exoware`. To start a fresh network, stop all validators and the simulator, remove
`./data` so validator state and the store reset together, and restart every `stream` and `user`
process.

## What the logs show

- Each validator logs `starting mac validator` with its participant index, ports, store URL,
  derived tag length, and key epoch length, followed by `executed block` with the executed
  height, executed block digest, QMDB state target, settled count, and pending count as blocks
  finalize. A transfer appears as `pending=1` in the block that orders it and `settled=1` in
  the next block once `R` arrives. The logged executed block digest differs between validators
  with a store (full form) and without a store (compact form) at the same height, so compare
  `state` (the QMDB state target) across mixed validators.
- The user logs `user online` once it holds keys for an open epoch from at least `4f + 1`
  validators, logs `accepted block` for each block accepted by its live `BlockStream`,
  and logs `transfer applied` once an accepted block marks the transfer applied or `f + 1`
  validators report an account state with the transfer's nonce consumed. If it stops before
  confirming application, it logs `transfer not confirmed` with what it observed (whether an
  accepted block reported `Dropped` and the `(f + 1)`-th highest base (lowest-unconsumed) nonce
  validators reported), which is
  an observation rather than a negative outcome.
- The `stream` subcommand prints one summary line per accepted height with its executed digest
  and transaction count, followed by each applied or dropped transaction in that block.

## Limits

- Committee size is at least 6 validators (`N5f1`, `f = (n - 1) / 5`).
- Block size is capped at 64 transactions per block in the demo binary, while the library ceiling
  is `Report::MAX_ENTRIES` (262,144). At `n = 50` and the cap, worst-case sizes are 32,771 B
  (32.00 KiB) per `Report`, 24.75 MiB (25,952,256 B) of transfers, 1.72 MiB (1,804,150 B) per
  notarization, 26.47 MiB (27,758,509 B) per compact `Block`, 28.19 MiB (29,562,677 B) per p2p
  backfill message (block plus two notarizations), and 22.00 MiB (23,068,672 B) for the in-memory
  transaction vector. Session batch frames carry 1..=16 submissions (`MAX_SUBMIT_BATCH`), with
  the server charging the full batch quota before decoding any submission. Every remote decode
  (p2p, blocks, shards, columns, reports, session frames, and published records) is bounded by
  configuration. One Exoware stream frame is bounded only by the Exoware SDK.
- Validator memory and disk retention windows at `n = 50` and the 262,144-transfer cap (binary
  MiB = 2^20 B, default 25-bit unbound tags unless noted):
  - `shards::Engine`: 16 buffered shards per peer (1.56 MiB max shard data at `k = 17`, 24.92 MiB
    per peer, 1.19 GiB across 49 peers) and 16 commitment records (775.56 MiB for 16 cached full
    blocks, plus 77.86 MiB per locally proposed block whose 50 shards remain cached).
  - `BuiltColumns`: 8 proposed blocks of 50 pre-encoded columns (312.52 MiB at 25-bit tags,
    287.52 MiB at 23-bit tags).
  - `Columns`: per authenticated sender, 4 completed columns by arrival order (156.26 MiB at
    25-bit tags, 143.76 MiB at 23-bit tags), 2 early prefixes keyed by 128-bit sender id
    (78.13 MiB at 25-bit, 71.88 MiB at 23-bit), and 1 pending finalizer (39.06 MiB at 25-bit,
    35.94 MiB at 23-bit), totaling 273.45 MiB at 25-bit tags across 50 senders.
  - `BlockDigests`: 16 blocks of transaction digests (8.00 MiB per block, 128.00 MiB total).
  - `Application` prepared prefix: 1 slot (102.81 MiB own data at 25-bit tags, 99.69 MiB at
    23-bit tags, plus up to 88.00 MiB if all 11 ancestor digest slices miss `BlockDigests`).
  - Compact ledger cache (when no store is configured): 1 parent input block (48.47 MiB) plus 8
    in-flight execution summaries (16.00 MiB each, 128.00 MiB total).
  - `Reports`: 256 report rounds (8.00 MiB for one local report per round).
  - `NotarizationCache`: notarizations at or above the last finalized view (1.72 MiB each).
  - `SharedPool`: defaults to 65 entries per account (one nonce window) and
    `max(256, 4 * max_transactions)` total (1,048,576 entries at the cap, 285.00 MiB payload at
    25-bit tags before map and slab overhead).
- Together, these bounded windows sum to 2.93 GiB (2,997.67 MiB, or 3.21 GiB including the
  default 4-block pool payload) at worst-case block density, before pool index overhead, active
  notarizations, and cached shards on locally proposed blocks. Durable rejections are bounded in
  age to 3 key epochs `[T - 1, T + 1]` rather than by per-epoch count. Session connection and
  rate limits bound active traffic. The in-memory QMDB account index uses seeded
  `Hashed<EightCap>` (64-bit bucket keys, keeping lookups constant-time beyond hundreds of
  thousands of accounts). Executed blocks, marshal archives, and QMDB history are not pruned in
  this example.
- The local simulator is unauthenticated and listens on all interfaces (`0.0.0.0`), so anyone who
  can reach it can overwrite or prune any validator's keys (removing records or stalling a
  publisher with a junk key, never forging a valid validator signature). A real deployment gives
  each validator an authenticated credential scoped to its own key prefix `0x01 || index`.
- Published records carry no chain or run identity. Reusing validator keys across runs without
  resetting validator data and the store together mixes runs or stalls publishing until the new run
  reaches the old store tip.
- Replacing or wiping the store under running validators is not detected or repaired. Stop all
  validators and remove `./data` (validator state and store) together.
- `BlockStream` subscribes to the store log and reads no key-value ranges, so history evicted by
  a store retention rule is not recoverable through `BlockStream`.
- `BlockStream` holds up to `max_pending` (default 16,384) pending heights per validator. If
  validators publish a backlog one after another with more than `max_pending` heights of spread,
  excess heights cannot accumulate `f + 1` claims on live or replay streams, while the client's
  `Request::Account` nonce rule still confirms transfers.
- Debug builds embed ML-DSA-65 public keys (1,952 bytes) in Simplex consensus contexts, producing
  large unoptimized async state machines. The binary configures worker threads with
  `validator::RECOMMENDED_STACK_SIZE` (8 MiB).

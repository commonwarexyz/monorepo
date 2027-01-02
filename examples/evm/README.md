# Commonware EVM example

Send two 17 wei payments through Exoware RPC to a local proposer.
A registered secondary follows the chain over P2P and publishes the
finalized payments to the Exoware Store. The example reads both receipts
and the recipient's closing balance back from the Store.

## Run locally

Start the [Exoware simulator](https://github.com/exowarexyz/monorepo/tree/main/examples/simulator)
from an Exoware checkout on a private network. It listens on all
interfaces and accepts requests without credentials.

```bash
cargo run -p exoware-simulator -- server run --port 8080
```

In a second terminal, run the example from the Commonware workspace.
Use a release build to keep voting key generation and signing fast.

```bash
cargo run --release -p commonware-evm-example
```

The example connects to `http://127.0.0.1:8080` by default. To use a
different Store, append `-- --store-url <URL>` to the second command.

The first payment opens a WOTS+C account. The second uses the next
one-time spending key. The wallet signs both in advance and submits
them in order without waiting for finality between them.

```text
                         account nonce   spending key   recipient
genesis                         0             K0           0 wei
first payment   17 wei       0 -> 1        K0 -> K1      +17 wei
second payment  17 wei       1 -> 2        K1 -> K2      +17 wei
                                                         -------
                                                          34 wei
```

If both payments land in the same block, both output lines show the
block's closing balance of 34 wei.

The [node](src/bin/node/main.rs) uses [commonware-evm](../../evm/README.md)
with Keccak-256 WOTS+C votes, authenticated lookup and a temporary QMDB
directory. SLH-DSA-SHAKE-128f authenticates the handshake. Each direction
uses a separate WOTS+C chain to sign cleartext SIPS records. Both EVM
binaries use mailloc. The fleet retains up to 16 GiB of freed pages for
reuse. The local node uses the allocator defaults.
The validator listens on `127.0.0.1:8228` for peer traffic. Use `--port` to
change the port, `--chain-id` to select the chain and `--seed` to set the
demo handshake key. Each run generates a fresh voting tree for one
256-block epoch. One validator is enough to exercise the code paths
on a laptop. It provides no fault tolerance.

Each invocation generates a new wallet and keeps its signing reservations
in memory. Discarding those reservations is safe only because the wallet
seed is discarded too. For persistent wallets, see the
[WOTS+C guide](../../evm/WALLET.md).

## Publish to Exoware

The proposer and secondary run in one process. Each has its own
authenticated P2P listener, handshake key and database. The genesis
registry gives the secondary network access only. It dials the
proposer and independently verifies and applies finalized blocks.
Its listener defaults to `127.0.0.1:8229`. Use `--secondary-port` to
change it.

```text
wallet --> eth_sendRawTransaction --> proposer
                                        |
                                  blocks and proofs
                                        v
                               registered secondary
                                        |
                                  finalized output
                                        v
wallet <-- eth_getTransactionReceipt -- Store
```

The [adapter](src/bin/node/exoware.rs) uses an in-process Exoware RPC
server. Its submission hook forwards each request once to the proposer.
Only the secondary feeds the Store writer. The example opens no public
RPC port. Its codec indexes native `0x7a` transactions and receipts for
the configured chain. The demo uses RPC for submission and indexed
reads. A server exposing simulation or replay must also install the
chain's execution rules and precompiles.

The Store prefix includes the genesis hash. After publishing genesis, the
example takes up to 32 consecutive blocks already waiting in the queue.
It sends a lone block immediately. Each height gets its own state changes
and head marker, even when there are no user transactions. A gap or a
wrong parent stops publication.

```text
secondary applies 40, 41, 42
           |
           +--> Store [rows 40..42 | heads 40..42] --> notify RPC in order
```

If the range exceeds the Store request limits, the writer commits the data
in chunks before publishing all the head markers together.

The example reports times in microseconds. Fields ending in `_after_us`
start when the wallet submits the signed bytes. They mark acknowledgement,
application of the finalized block by the secondary, Store publication and
the first successful receipt read. `commit_us` measures the Store write itself.
The example then verifies the block and balance through a fresh Store reader.

A separate RPC service can use
[`routing::IndexedElection` and `routing::follow`](src/routing.rs).
The service reads the roster and relay addresses from its published
head and verifies Simplex certificates as they arrive. Each wallet
request uses the elected relay held in memory. The one-proposer demo
calls its local node directly.

Connect the certificate feed with `EvmNodeBuilder::with_certificates`.
Notify the follower after publishing a registry edit or epoch boundary.
The [routing example](src/routing.rs) shows the server setup and
[submission routes](../../evm/README.md#rpc-and-indexing) describes the
validator's HTTPS endpoint.

## Stable-leader experiment

Build for the CPUs in the deployment. Use a new, private output directory.
The generator writes disposable signing keys, a manifest and the public
roots for epoch zero. The deployer runs each validator with `--hosts` and
`--config`.

Transfers sign an empty EIP-2930 access list. Orders name the bid, ask,
sequence and trader position. [Access lists are optional](../../evm/README.md#optional-access-lists).
The proposer includes any additional keys in the block so validators can
load them from their own state.

```bash
umask 077
export CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
cargo build --release -p commonware-evm-example --features fleet --bin commonware-evm-fleet
target/release/commonware-evm-fleet generate --tag "$TAG" --output "$RUN"
deployer aws create --config "$RUN/config.yaml"
# Collect the applied and complete events from every validator.
deployer aws destroy --tag "$TAG"
```

Use a fresh configuration for each run. Each process refuses to reuse
its storage directory. The generator signs the workload before voting
starts. The same validator leads the first term of every epoch, and each
epoch uses fresh voting keys.

### Where transactions come from

Every benchmark runs the generator on a separate machine. A four-validator
run therefore needs five workload machines, plus the deployer's monitoring
host. Only the generator gets the wallet seed and recorded requests. It has
no vote.

```text
generator                       leader                     followers
    | <--- authenticated dial ----- |                           |
    | ---- signed transactions ---> | ---- coded proposal ----> |
    | <--- admission results ------ | <---- Simplex votes ----- |
    | <--- applied transactions --- |                           |
```

After the other validators are ready, the leader dials the generator.
Each side authenticates the other. The leader then signals that voting
can begin. Peer discovery can take longer than a stream read timeout.

The generator keeps up to eight batches in flight. A batch carries up to
4,096 signed transactions and keeps each wallet's nonces together.
When the leader replies, those wallets can submit more transactions
while other batches are still being checked. Only an applied receipt
with the exact signed bytes frees a place in the window.

Pass `--trusted-relay` to `generate` to run a stateless relay on the
generator machine. After presigning, the relay decodes each offered
batch and verifies its signatures using public keys supplied by the
wallets. It sends the signed bytes and a 32-byte verdict per transaction
over a separate authenticated protocol. Only the leader accepts these
verdicts. It checks the live keys and account state at admission and
verifies signatures during proposal. This option requires the external
generator and cannot be combined with `--serve`.

To submit your own transactions, pass `--serve service.yaml` to
`generate`. This starts a continuous service without a generated workload.
The following example funds the registry administrator with 100,000
native tokens at genesis. Replace the placeholder address in both fields
with the address derived from your administrator's opening specification.
Only a wallet with the matching keys can use those funds. The relay list
follows validator numbers, with one entry per seat.

```yaml
admin: "0x1111111111111111111111111111111111111111"
funded: ["0x1111111111111111111111111111111111111111"]
relays:
  - null
  - ["tx.example.org", 443]
  - null
  - null
```

All seats start eligible to propose. The stable leader starts in seat 1.
Only proposers can have a registered relay. A null entry leaves an eligible
seat without a public route. The admin can call `setProposer(name, false)`
at `0x0200` to make a seat vote-only from the next epoch.
A separate `addSecondary(name, networkKey, endpoint)` call registers a
P2P peer without allocating a seat or a transaction relay. The benchmark
generator needs neither registration nor a voting key.
A relay may use an IP address or a DNS name. The operator
must run the HTTPS relay and restrict its upstream to the local validator.

```text
RPC ---- HTTPS ----> relay ---- POST 127.0.0.1:8547/v1/transactions
                                  signed bytes in, 32-byte hash out
operator ---------------------- GET  127.0.0.1:8546/v1/validators
```

Both listeners bind to loopback. Expose only the POST path through the
relay. Bound request size, rate and concurrency at the edge. The validator
checks signatures and account state. The returned hash acknowledges local
admission. Watch for the finalized receipt to learn the execution result.

### Validator operation

The default epoch lasts 65,536 blocks. For a shorter exercise, pass
`--blocks-per-epoch 256` to `generate`. The generator selects a smaller
tree for epochs of at most 256 blocks.

Each validator builds the next tree on a dedicated thread so proposal
workers stay available. It signs the public roots with its stable SLH-DSA
key. Non-leaders send one fee-free `0x7a` transaction to the leader on a
bounded authenticated channel. The leader queues its own transaction locally.
The registry at `0x0200` checks the signature and accepts one record per
validator for the upcoming epoch. The call uses block gas and needs no fee
wallet. The fleet sends once. A missed registration leaves that validator
voting with SLH-DSA. See [voting keys](../../evm/README.md#wotsc-votes).

```text
validator A --> signed call --> leader pool --> block h      in epoch e
validator B --> signed call --> leader pool --> block h + 1  in epoch e
                                                  |
                       finalized last block of e -+--> votes in e + 1
```

After an empty block, an empty pool waits up to 100 ms for admission.
The fleet retains 1,024 finalized blocks for backfill. A missing block can
hold up every later height. The single-region fleet gives a fetch attempt
500 ms before retrying. Set `OrchestratorConfig::fetch_timeout` for the
latency and bandwidth of your deployment. Every replica must report the
full workload before a run is complete.

Pass `--optimistic-views` to `generate` to set how far the stable leader
can propose ahead. The default is three. A direct notarization advances
the window. Use the same setting for all peers so their queues and vote
admission windows cover the same burst.

The fixed committee gives every follower one shard from the leader and
one relay from each other follower. The broadcast receiver and the
decoder each need room for the views that can arrive together. At the
default setting a 50-validator committee needs the following capacity.

```text
50 validators      1 assigned + 48 relayed = 49 shards per view
 4 live views      1 current  +  3 ahead   = 196 queue slots
```

The fleet caps each broadcast queue at 192 MiB of payload per live view.
If larger gas limits make that budget bind, a simultaneous burst can
drop shards. Backfill and the other channels each use a separate 64 MiB
budget with room for at least one message.

The vote queue sizes each entry for a single signed vote. A committee
certificate carries multiple signatures and has its own queue. The
distinction matters when votes for several views arrive together.

```text
49 remote voters x 2 votes per view x 4 live views = 392 votes
```

Pass `--workers` to set the compute budget per validator. Each process
also has four runtime workers. On a 32-core host, `--workers 28` assigns
five workers to transaction execution. With direct submission, the leader
reserves 19 workers for admission and shares four across consensus, block
signature checks, QMDB and receipt checks.

With `--trusted-relay`, the leader checks signatures at proposal, so it
shares all 23 remaining workers across those tasks and admission. Followers
use the same split. With a smaller budget, a stage without dedicated workers
uses the shared pool.

Each validator shares a 2,048 MiB page cache across the state and consensus
journals. Pass `--page-cache-mib` to `generate` to change the budget. Journal
cache hits include reads served from the in-memory tail. The separate
`--state-cache-mib` budget covers the keys, values and code bytes of a
decoded parent. It defaults to 256 MiB. Zero disables this cache. Its
budget excludes allocation overhead and concurrent execution snapshots.

### Uniform traffic

The default workload uses 100,000 wallets. Each transfers 1 gwei
to its own recipient. Every validator checks the credited balances. Pass
`--workload clob` to `generate` for 50,000 traders across 4,096 markets.
The [order book](src/bin/fleet/workload.rs) runs the same bytecode as the
[reference contract](https://github.com/commonwarexyz/monorepo/blob/a88a3e168f/examples/evm/src/evm/clob.rs).
It stores one bid and one ask per market. Each trader alternates sides and
declares four storage keys. Every replica checks the emitted orders against
the sequence counters in the applied diff. Count one transaction per order,
including orders that rest. The `fills` field counts orders with a nonzero fill.

Use `--block-gas-limit` to adjust the block budget. When transactions
use less gas than they reserve, the leader can add more batches to the
same block. The `applied` event reports charged gas in `gas`, raw
transaction bytes in `bytes` and the full consensus block size before
erasure coding in `encoded`. The latter includes the supplemental list.

The node and fleet generator both accept `--state-gas-per-byte`. The
default is 1,530. Use zero for Osaka pricing. These examples keep the
[same price](../../evm/README.md#pricing-new-state) throughout a run.
A host can [schedule a new price](../../evm/README.md#choosing-the-rules-for-a-block)
at an epoch boundary.

The generator sends signed batches to the leader, which admits them
through `NodeHandle::submit_batch`.
Each batch reads balances, nonces and keys from one executed parent.
The generator tracks the outstanding bytes per wallet. It can process
applied receipts while the validator checks the next batch.

Fleet benchmarks fix the base fee at 1 gwei per gas so sustained load
cannot price out the presigned transactions. Each workload transaction
pays the base fee plus its tip on the gas charged. The client-driven
`--serve` mode and the local node use the default EIP-1559 adjustment.

```text
generator                               validator
  A1 A2 A3 ----+                       +-- check A1, A2, A3 in order
  B1 B2 -------+--> signed requests ---+-- check B1, B2 in order
       ^                                      |
       +--------- applied receipts -----------+
```

Uniform traffic gives earlier steps a higher tip so a busy wallet cannot
crowd out the other openings. Registration calls consume block space and
gas. Each `applied` record reports their count in `registrations` and
counts only workload transactions in `count` and `total`. Count only
successful transactions at matching heights on all replicas.
Separate opening payments from steady traffic and include the elapsed
time for empty blocks and epoch changes. The timed path includes the
generator link and validator admission. Wallet signing, public RPC and
external indexing happen outside the measurement.

### Recorded activity

Pass `--activity FILE` to replace the uniform rounds with a sequence of
wallet and destination pairs. Each row contains two little-endian
integers. There is no header.

```text
              u32                  i32
transfer      sender               recipient
clob          trader               +market buys, -market sells

order rows    (0, +3)   (1, -3)   (0, -1)
wallet 0      buy 3 -------------> sell 1
wallet 1                sell 3
```

Wallet IDs start at zero and must be dense. Every wallet must send at
least once. A transfer needs a different recipient. Market numbers start
at one. Use `--wallets` to check the number inferred from the input.

The generator opens each funded wallet with a signed, zero-value self-call.
Once all openings have applied, the generator draws up to 16,384 new
rows at a time while space remains in `--window`.
The default window is 65,536. Larger windows raise the fleet's pool
capacity as needed, leaving room for validator registrations.

During `--activity` replay, the generator and validators allow 16,384
outstanding calls per wallet by default. A busy wallet can submit four
full batches of 4,096 calls while it waits for the first receipt.
It waits for each admission reply before sending the next batch.
Use `--max-txs-per-sender` to change how much of the shared pool one
replay wallet can occupy. In service mode, the pool allows 4,096 calls
per `(sender, nonce_key)` pair.

A receipt from any wallet frees a place for the next row, even if its
sender still has payments in the pool. If the pool already retired the
prefix, the generator waits for that sender's receipt and offers the
same signed bytes.
The mempool chooses block order across wallets.

The window includes rows awaiting admission, bids ready for selection
and payments already proposed but awaiting receipts. A stable leader can
select the next block while sealing its parent. Requests admitted after
that selection wait for another block.

The file sets activity and trade direction. An order can rest without
a fill, including in a recording with only buys. The contract, quantities
and crossing prices are the same as for uniform traffic. A trader's
first order in each market reserves gas for a new position. For
transfers every replica checks the senders' and recipients' balances
after accounting for value and fees.

Synchronize the validator clocks. Find the block containing the last
wallet opening and use the earliest `finalized_us` for that block across
all replicas. Stop at the latest `complete` log timestamp. This includes
initial admission, empty blocks, the last wallet's outstanding requests
and every replica's checks.

```text
                 last opening                 final checks
replica A             |--- recorded calls ---------|
replica B                 |--- recorded calls -----------|
                      |<---------- elapsed ------------->|
transactions per second = input rows / elapsed seconds
```

Count each input row once. Check that every replica reports the same
block hashes and state roots, and that `complete.active` matches the
number of wallets.

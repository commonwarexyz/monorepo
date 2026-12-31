# Commonware EVM example

Run one local validator and send two 17 wei payments to the same address.
The first payment opens a WOTS+C account. The second uses the next one-time
spending key. The example signs both in advance and submits them in order
without waiting for finality between them. It checks the signed bytes,
sender, receipts and end-of-block balances, then exits.

```bash
cargo run -p commonware-evm-example
```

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

Start the [Exoware simulator](https://github.com/exowarexyz/monorepo/tree/main/examples/simulator)
from an Exoware checkout. Run it on a private network. It listens on all
interfaces and accepts requests without credentials.

```bash
cargo run -p exoware-simulator -- server run --port 8080
```

In another terminal, run the example from the Commonware workspace.

```bash
cargo run -p commonware-evm-example --features exoware -- --store-url http://127.0.0.1:8080
```

```text
wallet --> eth_sendRawTransaction --> local validator pool
                                                |
                                           Simplex finality
                                                |
           eth_getTransactionReceipt <-- Exoware Store
```

The [adapter](src/bin/node/exoware.rs) uses an in-process Exoware RPC
server. Its submission hook forwards each request once to the only
validator. The example opens no public RPC port. It uses the custom
transaction codec from [Exoware #371](https://github.com/exowarexyz/monorepo/pull/371)
to preserve native `0x7a` transactions and receipts.

The Store prefix includes the genesis hash. After publishing genesis, the
example takes up to 32 consecutive blocks already waiting in the queue.
It sends a lone block immediately. Each height gets its own state changes
and head marker, even when there are no user transactions. A gap or a
wrong parent stops publication.

```text
validator applies 40, 41, 42 --> admission can read 42
                |
                +--> Store [rows 40..42 | heads 40..42] --> notify RPC in order
```

If the range exceeds the Store request limits, the writer commits the data
in chunks before publishing all the head markers together.

The example reports times in microseconds. Fields ending in `_after_us`
start when the wallet submits the signed bytes. They mark acknowledgement,
local application of the finalized block, Store publication and the first
successful receipt read. `commit_us` measures the Store write itself.
The example then verifies the block and balance through a fresh Store reader.

The example exercises submission and indexed reads. Simulating or
tracing native transactions requires an execution adapter for the chain.
For separate RPC and validator processes, see
[submission routes](../../evm/README.md#rpc-and-indexing).

## Stable-leader experiment

Build for the CPUs in the deployment. Use a new, private output directory.
The generator writes disposable signing keys, a manifest and the public
schedule. The deployer runs each validator with `--hosts` and `--config`.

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

Use a fresh configuration for each run. The signing process refuses to
restart in the same directory. It prepares one signature per transaction, then
waits for authenticated records from all peers. The same physical leader
opens each epoch's first term. Real epochs, votes and voting keys advance.

An idle leader can run through a finite voting schedule while another
validator is still applying the final blocks. After an empty block, an
empty pool waits up to 100 ms for admission. The fleet keeps four epochs
of finalized blocks available for backfill. A single missing block can
hold up every later height. The single-region fleet gives a fetch attempt
500 ms before retrying. Set `OrchestratorConfig::fetch_timeout` for the
latency and bandwidth of your deployment. Every replica must report the
full workload before a run is complete.

The fixed committee gives every follower one shard from the leader and
one relay from each other follower. The broadcast receiver and the
decoder each need room for the views that can arrive together.

```text
50 validators      1 assigned + 48 relayed = 49 shards per view
 4 live views      1 current  +  3 ahead   = 196 queue slots
```

The fleet caps each broadcast queue at 192 MiB of payload per live view.
If larger gas limits make that budget bind, a simultaneous burst can
drop shards. Backfill and the other channels each use a separate 64 MiB
budget with room for at least one message.

Pass `--workers` to set the compute budget per validator. With 52 workers,
the leader uses 35 for admission and workload checks, 10 for execution
and 7 for shared work. Followers use 10 for execution and 42 for shared
work. Consensus, signature checks and QMDB share that pool. With a
smaller budget an unstaffed stage shares the same pool.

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

The defaults target about 8 MB per block after the wallets open. Use
`--block-gas-limit` to adjust the budget. The `applied` event reports
raw transaction bytes in `bytes` and the full consensus block size before
erasure coding in `encoded`.

The node and fleet generator both accept `--state-gas-per-byte`. The
default is 1,530. Use zero for Osaka pricing. The
[state schedule](../../evm/README.md#pricing-new-state) is fixed at genesis.

Only the leader submits transactions, using the state after each finalized
block to authenticate the next request from each wallet. Earlier steps pay
a higher tip so a busy wallet cannot crowd out the other openings. Count
only successful transactions at matching heights on all replicas.
Separate opening payments from steady traffic and include the elapsed
time for empty blocks and epoch changes. This measures validator throughput
with local submission and presigned transactions. RPC, wallet signing and
external indexing are outside the timed path.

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

The leader opens each funded wallet with a signed, zero-value self-call.
Once all openings have applied, it admits up to `--window` rows from
the input, then replaces each applied transaction with the next row.
The default window is 65,536. Each wallet submits consecutive nonces
together, up to the sender limit. An applied receipt lets that wallet
extend its pending prefix. If the pool already retired the prefix, the
generator waits for the next receipt and offers the same signed bytes.
The mempool chooses block order across wallets.

The file sets activity and trade direction. An order can rest without
a fill, including in a recording with only buys. The contract, quantities
and crossing prices are the same as for uniform traffic. A trader's
first order in each market reserves gas for a new position. For
transfers every replica checks the senders' and recipients' balances
after accounting for value and fees.

Use the last replica's application of the final opening as the start
and the last replica's application of the final row as the end. Include
initial admission, empty blocks and the time to drain the window.
`complete` reports the number of distinct senders after opening.

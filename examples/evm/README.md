# `commonware-evm`

A custom parallel EVM blockchain built on [Commonware](https://commonware.xyz) primitives, using [`evm2`](https://docs.rs/evm2/latest/evm2/) over a 3-QMDB state layer, erasure-coded Simplex consensus with **stable leaders**, BLS12-381 threshold signatures with continuous DKG resharing, an on-chain Validator Set management precompile, a Constantinople-style Secondary Indexer publishing to [Exoware](https://github.com/exowarexyz/monorepo), a standalone Ethereum JSON-RPC 2.0 server, Prometheus metrics + Grafana dashboard, and a `commonware-deployer` fleet generator.

> **Note:** Ethereum wire/state compatibility is *not* the goal. This example uses the EVM purely as an execution environment over a custom QMDB state format, custom header/block/transaction codecs, and mandatory read/write access lists.

## System Architecture

```text
  Trusted Client / Gateway
         |  HTTP POST /tx (private local ingress; NO P2P tx gossip)
         v
  +----------------------------------------------------------------------+
  | Closed Local Mempool                                                 |
  | - Static DoS checks: bounds, intrinsic/floor gas, fee floor,         |
  |   canonical mandatory access list, signature verification            |
  +----------------------------------------------------------------------+
         |  select_for_block (fee-ordered, per-sender nonce order)
         v
  +----------------------------------------------------------------------+
  | Erasure-Coded Simplex (Reed-Solomon + Stable Leaders) + Threshold DKG|
  | - Coding<Block, ReedSolomon<H>, H, P> + shards::Engine + Marshaled   |
  | - RoundRobin::with_term(4 views, 5s stall, 2 optimistic views)       |
  | - Feldman-Desmedt BLS12-381 continuous resharing (glue::dkg)         |
  | - On-chain Validator Precompile (0x...0200) drives future committees |
  +----------------------------------------------------------------------+
         |  glue::stateful::Application
         v
  +----------------------------------------------------------------------+
  | 3-QMDB Pre-Warmed Parallel Execution Pipeline                        |
  | 1. Plan mandatory read/write access lists:                           |
  |    - Read-only keys  -> get_many()                                   |
  |    - Writable keys   -> stage() (locations kept for merkleize)       |
  |    - Code hashes     -> batched CodeQmdb::get_many()                 |
  | 2. O(T + A) single-pass watermark scheduler -> CSR WaveSchedule      |
  | 3. Scatter/gather via caller-injected commonware-parallel::Strategy  |
  |    (evm2 hot path reads exclusively from in-memory PrewarmSnapshot)  |
  | 4. CurrentStaged::merkleize (zero index re-probes) + CodeQmdb::set   |
  +----------------------------------------------------------------------+
         |  P2P shards + finalized certificates (non-voting verifier)
         v
  +----------------------------------------------------------------------+
  | Secondary Indexer Node (Constantinople pattern)                      |
  | - DynamicRegistrar::verifier_only (zero signing authority)           |
  | - Reconstructs, verifies, and executes finalized blocks into QMDB    |
  | - Commits header/txs/receipts/logs/state diff atomically to Exoware  |
  +----------------------------------------------------------------------+
         |  Exoware StoreWriteBatch (RocksDB simulator or prod URL)
         v
  +----------------------------------------------------------------------+
  | Standalone Ethereum JSON-RPC 2.0 Server (Axum + Alloy + Exoware)     |
  | - Batched get_many / range + concurrent join_all (no serial RPCs)    |
  | - eth_call / eth_estimateGas / eth_createAccessList via evm2         |
  +----------------------------------------------------------------------+
         |  Prometheus (:9090/metrics) + Loki + Tempo (commonware-deployer)
         v
  +----------------------------------------------------------------------+
  | Monitoring Instance (dashboard.json -> Grafana :3000)                |
  +----------------------------------------------------------------------+
```

## Stable Leader Term Limits (`src/consensus/mod.rs`)
- `DEFAULT_TERM_LENGTH = 4` consecutive views per elected leader
- `DEFAULT_STALL_TIMEOUT = 5s` (evicts an unresponsive leader on view timeout)
- `DEFAULT_OPTIMISTIC_VIEWS = 2` (pipelined optimistic views on an uncertified parent)
- `DEFAULT_BLOCKS_PER_EPOCH = 64` (31 non-final blocks in DKG inclusion window -> 7 full 4-view terms / 8 term boundaries)

## Governance Timeline (`src/evm/precompile.rs`, `src/consensus/participants.rs`)
A Validator Set precompile mutation (`0x0000...0200`) committed during epoch `k` freezes at `last(k)`, is announced as `next_players` in `EpochInfo(k + 2)` at `last(k + 1)`, becomes `players` in `EpochInfo(k + 3)` at `last(k + 2)`, is reshared via Feldman-Desmedt DKG during epoch `k + 3`, and becomes the active threshold signing committee in epoch `k + 4`. If no alterations occur during an epoch, the stored set carries forward unchanged. The precompile enforces `max_validators_for_epoch(blocks_per_epoch, term_length)` (10 validators for default 64-block epochs with 4-view terms) so governance mutations cannot outgrow the DKG dealer-log inclusion window.

## Building, Testing & Benchmarking

```bash
# Run all unit, Exoware/JSON-RPC, deployer, and glue::simulate E2E tests
just test -p commonware-evm

# Lint with clippy
just clippy -p commonware-evm

# Run Criterion benchmarks (uses /scratch NVMe for disk-backed QMDB benchmarks)
cargo bench -p commonware-evm
```

## Local & Remote Deployment (`commonware-evm-deploy`)

### Local Cluster (`mprocs`)
```bash
cargo run -p commonware-evm --bin commonware-evm-deploy -- generate \
  --validators 4 --indexer=true --rpc=true --output-dir ./local \
  local --base-port 3000 --base-http-port 8080 --rpc-port 8545
```

### Remote AWS Fleet (`commonware-deployer` + Grafana `dashboard.json`)
```bash
cargo run -p commonware-evm --bin commonware-evm-deploy -- generate \
  --validators 4 --indexer=true --rpc=true --output-dir ./deploy \
  remote --regions us-east-1,us-west-2 --instance-type c8g.2xlarge

# Pass `--exoware-url <url> --exoware-api-key <key>` to target production Exoware.
# Build an aarch64 Linux release binary for c8g Graviton instances (with frame pointers
# for Pyroscope profiling), copy it to ./deploy/commonware-evm, and deploy:
RUSTFLAGS="-C force-frame-pointers=yes" cargo build --release \
  --target aarch64-unknown-linux-gnu -p commonware-evm --bin commonware-evm
cp target/aarch64-unknown-linux-gnu/release/commonware-evm ./deploy/
cd ./deploy && deployer aws create --config config.yaml
```

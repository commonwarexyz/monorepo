# `commonware-evm`

Run an Osaka EVM with Commonware Simplex, authenticated state and native
account authorization. The host owns peer discovery, network credentials,
validator keys, the RPC server and the finalized block consumer.

## Start a validator

```rust,ignore
use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_evm::{
    EvmConfig, EvmNode, FnDsa512Preset, OrchestratorConfig,
    rules::{AdminValidatorPolicy, FeePolicy},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_utils::{NZU16, NZUsize};

let signer = PrivateKey::<FnDsa512>::from_seed(1);
let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8)))?;
let (node, consensus_handle) = EvmNode::builder(
    EvmConfig::new(initial_validators),
    FnDsa512Preset::new(signer),
    AdminValidatorPolicy::from_bootstrap_spec(&admin_spec),
    strategy,
)
.with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
.with_sink(sink)
.start(context, CacheRef::new(NZU16!(4096), NZUsize!(1024)), network, OrchestratorConfig::default())
.await?;
```

The host supplies all seven network channels in `ValidatorNetwork`. The
builder selects Reed-Solomon shards for at least four validators and whole
blocks for smaller committees. That choice determines the commitment signed
by Simplex and stays fixed across epochs. Hosts that drive Marshal directly
can select `Whole` or `Coded` with `components`.

The proposer groups transactions by sender and shared storage slots in
their access lists. It runs each group in order and the groups in parallel.
It checks actual reads and writes, including reads from reverted calls. If
groups conflict or the staged snapshot lacks a key, it discards the results
and executes in order with additional reads. Candidates share up to 511 extra
read passes per proposal. A candidate can use the full budget by itself.
The proposer reuses verified signatures during these reads and checks them
again for the block. Callers can supply access lists
to save lookups. An undeclared dependency is valid.

Execution reads the current WOTS+C head and advances the lane in the
speculative state. Workers verify the signatures in batches while other
transactions execute. A bad signature discards the entire speculative result.
The proposer can retry candidates in order and leave invalid ones out.
A follower rejects a block containing any invalid transaction.

The proposer records an EIP-7928 block access list in transaction order.
Followers execute over earlier indexed changes and check the reconstructed
list, header and state commitments. Both paths keep
the QMDB slots they resolved for reads and apply writes to the same batch.
A journal position is meaningful only to that local parent batch. The wire
format still identifies contract addresses and EVM storage keys.

## Validator names and keys

`StaticCommitteePolicy` keeps the configured names. With
`AdminValidatorPolicy`, the admin address can change the list at `0x0200`.
The immediate caller can be a native multisig or a governance contract.
Changes in the last finalized block of epoch *e* count for epoch *e + 1*.
Quorum counts members equally. The registry holds neither stake nor endpoints.

A peer name stays stable when the host rotates its handshake key. Register
the credentials with SAKE and use `ValidatorNetwork::on_epoch` to track the
matching addresses and suites before Simplex starts each epoch. Provide any
peers needed for startup sync before calling `start`. The built-in driver
keeps one signing scheme type. For a change of algorithm, see
[`examples/upgrade`](../upgrade) for the indexed verifier and per-epoch
consensus engines. Keep the execution application and QMDBs open.

The FN-DSA-512 and ML-DSA-65 presets offer ML-KEM-768 with encrypted CUPS
streams. The hash-based example uses SLH-DSA-BLAKE3-128f for the SAKE
handshake and independent WOTS+C signing chains for the two SIPS directions.
SIPS authenticates records in cleartext.

### WOTS+C votes

Provision the same ordered public schedule on every validator. Each name has
four roots per epoch, covering 1,024 one-time signatures. Only the signer
needs its vote seed. Keep that seed and the Simplex vote journal together.
After losing the journal, retire those voting trees.

```text
height       0             1 .. 254       255                 256
committee    epoch 0       epoch 0        epoch 0             epoch 1
commitment   roots 0       -              roots 1             -
```

The consensus block commits a 32-byte committee root and a 4-byte count at
genesis and at each handoff. Followers recompute both from the schedule.
The Ethereum header alone does not carry this commitment. A full node needs
the public keys and roots in advance. The schedule has fixed membership and
a finite horizon. Provision enough epochs for the entire run and keep the
previous boundary block available to a restarting node.

## Account keys

Each owner chooses when to add, rotate and revoke keys. A standard Ethereum
account can keep using its original signer. To migrate at the same address,
call `0x0201.addFullAccessKey` with a public key and its proof of possession.
Wait for finalization before using a newly stored key.

A threshold above one disables the implicit Ethereum signer. To permanently
disable classical signatures for the account, have a PQ quorum call
`freezeClassical()`. The account must also have enough permanent PQ weight
to meet its threshold. Freezing clears any EIP-7702 delegation and disables
new authorizations and `ECRECOVER` for that address.

For a new wallet, fund `keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || rlp(spec))[12:]`.
Its first `0x7a` transaction installs the specified PQ keys and disables
classical access before making the call. The sender pays gas. A reverted
call consumes its signing position and gas. Failed authentication consumes
neither.

The signature gas prices in this example are provisional.
The PQ options are FN-DSA-512 and -1024 (draft), ML-DSA-44, -65 and -87,
SLH-DSA-SHAKE-128s and WOTS+C. Use [`Wallet`](rules/src/aa/wots/wallet.rs)
to sign WOTS+C payments.

### WOTS+C payments

Each W512 credential contains eight independent lanes and one maintenance
key. For mode `0x03` inside `0x7a`, a full-access slot must meet the threshold
by itself. It can call a contract or send value. Contract creation uses the
ordinary account nonce. Session keys and multisig use the registered mode.

```text
slot 1, lane 0    nonce 0 -> 1 -> 2
slot 1, lane 1    nonce 0 --------> 1
maintenance       generation 0 -> generation 1, eight fresh lanes
```

Each lane's first payment carries the original public opening. Any one can
activate the wallet. A payment signs its own successor and advances just
that lane in `0x0201`. A registration proof consumes one position too.
The high 32 nonce bits select the generation, the low 32 select the step.

A signer must durably reserve each position for one exact message before
signing. Retry the same bytes. To recover after losing the record, derive
the same wallet from the seed and have a funded relayer send
`Wallet::reset(slot, generation)` to `0x0201`. This retires all outstanding
payments and replaces the maintenance key even if the first payment never
landed. Wait for finality before using the new generation. A reset cannot
restore revoked authority or change a slot's permissions. Read-only contract
signature checks cannot consume one-time keys.

## RPC and indexing

Use `submit_raw_tx_with_db` or `submit_batch_with_db` for all signed transactions.
Pass the current committed snapshot and timestamp. Load the sender, account
manager, policy, nonce and signing state needed by the transaction. A missing
read returns `StateAuthenticationRequired`. Supply explicit zeros for known
empty slots in a partial snapshot. The host bounds request rate and batch size.
Reserve `insert_validated` for trusted producers that have checked these rules.

Submit ordinary and session nonces in order. The wallet balance must cover
the value and maximum gas charge of all pending transactions across its
lanes. Each session also needs enough allowance for its own queue.
WOTS+C admission requires the current one-time key. After a reset, the
first verified payment releases the old generation's reservations across
all eight lanes in that slot.

A finalized block sink receives raw transactions, receipts,
a state diff and consensus metadata. The queue is in memory. Keep a durable
height and backfill missing blocks before advancing the published head.
A downstream adapter must support custom transaction and receipt type
`0x7a`, seed genesis and replay the chain's execution rules. The Ethereum-only
writer cannot ingest these blocks directly.

## Stable-leader experiment

Build for the CPUs in the deployment. Use a new, private output directory.
The generator writes disposable signing keys, a manifest and the public
schedule. The deployer runs each validator with `--hosts` and `--config`.

```bash
umask 077
cargo build --release -p commonware-evm --features fleet --bin commonware-evm-fleet
target/release/commonware-evm-fleet generate --tag "$TAG" --output "$RUN"
deployer aws create --config "$RUN/config.yaml"
# Collect the applied and complete events from every validator.
deployer aws destroy --tag "$TAG"
```

Use a fresh configuration for each run. The signing process refuses to
restart in the same directory. It prepares one signature per transaction, then
waits for authenticated records from all peers. The same physical leader
opens each epoch's first term. Real epochs, votes and voting keys advance.

Each validator shares a 2,048 MiB page cache across the state and consensus
journals. Pass `--page-cache-mib` to `generate` to change the budget. Journal
cache hits include reads served from the in-memory tail.

The default workload transfers 1 gwei to a distinct recipient on each of
100,000 lanes. Every validator checks the credited balances. Pass
`--workload clob` to `generate` for 50,000 traders across 4,096 markets.
The [order book](src/bin/fleet/workload.rs) runs the same bytecode as the
[reference contract](https://github.com/commonwarexyz/monorepo/blob/a88a3e168f/examples/evm/src/evm/clob.rs).
It stores one bid and one ask per market. Each lane alternates sides and
declares four storage keys. Every replica checks the emitted orders against
the sequence counters in the applied diff. Count one transaction per order,
including orders that rest. The `fills` field counts orders with a nonzero fill.

The defaults target about 8 MB per block after the wallets open. Use
`--block-txs` to adjust the transaction cap. The `applied` event reports
raw transaction bytes in `bytes`, access-list bytes in `bal` and the full
consensus block size before erasure coding in `encoded`.

Only the leader submits transactions, using the state after each finalized
block to authenticate the next request on a lane. Earlier steps pay a higher
tip so a busy lane cannot crowd out the other openings. Count only successful
transactions at matching heights on all replicas. Separate opening payments
from steady traffic and include the elapsed time for empty blocks and epoch
changes. This measures validator throughput with local submission and
presigned transactions. RPC, wallet signing and external indexing are outside
the timed path.

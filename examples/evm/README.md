# `commonware-evm`

Run an Osaka EVM with Commonware Simplex, authenticated state and native
account authorization. The host supplies transport credentials, validator keys,
the RPC server and the finalized block consumer.

## Start a validator

```rust,ignore
use commonware_consensus::types::Epoch;
use commonware_evm::{
    Bootstrap, EvmConfig, EvmNode, FnDsa512Preset, OrchestratorConfig, lookup_peers,
    rules::{AdminValidatorPolicy, FeePolicy},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_utils::{NZU16, NZUsize};

network.on_peers = Some(lookup_peers(oracle, entry));
let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8)))?;
let (node, consensus_handle) = EvmNode::builder(
    EvmConfig::default(),
    FnDsa512Preset::new(signer),
    AdminValidatorPolicy::from_bootstrap_spec(&admin_spec, genesis_peers),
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

## Gas and block size

The proposer selects against `block_gas_limit`. Every transaction pays at
least 21,000 gas, so a 300,000,000 gas block can hold at most 14,285
transactions. The decoder uses the local gas budget before allocating space
for transactions or the block access list.

```text
data floor  = 21,000 + 64 * variable bytes
gas charged = max(normal gas after refunds, data floor)
```

The [EIP-7976 proposal](https://eips.ethereum.org/EIPS/eip-7976) prices zero
and nonzero calldata bytes equally. This chain also counts the RLP of each
nonempty access or authorization list, native bootstrap bytes and the encoded
witness list. The base covers the fixed envelope fields. The usual Osaka
transaction gas cap still applies.

The signed transaction body is bounded by `gas_limit / 64` bytes. The block
access list carries post-state values and code too. Its separate wire limit
is `128 * (gas_limit / 2,000 + 1)` bytes, with room for the history write.
The header, senders, coding and certificate framing are additional. Pass the
same `BlockLimits` to `max_p2p_message_size` on every node.

## Validator names and keys

`StakingPolicy::validators(epoch, snapshot)` resolves the names that vote
and the peer information for those names. The builder reads epoch zero from
the complete genesis allocation. The first block commits that allocation to
QMDB. After that, the driver reads the registry from finalized state.

`AdminValidatorPolicy` owns the storage at `0x0200`. Supply an ordered map
from each stable name to a `ValidatorPeer` with its handshake public key,
ingress socket, egress IP and optional transaction relay. A wallet, native multisig or governance contract
can act as admin by calling the manager directly with zero value. A zero
genesis admin makes the registry immutable. Each of up to 256 names has
one vote. There are no deposits or stake weights.

```text
                              epoch 7                     epoch 8
0x0200 edit                   after finalization          first vote
setAddress(A, new IP)         A uses new IP               A uses new IP
setSubmission(A, host, port)  A uses new relay            A uses new relay
setNetworkKey(A, new key)     A uses old key              A uses new key
addValidator(B, ...)          B absent                    B joins
removeValidator(C)            C still votes               C leaves
```

The last block's edits count toward the next committee. The first membership
or key edit in an epoch saves the active name and key IDs in authenticated
storage. Unchanged epochs share the same roster. All retained keys for one
name use its latest finalized address. `getValidators()` returns the pending
names and `getPeer(name)` returns the pending key and live endpoint. Encode
IPv4 as IPv4-mapped IPv6 in the two `bytes16` fields. For `setValidators`,
concatenate the fixed-width names and keys in endpoint order.

The admin can set a relay at genesis or in
`addValidator(name, networkKey, endpoint, host, port)`. Use a DNS name, IPv4
address or unbracketed IPv6 address and a nonzero HTTPS port. For example,
`setSubmission(name, "tx.example.org", 443)` changes only where RPC servers
send transactions. Use `getSubmission(name)` to read it and
`setSubmission(name, "", 0)` to clear it. Bulk `setValidators` preserves
relays for continuing names and starts new names without one.

Configure lookup to keep `PEER_HISTORY` sets (four). A restart restores the
current epoch and up to three preceding epochs in order before Simplex starts.
Only the current set votes. A rotation pending for the next epoch occupies
no peer set.

```text
                      tracked epochs      voting epoch
epoch 7               4  5  6  7               7
restart in epoch 7    4  5  6  7               7
enter epoch 8            5  6  7  8            8
```

Use `lookup_peers(manager, entry)` for a named handshake suite. It calls
`AddressableManager::track` once per epoch and `overwrite` to update addresses
across retained sets. Allocate peer and message capacity for the largest
supported committee, including an extra peer slot if the local node can be
an observer. Install the private handshake key locally before its epoch
starts. Hosts may supply their own `on_peers` callback or manage the
network externally. `StaticCommitteePolicy` takes a fixed set of
names for externally managed networks. For a switch of signature algorithms,
see [`examples/upgrade`](../upgrade).

### Joining a running chain

A fresh store starts at genesis unless the builder receives a trusted
checkpoint. Supply the same chain configuration and genesis allocation.
For an epoch 7 checkpoint, take sets 4 through 7 from the same finalized
state. Lookup accepts only increasing set IDs, so the node installs all
four in order before probing epoch 7.

```rust,ignore
let checkpoint = Bootstrap::from_snapshot(Epoch::new(7), &policy, &snapshot).await?;
let joining = builder.with_bootstrap(checkpoint);
```

Use a fixed view for `snapshot`. A live `StateReader` follows new blocks
and can span a registry update across calls.

The node asks the checkpoint's newest committee for a recent finalization.
It verifies replies under their signing epochs and takes
the highest verified reply from `f + 1` distinct members. For four validators,
two must reply. If the tip is already in a later epoch, provide its trusted
voting names with `with_trusted_committee` and its voting keys to the scheme
builder. A node cannot authenticate an unknown later committee from a peer's
claim alone. Keep the checkpoint available until state sync completes.

After sync, the node verifies every overlapping set's names and handshake
keys against the registry, refreshes addresses and installs any newer sets.
An interior finalization can start Simplex without the previous epoch's last
block. At a boundary the next epoch starts from the finalized block commitment.
A completed store recovers locally on restart.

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
a finite horizon. Provision enough epochs for the entire run. The fleet
uses an immutable on-chain registry for these names and peer endpoints.

## Account keys

An account keeps its address when its signers change. The account manager
at `0x0201` assigns each signer a slot. The current owners authorize edits
with a direct, zero-value call. Adding or rotating a key also requires
proof of possession from the new signer.

An Ethereum account starts with its secp256k1 key in slot 0. The owner
can replace that key with `K` or keep both signers.

```text
                     slot 0 = Ethereum
                      /              \
          rotateKey(0, K)         addFullAccessKey(K)
                |                         |
                v                         v
           slot 0 = K             slot 0 = Ethereum
                                  slot 1 = K
                                          |
                                     revokeKey(0)
                                          |
                                          v
                                  slot 1 = K
```

For a new post-quantum (PQ) account, fund
`keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || rlp(spec))[12:]`.
The first `0x7a` transaction installs exactly the PQ keys in the spec,
starting at slot 1. It needs no Ethereum signer. All accounts can later
add, replace or revoke keys of any supported type. Wait for the block
that stores a new key to finalize before using it.

Full-access keys must meet the account threshold together. An edit must
leave enough unrestricted owners to meet it with at most 16 witnesses.
An Ethereum signature alone works only when its recovered address is
itself an authorized owner with sufficient weight. This applies to
ordinary transactions, implicit `0x7a` signatures and `ECRECOVER`.
EIP-7702 also requires a key without an expiry. Removing that authority
clears any delegation. The owner can add the key back with a new proof.

The sender pays gas. A reverted call consumes its signing position and
gas. Failed authentication leaves both unchanged on chain. A one-time
key that signed the rejected message still cannot sign a different one.

The signature gas prices in this example are provisional.
The PQ options are FN-DSA-512 and -1024 (draft), ML-DSA-44, -65 and -87,
SLH-DSA-SHAKE-128s and WOTS+C. Use [`Wallet`](rules/src/aa/wots/wallet.rs)
to sign WOTS+C payments.

### WOTS+C payments

The [illustrated wallet guide](WALLET.md) follows eight payments through
activation, a reverted call, a delayed payment and recovery.

A WOTS+C slot has eight independent payment lanes and one maintenance
key. All lanes share the slot's permissions and the account's balance.
A payment advances one lane. A reset replaces the keys for all eight
lanes and the maintenance key. The position numbers start over under
fresh keys.

```text
                  generation 0              generation 1
                                     |
lane 0            0 --> 8            |      0 --> 8
lane 1            1                  |      1 --> 9
  ...                                |        ...
lane 7            7 --> 15 --> 23    |      7
                                     |
maintenance       M0 ----- reset ----+----> M1
```

In mode `0x03` inside `0x7a`, one full-access slot must meet the threshold
by itself. It can call a contract or send value. Contract creation uses the
ordinary account nonce. Session keys and multisig use registered mode.

Each native lane's first payment in generation zero carries the original
public opening. Any one can activate the wallet. A payment signs its own
successor key. A registration proof consumes one position too.
The high 32 nonce bits select the generation and the low 32 select the step.

A signer must durably reserve each position for one exact message before
signing. Retry the same bytes. To recover after losing the record, derive
the same wallet from the seed and have a funded relayer send
`Wallet::reset(slot, generation)` to `0x0201`. The wallet derives the same
reset regardless of which payments have executed. A successful reset
retires every key in the old generation. It works even if the wallet
has never sent a payment. Earlier transfers stand. Wait for finality
before using the new generation. A reset cannot restore revoked authority
or change a slot's permissions. Read-only contract signature checks
cannot consume one-time keys.

## RPC and indexing

Each validator has its own pool. Enable the `submission` feature to mount
two independent HTTP routes. The host chooses the listeners and authenticates
the private connections. The fleet's TCP port 8228 carries peer traffic only.

```text
      Simplex certificates      finalized 0x0200 records
                |                         |
                +------> publisher <------+
                             |
                     GET /v1/validators
                             |
wallet -- signed bytes --> Exoware RPC -- HTTPS --> relay --> leader
```

Serve `submission::discovery(&node)` to the RPC server. The publisher uses
the active Simplex elector and includes a slot for every validator, even
those without a relay. A nullification moves the leader to the next term.
The feed is unavailable until the node installs its active roster.
Exoware sends each request once to the current leader's relay. If the
leader has no usable relay, submission is unavailable.

Each public relay forwards only `POST /v1/transactions` to its own validator.
Mount `submission::relay` there and keep the returned worker alive. Send
one raw EIP-2718 transaction per request. Admission or a duplicate returns
HTTP 200 with its 32-byte Keccak hash. A receipt requires block inclusion.
Limit request rates, connections and body read time at the public edge.

Supply a `submission::Snapshot` of the validator's current committed state.
The worker checks its height against the local finalized height. During
sync or an index gap, return `None` until the view catches up. The worker
bounds queued requests and admits batches of up to 64 in queue order.

### Delegating admission signatures

A forwarding relay needs no chain state. By default the validator checks
every signature. For a relay that also verifies signatures, the host may
authenticate its verdict and insert `submission::VerifiedByRelay` into
that request's server-side extensions. Bind the exact transaction hash,
sender, chain ID and genesis hash. Public headers cannot opt into this path.

```text
relay checks at height 40             validator admits at height 42
          |                                       |
          +-- hash, sender, chain --------------->+-- check live policy and nonce
                                                  +-- reserve funds and gas
                                                  +-- verify signatures at proposal
```

A mismatched verdict falls back to local verification. Ethereum envelopes
carry no sender, so the proposer recovers the address and checks the relay's
claim. For native transactions the proposer checks the witnesses against
the execution state. Followers verify the block independently. A stale or
dishonest verdict can occupy pool space until the transaction is rejected.
Only grant this trust to relays that check the signatures themselves.

### Direct pool access and indexing

Use `submit_raw_tx_with_db` or `submit_batch_with_db` for all signed transactions.
Pass the current committed snapshot and timestamp. Load the sender, account
manager, policy, nonce and signing state needed by the transaction. A missing
read returns `StateAuthenticationRequired`. Supply explicit zeros for known
empty slots in a partial snapshot. The host bounds request rate, batch size and verification concurrency.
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
`--block-gas-limit` to adjust the budget. The `applied` event reports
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

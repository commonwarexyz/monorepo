# commonware-evm

Run an Osaka EVM with Commonware Simplex, authenticated state and native
account authorization. The host supplies transport credentials, validator keys,
the RPC server and the finalized block consumer.

```text
signed bytes --> mempool --> proposer executes with EVM rules
                                      |
                       header and signed transactions
                                      |
                          validators verify the block
                                      |
                              Simplex finalizes
                                      |
                           apply to QMDB --> host sink
```

Use [`commonware-evm-rules`](https://github.com/commonwarexyz/monorepo/tree/main/evm/rules)
for transaction decoding and execution without a validator. The validator
re-exports that crate as `commonware_evm::rules`. Both libraries are
[ALPHA](https://github.com/commonwarexyz/monorepo#stability) and require
Rust 1.100 or newer.

The [runnable example](https://github.com/commonwarexyz/monorepo/tree/main/examples/evm)
shows local finality, an optional Exoware index and a multi-validator fleet.

## Start a validator

```rust,ignore
use commonware_evm::{
    EvmConfig, EvmNode, WotsCPreset, OrchestratorConfig, ValidatorNetwork,
    lookup_peers,
    rules::{AdminValidatorPolicy, FeePolicy},
};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_utils::{NZU16, NZUsize};

let network = ValidatorNetwork::register(
    |id| transport.register(id, quota),
    oracle.clone(),
    oracle.clone(),
    Some(lookup_peers(oracle, entry)),
);
let _transport = transport.start();
let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8)))?;
let (node, consensus_handle) = EvmNode::builder(
    EvmConfig::default(),
    WotsCPreset::new(name, Some(&vote_seed), committees)?,
    AdminValidatorPolicy::from_bootstrap_spec(&admin_spec, genesis_peers),
    strategy,
)
.with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
.with_sink(sink)
.start(context, CacheRef::new(NZU16!(4096), NZUsize!(1024)), network, OrchestratorConfig::default())
.await?;
```

`ValidatorNetwork::register` requests seven channels from the host. For
asynchronous registration, supply the channel pairs directly. The builder
selects Reed-Solomon shards for at least four validators and whole blocks
for smaller committees. That choice determines the commitment signed
by Simplex and stays fixed across epochs. Hosts that drive Marshal directly
can select `Whole` or `Coded` with `components`.

## Executing a block

Each validator executes the signed transactions against the named parent.
Once A has executed, its gas total fixes the fee for B. A stable leader
can select B while computing the roots for A. A bid that arrives after
selection waits for the following block, even if it pays more. A different
parent, leader, epoch or skipped view requires a fresh selection.

A follower can start B as soon as it has the body and A's updated state.
It keeps the result private until A passes verification. A call that needs
A's block hash waits for the sealed header.

```text
leader      seal A -----------------------> disperse A
            select B -----+
            update A -----+--> execute B --> seal B

follower    seal A -----------------------> check A ------+
            receive B ----+                               |
            update A -----+--> execute B -----------------+--> check B
```

The execution of B belongs to one parent digest, block digest and EVM
environment. Even a sibling with an identical header must supply its own
transaction bytes and pass its own checks. If finalization interrupts
verification of B, the new caller can resume the same computation. It
still verifies the roots using its own QMDB batches.

By default, execution, signature checks, consensus and QMDB share a
strategy. Pass a separate strategy to `with_execution_strategy` to reserve
workers for selection, execution and preparing state changes while the
other pool finishes the parent.

After an empty block, a proposer with an empty pool can wait for work.
Set `EvmConfig::empty_block_wait` below the leader timeout and leave time
for execution. The first admission wakes the proposer. The default is
zero, so an idle chain continues proposing without waiting.

### Finding state and conflicts

Each transaction waits for the previous use of its sender, a recipient
of value or a storage slot in its access list. Two traders can therefore
work in parallel until their orders reach the same market.

```text
block order     0. Alice, X     1. Bob, Y     2. Alice, Y

workers         Alice, X ---------+
                Bob, Y -----------+---> Alice, Y
```

These dependencies are hints. The validator also checks actual reads,
including those from reverted calls. A read cannot observe a later write.
A write cannot follow a higher numbered read or write to the same key.
If either check fails, the validator replays in order from the same
parent. Ordered execution can suspend a call while QMDB supplies a
missing value.

The validator keeps a bounded set of decoded parent values. When they
cover all reads, only writes need QMDB positions. A cold block can load
the second half of its inputs while it executes the first half.

```text
cached parent   execute 0..N ------------> stage writes --> seal
cold parent     stage A ----+-> execute A ---+--> execute B --> seal
                            +-> load B ------+
```

When starting from genesis, the validator reserves space for storage
slots using half of `state_cache_bytes`. The fleet's admission mirror
does the same. This limits copying and rehashing while the state grows.
The account, storage and code entries still share the full budget.
The hash index and unused capacity also consume memory.

The second half sees the preceding writes. A different branch loads its
own reads from its QMDB batches.

If a parallel pass completes with missing values, the validator discards
its results. It adds all observed addresses and slots to the next load,
including undeclared reads that hit the cache.

```text
decoded view   read X (hit)   read Y (miss)   discard results
QMDB           load X and Y from the same parent
parallel       recheck the calls, signatures and access order
```

The real value of Y may lead the contract to read Z. A staged pass that
still misses falls back to ordered execution. Each new dependent read
can then suspend the call and delay the rest of the block.

### Checking signatures and roots

The EVM checks permissions, balances, nonces and spending keys on every
execution. A proposer can reuse a local check only when the scheme, live
public key, signed message and signature match. For WOTS+C, the label and
counter must match too. A relay approval supplies no such evidence.

A follower checks all native transaction signatures while executing the
block. Workers verify WOTS+C chains in batches and use each other scheme's
own verifier. With the parent state in memory, the follower can start
computing roots before the last checks finish. A contract that asks for
a signature verdict or changes a key gets the answer during its call.

```text
signed bytes  +--> transaction root ------------------+
              |                                       |
              +--> execute calls ---+--> QMDB roots --+
                      |             +--> receipt root +
                      +--> verify AA signatures ------+--> check header
```

The follower keeps these results private until every signature and
commitment passes. One invalid transaction rejects the whole block.
A proposer can omit invalid candidates and rebuild from the parent.

The two Ethereum tries commit to the included signed bytes and typed
receipts in block order. The state root commits to the account, storage
and code QMDBs. Intermediate writes and QMDB positions stay local.

### Journal and archive files

Each QMDB journal rolls over after 16,777,216 operations. A full account
or storage file holds at least 1 GiB. Code entries vary in size. The
finalized block and certificate archives group 512 heights per section.
At 2 MiB per block the block values occupy 1 GiB per full section.
The round cache and vote journal group 512 views per section.

Larger sections reduce file creation and rollover syncs. They also keep
more data on disk until a whole section can be pruned. The durability
rules for individual votes and finalized blocks still apply. Use a fresh
partition prefix when changing these sizes. They determine which files
hold existing records.

## Gas and block size

The proposer reserves each candidate's gas limit and signed length before
execution. Skipping a candidate can only shrink the block. The decoder uses
the locally configured gas budget to bound lengths before allocating.

```text
data floor  = 21,000 + 64 * variable bytes
gas charged = max(normal gas after refunds, data floor)

block gas         count limit           signed bytes
300,000,000       14,285                4,687,500
                  gas / 21,000          gas / 64
```

The [EIP-7976 proposal](https://eips.ethereum.org/EIPS/eip-7976) prices zero
and nonzero calldata bytes equally. This chain also counts the RLP of each
nonempty access or authorization list, native bootstrap bytes and the encoded
witness list. The base covers the fixed envelope fields. The usual Osaka
transaction gas cap still applies.

Use `NetworkLimits::new` with the largest supported committee and the same
`BlockLimits` as the decoder. The transport must fit the largest message,
including framing, coding and certificates. Use `channel` for each protocol's
payload limit and bound its receive queue separately. A full queue can drop
messages. Leave room for in-flight frames and decoded data as well.

When the committee size stays fixed across every served epoch, use
`NetworkLimits::for_fixed_committee`. A coded broadcast carries one
shard. Backfill still needs room for the whole block and its certificate.
If the committee can shrink, use `new` because fewer validators can mean
wider shards.

## Pricing new state

`EvmConfig::state_gas_per_byte` is committed at genesis. All validators,
admission hosts and replay engines must use the same price. Zero keeps
Osaka pricing. The examples use 1,530 gas per byte. A positive price uses
the state sizes from [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037)
and charges account creation at execution. The chain keeps one block gas
budget and the Osaka instruction set.

```text
new state                      bytes    state gas at 1,530
account                          120              183,600
storage slot                      64               97,920
delegation                        23               35,190
code or public key blob           1 per byte        1,530 per byte
```

These charges are in addition to ordinary execution costs. Updating an
existing nonzero slot avoids the creation charge. Native wallet storage and
fresh public key blobs follow the same schedule. The validator registry's
fixed history ring is reserved for epoch transitions and exempt from the
creation charge. The transaction gas cap limits how much code or new state
a single transaction can install.

## Validator names and keys

`StakingPolicy::validators(epoch, snapshot)` resolves the names that vote
and the peer information for those names. The builder reads epoch zero from
the complete genesis allocation. The first block commits that allocation to
QMDB. After that, the driver reads the registry from finalized state.

`AdminValidatorPolicy` owns the storage at `0x0200`. Supply an ordered map
from each stable name to a `ValidatorPeer` with its handshake public key,
ingress socket, egress IP and optional transaction relay. A wallet, native
multisig or governance contract can act as admin by calling the manager
directly with zero value. A zero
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
see [`examples/upgrade`](https://github.com/commonwarexyz/monorepo/tree/main/examples/upgrade).

### Joining a running chain

A fresh store starts at genesis unless the builder receives a trusted
checkpoint. Supply the same chain configuration and genesis allocation.
For an epoch 7 checkpoint, take sets 4 through 7 from the same finalized
state. Lookup accepts only increasing set IDs, so the node installs all
four in order before probing epoch 7.

```rust,ignore
use commonware_consensus::types::Epoch;
use commonware_evm::Bootstrap;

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

The examples use SLH-DSA-SHAKE-128f for the SAKE handshake and independent
WOTS+C signing chains for the two SIPS directions. SIPS authenticates
records in cleartext. Hosts can also select the FN-DSA-512 or ML-DSA-65
preset with ML-KEM-768 and encrypted CUPS streams.

### Keccak network profile

Both examples use Keccak-256 WOTS+C with W512 parameters for votes,
streams and wallet payments. Start with fresh keys and empty storage.
All validators and wallets must agree on the network profile.
Keccak-256 hashes the signed transaction bytes, the ordered list of
transaction hashes with the other block fields, and all QMDB commitments.
Ethereum transaction, receipt and header hashing follow their ordinary
encoding rules. SHAKE256 expands WOTS+C secrets.

The Reed-Solomon shard commitments and signed SIPS records use 16 KiB
chunks. The signature covers a commitment to every byte in the frame.
The record suite has its own authenticated domain.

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
a finite horizon. Provision enough epochs for the entire run. The
[fleet example](https://github.com/commonwarexyz/monorepo/tree/main/examples/evm#stable-leader-experiment)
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
add, replace or revoke keys of any supported type. Validators read stored
public key blobs from the parent block. WOTS+C spending keys live in
manager storage and can advance within a block.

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

Signature verification gas prices are provisional.
The PQ options are FN-DSA-512 and -1024 (draft), ML-DSA-44, -65 and -87,
SLH-DSA-SHAKE-128s and WOTS+C. Use
[`Wallet`](https://github.com/commonwarexyz/monorepo/blob/main/evm/rules/src/aa/wots/wallet.rs)
to sign WOTS+C payments.

### WOTS+C payments

The [illustrated wallet guide](https://github.com/commonwarexyz/monorepo/blob/main/evm/WALLET.md)
shows how two payments can land in the same block even if the first
call reverts.

A native wallet uses `0x7a` bootstrap mode for its first call and registered
mode thereafter. A WOTS+C credential has one spending chain. Its 32-byte
opening holds the label and first public key. Every signature binds the
next public key. A registration proof also consumes a position.

```text
account nonce     0          1          2          3
signed by         slot 1     slot 2     slot 1
slot 1            K0 ------> K1 ------> K1 ------> K2
```

Reserve each `(key ID, position)` for one exact message in a durable
journal before signing. Retry the same bytes. If the journal is lost,
stop using that key. A seed cannot tell you which payments were signed
but never reached the chain. Read-only contract signature checks cannot
consume one-time keys.

For recovery, register another full-access owner while you still control
the account. The remaining owners must meet the threshold to replace a
lost key with `rotateKey`. An owner that can do this alone can also
spend alone. Without a surviving quorum there is no way to replace a key.

## RPC and indexing

Each validator has its own pool. Enable the `submission` feature to mount
two independent HTTP routes. The host chooses the listeners and authenticates
the private connections. Keep these routes separate from consensus traffic.

```text
      Simplex certificates      finalized 0x0200 records
                |                         |
                +------> publisher <------+
                             |
                     GET /v1/validators
                             |
wallet -- signed bytes --> RPC server -- HTTPS --> relay --> leader
```

Serve `submission::discovery(&node)` to the RPC server. The publisher uses
the active Simplex elector and includes a slot for every validator, even
those without a relay. A nullification moves the leader to the next term.
The feed is unavailable until the node installs its active roster.
An RPC server can use this feed to send each submission once to the
current leader's relay. A missing endpoint leaves that leader unavailable.

Each public relay forwards only `POST /v1/transactions` to its own validator.
Mount `submission::relay` there and keep the returned worker alive. Send
one raw EIP-2718 transaction per request. Admission or a duplicate returns
HTTP 200 with its 32-byte Keccak hash. A receipt requires block inclusion.
Limit request rates, connections and body read time at the public edge.

Use `submission::relay(context, &node, strategy)` for HTTP or
`node.submit_raw_tx(raw).await` for a local caller. Both use the latest
locally executed round that descends from the applied block. If the
cache lacks a complete path, admission uses applied state. The HTTP
worker admits up to 64 requests in queue order. An in-progress apply
delays the read until accounts, storage, code and timestamp agree.
Before initial sync completes, the route returns HTTP 503. Admission
works independently of the indexer.

```text
applied 40 --+--> executed 41 (nonce 0) --> build 42 (nonce 1)
             |
             +--> competing 41 can still include nonces 0 and 1
```

The pool keeps both transactions until finalization. When the selected
parent has already spent nonce 0, its balance already reflects that
payment. Admission reserves only the remaining bids against that balance.
Each proposer checks its own parent and skips that branch's consumed
nonces. A rejected bid is removed when the rejecting proposal finalizes.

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

Hosts that manage their own state can call `submit_raw_tx_with_db` or
`submit_batch_with_db` with a committed snapshot and timestamp. Load the sender, account
manager, policy, nonce and signing state needed by the transaction. A missing
read returns `StateAuthenticationRequired`. Supply explicit zeros for known
empty slots in a partial snapshot. The host bounds request rate, batch
size and verification concurrency.
Reserve `insert_validated` for trusted producers that have checked these rules.

Submit consecutive nonces in order to the same validator. The account
must cover the value and maximum gas charge of its pending transactions,
including all sessions. Each session also needs enough allowance for its
own queue.

A queued WOTS+C payment can supply the next signing key. A single-key
native opening can establish the initial slot for its successors. The
pool checks the contiguous prefix before admitting each dependent
transaction. Other key edits and contract effects require execution.
Rotating a session key leaves its nonce unchanged. Once the rotation
is final, a verified payment at that nonce can release the old key's
reservations.

A finalized block sink receives raw transactions, receipts,
a state diff and consensus metadata. The queue is in memory. Keep a durable
height and backfill missing blocks before advancing the published head.
A downstream adapter must support custom transaction and receipt type
`0x7a` and seed genesis. Historical simulation also requires the chain's
execution rules. The
[example adapter](https://github.com/commonwarexyz/monorepo/blob/main/examples/evm/src/bin/node/exoware.rs)
shows how to publish a contiguous range with a head marker for each block.

# commonware-evm

Run the Osaka instruction set with Commonware Simplex, authenticated state
and post-quantum accounts. The host supplies transport credentials, validator keys,
the RPC server and the finalized block consumer.

```text
signed bytes --> mempool --> proposer executes with EVM rules
                                      |
                   header, signed transactions and extra keys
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

This host uses Falcon-512. Each validator's public key is its name in
the registry. It keeps voting across epoch boundaries without publishing
new keys. The host can choose another [voting scheme](#validator-names-roles-and-keys).

```rust,ignore
use commonware_evm::{
    EvmConfig, EvmNode, FnDsa512Preset, OrchestratorConfig, ValidatorNetwork,
    lookup_peers,
    rules::AdminValidatorPolicy,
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
    FnDsa512Preset::new(signing_key),
    AdminValidatorPolicy::from_bootstrap_spec(&admin_spec, genesis_peers),
    strategy,
)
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

## Choosing the rules for a block

A validator installs implementations locally. The parent block tells it
which one to use. `Fork` bundles the gas limit, base fee, tip policy, state price,
clock and leader settings with the host's consensus ID and
execution extension. Changing the set of available implementations leaves
the existing genesis and history intact.

```rust,ignore
use commonware_evm::{BaseFee, EvmConfig, Fork, Forks};

let initial = Fork::default();
let fixed = Fork { base_fee: BaseFee::Fixed(1_000_000_000), ..initial };
let mut forks = Forks::new(initial)?;
let fixed_id = forks.install(fixed)?;
let config = EvmConfig { forks, ..Default::default() };
```

`Fork::base_fee` defaults to EIP-1559 with a 1 gwei minimum. Use
`BaseFee::Fixed(1_000_000_000)` to hold the base fee at 1 gwei per gas.
The child's rule applies from the first block of its epoch. Switching back
to EIP-1559 adjusts the last fixed price using the parent's gas usage.
Both modes enforce the signed fee cap and settle tips under `Fork::fee_policy`.

For a scheduled activation, call `forks.schedule(8, fixed)?` before moving
`forks` into the config. For an on-chain decision, the admin can call `scheduleUpgrade(8, fixed_id)` on
`0x0200` while epoch 7 is still open. Validators accept a future, nonzero
ID and at most one pending decision. A later activation takes precedence.
On-chain governance wins a tie.

```text
                        last block of 7        first block of 8
execution rules         initial                fixed
registry call           schedule(8, fixed)
parent of next block    next_fork = fixed  --> read this ID
```

The last block executes under the old rules, even if it includes the
scheduling call. Its state root commits to the next revision. Admission
uses the selected parent, which can be ahead of finality. Each follower
independently derives the ID from the schedule and that block's writes.
A validator missing the implementation can finish the parent and stops
at the boundary. Install the code on validators and replay hosts before
activating it. A new epoch length needs a shared height schedule because
sync locates epochs before it can read the registry.

Use `forks.limits()` for transport capacity. It reserves space for the
largest installed budget. Only the active revision's gas limit is valid
in a block. Cache sizes, thread counts and local queue limits stay in
the node's configuration.

### Who can activate a revision?

An admin can be a wallet, multisig or governance contract. A contract can
use validator endorsements to decide when to act. On a stateless committee
enable `AdminValidatorPolicy::with_upgrade_signals()`. The WOTS+C registry
already supports endorsements.

```text
epoch 7     A signs ID x     B signs ID x     C signs ID x
                 |                |                |
            signalUpgrade    signalUpgrade    signalUpgrade
                 +----------------+----------------+
                                  |
                  admin contract reads active votes
                  contract policy accepts 3 of 4
                                  |
                        scheduleUpgrade(8, x)
```

The quorum in this example belongs to the contract. Signaling alone
changes no rules. Each active validator has one fee-free signal per
epoch, independent of its next-epoch voting roots. The signature binds
the chain, name, current epoch and ID. Any relayer can deliver it. The
registry verifies the signer and the active seat, even during a pending
membership edit. Use `getActiveValidatorCount`, `getActiveValidator`
and `getUpgradeSignal` to count support from the current roster.

## Executing a block

Each validator executes the signed transactions against the named parent.
Once A has executed, its gas total fixes the fee for B. A stable leader
can prepare the first batch of B while computing the roots for A.
When asked to propose B, it can append newly admitted bids without
reordering that batch. A different parent, leader, epoch or skipped view
requires a fresh selection.

A follower can start B as soon as it has the body and A's updated state.
It keeps the result private until A passes verification. A call that needs
A's block hash waits for the sealed header.

```text
leader      seal A -----------------------> disperse A
            select B -----+
            update A -----+--> execute prefix --> append --> seal B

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
parent. The same checks apply to a call that resumes after a read.

### Optional access lists

A wallet can sign the EIP-2930 access list it already knows. A trader
might know the book and market but only discover the next resting order
when the trade executes. An empty or partial list is valid. The signature
covers the original order and repetitions of its entries.

```text
                                    Book slots
Alice signs                           1
Bob signs                             2
calls touch                           1, 2, 3, 3
proposer adds                         3
validator loads from its own parent   1, 2, 3
```

The proposer derives `EvmBlock::supplemental` from the transaction journals
of the included calls. It uses the same EIP-2930 address and storage-key
format. Sender, initial destination, authorization inputs and keys already
named by the signed transactions need no extra entry. An address with
additional slots appears once with those slots. A new account read with
no storage reads has an empty slot list. Both levels are sorted and unique.

Reads from nested calls and paid reverts count. Reads from deferred or
rejected candidates do not. Simplex commits the list alongside the original
signed envelopes. Each validator loads the named keys from its own parent,
executes the calls and checks the exact list, even on a cache hit. Missing,
unused, repeated or out-of-order entries invalidate the proposal.

Only the signed transaction list affects intrinsic gas and EVM warm access.
The supplemental list contains no state values and gives no permissions.
It leaves the Ethereum transaction and receipt formats unchanged.

A native wallet call already warms its destination. Listing storage there
waives one 2,400 gas address charge. Other addresses and repeated entries
pay the usual rate. Every listed key costs 1,900 gas, including duplicates
and keys the call never uses.

```text
first touch at destination     no hint      signed hint       saving
read                             2,100      1,900 + 100          100
write (cold surcharge)           2,100      1,900                200
unused key                           0      1,900             -1,900
```

These differences precede refunds and the minimum charge for data.
The entire encoded list counts toward that minimum, so a larger list
can still raise the fee. An empty address entry alone earns no waiver.

### Loading the parent

The validator keeps a bounded set of decoded parent values. When they
cover all reads, only writes need QMDB positions. For a large received
block, the validator can load the second half while executing the first.

```text
cached parent   execute 0..N ------------> stage writes --> seal
cold parent     stage A ----+-> execute A ---+--> execute B --> seal
                            +-> load B ------+
```

At genesis the validator uses half of `state_cache_bytes` to size the
initial storage table. This limits copying and rehashing as the state
grows. Accounts, storage and code share the full budget. The hash index
and unused capacity also consume memory.

The second half sees the preceding writes. A different branch loads its
own reads from its QMDB batches.

A call that needs a missing value releases its worker. Independent
calls can finish while its successors stay queued. Once the first
values are available, the stalled call restarts on a resumable
interpreter. Further reads can suspend it at the instruction that
needs the value. Calls waiting on different keys can share a QMDB read.

```text
fee order       A1      B1      A2
workers         A1 misses X     A2 waits for A1
                B1 finishes
QMDB            load X --> A1 reads X, needs Y --> load Y
proposal        B1         A1 resumes at Y        A2
```

Within a gas reservation the proposer can put completed calls before
stalled calls and their successors. It keeps the relative order within
each group. Validators execute that order regardless of which values
they cache.
An actual conflict can still require ordered replay. A chain of reads
where each result names the next key still takes successive reads.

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
and code QMDBs and the child revision. Intermediate writes and QMDB
positions stay local.

Accounts and storage use 256 index partitions each. The immutable code
database stores one copy of each runtime bytecode or public key blob by
Keccak-256 hash. A deployment reuses bytes already present in its parent,
including pending ancestors. Each contract keeps its own address, balance
and storage. The exported diff can include the same bytes again.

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

The leader reserves the signed gas limits of one parallel batch at a time.
After execution, only the gas charged counts against the next batch.
The minimum charge for each transaction covers its signed bytes, including
its access list. The signed envelopes and the supplemental list share one
body budget. The list counts in full, including RLP and its codec length
prefix. The header, transaction framing and commitments have separate
bounds in the block codec.

```text
sum(signed envelope bytes) + framed supplemental bytes <= block gas limit / 64
```

If the final list would overfill the block, the proposer packs calls in
order. It reserves space for each call's extra keys before committing the
call. Shared keys can leave spare room when the lists merge. A deferred
call can be proposed again. Validators check the exact merged size.

```text
block limit       1,000,000 gas
batch             available     reserved     charged     remaining
1                 1,000,000      900,000     350,000       650,000
2                   650,000      600,000     400,000       250,000
```

The leader stops adding batches when no bid fits or half the configured
leader timeout has elapsed since the proposal request. Between reads it
can then seal completed calls and leave unfinished calls in the pool.
If nothing has completed, it continues until it can make progress. This
deadline does not interrupt I/O already in flight. Followers
derive their own parallel batches from the ordered transactions. Each
transaction's gas limit must fit after subtracting all earlier charges.
The decoder uses the local gas budget to bound lengths before allocating.

Only included calls pay. A proposer can read state for a deferred call
that later loses authorization or takes a cheaper path. A retained parent
cache can save a repeated read, but cannot guarantee payment. The supplemental
list covers only calls that the block includes.

```text
data floor  = 21,000 + 64 * variable bytes
wire floor  = 64 * signed bytes
gas charged = max(normal gas after refunds, data floor, wire floor)

block gas         count limit           body bytes
300,000,000       14,285                4,687,500
                  gas / 21,000          gas / 64
```

The [EIP-7976 proposal](https://eips.ethereum.org/EIPS/eip-7976) prices zero
and nonzero calldata bytes equally. This chain also counts the RLP of each
nonempty access list, native bootstrap bytes and the encoded witness list. The base covers the fixed fields. Every custom type,
including `0x7a`, must also pay at least 64 gas per byte of the complete
signed envelope. The usual Osaka transaction gas cap still applies.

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

`Fork::state_gas_per_byte` sets the price for the active revision.
Validators, admission hosts and replay engines use the same price. Zero keeps
Osaka pricing. The examples use 1,530 gas per byte. A positive price uses
the state sizes from [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037)
and charges account creation at execution. The chain keeps one block gas
budget and the Osaka instruction set.

```text
new state                      bytes    state gas at 1,530
account                          120              183,600
storage slot                      64               97,920
code or public key blob           1 per byte        1,530 per byte
```

These charges are in addition to ordinary execution costs. Updating an
existing nonzero slot avoids the creation charge. Native wallet storage and
fresh public key blobs follow the same schedule. The validator registry's
fixed history ring is reserved for epoch transitions and exempt from the
creation charge. The transaction gas cap limits how much code or new state
a single transaction can install.

## Validator names, roles and keys

`StakingPolicy::validators(epoch, snapshot)` resolves the voting committee.
`StakingPolicy::peers` returns that committee and any registered secondary
peers. The builder reads epoch zero from the complete genesis allocation.
The first block commits that allocation to QMDB. After that, the driver
reads the registry from finalized state.

`AdminValidatorPolicy` owns the storage at `0x0200`. Supply an ordered map
from each stable name to a `ValidatorPeer` with its handshake public key,
ingress socket, egress IP and proposer eligibility. A wallet, native
multisig or governance contract can act as admin by calling the manager
directly with zero value. A zero admin disables membership and endpoint
edits. The registry accepts up to 256 voters and 256 secondary peers.
Each voter has one vote. There are no deposits or stake weights.

```text
role         connect   vote   propose   register a relay
proposer        yes     yes      yes           yes
vote-only       yes     yes       no            no
secondary       yes      no       no            no
```

A secondary dials validators and can follow the chain over authenticated
P2P. It has no committee index, voting roots or upgrade endorsement.
It cannot change the quorum or the number of shards. For a working example,
see the [Exoware publisher](../examples/evm/README.md#publish-to-exoware).

`ValidatorPeer::symmetric` starts with `proposer = true`. Set it to
`false` for a validator that only votes. Simplex rotates leadership among
the eligible names in voting order. Votes, shards and submission routes
keep their full committee indices. A proposer can operate without a
public relay. No other validator can register one.

```text
voting seat         0        1        2        3
can propose         no       yes      no       yes
relay               -        A        -        -

epoch 0, term       1        2        3        4
leader seat         3        1        3        1
```

The registry requires more proposers than the maximum number of faulty
voters. With 50 voters, up to 16 can be faulty, so at least 17 must be
eligible to propose. A certificate still needs 34 votes. A custom
`StakingPolicy` can define `is_proposer` for its own peer type. By default
every voter is eligible.

Membership is independent of voting key renewal. The admin registers
the name and peer information once. Each epoch has a voting scheme.

```text
scheme           at admission                each epoch
FN-DSA-512       Falcon-512 public key       keep using that key
ML-DSA-65        ML-DSA-65 public key        keep using that key
WOTS+C           SLH-DSA public key          optional roots for the next epoch
```

Only the [WOTS+C preset](#wotsc-votes) enables `registerVoteKeys` and
`getVoteKeys`. A validator can renew its own roots even with a zero admin.

```text
                              epoch 7                     epoch 8
0x0200 edit                   after finalization          first vote
setAddress(A, new IP)         A uses new IP               A uses new IP
setSubmission(A, host, port)  A uses new relay            A uses new relay
setProposer(A, false)         A can still propose         A only votes
setNetworkKey(A, new key)     A uses old key              A uses new key
registerVoteKeys(i, A, R8)    A keeps voting in epoch 7   A can use R8
addValidator(B, ...)          B absent                    B joins
removeValidator(C)            C still votes               C leaves
addSecondary(D, ...)          D absent                    D joins as a peer
removeSecondary(E)            E still listed               E leaves the new set
```

The last block's edits count toward the next committee. The first membership,
role or key edit saves the active names, roles and key IDs in authenticated
storage. Unchanged epochs share the same roster. All retained keys for one
name use its latest finalized address. `getValidators()` returns the pending
names and `getPeer(name)` returns the pending key and live endpoint. Encode
IPv4 as IPv4-mapped IPv6 in the two `bytes16` fields. For
`setValidators(names, networkKeys, endpoints, proposers)`, concatenate
the fixed-width names and keys in endpoint order and supply one boolean
per endpoint. Bulk replacement changes only the voter roster.

Use `AdminValidatorPolicy::with_secondaries` and `ValidatorPeer::secondary`
at genesis. After launch, the admin can call
`addSecondary(name, networkKey, endpoint)` and `removeSecondary(name)`.
The Rust helpers are `secondary_registration` for network access and
`validator_registration` for voting seats. A name or handshake key can
appear only once across both rosters in an epoch. To move a name to the
other roster, remove it first. `getSecondaries()` and `isSecondary(name)`
show pending membership. `getPeer`, `setAddress` and `setNetworkKey` work
for either roster.

The admin can set a proposer's relay at genesis or in
`addValidator(name, networkKey, endpoint, proposer, host, port)`.
Pass an empty host and port zero for a vote-only seat. A relay takes a DNS
name, IPv4 address or unbracketed IPv6 address and a nonzero HTTPS port.
`setSubmission(name, "tx.example.org", 443)` changes only where RPC servers
send transactions. Use `setSubmission(name, "", 0)` to clear it.

`isProposer(name)` and `getSubmission(name)` describe the pending roster.
Demotion hides the relay there immediately. The outgoing proposer keeps
its live route until the epoch ends. A new or returning proposer starts
without a relay unless the admin supplies one. Bulk replacement preserves
relays only for names that remain eligible. A promoted seat can register
a relay in advance. Routing starts when the seat becomes eligible.

Configure lookup to keep `PEER_HISTORY` sets (four). A restart restores the
current epoch and up to three preceding epochs in order before Simplex starts.
Only the current committee votes. Lookup still accepts connections authorized
by a retained set, so a removed peer can connect until its last set expires.
A rotation pending for the next epoch occupies no peer set.

```text
                      tracked epochs      voting epoch
epoch 7               4  5  6  7               7
restart in epoch 7    4  5  6  7               7
enter epoch 8            5  6  7  8            8
```

Use `lookup_peers(manager, entry)` for a named handshake suite. It calls
`AddressableManager::track` once per epoch and `overwrite` to update addresses
across retained sets. Allocate lookup capacity for both rosters and the local
node. `staking::PEER_SET_LIMIT` covers the registry maximum. Size consensus
messages for the voting committee. Install the private handshake key locally
before its epoch starts. Hosts may supply their own `on_peers` callback or
manage the network externally. `StaticCommitteePolicy` takes a fixed set of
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
It verifies replies under their signing epochs and takes the highest verified
reply from `f + 1` distinct members. For four validators, two must reply.
If the tip is already in a later epoch, provide its trusted roster, including
that epoch's voting roots, with `with_trusted_committee`. A node cannot
authenticate an unknown later committee from a peer's claim alone.

The node fetches QMDB operations from the same checkpoint committee until
state sync completes. Secondary peers can request state without taking on
responsibility for serving it. Keep the checkpoint available throughout sync.

After sync, the node verifies each overlapping set's voter and secondary
names, handshake keys, proposer eligibility and voting roots against the
registry. It refreshes addresses and installs any newer sets.
An interior finalization can start Simplex without the previous epoch's last
block. At a boundary the next epoch starts from the finalized block commitment.
A completed store recovers locally on restart.

The examples use SLH-DSA-SHAKE-128f for the SAKE handshake and independent
WOTS+C signing chains for the two SIPS directions. SIPS authenticates
records in cleartext. Hosts can also select the FN-DSA-512 or ML-DSA-65
preset with ML-KEM-768 and encrypted CUPS streams.

### Supplying a staking policy

The host passes a `StakingPolicy` to `EvmNode::builder`. Use the supplied
admin registry for a fixed key type, a static committee for an immutable
roster, or implement the trait for the chain's own contract. The policy
owns the contract address, initial storage and peer record format.

A host can put contract bytecode in the genesis allocation or supply a
native precompile. Read both rosters from the same snapshot. It can include
the last transaction in a proposed block. The default `peers` implementation
calls `validators` and supplies an empty secondary roster.

```text
peers(epoch, snapshot)
    |
    +-- secondaries -------------------> P2P lookup
    |
    +-- validators --------------------> P2P lookup
            +-- voting_key ------------> SchemeBuilder
            +-- eligible + submission -> RPC routing
```

A host can use an enum for its peer credentials. Preconfigure every
supported handshake suite. In `PeerUpdates`, select one entry per tracked
set. The [upgrade example](../examples/upgrade) registers two sets per
epoch before a switch. The higher index takes priority for dialing.

```text
                         lower index           higher index
before the switch        next suite            current suite
after the switch         new suite
```

This overlap lets a lagging node accept a connection from an upgraded
peer. On restart, recreate the retained set indices in order. The
supplied `lookup_peers` helper uses one entry for all epochs.

Changing certificate algorithms also requires a verifier for each
historical epoch. The supplied voting presets each use one algorithm or
one fixed WOTS+C and SLH-DSA pair. Changing a handshake key does not
change who can vote. A host switching both must preserve the epoch's
certificate verifier across restarts.

The [live validator tests](tests/validator_upgrades.rs) preload two
signing keys per stable name. An on-chain decision selects the next set
by its commitment in `Fork::consensus_id`. One test rotates Falcon-512
keys. The other switches from ML-DSA-65 to Falcon-512. The host supplies
a tagged certificate format that can represent both algorithms. Each
validator checks old certificates with the verifier for their epoch.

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

A validator can vote with its stable SLH-DSA-SHAKE-128f key from the
first view. Registering a WOTS+C tree makes its votes smaller. The tree
lasts one epoch. Its seed and the journal of spent one-time keys stay
on the validator.

```text
epoch 7                      last block of 7                  epoch 8
A signs R8 ----+         +-> apply every transaction     A uses WOTS+C
B signs R8 ----+-> 0x0200|   commit roots and roster --> B uses WOTS+C
C misses       |         |   finalize under epoch 7       C uses SLH-DSA
D signs R8 ----+         +-> install epoch 8              D uses WOTS+C

Any three different names can certify a block. C can register for epoch 9.
```

To enable WOTS+C, pass this preset and registry to the node builder.

```rust,ignore
use commonware_evm::{
    WotsCPreset, consensus::wots::VoteTree, rules::AdminValidatorPolicy,
};

let preset = WotsCPreset::<VoteTree>::new(slh_key, Some(vote_seed));
let registry = AdminValidatorPolicy::new(admin, genesis_peers).with_wots::<VoteTree>();
```

A genesis peer can supply encoded epoch-zero roots in
`ValidatorPeer::voting_roots`. An empty entry starts with SLH-DSA.
The registry and the signing preset must use the same tree dimensions.

During epoch `e`, generate roots for `e + 1` with `wots::roots` and use
`rules::staking::voting::sign` to authorize them with the stable key.
The signature binds the chain, epoch, tree parameters and roots. The
tree label identifies the validator. The private handshake key can rotate
independently.

Use `voting::transaction` to wrap the record in a `0x7a` transaction with
`VoteKeys` authorization. A validator needs no fee account. A root
registration must call `registerVoteKeys` at `0x0200` with zero value, zero fees and the
exact registry access list. Its sender identifies the validator for indexing.
Its nonce is the target epoch. Neither field grants control of a wallet.

```text
epoch 7      validator C signs roots for epoch 8
                         |
             any host forwards the signed transaction
                         |
             leader checks pending roster and registration tag
                         |
             every validator executes the same registry call
                         |
             first valid record for (C, 8) sets the tag
```

Use the name's index in the pending `getValidators()` list. If the admin
reorders it, rebuild the transaction with the new index and the same signed
record. A joining validator can publish as soon as the membership change
is visible on the selected branch.

The pool admits at most one registration per name and target epoch.
A pending parent suppresses it only on that branch. Finalization removes it
from the pool. The stored tag rejects repeats before signature verification,
including after restart. A failed registration invalidates the transaction.
It cannot occupy a block as a free revert.

```text
getVoteKeys(A, epoch)       retained epochs    upcoming
while voting in epoch 7       4   5   6   7   |   8
after the boundary                5   6   7   8   |   9
```

A missing record returns empty bytes. Each of the five storage positions
carries the full epoch number, so an old tree cannot become active again
when its position is reused. Only the public roots occupy these positions.
Each publication still uses the block's gas and byte budgets. The gas meter
counts signature verification and state writes. No balance, refund or tip
is involved.

A light client needs two commitments. The consensus block includes them
at genesis for epoch zero and at each boundary for the upcoming epoch.
Followers recompute both from their own execution of that block.

```text
boundary checkpoint     WOTS+C root  +  count  +  fallback roster hash
                             32 B    +    4 B  +         32 B           = 68 B
```

The Ethereum header alone cannot authenticate this checkpoint. Simplex
certifies it as part of the consensus block. A mixed certificate carries
the fallback proof only when it uses a fallback signature.

The default tree holds 64 roots of 4,096 slots each. A successful view
uses two signatures. At 65,536 blocks per epoch, half of the 262,144
slots remain for retries. Exhaustion switches the signer to SLH-DSA.
The default leader term spans 65,536 views. A timeout can move to the
next term early. Epoch length is measured in blocks, so elapsed time
depends on throughput.

Restart with the same Simplex journal. After losing it, give
`WotsCPreset::new` the stable key and `None` for the seed. Keep the
affected tree disabled for the rest of that epoch. Reopening it with
an empty counter could sign two votes with the same one-time key.

## Custom transactions

The engine reserves transaction types `0x00` through `0x04`. It rejects
legacy and typed Ethereum transactions, including EIP-7702 authorizations.
The standard precompiles are SHA-256, RIPEMD-160, identity, modular
exponentiation and BLAKE2f. There is no ECRECOVER, P-256, BN254, KZG
point evaluation or BLS12-381 precompile. A call to a vacant address
can succeed with empty output. Contracts must check the returned data.

The default `Fork::extension` is `Some(NATIVE_AA)`. It installs the
`0x7a` decoder, handler, account manager and signature precompiles. A host
can select `None` or register its own combination. Its revision ID must
cover the exact code and parameters. The [rules example](tests/extension.rs)
combines a second transaction format and precompile with native wallets.

```text
signed envelope --> extension decoder --> sender and typed fields
                                                 |
    admission --> validate and check witnesses --+--> reserve funds
    execution --> prepare, prepay, run call -----+--> settle gas
                      |                                |
                      +---> verify witnesses ----------+--> accept
```

Implement `CustomTransaction` for the decoded type. An optional
`NonceSlot` gives it a storage counter and spending limit. Supply bounded
authorization reads and install the handler with `ExtensionRegistry::register`.
The same handler runs on validators and replay hosts. Its validation
path must establish authority without executing the user call. The handler
owns nonce checks and fee collection. Use `evm2::registry::handler` to
combine preparation with execution. Settle fees through `CwHooks` and
expose any signed access list through the transaction type.

A handler can pass any `TransactionWitness` to `verify_witness` for
concurrent checks. Include the live key, message, signature and verifier
context in the witness. Reuse requires equality of all of them.

### Signing ahead of execution

A transaction can authorize the key for the next transaction. For example,
a custom Falcon handler can install a new owner before entering the call.

```text
                     nonce 5            nonce 6           nonce 7
parent owner A   ->  A signs B    ->    B pays Bob  ->   B signs C
user call            halts              succeeds         succeeds
owner afterward      B                  B                C
```

The nonce orders the calls. It cannot say which key signs the next one.
For a fixed signer, the usual nonce checks suffice. A handler that reads
a mutable signing key uses `signing_key` in place of `storage_slot`.
The returned handle reads and writes the normal EVM journal.

During admission the pool carries these words forward along consecutive
nonces on the same counter. Only mark signing state that survives a failed
call. The pool reserves spending against the selected parent. It cannot
spend anticipated transfers or rely on writes from a contract call.

Signature checks can run in parallel. Before reserving funds the pool
checks that the same predecessors are still queued. A rejected signature
cannot supply a key. Removing a key change removes its dependent suffix.
Each validator executes the original transactions against its own parent.
See the [Falcon handler](tests/extension.rs) and the native
[WOTS+C wallet](rules/src/aa/wots.rs).

## Account keys

An account keeps its address when its signers change. The account manager
at `0x0201` assigns each signer a slot. The current owners authorize edits
with a direct, zero-value call. Adding or rotating a key also requires
proof of possession from the new signer.

To fund a new account, derive its address from its initial key set.
The first `0x7a` call opens the account and installs its owners.

```text
salt, threshold, ordered keys --> RLP(spec)
address = keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || RLP(spec))[12:]

mode     action
0x00     use registered signers
0x01     open the account and execute its first call
0x02     submit a validator registration or upgrade signal

key byte    algorithm
0x00        FN-DSA-512 (draft)
0x01        FN-DSA-1024 (draft)
0x02        ML-DSA-44
0x03        ML-DSA-65
0x04        ML-DSA-87
0x05        WOTS+C
0x06        SLH-DSA-SHAKE-128s
```

Signing slots start at one. Read `getKey.active` to decide whether a key
is live, then check its permissions and validity window. Algorithm byte
zero identifies FN-DSA-512. A whole zero metadata word means the slot is
empty. The account nonce uses `nonce_key = 0`.

Full-access keys must meet the account threshold together. An edit must
leave enough unrestricted owners to meet it with at most 16 witnesses.
Validators read public key blobs from the parent block. WOTS+C spending
keys live in manager storage and can advance within a block.

The sender pays gas. A reverted call consumes its signing position and
gas. Failed authentication leaves both unchanged on chain. A one-time
key that signed the rejected message still cannot sign a different one.

Signature verification gas prices are provisional. Use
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

Each validator has its own pool. An RPC server with access to indexed state
can verify the tip certificates itself and keep the elected relay in memory.

```text
         finalized 0x0200 records       Simplex certificates
                      |                         |
                  refresh                    verify
                      |                         |
                      +----> RouteVerifier <----+
                                  |
wallet -- signed bytes --> RPC server -- HTTPS --> relay --> leader
```

Pass the sender of a bounded ring channel to `with_certificates`.
It carries notarizations, nullifications and finalizations, including
terms that end without a block. Slow consumers lose the oldest entries.
The host supplies an authenticated finalized header and its matching
post-state to `consensus::RouteVerifier`. Match the chain's block format,
fork schedule, staking policy and signing domain. A WOTS+C observer needs
only public information.

Refresh the roster at an epoch boundary or after an address edit. Within
an epoch an edit preserves the highest verified view. A vote, malformed
certificate or old view cannot move the prediction. A notarization predicts
the next view before the local validator has finished checking the block.

Enable the `submission` feature for the HTTP handlers. Keep the listeners
separate from consensus traffic. An RPC server that trusts a publisher
can also use `submission::discovery(&node)`. The publisher uses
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

By default the validator verifies every signature at admission. An
authenticated relay can do that work without a copy of chain state.
The wallet supplies a `RelayRequest` with the signed transaction and
one public key per registered witness in signer order. For WOTS+C, send
the label and the public key for the signed position. An opening already
contains its keys.

```text
wallet  -- signed bytes + claimed keys --> relay
relay   -- signed bytes + verdict ------> validator
                                            |
                                      check live authorization
                                            |
                       same keys and bytes? +-- yes --> skip admission crypto
                                            +-- no ---> verify locally
```

`VerifiedByRelay::verify_batch` decodes each native wallet transaction
and checks all its signatures. Its verdict binds the genesis hash,
native revision, signed bytes and ordered verification keys. The signed
bytes include the chain ID and sender. The digest is public. Authenticate
the relay before calling `NodeHandle::submit_relayed_batch` or inserting
`submission::VerifiedByRelay` into a server-side HTTP request extension.
Never trust a verdict supplied by a wallet or a public request header.

The validator decodes the bytes and checks ownership, scope, nonce and
funds against its selected parent and queued predecessors. A valid
signature under a replaced key cannot authorize the new key. The proposer
checks relayed signatures again during execution, and followers verify
the block independently. A dishonest relay can still occupy pool space
until proposal. Validator submissions and custom extensions always use
local verification.

### Direct pool access and indexing

On a live node, use `NodeHandle::submit_raw_tx` or `submit_batch`. A host
retaining its own state can use `submit_raw_tx_with_db_at` or
`submit_batch_with_db_at`. Supply a snapshot, header and `next_fork` from
the same committed parent. The untagged methods accept a timestamp and
are for standalone pools with fixed rules.

Load the sender, account manager, policy, nonce and signing state. A missing
read returns `StateAuthenticationRequired`. Supply explicit zeros for known
empty slots in a partial snapshot. The host bounds request rate, batch
size and verification concurrency.
Reserve `insert_validated` for trusted producers that have checked these rules.
Submit voting registrations and endorsements through `NodeHandle::submit_raw_tx` or its HTTP
adapter. A wallet snapshot alone does not supply an authoritative epoch.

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

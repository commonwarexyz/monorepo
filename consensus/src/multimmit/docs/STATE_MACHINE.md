# Multimmit state machine

This document specifies the consensus core's state, transitions, recovery sequence, invariants, and
resource bounds. The [Multimmit specification](https://arxiv.org/abs/2607.21021v7) defines the
protocol, and
[`PROPERTIES.md`](https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md)
maps its results to the implementation and its evidence. Module documentation owns the runtime
structure: `machine/mod.rs` describes the core and its capabilities, `actors/voter/mod.rs` the
runtime topology, and `marshal/mod.rs` block custody and delivery.

Protocol authority is synchronous and has one owner. Runtime actors and workers execute typed
capabilities; they never choose durable protocol state.

## Terminology

Protocol terms follow the specification.

- **n, f:** committee size and fault bound, with `f = floor((n - 1) / 5)`, so `n >= 5f + 1`.
- **GST:** global stabilization time, after which every message between correct participants
  arrives within `delta`. A message sent before GST may be lost, not only delayed (the
  specification delivers it by GST plus `delta`). The consensus resolver fetches view exits,
  skipped-view nullifications and DA certificates. A proposer reattaches its exact parent V-QC
  after a gap. Marshal fetches blocks, records and L-QCs.
- **delta:** the specification's bound on message delay after GST. The view timeout must cover
  `2 * delta` plus local admission and verification time.
- **Producer chain:** one committee member's chain of transaction blocks. A transaction block is a
  signed header naming an opaque application commitment.
- **Leader block:** the scheduled leader's proposal for one view: one anchored path per producer
  chain and the next tip commitment.
- **DA (data availability):** a validator's DA vote is a DA-role attestation (a threshold share, or
  an ordinary-key signature under the aggregate DA role, in the BLS suites) asserting that it holds
  and validated a producer block. `n - 2f` votes form a DA certificate for that chain position.
- **Certified anchor:** a producer chain's highest DA-certified block.
- **d:** pipeline depth (`pipeline_depth`), set per chain, the longest proposal path on that chain.
  `d = 0` makes the chain certified-only: proposals name its highest held DA certificate and
  nothing above it.
- **Pipeline window (`d_DA`):** set per chain, the most blocks a producer chain may extend above
  its DA-certified anchor, and the most a validator DA-votes there. It defaults to `d`, or one when
  `d = 0`, and may be set wider so a certified-only chain's producer keeps sending blocks ahead of
  their certificates.
- **e:** extension bound (`extension_bound`), set per chain, the most blocks a vote may carry for
  the chain above its proposal position. `e = 0` disables extensions.
- **W:** view retention (`Tuning::view_retention`), the number of views retained below the current
  one.
- **Vote, novote:** a vote signs a leader block's positions and extensions. A novote is an
  attributed statement, sent with a timeout, that the signer did not vote in the view.
- **Nullify, nullification:** a nullify is a timeout share. `2f + 1` shares recover a
  nullification, which lets the view be skipped.
- **V-QC (view quorum certificate):** `n - f..=n` attributed votes and novotes for one view,
  including a designation quorum. It authorizes leaving the view and selects safe tips.
- **Designation quorum:** the `2f + 1` votes for one leader block inside a V-QC.
- **L-QC (leader quorum certificate):** `n - f` votes for one leader block. It finalizes the leader
  block and one tip per producer chain.
- **Tips:** per-chain positions. A V-QC selects safe tips; leader finality fixes finalized tips.
- **Core:** `CoreState` and the `Machine` it drives, the single owner of protocol state.
- **Capability:** a typed command the core returns for the voter to execute (`Capability`).
- **Lane:** one of the core's bounded input queues (`Lane`), distinct from an ingress lane.
- **Budget, credit:** the work one core turn may spend before the voter yields to the runtime.
- **Generation:** the counter of process lifetimes. A completion issued under an earlier generation
  is stale.
- **Cursor, batch:** a cursor is a journal event position. A batch is a run of contiguous events
  persisted together; its acknowledgement (`BarrierAck`) names the greatest durable cursor.
- **Snapshot, checkpoint:** a snapshot is the durable state at an acknowledged cursor with nothing
  staged; the checkpoint is its stored copy, and the journal is cut at its cursor.
- **Outbox, obligation:** the durable outbox holds signing requests and publications under stable
  effect identities. A publication obligation stays queued until a later durable fact discharges
  it.
- **Custody:** the application's `verify(true)` promise that a payload is valid, locally available,
  and reconstructible after a crash. Marshal body custody is a separate mechanism.
- **Chain plane:** the voter task that validates one producer chain's blocks and offers its
  eligible DA-vote runs. Each validator runs one per producer chain.
- **DA recovery task:** the task that pools a producer's own chain's DA shares and assembles its
  certificates, and on a payment chain its receipts.
- **Payment chain:** a chain with `d = 0` and `e = 0` in an epoch with payments on
  (`Parameters::payment_chain`). It places only certified blocks, goes first in the ordering sweep,
  and its producer forms receipts.
- **Receipt:** a DA certificate counting at least `n - f` signers, which a payment chain's producer
  assembles after the block's `n - 2f` certificate. It needs DA certificates that reveal their
  signers (`scheme::bls12381::Aggregate`, Ed25519).
- **Network plane:** one of the engine's network channels, distinct from a chain plane.

## Canonical state

All maps and queues below are bounded by the resource rules in this document.

- **Identity:** epoch, namespace, ordered committee, producer ownership, local role, protocol limits,
  and process generation.
- **Durability:** the next event cursor, the greatest acknowledged contiguous cursor, staged event
  ranges, durable signing reservations, stable publication obligations, and the latest admissible
  snapshot cursor.
- **Admission:** monotonically increasing observation identities; decoded artifacts in observed,
  verifying, rejected, dependency-blocked, or admitted state; and async job identities.
- **Accountability:** verified producer, leader, vote, novote, and candidate DA-share claims
  within the live retention window, plus the bounded set of identities already quarantined.
- **Producer chains:** per-chain certified anchor and its DA certificate, retained signed headers,
  verified and custodied facts, one local DA-vote choice per `(chain, height)`, and the contiguous
  locally authorized suffix above the certified anchor.
- **Chain planes:** one per producer chain, holding volatile authenticated block copies,
  application-validation jobs, derived eligibility, and a read-copy of the chain's durable DA
  choices. The DA recovery task holds the producer's volatile share pools. Both are rebuilt from
  Core state after restart and cannot create authority.
- **Local production:** the local certified anchor, greatest durably chosen header, a bounded
  volatile FIFO of prepared descendants, at most one live proposal request, pacing state, and the
  pending signing and publication state.
- **Views:** the current view; per-retained-view proposal, vote/novote/nullify stance, authenticated
  exit proof, V-QC candidates, selected anchor, and first-forwarded V-QC/nullification facts. Live
  views start at one; view zero holds only the synthetic genesis leader and each producer chain's
  height-zero genesis commitment.
- **Leader finality:** sticky per-leader vote pools selected by observation order, monotonically
  increasing finalized tips and leader floor, retained L-QC evidence, and the current tip commitment.
- **Service metadata:** bounded lane order, weights, byte/item accounting, permits, wake flags, and
  retry deadlines. This state is discardable and rebuilding it cannot change normalized protocol
  state.

There is no second durable or authority-bearing protocol state in an actor, worker, scheduler,
journal owner, chain plane, DA recovery task, or reporter.

## Finite epochs

The application owns the network, committee descriptors, and lifetime of every engine.
One engine runs one epoch. A finite epoch uses `Parameters::with_closing_view`. Its current
view is durable, so entering the first closing view (including starting at view one)
also fences new DA signing. A previously reserved signature can still complete. The report
includes the contiguous reserved suffix above the highest certificate. Each closing
vote signs the ordered reports themselves. The tally retains them in signer order.

1. A closing L-QC fixes the emitted tips. Each signer names either an inherited
   block or a DA certificate as the base of each payment report. Verification
   checks the signed suffix against that base. An inherited reference ends the
   path. Only a certificate authorizes a search for missing ancestors.
   The cut follows the highest descendant of the exact frozen tip covered by
   at least `n - 3f` signers on each payment chain.
2. The application transfers each candidate log and its dependencies. It supplies the
   exact held set to `Protocol::open_successor`. All admitted candidates share one set of
   view slots. The local preference determines a proposal only in the absence of an
   in-epoch anchor. A continuing leader copies its parent's choice. Unknown candidates
   fail admission before the normal and V-QC-triggered routes. Acquire missing data
   outside the engine on an authenticated `Activity::CandidateRequired` and reopen the
   same partition. Prioritize quorum references. Use `Epochs::acquire` to extend the registered verifier
   and obtain the matching opening protocol without changing its keys. The set
   of acquired logs determines when a validator can act on a verified proof.
   Validators with different sets verify the same signed reports identically.
3. A successor L-QC selects the log. Marshal finishes the frozen prefix, then
   `marshal::handoff::Handoff` stores the two native proofs before delivering the tail.
   The application acknowledges each exact item after durable application, including an end
   marker for an empty epoch. A crash before acknowledgment can repeat the same item.
   Deduplicate application writes by global position and boundary proof.
4. Join the old engine before sealing its partition. The same checkpoint and
   journal replay used at startup recovers ordinary voting choices and producer
   reservations, including any whose signatures were still pending. Sealing
   permanently fences the old partition before completing missing producer
   signatures. Keep the seal even after retiring the old key and journal.
   On re-entry, use the last epoch in which this signer participated. Remap
   outstanding choices by producer identity across uninterrupted chains. The
   successor persists the import with its chosen predecessor before signing
   data. Further restarts read that local record.
5. Activate the successor and resume its existing signing journal. Marshal opens a new
   native segment using the selected bases. Its public index adds the historical
   contribution of departed chains to the local height sum. An epoch index routes reads of
   old proofs to the original verifier, including after two switches back to the same suite.
   The successor segment seeds its one opening record from the authenticated genesis.
   A V-QC that still has the inherited tips and opening commitment contributes no
   further link. This remains true even if a leader proposed unsupported payloads.
   All closing descendants commit to one frozen record. Its tips replace the
   proposal vector on the wire, so a follower can open that final commitment
   even after the original parent retires. Different sets of closing proofs
   therefore produce the same application boundaries.

### Joining as a secondary

While epoch `e` runs, the application tracks its validators as primary peers and
incoming members as secondaries. A new member runs a verifier-only engine for
`e` and feeds its Marshal. It can assemble an L-QC from the votes it observes.
Keep holders reachable in the resolver's active peer set during the handoff.
The old validators can stop signing while their Marshal segments keep serving.

1. Take a closing L-QC from `Activity::Proven`. After a missed notification,
   `Mailbox::fetch_closing` finds a durable local close or asks peers for their
   newest proof. Earlier views leave demand outstanding without taking the
   verification slot. A durable close is available immediately, even while
   Marshal is still fetching the history preceding its frozen record.
2. Use `Request::closing` and `Closing::recover` to store the exact proof, finish
   the frozen prefix and acquire the payment bodies. Check application custody
   and execution dependencies. Record the candidate with `Bootstrap::remember`
   before opening the successor. Only selection authorizes payment delivery.
3. Different observers can assemble different quorums of `n - f` votes. Leave
   the first local preference fixed. Pass authenticated `CandidateRequired` events
   to `Bootstrap::needed`. Fetch the requested L-QC by ID from the old segment,
   repeat step 2 and reopen the same successor partition. Coalesce repeated
   requests. One withheld proposal must never block work for another leader
   or a quorum. On restart restore all `Bootstrap::held` proofs in order, including
   the bases of retained parents, before resuming the signing journal.

Each member reserves one speculative ID per leader before fetching it. A
quorum reference bypasses that restriction. An honest leader without an anchor
always proposes its initial choice, so other members can acquire it even when
faulty leaders alternate with honest ones. An anchored leader inherits a
quorum-backed choice.

For `b <= f` faulty successor members, there are at most `n - b` honest initial
choices and at most `b` additional speculative choices per member. Every other
candidate's first V-QC or L-QC needs at least `2f + 1 - b` honest voters who
already hold it. Each such voter consumed one of its `b` faulty-leader slots
before that first quorum. Thus at most `(n - b) * b / (2f + 1 - b)` additional
IDs can be certified. A bound of `2n` covers all three groups without evicting
any certified parent. This assumes the application preserves preferences and
leader assignments and admits additional candidates only from these requests.

### Catching up after missed epochs

The application starts with the last durably adopted epoch `e`. Under the
paper's two-epoch committee delay, executing the log through `e - 1` gives
it the roster for `e + 1`. It supplies both authenticated descriptors,
including keys and signature suites. A node can ask for the ending of `e`
before knowing the digest the next committee chose. If the application already
knows all the descriptors, it can repeat the same step for any number of
epochs. Each step still depends on its predecessor's authenticated log.

1. Build a `marshal::boundary::Request` from the active protocol and the two
   committees. The stable producer identities determine the slot mapping and
   the earliest possible origin of a carried block in the witness.
2. Call `Client::acquire` at startup or when the epoch stalls. Future-epoch
   traffic can trigger the same call sooner. The client checks the local
   handoff link, then requests the pair by old epoch number on a dedicated
   resolver channel. It keeps one request live through peer timeouts and
   reasserts demand if the local queue fills. Dropping the call cancels it.
3. Before requesting any ancestry, verify the closing L-QC under the old
   descriptor and the witness under the next one. The witness can come from
   any successor view and must name that exact closing certificate.
4. `Boundary::recover` supplies the close to the old Marshal segment. Its
   regular resolver fetches history and blocks. The payment walk also fetches
   bodies for headers embedded in the proof. The application must acknowledge
   the final record even when it contributes zero blocks.
5. After satisfying application custody, open the successor with the recovered
   candidate, verify selection and resume the handoff. Apply and acknowledge
   each payment and the end marker. Persist the adopted checkpoint with the
   resulting application state before advancing to the next request. Derive
   the committee for `e + 2` from the completed log of `e`.

An archival peer publishes each durable handoff in a bounded `Archive` and
keeps its native Marshal segment reachable, including the unplaced payment
blocks and any ancestors required to check the cut. Reopen retained handoffs
or republish their proof pairs directly with `Archive::restore` after restart.
Retire an entry only when the application releases these obligations.
A retired consensus engine need not run to serve
this data. The first live successor must still acquire a candidate before it
can vote and create a selection witness.

Replay requires a reachable honest source for each piece of retained data.
A timeout or a peer reporting pruning cannot establish global data loss.
Outside the replay window the application supplies an authenticated
checkpoint and matching state. The validator must still preserve its private
signing history. Use `seal_for` with the historical public verifier and local
participant slot for a missed membership epoch. If the old close has been
pruned, pass `None` to seal against the stopped partition's durable ordered
heights. This trims both imported and native choices at the same safe floor.
It can retain already ordered blocks, but never authorizes a new choice.
The seal only retires this signer. It is never evidence of epoch finality.
Retries must use the original mode. An unfinished native producer signature
requires that epoch's signer. Keep the private key until sealing
has completed.

### Restarting at an epoch boundary

The application authenticates the public epoch checkpoint alongside the
committee configuration. It describes the adopted predecessor, initial tips,
cumulative output index and producer continuity. A node starting from that
checkpoint can verify the next transition directly. The application also
supplies the last participation of returning signers. This history must
include absences longer than the node's local retention window.

A validator additionally needs its private signing state. The public
checkpoint cannot recover an unbroadcast reservation. Keep the signing
partition and the application's corresponding bodies through the transfer.
An old public verifier can be loaded on demand to check a carried block
even after the corresponding private key has been erased.

Use `Checkpoint::from_active` to export the public state and
`Protocol::resume` to reopen it. Both the signing authority and Marshal bind
the checkpoint commitment. Changing the inherited index, suite, keys or
membership history changes what the node is authorized to use. The epoch
index can retire public verifier entries. If an original envelope still
needs one, `Epochs::verify_carried` returns `Missing` until it is registered
again.

### Bounded signing history

An ordinary vote fixes one digest per height. The producer must also keep
the original signed header, or the reservation if signing is incomplete.
A DA certificate can retire a broadcast while its block is still waiting
for a place in the log. Finite-epoch validators therefore include these
choices in every local checkpoint. Once it syncs, the journal can discard
the covered sections.

The final tips of the journaled L-QC set a lower bound on the heights in
every subsequent closing prefix. A proposal with final support retains at
least safe support in any overlapping V-QC. A unanimous extension retains
at least designation support. Thus moving the signing floor lets the
validator forget choices at or below those heights. A V-QC alone cannot
release them.

`Tuning::carry_horizon` limits new ordinary choices per chain above this
floor. A full chain pauses builds and DA signing until the floor advances.
View votes, payment chains and other producers can still progress. When a
chain fills, the validator probes for a newer L-QC without waiting for the
usual view lag. It asks for the view after the signing floor, bypassing
its own exact exit. A peer with a covering L-QC serves that proof first.
An exact exit from the peer ends this probe. If the chain remains full,
the validator can probe again in the next view. A pending local L-QC
assembly suppresses the probe.

Use a horizon large enough for the incoming transfer and the stored choices on
restart. Reducing the storage limits below those requirements fails recovery.

An opening engine can checkpoint and prune too. Its snapshot records the
opening phase. Recovery can replace its initial tips after selection only
when the snapshot has no data-plane work and its producer and DA heights
still match the original tips. The validator keeps its view decisions.

### Payment history at close

Each step of the backward walk removes the highest outstanding block and
adds its count to its exact parent. By the time a block is visited, every
descendant has already contributed. A qualifying block carries the highest
qualifying descendant along with its count. Two qualifying siblings would
require more than the `n - f` signers available. At the frozen height, only
the entry with the frozen digest contributes a payment suffix.

`Candidate::verify` returns a walk. Supply the header named by `wants()`
and call `finish()` once every path has ended. The walk keeps at most one
outstanding position per report and chain. A long
suffix costs reads proportional to the missing ancestry. The selected log
needs a second pass because applications consume blocks in increasing height
order. Marshal writes the digests to disk while following the chain backwards
and commits the result before exposing the first payment. Delivery follows
old slot order even when a producer leaves or changes slots.

### Ordinary chains and payment references

A continuing producer re-offers retained ordinary headers before building new payloads.
The signed availability envelope names the voting epoch, active slot and original header.
The producer transfers `Sealed::signed_blocks` alongside the application bodies.
Before acknowledging custody the application looks up the original envelope by
block digest and calls `Epochs::verify_carried` to check its signature and lineage.
The active Marshal stores the original body under the current epoch and slot. The voter
can reaffirm only its prior choice at each height and must establish a current path for
each higher choice. Carried blocks enter proposals by current DA certificate so the
hash-only portions of proposals and extensions reconstruct only native headers.

Payment production waits for a current L-QC. Its ID is part of the application context
and the signed header. The first payment parent commits to the adopted cut. The application
must verify the proof and ancestry, possess the full path, and validate transactions
against that executed reference, including when it has executed further. The optional
prospective payment lane is outside this lifecycle.

## Transition system

Each input (`Input`) runs one synchronous transition. A transition either rejects without a durable
event, mutates only discardable service metadata, or applies one ordered sequence of durable changes
through the same function replay uses. It returns typed capabilities and never a heterogeneous
effect list.

No capability writes authoritative state. Derived actor state is generation-scoped and rebuilt from
Core-owned facts, and no completion is interpreted without its Core-owned generation, job, or subject
identity. Producer-chain inputs, such as `Input::ProducerWake`, `Input::BlockBuilt`, and
`Input::BlockCustodied`, stay distinct from leader-chain inputs, such as `Input::TimerFired` and
`Input::ResolutionCompleted`. The two domains meet only inside one transition where the protocol
requires an atomic decision, such as a leader proposal reading DA-certified producer anchors or
finalized leader votes advancing producer tip floors. There is no asynchronous handoff or
intermediate cross-owner state.

### Public lifecycle

Applications construct the root `Config` with a scheme, the epoch's `Protocol`, the operator's
`Tuning`, and an `Automaton`, `Relay`, and `Reporter`, open the engine, then start it on the four
network planes. `Engine::open` validates the configuration before touching storage: it pairs the
scheme's protocol parameters with the genesis, takes the node's role from the scheme's key
material, and derives every resource bound from the tuning, so the scheme, protocol, and role cannot
disagree. It then recovers from the engine's own consensus store and builds every actor without
spawning any; `Engine::start` only spawns them. There is no application bootstrap API.

```rust,ignore
let engine = Engine::open(
    context.child("multimmit"),
    Config {
        scheme,
        genesis,
        tuning,
        automaton,
        relay,
        reporter,
        strategy,
        critical_strategy,
        blocker,
        partition_prefix,
        page_cache,
        mailbox_size,
    },
)
.await?;
let mut running = engine.start(Planes {
    data,
    consensus,
    certificates,
    resolver,
});
running.ready().await?;

let inspection = running.inspector().inspect().await;
running.abort();
running.join().await?;
```

The `log-multimmit` example is the compiling consensus reference. `Inspection` is a diagnostic API,
not an application delivery stream. A deployment may attach marshal directly as its `Reporter`
without changing consensus durability or progress. Marshal reclaims producer bodies only as far
as the engine's `Activity::CertificateRecorded` reports allow, so the engine's activity must reach
marshal for blocks to be reclaimed.

### Marshal service lifecycle

Marshal implements the Section 6 two-pass ordering variant from portable proofs. Consensus reports
each L-QC it verifies (`Activity::Proven`) with the finality the certificate proves on its own and
the history records whose order its placement fixed since the previous report, placement runs as
fetch hints (`Activity::Placed`), and every DA certificate once its record is durable
(`Activity::CertificateRecorded`). Dense delivery and application acknowledgement never enter
consensus storage.

One owner task holds every store and machine and makes each transition synchronously; storage,
reads, peer certificate verification and serving run as jobs on other tasks and return as events.
Three stores hold everything durable:

- Blocks: a custody stream (staged, subscribed and broadcast blocks) and a bulk stream (fetched
  blocks), each its own segmented log with its own durability cuts, over one index keyed by exact
  `BlockRef`. Index rows carry the fixed-width header, so the index and every identity walk are
  rebuilt from rows without reading bodies. A custody cut never waits behind fetched bytes.
- Proofs: L-QCs, history records and cut entries, immutable and content-addressed. Records
  connect to the base (genesis history or the last floor's record) through parent links and get
  local ordinals.
- Meta: one record with the acknowledged cut, the floor, the ordinal base and every chain's block
  retention floor.

The order is derived only from durable proofs: the openings of the connected records from the
acknowledged cut to the target L-QC's leader history, then that L-QC's final sweep. Every opening
and sweep first visits the payment chains' positions in horizontal order (the payment pass), then
the proposal and extension passes of the ordinary chains; a payment chain is settled in every
view, so only an ordinary chain halts a sweep. Marshal derives genesis, codec limits and payment lanes from the engine's validated
`Protocol`. Its versioned metadata commits to genesis, committee size, producer order,
per-chain limits, payment lanes and the traversal version. Reopening with different inputs
fails before dispatch. Metadata version 3 stores ordering commitment version 4,
which also binds the adopted epoch checkpoint. Older test deployments require
a fresh namespace. The target is a durable L-QC whose leader history is the connected record with the highest ordinal, the strongest
sweep above that record winning and the newest view breaking ties. A later or stronger L-QC
abandons the sweep in progress; the openings that follow skip the heights it already emitted. The
order is fed lazily: at most four openings wait ahead of the one being expanded, and records are
read from storage a few ordinals ahead, so a distant target costs bounded work and memory per
turn. An L-QC ends at or after the cut its history opens, so the order opens no record past one
whose L-QCs' ends are not all known yet (their facts are read or derived first); delivery thus
never passes an end before its cut entry can be written. After a restart the order starts at the
acknowledged cut, not at the cut its record opens, so an L-QC there whose sweep does not pass that
cut is closed at it only when every chain stands at the sweep's height or the record's tip. Positions are symbolic (a record, its tips and the emitted heights), and each is
resolved to an exact block by walking parent links down from its authenticated tip, never by
height alone. A position is dispatched only when its proof, the path from its tip down to it, and
its body are durable, and the acknowledgement window has room. Acknowledgements drain in order and
each drained group is written to Meta, one write at a time; a crash may repeat outputs after the
durable acknowledgement and cannot skip any.

An L-QC whose history does not connect starts a record walk: records are fetched backward from its
history, each authenticated by the record after it, until they meet the stored chain. When
consensus stays quiet, marshal asks peers for a proof after its delivered history. Missing bodies
are looked up in the broadcast buffer and then fetched as exact parent-linked ranges. Requests are
deduplicated by key and by range head. Each buffer probe reserves one maximum block. A miss
can extend that reservation into a range using free credit. New bodies transfer their charge
to bulk storage until the append finishes. The order, floor and waiting callers retain demand
across turns. Marshal reasserts requests still unanswered after five seconds.

Custody, subscriptions, block lookups and certificate lookups each have a separate allowance for
distinct targets and duplicate replies. A full allowance returns Busy. An explicit block lookup
can borrow the last fetch credit while delivery is idle. The order and floor can reclaim it while
the caller remains parked. Placement hints leave room for one maximum block. Proof and history
requests use independent keys and need no block credit.

The owner's select is biased toward local inputs, so each iteration also gives peer responses and
peer requests a turn of at most eight each before driving the machines once. A peer request for
data the node holds but cannot read yet (a segment still opening, rows not yet cut) is parked, up to
the serving bound, and retried as storage progresses instead of dropped.

The public `Mailbox` implements best-effort `Reporter<Activity>` on a lane that never blocks
consensus: placement runs and older proofs are dropped under pressure, and records never are (past
their byte bound marshal stops instead). It also supports durable block staging, local get,
network fetch, local subscription (satisfied by custody or the broadcast buffer, never by a peer
fetch), certificate lookup and fetch, floor lookup and installation, pruning, and progress.

A floor is an L-QC, its leader's history record, and the exact last block of every chain once the
order it proves is emitted. Marshal writes a cut entry whenever delivery reaches such an end, so
`floor_at` serves the newest durable one at or below an index. `install_floor` verifies the
certificate, checks that the boundary is where the certificate's own sweep ends and that each
boundary block is the ancestor of its authenticated tip, fences dispatch, rechecks freshness
against the durable acknowledgement, stores the floor's parts, and writes Meta before resuming at
the floor. `prune(below)` moves the base and retention to the newest floor at or below `below` and
the acknowledgement, keeping every block the engine may still verify; Meta is durable before
anything is deleted.

A storage failure stops marshal; no store is used after a failed mutation.

### Startup and recovery

1. Open the checkpoint and journal without starting child actors or registering ingress.
2. Decode the newest complete version-1 checkpoint and replay its contiguous journal suffix.
3. Reject wrong epoch/profile data, noncanonical data, gaps, conflicting duplicates, invalid retained
   artifacts, or any snapshot/event sequence that violates the invariants below. Each journaled view
   advance carries the retention floor it applied, and replay applies that floor, so a restart under
   a smaller view retention replays the writer's decisions and compacts at the next live exit.
4. Derive the sorted, duplicate-free, resource-bounded `(Context, payload_digest)` application
   recovery set from retained producer headers in normalized state. Certified-only roots, leader
   blocks, V-QCs, nullifications, L-QCs, fresh state, and observer state never enter this set.
5. Before constructing the actors, Engine issues normal application-payload `Automaton::verify`
   calls. A `true` result asserts that the payload and producer-chain parent are available; a
   separate application/relay path owns any retrieval needed to make that true. Consensus neither
   fetches them nor routes consensus proofs through `Automaton`. Do not release dependent
   signing/publication authority, arm timers, or register ingress before every required result is
   `true`; `false` or closure is a recovery error.
6. If replay restored at least one checkpoint interval of journal events, Engine first syncs that
   verified state as the replacement checkpoint, then rolls and prunes the covered journal. A
   crash before the checkpoint sync replays the old suffix; a crash after it uses the replacement
   checkpoint. Actors still have not started, so no new generation or authority can race this cut.
   This keeps repeated crashes after a recovery-generation sync but before its acknowledgement
   from extending the durable suffix indefinitely.
7. Construct and start the network actors. Their bounded ingress queues may begin filling, but the
   voter still owns the sole Core instance and has not entered its live event loop.
8. During gated voter startup, advance the process generation through `Input::RecoveryComplete`,
   rebuild discardable scheduling and async-job metadata, issue any recovered proof-resolution
   demand, drive the resulting journal work through its durability acknowledgement, and reissue
   live durable publication obligations.
9. Reconstruct the resolver's volatile prune and retained-proof custody projection, submit the
   initial producer wake, signal readiness, and only then admit queued runtime events to Core through
   the live voter loop.

No signing, producer work, timer, resolver request, or ingress is possible before step 5 succeeds.
After step 7, ingress may be received into bounded actor queues, but it cannot affect protocol state
or authority until steps 8 and 9 complete.

### Observation and admission

1. Observation (`Input::Observe`) assigns an observation identity before asynchronous verification.
2. Structurally duplicate, out-of-window, over-capacity, or context-invalid input is rejected without
   a durable event. An admitted verification request records generation, job, ordered tickets,
   artifact identities, and expected count.
3. `Input::Verified` first validates the complete correlation. A stale generation or retired job is
   a no-op. Any mismatched live identity, count, or order is an invariant error and consumes nothing.
4. Verdicts are applied in original observation order. Invalid artifacts release their reservations;
   valid artifacts enter direct type-specific admission. A missing leader or exact parent V-QC parks its dependent artifact. The resolver
   requests missing view exits, skipped-view nullifications, covering L-QCs and DA certificates
   above placed-chain floors. A proposal crossing skipped views carries its exact parent again
   because a later exit retires the original forwarding obligation.
5. Admission atomically updates every affected DA, view, finality, durability, and retention index.
   No handoff object or component snapshot exists between those updates.

Worker completion order may change latency but cannot change sticky selection, transcript choice,
finality, signing authority, or durable bytes.

### Objective equivocation

Core compares claims after verifying the individual signatures or the aggregate transcript.
A V-QC or L-QC contributes the votes in its transcript, and a V-QC also contributes its novotes.
Core checks for the following conflicts from the same participant:

- two producer headers for the same chain and height, or adjacent producer headers whose parent link
  disagrees;
- two leader blocks for the same view;
- two different vote bodies for the same view, or a vote and novote for the same view;
- two DA shares from the same participant for different headers at one chain and height.

With BLS multisignatures, two colluding participants can register opposite keys even when both
prove possession. Listing them on the same subject contributes zero to the aggregate. Anyone can
add or remove the pair or change its shared subject without changing the signature. Under the
roster assumptions, the aggregate still binds every honest participant to its subject. Conflicting
verified claims therefore identify a faulty participant. Core can quarantine a colluder even if
it never signed the messages in the transcript.
Applications that need to prove which messages a participant signed must retain and verify
individual attestations.

DA ingress normally uses structural checks because quorum recovery authenticates the shares in one
group operation. When a possible DA equivocation appears, the verification worker checks both shares
against their individual public keys before Core treats the pair as proof. A malformed or forged half
therefore cannot frame its claimed signer.

During one Core lifetime, each faulty participant is reported at most once. The voter maps the
participant to the committee identity and asks the network blocker to quarantine that
identity. A relay that carries a signed claim is not substituted for its signer. Malformed,
wrong-context, cryptographically invalid, stale, or mismatched traffic is rejected without
quarantining its transport source.

The evidence index is volatile. View claims follow the live view window. Producer claims follow the
certified-height floor and use bounded first-in, first-out replacement, so a fresh slot remains
comparable even after earlier application-rejected headers consumed the index. Timeouts, omissions,
unresolved dependencies, canceled work, application `verify(false)`, and challenge-dependent junk
claims do not enter it.

### Producer construction

1. A wake (`Input::ProducerWake`) is eligible only when the local role owns a producer chain,
   work/pacing policy allows it, no build is live, and the next height above the prepared tail
   remains within the chain's pipeline window above the certified anchor.
2. The application receives only protocol context and the parent digest. A successful `propose`
   returns a commitment and binds the proposer to verifying that `(context, commitment)`; it does
   not confer durability or signing authority.
3. The build completion (`Input::BlockBuilt`) must match generation, request, context, parent, and
   expected height. Decline or cancellation authorizes no header and is retried only by normal
   level-triggered work/pacing.
4. Success appends the header to a bounded volatile prepared FIFO and requests application
   verification for its custody. Descendant construction may proceed immediately from the prepared
   tail, so body preparation and durability overlap.
5. Local `verify(true)` (`Input::BlockCustodied`) means the payload is permanently valid, locally
   available, and reconstructible after a crash. Completions may arrive out of order, but only the
   contiguous custodied FIFO prefix becomes eligible for signing. `false`, cancellation, or a live
   correlation mismatch cannot authorize a header; an unsigned prepared suffix is discarded on
   restart.
6. Each eligible header stages one durable producer-header signing reservation. The signature may be
   computed in parallel with journal I/O, but neither signature nor header may leave private process
   memory until the covering durable prefix is acknowledged.
7. Signing completion immediately self-admits the header and stages stable block-relay and
   header-publication obligations. Acknowledgement of the signed event releases the full report
   and the publication. Relay acceptance may order the first attempts, but volatile
   transport feedback never retires either obligation. Only a later durable semantic successor,
   such as a covering DA certificate, retires an obligation.

### Application verification and DA voting

1. Core assigns the observation identity before batched signature verification. After a valid
   verdict, it admits the producer header, records ancestry and forks, then routes a
   `ValidatorCommand::Observe` (`Capability::Validator`) to the chain plane of that producer chain.
   The command carries the observation identity and order and whether local custody is already
   established.
2. The plane stores the authenticated header and schedules `Automaton::verify` in lower-height-first
   order, keyed by generation and `ValidationId`. Requests and completions may overlap once the
   parent path is present. `verify(true)` means the parent and candidate are durably reconstructible
   and the candidate is permanently valid. Temporary absence keeps the request pending; `false` is
   permanent invalidity. A closed channel concludes the request without a verdict. In either
   case the plane keeps the header ineligible until settlement and coalesces repeated copies
   of the same request, even if the producer signs the header again.
3. Using Core's certified anchor and read-copy of durable DA choices, the plane derives the next
   contiguous eligible run and offers it to Core as a `DaVotesOffer` tagged with the plane's
   generation. Core applies the offer at once rather than queueing it in a lane. The plane cannot
   reserve a vote, change the anchor, or make a validation result durable. The voter never blocks
   on a plane. Its mailbox marks a block at or below the latest anchor it sent as settled, since the
   plane would settle it on arrival. Commands beyond the plane's queue capacity wait in an overflow
   that drops settled blocks and keeps at most four control commands (the latest reconfiguration
   and choices, and the highest anchor on each side of the choices) and the blocks above the queued
   anchors. A stalled plane therefore holds at most its chain's unsettled routed blocks plus those
   four commands, however often settled blocks are replayed, and delays only that chain's DA votes.
4. Core correlates the offer to the current generation and chain, rechecks it against authoritative
   ancestry, custody, anchor, and DA choices, and ignores stale work. A verified header remains
   non-authoritative until this check succeeds.
5. In increasing height order, Core reserves at most one DA vote per `(chain, height)`, and never
   across a gap, an unavailable predecessor, or beyond the chain's pipeline window above the
   certified anchor.
6. Core stages the choice before private DA signing. The share is exposed only after its covering
   prefix is acknowledged and is sent only to the producer that owns the chain.
7. The chain's DA recovery task pools the first share per participant and header. At a DA quorum
   of distinct shares it assembles the certificate on the shared strategy; a failed group check
   excludes the attributed signers and waits for a fresh quorum. The certificate returns to Core as
   `CryptoCompletion::DaCertificate`.
8. Core admits the certificate durably (`Change::DaCertificateAdvanced`), advances the certified
   anchor monotonically, retires covered block and share publications and obsolete validation work,
   sends the new anchor and choices to the chain plane, and then re-evaluates the next contiguous
   suffix. On the chain it produces, it reports and publishes the certificate only once that record is durable:
   peers retire their share publications when they hold the certificate, so a producer that crashed
   after publishing it but before its own record was durable could never collect the shares to
   rebuild it.
9. On a payment chain the recovery task keeps the pool of a header it certified once the anchor
   passes it, for the chain's pipeline window of certified heights, and keeps admitting the late
   shares Core still forwards. At `n - f` distinct shares it assembles a receipt, a DA certificate
   counting those signers, and the voter reports it as `Activity::Receipt` once the certificate advance and any local
   shares are durable. Receipts are volatile
   and best effort: a restart drops the pools, a share lost after its signer recorded the
   certificate is not re-sent, and a validator that records a block's certificate before voting for
   it no longer votes for it.

These rules implement the specification's one-vote-per-height, contiguous-path, and depth-`d` DA
conditions without moving signing authority into the chain plane.

### Certificate forwarding

A certified-only chain's (`d = 0`) proposals place it only through a DA certificate the leader
holds, and with `e = 0` no vote extension places anything above it either, so a producer that
withholds its certificate from leaders would stall the chain. A correct producer broadcasts each
certificate it assembles; forwarding covers a leader that missed it. Once any correct validator
holds a certificate, forwarding delivers it to leaders until a proposal places it. A payment
chain's producer that forms a receipt but withholds the certificate leaves its block unplaced until
the certificate reaches a correct validator: a receipt verifies as a certificate, so its holder can
deliver it. In a finite epoch the selected closing quorum also covers every receipt.

1. On each view advance, Core reads each certified-only chain's tip in the anchor the new view's
   proposals build on, and its highest held certificate above that tip.
2. If a certificate held at the previous view entry is still above the tip, and this validator is
   one of the view's forwarders, Core issues `Capability::Forward`, sending the highest held
   certificate once to the next view's leader. The current leader proposes as it enters the view,
   so the next leader is the first that can use it.
3. A view's candidate forwarders are `f + 1` consecutive participants, so the next leader receives
   at most `f + 1` copies of each certificate per view. Only candidates holding the certificate
   send it, none sends to itself, and a producer never forwards its own chain's (below), so a view
   delivers a correct copy only when a candidate is such a correct holder. When every correct
   validator holds it, as with a correct producer, at least one candidate is correct, and a
   correct copy arrives unless every correct candidate is the producer or the next leader. The
   window advances by `f + 1` each view, so every validator is a candidate within
   `ceil(n / (f + 1))` consecutive views of one pass over the `n`-entry leader schedule, and
   shifts by another `f + 1` each pass, so a certificate one correct forwarder holds reaches every
   scheduled leader within `ceil(n / (f + 1))` passes, at most `n * ceil(n / (f + 1))` views,
   whatever the schedule.
4. Forwarding repeats until a proposal places the certificate. It is often redundant: a leader that
   received the certificate just after proposing still leaves it unplaced for one more view.

A node never forwards a certificate of the chain it produces: that certificate leaves only through
the producer's durable publication, which retries until a later certificate supersedes it. A node
therefore forwards only certificates it received.
Those are already public and authorize nothing, so forwarding is volatile: it needs no durable
record, and a lost send is repeated at a later view entry.

### Proposal

1. The current scheduled leader proposes at most once. It selects a V-QC from the greatest view it
   holds. Within one view it prefers the certificate with the larger complete message transcript,
   then applies canonical byte/identity tie-breaking.
2. For each chain, the local `ProposalPolicy` chooses the anchor and payload suffix (voters and
   validity rules are identical for all policies):
   - `ProposalPolicy::Endorsed` (default): anchor at the highest held DA certificate above the
     selected V-QC tip (or at that tip's explicit `(digest, height)` if none is newer) and append
     the contiguous local DA-voted path above the anchor, up to the chain's pipeline depth `d`.
   - `ProposalPolicy::TipAnchored` (opt-in): anchor at the parent V-QC tip instead of the held DA
     certificate whenever the leader's contiguous local DA-voted path from that tip reaches the
     same block that `Endorsed` would reach within the chain's pipeline depth `d`, falling back
     to the certificate otherwise; the proposed tip, voters, and validity rules are unchanged.

   `TipAnchored` targets suites whose DA certificates list signatures (such as FN-DSA), where
   inlined certificates otherwise dominate leader-block and V-QC size and slow every view. Safety
   (well-formed per footnote 28 of the specification; a Byzantine leader could already send it),
   data availability (`3f + 1` votes endorsing a position guarantee `2f + 1` correct holders),
   leader-independent block inclusion, certified-only and payment chains (`d = 0` allows no
   payloads, so they always carry the certificate), and fallback proposal size are all unchanged.
   The tradeoff is that blocks between the parent tip and the certified height are no longer
   settled by a certificate and finalize only if at least `3f + 1` pool votes DA-voted the path
   from the tip, tolerating at most `n - 4f - 1` missing voters in an `n - f` pool (`f` when
   `n = 5f + 1`), faulty voters included. A lagging, restarted, pruned (DA choices are retained
   in memory for one pipeline window below the certified floor), or certificate-before-block
   voter reports a short position. The placement sweep halts at the first ordinary chain short
   of its proposed tip. Later slots wait for a later view (extending an exposure a withholding producer
   already had above the certificate to blocks below it). This exposes a gap from the
   implementation's DA-vote rule, which holds under every policy: a validator DA-votes only a
   contiguous path above its newest durable certificate, whereas the specification's rule (iii)
   measures from the greatest certified height below the block, so under `Endorsed` receiving a
   certificate before its blocks never matters (positions start at the certificate) while under
   `TipAnchored` such a voter never endorses those heights until the tip passes them. Monitor
   `vote_short_chains`, `placement_sweep_halts` (split by proposal and extension pass), and
   `proposal_certified_anchors` when enabling `TipAnchored`.
3. The leader block includes the next tip commitment `H(previous_commitment, Tips(selected_vqc))`.
4. The leader block, selected parent V-QC, and whether that parent still needs transmission are one
   durable signing/publication choice. The parent is included with the proposal exactly when the
   receiver cannot rely on an earlier transmission of that same V-QC; selecting an updated V-QC
   requires transmitting it. After a skipped view retires that broadcast, the proposal carries
   the exact parent again.
5. A proposal becomes externally visible only after the journal acknowledges its signed event.
6. With `Tuning::min_view_duration` set, a leader begins its proposal only after its pace timer
   for the view fires (`Input::PaceFired`). The timer is armed at view entry and is volatile:
   recovery re-arms it for the view it re-enters. It is local policy that voters neither enforce nor
   observe, so it cannot change validity, and it should stay unset unless nothing else bounds the
   view rate, as in a single-node network.

Leaders follow the deterministic `LeaderSchedule`. Randomized election is not supported: an
unpredictable election needs a unique per-view value, and the ordinary exit path produces none. A
V-QC is an aggregate of ordinary signatures, which is not unique and can be ground by its assembler;
only a nullification carries a threshold signature, and it covers just the views that time out.
Randomized election therefore needs a new machine-visible seed, not a different elector.

### Direct vote

1. A first-route proposal is eligible only when exactly one leader block from the scheduled leader is
   observed, the referenced earlier V-QC is authenticated, every skipped view has a nullification,
   chain anchors are valid relative to `Tips(V-QC)`, proposal paths are structurally well formed and
   within each chain's `d`, and the tip commitment is correct.
   Core waits for pending proposals in the same or an earlier observation cohort.
   A pending proposal in a later cohort cannot delay the vote.
   A receiver must not reject that valid parent merely because it already holds a V-QC from a
   higher earlier view. Greatest-held selection is leader policy, not an additional validity rule.
2. If the local stance is neither voted nor nullified, Core freezes positions and extensions from
   the local contiguous DA-vote history. Positions are the greatest consecutive proposed prefix;
   each extension is the longest consecutive path of at most the chain's `e` DA-voted blocks from
   that position.
3. Core stages the vote subject and local stance before signing. The signature stays private until its signed event is durable.
4. A current-view V-QC may authorize the specification's second voting route without repeating
   first-route validity checks. Its designation quorum proves that correct voters validated the
   proposal.

### Timeout and post-vote nullification

1. On the current timeout, a validator with no vote and no prior nullification atomically reserves a
   novote plus nullify share. Both subjects and the stance change share one durable event and are
   released only by its acknowledged prefix.
2. A validator that voted never emits a novote. It may reserve only a nullify share after observing
   messages from at least `2f + 1` distinct participants, each a nullify/novote or a vote for another
   leader block. The complete non-support witness is frozen before the reservation.
3. Nullify shares recover a nullification from exactly `2f + 1` distinct participants. Completion is
   correlated to its canonical transcript and admission is durable before publication.

### V-QC and view exit

1. A V-QC candidate accounts for between `n - f` and `n` distinct view messages, at least `2f + 1`
   of them votes for one designated proposal. Every committee member appears at most once across the
   disjoint designated-vote, other-proposal-vote, and novote categories. Votes for other proposals
   and novotes remain fully attributed; no constituent vote may be abridged.
2. Sticky transcript selection follows observation order, not verification or aggregation completion.
   The first eligible local aggregation freezes exactly `n - f` messages so view exit is not delayed.
   If more sticky messages become eligible, later jobs freeze strict supersets through at most `n`;
   every job receives one immutable transcript and correlation identity.
3. Only the first newly observed or assembled V-QC for a view is independently forwarded. A stronger
   same-view certificate remains durable candidate parent state. Under the optimized anchor choice
   from Section 6 of the specification, a later proposal may select it but must disseminate that
   certificate because the receiver cannot rely on the earlier, different V-QC. A certificate
   still being forwarded need not be sent twice.
4. A valid V-QC or nullification for the current view supplies one authenticated exit. If a V-QC
   arrives while the local validator has neither voted nor nullified, the second-route vote is reserved
   before the view advances.
5. The view advance (`Change::ViewAdvanced`) increments exactly one view, resets only current-view
   volatile stance/timer state, retains the selected exit proof and required parent evidence, arms
   the next timer, and schedules the next leader if local. Future proofs are consumed one view at a
   time.
6. An admitted covering L-QC may raise the authenticated signing/view floor and derive the equivalent
   V-QC anchor without fetching its parent history. If no V-QC for that current or future view has
   yet fulfilled the first-new forwarding duty, the derived V-QC does so before the floor advances.
   A different V-QC that already fulfilled the duty is not forwarded again; the derived anchor is
   instead attached if a later proposal selects it. The specification treats a certificate derivable
   from received constituents as present in local state, and reusing the L-QC aggregate keeps the
   original observation order without another cryptographic job. This is state synchronization for
   agreement, not dense producer ordering. The re-anchored engine then resumes ordinary proposal, production,
   and finality transitions in the same epoch.
7. Catch-up liveness uses the specification's total fault bound. Crashed or unavailable participants
   count toward `f`; with at most `f` faults, the remaining correct quorum can produce the covering
   L-QC. Above `f`, exits still retire at the bounded retention floor and no additional witness or
   recovery branch attempts to restore progress outside the protocol model.

### Leader finality

1. For each retained leader block, retain the first valid vote per participant. Pools are sticky by
   observation order and may continue growing after `n - f`.
2. At `n - f`, finalise the leader immediately from the pool; portable L-QC aggregation is independent
   and not a prerequisite.
3. The specification's set `S` is unbounded, but this implementation retires an unfinished pool with
   its bounded view window. It therefore does not preserve every local-finality opportunity created
   by arbitrarily late pre-GST votes. Keeping all such pools would be unbounded, while blocking view
   progress at capacity would let one Byzantine signer stall the epoch. Under the `<= f` model,
   post-GST convergence reaches a correct-leader view and a covering L-QC through the ordinary path.
4. Per chain, the finalized proposal position is the `(3f + 1)`-th greatest position. Extension carry
   applies only when that position equals the proposed tip and at least `n - f` pool votes count for
   the extension. At full proposal position, Core replaces the specification's aggregate `beta`
   settledness count with `max_child_support + (n - |pool|) <= f`, where `max_child_support` is the
   largest retained-voter count for any immediate child of the current finalized tip, or zero if no
   child is observed. This is more permissive when beyond-tip votes split across incompatible
   branches, because no single carry candidate can combine their support. Every future carry beyond
   the finalized tip must pass through one immediate child. Unseen voters and Byzantine replacements
   can add at most `(n - |pool|) + f` support to that child, leaving it below the `2f + 1` carry
   threshold. The safe-extension argument separately excludes candidates incompatible with the
   finalized tip.
5. Finalized leader and chain-tip floors are monotone. Re-running finality as the pool grows may extend
   the same prefix but may never retract or choose an incompatible tip.
6. L-QC aggregation and admission freeze the vote transcript. A late valid covering L-QC may advance
   floors but may not change prior sticky choices.
7. Every verified L-QC is reported as idempotent, best-effort activity with the finality it proves
   and the history records placed since the last report. Reporter feedback never gates consensus.
   Marshal stores records as they arrive and walks an unavailable record back from peers by the
   commitment the L-QC authenticates.
8. Consensus does not materialize, store, or acknowledge the specification's dense `Emit` stream.
   Marshal owns recursive history storage and all later ordering and delivery state.

`Tips(V-QC)` uses every designated vote carried by that V-QC and applies the specification's drop-`f`
position rule followed by a branch-aware `2f + 1` extension carry. A larger accepted V-QC is never
truncated to `n - f` before extraction. Finalized tips remain the drop-`3f` rule plus
unanimity/pool threshold only above a fully supported proposed tip. Tip commitments remain
consensus-critical and make historical tip sequences verifiable without replaying historical V-QCs.

The complete mapping from the specification's lemmas, theorems, corollaries, and optimizations to
implementation properties is in
[Specification crosswalk](https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md#specification-crosswalk),
and [Deviations from the specification](https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md#deviations-from-the-specification)
lists the departures. Consensus owns leader-chain compatibility, safe and finalized tips, and
authenticated history commitments. Marshal owns history materialization, the selected deterministic
sweep, dense output, and durable delivery.

### Persistence and publication

1. A semantic transition applies ordered durable changes locally and stages one contiguous cursor
   range. Replay applies those same events and no actor-side projection.
2. The journal owner appends ranges in order. It may coalesce adjacent appended ranges into one
   `start_sync`, but an acknowledgement always names the greatest contiguous durable cursor.
3. A forwarded proof without a pending local signature dependency travels with the persistence
   directive. The voter appends, installs resolver custody and sends. A dependent publication
   and its resolver copy wait for the covering signature acknowledgement. Private self-admission
   can proceed immediately. Full local artifact reports, portable proofs and payment receipts
   wait for the local signatures they may carry. Digest-only telemetry is immediate.
   A DA certificate waits for acknowledgement of its own record before publication.
4. Core accepts only an acknowledgement covering its next expected staged prefix. Old duplicates are
   no-ops; a gap, wrong generation, wrong range, or mismatched live completion is an invariant error.
5. The acknowledgement (`Input::Persisted`) returns deferred reports, publication installations,
   proof retentions, and publication retirements newly authorized by that prefix. The actor never
   scans durable events to infer them.
6. Egress owns retry timing and transport feedback. It retries immutable bytes under a stable
   effect identity. Only a durable typed semantic successor retires the obligation. The only
   outbox results Core consumes are signed artifacts.
7. Exit-proof obligations from different views may coexist in any completion order and may outlive
   compacted forwarding history until a higher exit replaces them. They remain bounded by the
   durable outbox and have no second per-view family ceiling.
8. Producer-header and DA-vote signing rows are an integrity mirror of durable signing effects. The
   durable outbox is their sole capacity owner; the mirror uses that same ceiling and adds no hidden
   `chains * (d + 1)` admission rule.
9. Mutable append, sync, checkpoint, or prune failure is fatal to the engine and storage instance.

Before a transition that can stage durable work begins, Core reserves command and completion capacity
for every journal range that transition can produce. An urgent transition may close the current batch
and create a successor batch, but it cannot partially mutate state and then discover that only one of
those commands fits. A full journal lane delays admission; it is never converted into a fatal protocol
invariant after the transition has started.

Private CPU/application work may overlap an append or sync only when it cannot expose new local
authority. This is the only permitted persist/work overlap.

### Snapshot and journal lifecycle

1. When checkpoint work is due, Core closes admission of new durability-producing transitions after
   the current staged prefix. Already bounded ingress and private async work may continue, but results
   that would stage authority wait in their reserved completion slots. This fence guarantees a cut
   under continuous load rather than waiting for accidental global quiescence.
2. Only Core may mint a checkpoint `Snapshot`, and only at its acknowledged cursor after that
   staged prefix drains. The cut owns the complete durable semantic state at that cursor.
3. The journal owner treats a cut opaquely. The voter queues its roll before any post-cut append;
   a shared task awaits the roll acknowledgement before storing the checkpoint. Runtime service
   continues during that wait. The journal processes the roll first, so post-cut authority can
   append to a retained new section while the replacement checkpoint writes and syncs. Once the
   checkpoint is durable, Core briefly fences new durability-producing transitions until that
   post-cut suffix is idle, admits pruning of the covered sections, and immediately reopens
   authority while pruning runs behind the serialized journal owner.
4. Every journal record above the cut is retained, including data already synced by storage but not
   yet consumed by Core before the cut was minted.
5. A crash before checkpoint durability recovers the previous checkpoint plus journal. A crash after
   checkpoint durability recovers the new checkpoint plus records above it. Pruning cannot remove the
   only durable copy of an event.
6. Checkpoint and journal readers enforce the configured encoded-byte ceiling before allocating or
   decoding. A checksum-valid but malformed, noncanonical, or oversized payload is a recoverable open
   error, never an unbounded allocation or panic.
7. Snapshot and journal schema version 1 records the opening phase and the ordinary
   carry ledger in the snapshot. Readers reject version 0. A validator with an active
   key must preserve its private history across upgrades.

Core copies the profile-bounded durable state when it mints the immutable cut. Snapshot encoding and
physical checkpoint storage then run on a shared runtime worker. Core itself never moves across the
async boundary, so a checkpoint cannot create a second semantic owner or admit a completion against
a temporarily absent state machine.

## Async boundaries and correlations

Only these operations cross an async boundary:

| Capability | Required identity | Core-owned decision |
|---|---|---|
| batch verification | generation, cohort, ordered tickets, artifact IDs/count | observation order and admission |
| application propose | generation, build request, producer parent/context, payload digest | volatile prepared header identity |
| application verify | generation, chain plane and validation or build request, header, payload digest | local custody or a plane's eligible-run input; Core alone reserves authority |
| sign/recover/aggregate | generation, job, subject/transcript | subject and canonical transcript |
| journal sync | ordered cursor range and durable prefix | releases and retirements |
| checkpoint/prune | immutable `Snapshot` | durable state and cut cursor |
| resolver | generation, requested view or chain and height, proof kind | dependency demand, proof and DA-certificate admission |
| timers | generation, view/production position | timeout/pacing transition |
| publication | stable effect identity and durable obligation | bytes, audience, and semantic retirement |

Cancellation only releases the matching volatile reservation. A stale completion cannot release a
current permit or mutate protocol state. Live mismatches are fatal invariant violations rather than
retries. Correct completions may arrive in any order. The live slot decides whether a late result
remains useful; an async worker never owns view order, producer-chain order, or a separate semantic
capacity limit.

Bulk signature verification, aggregation, recovery, and recovered-artifact verification run through
the configured `commonware_parallel::Strategy`. The voter does not perform those computations on its
serial event-loop thread. Publication retry work is selected from an indexed deadline set in a fixed
per-turn quantum; equal saturated deadlines rotate rather than favoring low effect identities, and
immutable encoded transmission batches are shared across attempts. Scalar progress needed for
control and tracing is updated with transitions, while the allocating per-chain metrics projection
is refreshed on the heartbeat.

## Invariants

These are obligations across live transitions, replay, restore, acknowledgement, and retention.
World checks staged and replayed state and independently reconstructs the parent links of each
journaled DA vote reservation. The property map lists additional scenario and reference tests.

- **C-INV-01:** Observation and event cursors are monotone; every pending completion references one
  live reservation of the same generation.
- **C-INV-02:** At most one local signing subject exists for each DA `(chain,height)`, view
  vote/novote/nullify slot, leader proposal slot, and aggregate job.
- **C-INV-03:** `acknowledged <= staged <= next`; staged ranges are contiguous; no authority exposure
  floor exceeds acknowledged authority. Every staged range has pre-reserved journal command and
  completion capacity.
- **C-INV-04:** Every publication obligation has one stable effect identity and one durable owner;
  there are no ownerless outbox rows or transport-owned retirements.
- **C-INV-05:** Certified and finalized tips, current view, signing floor, and leader finality floor
  never rewind.
- **C-INV-06:** Every DA-authorized suffix is contiguous from a certified anchor, has length at most
  its chain's pipeline window, and has custody plus prior DA choices for every predecessor.
  Speculative verified headers do not count.
- **C-INV-07:** Proposal positions and extensions are derived only from contiguous local DA-vote
  history; each chain's proposal paths are at most its `d` and its vote extensions at most its `e`.
- **C-INV-08:** Every retained semantic object is reachable from a live view, floor, dependency, job,
  signing reservation, publication obligation, or recovery proof. Retirement removes nothing
  reachable.
- **C-INV-09:** Every queue, map, byte total, job class, finality pool, resolver waiter set, and work
  quantum stays within its validated bound. A derived mirror is bounded by its authoritative owner,
  never by a smaller estimate that legal completion reordering can exceed.
- **C-INV-10:** Consensus snapshots and public diagnostics contain digests, headers, certificates,
  leader facts, and tip commitments only, never application bodies, body-store state, dense-order
  cursors, delivery cursors, or application acknowledgements.
- **C-INV-11:** Activity reporting owns no protocol state: feedback, closure, or loss cannot delay a
  transition, retain an artifact, or add a durability event. No application body or recursive
  history backlog is copied into consensus durability.
- **C-INV-12:** Blocking caused by protocol equivocation names only a signer supported by two
  authenticated conflicting claims. Relay identity, timing, omission, application validity, and
  unresolved work cannot supply or replace either half of the proof.

Marshal keeps a separate invariant set:

- **M-INV-01:** Every stored part matches its key: an L-QC its certificate identifier, a record its
  commitment, a block its exact `BlockRef`. A body commitment is never a block identity.
- **M-INV-02:** A position is dispatched only when its proof (the records from the acknowledged cut
  and the target L-QC), the parent-linked path from its tip down to it, and its body are durable.
  Placement and direct finality results never authorize dispatch.
- **M-INV-03:** Output indices are canonical: an output's index is the sum of the emitted heights
  after it, the same on every node and from any floor.
- **M-INV-04:** Meta's acknowledged cut advances only over a contiguous prefix of acknowledged
  outputs. Meta naming a new base or retention is durable before anything it makes obsolete is
  deleted.
- **M-INV-05:** A floor install changes no state until the certificate, the boundary's placement,
  and every boundary block's identity verify, and rechecks freshness against the durable
  acknowledgement after fencing dispatch.
- **M-INV-06:** Peer responses are decoded under protocol bounds and authenticated against their
  keys before anything is stored; peer L-QCs are verified before use.
- **M-INV-07:** Every queue, window, cache and in-flight budget has a configured finite bound.

## Reading resource metrics

Capacity gauges use the limits the owner enforces. A peer's share of an ingress lane, the
reserved view-proof verification slot, the timeout choices and room for one complete Marshal
response protect progress. Extra verification workers, buffering beyond those minima and
speculative placement fetches provide throughput headroom.

Owners sample current usage and peaks at service boundaries. Ingress also records the largest
lane and peer occupancy before draining a cohort. The core tracks byte peaks at admission,
including verification results retained across yields. Local completion byte charges describe
residency. Their item limit and the jobs issued by the machine bound admission. The resolver
reports subscriber, codec, local-work and verdict depths separately from its mailbox size.
Uncached peer responses have a separate encoding allowance equal to the resolver mailbox
size. A full allowance leaves cached responses and local proof resolution available.

A `_saturated_total` counter counts observed transitions to a full budget. Check rejection,
drop and busy counters as well: an atomic group or a large block can exceed the remaining
space before the last byte is used. Marshal's key and duplicate-reply gauges sum independent
allowances across request classes. A single class can return Busy while another has room.
A parked local read remains local across pruning. Exact certificate fetches share the
mailbox's target bound, and verification holds a separate slot through completion even
when the last caller leaves. Missing certificates cannot occupy verification slots.

## Steady-state resource proof

With `n`, `f`, `d`, `e`, and `W` as defined in [Terminology](#terminology), the validated profile
derives every remaining ceiling before startup.

- Exactly `W + 1` current/past views are retained, plus the configured bounded future-view distance.
  Advancing a view runs one reference-safe retirement pass even if leader finality is stalled.
- Each producer has at most its chain's pipeline window of authority-bearing uncertified headers
  above its certified anchor, and each vote has at most the chain's `e` extension headers per
  chain. Speculative validation is separately permit bounded.
- Remote producer blocks and DA votes are admitted only within twice their own chain's pipeline
  window `w` of heights of the chain's certified frontier, the higher of the durable certified tip
  and the newest held DA certificate. A chain position keeps at most two verified blocks, and the
  derived remote cache partition holds every chain's full window of them. Its per-participant
  budget covers `w <= W + 13`. Each chain adds four slots per unit of window beyond that limit.
  Only a chain's producer keeps its DA votes, one per signer above the durable tip for a header
  it holds a verified block for. Rejected traffic is republished until certified.
- A payment chain's recovery task keeps at most two pipeline windows of headers' pools, one above
  the anchor and one of certified headers awaiting receipts, each at most one share per signer.
  Receipt assemblies share the task's recovery slots, after certificate assemblies.
- Artifact, future-artifact, dependency-waiter, finality-pool, forwarded-certificate, and publication
  outbox counts use `ResourceLimits`; profile construction rejects a bound too small for its retained
  live set.
- Accountability claims retire with the live view and certified-height windows. Producer claims use
  first-in, first-out replacement at the artifact ceiling, and the already-quarantined set cannot
  exceed the committee size.
- Exit-proof obligations share `max_outbox_effects`; compacted forwarding history is not their
  capacity owner. Every producer-header or DA-vote signing row owns one durable signing effect, so
  the signing mirror also shares `max_outbox_effects`. Neither path introduces a second, tighter
  capacity edge.
- Own-message publications stay outstanding until their view retires or is exited through a
  nullification, so their family bound counts the larger of `W + 1` and the views the durable
  state still holds. Under the fault bound a view with a nullification never forms an L-QC, and
  the nullification, forwarded and served by the resolver, supersedes every share for the view. After a restart under a smaller
  view retention, the writer's larger window fits until the next exit compacts it.
- Data-availability publications (a block, a DA vote and a certificate per pipeline slot) are
  bounded per chain, three per slot of its pipeline window. A chain whose certificates are late
  holds back signing for that chain only: a DA-vote batch takes each chain's run up to the
  duties its family still admits.
- A node asks the resolver for a DA certificate of a chain whose placement implies one (`d = 0`
  and `e = 0`) when the current proposal anchor places the chain above every certificate it holds,
  and the chain stays behind for a full view. Correct voters verified the anchoring certificate,
  and every node keeps its newest durable certificate per chain, so a correct peer can answer.
  At most one request per chain is outstanding; a fetched certificate is admitted and verified
  like any observed one. Certificates of a certified-only chain (`d = 0`, any `e`) carried by an
  observed or recovered V-QC's or L-QC's leader block are admitted the same way, so a node that
  missed the leader block still installs them.
- Verification, application, signing, recovery, and aggregation jobs each consume a class-specific
  permit plus reserved completion capacity before becoming mandatory. Each chain has
  `min(w, max_verification_batch)` application validation slots. A cancelled validation holds
  its slot until the chain plane removes the future from its pool.
- Ingress and voter lanes have fixed item and byte ceilings. Each ingress lane derives an item and
  byte share for each of `f + 1` fault domains, so at most `f` replaying peers cannot consume the
  correct peer's admission share; active peer queues, network planes, and data chains rotate
  service. Each outstanding decode reserves a maximum-sized frame. Per-plane capacity is the
  smaller of the cohort and lane item limits and the full frames fitting in the lane byte
  budget (at least one). Consensus and certificate decodes together use at most the recommended
  critical worker count minus one. Saturation stops reads while control and completions retain
  service. Fixed work quanta force a runtime reschedule.
  Ingress drops a data-availability vote whose claimed signer is not the sending peer: honest votes
  are sent only by their signer, so this keeps a forged share out of the producer's recovery pool
  and the machine's per-signer vote slot.
- Public inspection and proof-serving queries use bounded admission or backpressure. They cannot enter
  a reliable mailbox's unbounded overflow, and a caller that does not drain replies retains no state
  inside the engine.
- The resolver serves each chain's newest durable DA certificate, retained once its advance is
  acknowledged and seeded from durable state at start; queued certificate retentions collapse to
  the highest per chain.
- Resolver job controls stay in FIFO order. Adjacent `Retain` and `Prune` updates collapse to their
  final custody projection without crossing any other control, so a slow resolver does not retain
  every historical copy of a monotone retention frontier. Core emits live prune frontiers directly
  and supplies one `(retired_view, proofs)` projection when the resolver starts; the voter does not
  infer resolver ownership from metrics.
- Resolver custody shares each retained proof and caches its canonical response bytes after the
  first serve. Proof decoding, uncached encoding, and local completion materialization run through
  the configured execution strategy in one pool bounded by that strategy's manual parallelism.
  Saturating the pool pauses only resolver-handler intake; custody controls, best-effort queries,
  worker completions, and the P2P engine lifecycle remain serviceable.
- Journal command count and unsynced bytes are bounded. Fsync coalescing covers the oldest contiguous
  prefix; urgent signing work behind a sync becomes the next prefix rather than creating an unbounded
  waiter chain. A machine work pass emits at most one cursor-contiguous journal range and runs only
  when the voter has one command slot, so capacity exhaustion cannot strand a partially handed-off
  prefix.
- Checkpoint cadence bounds replay work and whole-section pruning bounds durable journal growth.
  The bounded cut and pre-prune fences are serviced ahead of new durability-producing transitions,
  so a continuously busy engine cannot starve compaction; checkpoint sync and pruning themselves run
  behind live post-cut authority.
- Stable publication retries retain one bounded durable row per live obligation, not one row per
  attempt. An indexed deadline and rotating tie cursor select a fixed attempt quantum without a full
  outbox scan or starvation at a saturated clock. Recovery re-reports the bounded retained-ready
  artifact set as best-effort activity before protocol service resumes. Reporter activity retains no
  state and cannot backpressure consensus.
- Dependency availability is retired by provider and consumer reachability for every artifact kind,
  including leader dependencies. Parent retirement preserves dependencies of retained leaders;
  marshal walks an unavailable record back from peers by its authenticated commitment.
- Recovery enforces encoded checkpoint and journal byte ceilings before allocation or decode; invalid
  durable input fails startup without constructing actors.
- Marshal bounds its order window, hot bodies, fetch reservations, served requests, and feed lane;
  `Limits::within_memory` sizes the byte budgets from one memory bound, after the fixed parts
  (delivered blocks awaiting acknowledgement, responses being served, journal buffers); a budget
  raised to its one-block floor takes the difference from the others, and the hot cache pins (and
  delivery reads ahead) no more bodies than maximum-size blocks fit its budget; its indexes grow with retained blocks and records, which application pruning bounds.

Therefore consensus memory and marshal's working set plateau across arbitrarily
many views and finalized blocks, provided configured external network/application/storage capabilities
continue making the progress required by the protocol. A stalled async dependency consumes its
pre-reserved bounded actor slot; it cannot create new active work.

The progress claim assumes at most `f` faulty participants in total, counting crashed and unavailable
participants. Beyond that bound the engine preserves its resource ceilings and fail-closed safety
checks, but it does not retain extra history or add recovery states solely to regain liveness.

Because application-validity/custody is an implementation fence in addition to the specification's DA
predicate, liveness also assumes that every block from a correct producer eventually becomes durably
available and returns `verify(true)` at every correct validator. Pending or permanently false results
from a correct producer are outside the protocol-derived liveness claim.

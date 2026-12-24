# Multimmit state machine

The synchronous core decides what a validator can sign, publish, and finalize. The voter
feeds results into `CoreState` and executes the commands that `Machine` returns. For a vote,
the core waits for the journal to acknowledge the signature before allowing publication.

```text
  core                voter             signing worker      journal
    |-- sign vote ----->|-- request --------->|                |
    |<-- completion ----|<-- signature -------|                |
    |-- append batch -->|-- batch containing signed vote ----->|
    |<-- persisted -----|<-- acknowledgement after sync -------|
    |-- publish vote -->|                                      |
```

Start with [the engine lifecycle](#public-lifecycle) to run a node,
[producer construction](#producer-construction) to follow a block, or
[persistence and publication](#persistence-and-publication) to follow a signature across a crash.
The [properties guide] maps the [Multimmit specification](https://arxiv.org/abs/2607.21021v7)
to the implementation and tests.

[properties guide]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md

## Terminology

### Committee and network

A committee of `n` validators tolerates `f = floor((n - 1) / 5)` faults, so `n >= 5f + 1`.
After global stabilization time (GST), messages between correct participants arrive within
`delta`. Validators know an upper bound `Delta >= delta`. Set the view timeout to cover
`2 * Delta` plus local admission, scheduling, and verification time.

The specification delivers messages sent before GST by GST plus `delta`. Here, those messages
can be lost. The consensus resolver retrieves view exits, nullifications for skipped views, and
DA certificates. A proposer attaches the exact parent V-QC to every proposal built on a V-QC. Marshal retrieves
blocks, history records, and L-QCs.

### Blocks and votes

- A **producer chain** is one participant's sequence of transaction blocks. Each signed header
  commits to an application payload and names its parent.
- A **leader block** proposes one anchored path per producer chain in a view. It commits to the
  tip history inherited from its parent.
- A **data availability (DA) vote** attests that a validator checked a block and holds it in
  [custody](#application-verification-and-da-voting). The producer collects `n - 2f` votes for a
  DA certificate. The highest certified block on a chain is its **certified anchor**.
- A **vote** names a leader block and records a position and an optional extension on each chain.
  A **novote** states that the signer did not vote in that view.
- A **nullify** share supports skipping a view. A **nullification** combines `2f + 1` shares.
  A validator can [nullify after voting](#timeout-and-post-vote-nullification) without signing
  a novote.

| Certificate | Signers | What it establishes |
| --- | --- | --- |
| View quorum certificate (V-QC) | Votes or novotes from `n - f` to `n` distinct signers, including at least `2f + 1` votes for the same leader block | Validators can leave the view. The designated votes determine the safe tips for a future proposal. |
| Leader quorum certificate (L-QC) | Exactly `n - f` voters for one leader block | The leader block is final. Its votes determine a finalized tip on each chain. |

The `2f + 1` votes needed to designate a leader block form the **designation quorum**.
A **tip** identifies one block on a producer chain. A safe tip can anchor a later proposal.
[Leader finality](#leader-finality) determines how much of each chain is final.

### Path limits

| Limit | What it bounds on one chain |
| --- | --- |
| Proposal depth `d` (`pipeline_depth`) | Blocks the leader appends above the proposal anchor. At zero, the proposal carries no blocks above the anchor. |
| Pipeline window `d_DA` (`pipeline_window`) | How far ahead a producer can build and a validator can DA-vote. Defaults to `max(d, 1)` and can be wider. |
| Extension bound `e` (`extension_bound`) | Blocks a vote can add beyond its position in the proposed path. Zero disables extensions. |

Validators measure the window from the certified anchor. Producers measure it from the higher
of the certified and finalized heights. Finality can open room for another build even if the
producer has not yet received a newer DA certificate.

At `d = 0` and `e = 0`, a block enters the order through a certificate. With payments enabled,
`Parameters::payment_chain` classifies these chains as **payment chains**. Each ordering sweep
visits them first. Their producers can collect a **receipt**, a DA certificate with at least
`n - f` identifiable signers. Both FN-DSA and ML-DSA support receipts.

### Runtime and storage

- The **core** consists of `CoreState` and the `Machine` it drives. Each **lane** holds a
  bounded queue of inputs. A turn spends a budget of work credits before the voter yields.
  Ingress has its own queues.
- A **capability** is a command the core gives the voter. A **generation** identifies the
  lifetime that issued the work. Results from older generations are stale.
- A **network plane** is one of the engine's four channels. A **chain plane** is a voter task
  that checks one producer chain and offers eligible runs of DA votes to the core. A producer's
  **DA recovery task** collects shares for its chain and assembles certificates and receipts.
- **Custody** is the application's promise that the block is valid, available locally, and
  recoverable after a crash. Marshal stores bodies. The application decides when to make that
  promise.
- **View retention** `W` (`Tuning::view_retention`) counts the views kept below the current one.
- A **cursor** names a journal event. A **batch** holds contiguous events. Its acknowledgement
  (`BarrierAck`) identifies the last event in the durable prefix.
- A **snapshot** captures state at an acknowledged cursor with no staged work outstanding.
  Its stored copy is the **checkpoint**. The journal need only retain events after that cursor.
- The **outbox** holds signing requests and publications under stable effect IDs. A publication
  **obligation** lasts until a later durable event makes further attempts unnecessary.

## Canonical state

The machine owns consensus decisions. The voter, workers, and scheduler can rebuild their
working state from those decisions. The journal owner persists the events the machine chooses.

| State | What the node tracks |
| --- | --- |
| Identity | Epoch, namespace, ordered committee, producer assignments, local role, protocol limits, and process generation |
| Durability | Next and acknowledged cursors, staged ranges, signing reservations, publication obligations, and the latest eligible snapshot cursor |
| Admission | Observation order, jobs, and the state of each artifact from observation through verification, dependency resolution, admission, or rejection |
| Accountability | Verified claims for producer and leader blocks, votes, and novotes, candidate DA shares, and participants already quarantined |
| Producer chains | Certified anchors and certificates, retained signed headers, custody, DA choices by height, and the contiguous suffix above each anchor |
| Local production | Certified anchor, highest durable header choice, queue of prepared descendants, at most one build request, pacing, signing, and publication |
| Views | Current view, proposals, voting and nullification choices, exit proofs, candidate and selected V-QCs, and the first certificates forwarded |
| Finality | Votes retained by leader and observation order, finalized chain tips, leader floor, L-QC evidence, and tip commitment |

View zero contains the synthetic genesis leader and the height-zero commitment of each
producer chain. Voting starts in view one.

On restart the core gives each chain plane its certified anchor and durable DA choices.
The plane checks eligibility again as it receives blocks. The producer recovers its latest
durable DA certificate, but its share pools start empty. It can lose the chance to assemble
a [receipt](#certificates-and-receipts) if validators have stopped sending shares.

Queue order, weights, byte and item charges, permits, wake flags, and retry deadlines are
local to one process. [Resource limits](#steady-state-resource-proof) bound these tables
and queues.

## Finite epochs

The application manages committee membership, networking, and the lifetime of each engine.
Each engine runs one epoch. Set `Parameters::with_closing_view` to end an epoch. A closing
proof identifies a candidate ending. The successor committee chooses one candidate.

```text
epoch e                              epoch e + 1
closing L-QC A --> candidate A ----+
                                   +--> successor L-QC selects B
closing L-QC B --> candidate B ----+              |
                                                 v
application log    frozen prefix | B's payment tail | end | new blocks
```

1. **Freeze the prefix.** Entering the first closing view, even view one, stops new DA
   reservations. The journal records the view. Signing can finish for a reservation already
   made. Every closing leader carries the same frozen history record. Its tips take the place
   of the proposal vector, so a follower can check the commitment after the parent retires.
2. **Compute a candidate.** Each vote signs one report per payment chain in chain order.
   The tally keeps the reports in signer order. A report starts at an inherited block or the
   highest held DA certificate and lists the contiguous reserved suffix above it. An inherited
   reference ends the walk. Only a certificate can require fetching earlier headers.
   The [payment cut](#payment-history-at-close) takes the highest descendant of each exact
   frozen tip covered by at least `n - 3f` signers of that L-QC.
3. **Open the successor.** Supply the candidate logs and their dependencies to the application.
   Pass the set it holds to `Protocol::open_successor`. All candidates share one set of view
   slots. A leader with an anchor inherits its parent's choice. Otherwise it proposes its
   initial preference. Both voting routes require the local log. Signed reports verify
   independently of the logs a node holds.
4. **Select and deliver.** A successor L-QC names the selected ending. Marshal finishes the
   frozen prefix. `marshal::handoff::Handoff` stores both proofs before delivering the remaining
   payments and an end marker, even for an empty epoch. Acknowledge each item after applying
   it durably. A crash can repeat an unacknowledged item. Deduplicate writes by global position
   and boundary proof.
5. **Transfer signing choices.** Stop and join the old engine before sealing its partition.
   Replay the checkpoint and journal to recover ordinary DA choices and producer reservations.
   Sealing permanently disables new choices before completing any outstanding producer
   signatures. Keep the seal after retiring the key and journal. For a returning validator, use
   its last participating epoch. Match continuing chains by producer identity.
6. **Activate the successor.** Resume its signing journal. The successor persists the imported
   choices with its selected predecessor before signing data. Restarts use this local record.
   Marshal opens a segment under the new committee's scheme. Output indices include the
   earlier contributions of departed chains. Historical proofs use their own epoch's verifier,
   even when a later committee switches back to the same signature scheme.

   That segment missed what the opening engine reported. On recovery the engine reports each
   L-QC its journal retains once more, so Marshal has a proof without waiting for the next. Keep
   the opening engine's `Proven` and `HistoryAccepted` activities and report them to the segment
   once it opens. Peers can then fetch the rest of the history too. Marshal ignores repeats.

An opening engine holds no data-availability state. Its chains stand at the preferred
candidate's tips, so it installs no certificate from a leader block, votes on no block, and
builds none. It still votes for leaders that carry certificates from members that adopted first.

Votes, exits, and proposals made while opening can name a losing candidate. They stay binding
after adoption, but every new vote and proposal follows the adopted predecessor. A leader whose
newest parent is on a losing branch lets its view pass. The first generation that starts after
adoption records it in the journal. From that event on, a V-QC on a losing candidate still exits
its view but is never the proposal anchor. Events before it replay as the opening engine staged
them.

The successor's authenticated genesis supplies one opening record. A V-QC with unchanged
inherited tips and the opening commitment adds no link, even if the leader proposed blocks
that lacked support. Closing descendants likewise commit to one frozen record. Nodes that
observe different sets of closing proofs therefore agree on the record boundaries.

### Joining as a secondary

While epoch `e` runs, the application tracks its validators as primary peers and incoming
members as secondaries. A secondary runs a verifier-only engine for `e` and passes activity to
Marshal. It can assemble an L-QC from observed votes. Keep the old Marshal segments and their
holders reachable through the resolver during the handoff, even after the old validators stop
signing.

1. Get a closing L-QC from `Activity::Proven`. If the notification was lost, use
   `Mailbox::fetch_closing`. It returns a durable local close or asks peers for their newest
   proof. An earlier view leaves the request open without occupying the verification slot.
   A local close is available even if Marshal is still fetching the preceding history.
2. Use `Request::closing` and `Closing::recover` to store that proof, finish the frozen prefix,
   and acquire the payment bodies. Check application custody and execution dependencies.
   Call `Bootstrap::remember` before opening the successor. Wait for selection to deliver
   payments.
3. Observers can assemble different quorums of `n - f` votes. Keep the first local preference.
   Pass authenticated `Activity::CandidateRequired` events to `Bootstrap::needed`. Fetch each
   requested L-QC by ID from the old segment and repeat step 2. Merge duplicate requests and
   retry each ID independently so a leader that withholds data cannot block other requests.
4. Use `Epochs::acquire` to add the acquired logs to the registered verifier. Reopen the same
   signing partition with the returned protocol. On restart, restore all proofs named by
   `Bootstrap::held` in order, including the bases of retained parents.

#### Why the candidate set fits in `2n` slots

A member reserves one speculative ID per leader before starting a fetch. A quorum reference
bypasses that limit. An honest leader with no anchor always proposes its initial preference.
An anchored leader inherits a choice already backed by a quorum.

For `b <= f` faulty successor members, a node can see up to `n - b` initial honest choices and
reserve up to `b` other speculative choices. Each additional candidate needs at least
`2f + 1 - b` honest voters who held it before its first V-QC or L-QC. Each such voter spent
one of its `b` faulty-leader slots. Across the honest voters, this gives the bound

```text
initial choices + speculative choices + additional certified choices
    (n - b)     +          b          + (n - b) * b / (2f + 1 - b)  <=  2n
```

This bound assumes the application preserves preferences and leader assignments and admits
additional candidates only through those requests. No certified parent needs eviction.

### Catching up after missed epochs

Start at the last durably adopted epoch `e`. With the paper's two-epoch committee delay,
executing the log through `e - 1` gives the application the roster for `e + 1`. Authenticate
both committee descriptors, including their keys and signature suites. A node can request the
ending of `e` before it knows which digest the successor selected.

1. Build a `marshal::boundary::Request` from the active protocol and the two committees.
   Stable producer identities determine the slot mapping and how far back a carried block
   in the witness may originate.
2. Call `Client::acquire` at startup, when progress stalls, or when traffic from a future epoch
   arrives. It checks the local handoff first, then requests the proof pair by old epoch on a
   dedicated resolver channel. It retries across peer timeouts and local queue pressure.
   Dropping the call cancels demand on that channel.
3. Before fetching ancestry, verify the closing L-QC with the old descriptor and the witness
   with the successor's. A witness from any successor view must name that exact close.
4. `Boundary::recover` passes the close to the old Marshal segment. Its resolver retrieves
   history and blocks, including bodies for the headers in the payment proof. Acknowledge
   the last record even if it adds no blocks.
5. Once the application has custody, open the successor with the recovered candidate. Verify
   selection and resume delivery. Apply and acknowledge each payment and the end marker.
   Persist the adopted checkpoint with the resulting application state. The completed log of
   `e` determines the roster for `e + 2`.

Repeat one boundary at a time. Even an application that knows all the descriptors needs the
authenticated log of each preceding epoch.

#### Serving history

An archival peer publishes each durable handoff in a bounded `Archive`. Keep the original
Marshal segment reachable, including unplaced payment blocks and the ancestors needed to
check the cut. After restart, reopen the handoffs or republish their proof pairs with
`Archive::restore`. The consensus engine can remain stopped. Retire each entry only when the
application releases these obligations.

The first live successor must acquire a candidate before it can vote and produce a selection
witness. Later replay requires a reachable honest source for each retained part. Neither a
timeout nor a peer's pruning response proves that all copies are lost.

#### Recovering beyond the replay window

Supply an authenticated checkpoint and matching application state. Preserve private signing
history separately. For a missed membership epoch, call `seal_for` with the historical verifier
and local participant slot. If the close has been pruned, pass `None` to use the stopped
partition's durable ordered heights as the floor for both imported and native choices.

This conservative floor can retain blocks already ordered. It cannot authorize a different
choice. A seal retires one signer and says nothing about epoch finality. Retry with the same
sealing mode. Keep the private key until sealing completes because an unfinished producer
reservation still needs that epoch's signer.

### Restarting at an epoch boundary

Export the public checkpoint with `Checkpoint::from_active` and reopen it with
`Protocol::resume`. The application authenticates it with the committee configuration.
It identifies the adopted predecessor, initial tips, cumulative output index, and producer
continuity. Supply the last participation of each returning signer, even after an absence
longer than local retention.

The signing record and Marshal both bind the checkpoint commitment. Changing the inherited
index, suite, keys, or membership history changes the context in which the node can act.
The public checkpoint suffices to verify the next transition, but cannot recover a private
reservation. Keep the signing partition and the corresponding application bodies through
the transfer.

A node can reload a historical public verifier after retiring the private key. If the epoch
index has retired a verifier needed for a carried block, `Epochs::verify_carried` returns
`Missing` until the application registers it again.

### Bounded signing history

An ordinary DA choice fixes one block digest at a chain height. A producer also retains the
signed header or the reservation for an unfinished signature. A DA certificate can retire a
broadcast before the block enters the log. Finite-epoch validators therefore checkpoint these
choices before discarding the covered journal sections.

The finalized tips of a journaled L-QC give a lower bound on each later closing prefix.
A proposed position with final support retains at least safe support in any overlapping V-QC.
A unanimous extension retains at least designation support. The validator can forget choices
at or below these heights once the signing floor advances. A V-QC alone cannot release them.

`Tuning::carry_horizon` bounds new ordinary choices per chain above this floor. When a chain
fills its window, builds and DA signing pause on that chain. View votes, payment chains, and
other producers can continue.

- A full chain triggers a probe for a newer L-QC without waiting for the usual view lag.
  The validator requests the view after the signing floor even if it has the exact exit.
- A peer with a covering L-QC serves that proof first. An exact exit ends the probe, unverified
  and without credit to the peer. If the chain remains full, the validator can probe again in the
  next view.
- A pending local L-QC assembly suppresses the probe.

Choose a horizon that fits the incoming transfer and any choices already stored. Recovery
fails if the configured limits cannot hold them.

A checkpoint taken while the successor is opening records that phase. After selection,
recovery can replace the opening tips only if no data-plane work has started and the
producer and DA heights still match those tips. The validator keeps its view decisions.

### Payment history at close

`Candidate::verify` starts a backward walk over the signed reports. For each block returned by
`wants()`, provide its header with `supply()`. Call `finish()` when all paths end. The walk keeps
at most one outstanding position per report and chain, even when a long suffix needs many reads.

On each chain the walk removes the highest outstanding block and credits its count to its exact
parent. Every descendant has contributed by the time the walk reaches that parent. A block
with enough support carries the highest qualifying descendant down the path. Two siblings
cannot both qualify because `2 * (n - 3f) > n - f`. At the frozen height only the entry with
the frozen digest can extend the log.

Marshal writes the selected path's digests to disk in descending order and commits them
before exposing the first payment. It then delivers the blocks in increasing height order
within each old chain slot. The old slot order applies even if a producer leaves or moves.

### Ordinary chains and payment references

A continuing producer offers retained ordinary headers before building new payloads. It
transfers `Sealed::signed_blocks` with the bodies. The availability vote binds the current
epoch and slot to the original header.

Before accepting custody, look up the original envelope by block digest and call
`Epochs::verify_carried` to check its signature and lineage. The active Marshal stores the
original body under the current epoch and slot. A returning voter can only reaffirm its old
choice at a height. Higher choices require a current path. Carried blocks enter proposals
through a current DA certificate. Only native headers can be reconstructed from the payload
commitments in proposals and extensions.

Payment production waits for a current-epoch L-QC. The application context and signed header
include its ID. The build `Request` carries that exact L-QC, once the node's journal protects the
certificate, and the application stages it in Marshal together with the block. Their custody
completes together, so a producer signs a payment only once its Marshal can serve what the payment
names. The first payment parent commits to the adopted cut. Verify the
proof and ancestry, acquire the full path, and validate transactions against the state at that
reference even if the application has executed further. The protocol omits the optional
prospective payment lane.

## Transition system

The core handles each `Input` synchronously. It can reject the input, update only volatile
scheduling state, or stage an ordered sequence of changes through the same function used for
replay. Each turn returns typed commands. A completion must match the generation and the
request, job, or subject that issued it.

Producer inputs such as `Input::ProducerWake`, `Input::BlockBuilt`, and `Input::BlockCustodied`
are distinct from view inputs such as `Input::TimerFired` and `Input::ResolutionCompleted`.
One transition can consult both. A leader reads certified anchors when building a proposal,
and finality can raise producer tip floors without an asynchronous handoff.

### Public lifecycle

Supply the epoch's `Protocol`, scheme, and local `Tuning` in `Config`. The scheme determines
whether the node signs or only verifies. `Engine::open` checks the static configuration before
accessing storage. For finite or successor epochs it also binds the local signing history and
checks the resulting profile. It recovers the store and builds the actors. `Engine::start`
spawns them on the four network channels.

```rust,ignore
let engine = Engine::open(
    context.child("multimmit"),
    Config {
        scheme,
        protocol,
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

let _inspection = running.inspector().inspect().await;
running.abort();
let _stopped = running.join().await;
```

`ready()` waits for startup or recovery to become durable. Use `inspect()` for diagnostics.
To stop, call `abort()` and wait for `join()`. It returns once every task and every job on a compute
pool has dropped its signing material and storage handles, so the partition can be sealed or
reopened at once. An aborted engine returns a runtime error.

The task that finds a failure panics with its cause: a failed store, a broken invariant, a crashed
worker, or an application that rejects a block it built. A task stops quietly when another task,
the network, or the application is gone, or when the runtime interrupts its storage operation. The
engine stops with the first actor that ends.

The [multilog example] passes both Marshal and the application to `Reporters::from`. Marshal uses
`Activity::CertificateRecorded` to decide which bodies the engine can release. Missing a
report can delay reclamation.

[multilog example]: https://github.com/commonwarexyz/monorepo/blob/main/examples/multilog/src/node.rs

### Marshal service lifecycle

Marshal reconstructs one sequence of complete blocks from proofs and reports it to the
application. Consensus tracks agreement and placement. Marshal owns the delivery position
and the application's acknowledgements.

| Activity from consensus | Use in Marshal |
| --- | --- |
| `Proven` | Store the verified L-QC. The certificate proves finality independently of the node's vote pool. |
| `HistoryAccepted` | Store the history record of a leader, and serve it to peers. |
| `Placed` | Fetch blocks likely to be needed for delivery. |
| `CertificateRecorded` | Advance the height through which Marshal may reclaim bodies when pruning. |

The `Mailbox` accepts these reports without blocking consensus. Under pressure it can drop
placement hints and older proofs. If the history records that are not durable yet exceed their
byte budget, Marshal panics. Marshal retrieves missing links from other Marshals by commitment.

The correct nodes must therefore report every record of the finalized history between them. A
node reports a record as soon as it has the leader block that commits to it and that leader's
parent. At least `f + 1` correct validators had both when they voted for an ancestor of a
finalized leader, so each of their Marshals receives the ancestor's record.

A leader may never become final. Marshal stores its record but gives it no place in the order
until an L-QC proves it.

#### Stores

One task owns the state. Storage operations, reads, certificate checks, and peer requests run
as jobs and return events to that task. It panics with the cause when a store fails or stored state
contradicts itself, and stops quietly when an operation is interrupted or the application or the
resolver is gone.

- **Blocks** indexes complete blocks by `BlockRef`. One segmented log holds blocks staged locally
  or received through subscriptions and broadcast. A separate log handles bulk fetches, so
  committing local custody never waits for fetched bytes. The fixed-width headers in the index
  rows suffice to rebuild the index and follow parent links without reading bodies.
- **Proofs** stores immutable L-QCs, history records, and cut entries by content. Parent links
  connect the records an L-QC proves to the genesis or floor record. Connected records receive
  local ordinals.
- **Meta** stores the acknowledged cut, floor, ordinal base, and block retention height of
  each chain in one record.

Proofs cuts, which makes its appended parts durable, once something waits for them. Delivery,
custody, and callers wait for every L-QC, and delivery waits for every record while an L-QC lacks
part of its history. A record that comes ahead of its L-QC and the cut entries of earlier ones share
the next L-QC's cut, so a view costs one. They get their own once there are four, or once no L-QC
came for two seconds. Until then a crash loses them. The engine reports
the records its journal holds again when it recovers, and Marshal walks to any other from the next
L-QC. A lost cut entry leaves an older floor as the newest.

Marshal takes genesis, codec limits, and payment chains from the validated `Protocol`. Metadata
version 3 stores ordering commitment version 4. It binds the genesis history, epoch parameters
(including committee size, producer order, path limits, and payments), traversal version, and
any adopted predecessor checkpoint. A mismatch on reopen stops delivery before dispatch.

#### From proof to delivery

```text
acknowledged cut --> connected history records --> target L-QC's final sweep
                              |                               |
                              +------------ positions --------+
                                               |
                               follow each tip's parent links
                                               |
                                     durable block and proof
                                               |
                                 application acknowledgement
                                               |
                                   contiguous cut in Meta
```

1. Choose the durable L-QC with the highest connected history ordinal. At the same ordinal,
   prefer the stronger sweep and break ties by newer view. Open the records after the
   acknowledged cut in order, then apply the target's final sweep. A later or stronger target
   can replace the current sweep. Subsequent openings skip heights already emitted.
2. In each opening and sweep, visit payments first, then the proposed positions on ordinary
   chains, then their extensions. Each pass visits a given offset on all relevant chains in
   chain order before moving to the next offset. A payment chain is always settled. Only an
   ordinary chain can halt a sweep.
3. Keep at most four openings ahead of the one in progress and read records a few ordinals
   ahead. Before advancing past an opening, determine where each L-QC at that record ends.
   Otherwise delivery could pass an endpoint before Marshal can record its cut. L-QCs of one record
   that end at the same output share one cut.
4. Resolve each position by following parent links from its authenticated tip. Height alone
   cannot distinguish forks. Dispatch a block when the proof, path, and body are durable and
   the acknowledgement window has room. Report a boundary when a record closes, even if it
   contributed no blocks.
5. Advance over the contiguous prefix of acknowledged updates. Write each group to Meta,
   one write at a time. Restart at the durable cut. The application can see a later update
   twice, but cannot skip one.

A restart may resume partway through an opening. If an L-QC's sweep ends at or before the
acknowledged cut, close it there only when every chain stands at its sweep height or the
record's tip.

#### Fetching and serving

When a proof lacks a connection to stored history, fetch records backward from the commitment
in the L-QC. Each record authenticates its parent. During a gap in consensus reports, Marshal
can ask peers for a newer proof once the order has taken everything the stored ones prove. A server
answers with the L-QC that proves the most, and the node walks to it. A server whose scored target
shares the history and proves no more than the output index the node names answers that it is level,
without a certificate; a same-history server with a stronger L-QC (or no scored target yet) still
returns its proof. Only a proof that moves the order
answers the request, and the node asks again at once until it is level. Any other answer costs its
sender nothing and leaves the request open, and the next peer is asked two seconds after the last.
Peers cannot make a node queue anything: it asks for more history only once the last answer is
durable.

Nodes choose their own response limit, and a server cannot know the requester's. A request
therefore names no more blocks or records than fit the requester's limit at their largest
encoding, count included. The limit must cover one proof, which cannot be split. A longer value
is invalid whatever it answers.

For a missing block, check the broadcast buffer before fetching a parent-linked range. Share
requests with the same key or range head. Each buffer probe reserves space for a maximum-size
block. A miss can extend that reservation with available capacity. The bulk log accounts for
received bodies until the append finishes. Ordering, floor installation, and waiting callers
keep demand active. Marshal repeats unanswered requests after five seconds.

Custody, subscriptions, block lookups, and certificate lookups each limit distinct targets and
duplicate replies separately. A full allowance returns `Busy`. A local subscription can use
custody or the broadcast buffer without starting a peer fetch.

Peers never answer requests for blocks they pruned, so the fetch budget belongs to whoever can
still use it. A floor installation takes budget back from the order, the order from callers of
the mailbox, and a caller from placement hints. The loser keeps its demand and asks again once
there is room. An applied floor withdraws everything the old order asked for. Proof and history
requests need no block credit.

The owner's event loop favors local inputs. Each iteration also serves up to eight peer
responses and eight requests before driving the machines. A request for data in a segment
that is opening, or in rows awaiting a durable cut, can wait within the serving limit. Any
storage progress wakes it, including an open that a local read started. An open that peers caused
counts against the same limit until it completes, even if every request for it has gone.

#### Floors and pruning

A floor consists of an L-QC, its leader's history record, and the last block on each chain at
the end of the proven order. Marshal records a cut at each such endpoint. `floor_at` returns
the newest durable floor at or below the requested index.

`install_floor` verifies the certificate, checks the boundary against the certificate's sweep,
and authenticates each boundary block against its tip. It pauses dispatch and acknowledgements,
rechecks freshness against the acknowledged output, and stores the parts and Meta before
resuming. Delivery resumes after the floor. An acknowledgement that completes behind the fence
is not applied, and the floor supersedes it.

`prune(below)` selects the newest floor at or below both `below` and the acknowledged index.
It retains all blocks the engine may still verify. Marshal persists the base and retention
heights in Meta before deleting obsolete data.

### Startup and recovery

1. **Restore the journal.** Open the newest complete version-2 checkpoint, if present, and
   replay the contiguous suffix. Reject the wrong epoch or profile, noncanonical encodings,
   gaps, conflicting duplicates, invalid retained artifacts, and transitions that violate the
   [invariants](#invariants). Each view advance records its retention floor. Replay uses the
   writer's floor even if the configured window shrank. The new generation applies the new one.
2. **Identify the required payloads.** Derive a sorted, bounded set of distinct
   `(Context, payload_digest)` pairs from retained producer headers. A certificate alone adds
   no payload. Leader blocks and view proofs stay outside this set. Fresh nodes and observers
   have no payload obligations.
3. **Recheck custody.** Call `Automaton::verify` for each pair before building the actors.
   The application must recover the payload and its required ancestry. Every check must
   return `true`. A rejection or closed channel fails recovery. Signing, production, timers,
   proof requests, and ingress all wait for these checks.
4. **Compact a long replay.** If the suffix spans at least one checkpoint interval, sync a
   replacement checkpoint before rolling and pruning the journal. A crash before the sync
   replays the old suffix. A crash after it uses the replacement. This bounds the suffix
   even if a node repeatedly crashes between syncing a new generation and acknowledging it.
5. **Start the actors.** Network input can fill bounded queues. The voter submits `Input::Start`
   for a fresh node or `Input::RecoveryComplete` after replay. The core advances the process
   generation, rebuilds scheduling and job state, restores demand for missing proofs, and
   reissues live durable publications as the startup journal work becomes durable.
6. **Signal readiness.** Once startup writes are acknowledged, seed the resolver with retained
   proofs and the prune floor. Submit the initial producer wake, signal readiness, and start
   admitting queued inputs to the live core.

### Observation and admission

1. `Input::Observe` assigns an identity before verification. Duplicate, out-of-window,
   over-capacity, or contextually invalid inputs can be rejected without a durable event.
   Each verification job records its generation, job ID, ordered tickets, and artifact IDs.
2. `Input::Verified` checks the whole batch before applying any verdict. Ignore a stale
   generation or retired job. A mismatched identity, count, or order on a live job is an
   invariant error and consumes nothing.
3. Apply verdicts in ticket order. Release reservations for invalid artifacts. For valid ones,
   follow the admission rules for their type. An artifact waiting for a leader or an exact
   parent V-QC stays pending.
4. The resolver fetches missing exits, nullifications for skipped views, covering L-QCs, and
   DA certificates above the relevant chain floors. Every proposal built on a V-QC attaches its
   exact parent so followers never depend on an evictable unnamed V-QC or a retired broadcast.
5. The core updates the affected DA, view, finality, durability, and retention indexes together.

#### One copy per statement

Signatures are randomized and a quorum has many signer subsets, so one statement has any number
of valid encodings with distinct artifact IDs. The core recognizes a statement by its meaning,
and only once a verified artifact made it. A forged copy therefore neither blocks nor replaces
an honest one. The check runs before verification, and again at the verdict because copies can
verify together.

| Artifact | Same statement | Kept |
| --- | --- | --- |
| Producer block | Header | One copy, plus one for another header at its height |
| DA vote | Header and signer | One at its height. At or below the certified tip, plus one for another header |
| Leader block, vote or novote, nullify | View, signer, and content | One copy, plus one that contradicts it |
| Nullification | View | One |
| V-QC | Exact certificate, since a proposal names its parent by ID | One per validator for a view that can still supply a parent, plus any a retained proposal or an accepted leader names |
| L-QC | Exact certificate. It retires its own view | Until the signing floor reaches it |

A vote that only a certificate vouched for is still new, because assembling an L-QC needs the
signer's own signature.

A V-QC leaves the cache, the view records, the finality pools, and the parent index together, once
nothing names it and its view needs no more parents. A proposal can build on a V-QC exactly while
the parent index holds it. A proposal whose parent proves forged waits in its leader's share until
its view retires.

Each signer has its own share of the messages that arrive early, meaning those that wait for a
dependency or belong to a future view. A signer over its share loses one of its own and can send
it again.

An artifact is worth verifying while some state reads its view. Equivocation claims and leader
pools read proposals, votes, and novotes down to the retention floor, which an L-QC does not
raise. Only a live view collects nullify shares. An exit of a retired view matters while it is the
one the node asks for to [close a gap](#catching-up-from-a-later-exit). A V-QC also matters while
a proposal can build on it or something names it. An L-QC matters above the signing floor. A
message that its signer's share would lose at once is not verified.

Observation order determines which competing messages a pool keeps. If the validator verifies
two different proposals from the leader before reserving a [direct vote](#direct-vote), it
withholds that vote. A later proposal cannot undo a signing choice it already made.

### Objective equivocation

The core compares claims from verified messages and certificate transcripts. Both kinds of
quorum certificate contribute attributed votes. A V-QC can also contain novotes. Any of the
following pairs from one signer proves a conflict.

- Two producer headers at one chain height, or adjacent headers on that chain with a broken
  parent link.
- Two leader blocks for one view.
- Two different votes, or a vote and a novote, for one view.
- Two DA shares for different headers at one chain height.

DA ingress checks structure before the producer verifies a quorum together. For a possible
equivocation, the verification worker checks both individual shares before the core can use
them as evidence. A forged half cannot implicate its purported signer. FN-DSA and ML-DSA list
individual signatures. Retain the corresponding attestations if the application needs evidence
of participation.

The voter asks the network blocker to quarantine the signer at most once per core lifetime.
Relaying a signed claim does not implicate the relay. Malformed, stale, unauthenticated, or
mismatched messages, timeouts, omissions, missing dependencies, cancellation, application
rejection, and claims requiring a separate challenge cannot establish equivocation.

The evidence index is volatile. View claims expire with their views. Producer claims follow
the certified-height floor. At capacity, the oldest header leaves first so even a stream of
headers the application rejects cannot permanently occupy every slot.

### Producer construction

A producer can prepare descendants while the application stores earlier blocks. Only the
contiguous prefix in custody can proceed to signing.

```text
height 7    build --> verify -----------------> sign
height 8              build --> verify --> wait --> sign
                                            ^
                                  height 7 still pending
```

1. `Input::ProducerWake` can start a build when this node has production credit, no build
   or custody cancellation is pending, pacing allows it, and the next height fits both the
   [pipeline window](#path-limits) and any carry limit.
2. `Automaton::propose` receives the context, including the parent digest. Returning a
   commitment obliges the application to verify the same context and commitment. A declined
   or canceled request leaves the height unsigned. The normal scheduler can retry it.
3. Match `Input::BlockBuilt` to the generation, request, context, parent, and height. On
   success, append the header to the bounded queue of prepared blocks. Request a custody
   check and allow the next build to use the prepared tail.
4. `Input::BlockCustodied` confirms permanent validity, local availability, and recovery
   after a crash. Checks can finish out of order. A rejection, cancellation, or mismatched
   completion cannot authorize a signature. Restart discards the unsigned, unreserved tail.
5. Reserve each eligible header in height order. Signing can overlap journal I/O. A completed
   signature admits the header locally and creates obligations to relay the block and publish
   the header. The [publication rules](#persistence-and-publication) determine when the full
   report and signed header can leave the node.
6. Relay acceptance can determine which send the node attempts first. Retrying stops only
   once a durable event such as a covering DA certificate supersedes the obligation.

### Application verification and DA voting

A chain plane checks blocks independently. The core decides which votes to reserve.

```text
authenticated header --> chain plane --> Automaton::verify
                              |                   |
                              +<-- custody -------+
                              |
                       contiguous eligible run
                              |
                              v
                  core checks current choices --> reserve --> sign
```

1. After signature verification, the core records ancestry and forks. It routes the header to
   its chain plane with `ValidatorCommand::Observe`, including observation order and whether
   the node already has custody.
2. The plane schedules lower heights first. Requests carry a generation and `ValidationId`.
   Once the parent path is present, checks can overlap. A successful `Automaton::verify`
   promises the payload and its parent are recoverable after a crash. Leave the request pending
   while bytes are missing. `false` means permanent invalidity. Closing the channel ends the
   request without a verdict. In both cases the header stays ineligible until settled.
   Another signature on the same header does not start a second check.
3. The plane uses its copy of the certified anchor and DA choices to offer a contiguous run
   of eligible headers. The core processes the `DaVotesOffer` immediately. It checks the
   generation, chain, ancestry, custody, anchor, and existing choices again. Stale offers
   have no effect.
4. Reserve at most one DA vote per `(chain, height)`, in order, with no gap or unavailable
   predecessor and within the chain's pipeline window. Stage each choice before signing.
   Send the share only to that chain's producer after the journal acknowledges the signed event.

The voter can keep serving other chains when one plane stalls. Its mailbox drops blocks at or
below the last anchor it sent. Beyond the queue it keeps unsettled blocks above the queued
anchors and at most four control commands. These are the latest configuration and choices,
and the highest anchor on either side of the choices.

#### Certificates and receipts

The producer's DA recovery task keeps the first share from each participant for a header.
It checks `n - 2f` shares together on the bulk pool. If verification identifies bad shares,
the task excludes those signers for that header. If a check fails without identifying a bad
share, the task marks the entire quorum as tried. It retries only with at least one unmarked
share.

`CryptoCompletion::DaCertificate` returns the result to the core. The core stages
`Change::DaCertificateAdvanced`, advances the certified anchor, and retires covered block
and share publications and obsolete validation work. It updates the plane's anchor and choices
and checks the next contiguous run.

The producer waits for the certificate record to become durable before reporting or publishing
it. Peers can stop sending shares once they record the certificate, so the producer may have
no way to rebuild it after a crash.

On a payment chain, the task keeps collecting late shares for headers it certified within one
pipeline window. At `n - f` distinct shares it assembles a receipt. The voter reports
`Activity::Receipt` once the certificate advance and any local shares are durable.

Receipts are best effort. A restart loses the pools. A signer can stop sending its share after
recording the certificate. A validator that records the certificate before voting will skip
that height.

### Certificate forwarding

With `d = 0` a proposal can advance a chain only by carrying a DA certificate. With `e = 0`
as well, a vote cannot extend it. The producer broadcasts each certificate. Forwarding gives
future leaders another chance to receive a certificate they missed.

1. At view entry, compare the chain's tip in the selected parent with the certificates held
   above it. If a certificate held at the preceding view entry is still unplaced, the chosen
   forwarders send the highest one they hold to the **next** leader. The current leader can
   already be proposing.
2. The candidates are `f + 1` consecutive participants. A candidate only sends certificates it
   holds, skips itself as a destination, and never forwards its own chain's certificates.
   A correct copy can arrive in that view only if a correct holder is eligible to send it.
3. Advance the window by `f + 1` each view and by an extra `f + 1` on each pass over the
   `n`-entry leader schedule. Within a pass, `ceil(n / (f + 1))` consecutive windows cover
   the committee. Across that many passes every validator is a candidate before each schedule
   position. This takes at most `n * ceil(n / (f + 1))` views.
4. Repeat while the certificate stays above the selected tip. A leader that receives the
   certificate just after proposing may leave it unplaced for another view.

A producer retries its own durable publication until a later certificate supersedes it.
Other validators forward received certificates through `Capability::Forward`. These hints
carry already public evidence, so a lost attempt can wait for another view without a journal
entry.

If a payment producer withholds its certificate, a receipt holder can supply the receipt as
a DA certificate. In a finite epoch the selected closing quorum also covers every receipt.

### Proposal

The scheduled leader proposes at most once per view. It selects the highest earlier view
for which it holds a parent. Within that view it prefers the V-QC with more messages, then
the smaller canonical encoding and finally the smaller ID. A nullification must cover each
skipped view.

For each chain, `ProposalPolicy` chooses the anchor and the path above it. Both policies use
the same validity rules.

- `Endorsed` (default) starts at the highest held DA certificate above the parent V-QC tip,
  or at the tip itself if none is higher. Append the contiguous path the leader DA-voted for,
  up to `d` blocks.
- `TipAnchored` tries the path from the parent tip. If it reaches the same block within `d`,
  omit the certificate. Otherwise use the `Endorsed` path.

```text
parent tip          certificate       proposed tip
    A2 ----- A3 -------- A4 ------------ A5
    |                    |               |
    |                    +-- Endorsed ---+     one added block
    +----------- TipAnchored ------------+     three added blocks, d >= 3
```

The leader commits to the parent history, the safe tips, and the corresponding proposed
heights. The heights distinguish positions in the proposal from later vote extensions.
A closing leader carries the [frozen record](#finite-epochs).

The block, exact parent, and decision to attach that parent form one signing choice. Every
proposal built on a V-QC attaches its exact parent so followers cannot lose that unnamed
parent to a V-QC variant flood before the proposal arrives. The proposal leaves the node only
after the journal acknowledges its signed event.

#### When omitting the certificate helps

FN-DSA and ML-DSA certificates carry one signature per signer. Omitting them can reduce
both the proposal and its V-QC. A replica can already accept this proposal under the
specification's validity rule (footnote 28). A position with `3f + 1` endorsements still has
at least `2f + 1` correct holders. The leader-independent inclusion rule is unchanged. At
`d = 0`, neither policy can replace a higher certificate with a path.

Without the certificate, the blocks between the parent tip and certified height need support
from voters that DA-voted the contiguous path from the tip. At least `3f + 1` pool votes must
reach a proposed position to finalize it. In a pool of `n - f` votes, at most `n - 4f - 1`
can fall short, counting faulty votes. That allowance is `f` when `n = 5f + 1`.

The specification measures the DA window from the highest certified height below a candidate.
Here a validator only DA-votes above its newest durable certificate. If the certificate arrives
before the block, that validator skips the height. A lagging or restarted validator can also
lack the path. In memory, the node retains only one pipeline window of DA choices below the
certified floor.

With `Endorsed` the certificate supplies the starting position. With `TipAnchored` missing
votes can stop the proposal pass at the first ordinary chain short of its proposed tip.
Later positions wait for another view. Monitor `vote_short_chains`, `proposal_certified_anchors`,
and `placement_sweep_halts` by proposal and extension pass.

#### Scheduling

`LeaderSchedule` is deterministic. The protocol supplies no unique, unpredictable seed for
each view. A V-QC depends on the selected votes, and only timed-out views can supply a
nullification.

Set `Tuning::min_view_duration` to pace a leader when nothing else limits the view rate, as in
a single-node network. At view entry the leader arms a local timer and waits for `Input::PaceFired`
before proposing. Recovery rearms it. Voters do not check this delay.

### Direct vote

1. The validator needs one authenticated proposal from the scheduled leader. Wait for pending
   proposals in the same or an earlier input group. A later pending proposal cannot delay the
   vote. If two different proposals have already verified, withhold the direct vote.
2. Verify the exact earlier parent V-QC and a nullification for each skipped view. Check the
   predecessor choice, history commitment, chain anchors, and paths against the parent's safe
   tips and each chain's depth `d`. A receiver can accept a valid parent even if it holds a
   higher one. Selecting the greatest view is a rule for the proposing leader.
3. While the voting slot is open, take the longest contiguous prefix of each proposal path
   backed by local DA votes. From that position include at most `e` further consecutive blocks
   the validator DA-voted for. Freeze the vote body and reserve the slot before signing.
4. A current-view V-QC gives a second route to vote. Its designation quorum includes correct
   voters that checked the proposal. The validator can use that proof without repeating the
   direct-route proposal checks. An opening validator still needs the chosen predecessor.

### Timeout and post-vote nullification

The first timer expiry freezes the choice for a validator that can still vote. If a valid
proposal is ready, freeze its vote body. Otherwise reserve a novote and a nullify share together.
The two requests and the stance change share one journal event.

A validator that voted cannot sign a novote. It can still sign a nullify share when at least
`2f + 1` distinct participants have opposed its vote. Count a participant once for a nullify
share, a novote, or a vote for another leader block.

```text
                       +-- valid proposal --> vote -- 2f + 1 opposed --> nullify
open voting slot ------+
                       +-- timeout without a valid proposal --> novote + nullify
```

Exactly `2f + 1` distinct nullify shares form a nullification. Match the result to its frozen
transcript and apply the [publication rules](#persistence-and-publication).

### V-QC and view exit

A V-QC accounts for `n - f` to `n` distinct participants. At least `2f + 1` voted for the
designated proposal. The other participants either voted for another proposal or signed a
novote. Each appears once. The transcript preserves the complete ballot and signer of every
vote. Only designated votes contribute to the selected leader's tips and payment reports.

1. Select messages by observation order. For each target the first local assembly freezes
   exactly `n - f` messages so the view can exit as soon as a quorum is ready. Later assemblies
   can include additional eligible messages up to `n`. Match each result to its own job and
   immutable transcript.
2. Forward the first new V-QC for a view. A larger certificate for that view can still become
   the parent of a proposal, and every proposal built on a V-QC attaches its exact parent.
   An exit of a later view waits as a volatile record until the node reaches that view. Only the
   V-QC of a finality floor is forwarded early. An exit of a view the node skipped is not
   forwarded.
3. A valid V-QC or nullification exits the current view. If a validator can still vote when
   the V-QC arrives, reserve the second-route vote before advancing.
4. `Change::ViewAdvanced` enters the view after the exit. Reset the current timers and volatile
   work, retain the exit and necessary parent evidence, arm the next timer, and schedule the
   local leader if due. Process queued future exits one view at a time.

#### Catching up from a later exit

A node is **stranded** when it holds an exit of a later view but none for its own, and no L-QC is
about to move it. It then always has one request open for its own exit. The request leaves with
the verdict that stranded the node and waits for no timer or journal acknowledgement.

Peers retire an exit some views after they leave its view, and each sets its own `W`, so the
request may have no answer. A covering L-QC would also answer it, but may need this node's own
vote. The node therefore does not depend on the answer. Once it voted or timed out in its view, it
has nothing left to sign there and enters the view of the furthest exit it verified. Because it
waits for its own vote or timeout, an exit that arrives out of order costs no vote.

Leaving a view, repairing a gap, and choosing an anchor share three durable facts:

- The current view `c`.
- The anchor `a`: the view of the V-QC the node builds on, or zero for an opening base.
- The views the node proved nullified, as two runs around one gap. The current run `[s, c)` ends at
  the current view. The earlier run `[b, e)` ends where the gap `[e, s)` starts. Once the gap is
  proven nullified, the runs are one again, `[b, c)`.

| Transition | When | `c` | `a` | Nullified views |
| --- | --- | --- | --- | --- |
| `ViewAdvanced`, nullification | The exit of `c` is forwarded | `c + 1` | | The current run grows by `c` |
| `ViewAdvanced`, V-QC | The exit of `c` is forwarded. If this node can still vote for its leader and the vote fits, it is reserved first | `c + 1` | `c` | The gap is `[c, c + 1)` |
| `ViewSkipped` | The node is stranded and voted or timed out. `x` is the view of the furthest exit | `x` | | The gap is `[c, x)` |
| `RunExtended` | The current run reaches further down than recorded, and reaches the V-QC or base of `p` | | `p` | `s <= p + 1` |
| `FinalityFloorAdvanced` | An L-QC of `v >= c` | `v + 1` | `v` | None |

A new gap keeps the current run as the earlier one. A skip while an older gap above the anchor is
still open keeps the run below that gap instead, if that run holds a view and reaches down to the
anchor. The older gap then grows to the new end, and the run between the two is proven again
while peers still retain its exits. If no view is proven below the older gap, or the run there
ends above the anchor, the current run stays, because it proves more.

They keep these invariants:

- **The node signs a consensus message only in its current view.** `ViewSkipped` enters `x` with
  its exit retained, and the node leaves `x` like any other view. A vote it casts there comes
  after the entry, so a closing view fences DA votes first, and an own message is outstanding
  only for a view from the retired one through `c`. Whatever exits arrive in between, each vote
  is paid for by an entry that retired older messages.
- **The node signs nothing in a view it skipped.** The entry marks the skipped views exited,
  also after a restart. It adds only silence, and a quorum counts signatures.
- **The node builds or votes on a parent of view `p` only if `s <= p + 1`.** This is the rule
  every proposal passes. A nullification of the view just below the current run extends it.
- **Only a skip opens a gap above the anchor, `s > a + 1`.** The node then abstains, and its
  novote and nullify share count like any other. With `n = 6`, four votes and this novote make
  a V-QC. The gap ends with the next exit through a V-QC, an L-QC, or a completed repair.
- **A repair needs only the exit of `s - 1`, and only views of the gap.** The node asks for one
  view at a time and admits no other proof of a retired view. A nullification moves `s` down by
  one, and at `e` the earlier run joins without another request. Peers have long retired those
  exits. A V-QC is a later anchor and ends the repair.
- **What the node proved outlives its evidence.** The certificates of a repair stay volatile and
  are not forwarded, since the peers that served them hold them. `RunExtended` records the
  result, so it survives any number of later nullified views and a restart. A restart repeats an
  unfinished repair.

A skip does not move the finality floor. An exit on a predecessor the epoch did not adopt still
ends its view, but the node neither votes for it nor builds on it.

An exit further ahead than the future-view horizon tells the node only how far the committee
got. The node parks the furthest one outside the artifact cache and derives nothing from it until
it reaches its view, by a skip or view by view. It then admits the exit like any verified
certificate, also if it already holds another exit of that view. A node that lags further than the
horizon can therefore miss exits that reached it, and skips them. A verified exit that leaves the
cache to make room for another one is parked the same way.

##### Epochs that cannot recover

Finality needs `2f + 1` correct nodes that can vote for the same proposal. Peers serve the exits
of their last `W` views, and a proposal that skips views comes with the V-QC it builds on. The
following leaves an epoch without another V-QC if it happens before the messages of all correct
nodes arrive in time again:

- More than `2f` correct nodes skipped views and every peer retired the exits before they
  fetched them, or fetched them again after a second skip.
- More than `W` views were nullified in a row, and no correct node ever leads that can propose on a
  parent `2f + 1` correct nodes vote for. A leader must prove every view above its own latest V-QC,
  or above the epoch's base, nullified. One that skipped such a view does not propose. A voter must
  prove every view above the proposal's parent nullified. One that holds only a V-QC of such a view
  does not vote. Nobody serves the missing nullifications anymore.

The default rotation contains all validators and avoids the second case. If at most `2f` correct
nodes lack a proof of the views above their own V-QC, the others include a leader whose V-QC is
the latest among them, and they all vote for its proposal. An explicit `LeaderSchedule` with few
distinct leaders may leave out every such node.

#### Catching up from a covering L-QC

An L-QC contains enough votes to derive a V-QC. The node reuses the signature bundle without
another verification job. It gives the derived V-QC the L-QC's place in observation order.
It can raise its signing and view floors and adopt this anchor before retrieving the earlier
producer history.

If the node still owes the first V-QC broadcast for that current or future view, it forwards
the derived V-QC before advancing the floor, and any proposal built on it attaches the derived
certificate. Agreement can resume in the same
epoch while Marshal recovers the missing records for delivery.

With at most `f` faulty or unavailable participants, the remaining validators can produce
a covering L-QC. The retention floor still advances when more participants are unavailable.
A node that missed the retired exits then returns through a later exit, and its messages let
finality resume.

### Leader finality

A pool holds the first valid vote from each participant for one leader block, in observation
order. At `n - f` votes the node finalizes the leader locally. It can assemble the portable
L-QC independently. The pool can grow after finalization. Later votes may extend the finalized
prefix but cannot retract it or switch branches.

#### Safe and finalized tips

For each chain, rank the positions voters reached on the proposed path, greatest first.
The two computations use different votes and thresholds.

| Result | Votes | Position | Support to follow one extension branch |
| --- | --- | --- | --- |
| Safe tip | All votes for the designated leader in the V-QC | Rank `f + 1` | `2f + 1` |
| Finalized tip | Votes in the leader's pool | Rank `3f + 1` | `n - f`, only after reaching the proposed tip |

Use every designated vote even when the V-QC contains more than `n - f` messages. Count
support along a single path. Two votes on different branches can support the same ancestor,
but only votes through a particular child can advance that branch.

#### When a chain is settled

At the proposed tip, a chain is settled when no immediate child of the finalized tip can
gather enough support to carry a later safe tip farther. Let `seen` be the number of voters
in the pool and `max_child_support` the highest count for any one child, or zero if none
has votes. The implementation checks

```text
max_child_support + (n - seen) <= f
```

Every further extension must pass through one child. Even if all unseen voters support that
child, its count is at most `f`. Replacing up to `f` Byzantine votes still leaves at most
`2f` votes, below the `2f + 1` needed for a safe extension. The safe-tip rule separately
excludes branches incompatible with the finalized tip. Counting by child can settle a chain
whose votes split across branches even when the paper's combined count `beta` is too high.

#### Retention and reporting

The specification's set `S` can grow without bound. Here, unfinished pools retire with their
views. A late vote from before GST can then miss a local opportunity to finalize. Keeping the
view open until every such pool resolves would let one faulty signer stall the epoch.
After GST, a correct leader and a covering L-QC allow convergence within the fault bound.

A node assembles an L-QC from the first `n - f` raw votes it holds, in participant order, when
it issues the job. Votes learned only from a certificate count toward local finality but cannot
be aggregated again, so waiting for one would let its signer withhold the L-QC. The L-QC can
prove lower tips than the local pool. A late certificate can advance the finalized floor
without replacing votes the local pool retained. Report each verified L-QC with the finality it
proves. A restart can repeat the report. Feedback cannot hold up consensus.

Tip commitments let Marshal recover missing records without replaying historical V-QCs.
[Marshal](#marshal-service-lifecycle) constructs and delivers the paper's `Emit` sequence.
The [specification crosswalk] and [deviations] relate these rules to the paper.

[specification crosswalk]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md#specification-crosswalk
[deviations]: https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/PROPERTIES.md#deviations-from-the-specification

### Persistence and publication

The core applies each event at staging, through the same function that replays it. Later
decisions can use a local signature before storage finishes. A peer or the application can
receive that signature only after the journal acknowledges the event that recorded it.

```text
core          reserve ------> sign ------> record signature ------> use locally
                 |                                |
journal          +------ append in order ---------+--> sync --> acknowledge
                                                                    |
publication                                     send signed bytes <-+
```

Before a transition starts, the core reserves space for the journal commands and completions
it can produce. An urgent event can close one batch and start the next. If capacity is short,
the transition waits before changing state.

The journal appends contiguous cursor ranges in order. One sync can cover several ranges.
Each `Input::Persisted` must match the oldest issued batch's generation, barrier ID, and last
cursor. Ignore a duplicate of the last acknowledgement or a result from an older generation.
Any other mismatch is an invariant error. The persistence actor owns the journal and the
checkpoints, so it panics with the cause when an append, sync, checkpoint, or prune fails, and the
engine ends with it. An operation the runtime interrupts stops the actor quietly.

#### What can leave the node

| Work | Earliest release |
| --- | --- |
| Private signing and local admission | Once the core stages the corresponding choice or result |
| Recovered signing requests and publications | After the new generation is durable |
| Digest-only reports | As soon as the local observation is available |
| Forwarded proof with no pending local signature | Once its batch enters the journal queue and the resolver has custody |
| Signed artifact, proof, or resolver copy that can expose a local signature | After the acknowledgement covering that signature |
| Producer's DA certificate or receipt | After the certificate advance and any local shares it can expose are durable |

A proof waiting for an acknowledgement also holds back later proofs that carry the next history
records. At issue time the core records which reports, sends, resolver entries, and retirements
each acknowledgement will release. The voter executes those instructions without inferring
them from journal entries.

#### Retries

Egress retries the same bytes under a stable effect ID. Feedback controls timing. Only a
durable event that supersedes the publication retires the obligation. Exit proofs from
different views can remain outstanding after the forwarding index drops their entries.
The durable outbox bounds these obligations until a higher exit supersedes them.

Each producer-header or DA-vote signing row corresponds to a durable signing effect.
The rows share the outbox limit. Enforcing a second estimate on this index could reject a
reservation the outbox already accepted. Only signed artifacts return from the outbox as
protocol inputs.

### Snapshot and journal lifecycle

A live checkpoint replaces an acknowledged journal prefix. Only the core chooses the cut.

```text
core        stop new writes --> drain --> snapshot at C ----> resume writes
journal                                      |                  |
                                             v                  v
                                        roll section --> append events after C
                                             |
checkpoint                                   +--> store and sync --> prune through C
```

The snapshot stores each exit and forwarding certificate once. It records which certificate kind
exited each retained view and takes the certificate from the forwarded ones, so replacing a
forwarded V-QC cannot leave an exit that names another. Every state at which a cut is possible
restores unchanged. Test builds check this at each such state the voter reaches.

1. When a checkpoint is due, stop admitting transitions that would stage more events.
   Bounded ingress and private work can continue. Results that require writes wait in
   their reserved completion slots. This lets the prefix drain under continuous load.
2. Once the last staged batch is acknowledged, copy the bounded durable state into an
   immutable `Snapshot` at that cursor. The live core stays on the voter task.
3. Queue the journal roll before any later append. A shared worker waits for the roll,
   encodes the checkpoint, and stores it. New events can enter the new section while the
   checkpoint syncs.
4. After the sync, pause new writes briefly until the post-cut append queue drains. Queue
   pruning of covered sections, then resume while the journal owner prunes. Keep every
   event above the cut, including events storage has synced but the core has yet to
   acknowledge.

A crash before the checkpoint is durable leaves the old checkpoint and journal available.
After the sync, recovery needs only the new checkpoint and the suffix above its cursor.
Pruning therefore never removes the only durable copy of a required event.

Snapshots and journal events use schema version 2. The snapshot includes the opening phase and
ordinary choices to carry across epochs. Readers reject any other version. They enforce encoded
size limits before allocation and decoding. Malformed, noncanonical, or oversized records fail
the open even with a valid checksum. Preserve private signing history when upgrading an active
validator.

## Async boundaries and correlations

The voter matches each result to the work that requested it. The core decides whether a late
result is still useful. Cancellation releases only the matching reservation. A stale result
cannot release a current permit. Treat a mismatch on a live job as an invariant error.

| Work | What identifies it | What the core decides |
| --- | --- | --- |
| Batch verification | Generation, observation group, ordered tickets, artifact IDs and count | Which artifacts to admit and in what order |
| Application proposal | Generation, build request, parent, and context | Which prepared header the returned digest identifies |
| Application verification | Generation, validation or build request, header, and payload digest | Whether the block is eligible for signing |
| Signing, assembly, and recovery | Generation, job, and subject or transcript | What to sign or assemble |
| Journal sync | Generation, barrier ID, and last cursor | Which effects to release or retire |
| Checkpoint and prune | Immutable snapshot and cut cursor | Which prefix the checkpoint replaces |
| Resolution | Generation, view or chain and height, and proof kind | Which dependencies remain and which proofs to admit |
| Timer | Generation and view or production position | Whether to time out, propose, or resume production |
| Publication | Stable effect ID and obligation | What to send, to whom, and when to retire it |

The configured execution strategies run bulk verification, certificate assembly, recovery,
and verification of restored artifacts off the voter's serial loop. Egress selects a bounded
number of retries from indexed deadlines each turn. Equal deadlines rotate even when the
clock saturates. Attempts share the encoded bytes.

The voter updates scalar progress as transitions run. It refreshes the per-chain metrics on
the heartbeat to avoid allocating a new projection on every transition.

## Invariants

These rules apply when staging, replaying, restoring, acknowledging, and retiring state.
The deterministic `World` checks staged and replayed state and reconstructs parent links for
journaled DA reservations independently. The [properties guide] lists additional tests.

### Consensus

- **Observation.** Observation IDs and event cursors increase. Each pending completion
  corresponds to one live reservation in its generation.
- **Signing.** Each producer or DA slot fixes one subject per chain height. Each view admits
  one leader proposal per leader, one vote or novote per signer, and a separate nullify
  choice. Each assembly job fixes one transcript.
- **Durability.** `acknowledged <= staged <= next`. Staged ranges are contiguous and have
  reserved command and completion capacity. A signature cannot leave the node until the
  acknowledged cursor reaches its release threshold.
- **Publication.** Each outstanding obligation has a stable effect ID and a durable owner.
  Transport feedback alone cannot retire it.
- **Progress.** Certified and finalized heights, the current view, the signing floor, and the
  leader finality floor never decrease.
- **Availability.** DA choices form a contiguous path above the certified anchor within the
  chain's pipeline window. Each predecessor on that path has custody and a DA choice.
  Speculative verification alone cannot authorize the next vote.
- **Paths.** Proposal paths and vote extensions use contiguous local DA votes. Each chain
  has its own proposal bound `d` and extension bound `e`.
- **Retention.** Keep every object needed by a live view, floor, dependency, job, reservation,
  publication, or recovery proof. Retire objects only after the last dependency ends.
- **Capacity.** Bound every queue, map, byte total, job class, finality pool, resolver wait
  list, and unit of scheduled work. A derived index must accommodate every state its owner
  can legally reach, including when jobs finish out of order.
- **Application state.** Consensus tracks headers, digests, certificates, finality facts,
  and tip commitments. Bodies, storage for the full history, delivery positions, and
  application acknowledgements belong outside consensus snapshots and diagnostics.
- **Reporting.** A lost report, closed receiver, or feedback from the application cannot
  delay consensus, retain protocol state, or add a journal event.
- **Accountability.** Quarantine requires conflicting authenticated claims from the signer.
  The sender's identity, timing, omissions, application verdicts, and unresolved work cannot
  replace either claim.

### Marshal

- **Identity.** Check an L-QC against its certificate ID, a record against its commitment,
  and a block against its complete `BlockRef`. A body digest alone cannot identify a block.
  A reference authenticates everything except the epoch and chain a copy is labelled with, so
  relabel each copy from the broadcast buffer or a peer as its reader names it.
- **Delivery.** The target L-QC, connected records from the acknowledged cut, path from the
  authenticated tip, and body must be durable before dispatch. A placement hint or local
  finality observation alone cannot authorize delivery.
- **Indices.** Every node assigns the same index to a block, even after installing a floor.
  Add the emitted heights of active chains to the contribution of departed chains.
- **Acknowledgements.** Only a contiguous acknowledged prefix advances the cut. Persist the
  new base and retention heights in Meta before deleting anything they supersede.
- **Floors.** Verify the certificate, boundary placement, and block identities before installing
  a floor. After pausing dispatch and acknowledgements, check freshness against the
  acknowledged output again. It cannot move before the floor is published or rejected.
- **Peer data.** Decode within protocol limits and authenticate each response against its
  request key before storing it. Verify peer L-QCs before use.
- **Capacity.** Limit every queue, window, cache, and outstanding request class.

## Reading resource metrics

Read each capacity gauge against the limit its owner enforces. Some space is reserved for
progress even under load. This includes a peer's share of ingress, a verification slot for a
view proof, the timeout choices, and room for a full Marshal response. Extra verification
workers, buffering beyond these minima, and speculative fetches can improve throughput.

Owners sample usage and peaks when they service work. Ingress also tracks the largest lane
and peer occupancy before draining a group. The core records peak bytes at admission,
including verification results retained across yields. Local completion bytes measure memory
in use. Job counts and item limits control admission.

The resolver reports the depths of subscriptions, codec work, local requests, and verdicts
separately from mailbox occupancy. Uncached responses have their own encoding allowance equal
to the mailbox size. Cached responses and local proof lookups remain available when it fills.

A `_saturated_total` counter records transitions to a full budget. Check rejection, drop, and
busy counters too. A group or block may need more space than remains even before the budget
fills. Marshal's gauges for keys and duplicate replies sum independent allowances. One request
class can return `Busy` while another still has room.

A parked local read stays local across pruning. Exact certificate fetches share the mailbox's
target limit. Once verification starts it keeps a separate slot until completion, even when
the last caller leaves. A missing certificate cannot hold that slot.

## Steady-state resource proof

The profile checks the limits derived from the [committee and path parameters](#terminology)
before startup. The key question for each queue is what prevents a slow consumer or a faulty
peer from creating a growing backlog.

### Views and chains

- The normal window covers the current view and up to `W` earlier views, plus a bounded
  distance ahead. Each advance retires obsolete state even if leader finality stalls.
  Recovery retains the writer's larger window only until it starts the new generation.
- A producer can prepare at most one pipeline window above the higher of the certified and
  finalized heights. Speculative checks consume separate permits. Each vote can extend a
  chain by at most that chain's `e`.
- Let `w` be a chain's pipeline window. Admit remote blocks and DA votes at most `2 * w`
  heights above the higher of the durable certified tip and the newest held DA certificate.
  Keep at most two verified blocks at a height. The artifact cache has room for every chain's
  full window on top of everything the retained views can hold.
- Only the producer pools DA votes for its chain. For an uncertified header it holds the
  verified block and at most one share per signer. Within one window at or below the certified
  tip it holds at most two votes per signer and height, for different headers. Honest senders
  retry dropped publications until a certificate supersedes them.
- On payment chains, recovery keeps a window of pools above the anchor and another of
  certified headers awaiting receipts. Certificates have priority over receipts in the
  shared assembly slots.
- Each retained view holds at most two conflicting messages and a nullify share per signer, two
  leader blocks, one nullification, and one unnamed V-QC per validator. Each signer has at most
  eight early messages. A finality pool holds at most two unsettled votes per signer, however
  many certificates carry them.
- `ResourceLimits` bounds cached and future artifacts, finality pools, and the outbox. Profile
  validation reserves capacity for the live view set and quorum evidence.
- A node forwards at most one V-QC and one nullification per view it retains, and beyond its
  current view only the V-QC of a finality floor. Later exits within the future-view horizon wait
  among the bounded future artifacts. Outside that cache the node parks one verified exit, the
  furthest, with the at most `n` votes its verification expanded, but without pools or claims.
  What it proved about skipped views is two runs of views.
- Accountability claims expire with the view and certified-height windows. Producer claims
  use first-in, first-out eviction at the artifact limit. At most `n` identities can be
  quarantined.

### Publications

Exit proofs and signing reservations share `max_outbox_effects`. The forwarding index can
compact while a publication remains live. Every signing row for a producer header or DA
vote corresponds to a durable signing effect.

Own view messages remain outstanding until their view retires or a nullification supersedes
them. Allow for the larger of `W + 1` and the views still in durable state. This accommodates
a smaller retention setting on restart. Under the fault bound a nullification excludes a
conflicting L-QC. Peers can obtain that proof by forwarding or through the resolver.

DA work has three publication slots per chain height in the pipeline window, for a block,
a vote, and a certificate. A batch takes as much of each chain's contiguous run as fits.
A slow certificate on one chain therefore limits new DA signatures only on that chain.

Retries reuse a single outbox row per obligation. Indexed deadlines and a rotating tie
breaker bound the work per turn and keep later IDs from starving at a saturated clock.
Recovery reports the retained ready artifacts again before live service. Reports are best
effort and cannot hold up the protocol.

### Work and ingress

Reserve a permit and room for the result before issuing verification, application, signing,
recovery, or assembly work. Each chain has `min(w, max_verification_batch)` application
validation slots. A canceled validation keeps its slot until the plane removes the future.

Ingress and voter lanes bound items and bytes. Each ingress lane divides its budget into
`f + 1` peer shares. Even `f` peers replaying messages cannot fill the last share. Service
rotates among peers, network planes, and data chains. Each decode reserves one maximum-size
frame. Per-plane concurrency is the smallest of the group size, lane item limit, and number
of full frames the byte budget can hold, with room for at least one.

Between them, the queue from ingress to the voter holds at most one verification batch of
artifacts, plus one when a proposal brings its parent. Further traffic waits in the lanes, where
each peer's share bounds its bytes.

Consensus and certificate decodes together use at most the recommended critical worker count
minus one. Saturation pauses new reads while control messages and completions continue.
Bounded turns force a yield to the runtime.

Ingress drops a DA vote if the claimed signer differs from the sending peer. Honest validators
send their own shares directly. This stops a forged share from taking another signer's slot in
the producer's pool.

Inspection and proof service use bounded admission or backpressure. These queries cannot
accumulate in a reliable mailbox's overflow. An undrained reply holds no engine state.

### Resolution and retention

For a chain with `d = 0` and `e = 0`, a placement above all held certificates implies a
missing certificate. If the proposal anchor stays ahead for a full view, issue at most one
request for that chain. Correct voters checked the anchor and each peer retains its newest
durable certificate. Admit and verify the reply like an observed certificate.

A leader block in an observed or recovered V-QC or L-QC can also supply a certificate for a
chain with `d = 0`, even when `e > 0`. A node can therefore install the certificate after
missing the original proposal.

A request and its fetch stay open until the core no longer needs an answer. The core refuses an
answer that is invalid, or one that is valid but useless to it, such as a proof that names another
predecessor. The resolver then asks other peers under the same request, and only an invalid
answer counts against its sender. An answer without room in admission is held and offered again.

The resolver serves the highest durable DA certificate per chain. It receives the initial
set at startup and new ones after acknowledgement. Queued updates keep the highest per
chain. Queued `Retain` and `Prune` commands collapse to their final effect and go before queued
jobs. A request that ends while it is still queued leaves nothing behind. The core supplies the
prune floor and retained proofs at startup and subsequent floor advances directly.

Each retained proof shares its encoded response after the first request. Decoding, uncached
encoding, and local result construction share a worker pool bounded by the configured
strategy's manual parallelism. When it fills, only intake of more handler work pauses.
Control messages, best-effort queries, completions, and network service continue.

Retirement checks both providers and consumers of dependencies. A retained leader keeps the
parent facts it needs. Marshal can retrieve a missing historical record from peers by its
authenticated commitment.

### Journal and checkpoints

The journal bounds both command count and unsynced bytes. Each sync covers a contiguous
prefix. Urgent work arriving during a sync joins the next prefix. A work pass hands off
at most one contiguous range and starts only with a reserved command slot.

The checkpoint interval triggers a cut. A batch can cross the threshold, and the voter
drains outstanding appends before taking the snapshot. A crash before the snapshot syncs
can therefore leave more than one interval to replay. [Recovery](#startup-and-recovery)
compacts a long suffix before the next generation starts.

The cut and the request to prune take priority over new writes. Once queued, checkpoint
storage and whole-section pruning can overlap later work. Readers enforce checkpoint and
journal size limits before allocating or decoding. Invalid durable input stops startup
before the engine builds its actors.

### Marshal memory

The ordering window holds `4 * chains * max(maximum proposal depth, 1)` positions.
Every byte Marshal holds has one owner, one bound, and one event that releases it:

| Held | Bound | Released by |
| --- | --- | --- |
| Reported history records | `max_record_backlog_bytes`, at least 512 records | A cut that makes them durable |
| Reported L-QCs | 16 in the feed, which keeps the newest views, and 16 on their way to storage | A cut that makes them durable |
| L-QCs that staged payments name | One per block in the producer's pipeline | A cut that makes them durable |
| History or a proof that peers supplied | One response | A cut that makes it durable |
| Durable records and finality facts | The newest proven history, the next 32, and the 32 newest records no L-QC proves | Delivery, or their distance from it |
| Boundaries and the cuts they open | One order window waiting for dispatch and `max_pending_acks` for acknowledgement | Acknowledgement |
| Cut entries on their way to storage | One order window, and one per boundary held when it filled | A cut that makes them durable |
| Certificates being verified, read, or collected for a floor | A fixed number and `max_serving` | The answer |
| Bodies ahead of delivery or a reply, and those being read | `max_hot_bytes` and one read for a caller | Dispatch or eviction |
| Staged and fetched blocks | `max_staged_bytes` and `max_fetch_bytes` | Append |
| Encoded copies of appending blocks | 32 MiB or one block per stream | Append |
| Delivered blocks | `max_pending_acks` blocks | Acknowledgement |
| Responses being served | `max_serving` responses and blocks | Reply |

A record is charged from the report on, wherever Marshal holds it, so a proof store that stalls
stops Marshal instead of growing a queue. What is durable leaves memory unless the order is about
to use it, and is read back when the order approaches. The relay holds nothing. It publishes a
block by asking for it by digest, and custody keeps every block the engine may still publish.

Any view quorum forms its own L-QC, so a leader can have any number. All of them prove prefixes of
one order, and a newer leader's history covers everything older ones prove. Marshal therefore
stores an L-QC of a newer leader than any before, or one that reaches further for the newest
leader. The same rule holds for consensus and for peers. Closing leaders share one frozen history,
which each of their L-QCs proves in full, so they count as one leader. The first L-QC that closes
the epoch is stored even if it reaches no further, as in an idle epoch, and answers every observer
that asks for one. While the newest leader's record is missing nobody can compare its L-QCs, and
Marshal stores up to four.

A node can still fetch any identifier an honest node names, because whoever names one hands the
L-QC to its Marshal first:

- A payment names the producer's signing floor. The build request carries that L-QC, and the
  application stages it with the block, whose custody waits until both are durable. A prune keeps
  it for as long as Marshal holds a block that names it.
- An opening leader names a closing candidate. The leader and each honest voter stored it through
  `Closing::recover` before the successor opened.
- A floor or a caller names an L-QC by identifier. Marshal stores what it installs or fetches.

`Limits::memory_bound` adds these bounds and the journal buffers. `Config::memory_bound` adds the
certificates and records, whose size follows the committee. `within_memory` takes the fixed costs
first and divides the remainder among hot bodies, fetches, staged blocks, and undurable records.

Each budget must fit at least one maximum-size block or response. Raising one to its minimum
reduces the others. The total can exceed the requested budget if the fixed costs and minima
alone exceed it. Read-ahead and pinning never exceed the number of maximum-size blocks the
hot cache can hold. Indexes grow with retained records and blocks. The application bounds
that growth by pruning, and owns the blocks it queues and the answers it asks for.

### Conditions for progress

A stalled job keeps its reserved slot. It cannot create an unbounded chain of new work.
With fixed configuration, bounded application retention, and continued network, runtime,
storage, and application service, working memory stays bounded as views and blocks accumulate.

Count crashed and unavailable validators toward the total fault bound `f`. Above it the
resource ceilings still apply, but progress is not guaranteed. Liveness also requires every
correct validator eventually to take durable custody of every correct producer's block and
return `true` from `Automaton::verify`.

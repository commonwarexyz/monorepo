# WOTS+C for Multimmit

Design proposal for an opt-in suite in finite epochs. A validator registers a forest of Merkle
roots once per epoch. Every signature spends one leaf. A recipient can verify a vote directly
against the registered roots, even after missing earlier votes.

Reuse the Winternitz one-time signature (WOTS+C) implementation that Simplex uses. Give each
Multimmit validator one tree allocator for the epoch. Prepay a bounded number of attempts
in the existing journal so signing can overlap disk I/O. Reserve separate capacity for
consensus, recovery and sealing so a busy producer cannot spend the last key.

**A one-time key may enter signing at most once, across all roles, workers, restarts and
sealing attempts.** Separately, a validator may sign only the choices authorized by its
[durable consensus state](STATE_MACHINE.md#canonical-state). A fresh leaf cannot authorize a
conflicting choice.

## One vote

Consider a validator voting for availability of chain 3, height 42. The subject is the canonical
header under the DA namespace. The
[consensus signer](../../../../cryptography/wots-c/src/consensus.rs)
binds the suite, registered identity, namespace and subject into the digest. The tree label and
slot select a one-time key.

For W512, the signer searches for a salt yielding 14 nine-bit digits with sum 4900 and two
zero spare bits. Digit `d` selects the node after `d` steps of that chain. The verifier checks
the digit constraints and advances each disclosed node another `511 - d` steps. It hashes
the 14 chain tips into the candidate leaf and walks the authentication path to the registered
root, checking the slot and sibling order. The fixed sum means that increasing one digit
requires decreasing another. Disclosing two sets of nodes under one key breaks the premise
of this construction.

With `Epoch2p23Roots4096`, a signature occupies 420 bytes. The slot takes 4 bytes, the salt
and 14 nodes take 240, and the 11 siblings take 176. The signer index, subject, certificate
framing and transport headers are additional. Every validator registers 4096 roots of 16 bytes
and a 16-byte label. More roots shorten the path at the cost of a larger roster.

## What carries over from Simplex

[Simplex](../../simplex/scheme/wots_c.rs) already uses the WOTS+C certificate wrapper. Its
[voter](../../simplex/actors/voter/actor.rs) retains the local vote with the highest spent slot
through journal pruning. A late vote for an older view can set that maximum. Recovery visits
local signatures even below the replay floor. Retransmission reuses the original bytes.

Multimmit can retire signed messages in a checkpoint. It also signs several chains in parallel,
can start signing when it stages a choice, and can finish an unsigned producer header during
[sealing](../epoch/seal.rs). Scanning retained signatures misses both pruned and unfinished
work. Record an exclusive signing limit in the existing durable state. Keep the publication
barrier in [the reducer](../machine/reducer/persistence.rs).

## Registration and verification

- Add `scheme::wots_c::Scheme<P, V, E>` for identity key `P`, hash and chain variant `V`, and
  tree profile `E`. The application authenticates one `EpochRegistration` per member, checks
  the expected epoch, suite and namespace, and constructs the ordered identity-to-roots map.
  Reject missing members, duplicate identities or complete registrations, and a local tree
  that fails to match its registration. Generate fresh, independent tree material per signer
  and epoch. Never reuse a seed and label across roles in separate allocators, deployments,
  profiles or epochs.
- Reuse the WOTS+C consensus suite identifier, including the hash, chain parameters and tree
  dimensions. Expose its canonical bytes from the WOTS+C crate. Feed a distinct family tag and
  these bytes to `write_suite_id`. Bind the ordered identities and encoded labels and roots via
  `commit_suite_keys`. Stream or hash one registration at a time. Share the roster by `Arc`.
  Bind the active prefix, capacity and hard budgets to the local authority at first open.
  Check the agreed minimum capacity against each local tree. A prefix still encodes every root.
- Build all three typed role wrappers from **one** WOTS+C `Generic<P, V, E, Namespace>`.
  Add a constructor taking shared generic state to the certificate macro. Clones share the
  existing signer and subtree cache.
- Keep the current [subjects](../scheme/mod.rs) and their distinct namespaces. Ordinary
  signatures cover producer headers, leader proposals, votes and novotes. DA certificates
  require `n - 2f` and receipts require `n - f` signers. Nullifications require `2f + 1`.
  Use the existing WOTS+C bitmap certificate and count set bits after verification. For
  six validators these thresholds are four, five and three, respectively.
- Implement `certificate::Aggregator` for the ordinary wrapper. V-QCs and L-QCs carry the
  ordered list of vote signatures corresponding to the transcript. Keep the existing quorum
  and designation checks. Expose the existing crate-private list helpers through a narrow
  ALPHA macro bridge in `commonware-cryptography`, following its individual scheme.
  Keep the WOTS+C batch implementation in the WOTS+C crate.
- Require exact term count and distinct, in-range signers within each aggregate. Check
  decoding before reusing a known attestation. Skip work only for the same verified subject,
  signer and identical decoded signature. A different signature still needs verification.
  Stage each remaining term with its own identity-bound digest and roots, rolling back a
  malformed claim's partial range. Use `map_vote_batches` and `verify_votes_chunk` and
  scatter verdicts by claim in input order. Equal slot numbers across validators are normal.
  Verification never moves a local signing cursor.
- Bound lists, bitmaps and paths before allocation. Saturate the existing WOTS+C
  `max_certificate_size` multiply and add on narrow platforms. Require the enclosing checked
  frame sums to reject overflow. Test maximum proposals with an attached parent V-QC, closing
  reports and Marshal proof responses. Keep light-client multiproofs outside the hot path.

## Who can sign

The current [scheme](../scheme/generic/mod.rs) is cloneable and exposes its role handles.
A WOTS+C role with signing material would let a caller spend a slot via
`certificate::Scheme::sign` outside the journal. Keep those handles inside the signing worker.

- Expose a verifier and a separate, non-cloneable input containing the local tree and
  budgets. Opening the engine consumes the input. Resolve the local participant by matching
  the tree to the registered roots before binding the authority. Use that participant for
  the profile, import check, owner binding and resolver's local identity. A verifier's
  `me()` returns `None` even when this node has a private signing worker.
- Keep the public `Generic::new` path for verifiers and stateless signers. Reject any role
  reporting `is_stateful()` there. Use a private constructor for the three signing wrappers
  derived from one allocator after recovery. Give the rest of the engine, including
  certificate assembly and Marshal, only the verifier. Derive it by sharing the roster
  and dropping the signer reference.
- Make the [worker](../actors/voter/actor/crypto.rs) take the request and its permit by
  value. Provide a separate session for `seal_for` under the same exclusive ownership rule.
  Keep the permit and session types internal. The application owns seed custody and must
  never instantiate a second signer over this material.

## Reserve capacity before signing

Core owns the counts. Every stateful checkpoint records cumulative charges for DA per chain,
local production, view messages and recovery. Their checked sum `H` is the exclusive limit
already paid for by that prefix. Never lower any count on retirement, rebase of an opening
checkpoint, cancellation or pruning. The seal record extends the limit after signing stops.
Observers and stateless suites use their existing paths and encodings.

Use three distinct values during a live generation.

| Value | Owner | Meaning |
| --- | --- | --- |
| `H` | Durable state | Limit derived from a checkpoint and journal prefix |
| `A` | Persistence pipeline | Limit of the last acknowledged prefix |
| `I` | Core | Exclusive upper bound on slots issued in this process, including unfinished work |

At startup validate the owner, suite, budgets, checkpoint and journal. Set `I = A = H` from the
recovered prefix. Start a fresh signer at slot `H` (`recover_slot(H - 1)` for positive `H`).
Reject a signer already ahead. Only one live owner may use the private partition. A stale
backup, a second writer, or loss of the partition can reuse a key. Require non-rollback
storage and exclusive ownership. A public checkpoint cannot recover a signer.

1. **Open a generation.** Charge the number of still-live unsigned requests, plus a bounded
   lookahead, in the existing `GenerationAdvanced` event. Count individual requests in
   recovered sign effects. Publications cost zero. Use the recovery budget, reduce lookahead
   to fit, and fail closed if even the outstanding requests do not fit. Persist the chosen
   lookahead and validate it on replay. Wait for this barrier before releasing recovered work.
   A lookahead of zero is valid.
2. **Stage a choice.** Check the relevant budget before admitting work, including staged
   charges. Applying `OutboxQueued(Sign)` charges each new request once in the same transition
   that records its choice. A three-vote DA batch costs three. A novote plus nullify costs two.
   Authorize a whole effect or none. Shorten DA runs before constructing the effect, respecting
   per-chain order. Check the same bounds on replay.
3. **Issue once.** For a job of size `k`, require `I + k <= A`, then advance `I` before
   dispatch. Otherwise defer the job to its own journal barrier and force that batch forward.
   Capture the exact post-batch limit as the batch is staged. Acknowledging it advances `A`
   only to that value, never to the current staged state. Recheck liveness and generation on
   release. Bound the wait list by the outbox. Give deferred work priority in journal order
   so smaller jobs cannot repeatedly take its capacity. Release recovered and deferred jobs
   exactly once, even on a repeated acknowledgement.
4. **Sign in parallel.** Hand workers a non-cloneable permit per request bound to generation,
   effect, ordinal and immutable subject. Only the permit-consuming path can reach the private
   signer. Reserve the next unique physical slot and copy its Merkle path under the existing
   signer lock. Sign the message outside the lock. The order of physical slots can differ from issue
   order. Return results in request order. A dropped permit stays charged. A duplicate,
   partial failure or stale completion cannot authorize a second attempt or a partial
   publication. Treat a signer failure as terminal for the session.
5. **Publish.** Keep `SignedArtifacts` and every dependent publication behind the existing
   exposure barrier. A lost send reuses the durable bytes. An unresolved durable choice on
   restart is signed only under a new permit for that same choice.

The initial window lets signature computation overlap the reservation write. Each queued
request replenishes one unit only when its batch syncs. With no window, a new signature waits
for its own reservation. Neither case needs a new journal stream or one metadata write per vote.

### Why a crash cannot reuse a slot

Within one process the shared signer advances monotonically. Each physical signing attempt
consumes one issued permit, so its next slot is at most `I`, and `I <= A`. Recovery sees
at least the acknowledged prefix, possibly more after a lost acknowledgement. Therefore every
attempt before a crash used a slot below the recovered `H`. Recovering at that limit skips
unused capacity too. Track the maximum prefix by journal order, never by completion order.

For example, start at slot 4 with two prepaid attempts. A vote for a leader takes slot 4. A DA
vote takes slot 5. Their reservation batch raises `H` from 6 to 8. If both choices survive
but neither signed result does, restart at 8 and charge two recovery attempts. If both
publications survived, retransmit slots 4 and 5 and charge no replacement attempts. If the
reservation batch was lost, restart at 6 and discard the private results.

## Budget an epoch

Configure the first closing view with `Parameters::with_closing_view`. Choose a supported
`EpochConfig` and an active subtree count with `EpochTree::build_prefix`. A deployment can
use a sizing helper to turn rates and a target duration into budgets. Only integer limits
go into the signing policy. Wall time and traffic forecasts cannot affect vote validity.

For a validator that also produces, suppose 50 chains each sustain 10 blocks per second
for one hour. Allow 50% extra data traffic, 18000 normal views and 2000 closing views.

| Charge | Slots | Rule |
| --- | ---: | --- |
| DA | 2,700,000 | 54,000 per chain, independent of the other chains |
| Producer | 54,000 | One local chain, including carried headers signed anew |
| View | 60,000 | At most one proposal, one vote or novote, and one nullify per view |
| Recovery | 32,000 | Lookahead per generation and unfinished requests reissued |
| Seal | 4,000 | Missing original producer signatures, including interrupted attempts |
| Total | 2,850,000 | 1392 active subtrees of 2048 leaves each give 2,850,816 slots |

The examples are planning inputs. Set the first closing view to 18001 for this plan.
Validate the checked sum against actual `max_slots()` before binding. Keep the seal allowance
at least as large as the maximum outstanding native producer reservations under the carry
horizon, and budget repeated attempts. Budget recovery for the sum of pending requests and
lookahead over all anticipated generations, including the first boot. Neither reserve borrows
from view capacity. Reject zero or excessive subtree counts before calling `build_prefix`.

Prepare the next subtree in bounded batches on a shared CPU worker. The existing signer
also does catch-up work under its lock if preparation falls behind. Measure that wait at
subtree boundaries. Expose remaining slots by budget, slots skipped at recovery, and time
waiting for durable permits so operators can distinguish preparation lag from storage lag.

At a data cap, pause just the affected chain's new DA reservations or local builds. Do not
consume an offer, create a new obligation or spin the scheduler. Continue resolution,
verification, certificate assembly and view work. On closing entry, preserve the existing
fence against new data choices and include already reserved DA votes in reports. Never move
the closing view based on a local counter. When a required control action cannot fit, stop
signing and surface a distinct exhaustion outcome. A partial batch is never a valid fallback.
Verification and archival service need no signing slots.

A finite tree supports a finite number of attempts. Repeated timeouts can extend closing
indefinitely. Progress requires enough capable honest signers for each relevant quorum,
including the successor handoff. Even one exhausted honest validator can prevent progress
if all faulty members withhold votes. A deployment that requires progress beyond this
budget needs a separately authenticated refresh path independent of the stalled committee.

## Seal and rotate

Drain workers and revoke the live session before opening the old partition for sealing.
Use the same recovered prefix and the existing carry filter in `seal_for`. Keep DA choices
as vetoes and retain original producer envelopes. A seal cannot sign a new choice.

1. Under the authority record's owner, checkpoint, frozen digest and journal cursor, let
   `B` be the greater of the recovered limit and any previous fenced seal limit. Count
   `m` missing native producer envelopes. Check the cumulative seal allowance, export
   limits, key availability and tree capacity before updating the record.
2. Before signing, sync `Fenced` with the new exclusive limit `B + m`. Resume the private
   signer at `B` and issue only those `m` permits. A retry after a crash starts beyond
   the last durable fence, even if that attempt produced no visible signature. A failed
   mutable write terminates the instance. An insufficient reserve leaves the signer offline.
3. Sync `Complete` with the cumulative export and permanent tombstone. Return the stored
   export on retry without signing. Preserve the keyless path when no signatures are missing.
   The successor imports locks and envelopes by producer identity and uses a fresh tree.
   Validate carried envelopes with the original verifier. Never transfer private slots or
   turn prior DA choices into new votes.

Use a versioned, bounded stateful checkpoint extension and fenced-record encoding. Validate
the count vector against the configured chains, the budget totals against the owner binding,
and retained local slots against the appropriate limit. Reject missing or inconsistent
state for an existing signer. Only an explicit first initialization can start from zero.
Keep the stateless paths byte-compatible and charge no per-request storage for slots.

## Acceptance criteria

- Compare mixed WOTS+C claims to individual verification under sequential and parallel
  execution. Include shared subjects, duplicate signers, malformed last terms, mismatched
  known terms, overlapping roots, wrong epochs, identities, slots and paths. Pin codec
  fixtures and checked bounds on 32-bit and 64-bit platforms.
- In the deterministic runtime, instrument the signer at entry to private-key use. Across
  the entire trace, assert uniqueness of `(tree, slot)` including unpublished attempts.
  Crash around every append, sync, acknowledgement, checkpoint, prune, generation and seal
  fence. Delay a lower slot past a higher one, cancel half a batch, repeat an acknowledgement,
  retire an in-flight effect and lose the final send. Assert byte-identical retransmission.
- Exhaust tiny trees during a DA burst, paired timeout, restart and interrupted seal.
  Check exact fit, one short, zero lookahead and a batch larger than the window. Keep honest
  chains and view progress live within their budgets. Demonstrate explicit failure past them.
- Exercise disjoint committees and return of an offline signer across FN-DSA, WOTS+C and
  ML-DSA epochs. Check payment receipts, original envelopes, candidate acquisition, restart
  and Marshal replay. Add a model-based signing-budget oracle to the existing fuzz harness.
- Measure tree build time, roster bytes, steady and boundary signing latency, verifier
  throughput, journal stalls and peak memory. Compare with FN-DSA under identical traffic
  and injected stalls. Use `prepare_next_subtree` in bounded CPU batches. Measure p99 view
  latency with a saturated DA lane and a late background builder. Test stateless throughput
  and existing conformance fixtures for regressions.

Land the role and verification adapter first, then the guarded engine and seal paths, then
the recovery and performance evidence. Enable stateful signing only once both live and seal
issuance enforce the same limit.

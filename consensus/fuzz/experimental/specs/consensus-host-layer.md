# Consensus harnesses on one host per validator

This note covers the consensus host layer
(`consensus/fuzz/experimental/core/src/hosts.rs`, `Cluster`): one simulated
machine for the simulated network and the harness, one for each validator, a
crash barrier between a host crash and the simulated network, and crash and
restart helpers with a torn plan per host. Its first fuzz target is
`exp_simplex_cert_mock_chaos_hosts` (`simplex-chaos-on-hosts.md`); the targets
that will follow are listed under "Follow-up".

## Decision

Decision, 2026-12-20: consensus harnesses can lay a run out over the hosts of
the deterministic runtime (`deterministic::Runner::orchestrate`). The simulated
network and the harness tasks that must outlive a crash (monitors, schedulers,
fault drivers, reporters) run on one host that never crashes; each validator,
with every component that holds its sender or receiver, runs on a host of its
own. A validator crash is `Host::crash` behind
the crash barrier; a restart is `Host::restart` with fresh channels. The
runtime tears the crashed host's unsynced writes itself, under a plan drawn
with the single-node crash classes. `TornCrash::draw` keeps its own odds for the
drivers that crash a whole runtime. No existing
target changes behaviour or input decoding.

## Why hosts

A single-node crash in today's drivers aborts the node's engine and
application handles inside one runtime. Three things escape that abort:

1. **Tasks the harness does not track.** A task a component spawned on the
   node's context keeps running after the abort; on a host, `Host::crash`
   aborts every task the host owns.
2. **The storage the crash leaves.** An abort leaves the node's unsynced
   writes to the next open, which keeps or discards each open's writes whole
   (`FaultConfig::reopen_flush_rate`). A host crash settles the host's storage
   under its fault policy (`HostState::settle_storage`), as a crash of a whole
   runtime does, and touches no other host's storage. The single-node tear
   (`single_node_tear.rs`) computes a torn image from a shadow instead; a host
   crash needs no shadow.
3. **Metrics and handles.** A restarted host starts a fresh registry and
   fresh storage handles, so a read of the journal after the restart never
   finds the previous incarnation's handle open (`BlobAlreadyOpen`).

## Layout

| Host | Address | Runs |
|---|---|---|
| Simulator | `SIMULATOR` (`10.0.0.1`) | The simulated network (`start_network`), every reporter, monitor, scheduler and fault driver. Nothing here holds a validator's sender: only the barrier control does, on purpose, to show that such a clone stays silent |
| Validator `i` | `validator_ip(i)` (`10.0.1.(i+1)`, up to `MAX_VALIDATORS`) | The engine and application of validator `i`, its storage, and every component that holds its sender or receiver: the channel registration, the pacing wrapper of `clog::wrap`, and later splitters, slow and clog wrappers and Byzantine forwarders |

`Cluster::start` draws the keys on the simulator host, starts the network
there, creates one host per validator, registers channels 0, 1 and 2 of each
validator on the validator's own host (`utils::register`, so receivers go
through `clog::wrap` as in `setup_network`), and links every pair with
`default_link`. It attaches no clog, slow, gray-failure or rollback plan. A
clog hold must exist before a receiver is wrapped, and `start` wraps every
first receiver before it returns, so a hold attached after `start` reaches only
the receivers that restarts register later. `Cluster::start_with_hook` takes a
hook that runs on the simulator host's root context, with the validators' keys,
after the network starts and before the first registration and link: a clog
plan, slow links or a pair hold attached there reaches every receiver the
cluster wraps and every link it installs, at the start and after each restart
and `relink` (`a_hook_reaches_the_first_and_the_restarted_channels`). `start`
is `start_with_hook` with a hook that does nothing.

A reporter that a validator's restart keeps must live on the simulator host:
the mock reporter samples the context it was created with, and a crashed host's
context panics when sampled. `build_validator_with_reporter(Some(reporter),
..)` takes such a reporter. The mock relay that carries proposal payloads
between applications stays a shared in-memory object, as in today's harnesses:
it models the application's out-of-band broadcast, and a crashed application's
receiver is dropped with its host.

## The crash barrier

`Host::crash` does not reach the simulated network, which runs on the
simulator host. Without more, the network keeps the crashed validator's
registration, its peer sets and its traffic in flight:

- messages the validator sent before the crash keep landing after it;
- the other validators' senders still accept it as a recipient;
- a clone of its sender held outside its host still sends as the validator;
- with links longer than the downtime, the next incarnation receives
  messages sent before its restart.

`Cluster::crash_now` crashes the host and, in the same step with no `.await`
between, calls `Control::reset_peer_sets` for the validator. When the network
handles the reset, which it queued in that step, it delivers what is due,
discards the traffic in flight to and from the validator, and disconnects it;
everything it delivers was sent before the crash. The validator then tracks no
peer set, and two peers connect only when each tracks the other. A message that
reached a survivor's mailbox before the crash stays there and can be read after
it.

`Cluster::restart` restarts the host, registers channels 0, 1 and 2 again,
which replaces the validator's mailboxes and revokes every sender of those
channels from the previous incarnation (its sends return no recipient), and
tracks the validators' peer set again through the validator's own manager
(`Control::manager`); it then reads the peer set back through the same manager
and panics unless the validator tracks it. The next incarnation therefore
receives only messages sent after its restart, and nothing it did not send
itself leaves in its name. A channel the caller registered through `oracle()`
keeps its old sender until the caller registers it again.

One network operation undoes the barrier while the host is down, and a caller
must not issue it then: a network-wide `Oracle::manager().track(id, ..)` tracks
the set for the down validator too (its reset tracker accepts any id), which
makes it connectable again, and a retained sender of it works.

Call `crash_now` and `restart` from the orchestration future or from a task on
the simulator host. `Host::crash` panics when called from a task of the host it
crashes.

### The barrier control

The layer's first control, `the_barrier_isolates_a_crashed_validator`, runs
the barrier on the layer's own setup: four validators, each sending to all
(`Recipients::All`) on channel 0 every 10 ms over links with no jitter, and
validator 2 also sending to validator 1 alone (`Recipients::One`); validator 0
reads its mailbox only from 1.5 s on; validator 1 crashes at 1.005 s (half a
period off the send grid, so no message falls due within a few executor cycles
of the crash) and restarts at 2.005 s; a clone of validator 1's sender, taken
before the crash and held on the simulator host, sends to every other validator
by name (`Recipients::Some`) from the crash on. A sender resolves `All` from its
own peer list, but passes `One` and `Some` to the network, so the two named
streams reach the network's own connectivity check. The control runs with links
of 200 ms and of 1.5 s; constant assertions keep the first short enough for
messages to fall due before the crash, the second longer than the downtime,
and validator 0's first read after the crash. The downtime runs from the crash to the call of `restart`, so a
message sent once the restart has begun and read by the new incarnation is
legitimate, however many executor cycles the restart takes. The pure check
(`check_barrier`) first requires that the run reached every class it judges
and that the restart reconnected the validator, then judges; each failure
message names every count that failed:

| Count | Required |
|---|---|
| Sends of validator 1 accepted before the crash and due after it | more than 0 (`BARRIER blind`) |
| Sends to validator 1 alone during the downtime that their sender accepted | more than 0 (`BARRIER blind`) |
| Sends of the clone during the downtime that its sender accepted | more than 0 (`BARRIER blind`) |
| Messages the restarted validator read that others sent at or after its restart | more than 0 (`BARRIER blind`) |
| Messages of the restarted validator that others read | more than 0 (`BARRIER blind`) |
| Sends to all by the other validators during the downtime that accepted another survivor | more than 0 (`BARRIER blind`) |
| Messages validator 1 sent to validator 0 that fell due before the crash, with the 200 ms link | more than 0 (`BARRIER blind`) |
| Messages validator 1 sent before the crash that fell due after it, read anywhere | 0 |
| Sends to all by the other validators during the downtime that accepted validator 1 | 0 |
| Messages of the clone read anywhere (all sent at or after the crash) | 0 |
| Messages read by the restarted validator that were sent before its restart | 0 |
| Messages validator 1 delivered to validator 0 before the crash and validator 0 read after it | equal to the number delivered (above zero with the 200 ms link) |

The clone's messages stay unread for two reasons: during the downtime the
network refuses them (no pair with validator 1 is connectable), and after the
restart its sender is revoked. A restart that skipped the re-track would leave
the validator silent and fail the two reach counts of the restarted validator
(`restarted_read`, `restarted_heard`).

Measured on the current tree (seed 1):

| Run | In flight | Accepted while down | Clone read | Before restart | Delivered (read / due) |
|---|---|---|---|---|---|
| Barrier, 200 ms | 0 | 0 | 0 | 0 | 71 / 71 |
| Barrier, 1.5 s | 0 | 0 | 0 | 0 | 0 / 0 |
| No barrier, 200 ms | 60 | 300 | 300 | 80 | 71 / 71 |
| No barrier, 1.5 s | 273 | 300 | 300 | 600 | 0 / 0 |

The reach counts were above zero in every run: in-flight sends 20 (200 ms) and
91 (1.5 s), sends to validator 1 alone 100, clone sends 100, reads by the
restarted validator 396 (400 without the barrier), reads of it 297, survivors'
sends to all during the downtime 300. The restart
began at 2.005 s and returned at 2.012 or 2.013 s. The 1.5 s arm has no message
due before the crash (the first send leaves at 100 ms) and is exempt from the
delivered guard; the 200 ms arm covers the delivered count.
`a_crash_without_the_barrier_is_caught` is the planted control: the same runs
with a crash that skips the reset must fail the check with `BARRIER violated`,
and the message must name each of the four counts the barrier keeps at zero.
`the_barrier_counts_split_at_the_crash_and_the_restart` checks the counting on
hand-written traffic at the boundaries: a message due exactly at the crash is
delivered, a send exactly at the restart is outside the downtime.

## Crash and restart helpers

| Helper | Does |
|---|---|
| `crash(i)` | Waits the plan's wait on the world clock, then `crash_now(i)` |
| `crash_now(i)` | `Host::crash`, then `reset_peer_sets` for validator `i`, with no `.await` between; false if the host was down |
| `restart(i)` | `crash_now(i)` if up; `Host::restart`; draws and arms the next plan; registers channels 0 to 2; re-tracks the peer set and checks it; returns the new channels |
| `arm(i, plan)` | Arms a chosen plan in place of the drawn one |
| `node(i)`, `harness()` | The running root context of validator `i`, and of the simulator host |
| `relink(link)` | Sets every directed link between validators |

A caller drives the engine around them: after `crash`, await the engine and
application handles (the crash aborted them) and mark the validator crashed;
after `restart`, read the journal, judge it, rebuild the engine on the new
channels and adopt it (`ManagedValidator::adopt`).

## The torn plan per host

Each validator host carries a `TornCrash` plan, armed on its own storage
(`TornCrash::arm`, `Context::storage`). A write takes the fault policy armed
when it is issued, and `Host::restart` keeps the host's fault config, so the
layer draws and arms the plan of the next crash at the start and at every
restart: every write of an incarnation carries the policy of the crash that
ends it, and no policy of an earlier incarnation survives a restart. This is
what `torn_crash::run` does when it resets the config after a runtime crash.

`draw_plan` draws from a stream the caller supplies (`Cluster::start` takes a
`FuzzRng`):

| Class | Odds | Plan |
|---|---|---|
| Clean | 1 in `CLEAN_CRASH_ODDS` (4) | `torn = false`, retention 0: the default config, every unsynced byte is lost |
| Whole | 1 in `WHOLE_CRASH_ODDS` (4) | retention 100: every unsynced byte is kept |
| Torn | the rest (1 in 2) | retention 0 to 100 |

Every plan keeps a scattered subset of each unsynced write
(`PartialWriteMode::Subset`) and draws a wait of 0 to `yielding_sync::turns()`
ms before the crash, which at one millisecond per executor turn lands the crash
at a drawn point of the syncs in flight (the suspended syncs of
`yielding_sync`).

These are the class odds of the single-node tear, so a driver that moves from
the single-node tear to hosts keeps its odds of clean, whole and torn crashes;
the torn images themselves differ, as below.
`TornCrash::draw` keeps its own two-way draw (clean 1 in 4, torn otherwise)
for the drivers that crash a whole runtime, also in `Subset`.

The runtime's tear differs from the single-node tear in two ways:

1. **No unsynced resize is kept.** The runtime keeps an unsynced resize only
   through a resize fault config, which also makes resizes fail; the plan arms
   none, so every unsynced resize is lost. The single-node tear can keep one
   (`TearPlan::resize_retention`).
2. **No prefix plan.** The runtime's `Prefix` keeps bytes until the first
   failed draw at the plan's retention `r`, a run of `r / (100 - r)` bytes on
   average (1 at 50, 99 at 99), so only retention 100 keeps a long prefix; the
   single-node tear cuts at a uniform point in `0..=len` instead. Storage
   behind the paged writer, which rewrites a page from its start and resubmits
   the page's durable prefix byte for byte, almost never sees such a run change
   a durable byte (`simplex-chaos-on-hosts.md`, calibration), so the layer
   draws only `Subset` plans.

Neither the plan nor the layer waits for an unsynced write before a crash
(the single-node tear's `target_unsynced`): the crash tears whatever is
pending when it lands.

A cluster refuses to start inside a `single_node_tear::scope`: the scope's
shadow names blobs without their host, and a tear from it would tear a host's
storage a second time.

Arming a plan replaces the host's whole fault config (`TornCrash::arm`), as in
the drivers that crash a whole runtime, so a storage config set on the runner
does not reach a validator host.

## Journal and metrics reads

| Read | Use |
|---|---|
| `image(i, partition, name)` | `Host::logical_blob`: a blob's durable bytes, on a crashed host (the crash image) or a running one; none when the blob is missing or its header does not resolve |
| `storage_audit(i)` | `Host::storage_audit`: a digest of the running incarnation's storage, or of the crash image while the host is down |
| `journaled_votes(i, scheme, partition, read)` | `journaled_votes` on a `durability` child of the restarted host's context, with the validator's `public_key` attribute, before the restarted engine opens the journal |
| `metrics()` | The encoded metrics of the simulator host and every running validator host, joined (`join_metrics`) |
| `metrics_of(i)` | One running host's encoded metrics |

Each host has a registry of its own, and engine metrics are labelled by public
key, so the line-scanning oracles that read a metrics string
(`state_bounds::gauge`, `progress::voter_gauges`) read the joined text as they
read one registry. The joined text is not one valid OpenMetrics exposition:
each host's part keeps its family lines and its `# EOF`, so a standard parser
may stop after the first host and should read each host's encoding instead
(`metrics_of`). A metric that every host registers under the same name and
labels, such as the runtime's own, appears once per host and is ambiguous in
the joined text; only metrics labelled per validator are safe to read there. A crashed host
contributes nothing: its registry is gone, and its restart starts an empty
one. The journal read carries a `public_key` attribute, so the reads of
different hosts stay apart in the joined text.

The durability oracle runs unchanged on the journal read. The host smoke
crashes and restarts one validator twice; after each restart it checks every
vote and certificate the validator reported against the read
(`durability::check_reported_durable`), and the second read is judged against
the first (`ManagedValidator::advance_journal_frontier`, which only records
the first read).

## Determinism

A run on hosts is a function of the seed and the plan stream: hosts are
created in a fixed order, the plan stream is the caller's, and every crash and
restart is a step of the orchestration future. `a_barrier_run_replays_exactly`
runs the barrier scenario twice and compares the traffic logs and the auditor
state; `a_validator_restart_replays_exactly` runs the smoke twice and compares
the auditor state.

## Verification

| Test | Kind |
|---|---|
| `the_barrier_isolates_a_crashed_validator` | Barrier control (counts above) |
| `a_crash_without_the_barrier_is_caught` | Planted control: failure prefix and the names of the four counts the barrier keeps at zero |
| `the_barrier_check_flags_every_count_and_every_blind_run` | Pure: each judged count alone fails the check with `BARRIER violated`, each reach count at zero with `BARRIER blind`, each naming the count; nothing delivered fails as blind with the short link and passes with the long |
| `the_barrier_counts_split_at_the_crash_and_the_restart` | Pure: the counts of hand-written traffic at the boundaries |
| `a_cluster_refuses_a_single_node_tear_scope` | Planted control: failure prefix only |
| `validator_hosts_have_distinct_addresses_apart_from_the_simulator`, `crash_classes_have_their_documented_odds`, `drawn_plans_stay_within_their_bounds`, `joined_metrics_keep_each_hosts_samples` | Pure |
| `a_crash_keeps_what_the_hosts_plan_allows_and_nothing_else` | Pure, a scripted storage program with no timing: under clean, whole, prefix and subset plans the synced block survives, the tail holds only the unsynced write's bytes or zeros, a prefix tail is unbroken, the crash image equals what the restarted host reads, and the other host's storage is unchanged; each holds for every draw of the runtime |
| `a_restart_arms_the_next_plan` | Pure, a scripted program with no timing: the armed write policy matches the drawn plan at start and after a restart |
| `a_hook_reaches_the_first_and_the_restarted_channels` | Hook control, a probe run with no engines, driven by events rather than times: a slow plan attached in the hook gives the initial links their classes, and a clog plan attached there holds a probe to the held validator before its crash and another after its restart, until the release hands the second probe to the restarted incarnation |
| `a_barrier_run_replays_exactly`, `a_validator_restart_replays_exactly`, `a_hooked_run_replays_exactly` | Repeatability |
| `validators_crash_and_restart_on_their_hosts` | No-panic smoke: four Simplex engines, suspended syncs, two crash and restart cycles of one validator under drawn plans, journal judged on the restarted host each time, engine rebuilt, joined metrics read for every validator |

## Cost

Measured on one machine with the test profile (unoptimized, as `just test`
builds), 30 runs per arm and round, seeds 100 to 129. The same Simplex
workload in both layouts: four certificate-mock engines with default links,
suspended syncs, reporters as in the smoke, 10 s of simulated time.

| Arm | Wall time per run (two rounds) |
|---|---|
| One host (`Runner::start`, today's layout) | 197 and 208 ms |
| One host per validator, no crash | 213 and 218 ms |
| One host per validator, the smoke: two crash and restart cycles, journal reads and durability checks, 17 s simulated | 321 and 322 ms |
| Barrier run, 200 ms links (3.2 s simulated) | 33 and 34 ms |

The layout costs 5 to 8 % per run. The
two arms differ by the extra hosts and by the armed write policy, which
records each unsynced write for the crash to settle; the measurement does not
split the cost between them. Per simulated second the smoke costs no more than
the run without a crash (19 against 22 ms), so a crash and restart adds no
measurable cost. The fourteen tests of the module run in 0.76 s together under
`just test` (the slowest, the smoke's replay test, 0.76 s).

The targets on the layer measure their exec/s against their single-host
versions; for Chaos see `simplex-chaos-on-hosts.md`.

## Follow-up

These steps build on the layer; each comes with its own spec and controls.

1. **Simplex Chaos on hosts.** Done: `exp_simplex_cert_mock_chaos_hosts`,
   see `simplex-chaos-on-hosts.md`. It keeps Chaos's own durability check
   (`check_reported_votes_durable`), so the conversion of a mock reporter's
   records for `check_reported_durable` stays in the host smoke, the crash
   classes keep their copy in `hosts.rs`, and `durability.rs` and
   `single_node_tear.rs` stay unchanged.
2. **Marshal on hosts.** The disrupter crash targets (standard and coding) and
   the store harness, where a crash takes the whole stack and the recovery
   bracket runs over torn archives and journals.
3. **Bandwidth limits.** Per-peer caps and backlog limits of the simulated
   network as a separate fault axis, lifted at GST; independent of hosts.
4. **Glue restarts on hosts.** The Glue restart target, which keeps its own
   copies of the core helpers.

## Out of scope

- Production crates. The layer uses the runtime's host API and the simulated
  network's `reset_peer_sets` as they are.
- The socket network of the runtime (`World::network`): consensus harnesses
  keep the simulated message network.
- Crashing the simulator host.

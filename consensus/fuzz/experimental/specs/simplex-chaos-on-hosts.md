# Simplex Chaos on hosts

This note covers the fuzz target `exp_simplex_cert_mock_chaos_hosts`
(`consensus/fuzz/experimental/simplex/src/chaos/hosts.rs`, `Hosts`, `run`;
entry point `fuzz_chaos_hosts` in `consensus/fuzz/experimental/simplex/src/lib.rs`)
and the split of the Chaos runner it shares with `exp_simplex_cert_mock_chaos`
(`consensus/fuzz/experimental/simplex/src/chaos/runner.rs`, `Crashes`,
`episode`, `pin_input`). It is the first target on the consensus host layer
(`consensus/fuzz/experimental/core/src/hosts.rs`, `Cluster`; design:
`consensus-host-layer.md`).

## Decision

Decision, 2026-12-20: the Chaos episode also runs with every validator on a
simulated machine of its own. Kill and Reload crash the validator's host behind
the crash barrier, the runtime tears the host's unsynced writes under a plan
drawn per crash, and Start and Reload restart the host on that storage. The
schedule, the pacing and every check are the code of Chaos, unchanged. The new
target decodes the same input as `exp_simplex_cert_mock_chaos`;
`exp_simplex_cert_mock_chaos` and every other target keep their decoding and
behaviour.

## What the target adds over Chaos

| | `exp_simplex_cert_mock_chaos` | `exp_simplex_cert_mock_chaos_hosts` |
|---|---|---|
| Layout | one runtime, one context tree | a simulator host (network, reporters, episode loop) and one host per validator |
| Crash | abort of the engine and application handles | `Host::crash`: every task of the host stops, including any the harness does not track |
| Network at a crash | registrations and traffic in flight stay until the restart re-registers | the crash barrier (`Cluster::crash_now`): traffic in flight to and from the validator is discarded, it is disconnected, and its senders are revoked at the restart |
| Torn writes | the single-node tear (`single_node_tear.rs`, `Tears`): an image computed from a shadow after the abort | the runtime's own settle of the host's storage under the host's armed plan (`HostState::settle_storage`) |
| What a crash can tear | the voter journal partition | everything the host wrote since its last sync |
| Before the crash | waits for an unsynced write when the plan targets one (`wait_for_unsynced`) | waits the plan's drawn 0 to `yielding_sync::turns()` ms, then crashes on whatever is pending |
| Unsynced resize | can be kept (`TearPlan::resize_retention`) | always lost (the plan arms no resize fault) |
| `Prefix` mode | cut at a uniform point of the write | not drawn: the runtime's prefix is a run of kept bytes, ended by the first failed per-byte draw, which below retention 100 almost never changes the journal (below) |
| Runtime deadline | `runner::runtime_deadline(steps, window_scale)`, plus `STORAGE_IO_EXTRA` under a storage fault plan and `rollback_extra` under an armed rollback | the same deadline: a host crash waits at most `SYNC_SUSPEND_TURNS` ms, less than the tear wait (`single_node_tear::UNSYNCED_WAIT`) the deadline allows for each crash |
| Storage a storage fault plan reads and flips while its victim is down | a child of the episode's context | the victim's own host, opened for the visit only and crashed again after it (`Crashes::storage`, `Crashes::release`, below) |
| Storage latency | one episode in four, under a plan drawn from the runtime tape (`storage_latency::scope` in `runner::run`, B37 of `COMPONENTS.md`) | none: no storage operation waits a sampled delay |
| Late engine timers | one episode in four, under a plan drawn from the runtime tape (`late_timers::scope` in `runner::run`, B35 of `COMPONENTS.md`) | none: every engine timer wakes at its deadline |

Both draw clean, whole and torn crashes with the same odds (clean 1 in 4,
whole 1 in 4, torn 1 in 2); see "The torn plan per host" in
`consensus-host-layer.md`. The torn class does not reach the voter journal
the same way, though. The paged writer under the journal rewrites a whole
physical page from its start and resubmits the page's durable prefix byte for
byte (`runtime/src/utils/buffer/paged/mod.rs`, module docs), so a write
changes durable bytes only past that prefix. A `Prefix` plan below retention
100 keeps a short run from the start of the write (on average
`r / (100 - r)` bytes), which almost never gets past the durable prefix: such
a crash leaves the journal as a clean crash does, so the host layer draws only
`Subset` plans, and the crashes that change the journal come from them and from
whole plans. A
whole plan keeps every pending write in full, so it cuts no record. A record
cut at one point comes from a `Subset` plan that keeps the new bytes of one
page write and loses part of a later one, which needs a high retention; the
drawn plans rarely give it, so this class stays the job of the single-node
tear in `exp_simplex_cert_mock_chaos`. This holds for every driver on
`Cluster` whose storage goes through the paged writer.

## The shared episode

`chaos::runner::episode` is the whole episode after setup: the fault loop with
its step jitter, the finishing phase that drains every pending heal,
`clog::release_all`, the terminal liveness gate, the settle window, the full
safety suite and the honest-block check. It returns the auditor state. It
enacts `Kill`, `Start` and `Reload` through a `Crashes` backend and every other
action and check itself. The backend also gives the storage fault plan a
context on the storage of a victim that is down (`Crashes::storage`) and
ends that visit (`Crashes::release`).

- `Tears` is the backend of `exp_simplex_cert_mock_chaos`. Its `kill`,
  `start`, `reload_crash` and `reload_restart` make the calls the three arms
  of `enact` made before the split, in the same order (`Tears::plan`,
  `crash_stop` or `abort_tasks`, `Tears::tear`, `restart_durable`); a
  `Reload` is `reload_crash` then `reload_restart`, so the storage fault plan
  can end the victim's incarnation between the two. `start` first forgets the
  partition's tear shadows (`ShadowStorage::forget`): after a kill the tear
  already took them, and after a storage fault stop, which tears nothing,
  the restart check's raw opens settle their unsynced writes. Its `storage`
  is a child of the episode's context, since every validator's storage is
  the runtime's, and its `release` does nothing.
- `Hosts` is the backend of the new target.
- `pin_input` pins the five input fields every Chaos episode, in one runtime
  or on hosts, overrides: N4F0C4, connected at setup unless a fault profile's
  cut is admitted next (`admit_profile`), no degraded network, every node
  certifies, and the channel cut narrowed to the three P2P channels
  (`ChannelCutPlan::for_p2p_only`).
- `admit_profile` admits the fault profile of both layouts and arms its
  budget and families.
- No engine timeout is shared between the layouts or between engines: each
  engine, in one runtime or on hosts, is built with its validator's own
  settings (`FuzzInput::node_config`, below).

The split keeps `exp_simplex_cert_mock_chaos` identical. For 32 inputs decoded
from fixed byte strings, run through `run_with` under the scopes of `run`, the
auditor state and the decision log of every episode are byte for byte the same
before and after the split (153 crash actions in all). The comparison is
evidence for the change, not a test.

## Layout

| Host | Runs |
|---|---|
| Simulator | the simulated network and its oracle; one `RecordingReporter` per validator, created on a `reporter` child of `harness()` with the validator's `public_key` attribute, auditing with the validator's elector at the validator's own lookahead, and kept across every incarnation; the episode loop on a `chaos` child of `harness()`: schedule, jitter, connectivity changes, finalization clock, liveness gate and checks |
| Validator `i` | the engine and application, on a `validator` child of `node(i)`, with the validator's own settings; channels 0, 1 and 2, whose receivers sit behind the episode's channel cut gate; the voter journal in the partition named by the validator's public key |

A reporter samples its context, and a crashed host's context panics when
sampled, so the reporters live on the simulator host.

## The crash and restart path

`Kill(i)`:

1. Take validator `i`'s armed plan and wait its wait on the world clock.
2. Snapshot the durable bytes of every blob of the voter journal partition
   (`Context::logical_blob`). Simulated storage completes the scan in one
   poll, so nothing runs between the snapshot and the crash.
3. `Cluster::crash_now(i)`: `Host::crash` and the network reset of the
   validator's peer sets in one step. It must report the host was up.
4. Await the engine and application handles, which the crash aborted
   (`lifecycle::abort_tasks`), and mark the validator crashed.

`Start(i)`:

1. When validator `i` has no crash pending, because its engine stopped on a
   storage failure without a crash, the steps of `Kill(i)` first.
2. `Cluster::restart(i)`: `Host::restart`, which keeps the host's storage as
   the crash, or the end of a visit to it (below), settled it; the next plan
   is drawn and armed; channels 0 to 2 are registered again; the validator's
   peer set is tracked again and checked.
3. Compare the restarted host's durable journal bytes with the snapshot and
   push the crash's line to the decision log (below).
4. `check_durable_restart` on the restarted host's context, before any engine
   opens the journal.
5. Build the next incarnation on `node(i)` with `Simplex::restart_scheme`, the
   validator's own settings, the new channels behind the channel cut gate and
   the retained reporter; `adopt` it and stamp the reporter with the new
   generation.

`Reload(i)` is `Kill(i)`'s crash, `CHAOS_RESTART_DOWNTIME` on the simulator
host's clock, then `Start(i)`. Chaos judges a reloaded journal before the
downtime and the hosts target after it: the storage of a down host is read on
its restarted host, and no task of the host runs while it is down, so the
journal it reads is the one the crash left.

`Crashes::storage` for a down validator `i` opens its host for a visit to its
storage (`Cluster::open_storage`): the host restarts with no channel, no peer
set and no task, under a clean plan (`VISIT_PLAN`) that the plan stream does
not draw, and the call returns a `storage` child of the host's context. The
storage fault plan reads and flips the journal there, and `Crashes::release`
then crashes the host again behind the barrier (`Cluster::close_storage`),
which keeps what the visit synced. The validator is unreachable throughout
and down after the visit, whether a `Start(i)` follows or it stays down to
the end. The crash line of a `Start(i)` after a visit compares the snapshot
of the last `Kill(i)` with the storage as the visit left it.

The crash and restart futures are boxed (`Box::pin`): nested in the episode's
and the cluster's futures they pass the compiler's layout depth.

## The torn plan per crash

- The plan stream is a `FuzzRng` over the input's runtime tape with each byte
  XORed with `TEAR_TAG`, the stream Chaos's single-node tears draw from. A run
  never uses both: `hosts::run` holds no tear scope, and a cluster refuses to
  start inside one.
- `Cluster::start` draws each validator's first plan, and every restart draws
  and arms the next (`draw_plan`, with `yielding_sync::turns()` as the bound of
  the wait), because `Host::restart` keeps the fault config. A visit to a
  down validator's storage (`Crashes::storage`) draws none. Plans are drawn in
  the order of the restarts, so a saved input replays the same plans.
  `draw_plan` draws in `PartialWriteMode::Subset`, as `TornCrash::draw` does,
  and `TornCrash::draw` keeps its own odds for the drivers that crash a whole
  runtime.
- Each crash pushes one line to the decision log, written at the restart that
  judges it: `crash node=<i> plan=<plan> blobs=<n> changed=<n>`, where `blobs`
  counts the journal's blobs after the restart and `changed` those whose
  durable bytes the crash changed, that is, in which it kept part or all of a
  write no sync covered. With `CONSENSUS_FUZZ_LOG` set, the log is printed on
  a panic, and each crash line is also printed on standard error, prefixed
  `chaos: `, when it is written. A clean plan keeps nothing unsynced, so its
  crashes show `changed=0`. A changed blob is not always a torn record: the
  paged layer ignores the bytes of a page whose checksum does not match, and a
  whole plan keeps complete records.

## The input's faults on hosts

Every extension of the Chaos tuple applies on hosts as it does in Chaos
(`hosts::run_armed`, the arming of Chaos's `run_armed` on a `Cluster`):

| Extension | On hosts |
|---|---|
| Knobs and heterogeneous settings | every incarnation, the first and each restarted one, is built with its validator's own settings (`FuzzInput::node_config`): the knobs' leader and certification timeouts and engine settings (`EngineSettings::from_knobs`), the lookahead, the forwarding policy and the handoff decision. The stall timeout is drawn above every engine's certification timeout (`max_honest_certification_timeout`), and the static handoff decision of each engine is recorded for the checks (`arm_per_node_handoff`) |
| Congestion | applied once the cluster is linked (`congestion::apply`); a plan with unclog bursts runs the episode inside `clog::with_burst_release` (`hosts::run_with`), as the Chaos entry does |
| Channel cut | every incarnation's receivers sit behind the episode's `ChannelCutGate` (`channel_cut::wrap`); a cut counts no Byzantine validator |
| Fault profile | admitted as in Chaos (`admit_profile`). The clogs, slow links and the pair holds of a gray failure or a rollback attach in `Cluster::start_with_hook`, before the cluster registers any channel, so they reach every receiver and link at the start and at every restart; the profile's static cut and the slow spells apply once the cluster is linked |
| Storage fault plan | its controller wraps the engine storage of its victim (`StorageFaults::arm`), and the plan reads and flips the victim's storage on the victim's own host, in a visit that keeps the validator unreachable and down (`Crashes::storage`, `Crashes::release`); the runtime catches panics, as in Chaos |
| Storage sizes | armed from the runtime tape when the input enables them, as in Chaos |

The episode checks liveness exactly when Chaos does (`checks_liveness`).

## Oracles and what they see

No check changes; what changes is the state some of them read.

| Check | Runs | Now sees |
|---|---|---|
| Overwritable-state checks (`check_overwritable_state`) and stop points (`record_stop`) | every step boundary, unchanged | the same reporter maps; after a restart, reports of an incarnation that recovered from a runtime-torn journal |
| Full safety suite (`check_safety_at`): audit checks at the stop points, finalized-payload uniqueness, no faults, no invalid certificates or reports, recorded vote invariants | episode end, and before a liveness failure, unchanged | as above |
| Terminal liveness after the heal (`liveness_target`, `CHAOS_LIVENESS_WINDOW`) | after the finishing phase, unchanged | every node must finalize again after restarts on torn storage |
| No honest validator blocks another (`check_honest_blocks`) | episode end, unchanged | the blocker records of the cluster's oracle |
| Durability after each restart (`check_durable_restart`: `check_reported_votes_durable`, `advance_journal_frontier`) | every `Start` and `Reload`, unchanged code | the journal on the restarted host after the runtime's tear, instead of the single-node tear's image |
| The restarted engine's own journal replay | every restart | the same torn journal |

The safety suite, the liveness gate and the honest-block check run as in Chaos
and see torn state only through what the restarted engines do with it. The
durability check and the engine's replay read the torn journal directly.
`check_durable_restart` runs only inside a `yielding_sync` scope;
`hosts::run_with` takes one, so it runs at every restart, and the fuzz entry
and the controls, which both go through `run_with`, cannot differ in it.

## Input decoding

The target decodes the core `FuzzInput` as `exp_simplex_cert_mock_chaos` does,
from the 18-byte Chaos tuple (`specs/composable-fuzz-input-format.md`): the
4 bytes of the Campaign tuple, then the knobs, congestion, heterogeneous
settings, channel cut, storage plan and fault profile, and the tape from byte
18. `pin_input` overrides the same five fields. The runtime tape seeds the
runtime's random stream, and the same tape XORed with `TEAR_TAG` feeds the plan
stream. One input gives different episodes in the two targets: the layouts
draw from the runtime's random stream at different points, and a host crash
draws from it which unsynced bytes a torn plan keeps.

## Determinism

A run is a function of the input: hosts are created in a fixed order, the plan
stream comes from the input, and every crash and restart is a step of the
episode on the simulator host. `an_episode_on_hosts_replays_exactly` runs one
input twice and compares the auditor state and the decision log, crash lines
included.

## Verification

| Test | Kind |
|---|---|
| `a_journal_that_replays_a_torn_record_fails_a_restart_on_hosts` | Planted control of the restart oracle, and its plan-cleared input. `seams::Plant::ReplayTornRecord` fires at the first restart after a crash under a torn plan, whatever the crash tore: it opens the voter journal on the restarted host as raw records and appends to its newest section (section 0 when it has none), synced, a record torn after its first byte (the tag of a notarize vote), so the next replay yields a torn record as a recovery that accepted one would. The planted record does not depend on what the journal holds, so the planted run needs only a restart. With every crash armed with a torn `Subset` plan at retention 50, the durability read replays that item, fails to decode it, and the run fails with the prefix `unable to replay the voter journal` (`journaled_votes`); the restarted engine never opens the journal. The same input with every crash clean passes with the plant armed, since no crash is torn; the cleared run asserts that it restarted a validator, so its pass is not vacuous. A recovery that accepts a torn tail lives in the storage crate, outside the fuzz crates, so this control covers the restart oracle; the recovery mutant below covers the recovery |
| `an_undurable_vote_fails_a_restart_on_hosts`, `a_lost_frontier_fails_a_restart_on_hosts` | Planted controls, failure prefix and fixed message fragments: Chaos's `UndurableVote` and `LostFrontier` plants fail the durability check at a restart on hosts |
| `an_episode_on_hosts_replays_exactly` | Repeatability |
| `knobs_and_hetero_settings_reach_the_hosts` | Aggressive knobs, slow liveness-safe knobs, and heterogeneous settings that raise one engine's lookahead or split the timers: every incarnation, restarted ones included, is built with its validator's own knobs and lookahead; each episode passes and replays exactly |
| `channel_cuts_and_congestion_reach_the_hosts` | A persistent cut on one validator drops messages, a temporary cut on every validator heals; a temporary and a persistent congestion plan; each passes and replays exactly, checks liveness exactly when its plan is liveness-safe, and releases unpaced exactly when its plan draws bursts |
| `fault_profiles_reach_the_hosts` | Temporary profiles that together cover every family keep the terminal liveness gate, and a persistent profile checks safety only; each passes and replays exactly |
| `storage_fault_plans_reach_the_hosts` | A write failure stops only its victim; a restart plan reads its ground truth on the crashed victim's host and reads back every held record; a flip at the victim's last crash replays no new record, and the victim's host is down at the end. Each passes and replays exactly |
| `storage_checks_fail_planted_faults_on_hosts` | Planted controls of the storage checks on hosts: a changed ground-truth record and a removed journal fail the restart plan's read-back, and a flip whose read before it counts as empty fails the flip check; the same plans pass unplanted in `storage_fault_plans_reach_the_hosts` |
| `short_inputs_run_on_hosts` | No-panic smoke of `fuzz_chaos_hosts` on the empty input and short random inputs, decoded as the target decodes them (`ChaosInput`) |
| `changed_counts_blobs_whose_durable_bytes_differ` | Pure |

Each control of the restart oracle first runs the same input unplanted, which
must pass.

The equivalence run above, and the recovery mutant, the calibration and the
cost runs below, measure inputs whose extensions are all at their mild
defaults, so every engine has a 1 s leader and a 2 s certification timeout.

A recovery mutant, evidence for the change and not a test, ran in a disposable
copy: the journal replay (`storage/src/journal/segmented/variable.rs`, the
branch of `Recovery` for an incomplete item at the end of a section) decodes
the torn last record instead of truncating it. Ten minutes of libFuzzer per
target from an empty corpus, `-seed=1`:

| Target | First failure |
|---|---|
| `exp_simplex_cert_mock_chaos` (single-node tear) | after about 156 executions (108 s): `unable to replay the voter journal: Codec(EndOfBuffer)` |
| `exp_simplex_cert_mock_chaos_hosts`, drawn plans | none in 1197 executions |
| `exp_simplex_cert_mock_blackout` (crash of the whole runtime) | none in 5943 executions |

With every crash forced to a `Subset` plan at retention 97 (a knob of the
copy), a one-byte input from the hosts campaign's corpus fails at its fifth
restart with the same message. The same input passes with every crash clean
on the mutant (6 crashes), and with the same forced plan on the unmutated
storage (5 crashes). The error path is the durability read (`journaled_votes`): the replay
yields the record cut short, its decode runs out of bytes, and the run fails
before the restarted engine opens the journal. This is the path the permanent
control drives. On hosts, a record is cut by a `Subset` plan at a high
retention, which the drawn plans rarely give (see "What the target adds over
Chaos"), so the single-node tear stays the target for this class. Chaos on
hosts adds the whole-host crash, the barrier and the runtime's own settle. A
recovery that kept a record's full length with stale bytes in place of the
lost ones is not covered: such a record can decode under the certificate
mock, and no check flags a journaled vote that nobody reported.

Calibration, evidence for the change and not a test: 32 inputs decoded from
fixed byte strings ran to the end with no failure. Their 114 crashes, and the
ones among them that changed the journal (in 19 of the 32 episodes):

| Plan | Crashes | Changed the journal |
|---|---|---|
| Clean | 22 | 0 |
| Whole (retention 100) | 27 | 21 |
| Partial, `Subset` | 28 | 18 |
| Partial, `Prefix` | 37 | 1 (at retention 93) |

## Cost

Measured on one machine, with other builds running, on the fuzz
build of both targets (`cargo fuzz build`, the same flags for both).

| Run | `exp_simplex_cert_mock_chaos` | `exp_simplex_cert_mock_chaos_hosts` |
|---|---|---|
| 60 s of libFuzzer from an empty corpus, side by side, `-seed=1`, `-rss_limit_mb=4000` | 163 runs, 2.7 exec/s, cov 31899, 0 crashes | 162 runs, 2.7 exec/s, cov 32362, 0 crashes |
| The 32 decoded inputs of the equivalence and calibration runs, test profile | 22.4 s | 20.7 s |

The hosts layout costs nothing measurable per execution: an episode is
bounded by its simulated time and steps, and the host layer's overhead
(5 to 8 % per run in `consensus-host-layer.md`) is within the noise of an
episode with crashes. The two cells of the second row run different episodes
(see "Input decoding"), so they compare cost, not behaviour. Both targets keep
libFuzzer's inputs below 4 bytes in the first minute (length control).

## What the next steps reuse

- The `Crashes` split: a driver whose loop is generic over its crash backend
  keeps its single-host target identical while a hosts target replaces only
  the lifecycle actions. The Marshal crash drivers and the Glue restart
  driver can split the same way.
- `Cluster` with a plan stream over the runtime tape XORed with a tag, and a
  test override that arms one fixed plan at every crash (clean for a
  plan-cleared run, torn for a planted control).
- Reporters and other records that outlive a crash on `harness()`; engines on
  `node(i)` with the channels `Cluster::restart` returns.
- The crash line from durable images before and after the crash
  (`durable_images`, `changed`).
- The torn-record plant: an append of a record torn after its first byte
  through a raw-record journal on the restarted host, triggered by the crash's plan, as a control
  that the restart oracle catches a journal that replays a torn record. The
  Marshal archives and journals can take the same control.

## Out of scope

- Production crates: the target uses the runtime's host API, the simulated
  network and the storage journal as they are.
- ChaosTwins on hosts, the conversion of a mock reporter's records for
  `check_reported_durable` into `durability.rs`, and sharing the crash classes
  between `hosts.rs` and `single_node_tear.rs`: Chaos keeps its own durability
  check (`check_reported_votes_durable`, through `check_durable_restart`), so
  this target needs neither.

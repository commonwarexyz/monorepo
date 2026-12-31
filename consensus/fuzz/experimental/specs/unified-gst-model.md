# Unified three-phase GST and network-fault model

This spec covers `consensus/fuzz/experimental/core` and
`consensus/fuzz/experimental/simplex`. Its Marshal section also covers the
single-epoch headroom contract in `consensus/fuzz/experimental/marshal`. The
first part states the model. The second part says how the harness implements it
and where the implementation differs from the model, with the reason for each
difference.

## The idea

Every run with a network fault goes through one three-phase lifecycle: the
**lead-in**, the **fault phase** and **post-GST recovery**. All four network
fault classes share it: topology partitions, link degradation (packet loss),
message clogs, and slow links with transient latency spikes. It does not depend
on the committee size or the fault configuration.

## Why

Before this model, each network fault had its own timeline and its own guards:

- Some faulted runs had no Global Stabilization Time (GST). They reused a
  progress target that was already met before the fault, so they passed even
  when the cluster stalled for good after the heal.
- Clogs and latency spikes were drawn over a much wider interval than GST. Most
  timed faults never fired before the heal cancelled them.
- In stacked (compound) runs, partitions started at time zero, while clogs
  waited for the first finalization with a fixed fallback. When a partition
  removed the quorum and GST equalled that fallback, the clog window shrank to
  zero.
- Link degradation was restricted to one hard-coded four-node committee
  configuration and was checked separately in several places.
- The heal always built a full mesh instead of restoring the run's initial
  topology, so it could create links between pairs that were never connected.

One onset instant, one GST and a heal that restores the baseline topology remove
all of these defects in one consistent model.

## The method

1. **Fix the baseline topology and the fault plan.**
   - Record the initial directed graph of connected peer pairs and the healthy
     link of each pair.
   - Select the active network faults (partitions, link degradation, clogs, slow
     links) and any Byzantine participants.
   - Read the lead-in block count, the lead-in timeout and the fault-phase
     duration from the run input, or use the defaults.
2. **Phase 0, the lead-in.**
   - Run the cluster on its baseline topology with no network fault active.
   - Wait until whichever comes first: (a) the chosen number of lead-in blocks
     is finalized, or (b) the lead-in timer expires.
   - If the lead-in block count is zero, condition (a) holds at once, at time
     zero.
   - The instant the lead-in ends is the fault onset.
3. **Phase 1, the fault phase.**
   - Set GST to the fault onset plus the fault-phase duration.
   - At the fault onset, start every selected network fault at once.
   - Fit every timed fault event (clogs and latency spikes) inside the interval
     from the fault onset to GST, and run until GST.
4. **Phase 2, the heal and post-GST recovery.**
   - At GST, end all four network faults at once.
   - Restore every directed edge of the baseline topology to its healthy link:
     not cut, lossless, not slowed and not clogged. Create no edge that the
     baseline topology lacks.
   - Byzantine participants stay active.
   - Read fresh per-node progress baselines once the heal has finished.
   - Require every watched honest participant to make fresh progress past the
     post-heal frontier within a bounded recovery window.

## Contract

### 1. Network faults covered by GST

All four network faults follow the same lifecycle:

- partitions (static and adaptive);
- link degradation (packet loss);
- message clogs (buffered, lossless holds that keep order);
- slow links and latency spikes (per-pair speed classes and transient spells of
  extra latency).

Any run with at least one active network fault has a GST. A run with no active
network fault has no GST transition and stays exactly equivalent to the
fault-free baseline. Such a run has the baseline topology, no degradation, and
empty clog and slow plans.

### 2. Link degradation does not depend on the committee

- Link degradation is not tied to one four-node, one-Byzantine configuration.
- It applies to any committee size and fault configuration, including
  all-honest committees and committees with `n > 4`.
- Only modes whose contract forbids packet loss exclude it, such as the quiet,
  zero-nullification baseline runs.
- One shared predicate decides whether link degradation is active. Network
  setup, the GST computation and fault-budget admission all use it.

### 3. The heal preserves the baseline topology

- The heal takes the run's initial (baseline) set of directed edges. It does not
  assume a full mesh.
- Each directed pair `(u, v)` in the baseline topology gets its healthy baseline
  link back: lossless, not slowed and not clogged. This holds in both heal modes,
  progress-checked and safety-only.
- The heal mode decides only two things: whether the fault budget's progress
  window opens, and whether a post-GST stall fails the run.
- A directed pair `(u, v)` absent from the baseline topology stays unlinked. The
  heal never creates a new link at GST.
- If the initial topology is a full mesh, GST restores a full mesh. If a node
  was absent or the initial graph was partial, those gaps remain after GST.

### 4. Phase timing, fitting and the fault budget

**Phase 0, the lead-in (`[0, t0]`):**

- The cluster runs on its baseline topology with no network fault active.
- Phase 0 ends at `t0`, on whichever comes first:
  1. the target number of finalized blocks (`lead_in_blocks`, drawn from the
     fuzz input over a bounded range that includes 0, for example `0..=5`) is
     reached;
  2. the fixed lead-in timer (`lead_in_timeout`) expires.
- When `lead_in_blocks == 0`, condition 1 holds at once (`t0 = 0`), which
  exercises cold-start faults from genesis.
- When `lead_in_blocks > 0`, condition 1 lets the cluster build non-empty
  journals, caches and state before faults begin. Condition 2 guarantees that
  `t0` is still reached when Byzantine behaviour or the configuration delays
  finalization.

**Phase 1, the fault phase (`[t0, GST]`):**

- `GST = t0 + fault_duration`. `fault_duration > 0` is drawn from the fuzz input
  or comes from a configured default.
- Because `GST` is anchored at `t0` and not at 0, the fault window always lasts
  `fault_duration` and is never empty.
- All selected network faults (partition, degradation, clog, slow) start
  together at `t0`.
- Every clog interval and every slow-link spell interval is fitted into
  `[t0, GST]` before the run starts.
- The fault phase retires four older mechanisms: the separate first-progress
  clog gate, the fixed one-second fallback, the separate slow-link GST timer,
  and the fallback that let a connected clogged run settle.

**Link composition during Phase 1:**

- On a directed edge `(u, v)` that is currently connected, the effective latency
  is `class_latency(u, v) + active_spell_extra(u, v)`.
- A partition or a crash that removes a link does not erase the active spell
  state.
- A spell update only changes existing links; it never revives a removed link.
- So link updates commute across adaptive cuts, crashes and spells.

**An adaptive partition that finishes early:** if an adaptive partition schedule
finishes before `GST`, the run does one of two things:

- it holds until `GST` while clogs or slow links are still active; or
- it starts the single heal of all four faults at that early barrier, so the
  fault budget closes cleanly.

**Deadlines and single-epoch headroom:**

- The deterministic runtime's timeout covers
  `lead_in_timeout + fault_duration + post_gst_window + margin`.
- Some targets cap the height within a single epoch, such as Marshal. For them:
  - keep `lead_in_blocks` well below the epoch cap;
  - make sure Phase 1 leaves headroom in height, or mark every saturated run as
    unmeasured, so that Phase 2's liveness check still tests something.

### 5. Post-GST liveness and the Byzantine model

- After GST, Byzantine participants stay active within the cluster's fault
  budget `f`.
- Fresh progress baselines are read from the honest reporters after the heal
  has finished:
  - every partition is cleared back to the baseline topology;
  - every clog is released and drained;
  - every slow link and all degradation are cleared.
- Every watched honest node must finalize a view strictly above the post-heal
  global maximum within the post-GST recovery window. Where the run has a
  minimum target, the view must also reach it.

### 6. Marshal single-epoch headroom

This contract applies to the shared Standard and Coding disrupter runner. It
keeps the epoch length, the maximum required height of 19, the input format and
the configurations that permit a liveness check unchanged. Multi-epoch progress
is outside this contract.

**Phase 1 and headroom:**

- A run with checked liveness, slow links and no crash ends its fault phase at
  the fixed GST or when the highest honest delivered height reaches 17,
  whichever comes first; GST wins a tie. The trigger leaves heights 18 and 19
  for fresh post-GST progress.
- A safety-only slow run keeps its fixed GST. It has no liveness measurement
  that needs headroom, and its complete slow-fault schedule remains safety
  coverage.
- Every crash run keeps its fixed GST, including a compound run with both slow
  links and a crash. This preserves the planned post-restart cut hold.
- A run without a fixed GST keeps its early completion when every honest node
  reaches its required height. That early completion has no post-GST verdict.
  If the run reaches `FAULT_PHASE` first, it heals and enters phase 2 below.

**Phase 2 and measurement:**

- The run heals first, including the fault-budget barrier, and then reads each
  honest node's delivery baseline.
- Decoded inputs have `required <= 19`. Directed controls with a larger
  `required` keep the existing impossible-target behavior and stay outside the
  measured and unmeasured outcome counts.
- A checked run excludes a node whose baseline is at least 19. Every remaining
  node must reach a target strictly above its baseline, without exceeding 19.
- A non-empty watch set is a measured outcome, whether its bounded wait passes
  or fails. A post-GST stall remains a failure.
- An empty watch set is an unmeasured outcome with reason `saturated`. Count it
  and report it with the excluded heights. It is not a successful liveness
  measurement. Continue with the safety checks.
- A safety-only run does not enter the measured or unmeasured liveness counts.

### 7. Properties and verification

The model removes these defects:

- connected clog and slow-link runs that reused a liveness target already met
  before the fault;
- plain clog and slow-spell plans that drew most start times after GST;
- compound runs whose clog window shrank to zero when a partition without a
  quorum met a one-second GST;
- slow-link spells that conflicted with adaptive partitions or crashes;
- link degradation tied to one committee shape, and heals that assumed a full
  mesh;
- Marshal post-GST targets already met at the single-epoch ceiling.

The verification suite:

1. Pure unit tests check that every fitted clog and slow-spell event lies within
   `[t0, GST]` for any non-empty plan and any `fault_duration > 0`, and that
   link updates commute across cuts and spells.
2. A pure unit test checks that the heal at GST restores every baseline edge to
   its healthy link and creates no edge absent from the initial topology.
3. Planted-fault controls check that a post-GST stall fails four kinds of run:
   connected clog, connected slow, degraded all-honest (`f = 0`) and compound.
   They also check that faults really execute in Phase 1.
4. Determinism checks (`run(x) == run(x)`) and empty-input equivalence
   (`wrapped(empty) == unwrapped(empty)`).
5. Marshal pure tests cover the phase-1 policy, the height-17 wait, watch-set
   filtering and the counted unmeasured outcome. Existing planted controls
   cover a checked post-GST stall and an unhealed compound fault. Live fuzz
   runs and repeatability checks cover the changed runner paths.

## Implementation

### Where the model lives

| Model element | Code |
|---|---|
| Baseline topology and topology-preserving cuts and heals | `core/src/utils.rs`: `BaselineTopology`, `apply_partition_over_topology` (`apply_partition` is its full-mesh form) |
| The degradation predicate | `core/src/lib.rs`: `FuzzInput::degraded_links_active`, used by `setup_network_with_keys`, the Simplex fault schedule and fault phase, `simplex/src/compound.rs` (`prepare`) and `core/src/continuation.rs` (`standard_link`) |
| The fault schedule (lead-in blocks, lead-in timeout, fault duration) | `simplex/src/lib.rs`: `FaultSchedule`, `fault_schedule`, `has_network_fault`, `lead_in_blocks` (`LEAD_IN_TAG`, `MAX_LEAD_IN_BLOCKS`), `LEAD_IN_TIMEOUT`, `gst_after` |
| Phase 0 | `core/src/lib.rs`: `setup_baseline_network`; `core/src/clog.rs`: `prepare`; `core/src/slow.rs`: `prepare`; `simplex/src/lib.rs`: `standard_network`, `wait_lead_in` |
| Phase 1 | `simplex/src/lib.rs`: `start_fault_phase`; `core/src/lib.rs`: `setup_degraded_network`, `spawn_network_fault_scheduler_over`; `core/src/clog.rs`: `ClogPlan::fit`, `start`; `core/src/slow.rs`: `SlowPlan::fit_spells`, `start`, `spells` |
| Link composition | `core/src/slow.rs`: `link` and the phased branch of the spell task (the per-pair active extra latency) |
| Phase 2 | `simplex/src/lib.rs`: `end_fault_phase`, `Healing::settle`, `longest_in_flight`, `BLIND_AFTER_GST`; `core/src/progress.rs`: `run_three_phase`, `heal`, `await_pre_heal_messages`, `CLOG_DRAIN_BOUND`, `PROCESSING_ALLOWANCE`; `core/src/clog.rs`: `release_all`, `drain`; `core/src/slow.rs`: `gst`, `gst_to_heal`, `slowest`; `core/src/utils.rs`: `longest_latency` |
| Post-GST liveness | `simplex/src/lib.rs`: `Healing::read` (target), `race_finalizers`, `post_gst_window`; `core/src/progress.rs`: `run_three_phase` |
| Shared runners | `simplex/src/lib.rs`: `standard_faults` and `StandardDriver`, used by `run_standard_once` and `run_audited_standard_once_with` through `core/src/progress.rs`: `run_three_phase` |
| Compound | `simplex/src/compound.rs`: `prepare` (one barrier at the run's GST; clogs fitted to it) |
| Marshal single-epoch headroom | `marshal/src/marshal/end_to_end/runner.rs`: phase-1 policy, height-17 wait, post-heal watch set, measured/unmeasured counters and saturated report |

The timing of a Standard run with a network fault:

- **Phase 0.** The lead-in waits until any honest reporter has finalized view
  `lead_in_blocks` (0 to 5, drawn from the runtime tape), or until 10 s have
  passed.
- **Phase 1.** It lasts `fault_duration`, drawn from the runtime tape by
  `gst_after` in whole seconds: 14 to 18 s for one input in four, so every
  default engine timer (the nullify retry, the skip timeout and the stall
  timeout) can fire before GST, and 1 to 5 s for every other input.
- **Phase 2.** In a run that requires its target, the heal reads the baselines
  after the in-flight wait (24 ms on healthy links, up to 7,246 ms with
  degraded links, the slowest class and a 5 s spell), the drain and 100 ms.
  These waits count inside the post-GST window.
- **The deadline.** The runtime deadline is the latest possible GST
  (`FaultSchedule::latest_gst`) plus the post-GST window, the honest-term tail
  and the deadline margin.

### Differences from the model, and why

1. **The lead-in counts finalized views.** It waits until one honest reporter's
   highest finalized view reaches `lead_in_blocks`; it does not count blocks.
   Simplex finalizes at most one block per view, so a nullified view can make
   the count of blocks lower than the view.
2. **Degraded links are drawn only for runs without a cut.** The model allows
   degradation under any partition. The decoder keeps the restriction to
   connected runs, as before, so `degraded_links_active` is
   `degraded_network && partition.is_connected()`. Quiet pairs are excluded when
   the input is decoded. A continuation that pins `N4F0C4` (core
   `continuation.rs`, `Pins::configuration`) clears `degraded_network`, so its
   base runs on healthy links.
   - In the compound target, a connected input whose cut axis draws a cut
     becomes a cut run, so it runs without its degraded links, and the fault
     budget does not count them.
   - `setup_degraded_network` still skips the edges of a cut it is given. No
     run gives it one while this restriction holds; a unit test covers it.
3. **Only the Standard and audited Standard runners run the three phases,
   together with the targets built on them and the Simplex compound target.**
   - The other Simplex runners keep their own fault timing. These are Twins,
     Ghost, ByzzFuzz, Mallory, Chaos, Blackout, Flood, Rollback, Evidence,
     Blame and Proposal Switch.
   - Those that build their network with `setup_network` or
     `setup_network_with_keys` share the degradation predicate.
   - Ghost keeps `gst_of` and `reach_gst`; its heal (`progress::run_three_phase`)
     restores a full mesh.
   - Glue keeps its own GST. Marshal keeps its own fixed GST except for the
     checked slow-no-crash headroom trigger in section 6.
   - The Marshal compound runner keeps the gated clog onset (`clog::gated`,
     `ONSET_FALLBACK`, `FaultEnvelope::run_gated`). A compound run with a crash
     keeps its fixed GST; one with slow links and no crash can use the headroom
     trigger.
   - Legacy `slow::gst` keeps the underlying links for the callers that still
     use it (Marshal and Ghost).
   - Glue can adopt the primitives above in its own change. Marshal's partial
     adoption uses the single-epoch contract in section 6.
4. **A trusted continuation has no fault schedule.** It applies its base's
   faults at its release and checks only safety, so it has no lead-in, no fault
   phase and no heal.
5. **The block-withholding filter is not a network fault.** `DropRecipient`
   applies from the start of the run, Phase 0 included. The partition part of
   the relay filter is installed with an empty cut at setup and gets the cut at
   the onset. Gray failures and rollbacks are not network faults of this model
   either.
6. **Clog and slow state are set at preparation, before the onset.**
   `clog::prepare` and `slow::prepare` mark the run as clogged or slowed before
   Phase 0. They hold nothing and slow nothing until `start`. The quiet-run
   check is decided before the onset, so it must already see the run as
   faulted.
7. **Clog and slow plans record their windows, so fitting is idempotent.** The
   compound target fits the clog plan before fault-budget admission, and
   `clog::start` fits it again at the onset without scaling it twice. A slow
   plan records its spell window the same way (`SlowPlan::fit_spells`). A
   fitted event lasts at least 1 ms.
8. **The cut of an adaptive schedule is shifted to the onset.** Its scheduled
   views are moved later by the highest view any reporter has finalized at the
   onset, and its scheduler stops at `required_containers` plus that offset.
   The partition applied at the onset is the one scheduled for the next view.
9. **An adaptive cut heals early only when it is the run's only network
   fault.** When its scheduler finishes before GST, the run heals at once.
   With degraded links, clogs or slow links, the run waits until GST.
10. **Fresh baselines wait for what was sent before the heal, within
    bounds, and only in a run that requires its target.**
    - `progress::heal` stops the clogger, which releases every hold. The held
      messages then leave paced, at most four per receiver at one instant, on
      the runtime's clock (the clog contract in `COMPONENTS.md`, B15).
    - In a run that requires its target, `Healing::read` then reads the
      baselines only after three waits (`progress::await_pre_heal_messages`,
      from `Healing::settle`), so a finalization that a message sent
      before the heal completes is in the baselines, not progress after GST:
      1. Until every message sent before the heal has crossed its link
         (`longest_in_flight`): the longest latency that the slowest link the
         slow plan makes of a baseline edge, or of the degraded link, can draw
         (`slow::slowest`, `utils::longest_latency`). The simulated network
         draws a message's latency when the message is sent, no bandwidth
         limit binds after the heal (the fault phase's end lifts a temporary
         one, which finishes every transfer it held, and a run with a
         persistent one does not require its target), and a link delivers in
         order, so every such message has arrived by then.
      2. Until the node of every honest reporter has read what its receivers
         queued (`clog::drain`), within a limit set when the wait starts: 10 s
         (`CLOG_DRAIN_BOUND`) plus the longest one of those receivers needs to
         return what it holds then at its paced rate. A plain receiver paces
         each origin at one message per quota interval (1/1,024 s) and all
         origins together at four per interval, earliest-read first. With at
         most four origins holding messages it needs its largest origin
         backlog times the interval. With more, earlier-read messages of the
         other origins can take every receiver-wide turn first, so it needs
         at most its largest origin backlog times the interval plus the rest
         of its backlog times a quarter of the interval. A receiver behind a
         released hold returns at least one queued message per runtime cycle
         (the deterministic runtime's default, 1 ms), so it needs at most its
         whole backlog times the cycle. A run with unclog bursts releases unpaced,
         and its limit is 10 s, as it is with nothing queued. A node that has
         not read by the limit fails the run as `simplex: blind after GST`
         (`BLIND_AFTER_GST`): its baselines would miss what it holds.
      3. `PROCESSING_ALLOWANCE` (100 ms), for the nodes to act on what they
         read.
    - What remains different from the model:
      - The allowance is a margin, not a bound derived from the engine. An
        engine acts on what it reads within a few runtime cycles. Replaying
        the saved corpora of the clog, slow and compound targets (1,656 runs)
        with every link removed at the heal, the last finalization came at
        most 4 ms after the drain.
      - The bound of the first wait rests on the runtime's normal sampler,
        which never draws a deviation of 14 standard deviations or more.
      - A Byzantine node may send after GST what it formed before. That is
        the adversary's traffic after GST, not a message in flight.
      - A run that checks only safety reads its views right after the heal:
        it does not require its target.
    - The waits count inside the post-GST window, which counts from the heal.
      The quota bounds the drain's limit: each origin sends a node at most
      1,024 messages per second on each channel, after a burst of one
      second's quota, so the backlog at the wait's start, and the limit with
      it, grows at most linearly with the time from the network's start to
      the wait. Messages that arrive during the wait do not change the limit.
      On the corpora above the drain never waited, and the first wait lasted
      24 ms on healthy links and up to 6,520 ms with slow spells.
11. **Planted controls use a test-only override of the lead-in.** Tests that
    need nothing finalized before the cut set an empty lead-in (`LEAD_IN` in the
    Simplex tests). A fuzz run always draws its lead-in.
12. **The faults start in a setup that follows the onset, on the onset's
    schedule.** The onset is the instant the lead-in ends, and GST counts from
    it. The cut, the degraded links and the slow classes are installed one link
    update at a time, each awaiting the network, so they take effect some
    milliseconds after the onset (12 ms for degraded links and 24 ms for a
    static cut in the tests). `slow::start` and `clog::start` take the onset and
    count the spells and the clogs from it, not from their calls, so every timed
    event still lies between the onset and GST and no plan is shortened; an
    event whose time passed during the setup applies when its task first runs.

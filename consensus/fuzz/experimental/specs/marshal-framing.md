# Marshal Composable Static-Extension Input Format

Scope: the framed inputs of the experimental Marshal fuzz harnesses (`consensus/fuzz/experimental/marshal/`). The format is that of `composable-fuzz-input-format.md` with Marshal extensions and tags. Citations name a file and an item.

## 1. Framing

A framed Marshal input is a fixed list of bit-packed configuration extensions from byte 0, then, on a fault-wrapped target, a 16-byte fault-plan slot, then the runtime tape (`raw_bytes`). No tag or length is on the wire, so a mutation of one field never shifts another. The codec is in `marshal/src/marshal/end_to_end/framing.rs` (`MarshalConfigExt`, `MarshalConfigTuple` for tuples of 1 to 6 extensions, `MarshalPlanExt`, `MarshalFramed`, `MarshalSlottedFramed`) and reuses `MIN_TAPE_LEN` (8), `MAX_CONFIG_LEN` (8) and `index_aligned_pad` of `core::framing`, `PLAN_SLOT_BYTES` (16) of `core::fault_envelope` and `MAX_RAW_BYTES` (32,768) of `core`.

With `P` the length of the extensions and the slot, an input decodes by its length:

- The empty input gives every configuration extension its mild default, the plan extension its empty baseline (no fault) and an empty tape. It draws nothing from a `FuzzRng`.
- A short input (`1 <= len < P + MIN_TAPE_LEN`) fills each region it does not cover from a `FuzzRng` over the input XOR the region's tag and then puts back the literal bytes that cover it. The plan slot at offset `C::LEN` does the same under its tag. The tape is `index_aligned_pad(raw, raw[P..], MARSHAL_TAPE_PAD_TAG)`, eight bytes, so no two one-byte inputs share a tape.
- A normal input (`len >= P + MIN_TAPE_LEN`) reads every region literally; the tape is `raw[P..]`, at most `MAX_RAW_BYTES` bytes.

`decode(&[0; LEN]) == mild_default()` for every configuration extension. A plan extension keeps its raw slot, so the all-zero slot of a non-empty input is decoded like any other.

Every framed input type has `decode(raw)`, an `encode` that writes the canonical selectors of its fields (the extensions, the slot, then the tape) and an `Arbitrary` implementation that decodes every byte (`arbitrary` and `arbitrary_take_rest`). `decode(encode(x)) == x` for every decoded `x`, and the empty input encodes to the empty input. A ring input, and a fault wrapper over one, encodes as the input it was decoded from: its ring stream when that is shorter than `MAX_RAW_BYTES`, else the stream's prefix and then the whole tape. The fault wrappers also have `encode_with_slot(inner, slot)`, the canonical bytes with that slot; a ring input reads those bytes as its stream. `encode` panics on fields no input decodes to: an empty tape with fields other than the empty input's, a tape of one to seven or more than `MAX_RAW_BYTES` bytes, a degraded victim that is not an honest validator, degraded links on a static partition, a multi-epoch base whose required containers differ from its target height, a ring stream that does not decode to the ring input's other fields, more than `MAX_ACTIONS` actions or a duration out of range.

## 2. Tags

| Tag | Owner | Location |
|---|---|---|
| `0x3d` | `STALE_TAG` | `marshal/end_to_end/multi_epoch.rs` |
| `0x41` | `MARSHAL_CHANNEL_CUT_TAG` | `marshal/end_to_end/channel_cut.rs` |
| `0x42` | `MARSHAL_HETERO_TAG` | `marshal/end_to_end/hetero.rs` |
| `0x43` | `MARSHAL_VERIFY_DELAY_TAG` | `marshal/end_to_end/hetero.rs` |
| `0x44` | `MARSHAL_KNOBS_TAG` (`MarshalKnobPlan`) | `marshal/end_to_end/knobs.rs` |
| `0x45` | `MARSHAL_DISRUPTER_TAG` (`MarshalDisrupterExt`) | `marshal/end_to_end/input.rs` |
| `0x46` | `MARSHAL_MULTI_EPOCH_TAG` (`MarshalMultiEpochExt`) | `marshal/end_to_end/multi_epoch.rs` |
| `0x47` | `MARSHAL_TWINS_TAG` (`MarshalTwinsExt`) | `marshal/end_to_end/input.rs` |
| `0x48` | `MARSHAL_SCENARIO_PREFIX_TAG` (`MarshalScenarioPrefixExt`) | `scenarios/input.rs` |
| `0x49` | `NOTARIZATION_SPLIT_TAG` (`NotarizationSplitExt`) | `marshal/end_to_end/input.rs` |
| `0x4a` | `MARSHAL_PLAN_TAG` (every plan extension) | `marshal/end_to_end/framing.rs` |
| `0x4c` | `MARSHAL_TAPE_PAD_TAG` | `marshal/end_to_end/framing.rs` |
| `0x4d` | `SPLIT_TAPE_TAG` | `marshal/end_to_end/framing.rs` |
| `0x75` | `MARSHAL_COMMITTEE_TAG` | `marshal/end_to_end/committee.rs` |
| `0xc5` | crash `PLAN_TAG` | `marshal/end_to_end/crash.rs` |

The tags differ from each other and from every core tag (`the_tags_are_disjoint_from_every_marshal_and_core_tag`, `hetero.rs`).

## 3. Extensions

Bit 0 is the least significant bit; multi-byte integers are little-endian. Each extension stores its raw selectors, so `encode` after `decode` is lossless, and resolves them when it builds its runtime input.

### 3.1 `MarshalDisrupterExt` (6 bytes)

```text
Byte 0: part_band (bits 0-2) | degraded_draw (3-5) | degraded_victim (6-7)
Byte 1: static_seed (0-3) | term_length (4-5) | forwarding (6-7)
Byte 2: required_containers (0-4) | height_offset (5-6) | application (7)
Byte 3: optimistic_views (0-3) | header_mutation (4-7)
Byte 4: strategy (0-3) | fault_bound (4-5) | fault_rounds (6-7)
Byte 5: handoff
```

- `part_band`: `0..=2` connected, `3` a forged run, `4..=7` `Partition::Static(SetPartition::n4(1 + static_seed % 14))`. A forged run decodes as a connected band with `HeightOffset::ForgedRun` and every other field as drawn. Only a runner that forges heights pins it (`MarshalDisrupterInput::forge`): a connected, lossless run with `required_containers = MAX_REQUIRED` and `HeightOffset::Two`, whose strategy keeps the fault rounds of the drawn containers. Any other runner runs it as the other connected bands.
- `degraded_draw`: `7` gives degraded links, on a connected band, the forged run's included; a runner that forges heights drops them from a forged run.
- `degraded_victim`: `3 - bits % 3`, an honest validator.
- `term_length`: `1 + bits`.
- `forwarding`: `[Disabled, SilentVoters, SilentLeader, SilentVoters]`.
- `required_containers`: `1 + bits % 19`.
- `height_offset`: `[Zero, One, Two, Zero]`; `application`: `AlwaysAccept`, `Faulty`.
- `optimistic_views`: `0` at term length 1 or with bit 3 clear, else `1 + bits_0_2 % (term_length + 2)`.
- `header_mutation`: `0..=11` `PreviousParent`, `12..=13` `LastFinalizedParent`, `14..=15` `BeforeLastNotarizedParent`.
- `strategy`: `0` `AnyScope`, `1` `FutureScope`, `2..=4` `HeaderScope`, `5..=15` `SmallScope`.
- `fault_bound`: `[1, 3/4, 1/2, 1/4]` of the required containers, clamped to `1..=required`; `fault_rounds`: the selector's third of the way from `MIN_NUMBER_OF_FAULTS.min(bound)` to `(bound / FAULT_INJECTION_RATIO).max(min)`.
- `handoff`: `0..=85` `Wait`, `86..=170` `Stage`, `171..=255` `Vote`.

The mild default is a connected, reliable, checked run: degraded victim 3, one container, term length 1, no lookahead, `Wait`, `HeightOffset::Zero`, `AlwaysAccept`, `AnyScope`, `Disabled`.

### 3.2 `MarshalMultiEpochExt` (2 bytes)

```text
Byte 0: epochs (val = b0 % 9: epoch_length = 2 + val % 3, boundaries = 1 + val / 3)
Byte 1: post_boundary_blocks (bits 0-2: 1 + bits % epoch_length) | prune_completed_epochs (3)
```

It comes before a `MarshalDisrupterExt`, whose required containers the target height (`target_height`) replaces.

### 3.3 `MarshalTwinsExt` (6 bytes)

```text
Byte 0: marshal (bit 0) | rounds (1-3) | sustained (4) | trailing_blocks (5-6) | fault_table (7)
Byte 1: case_selector (0-5) | forwarding (6-7)
Byte 2: strategy (0-3) | fault_bound (4-5) | fault_rounds (6-7)
Byte 3: floor_on (0-1) | floor_slot (2-3) | floor_height (4-6) | fault_scope (7)
Byte 4: term_length (0-1) | optimistic_views (2-5) | header_mutation (6-7)
Byte 5: handoff
```

- `marshal`: `StandardDeferred`, `StandardInline`; `rounds`: `1 + bits % 6`; `trailing_blocks`: `1 + bits % 3`; `fault_table`: `Sampled`, `RejectTermEnds`; `fault_scope`: `Term`, `TermEnd`.
- `case_selector`: `0..=63`; `forwarding` as in 3.1.
- `strategy`: `0` `AnyScope`, `1` `FutureScope`, `2` `SmallScope`, `3..=15` `HeaderScope`; the fault rounds are drawn over the Twins rounds as in 3.1.
- `floor`: a floor start when `floor_on == 3`, at slot `floor_slot % 3` and height `1 + floor_height % 6`.
- `term_length`, `optimistic_views` and `handoff` as in 3.1; `header_mutation`: `0..=1` `PreviousParent`, `2` `LastFinalizedParent`, `3` `BeforeLastNotarizedParent`.

The general standard and the coding Twins targets read their stack selector from the last tape byte; the empty tape gives the default stacks.

### 3.4 `MarshalScenarioPrefixExt` (5 bytes)

```text
Byte 0: scenario (b0 % 6, in ScenarioKind declaration order)
Byte 1: config (bit 0) | block_fault (1-2) | backfill (3-4) | consensus (5) | forwarding (6-7)
Byte 2: partition_static (0) | static_seed (1-4) | degraded_draw (5-7)
Byte 3: required_containers (0-4) | degraded_victim (5-6)
Byte 4: fault_bound (0-1) | fault_rounds (2-3)
```

- `config`: `N4F1C3`, `N4F0C4`; `block_fault`: `[Omit, Partition, Equivocate, Omit]`; `backfill`: `[Withhold, ServeError, Poison, Withhold]`; `consensus`: `Corrupt`, `Silent`; `forwarding` as in 3.1.
- `partition`: connected, or `Partition::Static(SetPartition::n4(1 + static_seed % 14))` when `partition_static` is set; `degraded_draw == 7` gives degraded links on a connected run.
- `required_containers`: `1 + bits % 19`; the fault rounds as in 3.1.
- `degraded_victim`: `3 - bits % 3` under `N4F1C3`, `3 - bits % 4` under `N4F0C4`.

### 3.5 `NotarizationBlockSplitScenarioInput`

```text
bytes 0..3   NotarizationSplitExt
byte 3       action count, count % (MAX_ACTIONS + 1)
bytes 4..K   pre-GST actions
bytes K..    runtime tape
```

- `NotarizationSplitExt` (3 bytes): byte 0 holds the template (bits 0-3: `0..=10` `SplitNotarization`, `11..=13` `Connected`, `14..=15` `Partitioned`) and the forwarding policy (bits 4-7: `0..=12` `SilentVoters`, `13..=14` `SilentLeader`, `15` `Disabled`); bytes 1-2 hold four 3-bit lanes, lane 0 lowest, for `omit_future_notarize_votes`, `ignore_inbound_notarize_votes`, `omit_certificate_announcements` and `omit_notarized_responses`, each armed unless the lane is 7. The mild header is the split-notarization wedge with every omission armed and `SilentVoters`.
- Each action is a kind byte (`kind % 100`: `0..=29` `AdvanceTime`, two bytes `% (MAX_ADVANCE_MILLIS + 1)`; `30..=49` `RemoveLink`, two role bytes; `50..=74` `SetLink`, two role bytes and two bytes `% (MAX_LATENCY_MILLIS + 1)`; `75..=87` `EnableDrop`, one rule byte; `88..=99` `DisableDrop`, one rule byte) with `role = byte % 4` (`HolderA`, `Byzantine`, `HolderB`, `Victim`) and `rule = byte % 2` (`HolderNotarizeSplit`, `VictimNotarizationRebroadcast`). An action whose parameter bytes run out is dropped, and its bytes stay in the tape.
- The tape is the rest of the input when it has at least eight bytes, at most `MAX_RAW_BYTES`, else `index_aligned_pad` of it under `SPLIT_TAPE_TAG`. The empty input has the mild header, no action and an empty tape.

### 3.6 Fault-plan slots (16 bytes)

Every plan extension takes its slot after the configuration extensions:

- `MarshalClogExt`: `ClogPlan::draw_some(slot)`, no clog for the empty input.
- `MarshalSlowExt`: `SlowPlan::draw(slot)`, no slow link for the empty input.
- `MarshalCrashExt`: `Crash::draw(slot)`, so every non-empty input has a crash; none for the empty input.
- `MarshalCompoundExt`: `Plans::from_slot(slot)` (an axes byte, then the clog, slow and third-axis sub-slots), at least one axis for a non-empty input; none for the empty input.

The fault-wrapped targets take a framed wrapper and run its `into_inner()`: `FramedCloggedDisrupter` (`Clogged`), `FramedSlowedDisrupter` (`Slowed`), `FramedCrashedDisrupter` (`Crashed`), `FramedCompoundDisrupter` (`FaultEnvelope`), `FramedCloggedTwins`, `FramedRingCompoundDisrupter`, `FramedRingCloggedDisrupter`, `FramedRingCloggedTwins` and `FramedMultiEpoch`. The generic `Arbitrary` implementations of `Clogged`, `Slowed`, `FaultEnvelope` and `Crashed` read their plans from the input's tail and serve no framed Marshal target.

## 4. Targets

| Targets | Input | Prefix |
|---|---|---|
| `standard_{deferred,inline}_disrupter`, `coding_disrupter`, `standard_deferred_block_dissemination`, `{standard_deferred,coding}_poison` | `MarshalDisrupterInput`: `(MarshalDisrupterExt,)` | 6 |
| `{standard_deferred,coding}_disrupter_clog`, `standard_{deferred,inline}_disrupter_slow`, `{standard_deferred,standard_inline,coding}_disrupter_crash`, `{standard_deferred,coding}_compound` | `(MarshalDisrupterExt,)` and a plan slot | 22 |
| `standard_{deferred,inline}_disrupter_ring`, `standard_deferred_block_dissemination_ring` | `RingDisrupterInput` | 6 |
| `standard_deferred_block_dissemination_ring_clog`, `standard_{deferred,inline}_disrupter_ring_compound` | `RingDisrupterInput` and a plan slot | 22 |
| `standard_deferred_multi_epoch` | `(MarshalMultiEpochExt, MarshalDisrupterExt)` and a compound slot | 24 |
| `{standard,coding}_app_twins`, `standard_{deferred,inline}_twins_split_header` | `MarshalTwinsInput`: `(MarshalTwinsExt,)` | 6 |
| `standard_app_twins_clog` | `(MarshalTwinsExt,)` and a clog slot | 22 |
| `{standard,coding}_app_twins_ring` | `RingTwinsInput` | 6 |
| `{standard,coding}_app_twins_ring_clog` | `RingTwinsInput` and a clog slot | 22 |
| `scenario_standard_{deferred,inline}` | `MarshalScenarioPrefixInput`: `(MarshalScenarioPrefixExt,)` | 5 |
| `standard_deferred_scenarios` | `NotarizationBlockSplitScenarioInput` | 3 and the actions |

A ring input decodes its basic input from the same bytes as the basic target and keeps the whole input, at most `MAX_RAW_BYTES` bytes, as its ring stream, which it reads from byte 0. The gray-failure, rollback, poison-tape, release-restart, actor-store and ancestry-stream targets keep their own decoders; a poison-tape input decodes its base configuration as `MarshalDisrupterInput` does, and the release-restart input is the one the Simplex release-restart target decodes (`core/src/release.rs`, `FuzzInput`).

## 5. Degraded victim

`MarshalDisrupterInput::degraded_victim` and `MarshalScenarioPrefixInput::degraded_victim` name the honest validator whose links a degraded network makes lossy. Every degraded-link site reads it: `apply_degraded_network` (`runner.rs` and `scenarios/runner.rs`), the compound budget's `Fault::Slowed` grant (`compound.rs`, `prepare_with`), `degrade` (`multi_epoch.rs`), the base link of a trusted continuation (`trusted.rs`, `start_runner`) and the scratch input a continuation plans with. The poison bases pin it to the poisoned node (`force_poison`), so that node falls behind and backfills. A hand-built input uses the last validator (`LAST_VALIDATOR`). An entry that draws a committee of more than four validators replaces it, and a static partition, from the committee stream before the run (`committee.rs`, `Draw::widen`): the victim is an honest validator of the committee, and the decoded input is unchanged.

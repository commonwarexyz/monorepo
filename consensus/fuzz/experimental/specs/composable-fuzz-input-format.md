# Design: Composable Static-Extension Fuzz Input Format

Scope: the experimental Simplex fuzz harnesses (`consensus/fuzz/experimental/core/` and `consensus/fuzz/experimental/simplex/`). The framed Marshal inputs follow this format with their own extensions (`marshal-framing.md`); the Glue fuzz inputs have their own decoders (Section 5).
Companion specifications:
- `consensus/fuzz/experimental/specs/simplex-n7-and-floor-profiles.md`
- `consensus/fuzz/experimental/specs/slow-spells-composition-and-scaling.md`
- `consensus/fuzz/experimental/specs/unified-gst-model.md`

Citations name a file and an item, never a line number.

---

## 1. Goal and Motivation

A positional decoder takes each draw from the next bytes of the input. Fleet corpora stay short: the median input is about 10 bytes, and a large share of targets have an average input of 8 bytes or less. So a positional decoder gives every field past the first few bytes its fallback value: a seven-node positional decoder that draws a `u64` static partition seed spends 8 of at most 17 bytes on that seed alone, and late fields (forwarding, certification, withheld blocks, reporting, rejected certification) are almost never fuzzed. Starter seeds do not fix this: few targets have them, they are short, and a new target starts without any.

In the composable static-extension format each framed target (Section 5) reads a small fixed core and a fixed list of typed extensions, has no TLV, and has a defined short-input fallback.

Why static composable extensions, and not TLV or a whole-input `FuzzRng`:

- **No TLV (`[ext_id][len][val]`).** Every target knows its exact extension list at compile time and owns its own corpus. `ext_id` and `len` bytes on the wire waste mutations, and a mutated tag or length shifts every later offset.
- **Minimal target-matched prefixes.** Each target includes only the fixed-size extensions its runner reads: no bytes for omitted extensions and no reserved bytes. Another fuzzing axis is another extension type, appended by the targets that read it; `encode` builds their seeds.
- **Locality over a whole-input `FuzzRng`.** `FuzzRng` reads an 8-byte sliding window (`utils/src/rng.rs`, `FuzzRng`). On inputs of 8 bytes or less one flipped bit changes every block of every stream; on longer inputs, configuration, fault plans, sizes and runtime scheduling drawn from overlapping slices couple independent subsystems at shared offsets. Each extension and the runtime tape get their own disjoint byte region on normal inputs (`len >= P + 8`), which keeps bit and field locality and gives libFuzzer's crossover whole fields. Pure unsanitized seed sweeps are outside this format.
- **Shared runners.** Each target's typed `FramedInput` converts with `.into_fuzz_input()` into the shared `FuzzInput` struct, filling omitted extensions with `mild_default()` or target defaults, so the runners (`run_standard_once`, `fuzz_audit`, chaos, Twins) are not generic over the input.

---

## 2. Framing Architecture, Assembly Order and Target-Specific Plumbing

The codec lives in `core/src/framing.rs` (traits, framed inputs, padding) and `core/src/extensions.rs` (the extension types). It is stable Rust.

### 2.1 `ConfigExtension` and `PlanExtension`

```rust
/// Deterministic bit-packed configuration or scenario extension.
/// Invariants:
///   1. `Self::decode(&[0u8; Self::LEN]) == Self::mild_default()`
///   2. Round-trip: `Self::decode(&encoded)` recovers the same extension value.
pub trait ConfigExtension: Sized {
    const LEN: usize;
    const FALLBACK_TAG: u8;
    fn mild_default() -> Self;
    fn decode(bytes: &[u8]) -> Self;
    fn encode(&self, out: &mut [u8]);
}

/// Raw-entropy fault-plan extension (`ClogExt`, `SlowExt`, `CompoundExt`).
/// Exempt from the `decode(&[0; LEN]) == empty_baseline()` rule:
///   - `empty_baseline()` is called only when the entire fuzz input is `&[]`.
///   - `decode_slot(slot)` is called for every non-empty input and keeps the raw
///     `slot` bytes, so `encode_slot` reproduces the exact 16-byte wire slot
///     without inverting `FuzzRng`.
pub trait PlanExtension: Sized {
    const LEN: usize; // 16 bytes
    const FALLBACK_TAG: u8;
    fn empty_baseline() -> Self;
    fn decode_slot(slot: &[u8; 16]) -> Self;
    fn encode_slot(&self, out: &mut [u8; 16]);
}
```

- **Tuple arity `1..=12`.** A macro implements `FramedInput<(C1, ..., Ck)>` (config extensions only) and `SlottedFramedInput<(C1, ..., Ck), P>` (config extensions followed by one trailing `PlanExtension`) for `k = 1..=12`.
- **Bit and byte order.** Bit `0` is the LSB (`1 << 0`), bit `7` the MSB (`1 << 7`). Multi-byte integers are little-endian.
- **Shared `impl Arbitrary for FuzzInput`.** `FuzzInput::arbitrary(u)` delegates to the standard tuple (four nodes, or five or six for one configuration selector each) `FramedInput<(BaseExt<StandardN4>, TermExt, NetworkExt<StandardN4>, StrategyExt, WithholdExt, KnobsExt, CongestionExt, HeteroExt, ChannelCutExt, FaultProfileExt, StorageIoExt)>` (`P = 24 B`). This gives the `&[]` baseline decode that `gray::decode`, `rollback::decode` and the core and Simplex unit tests that call `FuzzInput::arbitrary_take_rest(Unstructured::new(&[]))` rely on.
- **Shared encoder.** `FramedInput::encode(&self) -> Vec<u8>` and `SlottedFramedInput::encode(&self) -> Vec<u8>` serialize every extension in order, followed by the runtime tape. Seed generation and unit tests use them directly, so the encoder and the decoder cannot drift.

### 2.2 Assembly Order of `.into_fuzz_input()`

Each `ConfigExtension` decodes raw bit-level indices and selectors from its own fixed byte slice, with no cross-extension coupling during wire decoding. Then `.into_fuzz_input()` resolves the derived fields that depend on more than one extension, in this order:

1. **Base and committee.** Resolve `required_containers`, `forwarding`, `sizes_enable`, `mailbox_size` and `reporting` (from `BaseExt`); `term_length`, the raw `optimistic_views` selector and `handoff` (from `TermExt` or `NotarizeOmissionExt`, if present); `configuration`, `partition`, `static_part_seed`, `degraded_draw`, `slow_certifiers`, `certify_mode` and `certify_target` (from `NetworkExt` or `GhostNetExt`, if present; otherwise target defaults); `knobs` (from `KnobsExt`, if present; otherwise `KnobPlan::DEFAULT`); `congestion` (from `CongestionExt`, if present; otherwise `CongestionPlan::OFF`); `hetero` (from `HeteroExt`, if present; otherwise `HeteroPlan::DEFAULT`); `channel_cut` (from `ChannelCutExt`, if present; otherwise `ChannelCutPlan::OFF`); `storage_io` (from `StorageIoExt`, if present; otherwise `StorageIoPlan::OFF`); and `fault_profile` (from `FaultProfileExt`, if present; otherwise `FaultProfilePlan::OFF`). None depends on another extension: the settings of each node are resolved from the finished input (`FuzzInput::node_config`).
2. **Honest `degraded_victim`.** Resolve `degraded_victim = faults + (raw_victim % correct)` with `configuration` from step 1.
3. **Strategy (`StrategyExt`, if present).** Resolve `fault_bound = ((required_containers * num) / den).clamp(1, required_containers)` and `fault_rounds` in `[min_f ..= max_f]` (`min_f = MIN_NUMBER_OF_FAULTS.min(fault_bound)`, `MIN_NUMBER_OF_FAULTS = 2`, `max_f = (fault_bound / FAULT_INJECTION_RATIO).max(min_f)`) with `required_containers` from step 1.
4. **Withholding (`WithholdExt`, if present).** Resolve `withhold_view` (clamped to at least 1, over `fault_bound` from step 3) and `withhold_target = faults + (raw_target % correct)` (with `configuration` from step 1).
5. **Liveness lane (`KnobsExt`, if present).** If bit 6 of `KnobsExt` byte 0 is set (`LIVENESS_LANE`, Section 3.12), every mode that makes a run safety-only is drawn at the liveness-safe mode with the same parameters: an `Aggressive` knob plan resolves as `LivenessSafe` over the same slots (`KnobsExt::resolve_in_lane`), `WithholdExt` gives `BlockFilterChoice::None`, persistent congestion and a persistent channel cut become temporary, an `Aggressive` heterogeneous plan becomes `LivenessSafe`, and `PersistentGrayAndClog` becomes `GrayAndClog` (each plan's `liveness_safe`). With the bit clear, every extension keeps its drawn mode, so the lane splits the inputs of a tuple with `KnobsExt` into a liveness-safe half and a half that draws every safety-stress mode.
6. **Non-quiet `term == 1` normalization.** If `term_length == 1`, set `optimistic_views = ViewDelta::zero()`: lookahead is unused at term 1.
7. **Quiet-pair post-coercion, last.** If `NetworkExt` selected the quiet pair, apply the quiet-pair overrides (`core/src/framing.rs`, `FramedInput::into_fuzz_input`): `Connected`, `CertifyChoice::Always`, `BlockFilterChoice::None`, `slow_certifiers = true`, `optimistic_views >= 1`, `required_containers >= 16`, and `Handoff::Vote` at term 1. It leaves `knobs`, `congestion`, `hetero`, `channel_cut` and `fault_profile` as drawn.

### 2.3 Passing Target-Specific Values to Runners

`.into_fuzz_input()` fills only the shared `FuzzInput` fields; target-specific values are not stored in `FuzzInput`. Each target's thin framed input takes its target-specific field before it converts the remaining extensions to a `FuzzInput`, and passes both into its runner helper:

- **`NotarizeOmissionExt` (`exp_simplex_cert_mock_audit_notarize_omission`).** `NotarizeOmissionInput = FramedInput<(BaseExt<StandardN4>, NotarizeOmissionExt)>` takes `let victim = usize::from(ext.victim);` and `let base = framed.into_fuzz_input();` (which already carries `handoff` from `NotarizeOmissionExt`), then calls `fuzz_audit_notarize_omission_with::<SimplexCertificateMock>(base, victim)`. Inside `fuzz_audit_notarize_omission_with` (`simplex/src/lib.rs`), `force_notarize_omission(&mut input)` runs first (forcing `N4F0C4`), and `NotarizeOmission::new(victim % input.configuration.n as usize)` replaces `notarize_omission_victim(&input)`. The `FuzzInput` entry `fuzz_audit_notarize_omission(mut input: FuzzInput)` also calls `force_notarize_omission(&mut input)` before it computes `notarize_omission_victim(&input)` on the forced four-node configuration, then delegates to `fuzz_audit_notarize_omission_with`.
- **`RejectCertExt` (`audit`, `attributable_audit`, `attributable_n7_audit`).** Each target's `AuditInput` takes `let reject_cert = ext.reject_cert;` and `let base = framed.into_fuzz_input();`, and calls `fuzz_audit_with::<P>(base, reject_cert)`, where `reject_cert` takes the place of the first-raw-byte test `input.raw_bytes.first().is_some_and(|b| b % 4 == 0)` that `fuzz_audit` (`simplex/src/lib.rs`) applies. For `exp_simplex_cert_mock_attributable_n7_audit`, `fuzz_n7_audit` (`simplex/src/n7.rs`) takes `reject_cert` from `N7AuditInput`'s `RejectCertExt` and passes it to `fuzz_audit_with::<P>(base, reject_cert)`. `exp_simplex_bls12381_vrf_audit` omits `RejectCertExt` and calls `fuzz_audit_with::<SimplexBls12381ThresholdVrf>(base, false)`.
- **`StorageCopyExt` (`stale_restart`, `twins_midcopy`).** Takes `let plan = ext.plan;` and `let base = framed.into_fuzz_input();`, and passes `(base, plan)` into `storage_copy::fuzz`.
- **`TwinConfigExt` and `GhostExt`.** `TwinConfigInput` and `GhostInput` hold `plan` next to `inner`/`base`; they fill `plan` directly from their extension before they hand `(plan, base)` to their runners.

### 2.4 Examples of Contiguous Per-Target Packing

```text
1) exp_simplex_bls12381_vrf_chaos  (P = 18 B; the Chaos tuple on LowCapVrfN4)
   bytes:  0..2       2..4      4..8      8..10     10..12    12..14    14..16    16..18    18..N
         +----------+---------+---------+---------+---------+---------+---------+---------+------+
         | Base<Vrf>| Term 2B | Knobs4B | Cong 2B | Het 2B  | Cut 2B  | StIo 2B | FProf2B | TAPE |
         +----------+---------+---------+---------+---------+---------+---------+---------+------+

2) exp_simplex_cert_mock_audit_notarize_omission  (P = 3 B; victim 2b + handoff 6b)
   bytes:  0..2            2..3                   3..N
         +---------------+----------------------+----------------------+
         | Base<N4> 2B   | NotarizeOmission 1B  |     RUNTIME_TAPE     |
         +---------------+----------------------+----------------------+

3) exp_simplex_cert_mock_stale_restart / _twins_midcopy  (P = 5 B; Campaign role)
   bytes:  0..2        2..4          4..5             5..N
         +-----------+-------------+----------------+------------------+
         | Base (2B) | Term (2 B)  | StorageCopy 1B |   RUNTIME_TAPE   |
         +-----------+-------------+----------------+------------------+

4) exp_simplex_cert_mock_ghost_cluster  (P = 8 B; no Strategy)
   bytes:  0..2        2..4          4..7            7..8          8..N
         +-----------+-------------+---------------+-------------+-----+
         | Base (2B) | Term (2 B)  | GhostNet (3B) | Ghost (1 B) |TAPE |
         +-----------+-------------+---------------+-------------+-----+

5) exp_simplex_cert_mock_attributable_n7_audit  (P = 25 B; RejectCertExt at byte 10, KnobsExt at 11, CongestionExt at 15, HeteroExt at 17, ChannelCutExt at 19, FaultProfileExt at 21, StorageIoExt at 23;
   exp_simplex_cert_mock_audit and _attributable_audit have the same layout on Base<N4> and Net<N4> without StorageIoExt, P = 23 B)
   bytes:  0..2       2..4      4..8        8..9      9..10     10..11     11..15    15..17    17..19    19..21    21..23    23..25    25..N
         +----------+---------+-----------+---------+---------+----------+---------+---------+---------+---------+---------+---------+------+
         | Base<N7> | Term 2B | Net<N7>4B | Strat1B | Wthld1B | RejCrt1B | Knobs4B | Cong 2B | Het 2B  | Cut 2B  | FProf2B | StIo 2B | TAPE |
         +----------+---------+-----------+---------+---------+----------+---------+---------+---------+---------+---------+---------+------+

6) exp_simplex_cert_mock_compound  (P = 40 B; 4 disjoint fault sub-slots)
   bytes:  0..24 (Base+Term+Net+Strat+Wthld+Knobs+Cong+Het+Cut+FProf+StIo)  24..40 (CompoundExt: 1+5+5+5)  40..N
         +------------------------------------------------------------+----------------------------+------+
         | Config Extensions (24 B)                                   | AX| CLOG | SLOW | THIRD    | TAPE |
         |                                                            | 1B|  5B  |  5B  |  5B      |      |
         +------------------------------------------------------------+----------------------------+------+

7) exp_simplex_cert_mock_mallory  (P = 4 B header + 31 B schedule = 35 B; min 43 B)
   bytes:  0..4 (Base+Term)   4..35 (unpadded schedule)   35..N (>= 8 B entropy)
         +------------------+---------------------------+----------------------+
         | Base+Term (4 B)  | MallorySchedule (31 B)    | Padded Entropy       |
         +------------------+---------------------------+----------------------+
```

---

## 3. Bit-by-Bit Specification of Every Extension

Every `ConfigExtension` maps `0` to its mild or inactive default. Known slack, documented here and not a defect: small modulo biases; unused high bits in `StandardN7` and `LowCapVrfN4` `required_containers`; `certify` bits inactive on `F1`/`F2` runs; the `slow_certifiers` bit unused on the four `fuzz_audit` targets; the high 6 bits of `RejectCertExt`; `reporting` forced to `Solo` on `audit_notarize_omission`; `partition` and `static_part_seed` overridden on `faulty_net`; the `term_length` and `optimistic_views` bits of `TermExt` unused on the three VRF targets; the `sizes_enable` bit unused on `_byzzfuzz`, whose runner arms no size plan; bit 7 of `KnobsExt` byte 0, and its slot bytes beyond its count or in a `Mild` plan; the bits of `CongestionExt` beyond its mode in an `Off` or `BurstOnly` plan; the bits of `HeteroExt` beyond its mode in a `Homogeneous` plan, and the lookahead axis at term length 1; the bits of `ChannelCutExt` beyond its mode in an `Off` plan, bit 7 of both its bytes, the peer select of an `All` scope, and the block-relay channel on `chaos`; the bits of `StorageIoExt` beyond its mode in an `Off` plan, its op class in a restart or bit flip plan, its rate in a bit flip plan and its bit select in an I/O error or restart plan; the bits of `FaultProfileExt` beyond its mode in a no-profile plan, which of `4..=7` its mode is, and the upper two bits of its profile id in a `PersistentGrayAndClog` plan.

### 3.1 Config Extension `BaseExt<P: CoreProfile>` (`LEN = 2 B`, `FALLBACK_TAG = 0x10`): in every framed target

```text
  Byte 0 (StandardN4/N7/Vrf): [ req_containers (5b: 0..4) | forwarding (2b: 5..6) | sizes_en (1b: 7) ]
  Byte 0 (FastN4):            [ req_containers (4b: 0..3) | slow_cert (1b: 4) | fwd (2b: 5..6) | sizes_en (1b: 7) ]
  Byte 1 (all profiles):      [ mailbox_size (4b: 0..3)   | reporting (4b: 4..7) ]
```

| Field | Bits | Decoding / Table (`0` = mild default) |
|---|---|---|
| `required_containers` | Byte 0, `0..=4` (`0..=3` for `FastN4`) | - **`StandardN4` (cap 30):** `0..=29` -> `1..=30` (every integer `1..=30` covered), `30` -> `4`, `31` -> `8`. 43.75% of draws exceed 16.<br>- **`StandardN7` (cap 16):** `1 + (bits % 16)` (uniform `1..=16`; bit 4 is slack).<br>- **`FastN4` (cap 16):** `1 + bits` (4b, uniform `1..=16`).<br>- **`LowCapVrfN4` (cap 8):** `1 + (bits % 8)` (uniform `1..=8`; bits 3-4 are slack).<br>- **Deeper runs:** no profile draws more than 30 containers; `evidence` (cap 40) and `flood` (cap 60) draw deeper runs with their own decoders. |
| `slow_certifiers` (`FastN4` only) | Byte 0, `4` (1b) | `0 = false`, `1 = true` (50/50). Other profiles carry `slow_certifiers` in `NetworkExt`. |
| `forwarding` | Byte 0, `5..=6` (2b) | `[Disabled, SilentVoters, SilentLeader, SilentVoters]` (`0 -> Disabled`; 25% / 50% / 25%). |
| `sizes_enable` | Byte 0, `7` (1b) | `0` = default store and buffer sizes; `1` = call `sizes::arm(input.runtime_tape())`, which applies `SIZES_TAG` itself (no caller pre-XOR) and draws all nine `Sizes` dimensions (`core/src/sizes.rs`, `Sizes`). Effective rate: 50% gate x 50% per field = 25% per field. |
| `mailbox_size` | Byte 1, `0..=3` (4b) | `0..=7` -> `DEFAULT_MAILBOX_SIZE` (50%), `8..=9` -> `1`, `10` -> `2`, `11..=12` -> `4`, `13..=14` -> `512`, `15` -> `2048`. |
| `reporting` | Byte 1, `4..=7` (4b) | 16 entries covering all nine `ReporterWiring` variants: `0..=3` `Solo`, `4..=5` `SecondSlot`, `6..=7` `EmptySlot`, `8..=10` `ProbeSecond(Ok/Backoff/Closed)`, `11..=13` `ProbeFirst(Ok/Backoff/Closed)`, `14` `ProbeSecond(Closed)`, `15` `ProbeFirst(Closed)`. |

### 3.2 Config Extension `TermExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x11`): every framed target except `audit_notarize_omission`

The VRF scheme rotates its leader every view (effective term length 1, no lookahead), so the three VRF targets use only `handoff`: at term length 1 every view is a term start, and a proposal on a parent that is not yet certified asks the application for its handoff decision. Their `term_length` and `optimistic_views` bits are slack.

```text
  Byte 0: [ term_length (4b: 0..3) | optimistic_views (4b: 4..7) ]
  Byte 1: [ handoff (8b: 0..7, about 1/3 each) ]
```

| Field | Bits | Decoding / Table |
|---|---|---|
| `term_length` | Byte 0, `0..=3` (4b) | 16 entries weighted away from `term = 1`, where lookahead is unused: `[1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5]` (`0 -> 1`; 12.5% `term = 1`, 18.75% each for `2` and `3`, 25% each for `4` and `5`). |
| `optimistic_views` | Byte 0, `4..=7` (4b) | **Non-quiet runs:** at `term_length == 1` always `0` (step 6 of Section 2.2). Otherwise bit 7 `== 0` (50%) -> `0`; bit 7 `== 1` (50%) -> `1 + (bits_4_6 % (term_length + 2))`. This keeps the whole `[0 ..= term_length + 2]` range of `sample_optimistic_views`, including `3`, `4` and `6` at `term = 5` and all `term +/- 1` values.<br>**Quiet pair:** the quiet-pair coercion runs last (step 7), so `optimistic_views >= 1` and `Handoff::Vote` at term 1 still hold. |
| `handoff` | Byte 1, `0..=7` (8b) | `0..=85 -> Wait` (33.6%), `86..=170 -> Stage` (33.2%), `171..=255 -> Vote` (33.2%) (`0 -> Wait`). |

### 3.3 Config Extension `NetworkExt<P: CoreProfile>` (`LEN = 4 B`, `FALLBACK_TAG = 0x12`): Standard, VRF audit, N7, audit and the three 40-byte fault targets

```text
  Byte 0:     [ partition (2b: 0..1) | degraded_draw (3b: 2..4) | degraded_victim (3b: 5..7) ]
  Byte 1:     [ configuration (4b: 0..3) | slow_certifiers (1b: 4) | certify_target (3b: 5..7) ]
  Bytes 2..3: [ static_part_seed (14b: 0..13, u16 LE) | certify_mode (2b: 14..15) ]
```

| Field | Bits | Decoding / Table |
|---|---|---|
| `partition` | Byte 0, `0..=1` (2b) | `[Connected, Static, Adaptive, Adaptive]` (`0 -> Connected`; 25% / 25% / 50%). |
| `degraded_draw` | Byte 0, `2..=4` (3b) | `7` -> `true`, `0..=6` -> `false` (`0` = off). 12.5% raw, about 2.9% effective after `Connected` and `!quiet_pair`. |
| `degraded_victim` | Byte 0, `5..=7` (3b) | `faults + (bits % correct)`: always an honest node. `setup_degraded_network` takes it as its explicit `victim: usize` parameter, and the fault-budget admission and the continuation link oracle read it directly. |
| `configuration` | Byte 1, `0..=3` (4b) | - **`StandardN4` (cap 30):** `0..=11` -> `N4F1C3` (75%), `12` -> `N5F1C4`, `13` -> `N6F1C5`, `14` -> `N4F0C4` quiet pair (at least 16 containers), `15` -> `N4F0C4`.<br>- **`LowCapVrfN4` (cap 8):** no quiet-pair arm: `0..=13` -> `N4F1C3`, `14..=15` -> `N4F0C4`.<br>- **`StandardN7` (cap 16):** `0..=9` -> `N7F2C5` (62.5%), `10` -> `N5F1C4`, `11` -> `N6F1C5`, `12` -> `N7F1C6`, `13` -> `N7F0C7` quiet pair (16 containers), `14` -> `N7F0C7`, `15` -> `N7F5C2`.<br>`N5F1C4` and `N6F1C5` have one faulty node and quorums of 4 and 5, above `2f + 1 = 3`; they are valid configurations, so their runs check liveness as `N4F1C3` runs do. |
| `slow_certifiers` | Byte 1, `4` (1b) | `0 = false`, `1 = true` (50/50; unused on the four `fuzz_audit` targets). |
| `certify_target` | Byte 1, `5..=7` (3b) | `bits % n` (supports `n = 4..8`; active only under `F0`). |
| `static_part_seed` | Bytes 2..3, `0..=13` (14b LE) | `0..=16383`. The partition covers the `n` nodes of the selected configuration (`CoreProfile::static_partition`). **N=4:** `SetPartition::n4(1 + (seed % 14))`. **N=5, 6, 7:** `SetPartition::sample_nontrivial(n, ..)` over the seed's two little-endian bytes and six zero bytes. The sampler uses fixed block shapes (`core/src/utils.rs`, `SetPartition::sample_nontrivial`): five for five nodes (4+1; 3+2, which leaves no side the quorum of 4; 2+2+1; 2+1+1+1; five singletons), with 41 of the 51 non-trivial partitions; six for six nodes (5+1; 4+2 and 3+3, which leave no side the quorum of 5; 3+2+1; 2+2+2; six singletons), with 107 of the 202; seven for seven nodes, with 344 of the 876. The seeds reach every partition of the five- and six-node shapes; 14 bits give 18.7 times as many seeds as there are non-trivial partitions of seven nodes. |
| `certify_mode` | Bytes 2..3, `14..=15` (2b) | `0..=1` -> `Always` (50%), `2` -> `SinglePending` (25%), `3` -> `SingleCancel` (25%) (active only under `F0`). |

### 3.4 Config Extension `StrategyExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x13`)

- Byte 0: `fault_bound_pct` (3b, `0..=2`: fractions `[1/1, 1/1, 3/4, 1/2, 1/3, 1/4, 1/8, 0/1]` as `((req * num) / den).clamp(1, req)`, never 0) | `fault_rounds_pct` (2b, `3..=4`: linear over `[min_f ..= max_f]`, Section 2.2 step 3) | `strategy` (3b, `5..=7`: `0..=5 -> SmallScope`, `6 -> FutureScope`, `7 -> AnyScope`).

### 3.5 Config Extension `WithholdExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x14`)

- Byte 0: `withhold_draw` (3b, `0..=2`: `7 -> true`, `0..=6 -> false`, 12.5%) | `withhold_view_pct` (2b, `3..=4`: `[1, (fb/3).max(1), (2*fb/3).max(1), fb.max(1)]`, at least 1) | `withhold_target` (3b, `5..=7`: `faults + (bits % correct)`).

### 3.6 Config Extension `RejectCertExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x15`): only the three mock `fuzz_audit` targets (`audit`, `attributable_audit`, `attributable_n7_audit`; `bls12381_vrf_audit` omits it)

- Byte 0: `reject_cert = (byte % 4 == 3)` (`0 -> false`, 25%; the high 6 bits are slack). Passed to `fuzz_audit_with(base, reject_cert)`.

### 3.7 Config Extension `NotarizeOmissionExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x16`): only `exp_simplex_cert_mock_audit_notarize_omission`

```text
  Byte 0: [ victim (2b: 0..1) | handoff (6b: 2..7, about 1/3 each) ]
```

- `victim` (bits `0..=1`): `0..=3`, exactly uniform over `n = 4` (`0 -> 0`), passed to `fuzz_audit_notarize_omission_with(base, victim)`.
- `handoff` (bits `2..=7`, `0..=63`): `0..=21 -> Wait` (34.4%), `22..=42 -> Stage` (32.8%), `43..=63 -> Vote` (32.8%) (`0 -> Wait`), filled into `base.handoff` by `.into_fuzz_input()`; the audited Standard runner reads it from there.

### 3.8 Config Extension `StorageCopyExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x17`): only `stale_restart` and `twins_midcopy`

- Byte 0: `plan = byte % (PLAN_MAX + 1)` (`0 -> 0`; `PLAN_MAX` of `simplex/src/storage_copy.rs`), passed to `storage_copy::fuzz`.

### 3.9 Config Extension `TwinConfigExt` (`LEN = 6 B`, `FALLBACK_TAG = 0x19`): only `twin_config` and `twin_terms`

- Stores `raw_slot: [u8; 6]` directly, so `encode` reproduces the exact 6 wire bytes (lossless round trip).
- Derives the `ConfigPlan` with:
  ```rust
  let mut plan_bytes = self.raw_slot;
  plan_bytes[0] ^= ConfigPlan::SAME_AS_PRIMARY; // 0xA8
  ConfigPlan::from_bytes(plan_bytes)
  ```
- When `raw_slot == [0u8; 6]` (including `&[]`), `plan_bytes == ConfigPlan::PRIMARY_BYTES` (`[0xA8, 0, 0, 0, 0, 0]`, "same as primary": 1 s / 1.5 s timers), which meets the zero-is-mild invariant.

### 3.10 Config Extensions `GhostNetExt` (`LEN = 3 B`, `FALLBACK_TAG = 0x1a`) and `GhostExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x1b`): only `exp_simplex_cert_mock_ghost_cluster`

- `GhostNetExt` (3 B): byte 0 = `partition_static` (bit 0: `0 = Connected`, `1 = Static`; Ghost turns Adaptive into Connected) | `degraded_draw` (bits 1..3: `7 -> true`) | `degraded_victim` (bits 4..6: `faults + bits % correct`) | `pad` (bit 7); bytes 1..2 = `static_part_seed` (`u16` LE, `SetPartition::n4(1 + (seed % 14))`).
- `GhostExt` (1 B): byte 0 -> `GhostPlan::from_byte(byte)` (`simplex/src/ghost.rs`, `GhostPlan::from_byte`; `0` is the mild default).

### 3.11 Plan Extensions `ClogExt`, `SlowExt`, `CompoundExt` (`PlanExtension`, `LEN = 16 B`, `FALLBACK_TAG = 0x18`): only the four fault-wrapped framed targets

- **The generic wrappers are separate:** `impl<'a, I: Arbitrary<'a>> Arbitrary<'a>` for `Clogged<I>`, `Slowed<I>` and `FaultEnvelope<I>` reads its plan from the input's tail (`PLAN_TAIL_BYTES`), with `MAX_RAW_BYTES`, the minimum-size checks and `size_hint`, and serves `Clogged<[u8; 4]>`, `FaultEnvelope<u32>` (`clogged_decodes_inner_unchanged`) and Glue. The fault-wrapped Marshal and Ring targets read their plan from a slot after their extensions (`marshal-framing.md`).
- Constructors: `Clogged::new(inner, plan)`, `Slowed::new(inner, plan)` (like `FaultEnvelope::new`, `core/src/fault_envelope.rs`) and `Plans::from_slot(slot: [u8; 16])`.
- `ClogExt` (`clog`, `twins_campaign_clog`): `ClogPlan::draw_some(&slot)` on non-empty inputs (`empty_baseline()` on `&[]`).
- `SlowExt` (`slow`): `SlowPlan::draw(&slot)` on non-empty inputs (`empty_baseline()` on `&[]`; a non-empty input may yield class 0 everywhere and no spells, as `SlowPlan::draw` does). The runner takes `SlowExt::plan_for(n)` for its committee of `n`: that plan for four validators and for the empty baseline, `SlowPlan::draw_for(n, &slot)` otherwise (`simplex/src/inputs.rs`, `slowed`).
- `CompoundExt` (`compound`): `Plans::from_slot(slot)`, with fixed non-panicking array slices over `slot: [u8; 16]`:
  - `axes_mask = 1 + (slot[0] % 7)` (a non-empty 3-bit mask over `{CLOG = 1, SLOW = 2, THIRD = 4}`);
  - `&slot[1..6]` (5 B), the clog sub-slot: `ClogPlan::draw_some` when the `CLOG` bit is set;
  - `&slot[6..11]` (5 B), the slow sub-slot: `SlowPlan::draw` when the `SLOW` bit is set;
  - `&slot[11..16]` (5 B), the third sub-slot: the cut or crash stream when the `THIRD` bit is set.

  Mutating bytes inside a sub-slot never changes `axes_mask` or another fault axis. The runner takes `CompoundExt::plans_for(n)` for its committee of `n`: those plans for four validators and for the empty baseline, `Plans::from_slot_for(n, slot)` otherwise, which reads the same sub-slots and draws the slow plan with `SlowPlan::draw_for(n, ..)` (`simplex/src/inputs.rs`, `enveloped`).
- `RUNTIME_TAPE` starts at `PREFIX_LEN` (byte 20 for `twins_campaign_clog`, byte 40 for `clog`, `slow` and `compound`) and never overlaps the 16-byte plan extension.

### 3.12 Config Extension `KnobsExt` (`LEN = 4 B`, `FALLBACK_TAG = 0x1e`): the Standard targets, `clog`, `slow`, `compound`, `audit`, `attributable_audit`, `attributable_n7_audit`, `bls12381_vrf_audit`, `chaos`, `chaos_hosts`, `bls12381_vrf_chaos` and the six Twins mutator targets; `floor_audit`, `blackout` and `wots_c_blackout` draw it from a tagged stream (Section 6.1)

`KnobsExt` draws a `KnobPlan` (`core/src/knobs.rs`): one value per engine knob, the run's own, which `HeteroExt` (Section 3.14) may change on some honest engines. Each knob has a default, liveness-safe values and, for the first seven, aggressive values. The two sets are disjoint and neither holds the default.

| ID | Knob | Default | Liveness-safe | Aggressive |
|---|---|---|---|---|
| 0 | `leader_timeout` | 1 s | 500 ms, 2 s | 20 ms, 5 s |
| 1 | `certification_gap` | 1 s | 250 ms, 500 ms, 2 s | 1 ms, 5 s |
| 2 | `timeout_retry` | 10 s | 2 s, 5 s, 15 s | 10 ms, 30 s |
| 3 | `skip_margin` | 1 s | 250 ms, 500 ms, 2 s | 1 ms, 10 s |
| 4 | `fetch_timeout` | 1 s | 250 ms, 500 ms, 2 s | 20 ms, 5 s |
| 5 | `fetch_retry_delay` | 100 ms | 20 ms, 50 ms, 250 ms | 0 ms, 2 s |
| 6 | `view_retention` | 10 | 4, 8, 20 | 1, 2 |
| 7 | `skip_policy` | Enabled | Disabled | - |
| 8 | `skip_budget` | Participants | 1, 2 | - |
| 9 | `track_historical_votes` | false | true | - |

The liveness-safe values are safe on the harness network (10 ms links) with 10 ms proposal latency and the 80 ms slow certifier pair of a quiet run. So the liveness-safe leader timeouts stay above the time the slow pair needs to certify a whole term, about 400 ms at term length 5: a waiting or staged handoff holds the term-start vote of a slow incoming leader until then, and a shorter leader timeout can nullify that view, which the quiet-run check rejects.

The certification timeout is the leader timeout plus the certification gap, and the skip timeout is the larger of the certification timeout and the timeout retry plus the skip margin, so every plan meets the engine's timeout rules. The stall timeout that the Standard, audited Standard, Chaos (in one runtime and on hosts), floor and rollback runners draw for their engines' stable terms stays above every engine's certification timeout (`arm_stall_timeout`).

```text
  Byte 0:     [ mode (4b: 0..3) | count (2b: 4..5) | lane (1b: 6) | slack (1b: 7) ]
  Bytes 1..3: [ knob (4b: 0..3) | value (4b: 4..7) ], one slot each
```

- **Mode.** `0..=9` -> `Mild` (62.5%: every knob at its default; bytes 1..3 slack), `10..=13` -> `LivenessSafe` (25%), `14..=15` -> `Aggressive` (12.5%). Zero, and the empty input, are `Mild`.
- **Count.** `0..=1` -> one knob (50%), `2` -> two (25%), `3` -> three (25%).
- **Lane.** Bit 6 set (50%) is the liveness lane (Section 2.2, step 5): an `Aggressive` mode resolves as `LivenessSafe` over the same slots, and the other extensions draw their liveness-safe modes. The structured seed and reach-audit builders leave the bit clear, so their batches keep the modes they name.
- **Slots.** Slot `i` picks its knob among the knobs the earlier slots left, in registry order, by `knob % left` (10, then 9, then 8), so the knobs are distinct. A `LivenessSafe` slot picks `value % safe` among the liveness-safe values. The first slot of an `Aggressive` plan picks one of the seven knobs with aggressive values (`knob % 7`) and `value % aggressive` among its aggressive values, so the plan holds at least one; its later slots pick among the liveness-safe and then the aggressive values of their knob.
- **Lossless.** `KnobsExt` keeps the four raw bytes, so `encode` reproduces them.
- **Runners.** The Standard and audited Standard runners and the chaos runner, on one runtime and on hosts, give every honest engine the plan's leader and certification timeouts and `EngineSettings::from_knobs`, and check the state bounds at its view retention, each as `HeteroExt` leaves them for that engine (Section 3.14). A plan with an aggressive value, or with an unlisted value an override pins (below), makes the run safety-only (`KnobPlan::is_liveness_safe`): no progress check, no quiet-run check, the safety-only waits (the 15 s sleep of a run with no GST and no withheld block is cut to 3 s), and in chaos a 1 s step window and no terminal liveness gate. A liveness-safe plan keeps every check; its progress windows (the post-GST and connected windows, the honest-term tail window, the runtime deadline, and the chaos step and liveness windows) stretch by `liveness_scale_pct`: the largest ratio of the leader, certification and fetch timeouts, the timeout retry and the fetch retry delay to their defaults, 150% with skips disabled, at least 100% and at most 250%. The progress-gap check runs only with every knob at its default. The Twins mutator runner gives every honest engine its timers and engine settings (`HalfSettings::of_node`, `HalfSettings::engine_settings`); an engine whose knobs hold the leader timeout and the certification gap at their defaults, neither pinned by the override, keeps the Twins primary's timers (1 s and 1.5 s), and any other value of either, a pinned default included, gives it the timers of its knobs, as the knob vector prints them. It checks its state bounds at its view retention and stretches its window by `FuzzInput::window_scale`; a plan with an aggressive value drops its liveness check (`standard_liveness`), and so does a liveness-safe plan with a leader, certification or fetch timeout below the Twins primary's (`twins_timers_hold`), since the liveness-safe values are safe on 10 ms links and a Twins hop takes up to a second. The floor runner gives every engine its timers and `EngineSettings::from_knobs` and stretches its genesis wait, restart wait and progress windows; a plan with an aggressive value, which only a cluster bootstrap draws or takes from the override, makes the run safety-only (`HealMode::SafetyOnly`). The blackout runner gives every engine, at its start and at each restart, its timers and `EngineSettings::from_knobs`, and stretches its liveness window and runtime deadline; a plan with an aggressive value makes the run safety-only (`blackout::Report::safety_only`): it asserts no liveness and is still checked for safety and, on WOTS+C, for one-time slots.
- **Reporting.** `KnobPlan`'s `Display` names the plan's class and every value it resolves to: each knob in registry order, then the certification and skip timeouts and the window scale the engines derive, as `knobs=default[leader_timeout=1000ms,certification_gap=1000ms,timeout_retry=10000ms,skip_margin=1000ms,fetch_timeout=1000ms,fetch_retry_delay=100ms,view_retention=10,skip_policy=enabled,skip_budget=participants,track_historical_votes=false,certification_timeout=2000ms,skip_timeout=11000ms,window_scale_pct=100]`. The class is `default`, `liveness_safe`, `aggressive`, `unlisted` or `planted` (below; a plan with an aggressive value is `aggressive`). It holds no space and is printed with the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure; `Case::run` of the knob validation tests (`simplex/src/integration/knobs_validation.rs`) names it in a failed case's error. At replay, `CONSENSUS_FUZZ_KNOB_OVERRIDE` pins knobs of the plan `KnobsExt` gives a run, for example `CONSENSUS_FUZZ_KNOB_OVERRIDE=leader_timeout=2000ms,skip_policy=disabled`: comma-separated `name=value` pairs with the knob names and the value forms of the `Display` (`<n>ms`, a count, `enabled` or `disabled`, `participants`, `true` or `false`), so the knob pairs of a printed plan pin its values. The variable is read once per process and, on a target that applies a knob plan, is a no-op when unset or blank; an unknown name, a knob pinned twice, a malformed value or a value outside the knob's choices panics with the variable and the knob's legal values. A value of the knob's registry row takes its pick and so its class. Any other value from the engine's lower bound to the knob's largest listed value (`Knob::unlisted_range`; the switches and the skip budget, whose ranges hold only listed values, take none) is unlisted: the registry claims nothing for it, so the run checks safety only, and the plan still meets the engine's timeout rules and the stall timeout bound. A set override prints `CONSENSUS_FUZZ_KNOB_OVERRIDE: pins <pairs>` once. `HeteroExt` still changes the pinned values on the engines it picks. The Marshal disrupter, crash, clog, slow, ring, compound, ring-compound and multi-epoch targets draw a knob plan of their own from their tape, through a stream tagged `MARSHAL_KNOBS_TAG` (0x44), and pin the override on it as they arm it (`marshal/src/marshal/end_to_end/knobs.rs`). The Simplex floor and blackout targets draw theirs from the tagged plans stream (`PLANS_TAG`, 0xf3, Section 6.1) and pin the override on it as they draw it, on the empty tape too. A floor late joiner, whose genesis nodes must finalize the floor view before it joins, fails as it decodes when the override pins a value that is not liveness-safe, with a message naming the variable and the plan. Every other Simplex and Marshal target fails at its start when the variable is set, to any text including the empty one, with a message naming the variable and the target (`knobs::reject_override`). No input and no override claims an unlisted value as liveness-safe: only a planted control does, with `Pick::Planted`, a value within the unlisted range and at most the knob's largest default or liveness-safe value, so the run keeps every liveness check and its windows stay within the 250% cap.

### 3.13 Config Extension `CongestionExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x1f`): the Standard targets, `clog`, `slow`, `compound`, `audit`, `attributable_audit`, `attributable_n7_audit`, `bls12381_vrf_audit`, `chaos`, `chaos_hosts`, `bls12381_vrf_chaos` and the six Twins mutator targets; `floor_audit`, `blackout` and `wots_c_blackout` draw it from a tagged stream (Section 6.1)

`CongestionExt` draws a `CongestionPlan` (`core/src/congestion.rs`): bandwidth and backlog limits of the simulated network (`Oracle::limit_bandwidth`, `Oracle::limit_backlog`) and unclog bursts, releases of the clog layer that skip its pacing.

```text
  Byte 0: [ mode (3b: 0..2) | scope (2b: 3..4) | burst (1b: 5) | direction (2b: 6..7) ]
  Byte 1: [ bandwidth (3b: 0..2) | backlog (3b: 3..5) | peer select (2b: 6..7) ]
```

- **Mode.** `0..=3` -> `Off` (50%: no limit and no burst; every other bit slack), `4` -> `BurstOnly` (12.5%: unclog bursts, no limit; every other bit slack), `5..=6` -> `Temporary` (25%: limits from the fault onset to GST), `7` -> `Persistent` (12.5%: limits for the whole run). Zero, and the empty input, are `Off`.
- **Scope**, of the bandwidth limit. `0` -> one honest node, `faults + (select % correct)`; `1` -> that node and the next honest one (wrapping among the honest; every honest node when fewer than two); `2` -> a quorum of nodes (`bounds::quorum(n)`) from that node on, wrapping among all; `3` -> every node.
- **Direction.** `0` -> egress and ingress at the rate; `1` -> ingress only; `2` -> egress only; `3` -> egress at the rate and ingress at a quarter of it, at least 64 B/s (both 0 at a zero rate).
- **Bandwidth.** `[8000, 4000, 2000, 1000, 512, 256, 64, 0]` B/s.
- **Backlog.** `[none, 1, 2, 4, 8, 16, 32, none]` messages per sender, recipient and priority, on every node. The network drops a message that finds its queue full; only a link a bandwidth limit keeps busy queues messages.
- **Burst.** A `BurstOnly` plan always bursts; a `Temporary` or `Persistent` plan bursts when the bit is set.
- **Lossless.** `CongestionExt` keeps the two raw bytes, so `encode` reproduces them.
- **Runners.** A plan with limits is a network fault (`has_network_fault`), so a connected run gets a fault phase. The Standard and audited Standard runners apply the limits after the clogs in `start_fault_phase` (`congestion::apply`); a temporary plan's limits are lifted in `end_fault_phase` before the heal (`congestion::clear`), so every held message then arrives within its link's latency, the heal reads its baselines once the honest nodes have read every message the network delivered to them (`clog::drain`), and the run keeps every check. A persistent plan keeps its limits past GST, so its run checks safety only (`CongestionPlan::is_liveness_safe`). An adaptive cut's early heal waits for GST when the run has limits. A plan other than `Off` drops the quiet-run check (`CongestionPlan::is_mild`). The compound budget grants each target of a temporary plan `Fault::Congested` until GST, and `congestion::clear` records it healed. The chaos runner applies the limits once its network is set up and lifts temporary ones with the finishing phase's last heals, before the terminal liveness gate, which reads its frontier after the same wait as the Standard heal (`await_pre_heal_messages`); a persistent plan skips that gate. A plan with bursts runs inside `clog::with_burst_release` (`simplex::fuzz`, `simplex::fuzz_audit_with`, and `chaos::hosts::run_with` under `simplex::fuzz_chaos_hosts`): clog releases and receiver drains hand the engines everything they free at once. The Simplex engines read every network channel synchronously, so a burst lands on their actors' own mailboxes. The Twins mutator, floor and blackout runners apply the limits (`congestion::apply`) and run no unclog bursts. The Twins mutator runner applies them once the case is chosen and before any engine starts (the shared driver awaits `TwinsBackend::configure_topology`), over the slot order of its heterogeneous settings (Section 3.14), so the honest targets are honest engines, and lifts temporary limits at the GST of its runtime tape (`gst_after`), which also moves its window; a persistent plan drops its liveness check. The floor runner applies and lifts them as the Standard runner does, and a persistent plan makes the run safety-only. The blackout runner applies the limits once its links are set up and lifts temporary ones at `T`, before the liveness window opens; a persistent plan makes the run safety-only.
- **Reporting.** `CongestionPlan`'s `Display`, `congestion=default`, `congestion=burst_only`, `congestion=temp[scope=single(0),dir=both,bps=512,backlog=4,burst]` or `congestion=persistent[...]`, is printed in the input of the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure.

### 3.14 Config Extension `HeteroExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x20`): the Standard targets, `clog`, `slow`, `compound`, `audit`, `attributable_audit`, `attributable_n7_audit`, `bls12381_vrf_audit`, `chaos`, `chaos_hosts`, `bls12381_vrf_chaos` and the six Twins mutator targets; `floor_audit`, `blackout` and `wots_c_blackout` draw it from a tagged stream (Section 6.1)

`HeteroExt` draws a `HeteroPlan` (`core/src/hetero.rs`): local settings that differ between the honest engines of one run. A plan changes five local settings, never the term length: the lookahead (`optimistic_views`), the timers, the view retention with the historical-vote tracking, the forwarding policy and the static handoff decision. Every timer and retention value comes from the registry of `KnobsExt` (Section 3.12), so every engine meets the engine's timeout rules.

```text
  Byte 0: [ mode (3b: 0..2) | axis mask (5b: 3..7) ]
  Byte 1: [ pattern (2b: 0..1) | salt (6b: 2..7) ]
```

- **Mode.** `0..=3` -> `Homogeneous` (50%: every engine at the run's settings; every other bit slack), `4..=6` -> `LivenessSafe` (37.5%), `7` -> `Aggressive` (12.5%). Zero, and the empty input, are `Homogeneous`.
- **Axis mask.** Bit `3` `LOOKAHEAD`, bit `4` `TIMERS`, bit `5` `RETENTION`, bit `6` `FORWARDING`, bit `7` `HANDOFF`. An empty mask is `LOOKAHEAD | TIMERS`; an `Aggressive` mask without `TIMERS` or `RETENTION` gains `TIMERS`. At term length 1 the lookahead does not vary, and a mask of the lookahead alone varies the forwarding policy, so the knobs of an engine do not depend on the term length.
- **Pattern**, the honest engines that change, counted from the first honest index `faults`, rotated by `salt % correct`: `0` -> `Outlier`, one engine; `1` -> `SplitHalf`, `ceil(correct / 2)` engines, all to the same values; `2` -> `AllDistinct`, every honest engine, the engine `k` places along taking the value `k` places along; `3` -> `LeaderSkew`, the first two honest engines (`faults` and `faults + 1`), the second taking the next value. A faulty slot keeps the run's settings.
- **Values.** One stream from the salt (`FuzzRng`) draws every value in a fixed order; each changed engine takes a value other than the run's own:
  - `LOOKAHEAD`: a lookahead in `0..=term_length + 2`.
  - `TIMERS`: one or two of `leader_timeout`, `certification_gap`, `timeout_retry`, `skip_margin`, `fetch_timeout`, `fetch_retry_delay`, `skip_policy` and `skip_budget`, at their default or liveness-safe values (`LivenessSafe`), or also at their aggressive values (`Aggressive`). An `Aggressive` plan draws its first knob among the first six and counts it from an aggressive value the stream draws: the first engine, and every engine of a `SplitHalf`, takes that value, so the plan holds at least one, and the engine `k` places along takes the value `k` places after it among the same values.
  - `RETENTION`: a `view_retention` at its default or liveness-safe values, or also at its aggressive values (`Aggressive`, counted from an aggressive value as the first timer knob is: the first engine, and every engine of a `SplitHalf`, takes 1 or 2), and `track_historical_votes`.
  - `FORWARDING`: `Disabled`, `SilentVoters` or `SilentLeader`.
  - `HANDOFF`: `Wait`, `Stage` or `Vote`. With `salt % 3 == 2`, in the runners whose engines use `block_relay::Application` (Standard, Audit, N7Audit, VrfAudit, compound, clog, slow), every handoff request of the run is answered on its own (`block_relay::arm_per_request_forced`, the stream and draws of `arm_per_request` without its one-in-four gate), which replaces every static decision. The chaos runner's engines use the consensus mock application, whose decision is static, so there the axis gives the engines different static decisions on every salt.
- **Lossless.** `HeteroExt` keeps the two raw bytes, so `encode` reproduces them.
- **Runners.** The Standard and audited Standard runners, the faulty slot's observer engine included, and the chaos runner, on one runtime and on hosts, at the start and at every durable restart, give each engine its own settings (`FuzzInput::node_config`): elector lookahead, leader and certification timeouts, forwarding policy, handoff decision and `EngineSettings::from_knobs`. The stall timeout stays above the largest certification timeout of any engine (`FuzzInput::max_honest_certification_timeout`). The cluster-wide vote and safety checks allow the largest lookahead of any honest engine (`FuzzInput::max_honest_optimistic_views`), the vote check of the audited runner's observer at least the run's own lookahead, and the state bounds of each engine are checked at its own lookahead and view retention. When the static decisions differ, the checks that ask whether a leader may have voted early read that leader's own decision (`block_relay::arm_per_node_handoff`), so an early vote of an engine that waits is still rejected. The chaos runner never answers handoff requests on their own. An `Aggressive` plan makes the run safety-only, as an aggressive knob does: no progress check, no quiet-run check, the safety-only waits, and in chaos a 1 s step window and no terminal liveness gate. A `LivenessSafe` plan keeps every check, in windows stretched by the slowest engine (`FuzzInput::window_scale`, the largest `liveness_scale_pct` of the run's and every engine's knobs, at most 250%), except that the quiet-run and honest-term checks run only when every honest engine holds the same lookahead (`FuzzInput::honest_lookaheads_agree`). A leader issues views up to its own lookahead ahead of its current view, while a peer admits same-term views up to twice its own lookahead plus one ahead of its own, so a peer with a smaller lookahead drops early proposals and their views nullify; production calls the lookahead local policy whose mismatch costs only the optimization. The progress-gap check runs only on a `Homogeneous` plan. Chaos on hosts gives each engine the same settings at the start and at every restart, and each reporter audits its engine at that engine's own lookahead; on the VRF chaos and VRF audit targets the elector's term length is 1, so the plan does not vary the lookahead there, and a plan whose mask varies only the lookahead varies the forwarding policy instead (`FuzzInput::node_config`, `HeteroPlan::node_config`). A trusted continuation clears the plan when it plans its prefix (`continuation::Hook::plan`), since its pins and its topology hold one lookahead and one handoff decision for every honest engine. The Twins mutator runner gives each honest engine its own settings (`HalfSettings::of_node`): elector lookahead, timers, forwarding policy, handoff decision and engine settings, those of its slot once the case is chosen (the compromised participants take the first `faults` slots, the honest ones the rest, each in index order), so the plan's honest nodes are honest engines; its vote and safety checks allow the largest lookahead of any honest engine, and the state bounds of each engine are checked at its own lookahead and view retention. The floor runner gives each engine, at the start and at a restart, its own settings (`FuzzInput::node_config`), checks safety at the largest honest lookahead and each engine's state bounds at its own settings. The blackout runner gives each engine, at the start and at every restart, its own settings, and its safety checks allow the largest lookahead of any live engine. The three runners arm `block_relay::arm_per_node_handoff` when the static decisions differ, and none answers handoff requests on their own. An `Aggressive` plan drops the Twins liveness check and makes a floor or blackout run safety-only.
- **Reporting.** `HeteroPlan`'s `Display`, `hetero=default`, `hetero=safe[axes=lookahead+timers,pat=split,salt=12]` or `hetero=aggressive[axes=timers+ret,pat=outlier,salt=3]`, is printed in the input of the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure.

### 3.15 Config Extension `ChannelCutExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x21`): the Standard targets, `clog`, `slow`, `compound`, `audit`, `attributable_audit`, `attributable_n7_audit`, `bls12381_vrf_audit`, `chaos`, `chaos_hosts`, `bls12381_vrf_chaos` and the six Twins mutator targets; `floor_audit`, `blackout` and `wots_c_blackout` draw it from a tagged stream (Section 6.1)

`ChannelCutExt` draws a `ChannelCutPlan` (`core/src/channel_cut.rs`): a cut of single role channels of the validators, where a partition, a clog or a block cut stops every channel of a node at once. A Simplex validator of the block-relay runners disseminates over four channels: `Pending` (P2P channel 0, votes and the leader's proposal), `Recovered` (P2P channel 1, certificates), `Resolver` (P2P channel 2, certificate backfill) and `BlockRelay` (the full blocks of `block_relay::Relay`, its prepare, propose and forward broadcasts). A cut drops what it cuts: a dropped message or block is never delivered, also after the heal.

```text
  Byte 0: [ mode (3b: 0..2) | channels (4b: 3..6) | slack (1b: 7) ]
  Byte 1: [ direction (2b: 0..1) | scope (2b: 2..3) | peer select (3b: 4..6) | slack (1b: 7) ]
```

- **Mode.** `0..=3` -> `Off` (50%: no cut; every other bit slack), `4..=6` -> `Temporary` (37.5%: the cut holds from the fault onset to GST), `7` -> `Persistent` (12.5%: the cut holds for the whole run). Zero, and the empty input, are `Off`.
- **Channels**, a mask with bit `0` `Pending`, bit `1` `Recovered`, bit `2` `Resolver` and bit `3` `BlockRelay` (`ChannelMask::select`): `0` and `8` -> `BlockRelay`, `15` -> `Resolver`, every other value itself. Every plan cuts one, two or three of the four channels, never none and never all four. `BlockRelay` is cut with `Pending` open (a proposal without its block) on 5 of the 16 values, and `Pending` with `BlockRelay` open (a block without its proposal) on 4.
- **Direction**, of a target's messages: `0..=1` -> `Bidirectional`, what it sends and what it receives; `2` -> `Inbound`, what it receives; `3` -> `Outbound`, what it sends.
- **Scope**, counted from the honest participant `faults + (select % correct)`: `0` -> `SingleHonest`, that node; `1` -> `PairHonest`, that node and the next honest one (every honest node when fewer than two); `2` -> `HalfHonest`, `max(correct / 2, 1)` honest nodes from it on, each wrapping among the honest; `3` -> `All`, every participant, the Byzantine ones included, so an outbound or bidirectional cut also drops what a Disrupter sends on the cut channels. The P2P receivers of faulty slots are never wrapped, so no cut drops a P2P message to a Disrupter; the block filter covers every slot of the relay.
- **Lossless.** `ChannelCutExt` keeps the two raw bytes, so `encode` reproduces them.
- **Gate.** A run builds one `ChannelCutGate` for its plan, inactive. While active, it drops a message on a cut channel from `origin` to `me` when the direction names a target: `me` or `origin` (`Bidirectional`), `me` (`Inbound`) or `origin` (`Outbound`), and counts its drops per channel. `ChannelCutReceiver` wraps an honest engine's receiver of one P2P channel and discards what the gate drops; the block filter (`simplex/src/lib.rs`, `install_block_filter`) rejects a block that the gate drops on `BlockRelay` (`fault_log::Rejection::Withheld`). Healing the gate deactivates it and records `Fault::ChannelCut` healed for every validator in the armed fault budget. A gate activated until a GST (`activate_until`) drops nothing from that GST on, by the runtime's clock, also before it is healed.
- **Runners.** An active plan is a network fault (`has_network_fault`), so a connected run gets a fault phase, and an adaptive cut's early heal waits for GST. The Standard and audited Standard runners wrap the three receivers of every honest engine, under the happens-before sniffing and over the clog layer, so a dropped message is never recorded as an arrival and `clog::drain` does not wait for it; the block filter consults the gate when the plan cuts `BlockRelay`. `start_fault_phase` activates the gate after the congestion limits, a temporary cut until GST, so what a clog releases at GST passes it whichever task the runtime polls first at that instant. `end_fault_phase` heals a temporary cut after setting the block filter's healed flag and before the congestion clear and `progress::heal`, so nothing sent from the heal is dropped and the heal's barrier finds the fault healed; the run keeps every check but the quiet-run check (`ChannelCutPlan::is_mild`). A persistent cut holds past GST, so its run checks safety only (`ChannelCutPlan::is_liveness_safe`). The relay holds certification pending on a missing block (`set_certify_requires_block`) under a persistent cut of `BlockRelay`, as under `DropRecipient`; under a temporary cut it does not, so a block dropped before GST does not hold a view's certification after it. A trusted continuation passes the gate to its block filter (`configure_block_filter`) and activates it after the prefix release; it never heals. The compound budget grants each target of a temporary plan `Fault::ChannelCut` until GST. The chaos runner cuts the projection of the plan onto the three P2P channels (`ChannelCutPlan::for_p2p_only`: without `BlockRelay`, a `BlockRelay`-only mask becomes `Resolver` and all three P2P channels become `Pending` and `Recovered`), since its engines' blocks go through the consensus mock relay: it activates the gate once its validators run, wraps the receivers of every validator and of every durable restart, and heals a temporary cut with the finishing phase's last heals, before the congestion clear and `clog::release_all`; a persistent cut skips the terminal liveness gate. Chaos on hosts does the same, with the gate on every validator's receivers. The Twins mutator runner cuts the projection of the plan onto the three P2P channels (`ChannelCutPlan::for_p2p_only`), since its block relay's filter carries the Twins routes: it targets the slot order of its heterogeneous settings (Section 3.14), so the honest targets are honest engines, wraps the receivers of every honest engine, activates a temporary cut until the GST of its runtime tape (`gst_after`) and a persistent one for the whole run, and drops its liveness check under a persistent cut. The floor runner wraps the receivers of every engine, a restarted joiner included, and activates and heals the gate as the Standard runner does; a persistent cut makes the run safety-only. The blackout runner cuts the projection onto the three P2P channels (`ChannelCutPlan::for_p2p_only`), since its engines' blocks go through the consensus mock relay: it wraps the receivers of every engine and of every restart, activates the gate at its start and heals a temporary cut at `T`, before the congestion clear and `clog::release_all`; a persistent cut makes the run safety-only.
- **Marshal layout.** The two Marshal compound targets, the two ring compound targets and the multi-epoch target draw a plan outside the framing (`ChannelCutPlan::draw_marshal`, `marshal/src/marshal/end_to_end/channel_cut.rs`) from their disrupter input's raw bytes, the tape after the plan slot, each XOR `MARSHAL_CHANNEL_CUT_TAG` (`0x41`), when the fault envelope has an axis and the raw bytes are not empty; otherwise, and on the empty input, the plan is `Off`. The two bytes have the layout above, except that the channels take five bits (3..7, the slack bit of byte 0 included) over five channels: the four above, with `BlockRelay` as marshal's broadcast of full blocks, or of shards on the coding stack (P2P channel 2), and the engine channels on P2P channels 3, 4 and 5, and `MarshalBackfill` (bit 4, marshal's block backfill on P2P channel 1). `ChannelMask::select_marshal` maps `0` to `BlockRelay`, `31` to `BlockRelay` and `MarshalBackfill`, and every other value to itself, so every plan cuts a strict non-empty subset of the five and each of the 30 such subsets is picked. The run asks its fault budget for the cut after every other fault: a persistent cut enters `SafetyOnly`, so its run checks safety only; a temporary cut makes each honest target `Fault::ChannelCut` until GST, and the run gets no cut when one is refused. The receivers of the five channels of every honest validator, a restarted one included, are wrapped over the clog layer; those of Byzantine validators are not. The gate starts at setup, or at the crash's cut in a crash run. A temporary cut ends on the runtime's clock `FAULT_PHASE` after setup (`ChannelCutGate::activate_until`), where the clogs end, so nothing released then is dropped whichever task the runtime polls first; the runner heals the gate before `progress::heal`, or before `clog::release_all` when its targets come first. The compound report's `Display` carries the plan.
- **Reporting.** `ChannelCutPlan`'s `Display`, `channel_cut=default`, `channel_cut=temp[ch=block_relay,dir=out,scope=single(1)]` or `channel_cut=persistent[ch=pending+recovered+block_relay,dir=in,scope=all]`, is printed in the input of the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure. A Marshal run prints an active plan in its `Report`, at the end of a stall panic, and as `marshal channel cut: <plan> dropped=<counts>` with the fuzz log and when the run panics.

### 3.16 Config Extension `StorageIoExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x22`): the Standard targets, `clog`, `slow`, `compound`, `attributable_n7_audit`, `chaos`, `chaos_hosts` and `bls12381_vrf_chaos`

`StorageIoExt` draws a `StorageIoPlan` (`core/src/storage_io.rs`): storage faults on the voter journal of one victim validator, or of two on the Standard runners.

```text
  Byte 0: [ mode (3b: 0..2) | op class (3b: 3..5) | victim select (2b: 6..7) ]
  Byte 1: [ rate (3b: 0..2) | trigger step (3b: 3..5) | bit select (2b: 6..7) ]
```

- **Mode.** `0..=3` -> `Off` (50%: no fault; every other bit slack), `4..=5` -> `IoError` (25%: I/O errors from the trigger step on), `6` -> `Bitflip` (12.5%: a bit flip in a closed journal blob at a crash), `7` -> `IoErrorOnRestart` (12.5%: I/O errors during a restart). Zero, and the empty input, are `Off`.
- **Op class**, of an `IoError` plan. `0` read, `1` sync, `2` write, `3` read and sync, `4` resize and remove, `5` open and scan, `6` read, write and sync, `7` every operation (open, read, write, sync, resize, remove, scan). An `IoErrorOnRestart` plan fails open, read and scan (`RESTART_OPS`).
- **Victim select.** The victim is `faults + (select % correct)`; on chaos (N4F0C4) any of the four validators.
- **Second victim.** On the Standard and audited Standard runners, a committee of at least seven with at least two Byzantine validators draws a second plan from two bytes of a `FuzzRng` over the runtime tape XOR `STORAGE_IO_SECOND_TAG` (`0x5f`), resolved as `StorageIoExt` resolves its bytes (`StorageIoPlan::draw_second`); an off plan, or an off first plan, gives no second victim. Its victim is correct validator `select % (correct - 1)` of those other than the first victim, and its controller draws from that tape XOR `STORAGE_IO_TAG`, as every controller does from its tape, so from the runtime tape XOR `0x7d`. The input's bytes decode as before.
- **Rate.** `[5, 10, 20, 35, 50, 75, 100, 100]` percent, for each armed operation, drawn from the input's tape XOR `0x22`.
- **Trigger step.** `0..=7`: the first episode step the plan acts at. Steps count from 1, so `0` and `1` both act from the first step, before the engines' first poll.
- **Bit select**, of a `Bitflip` plan: the bit toggled in the flipped byte (`1 << select`). The blob, the non-final page and the byte are drawn from the same stream as the rate.
- **Beyond the contract.** A `Bitflip` plan is beyond-contract: the flip changes synced bytes, and the faults of the `Blob` durability contract (`runtime/src/lib.rs`, `Blob`, "Durability" and "Failures") are torn unsynced writes and errors the operating system reports. So a `Bitflip` plan tests only error propagation and cluster isolation: a read of the flipped journal may fail or truncate the flipped section, which is not a defect, and a victim whose journal a flip changed stays down.
- **Lossless.** `StorageIoExt` keeps the two raw bytes, so `encode` reproduces them.
- **Standard runners.** The Standard and audited Standard runners, under every fault wrapper, apply a plan when the run is not a trusted continuation, its configuration is valid and it has at least one Byzantine validator (`simplex/src/standard_storage.rs`, `armed`); otherwise they clear it, and their reach decoders do the same, so its labels are not recorded. The audited runner of a notarize-omission run clears it. An armed run has a fault phase. Each victim has its own `StorageFaultController`, both in force for the whole run (`storage_io::scope_many`): the panic hook judges each panic against the controller of the victim whose task it is, and fails the run on a panic of any other task. Each victim acts once, `trigger_step` eighths of the fault phase after its onset. An `IoError` plan arms once until GST; a failure it injects must stop the victim's engine within `STOP_WINDOW` after the runner first sees it, and the victim then restarts on its durable storage with the durability checks of every restart. An `IoErrorOnRestart` plan stops the victim, reads its voter journal raw as the ground truth, and restarts it with its opens, reads and scans failing; a failure injected then must stop the engine within `STOP_WINDOW`, or the run fails naming the victim; the faulty incarnation is stopped, a read of the journal that fails leaves the victim down, and one that returns records must keep the ground truth (`judge_journal_readback`) before the victim restarts without faults. A `Bitflip` plan stops the victim and flips one bit of a non-final page of one of its closed journal blobs; a read of the journal must then fail or replay a prefix of the flipped section (`core/src/storage_io.rs`, `judge_journal_replay`), and the victim stays down; with no blob to flip it restarts at once. Each stop and restart begins a new incarnation; only a victim's engine return after an accepted panic of that victim in the same incarnation is excused. GST waits for the last stop and restart. The run checks progress only while its Byzantine validators and its victims that stay down number at most `bounds::max_faults(n)`, and the fault budget armed on the run's thread, if any, grants each down victim as a persistent crash; otherwise it checks safety only, and that budget, when still before GST, enters `SafetyOnly`. A panic the hook did not let unwind, or a return of a victim's engine that is not excused, fails the run also before a stall after GST is reported and after the run's last end-of-run check. The state bounds skip a victim down at the end of the run and measure a restarted victim over its last incarnation. A plan other than `Off` runs the runtime with caught panics, and the runtime deadline grows by `STORAGE_IO_EXTRA` per victim.
- **Runner.** The chaos runner, on one runtime and on hosts, applies a plan (`simplex/src/chaos/storage.rs`, `StorageFaults`). On hosts the reads of the victim's journal while it is down, the ground truth and the readback of an `IoErrorOnRestart` plan and the flip of a `Bitflip` plan, run in a visit to the victim's host (`Crashes::storage`): the host restarts with no task, no channel and no peer set under a clean crash plan, drawing none from the plan stream, and `Crashes::release` crashes it again behind the barrier after each visit, so the victim is unreachable throughout and down afterwards. Every engine's storage is `engine_storage`, with `StorageFaultContext` outermost: it fails an armed operation on the victim's partition with `Error::Io` before the operation reaches the sampled storage delays (`storage_latency`, one episode in four on one runtime), the suspended syncs or the tear shadow, so a failed operation is not delayed, a failed write writes nothing and a failed sync fails before its suspension. A write with `WriteOptions::SYNC` is also a sync. A started read draws its failure when its handle is awaited, after any delay of it and the wrapped storage's read completed: an error of that read keeps its cause and injects nothing, and an empty read draws nothing. An `IoError` plan arms from its trigger step on, once: the first failure it draws disarms it (`StorageFaultController::arm_once`), as does the restart plan's, so a victim that swallows or retries that failure meets no second one that would stop it and excuse the first. A failure injected into the running victim must stop its engine: at each step boundary the episode waits up to 1 s (`STOP_WINDOW`) for the engine to return, and fails if it does not. The return spends and disarms the plan, the victim's tasks are aborted, and unless the schedule has it killed it restarts on its durable storage with the durability checks of every restart. An `IoErrorOnRestart` plan turns the victim's first restart from its trigger step on into three incarnations: the crashed victim's voter journal, read raw (`read_raw_journal`), is the ground truth; the faulty restart fails its opens, reads and scans, and if a failure was injected the engine must return within the same window; at the end of the window the victim is crashed through the backend's Kill, which may tear its unsynced writes, whether or not it returned; a read of the journal after that crash that fails leaves the victim down for the rest of the episode, and one that returns records must keep the ground truth, with only appended records and pruned oldest sections differing (`judge_journal_readback`); the victim then restarts without faults. A `Bitflip` plan flips one bit of a non-final page of one of the victim's closed journal blobs (a blob of at least two pages of `PAGE_SIZE` plus the runtime's `CHECKSUM_SIZE`) at its first crash from its trigger step on; a read of the journal must then fail, or return the records it held before the flip in their order, with every other section unchanged and the flipped section a prefix of what it held, and the victim stays down, so the terminal liveness gate judges the other validators. Storage recovery truncates a page whose checksum fails, so the flip need not make the replay fail. A plan other than `Off` runs the runtime with caught panics. The victim's crash at a Kill or Reload and its restart each begin a new incarnation of the fault controller. Before the crash the plan stops injecting, and a failure already injected into the running engine must stop it within the stop window first; an `IoError` plan is armed again for the restart. A panic hook lets a panic unwind into the runtime only from the poll of a victim task that received an injected failure, and only the victim's engine return after such a panic in the current incarnation is excused; the victim's crashes and every step boundary fail the episode on any other engine return or panic, and the end of the run (after the terminal liveness gate, the settle window and the honest-block check, and before a liveness failure is reported) fails it on any other panic. The finishing phase injects nothing, and the runtime deadline grows by one stop window, one restart downtime and the tear's wait for unsynced writes. A plan never makes an episode safety-only: the full safety suite runs for every mode, and the terminal liveness gate runs whenever every other extension of the input is liveness-safe. An aggressive `KnobsExt` or `HeteroExt` plan, persistent `CongestionExt` limits, a persistent `ChannelCutExt` cut or a persistent `FaultProfileExt` profile keep the episode safety-only, with or without a storage plan.
- **Reporting.** `StorageIoPlan`'s `Display`, `storage_io=default`, `storage_io=io[ops=read+sync,rate=20%,victim=2,step=3]`, `storage_io=bitflip[victim=1,step=2,bit=3]` or `storage_io=restart_io[rate=50%,victim=0,step=1]`, is printed in the input of the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure; the victim number is the victim select. The chaos decision log records each arm, stop, faulty restart and flip.

### 3.17 Config Extension `FaultProfileExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x23`): the Standard targets, `clog`, `slow`, `compound`, `audit`, `attributable_audit`, `attributable_n7_audit`, `bls12381_vrf_audit`, `chaos`, `chaos_hosts` and `bls12381_vrf_chaos`

`FaultProfileExt` draws a `FaultProfilePlan` (`core/src/fault_profile.rs`): a compound fault profile, two or three fault families from a fixed table, and a salt for the plans of its families. It is last in every tuple that has it, except the Standard and seven-node audit tuples, where `StorageIoExt` follows it.

```text
  Byte 0: [ mode (3b: 0..2) | profile id (4b: 3..6) | persistent (1b: 7) ]
  Byte 1: [ seed salt (8b) ]
```

- **Mode.** `0..=3` -> no profile (50%; every other bit slack). `4..=7` -> a profile: `PersistentGrayAndClog` when the persistent bit is set and `profile_id & 3 == 3` (6.25% of all inputs), otherwise profile `1 + profile_id % 10` (43.75%). Zero, and the empty input, are no profile.
- **Families.** Each family states an oracle contract (`OracleContract`): the faults it records in the fault budget (`core/src/fault_budget.rs`), whether the runner lifts it before GST, the runners that apply it and whether it ends a quiet run. Every family lifts its faults before GST and ends a quiet run.

| Family | Budget faults | Runners |
|---|---|---|
| `Clog` | `Clogged` | Standard, N7Audit, Chaos |
| `Slow` | `Slowed` | Standard, N7Audit, Chaos |
| `GrayFailure` | `Gray` | Standard, N7Audit, Chaos |
| `Cut` | `Partitioned` | Standard, N7Audit, Chaos |
| `TornCrash` | `Crashed` | Chaos |
| `Rollback` | `Partitioned`, `Crashed` | Chaos |

- **Profiles.** A runner applies the profile its table gives for the drawn one (`FaultProfilePlan::on`): the profile itself where the runner is native to it, otherwise the substitute below. Every profile but `PersistentGrayAndClog` lifts every family before GST; that one keeps its gray failure past GST, so its run checks safety only.

| ID | Profile (`Display` name) | Families | Native runners | Substitute elsewhere |
|---|---|---|---|---|
| 1 | `gray+clog` | `GrayFailure`, `Clog` | all | - |
| 2 | `gray+slow` | `GrayFailure`, `Slow` | all | - |
| 3 | `clog+slow` | `Clog`, `Slow` | all | - |
| 4 | `gray+clog+slow` | `GrayFailure`, `Clog`, `Slow` | all | - |
| 5 | `gray+cut` | `GrayFailure`, `Cut` | all | - |
| 6 | `torn_crash+gray` | `TornCrash`, `GrayFailure` | Chaos | `gray+clog` |
| 7 | `torn_crash+gray+clog` | `TornCrash`, `GrayFailure`, `Clog` | Chaos | `gray+clog+slow` |
| 8 | `rollback+slow` | `Rollback`, `Slow` | Chaos | `clog+slow` |
| 9 | `rollback+clog` | `Rollback`, `Clog` | Chaos | `gray+clog` |
| 10 | `rollback+gray` | `Rollback`, `GrayFailure` | Chaos | `gray+cut` |
| 11 | `persistent_gray+clog` | `GrayFailure` (persistent), `Clog` | all | - |

- **Streams.** Each family draws its plan from the runtime tape with byte `i` plus `(i + 1)` times the salt (wrapping) and XOR its tag (`FP_CLOG_TAG = 0x51`, `FP_SLOW_TAG = 0x52`, `FP_GRAY_TAG = 0x53`, `FP_ROLLBACK_TAG = 0x54`, `FP_CUT_TAG = 0x55`), followed by the salt XOR its tag (`FaultProfilePlan::stream`), so every draw depends on the salt from its first byte, a zero salt leaves the tape XOR the tag, and no salt makes one family's stream the tape XOR another constant: the clogs with `ClogPlan::draw_some`, the slow links with `SlowPlan::draw_for(n, ..)`, the gray failure with `GrayFailurePlan::draw_for(.., n, required_containers)`, its victim moved to the honest validator `faults + (victim % correct)` and the Byzantine validators `0..faults` taken out of its peers (`GrayFailurePlan::exclude_peers`), the cut with `SetPartition::sample_nontrivial(n, ..)`, unconstrained also beside a gray failure (an all-singleton or no-quorum cut can leave the gray failure no linked pair), and the rollback with `RollbackPlan::draw_for(.., n)`.
- **Admission.** `fault_profile::admit` asks the run's fault budget for the faults each family puts on its validators: temporary until the run's GST, and persistent for the gray failure of `PersistentGrayAndClog`. A family is armed only when every request it makes is granted. It is left out when an outer wrapper of the run applies it (the plan of `clog`, `slow` or `compound`) or when the run cannot take it: slow links, a gray failure or a cut outside 2 to 8 validators, a cut on a network that is not connected, a gray failure with fewer than two honest validators (its honest victim needs an honest peer), and a rollback outside 4 to 8 validators. `fault_profile::prepare_budget` makes the budget: `f = bounds::max_faults(n)`, the barrier deadline at GST, `SafetyOnly` unless the run checks liveness, and every Byzantine validator persistently faulty. On `compound` the requests go to the budget its fault envelope armed. `fault_profile::run` arms the admitted plans on the thread for the network builders and the runner.
- **Standard and seven-node runners** (`simplex/src/lib.rs`, `admit_profile`, `run_standard_once`, `run_audited_standard_once_with`). GST is the run's fault duration (`gst_after`). An active profile is a network fault (`has_network_fault`) and ends a quiet run (`checked_as_quiet`); a persistent profile makes the run safety-only (`should_bound_standard_liveness`). An admitted cut is the run's static partition from its fault onset. `start_fault_phase` arms the gray failure after the clogs, the slow links, the congestion and the channel cut (`GrayController::arm_with_degraded`, with the degraded victim and `degraded_link` when degraded links are active, then `gray::start_after_progress` for a plan that waits for progress, which starts it at half the fault phase at the latest), on the victim's pairs the cut leaves linked, and the heal's wait for messages in flight covers the gray failure's slowest link. `end_fault_phase` heals the gray failure and records it in the budget before `progress::heal`, whose heal barrier fails the run, naming the validator and the fault, when a temporary fault of any family was not healed. A persistent gray failure is degraded again after the heal. A run with a gray failure skips the honest-term wait, as a clogged or slowed run does (`backlog_free`), and like them judges its progress gaps only from the end of the heal's settle (`gap_window`).
- **Chaos** (`simplex/src/chaos/runner.rs`, `admit_profile`, `episode`, `rollback_stage`). Every temporary fault heals by the runtime deadline. The network builder applies the clogs, the slow links and the cut, and the slow spells start once it has (`slow::spells`); the gray failure starts with the episode, or, for a plan that waits for progress, once a node reaches it or `GRAY_PROGRESS_DEADLINE` (10 s) has passed. A rollback runs once, before the first step: its target and trigger views follow the largest honest lookahead (`FuzzInput::max_honest_optimistic_views`); it stages when a node reaches the trigger view within `STAGE_DEADLINE` (10 s) and is skipped otherwise; once `L` has voted or `STAGE_DEADLINE` has passed, and after the plan's stage delay, `L` crashes through the episode's crash backend (a torn crash) or is kept apart; once every other node has finalized past the target view or `STAGE_DEADLINE` has passed, and after the plan's downtime, `L` restarts if it crashed and rejoins. The runtime deadline grows by those waits, the stage delay, the downtime, a tear's wait and a restart downtime. The torn crashes are the episode's own Kill and Reload. The finishing phase heals the gray failure, records every crash healed and heals the network to the full mesh (`progress::heal`), which opens the budget's measured window when the episode checks liveness; a persistent gray failure is degraded again after that heal. The terminal liveness gate runs when the knobs and the heterogeneous settings (`FuzzInput::window_scale`), the congestion, the channel cut and the profile are all liveness-safe (`checks_liveness`). Chaos on hosts applies the profile as Chaos does. Under a dynamic elector (VRF chaos) a rollback, which needs a scheduled leader, maps as on the Standard runners (`admit_profile`). The omission target applies no profile and clears it (`force_notarize_omission`).
- **Shared hold.** The clogs and the held pairs of a gray failure or a rollback share one hold of the clog layer (`core/src/clog.rs`), which counts the pair holds per pair, so releasing one leaves another's pairs held; `clog::release_all` lifts every clog and every held pair.
- **Layered links.** A gray failure's slow or lossy link goes on top of the pair's slow class and spell and, on a Standard run, of the degraded link of the degraded victim's edges until the heal (`GrayController::arm_with_degraded`); a lossy pair delivers only what both links deliver. Opening or healing the pair installs that link back (`gray_failure::link`). A slow spell, a change of an adaptive cut, a rollback's rejoin and a Chaos reconnect on a pair the gray failure degrades keep the degradation (`gray_failure::over`, also in `slow::install`), and the rejoin and the reconnect give a re-added pair its slow link (`slow::link`). A Chaos reconnect re-adds only pairs the static cut links, so the cut lasts until the finishing heal.
- **Lossless.** `FaultProfileExt` keeps the two raw bytes, so `encode` reproduces them.
- **Reporting.** `FaultProfilePlan`'s `Display`, `profile=default` or `profile=gray+clog[salt=42]`, is printed in the input of the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure of the Standard, audit, seven-node and chaos targets.

---

## 4. Zero-Baseline Contract, Input-Length Rules and Mallory Plumbing

Let `P = PREFIX_LEN` (the compile-time sum of a target's extension lengths) and `MIN_TAPE_LEN = 8`.

**Domain-separation tags.** The format's tags are in `0x10..=0x23`, disjoint from every other `u8` tag in `consensus/fuzz/experimental/` (`0x2b..=0xf3`). A unit test checks this against the tag constants of `core`. The tags give domain separation, not independent entropy.

- `0x10..=0x1b`: extension fallback tags (`Base` `0x10`, `Term` `0x11`, `Network` `0x12`, `Strategy` `0x13`, `Withhold` `0x14`, `RejectCert` `0x15`, `NotarizeOmission` `0x16`, `StorageCopy` `0x17`, `FaultPlan` `0x18`, `TwinConfig` `0x19`, `GhostNet` `0x1a`, `Ghost` `0x1b`)
- `TAPE_PAD_TAG: u8 = 0x1c`
- `MALLORY_ENTROPY_TAG: u8 = 0x1d`
- `KNOBS_TAG: u8 = 0x1e` (the fallback tag of `KnobsExt`)
- `CONGESTION_TAG: u8 = 0x1f` (the fallback tag of `CongestionExt`)
- `HETERO_TAG: u8 = 0x20` (the fallback tag of `HeteroExt`)
- `CHANNEL_CUT_TAG: u8 = 0x21` (the fallback tag of `ChannelCutExt`)
- `STORAGE_IO_TAG: u8 = 0x22` (the fallback tag of `StorageIoExt`)
- `FAULT_PROFILE_TAG: u8 = 0x23` (the fallback tag of `FaultProfileExt`)

### 4.1 Zero-Baseline Contract

1. **Empty input (`&[]`).** Bypasses `FuzzRng` completely. Every `ConfigExtension` returns `mild_default()`, any `PlanExtension` returns `empty_baseline()` (unarmed), and `RUNTIME_TAPE` is `&[]`.
   - The `&[]` baseline tests in `core` and `simplex` (see `COMPONENTS.md`, B1) rely on this.
   - Tests in `core/src/lib.rs`, `simplex/src/twin_config.rs`, `simplex/src/ghost.rs` and `simplex/src/storage_copy.rs` check the non-overlapping extension layout (`&[]` -> `PRIMARY_BYTES` / `GhostPlan::from_byte(0)`, tape from byte `P`).
2. **Non-empty all-zero inputs (`&[0u8; P]`, `&[0u8; P + 8]`).**
   - Every `ConfigExtension` decodes exactly as on `&[]`, including `TwinConfigExt([0; 6])` -> `PRIMARY_BYTES` and the Mallory zero padding.
   - `PlanExtension` is exempt from the zero-is-mild rule: `ClogExt` (`draw_some`) and `CompoundExt` (`Plans::from_slot`, `axes_mask = 1`) arm at least one clog or axis; `SlowExt` (`SlowPlan::draw`) draws normally from `[0u8; 16]`.
   - `RUNTIME_TAPE`: `&[0u8; P]` gets 8 synthesized tape bytes from `FuzzRng(&[0u8; P] ^ TAPE_PAD_TAG)`; `&[0u8; P + 8]` gets the literal `[0u8; 8]`. Both are deterministic, non-degenerate `FuzzRng` streams (through `mix64`).
   - Unit-test fixtures pin the decoded extensions, the fault-plan state and the `runtime_tape()` contents for `&[]`, `&[0u8; P]` and `&[0u8; P + 8]` across unwrapped targets, `TwinConfigInput`, `GhostInput` and all four fault-wrapped targets.

### 4.2 Non-Empty Short Inputs (`1 <= len < P + 8`) and Boundaries

- For each extension `Ei` at compile-time offset `off..off + Ei::LEN`: pre-fill `[u8; Ei::LEN]` from `FuzzRng(raw ^ Ei::FALLBACK_TAG)`, then overwrite in place every literal byte of `raw` that overlaps `off..off + Ei::LEN`.
- For `RUNTIME_TAPE`: if `raw.len() < P + 8`, pre-fill `[u8; 8]` from `FuzzRng(raw ^ TAPE_PAD_TAG)` and overwrite `0..raw.len().saturating_sub(P)` in place with the literal bytes `raw[P..]`.
- **Boundaries.** A unit test (`core/src/framing.rs`, `inputs_at_the_boundaries_reach_every_mode`) checks that inputs of `P - 1`, `P`, `P + 1`, `P + 7` and `P + 8` bytes reach every mode on a representative unwrapped tuple (`n7_audit`, `P = 25`) and a wrapped one (`compound`, `P = 40`).
- **Normal inputs (`len >= P + 8`, the steady state with 64-256 B seeds).** No fallback fires; every extension and `RUNTIME_TAPE` are disjoint.
- **Default FuzzCorp flags.** The framed targets run with the default FuzzCorp and libFuzzer flags (no custom `-len_control`, `-reduce_inputs`, `-max_len` or `prune_perc`). The compact 3-25 B prefixes, 64-256 B starter seeds and the index-aligned fallback handle normal and reduced inputs.

### 4.3 Mallory Layout and Runner Plumbing (43 B Minimum)

- `mallory::runner::run_inner` pins `N4F0C4`, `Connected`, no degraded links and `CertifyChoice::Always`, and reads neither `Strategy` nor `Withhold`. So Mallory's config tuple is `(BaseExt<StandardN4>, TermExt)` (`P = 4 B`), followed by the unpadded schedule bytes (bytes `4..35`, `SCHEDULE_LEN = 31 B`, `simplex/src/mallory/schedule.rs`) and the runtime entropy (bytes `35..N`).
- **Plumbing from `exp_simplex_cert_mock_mallory.rs` into `mallory::runner`:**
  1. `exp_simplex_cert_mock_mallory.rs` has a raw `|data: &[u8]|` entry (the custom mutator needs it) and calls `MalloryFuzzInput::decode_raw(data)`:
     - `base = FramedInput::<(BaseExt<StandardN4>, TermExt)>::decode_header_only(data).into_fuzz_input()`;
     - `base.raw_bytes = data.get(4..).unwrap_or(&[])` (the unpadded literal suffix, capped at `MAX_RAW_BYTES`);
     - `literal_entropy = data.get(4 + SCHEDULE_LEN..).unwrap_or(&[])` (that is, `data.get(35..).unwrap_or(&[])`, which never panics below 35 B);
     - `base.tape = if data.is_empty() { vec![] } else if literal_entropy.len() < 8 { index_aligned_pad(data, literal_entropy, MALLORY_ENTROPY_TAG) } else { literal_entropy.to_vec() }`.
  2. `mallory::runner::run_inner` decodes the schedule with `Schedule::decode(&input.raw_bytes)` (zero-padded to 31 B, never slicing past `raw_bytes.len()`) and takes the runtime RNG and `sizes::arm(input.runtime_tape())` (gated on `input.sizes_enable`) from `input.runtime_tape()` (`&base.tape`). The schedule has its own fixed region (bytes `4..35`), and the runtime tape of a non-empty input has at least 8 bytes.
  3. `simplex/src/mallory/mutator.rs` uses the compile-time constant `PAYLOAD_OFFSET = 4` and keeps or extends parents to at least 43 B (`4 + 31 + 8`) whenever `max_size >= 43`.
  4. Seed generation emits Mallory seeds of at least 64 B.

---

## 5. Target Catalog

Every file in `consensus/fuzz/experimental/simplex/fuzz_targets/` is listed: 47 targets. 38 are framed targets, which read the format; 9 have their own decoders.

| Decoder | Target file(s) (count) | Extension tuple (`P`) | `degraded_victim` | `sizes::arm` | Fault wrapper |
|---|---|---|---|---|---|
| **Framed** | `exp_simplex_bls12381_vrf_chaos` (1) | `(Base<LowCapVrfN4>, Term, Knobs, Congestion, Hetero, ChannelCut, StorageIo, FaultProfile)` (**18 B**; chaos pins N4F0C4 and Connected; VRF reads only `handoff` from Term; a rollback profile maps as on the Standard runners) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_bls12381_vrf_twins_mutator` (1) | `(Base<LowCapVrfN4>, Term, Strategy, Knobs, Congestion, Hetero, ChannelCut)` (**15 B**; VRF reads only `handoff` from Term) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_audit_notarize_omission` (1) | `(Base<StandardN4>, NotarizeOmission)` (**3 B**; `victim` 2b -> `fuzz_audit_notarize_omission_with`, `handoff` 6b -> `base.handoff`) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_fast` (1) | `(Base<FastN4>, Term)` (**4 B**) | Unused (Connected) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_chaos`, `_chaos_hosts` (`ChaosInput`, 2) | `(Base<StandardN4>, Term, Knobs, Congestion, Hetero, ChannelCut, StorageIo, FaultProfile)` (**18 B**; the runners pin configuration, partition and degraded links) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_chaos_twins`, `_byzzfuzz` (2) | `(Base<StandardN4>, Term)` (**4 B**; the runners pin configuration, partition and degraded links) | Unused | Byte 0 bit 7 (~25%) on `_chaos_twins`; unarmed on `_byzzfuzz` | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_twins_campaign`, `_twins_campaign_hb`, `_twins_campaign_state_cov`, `_twins_campaign_audit`, `_attributable_twins_campaign_audit` (5) | `(Base<StandardN4>, Term)` (**4 B**; TwinsCampaign overrides the network and runs no Disrupter) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_twins_mutator`, `_twins_mutator_hb`, `_twins_mutator_state_cov`, `_twins_mutator_audit`, `_shuffled_twins_mutator` (5) | `(Base<StandardN4>, Term, Strategy, Knobs, Congestion, Hetero, ChannelCut)` (**15 B**) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_stale_restart`, `exp_simplex_cert_mock_twins_midcopy` (`storage_copy`, 2) | `(Base<StandardN4>, Term, StorageCopy)` (**5 B**; Campaign role, no Strategy) | Unused (Twins) | Byte 0 bit 7 (`run_twins_full`) | Unwrapped |
| **Framed** | `exp_simplex_bls12381_vrf_audit` (1) | `(Base<LowCapVrfN4>, Term, Network<LowCapVrfN4>, Strategy, Withhold, Knobs, Congestion, Hetero, ChannelCut, FaultProfile)` (**22 B**; VRF reads only `handoff` from Term; no quiet pair, no RejectCert) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_ghost_cluster` (`GhostInput`, 1) | `(Base<StandardN4>, Term, GhostNet[3B], Ghost[1B])` (**8 B**; no Strategy) | `faults + (bits % correct)` | Byte 0 bit 7 (`ghost::run_inner`) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_twin_config`, `exp_simplex_cert_mock_twin_terms` (`TwinConfigInput`, 2) | `(Base<StandardN4>, Term, TwinConfig[6B])` (**10 B**; XOR `0xA8`, so zero is the primary) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock`, `_byzantine_first_leader`, `_faulty_net` (note 1), `_hb`, `_state_cov`, `_hb_state_cov` (6) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, Knobs, Congestion, Hetero, ChannelCut, FaultProfile, StorageIo)` (**24 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_audit`, `_attributable_audit` (2) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, RejectCert, Knobs, Congestion, Hetero, ChannelCut, FaultProfile)` (**23 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_attributable_n7_audit` (1) | `(Base<StandardN7>, Term, Network<StandardN7>, Strategy, Withhold, RejectCert, Knobs, Congestion, Hetero, ChannelCut, FaultProfile, StorageIo)` (**25 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Framed** | `exp_simplex_cert_mock_twins_campaign_clog` (1) | `(Base<StandardN4>, Term, ClogExt[16B])` (**20 B**, tape at byte 20) | Unused (Twins) | Byte 0 bit 7 (~25%) | `ClogExt` -> `Clogged::new` |
| **Framed** | `exp_simplex_cert_mock_clog`, `_slow`, `_compound` (3) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, Knobs, Congestion, Hetero, ChannelCut, FaultProfile, StorageIo, Clog/Slow/CompoundExt[16B])` (**40 B**, tape at byte 40) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | `ClogExt` / `SlowExt` / `CompoundExt` |
| **Framed** | `exp_simplex_cert_mock_mallory` (`MalloryFuzzInput`, 1) | `(Base<StandardN4>, Term)` (**4 B**) + unpadded `schedule` (31 B) + padded `entropy` (at least 8 B; min **43 B**) | Unused (pins Connected) | Byte 0 bit 7 (`mallory::runner::run_inner`) | Unwrapped |
| **Own** | `exp_simplex_cert_mock_floor_audit` (`FloorFuzzInput`, 1) | Own decoder (builds `FuzzInput` directly; the knobs, congestion, hetero and channel cut from a tagged stream, Section 6.1) | Default `n - 1` | **`sizes_enable = true` set explicitly** in the floor decoder | Unwrapped |
| **Own** | `exp_simplex_cert_mock_rollback` (`RollbackInput`), `exp_simplex_cert_mock_gray_failure` (`GrayFailureInput`) (2) | Own decoders (they build `FuzzInput` from `&[]`) | Default `n - 1` | **`sizes_enable = true` set explicitly** in `rollback::decode` and `gray::decode` | Own plans |
| **Own** | `exp_simplex_cert_mock_blackout`, `exp_simplex_wots_c_blackout`, `exp_simplex_ed25519_equivocation_evidence` (cap 40), `exp_simplex_cert_mock_flood` (cap 60), `exp_simplex_secp256r1_proposal_switch` (5) | Own decoders (the two blackout targets draw the knobs, congestion, hetero and channel cut from a tagged stream, Section 6.1) | Default `n - 1` | Ungated (armed where the runner arms sizes) | Unwrapped / own plans |
| **Own** | `exp_simplex_ed25519_release_restart` (`release::FuzzInput`, 1) | Own decoder (it builds no shared framed `FuzzInput`; it decodes the network faults until GST and the runtime tape; the input is that of `core/src/release.rs`, which the Marshal release-restart target also decodes) | Unused (four honest validators) | Unarmed | Unwrapped |
| **Framed** | **Marshal** (`MarshalDisrupterInput`, `MarshalTwinsInput`, `MarshalMultiEpochInput`, Ring, scenarios) | Marshal extensions (`marshal-framing.md`) | `3 - bits % correct` | Own | Marshal plan slot (`MarshalClogExt`, `MarshalSlowExt`, `MarshalCrashExt`, `MarshalCompoundExt`) |
| **Own** | **Glue** (`Stateful`) | Own decoders | N/A | Own | Generic `Clogged` / `Slowed` / `FaultEnvelope` (`PLAN_TAIL_BYTES`) |
| **Own** | Non-experimental `consensus/fuzz` | Own decoders | N/A | Own | Own |

Note 1, `exp_simplex_cert_mock_faulty_net`: `FaultyNet` forces `Partition::Adaptive` (`simplex/src/lib.rs`, `fuzz`), so `partition`, `static_part_seed` and the degraded fields are unused. The target reads the standard 24 B tuple, not a network extension of its own.

---

## 6. Runner Plumbing and Tests

### 6.1 Runner Plumbing

1. **End-to-end honest `degraded_victim`.** `FuzzInput` carries `degraded_victim: usize`. `setup_degraded_network` (`core/src/lib.rs`) takes an explicit `victim: usize` parameter. Its two production callers (`core/src/lib.rs`, `setup_network_with_keys`; `simplex/src/lib.rs`, `start_fault_phase`), its two test callers (`core/src/progress.rs`, tests) and the two direct readers of the victim (`simplex/src/compound.rs`, `prepare`, the fault-budget admission; `core/src/continuation.rs`, `standard_link`, the link oracle) use `input.degraded_victim`. Inputs built by hand or by a decoder that does not draw a victim use `degraded_victim = n - 1`, the last node.
2. **`sizes_enable`.** `FuzzInput` carries `sizes_enable: bool`. Decoders that do not draw it set `true`, so every run they decode may arm the fuzzed sizes.
3. **Wiring of the framed targets:**
   - `exp_simplex_cert_mock_fast.rs` reads `(Base<FastN4>, Term)` (4 B); `FastN4` bounds `required_containers`, so the target applies no reduction of its own.
   - `exp_simplex_bls12381_vrf_audit.rs` (22 B), `exp_simplex_bls12381_vrf_chaos.rs` (18 B) and `exp_simplex_bls12381_vrf_twins_mutator.rs` (15 B) read their `LowCapVrfN4` tuples (`vrf_audit` calls `fuzz_audit_with(base, false)`).
   - `fuzz_audit_with(base, reject_cert)` (`simplex/src/lib.rs`) takes the rejected-certification choice as an argument: `fuzz_audit` derives it from `raw_bytes.first()`, and `fuzz_n7_audit` (`simplex/src/n7.rs`) passes `RejectCertExt.reject_cert`.
   - The notarize-omission target decodes `(Base, NotarizeOmission)` (3 B) and passes `ext.victim` to `fuzz_audit_notarize_omission_with(base, victim)` (`simplex/src/lib.rs`) and `ext.handoff` in `base.handoff`; the `FuzzInput` entry `fuzz_audit_notarize_omission(mut input)` calls `force_notarize_omission(&mut input)` before it computes `notarize_omission_victim(&input)`.
   - `storage_copy` (`simplex/src/storage_copy.rs`, `FuzzInput` and its `Arbitrary`): decodes `(Base, Term, StorageCopy)` (5 B) and passes `ext.plan` to `storage_copy::fuzz`; the plan byte does not overlap `raw_bytes`, and the runner reads `runtime_tape()`.
   - `TwinConfigInput` (`simplex/src/twin_config.rs`, its `Arbitrary`): decodes `(Base, Term, TwinConfig[6B])` (10 B, XOR `0xA8`, raw-slot round trip) and reads `runtime_tape()`.
   - `GhostInput` (`simplex/src/ghost.rs`, its `Arbitrary`): decodes `(Base, Term, GhostNet[3B], Ghost[1B])` (8 B, no `Strategy`) and reads `runtime_tape()`.
   - `FuzzInput::runtime_tape()` (`core/src/lib.rs`) returns the tape after `PREFIX_LEN` (index-aligned padded to at least 8 B for non-empty inputs).
   - The Twins scenario entropy (`simplex/src/lib.rs`, `run_twins_full`) and `simplex/src/chaos/{runner,twins,hosts}.rs` read `runtime_tape()`. A Twins run with a continuation hook resets the knobs, the congestion, the heterogeneous settings and the channel cut to their defaults, since the trusted continuation runs the Twins settings.
   - Tagged plans stream (`simplex/src/lib.rs`, `draw_tagged_plans`): the floor decoder and the blackout runner draw the knobs, the congestion, the heterogeneous settings and the channel cut from `runtime_tape()`, each byte XOR `PLANS_TAG` (`0xf3`), as `FramedInput<(KnobsExt, CongestionExt, HeteroExt, ChannelCutExt)>` (10 B) of the stream; an empty tape decodes the all-zero bytes, the default plans. On either tape the knobs take the replay override (`CONSENSUS_FUZZ_KNOB_OVERRIDE`, Section 3.12). The stream reads no byte the decoder reads otherwise, so every existing floor and blackout input decodes the same scenario. The blackout runner keeps the drawn lane bit, so it draws aggressive and persistent plans, whose runs check safety only (`blackout::Report::safety_only`); `blackout::with_default_plans` runs a closure with the default plans for every run on its thread. The floor decoder keeps the drawn lane bit for a cluster bootstrap; a late joiner draws its knobs and heterogeneous settings in the liveness lane and its congestion and channel cut at the drawn lane bit.
   - Mallory (`MalloryFuzzInput`, `simplex/src/mallory/mutator.rs`, `mallory::runner::run_inner`): `PAYLOAD_OFFSET = 4`, unpadded `base.raw_bytes` (`data.get(4..)`), padded `base.tape` (`data.get(35..)` through `MALLORY_ENTROPY_TAG = 0x1d`), mutator minimum 43 B.
   - All eight `sizes::arm` sites of the framed targets (`simplex/src/lib.rs`: `run_standard_once`, `run_audited_standard_once_with`, `run_twins_full`; `simplex/src/chaos/runner.rs`, `run_with`; `simplex/src/chaos/hosts.rs`, `run_armed`; `simplex/src/chaos/twins.rs`, `run`; `simplex/src/mallory/runner.rs`, `run_inner`; `simplex/src/ghost.rs`, `run_inner`) are gated on `input.sizes_enable` and call `sizes::arm(input.runtime_tape())` (no caller pre-XOR). `gray::decode`, the floor decoder and `rollback::decode` set `sizes_enable = true` explicitly.
   - `Clogged::new`, `Slowed::new`, `Plans::from_slot` and `ClogExt` / `SlowExt` / `CompoundExt` (`PlanExtension`) serve the four fault-wrapped framed targets; the generic `Clogged<I>` / `Slowed<I>` / `FaultEnvelope<I>` `Arbitrary` impls are separate (Section 3.11).

### 6.2 Unit Tests

- A quiet-pair test (`simplex/src/lib.rs`, `configuration_draw_selects_the_quiet_pair_band`) at the bit positions of Section 3.3.
- The extension-layout tests of Section 4.1.
- Zero-baseline fixtures (`&[]`, `&[0; P]`, `&[0; P + 8]`) for unwrapped targets, `TwinConfigInput` (checking `ConfigPlan::PRIMARY_BYTES`), `GhostInput` and all four fault-wrapped targets.
- Round-trip `encode -> decode` tests for every `ConfigExtension` (including the lossless 6-byte `TwinConfigExt`) and `encode_slot` tests for every `PlanExtension`.
- A domain-tag test: `0x10..=0x23` are unique and disjoint from the tag constants of `core`.
- Boundary-reach tests (`P - 1 / P`, `P / P + 1`, `P + 7 / P + 8`) and a test that the 5-byte sub-slots of `Plans::from_slot` reach every fault-plan family.

# Design: Composable Static-Extension Fuzz Input Format

Status: accepted design. Phase 1 is in progress: the framing codec, the extensions and the runner plumbing are in place, and the Phase 1 targets use the format.
Scope: fuzz harnesses only (`consensus/fuzz/experimental/core/` and `consensus/fuzz/experimental/simplex/`; `Cargo.lock` unchanged). No production crate edits. Marshal and Glue fuzz inputs stay as they are in Phase 1.
Companion specifications:
- `consensus/fuzz/experimental/specs/simplex-n7-and-floor-profiles.md`
- `consensus/fuzz/experimental/specs/slow-spells-composition-and-scaling.md`
- `consensus/fuzz/experimental/specs/unified-gst-model.md`

Citations name a file and an item, never a line number.

---

## 1. Goal and Motivation

The experimental Simplex targets decode their inputs positionally: `FuzzInput`'s decoder (`core/src/lib.rs`, `FuzzInput::decode`), the seven-node decoder (`simplex/src/n7.rs`, `decode`) and the wrappers that read bytes by position. Each draw takes the next bytes of the input. Fleet corpora stay short: the median input is about 10 bytes, a large share of targets have an average input of 8 bytes or less, and on `exp_simplex_cert_mock_attributable_n7_audit` the static partition seed (`u64`) alone takes 8 of at most 17 bytes. A positional decoder gives every field past the first few bytes its fallback value, so late fields (forwarding, certification, withheld blocks, reporting, rejected certification) are almost never fuzzed. Starter seeds do not fix this: few targets have them, they are short, and a new target starts without any.

This design replaces the positional decoders of the Phase 1 targets with a composable static-extension format: each target reads a small fixed core and a fixed list of typed extensions, has no TLV, and has a defined short-input fallback.

Why static composable extensions, and not TLV or a whole-input `FuzzRng`:

- **No TLV (`[ext_id][len][val]`).** Every target knows its exact extension list at compile time and owns its own corpus. `ext_id` and `len` bytes on the wire waste mutations, and a mutated tag or length shifts every later offset.
- **Minimal target-matched prefixes.** Each target includes only the fixed-size extensions its runner reads: no bytes for omitted extensions and no reserved bytes. A future axis (storage I/O, engine knobs, heterogeneous nodes, epochs, congestion) is a new extension type that the targets adopting it append, under new lineage names with seeds that `encode` generates.
- **Locality over a whole-input `FuzzRng`.** `FuzzRng` reads an 8-byte sliding window (`utils/src/rng.rs`, `FuzzRng`). On inputs of 8 bytes or less one flipped bit changes every block of every stream; on longer inputs, configuration, fault plans, sizes and runtime scheduling drawn from overlapping slices couple independent subsystems at shared offsets. Each extension and the runtime tape get their own disjoint byte region on normal inputs (`len >= P + 8`), which keeps bit and field locality and gives libFuzzer's crossover whole fields. Pure unsanitized seed sweeps are a separate mode, out of this design. The A/B comparison of Section 7 runs before Phase 2.
- **No runner refactor.** Each target's typed `FramedInput` converts with `.into_fuzz_input()` into the existing `FuzzInput` struct, filling omitted extensions with `mild_default()` or target defaults, so the existing runners (`run_standard_once`, `fuzz_audit`, chaos, Twins) stay non-generic.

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

- **Tuple arity `1..=10`.** A macro implements `FramedInput<(C1, ..., Ck)>` (config extensions only) and `SlottedFramedInput<(C1, ..., Ck), P>` (config extensions followed by one trailing `PlanExtension`) for `k = 1..=10`.
- **Bit and byte order.** Bit `0` is the LSB (`1 << 0`), bit `7` the MSB (`1 << 7`). Multi-byte integers are little-endian.
- **Shared `impl Arbitrary for FuzzInput`.** `FuzzInput::arbitrary(u)` delegates to the standard N=4 tuple `FramedInput<(BaseExt<StandardN4>, TermExt, NetworkExt<StandardN4>, StrategyExt, WithholdExt, KnobsExt)>` (`P = 14 B`). This keeps the `&[]` baseline decode that `gray::decode`, `rollback::decode` and the core and Simplex unit tests that call `FuzzInput::arbitrary_take_rest(Unstructured::new(&[]))` rely on.
- **Shared encoder.** `FramedInput::encode(&self) -> Vec<u8>` and `SlottedFramedInput::encode(&self) -> Vec<u8>` serialize every extension in order, followed by the runtime tape. Seed generation and unit tests use them directly, so the encoder and the decoder cannot drift.

### 2.2 Assembly Order of `.into_fuzz_input()`

Each `ConfigExtension` decodes raw bit-level indices and selectors from its own fixed byte slice, with no cross-extension coupling during wire decoding. Then `.into_fuzz_input()` resolves the derived fields that depend on more than one extension, in this order:

1. **Base and committee.** Resolve `required_containers`, `forwarding`, `sizes_enable`, `mailbox_size` and `reporting` (from `BaseExt`); `term_length`, the raw `optimistic_views` selector and `handoff` (from `TermExt` or `NotarizeOmissionExt`, if present); `configuration`, `partition`, `static_part_seed`, `degraded_draw`, `slow_certifiers`, `certify_mode` and `certify_target` (from `NetworkExt` or `GhostNetExt`, if present; otherwise target defaults); and `knobs` (from `KnobsExt`, if present; otherwise `KnobPlan::DEFAULT`), which depends on no other extension.
2. **Honest `degraded_victim`.** Resolve `degraded_victim = faults + (raw_victim % correct)` with `configuration` from step 1.
3. **Strategy (`StrategyExt`, if present).** Resolve `fault_bound = ((required_containers * num) / den).clamp(1, required_containers)` and `fault_rounds` in `[min_f ..= max_f]` (`min_f = MIN_NUMBER_OF_FAULTS.min(fault_bound)`, `MIN_NUMBER_OF_FAULTS = 2`, `max_f = (fault_bound / FAULT_INJECTION_RATIO).max(min_f)`) with `required_containers` from step 1.
4. **Withholding (`WithholdExt`, if present).** Resolve `withhold_view` (clamped to at least 1, over `fault_bound` from step 3) and `withhold_target = faults + (raw_target % correct)` (with `configuration` from step 1).
5. **Non-quiet `term == 1` normalization.** If `term_length == 1`, set `optimistic_views = ViewDelta::zero()`: lookahead is unused at term 1.
6. **Quiet-pair post-coercion, last.** If `NetworkExt` selected the quiet pair, apply the quiet-pair overrides of `FuzzInput::decode` (`core/src/lib.rs`): `Connected`, `CertifyChoice::Always`, `BlockFilterChoice::None`, `slow_certifiers = true`, `optimistic_views >= 1`, `required_containers >= 16`, and `Handoff::Vote` at term 1. It leaves `knobs` as drawn.

### 2.3 Passing Target-Specific Values to Runners

`.into_fuzz_input()` fills only the shared `FuzzInput` fields; target-specific values are not stored in `FuzzInput`. Each target's thin framed input takes its target-specific field before it converts the remaining extensions to a `FuzzInput`, and passes both into its runner helper:

- **`NotarizeOmissionExt` (`exp_simplex_cert_mock_audit_notarize_omission`).** `NotarizeOmissionInput = FramedInput<(BaseExt<StandardN4>, NotarizeOmissionExt)>` takes `let victim = usize::from(ext.victim);` and `let base = framed.into_fuzz_input();` (which already carries `handoff` from `NotarizeOmissionExt`), then calls `fuzz_audit_notarize_omission_with::<SimplexCertificateMock>(base, victim)`. Inside `fuzz_audit_notarize_omission_with` (`simplex/src/lib.rs`), `force_notarize_omission(&mut input)` runs first (forcing `N4F0C4`), and `NotarizeOmission::new(victim % input.configuration.n as usize)` replaces `notarize_omission_victim(&input)`. The legacy `fuzz_audit_notarize_omission(mut input: FuzzInput)` helper also calls `force_notarize_omission(&mut input)` before it computes `notarize_omission_victim(&input)` on the forced four-node configuration, then delegates to `fuzz_audit_notarize_omission_with`.
- **`RejectCertExt` (`audit`, `attributable_audit`, `attributable_n7_audit`).** Each target's `AuditInput` takes `let reject_cert = ext.reject_cert;` and `let base = framed.into_fuzz_input();`, and calls `fuzz_audit_with::<P>(base, reject_cert)`, where `reject_cert` replaces the first-raw-byte test `input.raw_bytes.first().is_some_and(|b| b % 4 == 0)` of `fuzz_audit` (`simplex/src/lib.rs`). For `exp_simplex_cert_mock_attributable_n7_audit`, `fuzz_n7_audit` (`simplex/src/n7.rs`) is rewired to take `reject_cert` from `N7AuditInput`'s `RejectCertExt` and pass it to `fuzz_audit_with::<P>(base, reject_cert)`. `exp_simplex_bls12381_vrf_audit` omits `RejectCertExt` and calls `fuzz_audit_with::<SimplexBls12381ThresholdVrf>(base, false)`.
- **`StorageCopyExt` (`stale_restart`, `twins_midcopy`).** Takes `let plan = ext.plan;` and `let base = framed.into_fuzz_input();`, and passes `(base, plan)` into `storage_copy::fuzz`.
- **`TwinConfigExt` and `GhostExt`.** `TwinConfigInput` and `GhostInput` already hold `plan` next to `inner`/`base`; they fill `plan` directly from their extension before they hand `(plan, base)` to their runners.

### 2.4 Examples of Contiguous Per-Target Packing

```text
1) exp_simplex_bls12381_vrf_chaos  (P = 4 B)
   bytes:  0..2            2..4          4..N
         +---------------+-------------+-------------------------------+
         | Base<Vrf> 2B  | Term (2 B)  |         RUNTIME_TAPE          |
         +---------------+-------------+-------------------------------+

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

5) exp_simplex_cert_mock_attributable_n7_audit  (P = 15 B; RejectCertExt at byte 10, KnobsExt at 11)
   bytes:  0..2       2..4      4..8        8..9      9..10     10..11     11..15    15..N
         +----------+---------+-----------+---------+---------+----------+---------+------+
         | Base<N7> | Term 2B | Net<N7>4B | Strat1B | Wthld1B | RejCrt1B | Knobs4B | TAPE |
         +----------+---------+-----------+---------+---------+----------+---------+------+

6) exp_simplex_cert_mock_compound  (P = 30 B; 4 disjoint fault sub-slots)
   bytes:  0..14 (Base+Term+Net+Strat+Wthld+Knobs)  14..30 (CompoundExt: 1+5+5+5)  30..N
         +-----------------------------------------+----------------------------+------+
         | Config Extensions (14 B)                | AX| CLOG | SLOW | THIRD    | TAPE |
         |                                         | 1B|  5B  |  5B  |  5B      |      |
         +-----------------------------------------+----------------------------+------+

7) exp_simplex_cert_mock_mallory  (P = 4 B header + 31 B schedule = 35 B; min 43 B)
   bytes:  0..4 (Base+Term)   4..35 (unpadded schedule)   35..N (>= 8 B entropy)
         +------------------+---------------------------+----------------------+
         | Base+Term (4 B)  | MallorySchedule (31 B)    | Padded Entropy       |
         +------------------+---------------------------+----------------------+
```

---

## 3. Bit-by-Bit Specification of Every Extension

Every `ConfigExtension` maps `0` to its mild or inactive default. Known slack, documented here and not a defect: small modulo biases; unused high bits in `StandardN7` and `LowCapVrfN4` `required_containers`; `certify` bits inactive on `F1`/`F2` runs; the `slow_certifiers` bit unused on the four `fuzz_audit` targets; the high 6 bits of `RejectCertExt`; `reporting` forced to `Solo` on `audit_notarize_omission`; `partition` and `static_part_seed` overridden on `faulty_net`; the `term_length` and `optimistic_views` bits of `TermExt` unused on the three VRF targets; the `sizes_enable` bit unused on `_chaos_hosts` and `_byzzfuzz`, whose runners arm no size plan; bits 6..7 of `KnobsExt` byte 0, and its slot bytes beyond its count or in a `Mild` plan.

### 3.1 Config Extension `BaseExt<P: CoreProfile>` (`LEN = 2 B`, `FALLBACK_TAG = 0x10`): in every Phase 1 target

```text
  Byte 0 (StandardN4/N7/Vrf): [ req_containers (5b: 0..4) | forwarding (2b: 5..6) | sizes_en (1b: 7) ]
  Byte 0 (FastN4):            [ req_containers (4b: 0..3) | slow_cert (1b: 4) | fwd (2b: 5..6) | sizes_en (1b: 7) ]
  Byte 1 (all profiles):      [ mailbox_size (4b: 0..3)   | reporting (4b: 4..7) ]
```

| Field | Bits | Decoding / Table (`0` = mild default) |
|---|---|---|
| `required_containers` | Byte 0, `0..=4` (`0..=3` for `FastN4`) | - **`StandardN4` (cap 30, provisional):** `0..=29` -> `1..=30` (every integer `1..=30` covered), `30` -> `4`, `31` -> `8`. 43.75% of draws exceed 16; the cap is confirmed by the Phase 1 exec/s, `SlowUnit` and RSS checks (Section 6.3).<br>- **`StandardN7` (cap 16):** `1 + (bits % 16)` (uniform `1..=16`; bit 4 is slack).<br>- **`FastN4` (cap 16):** `1 + bits` (4b, uniform `1..=16`).<br>- **`LowCapVrfN4` (cap 8):** `1 + (bits % 8)` (uniform `1..=8`; bits 3-4 are slack).<br>- **Deep runs (48-64+):** dedicated deep lineages or a separate deep mode only, after measuring the time and RSS per container. The dedicated Phase 2 decoders `evidence` (cap 40) and `flood` (cap 60) are untouched in Phase 1. |
| `slow_certifiers` (`FastN4` only) | Byte 0, `4` (1b) | `0 = false`, `1 = true` (50/50). Other profiles carry `slow_certifiers` in `NetworkExt`. |
| `forwarding` | Byte 0, `5..=6` (2b) | `[Disabled, SilentVoters, SilentLeader, SilentVoters]` (`0 -> Disabled`; 25% / 50% / 25%). |
| `sizes_enable` | Byte 0, `7` (1b) | `0` = default store and buffer sizes; `1` = call `sizes::arm(input.runtime_tape())`, which applies `SIZES_TAG` itself (no caller pre-XOR) and draws all nine `Sizes` dimensions (`core/src/sizes.rs`, `Sizes`). Effective rate: 50% gate x 50% per field = 25% per field. |
| `mailbox_size` | Byte 1, `0..=3` (4b) | `0..=7` -> `DEFAULT_MAILBOX_SIZE` (50%), `8..=9` -> `1`, `10` -> `2`, `11..=12` -> `4`, `13..=14` -> `512`, `15` -> `2048`. |
| `reporting` | Byte 1, `4..=7` (4b) | 16 entries covering all nine `ReporterWiring` variants: `0..=3` `Solo`, `4..=5` `SecondSlot`, `6..=7` `EmptySlot`, `8..=10` `ProbeSecond(Ok/Backoff/Closed)`, `11..=13` `ProbeFirst(Ok/Backoff/Closed)`, `14` `ProbeSecond(Closed)`, `15` `ProbeFirst(Closed)`. |

### 3.2 Config Extension `TermExt` (`LEN = 2 B`, `FALLBACK_TAG = 0x11`): every Phase 1 target except `audit_notarize_omission`

The VRF scheme rotates its leader every view (effective term length 1, no lookahead), so the three VRF targets use only `handoff`: at term length 1 every view is a term start, and a proposal on a parent that is not yet certified asks the application for its handoff decision. Their `term_length` and `optimistic_views` bits are slack.

```text
  Byte 0: [ term_length (4b: 0..3) | optimistic_views (4b: 4..7) ]
  Byte 1: [ handoff (8b: 0..7, about 1/3 each) ]
```

| Field | Bits | Decoding / Table |
|---|---|---|
| `term_length` | Byte 0, `0..=3` (4b) | 16 entries weighted away from `term = 1`, where lookahead is unused: `[1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5]` (`0 -> 1`; 12.5% `term = 1`, 18.75% each for `2` and `3`, 25% each for `4` and `5`). |
| `optimistic_views` | Byte 0, `4..=7` (4b) | **Non-quiet runs:** at `term_length == 1` always `0` (step 5 of Section 2.2). Otherwise bit 7 `== 0` (50%) -> `0`; bit 7 `== 1` (50%) -> `1 + (bits_4_6 % (term_length + 2))`. This keeps the whole `[0 ..= term_length + 2]` range of `sample_optimistic_views`, including `3`, `4` and `6` at `term = 5` and all `term +/- 1` values.<br>**Quiet pair:** the quiet-pair coercion runs last (step 6), so `optimistic_views >= 1` and `Handoff::Vote` at term 1 still hold. |
| `handoff` | Byte 1, `0..=7` (8b) | `0..=85 -> Wait` (33.6%), `86..=170 -> Stage` (33.2%), `171..=255 -> Vote` (33.2%) (`0 -> Wait`). |

### 3.3 Config Extension `NetworkExt<P: CoreProfile>` (`LEN = 4 B`, `FALLBACK_TAG = 0x12`): Standard, VRF audit, N7, audit and the three 30-byte fault targets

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
| `configuration` | Byte 1, `0..=3` (4b) | - **`StandardN4` (cap 30):** `0..=13` -> `N4F1C3` (87.5%), `14` -> `N4F0C4` quiet pair (at least 16 containers), `15` -> `N4F0C4`.<br>- **`LowCapVrfN4` (cap 8):** no quiet-pair arm: `0..=13` -> `N4F1C3`, `14..=15` -> `N4F0C4`.<br>- **`StandardN7` (cap 16):** `0..=11` -> `N7F2C5` (75%), `12` -> `N7F1C6`, `13` -> `N7F0C7` quiet pair (16 containers), `14` -> `N7F0C7`, `15` -> `N7F5C2`. |
| `slow_certifiers` | Byte 1, `4` (1b) | `0 = false`, `1 = true` (50/50; unused on the four `fuzz_audit` targets). |
| `certify_target` | Byte 1, `5..=7` (3b) | `bits % n` (supports `n = 4..8`; active only under `F0`). |
| `static_part_seed` | Bytes 2..3, `0..=13` (14b LE) | `0..=16383`. **N=4:** `SetPartition::n4(1 + (seed % 14))`. **N=7:** `SetPartition::sample_nontrivial(7, ..)` over the seed, as the seven-node decoder draws it. The current sampler uses seven fixed block shapes and reaches 344 of the 876 non-trivial partitions of seven nodes (`core/src/utils.rs`, `SetPartition::sample_nontrivial`); 14 bits are 18.7 times all 876, if the sampler grows. |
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
- When `raw_slot == [0u8; 6]` (including `&[]`), `plan_bytes == ConfigPlan::PRIMARY_BYTES` (`[0xA8, 0, 0, 0, 0, 0]`, "same as primary": 1 s / 1.5 s timers), which meets the zero-is-mild invariant. It replaces the whole-input peek of `ConfigPlan::draw_bytes`.

### 3.10 Config Extensions `GhostNetExt` (`LEN = 3 B`, `FALLBACK_TAG = 0x1a`) and `GhostExt` (`LEN = 1 B`, `FALLBACK_TAG = 0x1b`): only `exp_simplex_cert_mock_ghost_cluster`

- `GhostNetExt` (3 B): byte 0 = `partition_static` (bit 0: `0 = Connected`, `1 = Static`; Ghost turns Adaptive into Connected) | `degraded_draw` (bits 1..3: `7 -> true`) | `degraded_victim` (bits 4..6: `faults + bits % correct`) | `pad` (bit 7); bytes 1..2 = `static_part_seed` (`u16` LE, `SetPartition::n4(1 + (seed % 14))`).
- `GhostExt` (1 B): byte 0 -> `GhostPlan::from_byte(byte)` (`simplex/src/ghost.rs`, `GhostPlan::from_byte`; `0` is the mild default).

### 3.11 Plan Extensions `ClogExt`, `SlowExt`, `CompoundExt` (`PlanExtension`, `LEN = 16 B`, `FALLBACK_TAG = 0x18`): only the four Phase 1 fault-wrapped targets

- **The generic wrappers stay unchanged:** `impl<'a, I: Arbitrary<'a>> Arbitrary<'a>` for `Clogged<I>`, `Slowed<I>` and `FaultEnvelope<I>` keeps `PLAN_TAIL_BYTES`, `MAX_RAW_BYTES`, the minimum-size checks, `size_hint`, `Clogged<[u8; 4]>`, `FaultEnvelope<u32>`, `clogged_decodes_inner_unchanged`, Marshal, Ring and Glue.
- New constructors: `Clogged::new(inner, plan)`, `Slowed::new(inner, plan)` (like `FaultEnvelope::new`, `core/src/fault_envelope.rs`) and `Plans::from_slot(slot: [u8; 16])`.
- `ClogExt` (`clog`, `twins_campaign_clog`): `ClogPlan::draw_some(&slot)` on non-empty inputs (`empty_baseline()` on `&[]`).
- `SlowExt` (`slow`): `SlowPlan::draw(&slot)` on non-empty inputs (`empty_baseline()` on `&[]`; a non-empty input may yield class 0 everywhere and no spells, as `SlowPlan::draw` does today).
- `CompoundExt` (`compound`): `Plans::from_slot(slot)`, with fixed non-panicking array slices over `slot: [u8; 16]`:
  - `axes_mask = 1 + (slot[0] % 7)` (a non-empty 3-bit mask over `{CLOG = 1, SLOW = 2, THIRD = 4}`);
  - `&slot[1..6]` (5 B), the clog sub-slot: `ClogPlan::draw_some` when the `CLOG` bit is set;
  - `&slot[6..11]` (5 B), the slow sub-slot: `SlowPlan::draw` when the `SLOW` bit is set;
  - `&slot[11..16]` (5 B), the third sub-slot: the cut or crash stream when the `THIRD` bit is set.

  Mutating bytes inside a sub-slot never changes `axes_mask` or another fault axis.
- `RUNTIME_TAPE` starts at `PREFIX_LEN` (byte 20 for `twins_campaign_clog`, byte 30 for `clog`, `slow` and `compound`) and never overlaps the 16-byte plan extension.

### 3.12 Config Extension `KnobsExt` (`LEN = 4 B`, `FALLBACK_TAG = 0x1e`): the Standard targets, `clog`, `slow`, `compound`, `attributable_n7_audit` and `chaos`

`KnobsExt` draws a `KnobPlan` (`core/src/knobs.rs`): one value per engine knob, the same on every honest engine of the run. Each knob has a default, liveness-safe values and, for the first seven, aggressive values. The two sets are disjoint and neither holds the default.

| ID | Knob | Default | Liveness-safe | Aggressive |
|---|---|---|---|---|
| 0 | `leader_timeout` | 1 s | 250 ms, 500 ms, 2 s | 20 ms, 5 s |
| 1 | `certification_gap` | 1 s | 250 ms, 500 ms, 2 s | 1 ms, 5 s |
| 2 | `timeout_retry` | 10 s | 2 s, 5 s, 15 s | 10 ms, 30 s |
| 3 | `skip_margin` | 1 s | 250 ms, 500 ms, 2 s | 1 ms, 10 s |
| 4 | `fetch_timeout` | 1 s | 250 ms, 500 ms, 2 s | 20 ms, 5 s |
| 5 | `fetch_retry_delay` | 100 ms | 20 ms, 50 ms, 250 ms | 0 ms, 2 s |
| 6 | `view_retention` | 10 | 4, 8, 20 | 1, 2 |
| 7 | `skip_policy` | Enabled | Disabled | - |
| 8 | `skip_budget` | Participants | 1, 2 | - |
| 9 | `track_historical_votes` | false | true | - |

The certification timeout is the leader timeout plus the certification gap, and the skip timeout is the larger of the certification timeout and the timeout retry plus the skip margin, so every plan meets the engine's timeout rules. The stall timeout a Standard run draws stays above the certification timeout (`arm_stall_timeout`).

```text
  Byte 0:     [ mode (4b: 0..3) | count (2b: 4..5) | slack (2b: 6..7) ]
  Bytes 1..3: [ knob (4b: 0..3) | value (4b: 4..7) ], one slot each
```

- **Mode.** `0..=9` -> `Mild` (62.5%: every knob at its default; bytes 1..3 slack), `10..=13` -> `LivenessSafe` (25%), `14..=15` -> `Aggressive` (12.5%). Zero, and the empty input, are `Mild`.
- **Count.** `0..=1` -> one knob (50%), `2` -> two (25%), `3` -> three (25%).
- **Slots.** Slot `i` picks its knob among the knobs the earlier slots left, in registry order, by `knob % left` (10, then 9, then 8), so the knobs are distinct. A `LivenessSafe` slot picks `value % safe` among the liveness-safe values. The first slot of an `Aggressive` plan picks one of the seven knobs with aggressive values (`knob % 7`) and `value % aggressive` among its aggressive values, so the plan holds at least one; its later slots pick among the liveness-safe and then the aggressive values of their knob.
- **Lossless.** `KnobsExt` keeps the four raw bytes, so `encode` reproduces them.
- **Runners.** The Standard and audited Standard runners and the chaos runner give every honest engine the plan's leader and certification timeouts and `EngineSettings::from_knobs`, and check the state bounds at its view retention. A plan with an aggressive value makes the run safety-only (`KnobPlan::is_liveness_safe`): no progress check, no quiet-run check, the safety-only waits (the 15 s sleep of a run with no GST and no withheld block is cut to 3 s), and in chaos a 1 s step window and no terminal liveness gate. A liveness-safe plan keeps every check; its progress windows (the post-GST and connected windows, the honest-term tail window, the runtime deadline, and the chaos step and liveness windows) stretch by `liveness_scale_pct`: the largest ratio of the leader, certification and fetch timeouts, the timeout retry and the fetch retry delay to their defaults, 150% with skips disabled, at least 100% and at most 250%. The progress-gap check runs only with every knob at its default.
- **Reporting.** `KnobPlan`'s `Display`, `knobs=default`, `knobs=liveness_safe[leader_timeout=500ms,view_retention=4]` or `knobs=aggressive[...]`, is printed with the fuzz configuration (`CONSENSUS_FUZZ_LOG`) and with `Panicked with raw_bytes` on a failure.

---

## 4. Zero-Baseline Contract, Input-Length Rules and Mallory Plumbing

Let `P = PREFIX_LEN` (the compile-time sum of a target's extension lengths) and `MIN_TAPE_LEN = 8`.

**Domain-separation tags.** All new tags are in `0x10..=0x1e`, disjoint from every existing `u8` tag in `consensus/fuzz/experimental/` (`0x2b..=0xe1`). A unit test checks this against the tag constants of `core`. The tags give domain separation, not independent entropy.

- `0x10..=0x1b`: extension fallback tags (`Base` `0x10`, `Term` `0x11`, `Network` `0x12`, `Strategy` `0x13`, `Withhold` `0x14`, `RejectCert` `0x15`, `NotarizeOmission` `0x16`, `StorageCopy` `0x17`, `FaultPlan` `0x18`, `TwinConfig` `0x19`, `GhostNet` `0x1a`, `Ghost` `0x1b`)
- `TAPE_PAD_TAG: u8 = 0x1c`
- `MALLORY_ENTROPY_TAG: u8 = 0x1d`
- `KNOBS_TAG: u8 = 0x1e` (the fallback tag of `KnobsExt`)

### 4.1 Zero-Baseline Contract

1. **Empty input (`&[]`).** Bypasses `FuzzRng` completely. Every `ConfigExtension` returns `mild_default()`, any `PlanExtension` returns `empty_baseline()` (unarmed), and `RUNTIME_TAPE` is `&[]`.
   - This keeps the `&[]` baseline tests in `core` and `simplex` (see `COMPONENTS.md`, B1) unchanged.
   - The seven tests that pin the old whole-input peek or the leading `storage_copy` plan byte are rewritten to check the non-overlapping extension layout (`&[]` -> `PRIMARY_BYTES` / `GhostPlan::from_byte(0)`, tape from byte `P`):
     1. `core/src/lib.rs`, `runtime_tape_peeks_the_capped_whole_input`;
     2. `simplex/src/twin_config.rs`, `plan_is_drawn_from_the_whole_input_and_inner_gets_every_byte`;
     3. `simplex/src/twin_config.rs`, `runtime_tape_is_the_capped_whole_input`;
     4. `simplex/src/ghost.rs`, `input_draws_plan_from_whole_input`;
     5. `simplex/src/ghost.rs`, `one_byte_inputs_reach_every_plan_family`;
     6. `simplex/src/ghost.rs`, `runtime_tape_is_the_capped_whole_input`;
     7. `simplex/src/storage_copy.rs`, `plan_byte_comes_first`.
2. **Non-empty all-zero inputs (`&[0u8; P]`, `&[0u8; P + 8]`).**
   - Every `ConfigExtension` decodes exactly as on `&[]`, including `TwinConfigExt([0; 6])` -> `PRIMARY_BYTES` and the Mallory zero padding.
   - `PlanExtension` is exempt from the zero-is-mild rule: `ClogExt` (`draw_some`) and `CompoundExt` (`Plans::from_slot`, `axes_mask = 1`) arm at least one clog or axis; `SlowExt` (`SlowPlan::draw`) draws normally from `[0u8; 16]`.
   - `RUNTIME_TAPE`: `&[0u8; P]` gets 8 synthesized tape bytes from `FuzzRng(&[0u8; P] ^ TAPE_PAD_TAG)`; `&[0u8; P + 8]` gets the literal `[0u8; 8]`. Both are deterministic, non-degenerate `FuzzRng` streams (through `mix64`).
   - Unit-test fixtures pin the decoded extensions, the fault-plan state and the `runtime_tape()` contents for `&[]`, `&[0u8; P]` and `&[0u8; P + 8]` across unwrapped targets, `TwinConfigInput`, `GhostInput` and all four fault-wrapped targets.

### 4.2 Non-Empty Short Inputs (`1 <= len < P + 8`) and Boundaries

- For each extension `Ei` at compile-time offset `off..off + Ei::LEN`: pre-fill `[u8; Ei::LEN]` from `FuzzRng(raw ^ Ei::FALLBACK_TAG)`, then overwrite in place every literal byte of `raw` that overlaps `off..off + Ei::LEN`.
- For `RUNTIME_TAPE`: if `raw.len() < P + 8`, pre-fill `[u8; 8]` from `FuzzRng(raw ^ TAPE_PAD_TAG)` and overwrite `0..raw.len().saturating_sub(P)` in place with the literal bytes `raw[P..]`.
- **Boundaries.** Activation reach is measured across `P - 1 / P`, `P / P + 1` and `P + 7 / P + 8` on a representative unwrapped target (`n7_audit`, `P = 15`) and a wrapped one (`compound`, `P = 30`).
- **Normal inputs (`len >= P + 8`, the steady state with 64-256 B seeds).** No fallback fires; every extension and `RUNTIME_TAPE` are disjoint.
- **Default FuzzCorp flags and corpus length tracking.** Migrated lineages run with the default FuzzCorp and libFuzzer flags (no custom `-len_control`, `-reduce_inputs`, `-max_len` or `prune_perc`). The compact 3-15 B prefixes, 64-256 B starter seeds and the index-aligned fallback handle normal and reduced inputs, while the activation counters (Section 6.3) track the corpus share below `P + 8`.

### 4.3 Mallory Layout and Runner Plumbing (43 B Minimum)

- `mallory::runner::run_inner` pins `N4F0C4`, `Connected`, no degraded links and `CertifyChoice::Always`, and reads neither `Strategy` nor `Withhold`. So Mallory's config tuple is `(BaseExt<StandardN4>, TermExt)` (`P = 4 B`), followed by the unpadded schedule bytes (bytes `4..35`, `SCHEDULE_LEN = 31 B`, `simplex/src/mallory/schedule.rs`) and the runtime entropy (bytes `35..N`).
- **Plumbing from `exp_simplex_cert_mock_mallory.rs` into `mallory::runner`:**
  1. `exp_simplex_cert_mock_mallory.rs` keeps its raw `|data: &[u8]|` entry (the custom mutator needs it) and calls `MalloryFuzzInput::decode_raw(data)`:
     - `base = FramedInput::<(BaseExt<StandardN4>, TermExt)>::decode_header_only(data).into_fuzz_input()`;
     - `base.raw_bytes = data.get(4..).unwrap_or(&[])` (the unpadded literal suffix, capped at `MAX_RAW_BYTES`);
     - `literal_entropy = data.get(4 + SCHEDULE_LEN..).unwrap_or(&[])` (that is, `data.get(35..).unwrap_or(&[])`, which never panics below 35 B);
     - `base.tape = if data.is_empty() { vec![] } else if literal_entropy.len() < 8 { index_aligned_pad(data, literal_entropy, MALLORY_ENTROPY_TAG) } else { literal_entropy.to_vec() }`.
  2. `mallory::runner::run_inner` decodes the schedule with `Schedule::decode(&input.raw_bytes)` (zero-padded to 31 B, never slicing past `raw_bytes.len()`) and takes the runtime RNG and `sizes::arm(input.runtime_tape())` (gated on `input.sizes_enable`) from `input.runtime_tape()` (`&base.tape`). This removes the starvation of `Schedule::split(&input.raw_bytes)`.
  3. `simplex/src/mallory/mutator.rs` uses the compile-time constant `PAYLOAD_OFFSET = 4` and keeps or extends parents to at least 43 B (`4 + 31 + 8`) whenever `max_size >= 43`.
  4. Seed generation emits Mallory seeds of at least 64 B.

---

## 5. Target Catalog

Every file in `consensus/fuzz/experimental/simplex/fuzz_targets/` is listed: 47 targets, 39 in Phase 1 (one of them retired) and 8 in Phase 2.

| Phase | Target file(s) (count) | Extension tuple (`P`) | `degraded_victim` | `sizes::arm` in Phase 1 | Fault wrapper |
|---|---|---|---|---|---|
| **Phase 1** | `exp_simplex_bls12381_vrf_chaos` (1) | `(Base<LowCapVrfN4>, Term)` (**4 B**; chaos pins N4F0C4 and Connected; VRF reads only `handoff` from Term) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_bls12381_vrf_twins_mutator` (1) | `(Base<LowCapVrfN4>, Term, Strategy)` (**5 B**; VRF reads only `handoff` from Term) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_audit_notarize_omission` (1) | `(Base<StandardN4>, NotarizeOmission)` (**3 B**; `victim` 2b -> `fuzz_audit_notarize_omission_with`, `handoff` 6b -> `base.handoff`) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_fast` (1) | `(Base<FastN4>, Term)` (**4 B**) | Unused (Connected) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_chaos` (`ChaosInput`, 1) | `(Base<StandardN4>, Term, Knobs)` (**8 B**; the runner pins configuration, partition and degraded links) | Unused | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_chaos_hosts`, `_chaos_twins`, `_byzzfuzz` (3) | `(Base<StandardN4>, Term)` (**4 B**; the runners pin configuration, partition and degraded links) | Unused | Byte 0 bit 7 (~25%) on `_chaos_twins`; unarmed on `_chaos_hosts` and `_byzzfuzz` | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_twins_campaign`, `_twins_campaign_hb`, `_twins_campaign_state_cov`, `_twins_campaign_audit`, `_attributable_twins_campaign_audit` (5) | `(Base<StandardN4>, Term)` (**4 B**; TwinsCampaign overrides the network and runs no Disrupter) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_twins_mutator`, `_twins_mutator_hb`, `_twins_mutator_state_cov`, `_twins_mutator_audit`, `_shuffled_twins_mutator` (5) | `(Base<StandardN4>, Term, Strategy)` (**5 B**) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_stale_restart`, `exp_simplex_cert_mock_twins_midcopy` (`storage_copy`, 2) | `(Base<StandardN4>, Term, StorageCopy)` (**5 B**; Campaign role, no Strategy; new lineage and seeds) | Unused (Twins) | Byte 0 bit 7 (`run_twins_full`) | Unwrapped |
| **Phase 1** | `exp_simplex_bls12381_vrf_audit` (1) | `(Base<LowCapVrfN4>, Term, Network<LowCapVrfN4>, Strategy, Withhold)` (**10 B**; VRF reads only `handoff` from Term; no quiet pair, no RejectCert) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_ghost_cluster` (`GhostInput`, 1) | `(Base<StandardN4>, Term, GhostNet[3B], Ghost[1B])` (**8 B**; no Strategy) | `faults + (bits % correct)` | Byte 0 bit 7 (`ghost::run_inner`) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_twin_config`, `exp_simplex_cert_mock_twin_terms` (`TwinConfigInput`, 2) | `(Base<StandardN4>, Term, TwinConfig[6B])` (**10 B**; XOR `0xA8`, so zero is the primary) | Unused (Twins) | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock`, `_byzantine_first_leader`, `_faulty_net` (note 1), `_hb`, `_state_cov`, `_hb_state_cov` (6) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, Knobs)` (**14 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_audit`, `_attributable_audit` (2) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, RejectCert)` (**11 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_attributable_n7_audit` (1) | `(Base<StandardN7>, Term, Network<StandardN7>, Strategy, Withhold, RejectCert, Knobs)` (**15 B**) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | Unwrapped |
| **Phase 1** | `exp_simplex_cert_mock_twins_campaign_clog` (1) | `(Base<StandardN4>, Term, ClogExt[16B])` (**20 B**, tape at byte 20) | Unused (Twins) | Byte 0 bit 7 (~25%) | `ClogExt` -> `Clogged::new` |
| **Phase 1** | `exp_simplex_cert_mock_clog`, `_slow`, `_compound` (3) | `(Base<StandardN4>, Term, Network<StandardN4>, Strategy, Withhold, Knobs, Clog/Slow/CompoundExt[16B])` (**30 B**, tape at byte 30) | `faults + (bits % correct)` | Byte 0 bit 7 (~25%) | `ClogExt` / `SlowExt` / `CompoundExt` |
| **Phase 1** | `exp_simplex_cert_mock_mallory` (`MalloryFuzzInput`, 1) | `(Base<StandardN4>, Term)` (**4 B**) + unpadded `schedule` (31 B) + padded `entropy` (at least 8 B; min **43 B**) | Unused (pins Connected) | Byte 0 bit 7 (`mallory::runner::run_inner`) | Unwrapped |
| **Phase 1 (retire)** | `exp_simplex_cert_mock_harsh` (1) | **Retired** (`Polarity::Harsh` removed) | - | - | - |
| **Phase 2** | `exp_simplex_cert_mock_floor_audit` (`FloorFuzzInput`, 1) | **Unchanged in Phase 1** (the floor decoder builds `FuzzInput` directly) | Default `n - 1` | **`sizes_enable = true` set explicitly** in the floor decoder | Unwrapped |
| **Phase 2** | `exp_simplex_cert_mock_rollback` (`RollbackInput`), `exp_simplex_cert_mock_gray_failure` (`GrayFailureInput`) (2) | **Unchanged in Phase 1** (they build `FuzzInput` from `&[]`) | Default `n - 1` | **`sizes_enable = true` set explicitly** in `rollback::decode` and `gray::decode` | Own plans |
| **Phase 2** | `exp_simplex_cert_mock_blackout`, `exp_simplex_wots_c_blackout`, `exp_simplex_ed25519_equivocation_evidence` (cap 40), `exp_simplex_cert_mock_flood` (cap 60), `exp_simplex_secp256r1_proposal_switch` (5) | **Unchanged in Phase 1** (dedicated decoders) | Default `n - 1` | Unchanged (kept on where armed today) | Unwrapped / own plans |
| **Phase 2** | **Marshal** (`MarshalDisrupterInput`, Ring, scenarios) and **Glue** (`Stateful`) | **Unchanged in Phase 1**; their extensions are chosen after the Section 7 A/B benchmark | N/A | Unchanged | Generic `Clogged` / `Slowed` / `FaultEnvelope` (`PLAN_TAIL_BYTES`) unchanged |
| **Phase 3** | Non-experimental `consensus/fuzz` | **Unchanged until Phase 3** | Unchanged | Unchanged | Unchanged |

Note 1, `exp_simplex_cert_mock_faulty_net`: `FaultyNet` forces `Partition::Adaptive` (`simplex/src/lib.rs`, `fuzz`), so `partition`, `static_part_seed` and the degraded fields are unused. The target keeps the standard 14 B tuple rather than a one-off network extension.

---

## 6. Phase 1 Requirements, Rewiring and Migration

### 6.1 Implementation and Rewiring

1. **End-to-end honest `degraded_victim`.** `FuzzInput` gets `degraded_victim: usize`. `setup_degraded_network` (`core/src/lib.rs`) takes an explicit `victim: usize` parameter instead of `participants.last()`. Its two production callers (`core/src/lib.rs`, `setup_network_with_keys`; `simplex/src/lib.rs`, `start_fault_phase`), its two test callers (`core/src/progress.rs`, tests) and the two direct readers of the victim (`simplex/src/compound.rs`, `prepare`, the fault-budget admission; `core/src/continuation.rs`, `standard_link`, the link oracle) use `input.degraded_victim`. The activation counters measure the victim distribution. Inputs built by hand or by a decoder that does not draw a victim use `degraded_victim = n - 1`, the node that was the victim before.
2. **`sizes_enable`.** `FuzzInput` gets `sizes_enable: bool`. Decoders that do not draw it set `true`, so size stress is unchanged until a target reads it.
3. **Rewiring of the Phase 1 targets:**
   - `exp_simplex_cert_mock_fast.rs`: switch to `(Base<FastN4>, Term)` (4 B) and remove the manual `% REQUIRED_CONTAINERS_SPAN` reduction.
   - `exp_simplex_bls12381_vrf_audit.rs` (10 B), `exp_simplex_bls12381_vrf_chaos.rs` (4 B) and `exp_simplex_bls12381_vrf_twins_mutator.rs` (5 B): wire each to its `LowCapVrfN4` tuple (`vrf_audit` calls `fuzz_audit_with(base, false)`).
   - `fuzz_audit` and `fuzz_n7_audit` (`simplex/src/lib.rs`, `simplex/src/n7.rs`): add `fuzz_audit_with(base, reject_cert)` and rewire `fuzz_n7_audit` to pass `RejectCertExt.reject_cert` to `fuzz_audit_with` instead of `raw_bytes.first()`.
   - `fuzz_audit_notarize_omission` (`simplex/src/lib.rs`): decode with `(Base, NotarizeOmission)` (3 B), pass `ext.victim` to `fuzz_audit_notarize_omission_with(base, victim)` and `ext.handoff` into `base.handoff`; the legacy `fuzz_audit_notarize_omission(mut input)` helper calls `force_notarize_omission(&mut input)` before it computes `notarize_omission_victim(&input)`.
   - `storage_copy` (`simplex/src/storage_copy.rs`, `FuzzInput` and its `Arbitrary`): decode with `(Base, Term, StorageCopy)` (5 B), pass `ext.plan` to `storage_copy::fuzz`, remove the byte-0 overlap with `raw_bytes`, use `runtime_tape()`.
   - `TwinConfigInput` (`simplex/src/twin_config.rs`, its `Arbitrary`): decode with `(Base, Term, TwinConfig[6B])` (10 B, XOR `0xA8`, raw-slot round trip), use `runtime_tape()`.
   - `GhostInput` (`simplex/src/ghost.rs`, its `Arbitrary`): decode with `(Base, Term, GhostNet[3B], Ghost[1B])` (8 B, no `Strategy`), use `runtime_tape()`.
   - `FuzzInput::runtime_tape()` (`core/src/lib.rs`): return the tape after `PREFIX_LEN` (index-aligned padded to at least 8 B for non-empty inputs).
   - The Twins scenario entropy (`simplex/src/lib.rs`, `run_twins_full`) and `simplex/src/chaos/{runner,twins,hosts}.rs` read `runtime_tape()`.
   - Mallory (`MalloryFuzzInput`, `simplex/src/mallory/mutator.rs`, `mallory::runner::run_inner`): `PAYLOAD_OFFSET = 4`, unpadded `base.raw_bytes` (`data.get(4..)`), padded `base.tape` (`data.get(35..)` through `MALLORY_ENTROPY_TAG = 0x1d`), mutator minimum 43 B.
   - All seven Phase 1 Simplex `sizes::arm` sites (`simplex/src/lib.rs`: `run_standard_once`, `run_audited_standard_once_with`, `run_twins_full`; `simplex/src/chaos/runner.rs`, `run_with`; `simplex/src/chaos/twins.rs`, `run`; `simplex/src/mallory/runner.rs`, `run_inner`; `simplex/src/ghost.rs`, `run_inner`) are gated on `input.sizes_enable` and call `sizes::arm(input.runtime_tape())` (no caller pre-XOR). `gray::decode`, the floor decoder and `rollback::decode` set `sizes_enable = true` explicitly until Phase 2.
   - Add `Clogged::new`, `Slowed::new`, `Plans::from_slot` and `ClogExt` / `SlowExt` / `CompoundExt` (`PlanExtension`) for the four Phase 1 Simplex fault targets; the generic `Clogged<I>` / `Slowed<I>` / `FaultEnvelope<I>` `Arbitrary` impls stay unchanged.
   - Retire `exp_simplex_cert_mock_harsh` and `Polarity::Harsh`.

### 6.2 Required Unit Tests

- Rewrite the quiet-pair test (`simplex/src/lib.rs`, `configuration_draw_selects_the_quiet_pair_band`) to the new bit positions.
- Rewrite the seven whole-input and leading-byte tests of Section 4.1.
- Zero-baseline fixtures (`&[]`, `&[0; P]`, `&[0; P + 8]`) for unwrapped targets, `TwinConfigInput` (checking `ConfigPlan::PRIMARY_BYTES`), `GhostInput` and all four fault-wrapped targets.
- Round-trip `encode -> decode` tests for every `ConfigExtension` (including the lossless 6-byte `TwinConfigExt`) and `encode_slot` tests for every `PlanExtension`.
- A domain-tag test: `0x10..=0x1e` are unique and disjoint from the tag constants of `core`.
- Boundary-reach tests (`P - 1 / P`, `P / P + 1`, `P + 7 / P + 8`) and a test that the 5-byte sub-slots of `Plans::from_slot` reach every fault-plan family.

### 6.3 Rollout Gates

Recorded before the Phase 1 rollout scales:

- **Activation counters.** Phase 1 ships counters for the effective mode tuples, the `degraded_victim` distribution, the fault arms fired, `sizes_enable` hits (about 25% per field), rejected-certification triggers and the corpus share below `P + 8`.
- **Provisional N=4 cap.** Measure exec/s, the `SlowUnit` rate and peak RSS at high container counts (`17..=30`) on migrated N=4 lineages before the table is final, and record the replay of the previous reproducers before rollout.
- **Compound sub-slot reach.** Measure the compound fault-plan reach of the 5-byte clog, slow and third sub-slots against the 16-byte tail of `Plans::of`, to confirm no loss of fault-plan diversity.

### 6.4 Migration

1. **Keep the reproducer history.** Replay and triage every open reproducer and `lineage_cover` error of the previous bundle on the old binary before rollout.
2. **New lineage names.** Every migrated grammar runs under a new lineage name, so old corpora and old reproducers stay replayable on the old binary.
3. **Rollback trigger.** Pause or roll back a migrated lineage if its counters over 24 h show an expected mode or fault arm at 0%, or if its `SlowUnit` or exit-137 rate exceeds the pre-migration baseline. The corpus share below `P + 8` is a diagnostic under default libFuzzer minimization.
4. **Structured seeds for every migrated lineage.** Seed generation uses `FramedInput::encode` / `SlottedFramedInput::encode` and emits 8-16 seeds of 64-256 B (at least 64 B for Mallory) covering all mode and fault corners of every migrated lineage, checked locally for zero panics, fast wall-clock time and the expected reach before upload.
5. **FuzzCorp flags.** Default FuzzCorp and libFuzzer flags; no per-lineage flag overrides.
6. **Phase 2 gate.** The Marshal and Glue extensions (`MarshalExt`, `GlueExt`) are chosen and specified only after the Section 7 A/B benchmark, before either crate migrates.

### 6.5 Completion Criteria

- Phase 1 is complete when its targets run the format and the counters confirm that `n7_audit` reaches `forwarding`, `certify`, `withhold`, `reporting` and rejected-certification audits at the expected rates.
- The move to this format is complete when Phases 1-3 have landed and the counters confirm the expected reach rates across the focus targets.

---

## 7. Pre-Phase-2 A/B Benchmark

Before Phase 2 (Marshal, Glue and the remaining Simplex decoders) moves to static extensions, a controlled A/B experiment runs:

- **Held constant across both arms:** the same CPU budget (3 x 24 h per target on `exp_simplex_cert_mock_attributable_n7_audit` [`P = 15 B`], `exp_simplex_cert_mock_compound` [`P = 30 B`] and `exp_simplex_cert_mock_chaos` [`P = 8 B`]), the same default FuzzCorp and libFuzzer flags, the same `required_containers` caps, clamping rules, honest `degraded_victim`, quiet-pair rules and consumer rewiring.
- **Semantically matched seeds:** the two decoders read raw bytes differently, so each arm starts from 8-16 starter seeds of 64-256 B generated to decode to the same target mode and fault tuples under its own decoder.
- **Arms:**
  - **(A)** the composable static-extension format (`P = 15 B` for `n7_audit`, `P = 30 B` for `compound`, `P = 8 B` for `chaos`) with a disjoint `RUNTIME_TAPE`;
  - **(B)** a whole-input domain-tagged `FuzzRng` that derives the same distributions, fault plans and runtime tape (keeping the `&[]` mild baseline).
- **Metrics (reach and cost):** effective mode tuples reached, fault arms fired, coverage edges, the new-feature discovery rate over time, the corpus share below `P + 8`, exec/s, the `SlowUnit` rate, and exit-137 / peak RSS.
- **Decision rule (3-run noise floor):** compare the medians and min-max ranges of the 3 runs per target. One arm wins only when the 3-run intervals do not overlap, or when its median improvement is at least 10% on edges or the new-feature rate without worse mode or fault coverage, exec/s, `SlowUnit` or RSS. Within noise, the simpler option is used for Marshal and Glue in Phase 2.

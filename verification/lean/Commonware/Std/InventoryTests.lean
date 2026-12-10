import Commonware.Std.IterMut
import Commonware.Std.Collections
import Commonware.Std.Sets
import Commonware.Std.Bytes
import Commonware.Std.CrcFast
import Commonware.Std.Adapters
import Commonware.Std.StdImplTests

/-!
# Kernel tests: hand models of dependencies with no other test

Each case runs a model in the kernel against the value that Rust gives: the same program ran in
Rust (std of nightly-2026-11-12) for the std models, crc-fast's own test gives its checksum, and
the source of ahash gives the drop of `hash_one`.

```text
 model                            case                                Rust
 Borrow<T> for T (map lookups)    the key 3 against 3, 4 against 3    found, not found
 slice::IterMut                   1, 2, 3: hint, first item set to 7  (3, Some(3)), [7, 2, 3],
                                    then the hint, then the end         (2, Some(2)), None (0, Some(0))
 vec_deque::IterMut               1, 2, 3: two items set to 9 and 8   [9, 8, 3], hint (1, Some(1))
 IoSlice::new                     the bytes 1, 2, 3                   [1, 2, 3]
 crc_fast::checksum, Crc32Iscsi   "123456789"                         0xe3069283
 RandomState::new (ahash)         a state, no panic                   (getrandom answers)
 slice::from_ref                  5                                   [5]
 RandomState::hash_one (ahash)    a value whose drop panics           panic: x drops before
                                                                        the hash returns
```
-/

namespace Commonware.Std.InventoryTests

open Commonware Commonware.Runtime

/-! ## `Borrow<T> for T` -/

/-- A stored key matches the key it is looked up by when they are equal: `m.get(&3)` finds 3. -/
theorem borrow_identity_hits : Collections.hits (K := U64) (Q := U64) 3 3 = true := rfl

/-- `m.get(&4)` does not find the key 3. -/
theorem borrow_identity_misses : Collections.hits (K := U64) (Q := U64) 4 3 = false := rfl

/-! ## `slice::IterMut` and `vec_deque::IterMut` -/

/-- The hint of a fresh iterator over three items: `(3, Some(3))`. -/
theorem slice_iter_mut_hint :
    core.iter.traits.iterator.Iterator.size_hint
      (⟨#[(1 : U64), 2, 3], 0⟩ : core.slice.iter.IterMut U64) = pure (3, some 3) := rfl

/-- The first item is the first element, and the iterator moves past it. -/
theorem slice_iter_mut_first :
    (⟨#[(1 : U64), 2, 3], 0⟩ : core.slice.iter.IterMut U64).step =
      (some 1, ⟨#[1, 2, 3], 1⟩) := rfl

/-- A write through the first item lands in the slice: `[7, 2, 3]`, and the hint is
`(2, Some(2))`. -/
theorem slice_iter_mut_write :
    ((⟨#[(1 : U64), 2, 3], 1⟩ : core.slice.iter.IterMut U64).put 7).items = #[7, 2, 3] ∧
    core.iter.traits.iterator.Iterator.size_hint
      (⟨#[(7 : U64), 2, 3], 1⟩ : core.slice.iter.IterMut U64) = pure (2, some 2) :=
  ⟨rfl, rfl⟩

/-- After the last item: `None`, the iterator unchanged, the hint `(0, Some(0))`. -/
theorem slice_iter_mut_end :
    (⟨#[(7 : U64), 2, 3], 3⟩ : core.slice.iter.IterMut U64).step =
      (none, ⟨#[7, 2, 3], 3⟩) ∧
    core.iter.traits.iterator.Iterator.size_hint
      (⟨#[(7 : U64), 2, 3], 3⟩ : core.slice.iter.IterMut U64) = pure (0, some 0) :=
  ⟨rfl, rfl⟩

/-- Two items of a deque written through, 9 then 8: the deque is `[9, 8, 3]` and the hint
`(1, Some(1))`. -/
theorem deque_iter_mut_writes :
    let it0 : alloc.collections.vec_deque.iter_mut.IterMut U64 := ⟨[1, 2, 3], 0⟩
    let it2 := ((it0.step.2.put 9).step.2).put 8
    it2.items = [9, 8, 3] ∧
    core.iter.traits.iterator.Iterator.size_hint it2 = pure (1, some 1) :=
  ⟨rfl, rfl⟩

/-! ## `IoSlice::new`, `slice::from_ref`, `RandomState::new` -/

/-- `IoSlice::new(&[1, 2, 3])` wraps the bytes `[1, 2, 3]`. -/
theorem io_slice_new_bytes :
    core.io.io_slice.IoSlice.new #[1, 2, 3] = pure ⟨#[1, 2, 3]⟩ := rfl

/-- `slice::from_ref(&5)` is `[5]`. -/
theorem from_ref_one : core.slice.raw.from_ref (5 : U64) = pure #[5] := rfl

/-- `RandomState::new()` gives a state and does not panic: the read of the operating system's
random source that ahash does at its first call answers (TRUST.md, Allocation). -/
theorem random_state_new :
    (core.default.Default.default : M ahash.random_state.RandomState) = pure ⟨⟩ := rfl

/-! ## `crc_fast::checksum` -/

/-- CRC-32C of `"123456789"`: `0xe3069283`, the check value that crc-fast-1.10.0 tests
(tests/wasm_tests.rs 18) and the CRC catalogue gives for CRC-32/ISCSI. -/
theorem crc32c_check :
    Commonware.Std.crc32 #[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39] = 0xE3069283 := by
  decide +kernel

/-- `crc_fast::checksum(Crc32Iscsi, b"123456789")` is `0xe3069283`. -/
theorem checksum_iscsi_check :
    crc_fast.checksum .Crc32Iscsi #[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39] =
      pure 0xE3069283 := by
  rw [crc_fast.checksum_iscsi_eq, crc32c_check]
  rfl

/-! ## `RandomState::hash_one` -/

/-- A value whose drop panics. -/
structure PanicDrop where
  id : Nat

instance : core.marker.Destruct PanicDrop := ⟨fun _ => M.panic⟩

/-- `hash_one` owns `x` and drops it before it returns (ahash-0.8.12 src/random_state.rs
352-358, `T::get_hash(&x, self)` then the end of the call): a drop that panics makes the call
panic, and the hash is never returned. -/
theorem hash_one_drop_panics (w : World) :
    (ahash.random_state.RandomState.hash_one ⟨⟩ (⟨0⟩ : PanicDrop)).result w = .panic :=
  StdImplTests.result_of rfl (by intro h; cases h)

end Commonware.Std.InventoryTests

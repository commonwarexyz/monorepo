import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Core.Tactics
import Commonware.Std.NonZeroLaws

/-!
# Page arithmetic of the paged buffer

Proofs about `page_size`, `physical_page` and `Slot` in
`runtime/src/utils/buffer/paged/mod.rs`. A physical page is the logical page followed by a
12 byte CRC record that holds two slots of 6 bytes each.

```text
 | logical page (page_size bytes) | len1 u16 | crc1 u32 | len2 u16 | crc2 u32 |
                                  ^ offset 0 of the record  ^ offset 6
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.Paged

open Commonware
open commonware_runtime.utils.buffer.paged

/-! ## Integer facts -/

/-- A positive number has no bit in common with its predecessor exactly when it is a power of
two. -/
theorem nat_and_pred_eq_zero_iff (n : Nat) (hn : 0 < n) :
    n &&& (n - 1) = 0 ↔ ∃ k, n = 2 ^ k := by
  constructor
  · intro h
    refine ⟨n.log2, ?_⟩
    have h1 := Nat.log2_self_le (Nat.pos_iff_ne_zero.mp hn)
    have h2 := Nat.lt_log2_self (n := n)
    rw [Nat.pow_succ] at h2
    apply Classical.byContradiction
    intro hne

    -- Both n and n - 1 lie in [2^k, 2^(k+1)), so both have bit k set.
    have hb : ∀ m, 2 ^ n.log2 ≤ m → m < 2 ^ n.log2 * 2 → m.testBit n.log2 = true := by
      intro m hm1 hm2
      rw [Nat.testBit_eq_decide_div_mod_eq]
      have : m / 2 ^ n.log2 = 1 := Nat.div_eq_of_lt_le (by omega) (by omega)
      simp [this]
    have := Nat.testBit_and n (n - 1) n.log2
    rw [h, hb n h1 h2, hb (n - 1) (by omega) (by omega)] at this
    simp at this
  · rintro ⟨k, rfl⟩
    rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_self]

/-- The bit test of `u32::is_power_of_two` holds exactly for powers of two. -/
theorem u32_pow2_iff (p : U32) : (¬p = 0 ∧ p &&& p - 1 = 0) ↔ ∃ k, p.toNat = 2 ^ k := by
  have h0 : p = 0 ↔ p.toNat = 0 := by
    constructor
    · rintro rfl; rfl
    · intro h; exact UInt32.toNat_inj.mp h
  by_cases hp : p.toNat = 0
  · have : ¬ ∃ k, p.toNat = 2 ^ k := by
      rintro ⟨k, hk⟩; have := Nat.two_pow_pos k; omega
    simp only [h0, hp, not_true, false_and, false_iff]
    simpa [hp] using this
  · have hle : (1 : U32) ≤ p := by
      rw [UInt32.le_iff_toNat_le]; simp; omega
    have hand : p &&& p - 1 = 0 ↔ p.toNat &&& (p.toNat - 1) = 0 := by
      rw [← UInt32.toNat_inj, UInt32.toNat_and, UInt32.toNat_sub_of_le _ _ hle]
      simp
    rw [hand, ← nat_and_pred_eq_zero_iff _ (by omega)]
    simp [h0, hp]

/-- Widening casts keep the value. -/
theorem toInt_cast_U32_U64 (x : U32) : RInt.toInt (RInt.cast x : U64) = RInt.toInt x :=
  RInt.toInt_cast_of_inRange x (by rint_omega)

theorem toInt_cast_U16_U64 (x : U16) : RInt.toInt (RInt.cast x : U64) = RInt.toInt x :=
  RInt.toInt_cast_of_inRange x (by rint_omega)

/-- `u64 as u16` keeps the low 16 bits. -/
theorem toNat_cast_U64_U16 (z : U64) :
    ((RInt.cast z : U16).toNat : Int) = RInt.toInt z % 65536 := by
  have := RInt.toInt_cast (U := U16) z
  simp only [RInt.wrap] at this
  exact this

theorem toNat_cast_U64_U16' (z : U64) :
    (RInt.cast z : U16).toNat = (RInt.toInt z % 65536).toNat := by
  have := toNat_cast_U64_U16 z
  have h : RInt.toInt z = (z.toNat : Int) := rfl
  omega

theorem cast_U64_U16_eq_zero (z : U64) :
    (RInt.cast z : U16) = 0 ↔ RInt.toInt z % 65536 = 0 := by
  rw [← toNat_cast_U64_U16, ← UInt16.toNat_inj]
  simp

/-- An unsigned value as an integer is its natural number value. -/
theorem toInt_U32 (x : U32) : RInt.toInt x = (x.toNat : Int) := rfl
theorem toInt_U64 (x : U64) : RInt.toInt x = (x.toNat : Int) := rfl
theorem toInt_U16 (x : U16) : RInt.toInt x = (x.toNat : Int) := rfl

theorem forall_not_and_eq {α : Type} {p : Prop} {v : α} : (∀ x, ¬(p ∧ v = x)) ↔ ¬p :=
  ⟨fun h hp => h v ⟨hp, rfl⟩, fun h _ hx => h hx.1⟩

open Lean Meta Elab Tactic in
/-- Split every conjunction among the hypotheses. -/
partial def splitAndHyps : TacticM Unit := withMainContext do
  for d in ← getLCtx do
    if d.isImplementationDetail then continue
    if (← instantiateMVars d.type).isAppOfArity ``And 2 then
      let gs ← (← getMainGoal).cases d.fvarId
      replaceMainGoal (gs.map (·.mvarId)).toList
      splitAndHyps
      return

/-- Split every conjunction among the hypotheses. -/
elab "split_and_hyps" : tactic => splitAndHyps

/-- Close the goals `wp_run` leaves on the page arithmetic: normalize casts, comparisons and
option matches, then call `rint_omega`. -/
macro "paged_close" : tactic => `(tactic| (
  (try simp only [toInt_cast_U32_U64, toInt_cast_U16_U64, cast_U64_U16_eq_zero,
    beq_iff_eq, RInt.gt_iff, RInt.le_iff, ite_eq_left_iff, Option.ite_none_left_eq_some,
    dite_eq_left_iff,
    Option.some.injEq, reduceCtorEq, imp_false, Classical.not_not, forall_eq', true_and,
    not_true_eq_false, Bool.false_eq_true, false_and, and_false, forall_not_and_eq] at *)
  (try split_and_hyps)
  (try subst_eqs)
  (try simp only [toNat_cast_U64_U16'])
  (try rint_norm)
  (try simp only [toInt_U16, toInt_U32, toInt_U64] at *)
  (try omega)))

/-! ## `page_size` -/

/-- The `Some` answer of `NonZero::<u16>::new n` holds `n`, as numbers. -/
theorem dite_eq_some_u16 {n : U16} {v : core.num.nonzero.NonZero U16} :
    ((if h : n = 0 then none else some (⟨n, h⟩ : core.num.nonzero.NonZero U16)) = some v) ↔
      v.val.toNat = n.toNat := by
  rw [core.num.nonzero.NonZero.dite_eq_some]
  exact UInt16.toNat_inj.symm

/-- The physical page sizes `page_size` accepts: a power of two above the 12 byte CRC record
whose logical part fits a `u16`. -/
def PhysicalSizeOk (p : U32) : Prop :=
  (∃ k, p.toNat = 2 ^ k) ∧ 12 < p.toNat ∧ p.toNat - 12 ≤ 65535

/-- `page_size` returns exactly when the physical size is acceptable, and then the logical
size plus the 12 byte record is the physical size. Otherwise it panics. It never changes the
world. -/
theorem page_size_spec (p : U32) (w : World) :
    wp (page_size p)
      { ok := fun r w' => w' = w ∧ PhysicalSizeOk p ∧ r.val.toNat + 12 = p.toNat
        panic := ¬ PhysicalSizeOk p } w := by
  have hbit : (p != 0 && (p &&& (p - 1)) == 0) = true ↔ ∃ k, p.toNat = 2 ^ k := by
    rw [← u32_pow2_iff]; simp
  unfold page_size
  simp only [core.num.U32.is_power_of_two, core.num.nonzero.NonZero.new, PhysicalSizeOk,
    U64.gt, U64.le, U64.sub, U32.toU64, U16.toU64]
  by_cases hP : ∃ k, p.toNat = 2 ^ k
  · simp only [hbit.mpr hP, hP, true_and]
    wp_run
    all_goals (try simp only [dite_eq_some_u16, toNat_cast_U64_U16'] at *)
    all_goals (try exact (‹∀ (x1 : core.num.nonzero.NonZero U16), ¬ _› _ ‹_›))
    all_goals paged_close
  · have hb : (p != 0 && (p &&& (p - 1)) == 0) = false := by
      cases h : (p != 0 && (p &&& (p - 1)) == 0)
      · rfl
      · exact absurd (hbit.mp h) hP
    simp only [hb, hP, false_and]
    wp_run
    all_goals paged_close

/-! ## `physical_page` -/

/-- `physical_page` never panics. It returns the blob offset `page_num * (page_size + 12)` and
the physical length `page_size + 12` exactly when both fit in a `u64`, and `OffsetOverflow`
otherwise. The length always fits a `usize` because the model targets 64 bits. Not covered:
32-bit targets, where that conversion can fail. -/
theorem physical_page_spec (page_num page_size : U64) (w : World) :
    wp (physical_page page_num page_size)
      { ok := fun r w' => w' = w ∧
          if page_size.toNat + 12 < 2 ^ 64 ∧ page_num.toNat * (page_size.toNat + 12) < 2 ^ 64
          then ∃ off len, r = .Ok (off, len) ∧
            off.toNat = page_num.toNat * (page_size.toNat + 12) ∧
            len.val.toNat = page_size.toNat + 12
          else r = .Err .OffsetOverflow } w := by
  unfold physical_page physical_page.closure_0
  simp only [core.num.U64.checked_add, core.num.U64.checked_mul, core.option.Option.ok_or_eq,
    core.convert.TryFrom.try_from, core.result.Result.map_err, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  wp_run
  all_goals (try simp only [Option.ite_none_right_eq_some, ite_eq_right_iff, Option.some.injEq,
    reduceCtorEq, imp_false, UInt64.toNat_add, UInt64.toNat_mul, true_and] at *)
  all_goals (try split_and_hyps)
  all_goals (try subst_eqs)
  all_goals (try simp only [UInt64.toNat_add, UInt64.toNat_mul] at *)
  all_goals (try simp (disch := omega) only [UInt64.toNat_ofNat, Nat.reducePow, Nat.reduceMod,
    Nat.mod_eq_of_lt] at *)
  all_goals (try rw [Nat.mod_eq_of_lt (by assumption : page_size.toNat + 12 < _)] at *)
  all_goals split
  all_goals (try trivial)
  all_goals (try (generalize page_num.toNat * (page_size.toNat + 12) = prod at *; omega))
  all_goals (try (refine ⟨_, _, rfl, ?_, ?_⟩ <;>
    simp (disch := omega) only [UInt64.toNat_mul, UInt64.toNat_add, UInt64.toNat_ofNat,
      Nat.reducePow, Nat.reduceMod, Nat.mod_eq_of_lt]))
  done

/-! ## `Slot` -/

/-- The other slot. -/
def otherSlot : Slot → Slot
  | .First => .Second
  | .Second => .First

/-- The position of a slot in the record: 0 for the first, 1 for the second. -/
def slotIndex : Slot → Nat
  | .First => 0
  | .Second => 1

theorem otherSlot_otherSlot (s : Slot) : otherSlot (otherSlot s) = s := by cases s <;> rfl

theorem otherSlot_ne (s : Slot) : otherSlot s ≠ s := by cases s <;> nofun

theorem Slot.other_eq (s : Slot) : Slot.other s = pure (otherSlot s) := by
  cases s <;> simp [Slot.other, otherSlot]

theorem Slot.offset_eq (s : Slot) : Slot.offset s = pure ⟨(6 * slotIndex s).toUInt64⟩ := by
  cases s <;> simp [Slot.offset, slotIndex] <;> rfl

/-- `Slot::other` returns the slot that is not its argument, and applying it twice gives the
argument back. -/
theorem Slot.other_spec (s : Slot) (w : World) :
    wp (do let t ← Slot.other s; let u ← Slot.other t; pure (t, u))
      { ok := fun r w' => w' = w ∧ r.1 ≠ s ∧ r.1 = otherSlot s ∧ r.2 = s } w := by
  simp only [Slot.other_eq, pure_bind, wp_pure, otherSlot_otherSlot]
  exact ⟨trivial, otherSlot_ne s, trivial, trivial⟩

/-- `Slot::offset` is the byte offset of the slot in the 12 byte record: 0 for the first slot
and 6, the size of one `[len: u16][crc: u32]` slot, for the second. -/
theorem Slot.offset_spec (s : Slot) (w : World) :
    wp (Slot.offset s)
      { ok := fun r w' => w' = w ∧ r.val.toNat = 6 * slotIndex s } w := by
  cases s <;> simp [Slot.offset_eq, slotIndex]

end Commonware.Proofs.Paged

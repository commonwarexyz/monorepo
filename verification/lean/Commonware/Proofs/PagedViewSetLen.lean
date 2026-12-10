import Commonware.Proofs.PagedViewRead

/-!
# Paged view: the number of bytes `read_up_to` reads

`read_up_to(offset, len, bufs)` fills `available` bytes of the spare capacity of the
caller's buffer, `available` = min(size - offset, len). This file gives that number as a
term (`available_val`). `read_up_to` is stated through the buffer laws in
`Proofs/PagedViewSetLenLaws.lean`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedView

open Commonware
open Commonware.Proofs.PagedTip
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## `read_up_to` -/

/-- The number of bytes `read_up_to` reads: what is left of the view at `offset`, at most
`len`. -/
def available {B : Type} (v : view.View B) (offset : U64) (len : Usize) : Nat :=
  min (v.size.toNat - offset.toNat) (un len)

/-- `Widen<u64> for usize` keeps the number. The proof covers the hand model of `Std` and
the generated body of `commonware_utils`. -/
theorem widen_usize_u64 (x : Usize) :
    commonware_utils.Widen.widen (Self := Usize) (T := U64) x = pure x.val := by
  first
    | rfl
    | (show pure (Usize.toU64 x) = pure x.val
       rw [toU64_eq])

/-- The value `read_up_to` computes for `available`, as a term. -/
theorem available_val {B : Type} (v : view.View B) (offset : U64) (len : Usize) :
    U64.toUsize (if compare (if offset ≤ v.size then v.size - offset else 0) len.val == .gt
      then len.val else (if offset ≤ v.size then v.size - offset else 0)) =
      uz (available v offset len) := by
  have hs := v.size.toNat_lt
  apply un_inj
  have hcast : ∀ x : U64, un (U64.toUsize x) = x.toNat := by
    intro x
    show (RInt.ofInt (RInt.toInt x) : U64).toNat = x.toNat
    rw [RInt.ofInt_toInt]
  rw [hcast, un_uz _ (by unfold available; omega)]
  have hsub : (if offset ≤ v.size then v.size - offset else 0).toNat =
      v.size.toNat - offset.toNat := by
    by_cases hle : offset ≤ v.size
    · have := UInt64.le_iff_toNat_le.mp hle
      simp only [hle, ite_true]
      rw [UInt64.toNat_sub_of_le _ _ hle]
    · have : ¬offset.toNat ≤ v.size.toNat := fun h => hle (UInt64.le_iff_toNat_le.mpr h)
      simp only [hle, ite_false]
      show (0 : U64).toNat = _
      simp; omega
  generalize hA : (if offset ≤ v.size then v.size - offset else 0) = a at hsub ⊢
  have hcmp := compare_gt ⟨a⟩ len
  have ha : un (⟨a⟩ : Usize) = a.toNat := rfl
  rw [ha] at hcmp
  simp only [hcmp, available, ← hsub]
  by_cases hlt : un len < a.toNat
  · simp only [hlt, decide_true, ite_true]; show un len = _; omega
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]; omega

end Commonware.Proofs.PagedView


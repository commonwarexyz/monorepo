import Commonware.Extracted.commonware_storage.Funs
import Commonware.Core.Tactics

/-!
# Position helpers of the fixed journal

Proofs about `position_to_blob`, `blob_first_position`, `first_in_blob` and
`Inner::items_to_bytes` in `storage/src/journal/contiguous/{mod,fixed}.rs`.

```text
 blob b holds positions  [ b * n , (b + 1) * n )        n = items_per_blob, n > 0
 position p lives in     blob p / n
 first retained in b     max(pruning_boundary, b * n)
```

Every value is read through `RInt.toInt`, so the statements are about mathematical integers.
Each function is shown equal to `pure` of a specification value. Such a function has no
effect, cannot panic and cannot diverge.
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous
open commonware_storage.journal.contiguous.fixed

/-- The journal error type. -/
abbrev JErr := commonware_storage.journal.Error

/-- Largest `u64`. A notation, so that `omega` sees the numeral. -/
notation "U64MAX" => (18446744073709551615 : Int)

/-! ## Integer facts -/

theorem toInt_eq_toNat (x : U64) : RInt.toInt x = (x.toNat : Int) := rfl

theorem toInt_nonneg (x : U64) : 0 ≤ RInt.toInt x := Int.natCast_nonneg _

theorem toInt_le_max (x : U64) : RInt.toInt x ≤ U64MAX := by
  have := x.toNat_lt; rw [toInt_eq_toNat]; omega

/-- A `u64` built from an integer in range has that value. -/
theorem toInt_ofInt_u64 {i : Int} (h0 : 0 ≤ i) (h1 : i ≤ U64MAX) :
    RInt.toInt (RInt.ofInt i : U64) = i :=
  RInt.toInt_ofInt_of_inRange (T := U64) (by rint_norm; omega)

theorem u64_ext {x y : U64} (h : RInt.toInt x = RInt.toInt y) : x = y := RInt.toInt_inj.mp h

theorem beq_zero_false {n : U64} (hn : RInt.toInt n ≠ 0) : (n == (0 : U64)) = false := by
  rw [beq_eq_false_iff_ne]
  rintro rfl
  exact hn rfl

/-- A range check that passes is a plain return. -/
theorem check_eq_pure {i : Int} (h0 : 0 ≤ i) (h1 : i ≤ U64MAX) :
    (RInt.check i : M U64) = pure (RInt.ofInt i) := by
  have : RInt.InRange U64 i := by rint_norm; omega
  simp [RInt.check, this]

theorem mul_fits {a b : U64} (h : RInt.toInt a * RInt.toInt b ≤ U64MAX) :
    a * b = RInt.ofInt (RInt.toInt a * RInt.toInt b) := by
  apply u64_ext
  rw [toInt_ofInt_u64 (Int.mul_nonneg (toInt_nonneg a) (toInt_nonneg b)) h]
  simp only [toInt_eq_toNat] at h ⊢
  rw [UInt64.toNat_mul, Nat.mod_eq_of_lt (by omega)]
  omega

theorem add_fits {a b : U64} (h : RInt.toInt a + RInt.toInt b ≤ U64MAX) :
    a + b = RInt.ofInt (RInt.toInt a + RInt.toInt b) := by
  apply u64_ext
  rw [toInt_ofInt_u64 (Int.add_nonneg (toInt_nonneg a) (toInt_nonneg b)) h]
  simp only [toInt_eq_toNat] at h ⊢
  rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
  omega

theorem lt_iff_toInt (a b : U64) : a < b ↔ RInt.toInt a < RInt.toInt b := by
  rw [UInt64.lt_iff_toNat_lt]; simp only [toInt_eq_toNat]; omega

theorem le_iff_toInt (a b : U64) : a ≤ b ↔ RInt.toInt a ≤ RInt.toInt b := by
  rw [UInt64.le_iff_toNat_le]; simp only [toInt_eq_toNat]; omega

theorem beq_iff_toInt (a b : U64) : (a == b) = true ↔ RInt.toInt a = RInt.toInt b := by
  rw [beq_iff_eq]; exact RInt.toInt_inj.symm

/-- The Lean order on `u64` is the order of the values. -/
theorem compare_u64 (a b : U64) :
    compare a b =
      if RInt.toInt a < RInt.toInt b then .lt
      else if RInt.toInt a = RInt.toInt b then .eq else .gt := by
  show compareOfLessAndEq a b = _
  unfold compareOfLessAndEq
  simp only [lt_iff_toInt, ← RInt.toInt_inj (x := a) (y := b)]

/-! ## Models of the `core` calls the helpers make -/

/-- `checked_mul` in terms of the mathematical product. -/
theorem checked_mul_eq (a b : U64) :
    core.num.U64.checked_mul a b =
      pure (if RInt.toInt a * RInt.toInt b ≤ U64MAX
        then some (RInt.ofInt (RInt.toInt a * RInt.toInt b)) else none) := by
  unfold core.num.U64.checked_mul
  by_cases h : RInt.toInt a * RInt.toInt b ≤ U64MAX
  · have h' : a.toNat * b.toNat < 2 ^ 64 := by simp only [toInt_eq_toNat] at h; omega
    rw [ite_eq_left_of_eq_true _ _ (eq_true h), ite_eq_left_of_eq_true _ _ (eq_true h'), mul_fits h]
  · have h' : ¬ a.toNat * b.toNat < 2 ^ 64 := by simp only [toInt_eq_toNat] at h; omega
    rw [ite_eq_right_of_eq_false _ _ (eq_false h), ite_eq_right_of_eq_false _ _ (eq_false h')]

/-- `checked_add` in terms of the mathematical sum. -/
theorem checked_add_eq (a b : U64) :
    core.num.U64.checked_add a b =
      pure (if RInt.toInt a + RInt.toInt b ≤ U64MAX
        then some (RInt.ofInt (RInt.toInt a + RInt.toInt b)) else none) := by
  unfold core.num.U64.checked_add
  by_cases h : RInt.toInt a + RInt.toInt b ≤ U64MAX
  · have h' : a.toNat + b.toNat < 2 ^ 64 := by simp only [toInt_eq_toNat] at h; omega
    rw [ite_eq_left_of_eq_true _ _ (eq_true h), ite_eq_left_of_eq_true _ _ (eq_true h'), add_fits h]
  · have h' : ¬ a.toNat + b.toNat < 2 ^ 64 := by simp only [toInt_eq_toNat] at h; omega
    rw [ite_eq_right_of_eq_false _ _ (eq_false h), ite_eq_right_of_eq_false _ _ (eq_false h')]

/-- The larger of two `u64`. -/
def umax (a b : U64) : U64 := if RInt.toInt b < RInt.toInt a then a else b

/-- The smaller of two `u64`. -/
def umin (a b : U64) : U64 := if RInt.toInt b < RInt.toInt a then b else a

theorem toInt_umax (a b : U64) : RInt.toInt (umax a b) = max (RInt.toInt a) (RInt.toInt b) := by
  unfold umax; split <;> omega

theorem toInt_umin (a b : U64) : RInt.toInt (umin a b) = min (RInt.toInt a) (RInt.toInt b) := by
  unfold umin; split <;> omega

theorem ord_max_eq (a b : U64) : core.cmp.Ord.max (Self := U64) a b = pure (umax a b) := by
  show pure (if compare a b == .gt then a else b) = _
  rw [compare_u64]; unfold umax
  by_cases h1 : RInt.toInt a < RInt.toInt b
  · simp [h1, show ¬ RInt.toInt b < RInt.toInt a by omega]
  · by_cases h2 : RInt.toInt a = RInt.toInt b
    · simp [h2]
    · simp [h1, h2, show RInt.toInt b < RInt.toInt a by omega]

theorem ord_min_eq (a b : U64) : core.cmp.Ord.min (Self := U64) a b = pure (umin a b) := by
  show pure (if compare a b == .gt then b else a) = _
  rw [compare_u64]; unfold umin
  by_cases h1 : RInt.toInt a < RInt.toInt b
  · simp [h1, show ¬ RInt.toInt b < RInt.toInt a by omega]
  · by_cases h2 : RInt.toInt a = RInt.toInt b
    · simp [h2]
    · simp [h1, h2, show RInt.toInt b < RInt.toInt a by omega]

/-! ## `position_to_blob` -/

/-- The blob that holds position `p`: `p / n`, rounded down. -/
def blobOf (p n : U64) : U64 := RInt.ofInt (RInt.toInt p / RInt.toInt n)

theorem toInt_blobOf (p n : U64) :
    RInt.toInt (blobOf p n) = RInt.toInt p / RInt.toInt n := by
  have hp := toInt_nonneg p
  have hn := toInt_nonneg n
  exact toInt_ofInt_u64 (Int.ediv_nonneg hp hn)
    (Int.le_trans (Int.ediv_le_self _ hp) (toInt_le_max p))

/-- `position_to_blob` returns `position / items_per_blob` rounded down. It has no effect and
does not panic when `items_per_blob` is not zero. -/
theorem position_to_blob_eq (p n : U64) (hn : RInt.toInt n ≠ 0) :
    position_to_blob p n = pure (blobOf p n) := by
  have hp := toInt_nonneg p
  have hn0 := toInt_nonneg n
  unfold position_to_blob blobOf
  simp only [beq_zero_false hn, Bool.not_false, massert, ite_true, pure_bind,
    U64.div, RInt.div, hn, ite_false, Int.tdiv_eq_ediv_of_nonneg hp]
  exact check_eq_pure (Int.ediv_nonneg hp hn0)
    (Int.le_trans (Int.ediv_le_self _ hp) (toInt_le_max p))

/-- `position_to_blob` panics when `items_per_blob` is zero. The Rust callers pass the value
of a `NonZeroU64`. -/
theorem position_to_blob_zero (p : U64) (Q : Post U64) (w : World) :
    wp (position_to_blob p 0) Q w = Q.panic := by
  unfold position_to_blob
  simp [wp_massert]

/-! ## `blob_first_position` -/

/-- The first position of blob `b`: `b * n`, or `OffsetOverflow` when it exceeds `u64`. -/
def firstPos (b n : U64) : core.result.Result U64 JErr :=
  if RInt.toInt b * RInt.toInt n ≤ U64MAX then .Ok (RInt.ofInt (RInt.toInt b * RInt.toInt n))
  else .Err .OffsetOverflow

/-- `blob_first_position` returns `blob * items_per_blob` when the product fits in `u64` and
`Error::OffsetOverflow` otherwise. It has no effect and never panics. -/
theorem blob_first_position_eq (b n : U64) : blob_first_position b n = pure (firstPos b n) := by
  unfold blob_first_position firstPos
  simp only [checked_mul_eq, pure_bind]
  split <;> rfl

theorem firstPos_ok {b n : U64} (h : RInt.toInt b * RInt.toInt n ≤ U64MAX) :
    ∃ s, firstPos b n = .Ok s ∧ RInt.toInt s = RInt.toInt b * RInt.toInt n := by
  refine ⟨RInt.ofInt (RInt.toInt b * RInt.toInt n), by simp [firstPos, h], ?_⟩
  exact toInt_ofInt_u64 (Int.mul_nonneg (toInt_nonneg b) (toInt_nonneg n)) h

theorem firstPos_err {b n : U64} (h : U64MAX < RInt.toInt b * RInt.toInt n) :
    firstPos b n = .Err .OffsetOverflow := by
  simp [firstPos, show ¬ RInt.toInt b * RInt.toInt n ≤ U64MAX by omega]

/-- The result of `firstPos` read back: `Ok s` exactly when the product fits, and then `s` is
the product. The only error is `OffsetOverflow`. -/
theorem firstPos_cases (b n : U64) :
    (∃ s, firstPos b n = .Ok s ∧ RInt.toInt s = RInt.toInt b * RInt.toInt n ∧
        RInt.toInt b * RInt.toInt n ≤ U64MAX) ∨
      (firstPos b n = .Err .OffsetOverflow ∧ U64MAX < RInt.toInt b * RInt.toInt n) := by
  by_cases h : RInt.toInt b * RInt.toInt n ≤ U64MAX
  · obtain ⟨s, h1, h2⟩ := firstPos_ok h
    exact .inl ⟨s, h1, h2, h⟩
  · exact .inr ⟨firstPos_err (by omega), by omega⟩

/-! ## The `?` operator on `Result` -/

theorem branch_ok {T E : Type} (v : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok v) =
      pure (.Continue v) := rfl

theorem branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

theorem from_residual_err {T E : Type} (e : E) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T E)
      (R := core.result.Result Empty E) (.Err e) = pure (.Err e) := by
  show (do pure (core.result.Result.Err (← pure e))) = _
  simp only [pure_bind]

/-! ## `first_in_blob` -/

/-- The first retained position of blob `b`: the larger of the pruning boundary and the first
position of the blob. -/
def firstIn (pb b n : U64) : core.result.Result U64 JErr :=
  match firstPos b n with
  | .Ok s => .Ok (umax pb s)
  | .Err e => .Err e

/-- `first_in_blob` returns `max(pruning_boundary, blob * items_per_blob)` when the product
fits in `u64` and `Error::OffsetOverflow` otherwise. It has no effect and never panics. -/
theorem first_in_blob_eq (pb b n : U64) : first_in_blob pb b n = pure (firstIn pb b n) := by
  unfold first_in_blob firstIn
  simp only [blob_first_position_eq, pure_bind]
  cases firstPos b n <;>
    simp only [branch_ok, branch_err, from_residual_err, ord_max_eq, pure_bind]

/-- `firstIn` read back through the integers. -/
theorem firstIn_cases (pb b n : U64) :
    (∃ r, firstIn pb b n = .Ok r ∧
        RInt.toInt r = max (RInt.toInt pb) (RInt.toInt b * RInt.toInt n) ∧
        RInt.toInt b * RInt.toInt n ≤ U64MAX) ∨
      (firstIn pb b n = .Err .OffsetOverflow ∧ U64MAX < RInt.toInt b * RInt.toInt n) := by
  unfold firstIn
  rcases firstPos_cases b n with ⟨s, h1, h2, h3⟩ | ⟨h1, h2⟩
  · exact .inl ⟨umax pb s, by rw [h1], by rw [toInt_umax, h2], h3⟩
  · exact .inr ⟨by rw [h1], h2⟩

/-! ## `CHUNK_SIZE` and `items_to_bytes` -/

section chunk

variable {E A : Type} [commonware_codec.codec.FixedSize A]

/-- The encoded size of one item as a `u64`. -/
def chunk (A : Type) [commonware_codec.codec.FixedSize A] : U64 :=
  Usize.toU64 (commonware_codec.codec.FixedSize.SIZE (Self := A))

theorem toInt_chunk :
    RInt.toInt (chunk A) = RInt.toInt (commonware_codec.codec.FixedSize.SIZE (Self := A)) := by
  unfold chunk
  exact RInt.toInt_cast_of_inRange _ (RInt.inRange_toInt (T := U64) _)

theorem chunk_ne_zero (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) :
    RInt.toInt (chunk A) ≠ 0 := by
  rw [toInt_chunk]
  intro h
  exact hA (RInt.toInt_inj.mp h)

/-- `CHUNK_SIZE_U64` is the item size when that size is not zero. -/
theorem chunk_size_u64_eq (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) :
    Inner.CHUNK_SIZE_U64 (E := E) (A := A) = pure (chunk A) := by
  unfold Inner.CHUNK_SIZE_U64 Inner.CHUNK_SIZE chunk
  simp [core.num.nonzero.NonZero.new, core.num.nonzero.NonZero.get, hA]

/-- `CHUNK_SIZE_U64` panics for a zero sized item. In Rust this is a compile time error of the
constant, so no program with such an item type runs. -/
theorem chunk_size_u64_zero (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) = 0)
    (Q : Post U64) (w : World) :
    wp (Inner.CHUNK_SIZE_U64 (E := E) (A := A)) Q w = Q.panic := by
  unfold Inner.CHUNK_SIZE_U64 Inner.CHUNK_SIZE
  simp [core.num.nonzero.NonZero.new, hA]

/-- `items_to_bytes` returns `items * CHUNK_SIZE` when the product fits in `u64` and
`Error::OffsetOverflow` otherwise. It has no effect and does not panic. -/
theorem items_to_bytes_eq (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (items : U64) :
    Inner.items_to_bytes (E := E) (A := A) items = pure (firstPos items (chunk A)) := by
  unfold Inner.items_to_bytes firstPos
  simp only [chunk_size_u64_eq hA, checked_mul_eq, pure_bind]
  split <;> rfl

end chunk

/-! ## The helpers agree with each other -/

/-- A position lies in the blob that `position_to_blob` names:
`blob * n <= p < (blob + 1) * n`. -/
theorem blobOf_bounds (p n : U64) (hn : RInt.toInt n ≠ 0) :
    RInt.toInt (blobOf p n) * RInt.toInt n ≤ RInt.toInt p ∧
      RInt.toInt p < (RInt.toInt (blobOf p n) + 1) * RInt.toInt n := by
  have hpos : 0 < RInt.toInt n := by have := toInt_nonneg n; omega
  rw [toInt_blobOf]
  exact ⟨Int.ediv_mul_le _ hn, Int.lt_ediv_add_one_mul_self _ hpos⟩

/-- The first position of the blob of `p` exists (no overflow) and is at most `p`. -/
theorem firstPos_blobOf (p n : U64) (hn : RInt.toInt n ≠ 0) :
    ∃ s, firstPos (blobOf p n) n = .Ok s ∧
      RInt.toInt s = RInt.toInt (blobOf p n) * RInt.toInt n ∧ RInt.toInt s ≤ RInt.toInt p := by
  have hb := (blobOf_bounds p n hn).1
  have hp := toInt_le_max p
  obtain ⟨s, h1, h2⟩ := firstPos_ok (b := blobOf p n) (n := n) (by omega)
  exact ⟨s, h1, h2, by omega⟩

/-- The first retained position of the blob of `p` exists. It is at most `p` when the pruning
boundary is at most `p`. -/
theorem firstIn_blobOf (pb p n : U64) (hn : RInt.toInt n ≠ 0) :
    ∃ r, firstIn pb (blobOf p n) n = .Ok r ∧
      RInt.toInt r = max (RInt.toInt pb) (RInt.toInt (blobOf p n) * RInt.toInt n) ∧
      (RInt.toInt pb ≤ RInt.toInt p → RInt.toInt r ≤ RInt.toInt p) := by
  obtain ⟨s, h1, h2, h3⟩ := firstPos_blobOf p n hn
  refine ⟨umax pb s, by simp [firstIn, h1], by rw [toInt_umax, h2], fun h => ?_⟩
  rw [toInt_umax]; omega

/-- The first position of blob `b` is in blob `b`. -/
theorem blobOf_firstPos {b n s : U64} (hn : RInt.toInt n ≠ 0) (h : firstPos b n = .Ok s) :
    blobOf s n = b := by
  rcases firstPos_cases b n with ⟨s', h1, h2, _⟩ | ⟨h1, _⟩
  · rw [h] at h1
    cases h1
    apply u64_ext
    rw [toInt_blobOf, h2, Int.mul_ediv_cancel _ hn]
  · rw [h] at h1; cases h1

/-- A later position is in the same or a later blob. -/
theorem blobOf_mono (p q n : U64) (h : RInt.toInt p ≤ RInt.toInt q) :
    RInt.toInt (blobOf p n) ≤ RInt.toInt (blobOf q n) := by
  rw [toInt_blobOf, toInt_blobOf]
  by_cases hn : RInt.toInt n = 0
  · simp [hn]
  · have := toInt_nonneg n
    exact Int.ediv_le_ediv (by omega) h

end Commonware.Proofs.FixedRecovery

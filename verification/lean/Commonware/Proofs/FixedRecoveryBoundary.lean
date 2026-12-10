import Commonware.Proofs.FixedRecoveryHelpers
import Commonware.Std.FormatterLaws

/-!
# `Inner::recover_pruning_boundary`

The pruning boundary is recovered from two inputs: the checkpoint hint and the index of the
oldest blob on disk.

```text
 hint                      oldest blob     result
 none or blob aligned      none            Ok 0
 none or blob aligned      some o          Ok (o * n)
 mid blob, in blob hb      none            Corruption
 mid blob, in blob hb      some o, hb = o  Ok hint
 mid blob, in blob hb      some o, hb < o  Ok (o * n)      stale hint
 mid blob, in blob hb      some o, hb > o  Corruption
 any                       some o, o * n does not fit u64   OffsetOverflow
```
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous
open commonware_storage.journal.contiguous.fixed

/-- `is_multiple_of` for a nonzero divisor, in terms of the integer remainder. -/
theorem is_multiple_of_eq (h n : U64) (hn : RInt.toInt n ≠ 0) :
    core.num.U64.is_multiple_of h n = pure (decide (RInt.toInt h % RInt.toInt n = 0)) := by
  unfold core.num.U64.is_multiple_of
  rw [beq_zero_false hn]
  congr 1
  simp only [Bool.false_eq_true, ite_false]
  rw [Bool.eq_iff_iff, beq_iff_toInt, decide_eq_true_iff]
  simp only [toInt_eq_toNat, UInt64.toNat_mod, UInt64.toNat_ofNat]
  omega

/--
What `recover_pruning_boundary` returns for a hint, an oldest blob and `n` items per blob.
The text of a `Corruption` error is not specified.
-/
def BoundarySpec (hint oldest : Option U64) (n : U64) (r : core.result.Result U64 JErr) : Prop :=
  match oldest with
  | none =>
    match hint with
    | none => r = .Ok 0
    | some h =>
      if RInt.toInt h % RInt.toInt n = 0 then r = .Ok 0
      else ∃ msg, r = .Err (.Corruption msg)
  | some o =>
    if U64MAX < RInt.toInt o * RInt.toInt n then r = .Err .OffsetOverflow
    else ∃ bb, RInt.toInt bb = RInt.toInt o * RInt.toInt n ∧
      match hint with
      | none => r = .Ok bb
      | some h =>
        if RInt.toInt h % RInt.toInt n = 0 then r = .Ok bb
        else if RInt.toInt h / RInt.toInt n = RInt.toInt o then r = .Ok h
        else if RInt.toInt h / RInt.toInt n < RInt.toInt o then r = .Ok bb
        else ∃ msg, r = .Err (.Corruption msg)

/-- Rewrites that turn the straight-line parts of the extracted code into `pure`. The
`format!` rewrites hold for a template that decodes, which `decide` shows. -/
theorem fmt_simps :
    (∀ x : U64, core.fmt.rt.Argument.new_display x
      = pure (Commonware.Std.Fmt.ofText (Commonware.Std.Fmt.Display.text x))) ∧
    (∀ {N K : Usize} (t : Array U8) (a : Array core.fmt.rt.Argument),
      core.fmt.Arguments.new (N := N) (M := K) t a = pure ⟨t, a⟩) ∧
    ((∀ (t : Array U8) (a : String), (Commonware.Std.Fmt.steps t.toList 1).isSome = true →
      alloc.fmt.format ⟨t, #[Commonware.Std.Fmt.ofText a]⟩
        = pure (Commonware.Std.Fmt.render t.toList [a])) ∧
     (∀ (t : Array U8) (a b : String), (Commonware.Std.Fmt.steps t.toList 2).isSome = true →
      alloc.fmt.format ⟨t, #[Commonware.Std.Fmt.ofText a, Commonware.Std.Fmt.ofText b]⟩
        = pure (Commonware.Std.Fmt.render t.toList [a, b])) ∧
     (∀ (t : Array U8) (a b c : String), (Commonware.Std.Fmt.steps t.toList 3).isSome = true →
      alloc.fmt.format
          ⟨t, #[Commonware.Std.Fmt.ofText a, Commonware.Std.Fmt.ofText b,
            Commonware.Std.Fmt.ofText c]⟩
        = pure (Commonware.Std.Fmt.render t.toList [a, b, c]))) ∧
    (∀ s : alloc.string.String, core.hint.must_use s = pure s) :=
  ⟨Commonware.Std.Fmt.new_display_u64, fun _ _ => rfl,
    ⟨Commonware.Std.Fmt.format_text1_of, Commonware.Std.Fmt.format_text2_of,
      Commonware.Std.Fmt.format_text3_of⟩, fun _ => rfl⟩

/-- `recover_pruning_boundary` has no effect, does not panic for a nonzero `items_per_blob`,
and returns the value that `BoundarySpec` describes. -/
theorem recover_pruning_boundary_spec {E A : Type} (hint oldest : Option U64) (n : U64)
    (hn : RInt.toInt n ≠ 0) :
    ∃ r, Inner.recover_pruning_boundary (E := E) (A := A) hint oldest n = pure r ∧
      BoundarySpec hint oldest n r := by
  unfold Inner.recover_pruning_boundary BoundarySpec
  cases oldest with
  | none =>
    cases hint with
    | none => exact ⟨_, rfl, rfl⟩
    | some h =>
      simp (disch := decide) only [is_multiple_of_eq h n hn, position_to_blob_eq h n hn,
        pure_bind, fmt_simps.1, fmt_simps.2.1, fmt_simps.2.2.1, fmt_simps.2.2.2]
      by_cases hm : RInt.toInt h % RInt.toInt n = 0
      · simp only [hm, decide_true, ite_true]; exact ⟨_, rfl, rfl⟩
      · simp only [hm, decide_false, ite_false, Bool.false_eq_true]; exact ⟨_, rfl, _, rfl⟩
  | some o =>
    simp only [blob_first_position_eq, pure_bind]
    rcases firstPos_cases o n with ⟨bb, h1, h2, h3⟩ | ⟨h1, h2⟩
    · simp only [h1, branch_ok, pure_bind, show ¬ U64MAX < RInt.toInt o * RInt.toInt n by omega,
        ite_false]
      cases hint with
      | none => exact ⟨_, rfl, bb, h2, rfl⟩
      | some h =>
        simp (disch := decide) only [is_multiple_of_eq h n hn, position_to_blob_eq h n hn,
          pure_bind,
          fmt_simps.1, fmt_simps.2.1, fmt_simps.2.2.1, fmt_simps.2.2.2]
        have e1 : (blobOf h n == o) = true ↔ RInt.toInt h / RInt.toInt n = RInt.toInt o := by
          rw [beq_iff_toInt, toInt_blobOf]
        have e2 : (blobOf h n).lt o = true ↔ RInt.toInt h / RInt.toInt n < RInt.toInt o := by
          rw [RInt.lt_iff, toInt_blobOf]
        simp only [e1, e2, decide_eq_true_eq]
        by_cases c0 : RInt.toInt h % RInt.toInt n = 0
        · simp only [c0, ite_true]; exact ⟨_, rfl, bb, h2, rfl⟩
        · by_cases c1 : RInt.toInt h / RInt.toInt n = RInt.toInt o
          · simp only [c0, c1, ite_true, ite_false]; exact ⟨_, rfl, bb, h2, rfl⟩
          · by_cases c2 : RInt.toInt h / RInt.toInt n < RInt.toInt o
            · simp only [c0, c1, c2, ite_true, ite_false]; exact ⟨_, rfl, bb, h2, rfl⟩
            · simp only [c0, c1, c2, ite_false]; exact ⟨_, rfl, bb, h2, _, rfl⟩
    · simp only [h1, branch_err, pure_bind, from_residual_err, h2, ite_true]
      exact ⟨_, rfl, rfl⟩

/-! ## Consequences of `BoundarySpec` -/

/-- With no blob on disk a recovered boundary is zero. -/
theorem boundary_no_blobs {hint : Option U64} {n r : U64}
    (h : BoundarySpec hint none n (.Ok r)) : r = 0 := by
  unfold BoundarySpec at h
  cases hint with
  | none => simpa using h
  | some x =>
    simp only at h
    split at h
    · simpa using h
    · obtain ⟨_, h⟩ := h; cases h

/-- A recovered boundary lies in the oldest blob: `o * n <= r < (o + 1) * n`. -/
theorem boundary_in_oldest_blob {hint : Option U64} {o n r : U64} (hn : RInt.toInt n ≠ 0)
    (h : BoundarySpec hint (some o) n (.Ok r)) :
    RInt.toInt o * RInt.toInt n ≤ RInt.toInt r ∧
      RInt.toInt r < (RInt.toInt o + 1) * RInt.toInt n := by
  have hpos : 0 < RInt.toInt n := by have := toInt_nonneg n; omega
  have hbb : ∀ bb : U64, RInt.toInt bb = RInt.toInt o * RInt.toInt n →
      RInt.toInt o * RInt.toInt n ≤ RInt.toInt bb ∧
        RInt.toInt bb < (RInt.toInt o + 1) * RInt.toInt n := by
    intro bb e
    rw [e, Int.add_mul, Int.one_mul]; omega
  unfold BoundarySpec at h
  simp only at h
  split at h
  · cases h
  · obtain ⟨bb, e, h⟩ := h
    cases hint with
    | none => simp only [core.result.Result.Ok.injEq] at h; subst h; exact hbb _ e
    | some x =>
      simp only at h
      split at h
      · simp only [core.result.Result.Ok.injEq] at h; subst h; exact hbb _ e
      · split at h
        · rename_i hx
          simp only [core.result.Result.Ok.injEq] at h; subst h
          rw [← hx]
          exact ⟨Int.ediv_mul_le _ hn, Int.lt_ediv_add_one_mul_self _ hpos⟩
        · split at h
          · simp only [core.result.Result.Ok.injEq] at h; subst h; exact hbb _ e
          · obtain ⟨_, h⟩ := h; cases h

/-- The inputs that `recover_pruning_boundary` rejects as corrupt: a mid blob hint with no
blob on disk, or one that names a blob after the oldest blob. -/
def CorruptHint (hint oldest : Option U64) (n : U64) : Prop :=
  match hint with
  | none => False
  | some x =>
    RInt.toInt x % RInt.toInt n ≠ 0 ∧
      match oldest with
      | none => True
      | some o =>
        RInt.toInt o * RInt.toInt n ≤ U64MAX ∧ RInt.toInt o < RInt.toInt x / RInt.toInt n

/-- `recover_pruning_boundary` returns `Corruption` exactly on the inputs `CorruptHint`. -/
theorem boundary_corruption_iff {hint oldest : Option U64} {n : U64}
    {r : core.result.Result U64 JErr} (h : BoundarySpec hint oldest n r) :
    (∃ msg, r = .Err (.Corruption msg)) ↔ CorruptHint hint oldest n := by
  unfold BoundarySpec at h
  unfold CorruptHint
  cases oldest with
  | none =>
    cases hint with
    | none => simp only at h; subst h; simp
    | some x =>
      simp only at h
      split at h
      · subst h; simp [*]
      · simp [*]
  | some o =>
    simp only at h
    split at h
    · subst h
      cases hint <;> simp
      omega
    · obtain ⟨bb, e, h⟩ := h
      cases hint with
      | none => simp only at h; subst h; simp
      | some x =>
        simp only at h
        split at h
        · subst h; simp [*]
        · split at h
          · subst h; simp [*]
          · split at h
            · subst h; simp; omega
            · simp only [h, true_iff]; exact ⟨by assumption, by omega, by omega⟩

/-- `recover_pruning_boundary` returns `OffsetOverflow` exactly when the first position of
the oldest blob does not fit in `u64`. -/
theorem boundary_overflow_iff {hint oldest : Option U64} {n : U64}
    {r : core.result.Result U64 JErr} (h : BoundarySpec hint oldest n r) :
    r = .Err .OffsetOverflow ↔
      ∃ o, oldest = some o ∧ U64MAX < RInt.toInt o * RInt.toInt n := by
  unfold BoundarySpec at h
  cases oldest with
  | none =>
    cases hint with
    | none => simp only at h; subst h; simp
    | some x =>
      simp only at h
      split at h
      · subst h; simp
      · obtain ⟨_, rfl⟩ := h; simp
  | some o =>
    simp only at h
    split at h
    · subst h; simp [*]
    · obtain ⟨bb, e, h⟩ := h
      have hno : ¬ U64MAX < RInt.toInt o * RInt.toInt n := by assumption
      cases hint with
      | none => simp only at h; subst h; simp [hno]
      | some x =>
        simp only at h
        repeat' split at h
        all_goals first
          | (subst h; simp [hno])
          | (obtain ⟨_, rfl⟩ := h; simp [hno])

end Commonware.Proofs.FixedRecovery

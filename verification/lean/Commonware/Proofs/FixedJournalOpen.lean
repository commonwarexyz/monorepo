import Commonware.Proofs.FixedJournalRecoverSize

/-!
# Claim 3: the bounds `Recovery::open` selects

`Recovery::open` (fixed.rs:432-594) ends with one call and one construction (570-593):

```text
 RecoveredBounds { size, recovery_watermark } =
   recover_bounds(&pending, items_per_blob, pruning_boundary,
                  checkpoint.watermark().map(|w| w.min(ceiling)))?
 bounds = pruning_boundary..size.min(ceiling)      watermark = recovery_watermark.min(ceiling)
```

It reaches this point only when `ceiling >= pruning_boundary` (fixed.rs:470-472). This file
proves what that selection gives, on the extracted `recover_bounds` with exactly these
arguments, for every map whose stored writers meet the size law (`SizedIn`).

The walk of the extracted `Recovery::open` up to this call is `R3Open.open_walk`.
It uses the theorems of this file for its last step.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery RecoveredBounds)

variable {E A : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [commonware_codec.codec.FixedSize A]

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/--
The selection of `Recovery::open` is sound. `recover_bounds` with the arguments of
`Recovery::open` returns without a panic and without an effect. When it returns Ok and the
cap is at or above the pruning boundary, the selected bounds satisfy
`pruning_boundary <= end <= ceiling` and `watermark <= end`. A persisted watermark `x` is
selected as `min(x, ceiling)`, and that value is at most the recovered size: an Ok result
never acknowledges more than the blobs hold. It assumes a nonzero item size, a nonzero
`items_per_blob` and the size law for the writers stored in the map.
-/
theorem open_selection_sound (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64} (pending : FixedRecovery.Pending E) (hsz : SizedIn pending sz)
    (n pb ceiling : U64) (hn : RInt.toInt n ≠ 0) (hcap : RInt.toInt pb ≤ RInt.toInt ceiling)
    (wm : Option U64) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb (wm.map fun x => umin x ceiling))
      { ok := fun r w' => w' = w ∧ ∀ b, r = .Ok b →
          RInt.toInt pb ≤ RInt.toInt (umin b.size ceiling) ∧
          RInt.toInt (umin b.size ceiling) ≤ RInt.toInt ceiling ∧
          RInt.toInt (umin b.recovery_watermark ceiling) ≤ RInt.toInt (umin b.size ceiling) ∧
          ∀ x, wm = some x → umin b.recovery_watermark ceiling = umin x ceiling ∧
            RInt.toInt (umin x ceiling) ≤ RInt.toInt b.size } w := by
  refine wp_mono (recover_bounds_sound_on hA pending hsz n pb hn _ w) ?_ id (fun _ => id) id
  rintro r w' ⟨rfl, hr⟩
  refine ⟨rfl, fun b hb => ?_⟩
  obtain ⟨hle, hhint, gap, hwalk⟩ := hr b hb
  have hge := walk_size_ge_boundary (lenOf_nonneg pending sz) hwalk
  simp only [toInt_umin]
  refine ⟨by omega, by omega, by omega, fun x hx => ?_⟩
  have hb' := hhint (umin x ceiling) (by rw [hx]; rfl)
  rw [hb'] at hle ⊢
  refine ⟨u64_ext ?_, by rw [toInt_umin] at hle; exact hle⟩
  simp only [toInt_umin]
  omega

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/--
A watermark the blobs no longer back is reported as corruption. `recover_bounds` with the
arguments of `Recovery::open` and a persisted watermark `x`: its result is the one
`BoundsOf` gives for some result of the walk, and when that walk recovers a size below
`min(x, ceiling)` the result is `Err(Corruption)`. Same assumptions as
`open_selection_sound`.
-/
theorem open_selection_corruption
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (pending : FixedRecovery.Pending E) (hsz : SizedIn pending sz) (n pb ceiling x : U64)
    (hn : RInt.toInt n ≠ 0) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb (some (umin x ceiling)))
      { ok := fun r w' => w' = w ∧ ∃ rw,
          WalkSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending) rw ∧
          ∀ size gap, rw = .Ok (size, gap) → RInt.toInt size < RInt.toInt (umin x ceiling) →
            ∃ msg, r = .Err (.Corruption msg) } w := by
  refine wp_mono (recover_bounds_spec_on hA pending hsz n pb hn _ w) ?_ id (fun _ => id) id
  rintro r w' ⟨rfl, rw, hwalk, hb⟩
  refine ⟨rfl, rw, hwalk, fun size gap he hlt => ?_⟩
  subst he
  exact bounds_corruption_of_watermark_above hb hlt

end Commonware.Proofs.FixedJournal

import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.Checkpoint

/-!
# The journal recovery checkpoint: the staging part of every method

Each method of `Checkpoint` first changes staged entries and has no effect on the world.
This file names the checkpoint that staging leaves (`lowerS`, `persistS`, `clearS`,
`finishS`), shows that the extracted code computes it, and shows that it stages the entries
defined in `Checkpoint.lean`.

```text
 lower_watermark cp limit   =  return (lowerS cp limit)
 persist cp ipb b wm        =  sync (persistS cp ipb b wm)
 stage_clear cp target      =  sync (clearS cp target)      clearS = lowerS, then put key 2
 finish_clear cp ipb t      =  sync (finishS cp ipb t)      finishS = remove key 2, then persistS
```

So `persist`, `stage_clear` and `finish_clear` always end in `Checkpoint::sync`, also
when they staged nothing themselves. The equations hold for a well formed store handle
(`Valid`), which every live handle is.
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint
open commonware_storage.metadata.storage (Metadata)

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit))

omit C in
theorem Staged.trans {C : Contract (realOps E U64 VecU64 Unit)} {cp cp₁ cp₂ : Checkpoint E}
    {e₁ e₂ : CpEntries} (h₁ : Staged C cp cp₁ e₁) (h₂ : Staged C cp₁ cp₂ e₂) :
    Staged C cp cp₂ e₂ := by
  refine ⟨fun hv => ?_, fun w hw => h₂.2.1 w (h₁.2.1 w hw), fun hv => h₂.2.2 (h₁.2.2 hv)⟩
  rw [h₂.1 (h₁.2.2 hv), h₁.1 hv]

omit C in
/-- Two staging steps, where the second stages a function of what the first staged. -/
theorem Staged.seq {C : Contract (realOps E U64 VecU64 Unit)} {cp cp₁ cp₂ : Checkpoint E}
    {e₁ : CpEntries} {f : CpEntries → CpEntries} (h₁ : Staged C cp cp₁ e₁)
    (h₂ : Staged C cp₁ cp₂ (f (C.abs cp₁.metadata).staged)) : Staged C cp cp₂ (f e₁) := by
  refine ⟨fun hv => ?_, fun w hw => h₂.2.1 w (h₁.2.1 w hw), fun hv => h₂.2.2 (h₁.2.2 hv)⟩
  rw [h₂.1 (h₁.2.2 hv), h₁.1 hv]

/-! ## The checkpoint after staging -/

/-- The checkpoint after `lower_watermark`: one `put` when the watermark is above the limit. -/
def lowerS (cp : Checkpoint E) (limit : U64) : Checkpoint E :=
  match wmOf (C.abs cp.metadata).staged with
  | some cur => if U64.gt cur limit then ⟨C.putS cp.metadata 3 ⟨limit⟩⟩ else cp
  | none => cp

/-- The boundary step of `persist`. It writes only when the entry changes. -/
def hintS (cp : Checkpoint E) (ipb b : U64) : Checkpoint E :=
  if isMultiple b ipb then
    if (hintOf (C.abs cp.metadata).staged).isSome then ⟨C.removeS cp.metadata 1⟩ else cp
  else if decide (hintOf (C.abs cp.metadata).staged ≠ some b) then ⟨C.putS cp.metadata 1 ⟨b⟩⟩
  else cp

/-- The watermark step of `persist`. It writes only when the entry changes. -/
def wmS (cp : Checkpoint E) (wm : U64) : Checkpoint E :=
  if decide (wmOf (C.abs cp.metadata).staged ≠ some wm) then ⟨C.putS cp.metadata 3 ⟨wm⟩⟩ else cp

/-- The checkpoint `persist` syncs: the boundary step, then the watermark step. -/
def persistS (cp : Checkpoint E) (ipb b wm : U64) : Checkpoint E := wmS C (hintS C cp ipb b) wm

/-- The checkpoint `stage_clear` syncs: the watermark is lowered first, then the target is
recorded. -/
def clearS (cp : Checkpoint E) (target : U64) : Checkpoint E :=
  ⟨C.putS (lowerS C cp target).metadata 2 ⟨target⟩⟩

/-- The checkpoint `finish_clear` syncs: the intent is removed, then `persist` stages. -/
def finishS (cp : Checkpoint E) (ipb target : U64) : Checkpoint E :=
  persistS C ⟨C.removeS cp.metadata 2⟩ ipb target target

/-! ## Staging computes the entry functions -/

theorem staged_lowerS (cp : Checkpoint E) (limit : U64) :
    Staged C cp (lowerS C cp limit) (lowered (C.abs cp.metadata).staged limit) := by
  unfold lowerS lowered
  cases wmOf (C.abs cp.metadata).staged with
  | none => exact Staged.refl C cp
  | some cur =>
    by_cases hgt : U64.gt cur limit = true
    · simp only [hgt, ite_true]
      exact (Staged.refl C cp).put 3 ⟨limit⟩
    · simp only [hgt]
      exact Staged.refl C cp

theorem staged_hintS (cp : Checkpoint E) (ipb b : U64) :
    Staged C cp (hintS C cp ipb b) (setKey (C.abs cp.metadata).staged 1 (hintFor ipb b)) := by
  unfold hintS hintFor
  by_cases hm : isMultiple b ipb = true
  · simp only [hm, ite_true]
    cases hh : hintOf (C.abs cp.metadata).staged with
    | none =>
      simp only [Option.isSome_none, Bool.false_eq_true, ite_false]
      exact (Staged.refl C cp).congr (setKey_of_u64Of (k := 1) (v := none) hh).symm
    | some x =>
      simp only [Option.isSome_some, ite_true]
      exact (Staged.refl C cp).remove 1
  · simp only [hm, Bool.false_eq_true, ite_false]
    by_cases hne : hintOf (C.abs cp.metadata).staged = some b
    · simp only [hne, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false]
      exact (Staged.refl C cp).congr (setKey_of_u64Of (k := 1) (v := some ⟨b⟩) hne).symm
    · simp only [ne_eq, hne, not_false_eq_true, decide_true, ite_true]
      exact (Staged.refl C cp).put 1 ⟨b⟩

theorem staged_wmS (cp : Checkpoint E) (wm : U64) :
    Staged C cp (wmS C cp wm) (setKey (C.abs cp.metadata).staged 3 (some ⟨wm⟩)) := by
  unfold wmS
  by_cases hne : wmOf (C.abs cp.metadata).staged = some wm
  · simp only [hne, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false]
    exact (Staged.refl C cp).congr (setKey_of_u64Of (k := 3) (v := some ⟨wm⟩) hne).symm
  · simp only [ne_eq, hne, not_false_eq_true, decide_true, ite_true]
    exact (Staged.refl C cp).put 3 ⟨wm⟩


theorem staged_persistS (cp : Checkpoint E) (ipb b wm : U64) :
    Staged C cp (persistS C cp ipb b wm) (persisted (C.abs cp.metadata).staged ipb b wm) := by
  exact (staged_hintS C cp ipb b).seq (f := fun e => setKey e 3 (some ⟨wm⟩))
    (staged_wmS C (hintS C cp ipb b) wm)

theorem staged_clearS (cp : Checkpoint E) (target : U64) :
    Staged C cp (clearS C cp target) (clearStaged (C.abs cp.metadata).staged target) :=
  (staged_lowerS C cp target).put 2 ⟨target⟩

theorem staged_finishS (cp : Checkpoint E) (ipb target : U64) :
    Staged C cp (finishS C cp ipb target)
      (clearFinished (C.abs cp.metadata).staged ipb target) := by
  have h₁ : Staged C cp ⟨C.removeS cp.metadata 2⟩ (setKey (C.abs cp.metadata).staged 2 none) :=
    (Staged.refl C cp).remove 2
  exact h₁.seq (f := fun e => persisted e ipb target target)
    (staged_persistS C ⟨C.removeS cp.metadata 2⟩ ipb target target)

/-! ## The extracted code computes the staging -/

section programs

/-- `Checkpoint::get` reads the staged entry as a `u64` and has no effect. -/
theorem get_eq (cp : Checkpoint E) (k : U64) (hv : C.Valid cp.metadata) :
    Checkpoint.get cp k = pure (u64Of (C.abs cp.metadata).staged k) := by
  unfold Checkpoint.get u64Of
  simp only [mget_eq C _ _ hv, core.option.Option_RefT.copied, pure_bind]
  cases (C.abs cp.metadata).staged k <;> rfl

/-- `Checkpoint::watermark` reads the staged watermark and has no effect. -/
theorem watermark_eq (cp : Checkpoint E) (hv : C.Valid cp.metadata) :
    Checkpoint.watermark cp = pure (wmOf (C.abs cp.metadata).staged) := by
  unfold Checkpoint.watermark wmOf
  simp only [get_eq C _ _ hv]

/-- `Checkpoint::boundary_hint` reads the staged boundary entry and has no effect. -/
theorem boundary_hint_eq (cp : Checkpoint E) (hv : C.Valid cp.metadata) :
    Checkpoint.boundary_hint cp = pure (hintOf (C.abs cp.metadata).staged) := by
  unfold Checkpoint.boundary_hint hintOf
  simp only [get_eq C _ _ hv]

/-- `Checkpoint::clear_target` reads the staged clear target and has no effect. -/
theorem clear_target_eq (cp : Checkpoint E) (hv : C.Valid cp.metadata) :
    Checkpoint.clear_target cp = pure (clearOf (C.abs cp.metadata).staged) := by
  unfold Checkpoint.clear_target clearOf
  simp only [get_eq C _ _ hv]

omit C in
theorem u64Eq_eq (x y : U64) :
    core.cmp.PartialEq.eq (Self := U64) (Rhs := U64) x y = pure (x == y) := rfl

omit C in
/-- `!=` on `Option<u64>` as the trait model computes it. -/
theorem optNe_eq (a b : Option U64) :
    core.cmp.PartialEq.ne (Self := Option U64) (Rhs := Option U64) a b =
      pure (decide (a ≠ b)) := by
  cases a with
  | none => cases b <;> rfl
  | some x =>
    cases b with
    | none => rfl
    | some y =>
      show (do pure (!(← core.cmp.PartialEq.eq (Self := U64) (Rhs := U64) x y)) : M Bool) = _
      rw [u64Eq_eq, pure_bind]
      by_cases h : x = y
      · subst h
        simp
      · have hb : (x == y) = false := by simp [h]
        rw [hb]
        simp [h]

omit C in
theorem into_eq (x : U64) : core.convert.Into.into (Self := U64) (T := VecU64) x = pure ⟨x⟩ :=
  rfl

omit C in
theorem is_multiple_eq (b ipb : U64) :
    core.num.U64.is_multiple_of b ipb = pure (isMultiple b ipb) := rfl

/--
`Checkpoint::lower_watermark` has no effect on the world and returns `lowerS`: at most one
`put` of the watermark, and none when no watermark is recorded or it is at most the limit.
-/
theorem lower_watermark_eq (cp : Checkpoint E) (limit : U64) (hv : C.Valid cp.metadata) :
    Checkpoint.lower_watermark cp limit = pure ((), lowerS C cp limit) := by
  unfold Checkpoint.lower_watermark lowerS
  simp only [watermark_eq C _ hv, pure_bind]
  cases wmOf (C.abs cp.metadata).staged with
  | none => rfl
  | some cur =>
    simp only [core.option.Option.is_some_and, Checkpoint.lower_watermark.closure_0, pure_bind]
    by_cases hgt : U64.gt cur limit = true
    · simp [hgt, mput_eq C _ _ _ hv, into_eq]
    · simp [hgt]

/-- `Checkpoint::persist` stages `persistS` and then always runs `Checkpoint::sync`. A drop
of the future before its first poll drops `cp`. -/
theorem persist_body (cp : Checkpoint E) (ipb b wm : U64) (hv : C.Valid cp.metadata) :
    Checkpoint.persist.closure_0 cp ipb b wm =
      M.onDrop (core.mem.drop_glue cp) (Checkpoint.sync.closure_0 (persistS C cp ipb b wm)) := by
  unfold Checkpoint.persist.closure_0 persistS wmS hintS
  simp only [M.onDrops_singleton, M.onDrop_pure_bind]
  congr 1
  simp only [boundary_hint_eq C _ hv, watermark_eq C, is_multiple_eq, optNe_eq, into_eq,
    core.option.Option.is_some, mput_eq C, mremove_eq C, Checkpoint.sync, pure_bind, bind_pure,
    Future.await, hv, C.valid_putS, C.valid_removeS]
  split <;> split <;> split <;> simp_all

/-- `Checkpoint::stage_clear` lowers the watermark, records the target, then syncs. A drop of
the future before its first poll drops `cp`. -/
theorem stage_clear_body (cp : Checkpoint E) (target : U64) (hv : C.Valid cp.metadata) :
    Checkpoint.stage_clear.closure_0 cp target =
      M.onDrop (core.mem.drop_glue cp) (Checkpoint.sync.closure_0 (clearS C cp target)) := by
  have hv' := (staged_lowerS C cp target).2.2 hv
  unfold Checkpoint.stage_clear.closure_0 clearS
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, lower_watermark_eq C _ _ hv, into_eq,
    mput_eq C _ _ _ hv', Checkpoint.sync, pure_bind, bind_pure, Future.await]

/-- `Checkpoint::finish_clear` removes the intent, then is `persist` with the target. A drop
of the future before its first poll drops `cp`, and one before the first poll of the
`persist` it awaits drops the checkpoint without the intent. -/
theorem finish_clear_body (cp : Checkpoint E) (ipb target : U64) (hv : C.Valid cp.metadata) :
    Checkpoint.finish_clear.closure_0 cp ipb target =
      M.onDrop (core.mem.drop_glue cp) (M.onDrop (core.mem.drop_glue
        (⟨C.removeS cp.metadata 2⟩ : Checkpoint E))
          (Checkpoint.sync.closure_0 (finishS C cp ipb target))) := by
  unfold Checkpoint.finish_clear.closure_0 finishS
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, mremove_eq C _ _ hv, Checkpoint.persist,
    pure_bind, bind_pure, Future.await]
  rw [persist_body C _ ipb target target (C.valid_removeS _ _ hv)]

/-! ### Up to marks

The same three methods without their scope marks, for the judgments that do not see them:
`wp`, `M.Always` and `wpv` (`wp_congr_erase`, `M.always_congr_erase`, `wpv_congr_erase`).
-/

theorem persist_erase (cp : Checkpoint E) (ipb b wm : U64) (hv : C.Valid cp.metadata) :
    (Checkpoint.persist.closure_0 cp ipb b wm).erase =
      (Checkpoint.sync.closure_0 (persistS C cp ipb b wm)).erase := by
  rw [persist_body C cp ipb b wm hv, M.erase_onDrop]

theorem stage_clear_erase (cp : Checkpoint E) (target : U64) (hv : C.Valid cp.metadata) :
    (Checkpoint.stage_clear.closure_0 cp target).erase =
      (Checkpoint.sync.closure_0 (clearS C cp target)).erase := by
  rw [stage_clear_body C cp target hv, M.erase_onDrop]

theorem finish_clear_erase (cp : Checkpoint E) (ipb target : U64) (hv : C.Valid cp.metadata) :
    (Checkpoint.finish_clear.closure_0 cp ipb target).erase =
      (Checkpoint.sync.closure_0 (finishS C cp ipb target)).erase := by
  rw [finish_clear_body C cp ipb target hv, M.erase_onDrop, M.erase_onDrop]

/-- `persist_body` under `wp`: a run is `Checkpoint::sync` of `persistS`. -/
theorem persist_eq (cp : Checkpoint E) (ipb b wm : U64) (hv : C.Valid cp.metadata)
    {Q : Post (core.result.Result (Checkpoint E) JError)} {w : World} :
    wp (Checkpoint.persist.closure_0 cp ipb b wm) Q w =
      wp (Checkpoint.sync.closure_0 (persistS C cp ipb b wm)) Q w :=
  wp_congr_erase (persist_erase C cp ipb b wm hv) Q w

/-- `stage_clear_body` under `wp`: a run is `Checkpoint::sync` of `clearS`. -/
theorem stage_clear_eq (cp : Checkpoint E) (target : U64) (hv : C.Valid cp.metadata)
    {Q : Post (core.result.Result (Checkpoint E) JError)} {w : World} :
    wp (Checkpoint.stage_clear.closure_0 cp target) Q w =
      wp (Checkpoint.sync.closure_0 (clearS C cp target)) Q w :=
  wp_congr_erase (stage_clear_erase C cp target hv) Q w

/-- `finish_clear_body` under `wp`: a run is `Checkpoint::sync` of `finishS`. -/
theorem finish_clear_eq (cp : Checkpoint E) (ipb target : U64) (hv : C.Valid cp.metadata)
    {Q : Post (core.result.Result (Checkpoint E) JError)} {w : World} :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target) Q w =
      wp (Checkpoint.sync.closure_0 (finishS C cp ipb target)) Q w :=
  wp_congr_erase (finish_clear_erase C cp ipb target hv) Q w

end programs

end Commonware.Proofs.Checkpoint

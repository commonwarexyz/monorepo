import Commonware.Proofs.FixedJournalLawsDrop
import Commonware.Proofs.MetadataRealStore

/-!
# Recovery of the fixed journal: steps shared by the proofs

Rules for the pieces every recovery path is made of.

```text
 drop_then2                  a destructor in front of a continuation, for the return and
                             the crash relation of that destructor (FixedJournalLawsDrop.lean)
 drop_then, drop_if_then     the same for a destructor that is quiet wherever it stops
 commit_frame, commit_rest   the blob frame of a checkpoint commit, and its world at rest
 stage_clear_both, persist_both, finish_clear_rest
                             a checkpoint method with its blob frame and its world at rest
 remove_all_step             Partition::remove_all, extracted, over Storage::remove
 open_recovery_step          Partition::open_recovery, extracted, over Storage::open and
                             Writer::<Recovering>::open
```

A rule for an extracted function follows its control flow: every error return and every
crash is a case of the proof. Each rule starts in a world at rest and hands the continuation
a world at rest. A crash hands over a fact about crash states only.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Metadata.Real (storeContract copiesView)
open scoped Commonware.Proofs.Metadata.Real

variable {N : Nat} {home : Config Unit}
  {Backed : Disk → U64 → Prop} {Rest : World → Prop} {BlobPart : String → Prop}
  {JBlob : SBlob Storage → Prop}

/-! ## Destructors -/

/-- A destructor that is a step of `Lr` and `Lc` in front of a continuation, from a world
at rest. A world predicate `P` that return steps keep holds when the continuation starts,
in a world at rest. At a crash inside the destructor `Pc` holds, which crash steps reach
from `P`. -/
theorem drop_then2 {Lr Lc : World → World → Prop} {m : M Unit} (hm : Steps Rest Lr Lc m)
    {α : Type} (k : Unit → M α) (Q : Post α) (P : World → Prop) {Pc : World → Prop}
    (hP : ∀ w₂ w₃, P w₂ → Lr w₂ w₃ → P w₃) (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃)
    {w : World} (hr : Rest w) (hw : P w) (hcrash : ∀ w', Pc w' → Q.crash w')
    (hk : ∀ w', Rest w' → P w' → wp (k ()) Q w') : wp (m >>= k) Q w :=
  step_rest hP hPc (hm w hr) hw k Q hcrash fun _ w' hr' h _ => hk w' hr' h

/-- A destructor that takes a step of `L` wherever it stops, in front of a continuation. A
world predicate that steps of `L` keep holds when the continuation starts and at a crash
inside the destructor. -/
theorem drop_then {L : World → World → Prop} {m : M Unit} (hm : Steps Rest L L m) {α : Type}
    (k : Unit → M α) (Q : Post α) (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃)
    {w : World} (hr : Rest w) (hw : P w) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', Rest w' → P w' → wp (k ()) Q w') : wp (m >>= k) Q w :=
  drop_then2 hm k Q P hP hP hr hw hcrash hk

/-- A conditional destructor in front of a continuation. -/
theorem drop_if_then {L : World → World → Prop} {T : Type} [core.marker.Destruct T] {x : T}
    (hm : Steps Rest L L (core.mem.drop_glue x)) (flag : Bool) {α : Type} (k : Unit → M α)
    (Q : Post α) (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) {w : World}
    (hr : Rest w) (hw : P w) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', Rest w' → P w' → wp (k ()) Q w') :
    wp (core.mem.drop_glue_if flag x >>= k) Q w := by
  cases flag
  · simp only [core.mem.drop_glue_if, Bool.false_eq_true, ite_false, pure_bind]
    exact hk w hr hw
  · simp only [core.mem.drop_glue_if, ite_true]
    exact drop_then hm k Q P hP hr hw hcrash hk

/-! ## Checkpoint methods with their blob frame -/

/-- The durable entries of a checkpoint stored under `home`. -/
theorem durableOf_home
    {cp : Checkpoint Storage} (h : ((storeContract N).abs cp.metadata).home =
  home) :
    durableOf (storeContract N) cp = (storeContract N).durable home := by
  funext d
  simp only [durableOf, h]

section commit

variable [commonware_runtime.Clock Storage]

omit [commonware_runtime.Clock Storage] in
/-- The blob frame of a checkpoint method that stages and then syncs: no backing is lost. -/
theorem commit_frame
    (hf : SyncFrame (storeContract N) home Backed) {cp cp' : Checkpoint Storage}
    {new : CpEntries} (hs : Staged (storeContract N) cp cp' new) {w : World}
    (hlive : (storeContract N).Live cp.metadata w)
    (hhome : ((storeContract N).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract N).abs cp.metadata).headroom)
    (hfit : (storeContract N).Fits cp'.metadata) :
    wp (Checkpoint.sync.closure_0 cp') (framePost _ Backed w) w := by
  rw [sync_closure_eq (storeContract N), wp_bind]
  have habs := hs.1 ((storeContract N).valid_of_live _ _ hlive)
  have h := hf cp'.metadata w (hs.2.1 w hlive) (by rw [habs]; exact hhome)
    (by rw [habs]; exact hroom) hfit
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr
    simp only [Post.bind_ok, wp_pure]
    exact hr
  · intro w' h
    exact h

omit [commonware_runtime.Clock Storage] in
/-- A checkpoint method that stages and then syncs hands back a world at rest, with Ok or
with an error. -/
theorem commit_rest
    (hc : CommitRest (storeContract N) home Rest) {cp cp' : Checkpoint Storage}
    {new : CpEntries} (hs : Staged (storeContract N) cp cp' new) {w : World}
    (hlive : (storeContract N).Live cp.metadata w)
    (hhome : ((storeContract N).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract N).abs cp.metadata).headroom)
    (hfit : (storeContract N).Fits cp'.metadata) (hr : Rest w) :
    wp (Checkpoint.sync.closure_0 cp') (restPost _ Rest) w := by
  rw [sync_closure_eq (storeContract N), wp_bind]
  have habs := hs.1 ((storeContract N).valid_of_live _ _ hlive)
  have h := hc cp'.metadata w (hs.2.1 w hlive) (by rw [habs]; exact hhome)
    (by rw [habs]; exact hroom) hfit hr
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr'
    simp only [Post.bind_ok, wp_pure]
    exact hr'
  · intro w' h
    exact h

end commit

/-! ## Extracted partition functions -/

/-- An error of a journal function that only wraps an error of the runtime. -/
def RuntimeErr {α : Type} (r : core.result.Result α JError) : Prop :=
  ∀ e, r = .Err e → ∃ re, e = .Runtime re

/--
`Partition::remove_all` (blobs.rs): one `Storage::remove` of the whole partition. A missing
partition counts as removed. From a world at rest: when it returns the checkpoint store is
usable and the world is at rest, and wherever it stops every crash state shows old
checkpoint entries. Its only error is a wrapped runtime error.
-/
theorem remove_all_step (R : ClearLaws N home Backed Rest BlobPart JBlob (journalOps Storage))
    (ctx : Storage) (name : String) (w : World) (hr : Rest w) (hn : BlobPart name) :
    wp (Partition.remove_all.closure_0 ctx name)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w
        fun r _ => RuntimeErr r) w := by
  unfold Partition.remove_all.closure_0
  simp only [M.onDrops_singleton, M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    wp_call_await]
  refine wp_mono (R.remove_spec ctx name w hr hn) ?_ False.elim ?_ False.elim
  · rintro r w' ⟨hstep, -⟩
    simp only [Post.bind_ok]
    cases r with
    | Ok u =>
      simp only [wp_pure]
      exact ⟨hstep, fun e he => nomatch he⟩
    | Err e =>
      by_cases hm : ∃ s, e = .PartitionMissing s
      · obtain ⟨s, rfl⟩ := hm
        simp only [pure_bind, wp_pure]
        exact ⟨hstep, fun e he => nomatch he⟩
      · cases e <;> first
          | exact (hm ⟨_, rfl⟩).elim
          | (simp only [pure_bind, wp_pure]
             exact ⟨hstep, fun e he => ⟨_, (core.result.Result.Err.inj he).symm⟩⟩)
  · intro w' hstep
    exact hstep

/-- The clone law on the constant extracted code calls. -/
theorem ClearLaws.clone_eq (R : ClearLaws N home Backed Rest BlobPart JBlob (journalOps Storage))
    (c : Cache) : ∃ c', core.clone.Clone.clone c = pure c' := R.clone_pure c

/--
`Partition::open_recovery` (blobs.rs): `Storage::open` of the blob, then
`Writer::<Recovering>::open` on it. From a world at rest: when it returns the checkpoint
store is usable and the world is at rest, and wherever it stops every crash state shows old
checkpoint entries. Its only error is a wrapped runtime error.
-/
theorem open_recovery_step (R : ClearLaws N home Backed Rest BlobPart JBlob (journalOps Storage))
    (p : Partition Storage) (index : U64) (w : World) (hr : Rest w) (hn : BlobPart p.name) :
    wp (Partition.open_recovery.closure_0 p index)
      (stepPost2 (AtRest Rest (HomeKept N home)) (Old (copiesView home.partition)) w
        fun r _ => RuntimeErr r) w := by
  unfold Partition.open_recovery.closure_0
  simp only [M.onDrops_singleton, M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes, pure_bind, wp_call_await]
  refine wp_mono (R.open_spec p.context p.name _ w hr hn) ?_ False.elim ?_ False.elim
  · rintro r w₁ ⟨⟨h₁, hr₁⟩, -⟩
    simp only [Post.bind_ok]
    cases r with
    | Err e =>
      simp only [branch_err, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from,
        wp_pure]
      exact ⟨⟨h₁, hr₁⟩, fun e he => ⟨_, (core.result.Result.Err.inj he).symm⟩⟩
    | Ok v =>
      obtain ⟨c', hc⟩ := R.clone_eq p.page_cache
      simp only [branch_ok, pure_bind, core.num.nonzero.NonZero.get, hc, wp_call_await]
      refine wp_mono (R.writer_open_spec v.1 v.2 _ c' w₁ hr₁) ?_ False.elim ?_ False.elim
      · rintro r₂ w₂ ⟨⟨h₂, hr₂⟩, -⟩
        simp only [Post.bind_ok]
        cases r₂ with
        | Err e =>
          simp only [branch_err, pure_bind, core.ops.try_trait.FromResidual.from_residual,
            core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
          exact ⟨⟨h₁.trans h₂, hr₂⟩, fun e he => ⟨_, (core.result.Result.Err.inj he).symm⟩⟩
        | Ok wr =>
          simp only [branch_ok, pure_bind, wp_pure]
          exact ⟨⟨h₁.trans h₂, hr₂⟩, fun e he => nomatch he⟩
      · intro w₂ h₂
        exact Old.trans h₁.2 h₂
  · intro w₁ h₁
    exact h₁

section both

variable [commonware_runtime.Clock Storage]

omit [commonware_runtime.Clock Storage] in
/-- `Checkpoint::stage_clear` with its blob frame, from a world at rest: old or new entries,
no backing lost, and a world at rest on return. -/
theorem stage_clear_both
    (hf : SyncFrame (storeContract N) home Backed)
    (hcr : CommitRest (storeContract N) home Rest)
    (cp : Checkpoint Storage) (target : U64) {w : World}
    (hlive : (storeContract N).Live cp.metadata w)
    (hhome : ((storeContract N).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract N).abs cp.metadata).headroom)
    (hfit : (storeContract N).Fits (clearS (storeContract N) cp target).metadata) (hr : Rest w) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (Post.and (Post.and (commitPost (storeContract N) cp w
        (clearStaged ((storeContract N).abs cp.metadata).staged target)
          ((storeContract N).Crc (clearS (storeContract N) cp target).metadata w))
        (framePost _ Backed w)) (restPost _ Rest)) w := by
  refine wp_and (wp_and (stage_clear_spec (storeContract N) cp target hlive hroom hfit) ?_) ?_
  · rw [stage_clear_eq (storeContract N) _ _ ((storeContract N).valid_of_live _ _ hlive)]
    exact commit_frame hf (staged_clearS (storeContract N) cp target) hlive hhome hroom hfit
  · rw [stage_clear_eq (storeContract N) _ _ ((storeContract N).valid_of_live _ _ hlive)]
    exact commit_rest hcr (staged_clearS (storeContract N) cp target) hlive hhome hroom hfit hr

omit [commonware_runtime.Clock Storage] in
/-- `Checkpoint::finish_clear` from a world at rest hands back a world at rest. -/
theorem finish_clear_rest
    (hcr : CommitRest (storeContract N) home Rest) (cp : Checkpoint Storage)
    (ipb target : U64)
    {w : World} (hlive : (storeContract N).Live cp.metadata w)
    (hhome : ((storeContract N).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract N).abs cp.metadata).headroom)
    (hfit : (storeContract N).Fits (finishS (storeContract N) cp ipb target).metadata)
    (hr : Rest w) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target) (restPost _ Rest) w := by
  rw [finish_clear_eq (storeContract N) _ _ _ ((storeContract N).valid_of_live _ _ hlive)]
  exact commit_rest hcr (staged_finishS (storeContract N) cp ipb target) hlive hhome hroom hfit hr

omit [commonware_runtime.Clock Storage] in
/-- `Checkpoint::persist` with its blob frame, from a world at rest: old or new entries, no
backing lost, and a world at rest on return. -/
theorem persist_both
    (hf : SyncFrame (storeContract N) home Backed)
    (hcr : CommitRest (storeContract N) home Rest)
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract N).Live cp.metadata w)
    (hhome : ((storeContract N).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract N).abs cp.metadata).headroom)
    (hfit : (storeContract N).Fits (persistS (storeContract N) cp ipb b wm).metadata)
    (hr : Rest w) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (Post.and (Post.and (commitPost (storeContract N) cp w
        (persisted ((storeContract N).abs cp.metadata).staged ipb b wm)
          ((storeContract N).Crc (persistS (storeContract N) cp ipb b wm).metadata w))
        (framePost _ Backed w)) (restPost _ Rest)) w := by
  refine wp_and (wp_and (persist_spec (storeContract N) cp ipb b wm hlive hroom hfit) ?_) ?_
  · rw [persist_eq (storeContract N) _ _ _ _ ((storeContract N).valid_of_live _ _ hlive)]
    exact commit_frame hf (staged_persistS (storeContract N) cp ipb b wm) hlive hhome hroom hfit
  · rw [persist_eq (storeContract N) _ _ _ _ ((storeContract N).valid_of_live _ _ hlive)]
    exact commit_rest hcr (staged_persistS (storeContract N) cp ipb b wm) hlive hhome hroom hfit hr

end both

end Commonware.Proofs.FixedJournal

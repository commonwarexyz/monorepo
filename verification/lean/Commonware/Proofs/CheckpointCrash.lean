import Commonware.Proofs.CheckpointAsync

/-!
# The journal recovery checkpoint: crash safety

The operation shape of DESIGN.md section 7 for every async method of `Checkpoint`.

```text
 for every invariant P of the durable entries:

   every crash state of the world before the call satisfies P
   the entries the method stages satisfy P                        (not needed when it stages none)
   the world admits an open and meets the reset proviso           (open: Openable, ResetSafe)
   --------------------------------------------------------------------------------------------
   every crash state d of every world the method can leave satisfies P, or is the exception
   C.Torn x w d of the handle x the method commits from the world w of the call:
   the world it returns Ok in, the world it returns Err in, the world of every crash
```

`safePost` is that conclusion. It also says that the method does not panic and does not
diverge. Every method that commits also takes `Fits` of the handle it commits. For the real
store `C.Torn x w d` says that the target blob of `d` holds a torn image of the commit whose
CRC-32C verifies, that is neither copy and that is chosen at reopen, the old copy being the one
the handle keeps in `w`.
`commitPost_safe` is the form guarded by the CRC
proviso, kept for the fixed journal proofs. Its guard is not known to hold for the real store
on large commits (`not_crcOk_of_affine`). Instances of P proved here: the bound on
the durable watermark, and for `stage_clear` that no crash state shows the clear target with
a watermark above it.

Not covered: a future of `Checkpoint` that is dropped between two effects, a call that runs
interleaved with another task, and the test-only setters of `checkpoint.rs`. The partition
name of `open` is an uninterpreted function of the prefix.
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint

/-- Every world the computation can leave is crash safe for `I`. No panic, no divergence. -/
def safePost {α : Type} (I : Disk → Prop) : Post α where
  ok _ w' := CrashSafe I w'
  crash w' := CrashSafe I w'

/-- After Ok every crash state satisfies `I`. Nothing is said about the other outcomes. -/
def okPost {α ε : Type} (I : Disk → Prop) : Post (core.result.Result α ε) where
  ok r w' :=
    match r with
    | .Ok _ => CrashSafe I w'
    | .Err _ => True
  panic := True
  crash _ := True
  div := True

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit))

/-- A commit keeps every invariant that held before and that the new entries satisfy, in every
crash state that is not the exception `bad`. -/
theorem commitPostSafe_safe {m : M (core.result.Result (Checkpoint E) JError)}
    {cp : Checkpoint E} {w : World} {new : CpEntries} {bad : Disk → Prop}
    (h : wp m (commitPostSafe C cp w new bad) w) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w) (hnew : P new) :
    wp m (safePost fun d => P (durableOf C cp d) ∨ bad d) w := by
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok cp' =>
      intro d hd
      refine .inl ?_
      show P (durableOf C cp d)
      rw [hr.2.2.2.2.2 d hd]
      exact hnew
    | Err e => exact hr.crashSafe hold hnew
  · intro w' hcr
    exact hcr.crashSafe hold hnew

/-- After Ok of a commit every crash state shows entries with every property of `new`. -/
theorem commitPostSafe_ok {m : M (core.result.Result (Checkpoint E) JError)} {cp : Checkpoint E}
    {w : World} {new : CpEntries} {bad : Disk → Prop} (h : wp m (commitPostSafe C cp w new bad) w)
    {P : CpEntries → Prop} (hnew : P new) : wp m (okPost fun d => P (durableOf C cp d)) w := by
  refine wp_mono h ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  intro r w' hr
  cases r with
  | Ok cp' =>
    intro d hd
    show P (durableOf C cp d)
    rw [hr.2.2.2.2.2 d hd]
    exact hnew
  | Err e => trivial

/-- A commit that meets its CRC proviso keeps every invariant that held before and that the
new entries satisfy. Kept for the fixed journal proofs. The proviso is not known to hold for
the real store on large commits (`not_crcOk_of_affine`). -/
theorem commitPost_safe {m : M (core.result.Result (Checkpoint E) JError)} {cp : Checkpoint E}
    {w : World} {new : CpEntries} {crc : Prop} (h : wp m (commitPost C cp w new crc) w)
    (hcrc : crc) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w) (hnew : P new) :
    wp m (safePost fun d => P (durableOf C cp d)) w := by
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok cp' =>
      intro d hd
      show P (durableOf C cp d)
      rw [hr.2.2.2.2.2 d hd]
      exact hnew
    | Err e => exact (hr hcrc).crashSafe hold hnew
  · intro w' hcr
    exact (hcr hcrc).crashSafe hold hnew

/-! ## Every method keeps every invariant of the durable entries -/

section programs

/-- `sync`: an invariant that held before and holds for the staged entries holds in every
crash state of every world the call can leave, or the crash state is the exception `C.Torn`
of the commit. -/
theorem sync_crashSafe (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits cp.metadata)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w) (hnew : P (C.abs cp.metadata).staged) :
    wp (Checkpoint.sync.closure_0 cp)
      (safePost fun d => P (durableOf C cp d) ∨ C.Torn cp.metadata w d) w :=
  commitPostSafe_safe C (sync_safe C cp hlive hroom hfit) hold hnew

/-- `persist`: an invariant that held before and holds for the persisted entries holds in
every crash state of every world the call can leave, or the crash state is the exception
`C.Torn` of the commit. -/
theorem persist_crashSafe (cp : Checkpoint E)
    (ipb b wm : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (persistS C cp ipb b wm).metadata)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w)
    (hnew : P (persisted (C.abs cp.metadata).staged ipb b wm)) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (safePost fun d => P (durableOf C cp d) ∨ C.Torn (persistS C cp ipb b wm).metadata w d) w :=
  commitPostSafe_safe C (persist_safe C cp ipb b wm hlive hroom hfit) hold hnew

/-- `stage_clear`: an invariant that held before and holds for the entries with the lowered
watermark and the target holds in every crash state of every world the call can leave, or the
crash state is the exception `C.Torn` of the commit. -/
theorem stage_clear_crashSafe (cp : Checkpoint E) (target : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w)
    (hnew : P (clearStaged (C.abs cp.metadata).staged target)) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (safePost fun d => P (durableOf C cp d) ∨ C.Torn (clearS C cp target).metadata w d) w :=
  commitPostSafe_safe C (stage_clear_safe C cp target hlive hroom hfit) hold hnew

/-- `finish_clear`: an invariant that held before and holds for the finished entries holds in
every crash state of every world the call can leave, or the crash state is the exception
`C.Torn` of the commit. -/
theorem finish_clear_crashSafe (cp : Checkpoint E) (ipb target : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (finishS C cp ipb target).metadata)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w)
    (hnew : P (clearFinished (C.abs cp.metadata).staged ipb target)) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (safePost fun d =>
        P (durableOf C cp d) ∨ C.Torn (finishS C cp ipb target).metadata w d) w :=
  commitPostSafe_safe C (finish_clear_safe C cp ipb target hlive hroom hfit) hold hnew

/-- `start_watermark_sync`: an invariant that held before and holds for the entries with the
requested watermark holds in every crash state of every world the call can leave, or the
crash state is the exception `C.Torn` of the advance. -/
theorem start_watermark_sync_crashSafe (cp : Checkpoint E) (wm : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (raiseS C cp wm).metadata)
    {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w)
    (hnew : P (raised (C.abs cp.metadata).staged wm)) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (safePost fun d => P (durableOf C cp d) ∨ C.Torn (raiseS C cp wm).metadata w d) w :=
  wp_mono (start_watermark_sync_crash C cp wm hlive hroom hfit)
    (fun _ _ h => h.crashSafe hold hnew) id (fun _ h => h.crashSafe hold hnew) id

/-- `wait_for_sync` stages nothing: an invariant that held before holds in every crash
state of every world the call can leave. -/
theorem wait_for_sync_crashSafe (cp : Checkpoint E) {w : World}
    (hlive : C.Live cp.metadata w) {P : CpEntries → Prop}
    (hold : CrashSafe (fun d => P (durableOf C cp d)) w) :
    wp (Checkpoint.wait_for_sync.closure_0 cp) (safePost fun d => P (durableOf C cp d)) w :=
  wp_mono (wait_for_sync_spec C cp hlive)
    (fun _ _ h => h.2.2.2.2.1.crashSafe hold) id (fun _ h => h.crashSafe hold) id

/-- `destroy`: an invariant that held before and holds for the empty store holds in every
crash state of every world the call can leave. -/
theorem destroy_crashSafe (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    {P : CpEntries → Prop} (hold : CrashSafe (fun d => P (durableOf C cp d)) w)
    (hnew : P noEntries) :
    wp (Checkpoint.destroy.closure_0 cp) (safePost fun d => P (durableOf C cp d)) w := by
  refine wp_mono (destroy_spec C cp hlive) ?_ id (fun _ h => h.crashSafe hold hnew) id
  intro r w' hr
  cases r with
  | Ok u =>
    intro d hd
    show P (durableOf C cp d)
    rw [hr d hd]
    exact hnew
  | Err e => exact hr.crashSafe hold hnew

/-- `open` stages nothing: in a world that admits an open of the store of `{p}-metadata`
and meets the reset proviso, an invariant of the durable entries of that store that held
before holds in every crash state of every world the call can leave. Panic and divergence:
never. -/
theorem open_crashSafe (context : E) (partition_prefix : String) (w : World)
    (P : CpEntries → Prop) (ho : C.Openable ⟨partition_prefix ++ "-metadata", ()⟩ w)
    (hrs : C.ResetSafe ⟨partition_prefix ++ "-metadata", ()⟩ w)
    (hold : CrashSafe (fun d => P (C.durable ⟨partition_prefix ++ "-metadata", ()⟩ d)) w) :
    wp (Checkpoint.«open».closure_0 context partition_prefix)
      (safePost fun d => P (C.durable ⟨partition_prefix ++ "-metadata", ()⟩ d)) w := by
  refine wp_mono (open_spec C context partition_prefix w ho) ?_ id
    (fun _ h => (h hrs).crashSafe hold) id
  intro r w' hr
  cases r with
  | Ok cp =>
    obtain ⟨d₀, hd₀, heq⟩ := hr.2.2.2.2
    intro d hd
    show P (C.durable ⟨partition_prefix ++ "-metadata", ()⟩ d)
    rw [hr.2.2.2.1 d hd, heq]
    exact hold d₀ hd₀
  | Err e => exact (hr hrs).crashSafe hold

/-! ## The durable watermark is bounded -/

/-- The watermark of the entries is at most `bound`. No watermark is below every bound. -/
def WmLe (e : CpEntries) (bound : Int) : Prop := ∀ x, wmOf e = some x → RInt.toInt x ≤ bound

theorem WmLe.mono {e : CpEntries} {B B' : Int} (h : WmLe e B) (hb : B ≤ B') : WmLe e B' :=
  fun x hx => Int.le_trans (h x hx) hb

theorem wmLe_of_wmOf {e : CpEntries} {x : U64} (h : wmOf e = some x) :
    WmLe e (RInt.toInt x) := by
  intro y hy
  rw [h] at hy
  cases hy
  exact Int.le_refl _

theorem wmLe_clearStaged (e : CpEntries) (target : U64) :
    WmLe (clearStaged e target) (RInt.toInt target) := by
  intro x hx
  obtain ⟨_, _, _, h⟩ := wmOf_clearStaged_le hx
  exact h

theorem wmLe_noEntries (B : Int) : WmLe noEntries B := by
  intro x hx
  simp [wmOf, u64Of, noEntries] at hx

/--
`persist`: when `B` bounds the watermark in every crash state before the call, the larger
of `B` and the requested watermark bounds it in every crash state of every world the call
can leave, or the crash state is the exception `C.Torn` of the commit.
-/
theorem persist_watermark_le (cp : Checkpoint E)
    (ipb b wm : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (persistS C cp ipb b wm).metadata)
    {B : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (safePost fun d => WmLe (durableOf C cp d) (max B (RInt.toInt wm)) ∨
        C.Torn (persistS C cp ipb b wm).metadata w d) w :=
  persist_crashSafe C cp ipb b wm hlive hroom hfit
    (P := fun e => WmLe e (max B (RInt.toInt wm)))
    (fun d hd => (hold d hd).mono (Int.le_max_left ..))
    ((wmLe_of_wmOf (wmOf_persisted _ ipb b wm)).mono (Int.le_max_right ..))

/-- `sync`: the durable watermark never exceeds the larger of the old bound and a bound on
the staged watermark, or the crash state is the exception `C.Torn` of the commit. -/
theorem sync_watermark_le (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits cp.metadata)
    {B B' : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w)
    (hstaged : WmLe (C.abs cp.metadata).staged B') :
    wp (Checkpoint.sync.closure_0 cp) 
      (safePost fun d => WmLe (durableOf C cp d) (max B B') ∨ C.Torn cp.metadata w d) w :=
  sync_crashSafe C cp hlive hroom hfit (P := fun e => WmLe e (max B B'))
    (fun d hd => (hold d hd).mono (Int.le_max_left ..)) (hstaged.mono (Int.le_max_right ..))

/-- `stage_clear`: the durable watermark never exceeds the larger of the old bound and the
target, or the crash state is the exception `C.Torn` of the commit. -/
theorem stage_clear_watermark_le (cp : Checkpoint E) (target : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata)
    {B : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (safePost fun d => WmLe (durableOf C cp d) (max B (RInt.toInt target)) ∨
        C.Torn (clearS C cp target).metadata w d) w :=
  stage_clear_crashSafe C cp target hlive hroom hfit
    (P := fun e => WmLe e (max B (RInt.toInt target)))
    (fun d hd => (hold d hd).mono (Int.le_max_left ..))
    ((wmLe_clearStaged _ target).mono (Int.le_max_right ..))

/-- `finish_clear`: the durable watermark never exceeds the larger of the old bound and the
target, or the crash state is the exception `C.Torn` of the commit. -/
theorem finish_clear_watermark_le (cp : Checkpoint E) (ipb target : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (finishS C cp ipb target).metadata)
    {B : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (safePost fun d => WmLe (durableOf C cp d) (max B (RInt.toInt target)) ∨
        C.Torn (finishS C cp ipb target).metadata w d) w :=
  finish_clear_crashSafe C cp ipb target hlive hroom hfit
    (P := fun e => WmLe e (max B (RInt.toInt target)))
    (fun d hd => (hold d hd).mono (Int.le_max_left ..))
    ((wmLe_of_wmOf (wmOf_clearFinished _ ipb target)).mono (Int.le_max_right ..))

/-- `start_watermark_sync`: the durable watermark never exceeds the larger of the old bound
and the requested watermark, whether the request is ignored or started, or the crash state is
the exception `C.Torn` of the advance. -/
theorem start_watermark_sync_watermark_le (cp : Checkpoint E) (wm : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (raiseS C cp wm).metadata)
    {B : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.start_watermark_sync.closure_0 cp wm)
      (safePost fun d => WmLe (durableOf C cp d) (max B (RInt.toInt wm)) ∨
        C.Torn (raiseS C cp wm).metadata w d) w :=
  start_watermark_sync_crashSafe C cp wm hlive hroom hfit
    (P := fun e => WmLe e (max B (RInt.toInt wm)))
    (fun d hd => (hold d hd).mono (Int.le_max_left ..))
    ((wmLe_of_wmOf (wmOf_raised _ wm)).mono (Int.le_max_right ..))

/-- `wait_for_sync` and `destroy` never raise the bound on the durable watermark. -/
theorem wait_for_sync_watermark_le (cp : Checkpoint E) {w : World}
    (hlive : C.Live cp.metadata w) {B : Int}
    (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.wait_for_sync.closure_0 cp)
      (safePost fun d => WmLe (durableOf C cp d) B) w :=
  wait_for_sync_crashSafe C cp hlive (P := fun e => WmLe e B) hold

theorem destroy_watermark_le (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    {B : Int} (hold : CrashSafe (fun d => WmLe (durableOf C cp d) B) w) :
    wp (Checkpoint.destroy.closure_0 cp) (safePost fun d => WmLe (durableOf C cp d) B) w :=
  destroy_crashSafe C cp hlive (P := fun e => WmLe e B) hold (wmLe_noEntries B)

/-! ## stage_clear: the target is never durable above the watermark it lowered -/

/--
`stage_clear` lowers the watermark before it records the target, and one sync commits
both. So if no crash state before the call shows `target` as clear target with a watermark
above it, no crash state of any world the call can leave does, except the exception `C.Torn` of the
commit.
-/
theorem stage_clear_target_lowered (cp : Checkpoint E) (target : U64) {w : World}
    (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata)
    (hold : CrashSafe (fun d => clearOf (durableOf C cp d) = some target →
      WmLe (durableOf C cp d) (RInt.toInt target)) w) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (safePost fun d => (clearOf (durableOf C cp d) = some target →
        WmLe (durableOf C cp d) (RInt.toInt target)) ∨
        C.Torn (clearS C cp target).metadata w d) w :=
  stage_clear_crashSafe C cp target hlive hroom hfit
    (P := fun e => clearOf e = some target → WmLe e (RInt.toInt target)) hold
    (fun _ => wmLe_clearStaged _ target)

/-- After Ok of `stage_clear` every crash state shows the target as clear target and a
watermark at most the target. -/
theorem stage_clear_ok (cp : Checkpoint E)
    (target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (okPost fun d => clearOf (durableOf C cp d) = some target ∧
        WmLe (durableOf C cp d) (RInt.toInt target)) w :=
  commitPostSafe_ok C (stage_clear_safe C cp target hlive hroom hfit)
    (P := fun e => clearOf e = some target ∧ WmLe e (RInt.toInt target))
    ⟨clearOf_clearStaged _ target, wmLe_clearStaged _ target⟩

/-- After Ok of `finish_clear` every crash state shows no clear target, the target as
watermark, and the target as boundary entry exactly when it is mid-blob. -/
theorem finish_clear_ok (cp : Checkpoint E)
    (ipb target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (finishS C cp ipb target).metadata) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (okPost fun d => clearOf (durableOf C cp d) = none ∧
        wmOf (durableOf C cp d) = some target ∧
        hintOf (durableOf C cp d) = if isMultiple target ipb then none else some target) w :=
  commitPostSafe_ok C (finish_clear_safe C cp ipb target hlive hroom hfit)
    (P := fun e => clearOf e = none ∧ wmOf e = some target ∧
      hintOf e = if isMultiple target ipb then none else some target)
    ⟨clearOf_clearFinished _ ipb target, wmOf_clearFinished _ ipb target,
      hintOf_clearFinished _ ipb target⟩

/-! ## persist never drops a staged change -/

/-- After Ok of `persist` every crash state shows the boundary entry exactly when the
boundary is mid-blob, the requested watermark, and every other entry as it was staged before
the call. -/
theorem persist_ok (cp : Checkpoint E)
    (ipb b wm : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (persistS C cp ipb b wm).metadata) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (okPost fun d =>
        (hintOf (durableOf C cp d) = if isMultiple b ipb then none else some b) ∧
        wmOf (durableOf C cp d) = some wm ∧
        ∀ k, k ≠ 1 → k ≠ 3 → durableOf C cp d k = (C.abs cp.metadata).staged k) w :=
  commitPostSafe_ok C (persist_safe C cp ipb b wm hlive hroom hfit)
    (P := fun e => (hintOf e = if isMultiple b ipb then none else some b) ∧ wmOf e = some wm ∧
      ∀ k, k ≠ 1 → k ≠ 3 → e k = (C.abs cp.metadata).staged k)
    ⟨hintOf_persisted _ ipb b wm, wmOf_persisted _ ipb b wm,
      fun _ h1 h3 => persisted_other _ ipb b wm h1 h3⟩

/-- With both entries already staged as requested, the staging of `persist` writes nothing. -/
theorem persistS_of_same (cp : Checkpoint E) (ipb b wm : U64)
    (hh : hintOf (C.abs cp.metadata).staged = (hintFor ipb b).map (·._0))
    (hw : wmOf (C.abs cp.metadata).staged = some wm) : persistS C cp ipb b wm = cp := by
  have h₁ : hintS C cp ipb b = cp := by
    unfold hintS
    unfold hintFor at hh
    by_cases hm : isMultiple b ipb = true
    · simp [hm] at hh ⊢
      simp [hh]
    · simp [hm] at hh ⊢
      simp [hh]
  unfold persistS
  rw [h₁]
  unfold wmS
  simp [hw]

/--
When `persist` has nothing to write it is `Checkpoint::sync` of the same checkpoint, in the
scope of its own first poll: a drop before that poll drops `cp`, as one of `sync` does. It
still syncs, so a change staged earlier without a sync, as `lower_watermark` does, becomes
durable.
-/
theorem persist_unchanged_eq_sync (cp : Checkpoint E) (ipb b wm : U64)
    (hh : hintOf (C.abs cp.metadata).staged = (hintFor ipb b).map (·._0))
    (hw : wmOf (C.abs cp.metadata).staged = some wm) (hv : C.Valid cp.metadata) :
    Checkpoint.persist.closure_0 cp ipb b wm =
      M.onDrop (core.mem.drop_glue cp) (Checkpoint.sync.closure_0 cp) := by
  rw [persist_body C _ _ _ _ hv, persistS_of_same C cp ipb b wm hh hw]

end programs

end Commonware.Proofs.Checkpoint

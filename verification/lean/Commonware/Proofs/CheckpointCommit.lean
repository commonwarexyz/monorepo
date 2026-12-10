import Commonware.Proofs.CheckpointStage

/-!
# The journal recovery checkpoint: the methods that sync

```text
 sync, persist, stage_clear, finish_clear        stage `new`, then `Metadata::sync`

   returns Ok cp'    cp' stages new, nothing is in flight,
                     every crash state shows new                          commitPostSafe
   returns Err       every crash state d shows old entries or new,
                     or C.Torn cp'.metadata w d holds
   dies              every crash state d shows old entries or new,
                     or C.Torn cp'.metadata w d holds
```

"Old entries" are what some crash state of the world before the call shows. With a started
watermark advance still in flight that is the entries before the advance or the ones it
staged. The methods never panic and always return or die: `commitPost` leaves `panic` and
`div` at `False`.

Hypotheses of every theorem: the contract `C`, a live handle, headroom for one more commit,
and that the handle the method syncs fits one commit (`Fits`). `C.Torn` of that handle is
not a hypothesis: it names the crash disks that hold a torn image of the commit that passes
validation. For the real store it is `tornAt`: such a torn image that is also chosen at
reopen. A commit of 34 or more changed body bytes has a torn image that passes validation and
is neither copy: the checksum is affine (`not_crcOk_of_affine`).

`sync_safe`, `persist_safe`, `stage_clear_safe` and `finish_clear_safe` state the methods with
no proviso. `commitPost` and `sync_spec`, `persist_spec`, `stage_clear_spec`,
`finish_clear_spec` and `commit_of_staged` are the forms guarded by the CRC proviso `C.Crc`,
derived from them (`commitPostSafe.guard`). The fixed journal proofs use them. Their guard is
not known to hold for the real store on large commits (`not_crcOk_of_affine`).
-/

namespace Commonware.Proofs.Checkpoint

open Commonware Commonware.Runtime Commonware.Proofs.Metadata
open commonware_storage.journal.contiguous.checkpoint
open commonware_storage.metadata.storage (Metadata)

variable {E : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [core.marker.Destruct (commonware_runtime.Storage.Blob E)]
  (C : Contract (realOps E U64 VecU64 Unit))

theorem msync_eq (s : Store E) : Metadata.sync s = pure (C.syncF s) := C.sync_eq s

/-- The durable entries of the store of a checkpoint, as a reopen loads them from a disk. -/
def durableOf (cp : Checkpoint E) (d : Disk) : CpEntries :=
  C.durable (C.abs cp.metadata).home d

/--
What a method that stages `new` on `cp` in world `w` and then syncs can leave, with no proviso.
On Ok the returned checkpoint is live, stages `new`, has nothing in flight, and every crash
state shows `new`. On an error or a crash every crash state shows old entries, or `new`, or
is a disk on which `bad` holds.
-/
def commitPostSafe (cp : Checkpoint E) (w : World) (new : CpEntries) (bad : Disk → Prop) :
    Post (core.result.Result (Checkpoint E) JError) where
  ok r w' :=
    match r with
    | .Ok cp' =>
      C.Live cp'.metadata w' ∧ (C.abs cp'.metadata).staged = new ∧
        (C.abs cp'.metadata).home = (C.abs cp.metadata).home ∧
        C.inflight cp'.metadata w' = none ∧
        (C.abs cp.metadata).headroom ≤ (C.abs cp'.metadata).headroom + 1 ∧
        CrashSafe (fun d => durableOf C cp d = new) w'
    | .Err _ => OldOrNewOr (durableOf C cp) w w' new bad
  crash w' := OldOrNewOr (durableOf C cp) w w' new bad

/--
`commitPostSafe` with the error and crash outcomes guarded by `crc`: given `crc`, every crash
state shows old entries or `new`.
-/
def commitPost (cp : Checkpoint E) (w : World) (new : CpEntries) (crc : Prop) :
    Post (core.result.Result (Checkpoint E) JError) where
  ok r w' :=
    match r with
    | .Ok cp' =>
      C.Live cp'.metadata w' ∧ (C.abs cp'.metadata).staged = new ∧
        (C.abs cp'.metadata).home = (C.abs cp.metadata).home ∧
        C.inflight cp'.metadata w' = none ∧
        (C.abs cp.metadata).headroom ≤ (C.abs cp'.metadata).headroom + 1 ∧
        CrashSafe (fun d => durableOf C cp d = new) w'
    | .Err _ => crc → OldOrNew (durableOf C cp) w w' new
  crash w' := crc → OldOrNew (durableOf C cp) w w' new

/-- The guarded post follows from the post without a proviso. -/
theorem commitPostSafe.guard {m : M (core.result.Result (Checkpoint E) JError)}
    {cp : Checkpoint E} {w : World} {new : CpEntries} {bad : Disk → Prop}
    (h : wp m (commitPostSafe C cp w new bad) w) :
    wp m (commitPost C cp w new (∀ d, ¬bad d)) w := by
  refine wp_mono h ?_ id (fun _ hr hc => hr.oldOrNew fun d _ => hc d) id
  intro r w' hr
  cases r with
  | Ok cp' => exact hr
  | Err e => exact fun hc => hr.oldOrNew fun d _ => hc d

section programs

/-- `Checkpoint::sync` is the sync of the store. Ok wraps the handle, an error is converted.
A drop of the future before its first poll drops `cp`. -/
theorem sync_closure_body (cp : Checkpoint E) :
    Checkpoint.sync.closure_0 cp = M.onDrop (core.mem.drop_glue cp)
      (C.syncF cp.metadata >>= fun r =>
        pure (match r with
          | .Ok m => .Ok ⟨m⟩
          | .Err e => .Err (.Metadata e))) := by
  unfold Checkpoint.sync.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, msync_eq C, pure_bind, Future.await]
  congr 2
  funext r
  cases r <;> rfl

/-- `sync_closure_body` without the scope of the first poll. -/
theorem sync_closure_erase (cp : Checkpoint E) :
    (Checkpoint.sync.closure_0 cp).erase = (C.syncF cp.metadata >>= fun r =>
      pure (match r with
        | .Ok m => .Ok ⟨m⟩
        | .Err e => .Err (.Metadata e)) : M (core.result.Result (Checkpoint E) JError)).erase := by
  rw [sync_closure_body C cp, M.erase_onDrop]

/-- `sync_closure_body` under `wp`: a run is the sync of the store. -/
theorem sync_closure_eq (cp : Checkpoint E) {Q : Post (core.result.Result (Checkpoint E) JError)}
    {w : World} :
    wp (Checkpoint.sync.closure_0 cp) Q w = wp (C.syncF cp.metadata >>= fun r =>
      pure (match r with
        | .Ok m => .Ok ⟨m⟩
        | .Err e => .Err (.Metadata e))) Q w :=
  wp_congr_erase (sync_closure_erase C cp) Q w

/-- Syncing a checkpoint that was staged from `cp` commits the staged entries. On an error
or a crash every crash state is old, new, or `C.Torn cp'.metadata w`. -/
theorem commit_of_staged_safe {cp cp' : Checkpoint E} {new : CpEntries}
    (hs : Staged C cp cp' new) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits cp'.metadata) :
    wp (Checkpoint.sync.closure_0 cp') (commitPostSafe C cp w new (C.Torn cp'.metadata w)) w := by
  rw [sync_closure_eq, wp_bind]
  have habs := hs.1 (C.valid_of_live _ _ hlive)
  have hsp := C.sync_safe cp'.metadata w (hs.2.1 w hlive) (by rw [habs]; exact hroom) hfit
  refine wp_mono hsp ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok m =>
      simp only [syncPostSafe, habs] at hr
      simp only [Post.bind_ok, wp_pure, commitPostSafe, durableOf]
      exact hr
    | Err e =>
      simp only [syncPostSafe, habs] at hr
      simp only [Post.bind_ok, wp_pure, commitPostSafe, durableOf]
      exact hr.1
  · intro w' hcr
    simp only [syncPostSafe, habs] at hcr
    exact hcr

/-- `commit_of_staged_safe` guarded by the CRC proviso. Kept for the fixed journal proofs. The
guard is not known to hold for the real store on large commits (`not_crcOk_of_affine`). -/
theorem commit_of_staged {cp cp' : Checkpoint E} {new : CpEntries} (hs : Staged C cp cp' new)
    {w : World} (hlive : C.Live cp.metadata w) (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits cp'.metadata) :
    wp (Checkpoint.sync.closure_0 cp') (commitPost C cp w new (C.Crc cp'.metadata w)) w :=
  commitPostSafe.guard C (commit_of_staged_safe C hs hlive hroom hfit)

/--
`Checkpoint::sync` makes the staged entries durable. After Ok every crash state shows them.
After an error or a crash every crash state shows old entries or the staged entries, or is
the exception `C.Torn cp.metadata w`.
-/
theorem sync_safe (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits cp.metadata) :
    wp (Checkpoint.sync.closure_0 cp)
      (commitPostSafe C cp w (C.abs cp.metadata).staged (C.Torn cp.metadata w)) w :=
  commit_of_staged_safe C (Staged.refl C cp) hlive hroom hfit

/--
`Checkpoint::persist` records the boundary and the watermark and commits them together with
everything staged before the call. After Ok every crash state shows `persisted` of the
entries staged before. After an error or a crash every crash state shows old entries or
those, or is the exception of the commit.
-/
theorem persist_safe (cp : Checkpoint E)
    (ipb b wm : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (persistS C cp ipb b wm).metadata) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (commitPostSafe C cp w (persisted (C.abs cp.metadata).staged ipb b wm)
        (C.Torn (persistS C cp ipb b wm).metadata w)) w := by
  rw [persist_eq C _ _ _ _ (C.valid_of_live _ _ hlive)]
  exact commit_of_staged_safe C (staged_persistS C cp ipb b wm) hlive hroom hfit

/--
`Checkpoint::stage_clear` commits the lowered watermark and the clear target in one sync.
After Ok every crash state shows both. After an error or a crash every crash state shows old
entries or both, never the target without the lowered watermark, or is the exception of the
commit.
-/
theorem stage_clear_safe (cp : Checkpoint E)
    (target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (commitPostSafe C cp w (clearStaged (C.abs cp.metadata).staged target)
        (C.Torn (clearS C cp target).metadata w)) w := by
  rw [stage_clear_eq C _ _ (C.valid_of_live _ _ hlive)]
  exact commit_of_staged_safe C (staged_clearS C cp target) hlive hroom hfit

/--
`Checkpoint::finish_clear` commits the removal of the clear target together with `target`
as boundary and watermark. After Ok every crash state shows that. After an error or a crash
every crash state shows old entries or that, or is the exception of the commit.
-/
theorem finish_clear_safe (cp : Checkpoint E)
    (ipb target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (finishS C cp ipb target).metadata) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (commitPostSafe C cp w (clearFinished (C.abs cp.metadata).staged ipb target)
        (C.Torn (finishS C cp ipb target).metadata w)) w := by
  rw [finish_clear_eq C _ _ _ (C.valid_of_live _ _ hlive)]
  exact commit_of_staged_safe C (staged_finishS C cp ipb target) hlive hroom hfit

/-! ## The forms guarded by the CRC proviso

Kept for the fixed journal proofs. Each is the theorem above with the error and crash
outcomes guarded by `C.Crc`. The guard is not known to hold for the real store on large
commits (`not_crcOk_of_affine`), where these outcomes may say nothing.
-/

/-- `sync_safe` guarded by the CRC proviso. -/
theorem sync_spec (cp : Checkpoint E) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits cp.metadata) :
    wp (Checkpoint.sync.closure_0 cp)
      (commitPost C cp w (C.abs cp.metadata).staged (C.Crc cp.metadata w)) w :=
  commitPostSafe.guard C (sync_safe C cp hlive hroom hfit)

/-- `persist_safe` guarded by the CRC proviso. -/
theorem persist_spec (cp : Checkpoint E)
    (ipb b wm : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (persistS C cp ipb b wm).metadata) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      (commitPost C cp w (persisted (C.abs cp.metadata).staged ipb b wm)
        (C.Crc (persistS C cp ipb b wm).metadata w)) w :=
  commitPostSafe.guard C (persist_safe C cp ipb b wm hlive hroom hfit)

/-- `stage_clear_safe` guarded by the CRC proviso. -/
theorem stage_clear_spec (cp : Checkpoint E)
    (target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom) (hfit : C.Fits (clearS C cp target).metadata) :
    wp (Checkpoint.stage_clear.closure_0 cp target)
      (commitPost C cp w (clearStaged (C.abs cp.metadata).staged target)
        (C.Crc (clearS C cp target).metadata w)) w :=
  commitPostSafe.guard C (stage_clear_safe C cp target hlive hroom hfit)

/-- `finish_clear_safe` guarded by the CRC proviso. -/
theorem finish_clear_spec (cp : Checkpoint E)
    (ipb target : U64) {w : World} (hlive : C.Live cp.metadata w)
    (hroom : 0 < (C.abs cp.metadata).headroom)
    (hfit : C.Fits (finishS C cp ipb target).metadata) :
    wp (Checkpoint.finish_clear.closure_0 cp ipb target)
      (commitPost C cp w (clearFinished (C.abs cp.metadata).staged ipb target)
        (C.Crc (finishS C cp ipb target).metadata w)) w :=
  commitPostSafe.guard C (finish_clear_safe C cp ipb target hlive hroom hfit)

/-! ## Calling an async method runs nothing -/

omit C in
theorem sync_call (cp : Checkpoint E) :
    Checkpoint.sync cp = pure (Checkpoint.sync.closure_0 cp) := rfl

omit C in
theorem persist_call (cp : Checkpoint E) (ipb b wm : U64) :
    Checkpoint.persist cp ipb b wm = pure (Checkpoint.persist.closure_0 cp ipb b wm) := rfl

omit C in
theorem stage_clear_call (cp : Checkpoint E) (target : U64) :
    Checkpoint.stage_clear cp target = pure (Checkpoint.stage_clear.closure_0 cp target) := rfl

omit C in
theorem finish_clear_call (cp : Checkpoint E) (ipb target : U64) :
    Checkpoint.finish_clear cp ipb target =
      pure (Checkpoint.finish_clear.closure_0 cp ipb target) := rfl

omit C in
theorem start_watermark_sync_call (cp : Checkpoint E) (wm : U64) :
    Checkpoint.start_watermark_sync cp wm =
      pure (Checkpoint.start_watermark_sync.closure_0 cp wm) := rfl

omit C [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] [core.marker.Destruct E]
  [core.marker.Destruct (commonware_runtime.Storage.Blob E)] in
theorem wait_for_sync_call (cp : Checkpoint E) :
    Checkpoint.wait_for_sync cp = pure (Checkpoint.wait_for_sync.closure_0 cp) := rfl

omit C in
theorem open_call (context : E) (partition_prefix : String) :
    Checkpoint.«open» context partition_prefix =
      pure (Checkpoint.«open».closure_0 context partition_prefix) := rfl

omit C [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
theorem destroy_call (cp : Checkpoint E) :
    Checkpoint.destroy cp = pure (Checkpoint.destroy.closure_0 cp) := rfl

end programs

end Commonware.Proofs.Checkpoint

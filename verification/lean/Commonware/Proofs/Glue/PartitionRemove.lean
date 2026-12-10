import Commonware.Proofs.AwaitMarks
import Commonware.Glue.Instances
import Commonware.Glue.Closure
import Commonware.Extracted.commonware_storage.Funs

/-!
# End to end: removing one blob of a journal partition

`Partition::remove` of `storage/src/journal/contiguous/blobs.rs`, extracted, run against the
storage model with `E := Runtime.Storage`.

```text
 name = blob.to_be_bytes()
 Storage::remove(partition, Some(name)).await       one request on the model
     answer 1 -> the process dies with the remove in flight
     Ok       -> Ok(())      the name is free in every crash state from now on
     Err e    -> Err(Error::Runtime(e))
```

The statements have no hypothesis besides the world being idle and fresh and its disk well
formed, which every reachable disk is.
-/

namespace Commonware.Proofs.Glue

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.journal.contiguous.blobs (Partition)

/-- The name of blob `blob`: its index as eight big-endian bytes. -/
def blobName (blob : U64) : Array U8 := Commonware.Std.beBytes 8 blob.toNat

/-- The request `Partition::remove` issues for blob index `blob`. -/
def removeRequest (p : Partition Storage) (blob : U64) : Request :=
  .remove p.name (some (blobName blob))

/-- What the caller gets for the reply of the remove. -/
def removeReply : Res Unit → core.result.Result Unit commonware_storage.journal.Error
  | .Ok () => .Ok ()
  | .Err e => .Err (.Runtime (ofModel e))

/--
`Partition::remove` on the model, as a rule: to establish `Q` it is enough to establish it
at the crash cut of the remove and at its completion. No panic, no divergence.
-/
theorem wp_partition_remove {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (p : Partition Storage) (blob : U64)
    (Q : Post (core.result.Result Unit commonware_storage.journal.Error))
    (hcrash : w.tape w.pos = 1 → Q.crash (w.cutAt (removeRequest p blob)))
    (hok : w.tape w.pos ≠ 1 → ∀ r, (w.completion (removeRequest p blob)).1 = .unit r →
      Q.ok (removeReply r) (w.after (removeRequest p blob))) :
    wp (do let fut ← Partition.remove p blob; Future.await fut) Q w := by
  unfold Partition.remove
  simp only [pure_bind]
  unfold Partition.remove.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_await, core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes, pure_bind, storage_remove, wp_bind]
  rw [wp_removeFut hi hf]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true, Post.bind_crash]
    exact hcrash hd
  · simp only [hd, ite_false]
    intro r hr
    have hq := hok hd r hr
    cases r with
    | Ok u =>
      cases u
      simp only [Post.bind_ok, resOf_ok, core.ops.try_trait.Try.branch, pure_bind, wp_pure]
      exact hq
    | Err e =>
      simp only [Post.bind_ok, resOf_err, core.ops.try_trait.Try.branch, pure_bind, wp_pure,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact hq

/--
End to end, for every idle fresh world whose disk has `Disk.linksAgree` (every reachable
disk has it): `Partition::remove` never panics and never diverges. When it returns Ok the
blob is durably removed: no crash state of the world it returns in has a blob under the name.
An error is the error of the remove. If the process dies, it dies with the remove in flight.
-/
theorem partition_remove_spec {w : World} (hi : w.pending = [])
    (hf : w.Fresh) (hl : w.disk.linksAgree) (p : Partition Storage) (blob : U64) :
    wp (do let fut ← Partition.remove p blob; Future.await fut)
      { ok := fun r w' => w' = w.after (removeRequest p blob) ∧ w'.pending = [] ∧ w'.Fresh ∧
          w'.disk.linksAgree ∧
          (r = .Ok () →
            CrashSafe (fun d => d.lookup ⟨p.name, blobName blob⟩ = none) w') ∧
          (∀ e, r = .Err e → ∃ me, e = .Runtime (ofModel me))
        crash := fun w' => w' = w.cutAt (removeRequest p blob) } w := by
  apply wp_partition_remove hi hf
  · intro _
    rfl
  · intro _ r hr
    refine ⟨rfl, hi, hf.after _, diskStable_linksAgree _ _ _ _ _ _ hl, ?_, ?_⟩
    · intro hok d hd
      cases r with
      | Err e => simp [removeReply] at hok
      | Ok u =>
        have ht : w.disk.complete (.remove p.name (some (blobName blob)))
            (w.disk.mark (removeRequest p blob)) (World.fateOf (w.tape w.pos)) []
            (fun j => w.tape (w.pos + 1 + j)) =
            (.unit (.Ok ()), (w.completion (removeRequest p blob)).2.1,
              (w.completion (removeRequest p blob)).2.2) := by
          rw [← hr]
          rfl
        have hc := (crashStates_after hi (removeRequest p blob) d).mp hd
        exact removed_blob_stays_removed hl ht ((Disk.crashStates_nil _ d).mpr hc)
    · intro e he
      cases r with
      | Ok u => cases u; simp [removeReply] at he
      | Err me =>
        simp only [removeReply, core.result.Result.Err.injEq] at he
        exact ⟨me, he.symm⟩

/--
Crash closure of `Partition::remove` for every invariant `I` on disks, on a well formed disk.
If `I` holds in every crash state with the remove in flight, then `I` holds in every crash
state of every world the call can stop in: at its return, Ok or not, and at a crash. The
closure law of `Runtime/ClosureLaws.lean` covers the remove of one name with any fate.
-/
theorem partition_remove_crashSafe {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) (p : Partition Storage) (blob : U64) (I : Disk → Prop)
    (hpre : CrashSafe I (w.cutAt (removeRequest p blob))) :
    wp (do let fut ← Partition.remove p blob; Future.await fut)
      (crashSafePost I fun _ w' => w'.disk.WellFormed) w := by
  have hclos : CompletionWithin w (removeRequest p blob) :=
    completionWithin_of_wellFormed hwf _ (by cases World.fateOf (w.tape w.pos) <;> rfl)
  apply wp_partition_remove hi hf
  · intro _
    exact hpre
  · intro _ r _
    exact ⟨CrashSafe.after_of_cut hi hclos hpre, diskStable_wellFormed _ _ _ _ _ _ hwf⟩

end Commonware.Proofs.Glue

import Commonware.Proofs.FixedJournalR3PubPublish

/-!
# The assumed laws of the publication: their postconditions can be met

`SyncJoinLaw` (FixedJournalR3PubPending.lean) is proved (`syncJoinLaw`) and `RecoverLaw`
(FixedJournalR3PubRecover.lean) is proved (`recoverLaw_of_debug`). This file shows that their
postconditions are not contradictory: a computation that returns at once meets them in the
cases where the Rust code has nothing to write. It does not show that the generated code
meets them.

```text
 joinPost_nil         no future to join, in a world at rest
 recoverPost_err      an error before anything was written
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Rest Backed)
open commonware_storage.metadata (Config)

variable {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-- A join of no future that returns at once meets the contract of `try_join_all` on the sync
futures, in a world at rest. -/
theorem joinPost_nil {w : World} (hr : Rest home w) :
    wp (pure (core.result.Result.Ok #[])) (joinPost n G home [] w) w := by
  rw [wp_pure]
  refine ⟨Old.refl _ w, fun _ _ h => h, HomeKept.refl n home w, hr, Buf.CellsOut.refl _ w, rfl,
    rfl, fun _ h => ?_, rfl⟩
  exact absurd h List.not_mem_nil

/-- A computation that returns an error at once meets the postcondition of
`Writable::recover` with its error exit, in a world whose crash states back `size`. -/
theorem recoverPost_err
    (err : JError) {cp : commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage} {tail size : U64} {w : World}
    (hb : CrashSafe (fun d => Backed G lo d size) w) :
    wp (pure (core.result.Result.Err err)) (recoverPost n G lo home cp tail size w) w := by
  rw [wp_pure]
  exact ⟨Old.refl _ w, hb, fun blobs h => by cases h⟩

end Commonware.Proofs.FixedJournal.R3Pub

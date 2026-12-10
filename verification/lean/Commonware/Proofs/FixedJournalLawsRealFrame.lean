import Commonware.Proofs.FixedJournalLawsReal
import Commonware.Proofs.FixedJournalLawsFrameRoom

/-!
# Fits of a checkpoint commit at the contract of the journal theorems

The clear and repair theorems are stated at `storeContract N`, the contract of the extracted
store at the model storage (`MetadataRealStore.lean`). They take three premises on the store
that are theorems there:

```text
 premise of a journal theorem             theorem at storeContract N
 Fits of the handle a commit syncs        fits_clear_la, fits_finish_la, fits_persist_la,
                                          from CpKeys
 SyncFrame (a commit loses no backing)    syncFrame_la₂, for a backing local to two partitions
                                          other than the partition of the store
 room for a commit after an open          storeContract_openRoom_le, inside the theorems
```

`CpKeys` says that the entries use only the keys 1, 2 and 3. A store that only a checkpoint
wrote has it.
-/

namespace Commonware.Proofs.FixedJournal.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint Commonware.Proofs.Journal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {N : Nat} {home : Config Unit}

/-- The handle `stage_clear` syncs fits one commit when the checkpoint is live and uses only
the keys 1, 2 and 3. -/
theorem fits_clear_la
    {cp : Checkpoint Storage} {w : World}
    (hl : (storeContract N).Live cp.metadata w)
    (hk : CpKeys ((storeContract N).abs cp.metadata).staged) (target : U64) :
    (storeContract N).Fits (clearS (storeContract N) cp target).metadata :=
  fits_clear hl.1 hk target

/-- The handle `finish_clear` syncs fits one commit, under the same premises. -/
theorem fits_finish_la
    {cp : Checkpoint Storage} {w : World}
    (hl : (storeContract N).Live cp.metadata w)
    (hk : CpKeys ((storeContract N).abs cp.metadata).staged) (ipb target : U64) :
    (storeContract N).Fits (finishS (storeContract N) cp ipb target).metadata :=
  fits_finish hl.1 hk ipb target

/-- The handle `persist` syncs fits one commit, under the same premises. -/
theorem fits_persist_la
    {cp : Checkpoint Storage} {w : World}
    (hl : (storeContract N).Live cp.metadata w)
    (hk : CpKeys ((storeContract N).abs cp.metadata).staged) (ipb b wm : U64) :
    (storeContract N).Fits (persistS (storeContract N) cp ipb b wm).metadata :=
  fits_persist hl.1 hk ipb b wm

end Commonware.Proofs.FixedJournal.Real

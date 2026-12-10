import Commonware.Proofs.FixedJournalRepairEnv
import Commonware.Proofs.MetadataRealCheckpoint

/-!
# Fits of a checkpoint commit at the extracted store

The repair theorems take
`Fits` of the handle each commit syncs as a premise. For the extracted
`Metadata<E, u64, VecU64>` at the model storage `Fits` is a theorem for a checkpoint: its
staged entries use only the keys 1, 2 and 3.

```text
 contract premise     at the extracted store
 Valid                from Live (a field of the contract)
 Fits (Small)         proved from CpKeys: the staged entries use only the keys 1, 2 and 3
 Crc (from CrcOk)     a guard in the postcondition, on the handle each commit syncs
 Openable, ResetSafe  premises about the world of the open
```

`CpKeys` of the staged entries is a premise about the handle the caller holds. A store that
only a checkpoint wrote has it (`openedPost_cpKeys`). `CrcOk` cannot be discharged: the
checksum is uninterpreted, and a torn copy that verifies is possible for some pairs of
copies (`MetadataRealExamplesCrc.lean`).

The lemmas here are stated at `realContract`. `FixedJournalLawsRealFrame.lean` states them at
`storeContract N`, the contract of the journal theorems.
-/

namespace Commonware.Proofs.FixedJournal.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint Commonware.Proofs.Journal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-- The contract instance of the extracted store. -/
local notation "RC" => realContract

/-- The handle `finish_clear` syncs fits one commit when the checkpoint is live and uses only
the keys 1, 2 and 3. -/
theorem fits_finish
    {cp : Checkpoint Storage} {w : World} (hl : realContract.Live cp.metadata w)
    (hk : CpKeys (realContract.abs cp.metadata).staged) (ipb target : U64) :
    realContract.Fits (finishS RC cp ipb target).metadata :=
  small_of_staged (staged_finishS RC cp ipb target) hl (hk.clearFinished ipb target)

/-- The handle `stage_clear` syncs fits one commit, under the same premises. -/
theorem fits_clear
    {cp : Checkpoint Storage} {w : World} (hl : realContract.Live cp.metadata w)
    (hk : CpKeys (realContract.abs cp.metadata).staged) (target : U64) :
    realContract.Fits (clearS RC cp target).metadata :=
  small_of_staged (staged_clearS RC cp target) hl (hk.clearStaged target)

/-- The handle `persist` syncs fits one commit, under the same premises. -/
theorem fits_persist
    {cp : Checkpoint Storage} {w : World} (hl : realContract.Live cp.metadata w)
    (hk : CpKeys (realContract.abs cp.metadata).staged) (ipb b wm : U64) :
    realContract.Fits (persistS RC cp ipb b wm).metadata :=
  small_of_staged (staged_persistS RC cp ipb b wm) hl (hk.persisted ipb b wm)

end Commonware.Proofs.FixedJournal.Real

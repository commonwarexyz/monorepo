import Commonware.Proofs.MetadataRealContract
import Commonware.Proofs.MetadataRealWrite
import Commonware.Proofs.MetadataRealExamples

/-!
# The extracted Metadata meets its contract: the instance

`realContract` is the contract of `storage::metadata::Metadata` for the extracted code of
`Metadata<E, u64, VecU64>` at the model storage. It has no hypothesis. The destructors it
runs are the emitted drop glue, the drop models of `Std` and the scoped destructors of the
model storage and blob (`MetadataRealInv.lean`). Its type names those instances, so it is
stated inside the namespace `Commonware.Proofs.Metadata.Real`.

```text
 premise in a clause    clause                          what it is
 Fits (Small)           sync, start_sync, sync_frame    at most 240 entries: one blob page. A
                                                        limit of the proof: the multi-page
                                                        write of write_next_version is not
                                                        covered
 Torn (tornAt)          the exception in Err and        not a premise: a crash disk that holds a
                        crash of sync and start_sync    torn image of the commit whose CRC-32C
                                                        verifies, neither copy, chosen at
                                                        reopen. A torn image that verifies,
                                                        neither copy, exists for an affine
                                                        checksum when 34 or more body bytes
                                                        change
                                                        (MetadataRealCollisionAffine.lean)
 Openable               init                            idle, well formed disk, copies below 2^64
                                                        bytes, no copy of version u64::MAX
 ResetSafe              Err and crash of init           a cut reset of a copy that fails
 (ResetHarmless)                                        validation does not change what a reopen
                                                        loads. False after a cut shrinking
                                                        commit (MetadataRealShrink.lean)
```

The clauses of `sync` and `start_sync` are the fields `sync_safe` and `start_sync_safe`:
old, new, or a torn image of the commit whose CRC-32C verifies and that is chosen at reopen
(`MetadataRealSafe.lean`). `Contract.sync_spec` and `Contract.start_sync_spec` are derived from
them under the CRC proviso `Contract.Crc`, which `CrcOk` implies here. `CrcOk` is false for
large commits. The init clauses
are guarded by `ResetSafe`, vacuous where it is false.

Unconditional: get, put, remove on a valid handle, wait_for_sync, destroy, the Ok clause of
sync and of init (with their premises `Fits` and `Openable`), and nothing pending after an
Err of init. The single owner proviso is part of `Live`: the world holds no request but the
store's own.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime

/--
The extracted `Metadata<E, u64, VecU64>` at the model storage meets the contract of
`MetadataContract.lean`, for every world, every oracle and every crash state. Its choices:
`Fits` is at most 240 entries (a limit of the proof), `Torn` is `tornAt` and `ResetSafe` is
`ResetHarmless`, as in the table of this file. `ResetHarmless` is false after a cut shrinking
commit (`not_resetHarmless`).
-/
noncomputable def realContract
    : Contract (realOps Storage U64 V64 Unit) :=
  contractOf writeRule init_harmless

/-- The premises of a commit can hold together: some handle is live in some world with room
for a commit and entries that fit one blob page. -/
theorem realContract_live :
    ∃ s w, realContract.Live s w ∧ 0 < (realContract.abs s).headroom ∧
      realContract.Fits s :=
  contract_live _ _

/-- The premise of `init` and the proviso of its error and crash clauses hold for a first
open: an empty disk, nothing pending, any oracle. -/
theorem realContract_openable
    (cfg : commonware_storage.metadata.Config Unit)
    (choices : List Nat) :
    realContract.Openable cfg (World.init choices) ∧
      realContract.ResetSafe cfg (World.init choices) :=
  contract_openable _ _ cfg choices

end Commonware.Proofs.Metadata.Real

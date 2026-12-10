import Commonware.Proofs.FixedJournalLawsFrame

/-!
# Room at open at the real store

The journal proofs need room for a commit after an open: a store that `init` returns has
room for `n` commits (`OpenRoom`). For the extracted store the room of a handle is
`2^64 - 1 - next_version`, and `init` sets `next_version` to one above the version of the copy
it picks (metadata/storage.rs:117-126).

```text
 copy on disk with version v     next_version after init     headroom after init
 none or invalid (v = 0)         1                           2^64 - 2
 v                               v + 1                       2^64 - 2 - v
 2^64 - 2                        2^64 - 1                    0
```

`Openable` of `realContract` only excludes version `2^64 - 1`. So `OpenRoom realContract 1`
does not hold for every openable world. The premise that gives room for `n` commits is
`RoomFor n` (`MetadataRealStore.lean`): every copy in every crash state has a version at
least `n + 1` below `2^64 - 1`. `storeContract n` asks for it at open, so
`OpenRoom (storeContract n) n` is the theorem `storeContract_openRoom`.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)

/-- A world that admits an open has room for zero commits: this is the clause `room` of
`Openable`. -/
theorem roomFor_zero {part : String} {w : World} (ho : Openable part w) : RoomFor 0 part w :=
  ho.room

/-- The premise `RoomFor` holds for a first open: an empty disk, nothing pending, any
oracle. -/
theorem roomFor_init {n : Nat} (hn : n + 1 < 2 ^ 64) (part : String) (choices : List Nat) :
    RoomFor n part (World.init choices) :=
  roomFor_empty hn part rfl rfl

/-- Every open of the extracted store leaves room for zero commits: `OpenRoom` holds with
`n = 0` and no premise beyond `Openable`. -/
theorem openRoom_real_zero
    : OpenRoom realContract 0 :=
  fun ctx cfg w ho => openRoom_store 0 ctx cfg w ho (roomFor_zero ho)

end Commonware.Proofs.Metadata.Real

import Commonware.Proofs.MetadataRealDisk
import Commonware.Proofs.MetadataRealCodecLaws2
import Commonware.Runtime.ClosureLaws

/-!
# The real metadata store: what `init` assumes

```text
 init   open left, open right        a free name becomes an empty blob, a known blob is
                                     reopened with its log cut like a crash
        load left, load right        read the whole blob: Valid, Invalid or an error
        both Invalid                 error, nothing was written
        normalize                    an Invalid copy is reset: resize(0), then sync
        pick                         the right copy only with the strictly higher version
```

This file holds `Openable`, the precondition on the world that the proof of `init` takes.
`MetadataRealInitMain.lean` has the theorem.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)

/--
The precondition of `init` for the store in partition `part`.

```text
 idle, fresh   nothing is in flight
 wf            the disk has the shape of every reachable disk (Disk.Reachable.wellFormed)
 fits          in every crash state a copy is shorter than 2^64 bytes, so the length that
               open returns as a u64 is the length of the blob
 room          in every crash state no copy has version u64::MAX, so the next version
               exists (storage.rs:126)
```

No handle of the store is assumed closed: an open of a held blob is an error of `init`.
-/
structure Openable (part : String) (w : World) : Prop where
  idle : w.pending = []
  fresh : w.Fresh
  wf : w.disk.WellFormed
  fits : ∀ d, crashStates w d → ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 64
  room : ∀ d, crashStates w d → ∀ i, i < 2 →
    (copyOf (copyBytes d part i)).1.toNat + 1 < 2 ^ 64

/-- `<u64 as Clone>::clone` has a body: the clone is the value. -/
theorem clone_key (x : U64) : core.clone.Clone.clone x = pure x := rfl

/-- The drop of a `u64` key has a body: it does nothing. -/
theorem drop_key (x : U64) : core.mem.drop_glue x = pure () := rfl

end Commonware.Proofs.Metadata.Real
